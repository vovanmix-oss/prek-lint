from __future__ import annotations

import pathlib
import re
from dataclasses import dataclass
from typing import Any

from .parsers import RepoSpec, parse_pre_commit_yaml, parse_prek_toml

PACKAGE_VERSION = "0.1.2"
SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

LOCAL_TYPES = {"local", "meta", "builtin"}
IMMUTABLE_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$")
SHELL_RCE_RE = re.compile(
    r"(?:\b(?:ba|z|k)?sh\s+-c\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\bperl\s+-e\b|\bruby\s+-e\b|\b(?:pwsh|powershell)\s+-c\b|\b(?:curl|wget)\b[^|]*\|)",
    re.IGNORECASE,
)
PINNED_DEP_RE = re.compile(r"(?:==[^\s;,\[*]+(?![^;,\s]*\*)|@[0-9]+[^\s;,]*|@[a-fA-F0-9]{7,})")

DEPRECATED_REPOS: dict[str, str] = {
    "pre-commit/mirrors-autopep8": "Replaced by astral-sh/ruff-pre-commit",
    "pre-commit/mirrors-isort": "Replaced by PyCQA/isort or astral-sh/ruff-pre-commit",
    "pre-commit/mirrors-yapf": "Archived mirror; use google/yapf or ruff-pre-commit",
    "pre-commit/mirrors-jshint": "Archived mirror; use eslint or biome",
    "pre-commit/mirrors-scss-lint": "Archived mirror; use stylelint",
}


@dataclass
class Finding:
    rule_id: str
    level: str  # 'error' | 'warning'
    file: str
    line: int
    message: str


def _fnv1a64_hex(s: str) -> str:
    h = 0xCBF29CE484222325
    for b in s.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def audit_repos(
    repos: list[RepoSpec],
    *,
    file_path: str,
    require_sha: bool = True,
) -> list[Finding]:
    findings: list[Finding] = []
    seen_hook_keys: dict[str, int] = {}

    for r in repos:
        is_local = r.repo in LOCAL_TYPES

        if not is_local:
            # PKL002: Insecure transport
            if r.repo.startswith(("http://", "git://")):
                findings.append(
                    Finding(
                        rule_id="PKL002",
                        level="error",
                        file=file_path,
                        line=r.line,
                        message=f"Hook repository '{r.repo}' uses unencrypted/unauthenticated transport; use https://.",
                    )
                )

            # PKL001: Mutable rev tag/branch vs full 40/64-char commit SHA
            if not r.rev:
                findings.append(
                    Finding(
                        rule_id="PKL001",
                        level="error",
                        file=file_path,
                        line=r.line,
                        message=f"Remote hook repository '{r.repo}' is missing a 'rev' pin.",
                    )
                )
            elif not IMMUTABLE_SHA_RE.match(r.rev):
                findings.append(
                    Finding(
                        rule_id="PKL001",
                        level="error" if require_sha else "warning",
                        file=file_path,
                        line=r.rev_line or r.line,
                        message=(
                            f"Hook repository '{r.repo}' is pinned to mutable ref '{r.rev}' "
                            "instead of an immutable 40-character Git commit SHA."
                        ),
                    )
                )

            # PKL006: Deprecated / archived mirrors
            repo_lower = r.repo.lower()
            for slug, advice in DEPRECATED_REPOS.items():
                if re.search(rf"(?:^|/){re.escape(slug.lower())}(?:\.git|/|\Z)", repo_lower):
                    findings.append(
                        Finding(
                            rule_id="PKL006",
                            level="warning",
                            file=file_path,
                            line=r.line,
                            message=f"Deprecated hook repository '{slug}': {advice}.",
                        )
                    )

        for h in r.hooks:
            eff_id = h.alias or h.id
            scoped_key = f"{r.repo}::{eff_id}"
            if scoped_key in seen_hook_keys:
                findings.append(
                    Finding(
                        rule_id="PKL005",
                        level="warning",
                        file=file_path,
                        line=h.line,
                        message=f"Duplicate unaliased hook '{eff_id}' from '{r.repo}' (first declared at line {seen_hook_keys[scoped_key]}).",
                    )
                )
            else:
                seen_hook_keys[scoped_key] = h.line

            # PKL003: Unpinned additional_dependencies
            for dep in h.additional_dependencies:
                if not PINNED_DEP_RE.search(dep):
                    findings.append(
                        Finding(
                            rule_id="PKL003",
                            level="warning",
                            file=file_path,
                            line=h.line,
                            message=f"Hook '{h.id}' declares unpinned additional_dependency '{dep}'; pin an exact version (== / @).",
                        )
                    )

            # PKL004: Inline shell / interpreter RCE pattern
            if h.entry and SHELL_RCE_RE.search(h.entry):
                findings.append(
                    Finding(
                        rule_id="PKL004",
                        level="warning",
                        file=file_path,
                        line=h.line,
                        message=f"Hook '{h.id}' executes inline interpreter command ({h.entry!r}); move script to a tracked file.",
                    )
                )

    return findings


def audit_config_text(text: str, *, file_path: str = ".pre-commit-config.yaml", require_sha: bool = True) -> list[Finding]:
    if file_path.endswith(".toml"):
        repos = parse_prek_toml(text)
    else:
        repos = parse_pre_commit_yaml(text)
    return audit_repos(repos, file_path=file_path, require_sha=require_sha)


def audit_config_file(path: str | pathlib.Path, *, require_sha: bool = True) -> list[Finding]:
    p = pathlib.Path(path)
    return audit_config_text(p.read_text(encoding="utf-8"), file_path=p.as_posix(), require_sha=require_sha)


RULES_META = [
    ("PKL001", "Mutable Git tag/branch rev pin instead of immutable 40-char commit SHA", "error"),
    ("PKL002", "Unencrypted or unauthenticated hook repository transport URL", "error"),
    ("PKL003", "Unpinned additional_dependencies package specifier", "warning"),
    ("PKL004", "Inline shell or interpreter execution in hook entry", "warning"),
    ("PKL005", "Duplicate unaliased hook declaration within the same repository", "warning"),
    ("PKL006", "Deprecated or archived upstream hook repository", "warning"),
]


def findings_to_sarif(findings: list[Finding]) -> dict[str, Any]:
    rule_idx = {rid: i for i, (rid, _, _) in enumerate(RULES_META)}
    rules = [
        {
            "id": rid,
            "shortDescription": {"text": desc},
            "defaultConfiguration": {"level": lvl},
        }
        for rid, desc, lvl in RULES_META
    ]
    results = []
    for f in findings:
        fp_seed = f.rule_id + "\0" + f"{f.file}:{f.line}:{f.message}"
        fp = f"{_fnv1a64_hex(fp_seed)}:1"
        results.append(
            {
                "ruleId": f.rule_id,
                "ruleIndex": rule_idx[f.rule_id],
                "level": f.level,
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.lstrip("./")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": fp},
            }
        )
    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "prek-lint", "version": PACKAGE_VERSION, "rules": rules}},
                "results": results,
            }
        ],
    }
