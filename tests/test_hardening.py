from __future__ import annotations

import json
import pathlib
import subprocess
import sys

from hypothesis import given, settings, strategies as st

from prek_lint import audit_config_text, findings_to_sarif
from prek_lint.cli import run_cli
from prek_lint.parsers import _minimal_toml_repos, _parse_inline_list, _strip_quotes, parse_pre_commit_yaml, parse_prek_toml

SHA40 = "0123456789abcdef0123456789abcdef01234567"


def test_quoted_escapes_and_commas_in_inline_deps() -> None:
    assert _strip_quotes('"hello \\"world\\""') == 'hello "world"'
    assert _strip_quotes("'it''s'") == "it's"
    assert _strip_quotes("v1.0.0\t# inline comment") == "v1.0.0"
    assert _parse_inline_list('["pkg>=1.0,<2.0", "mypy==1.15.0"]') == ["pkg>=1.0,<2.0", "mypy==1.15.0"]
    assert _parse_inline_list("[]") == []
    assert _parse_inline_list("not-a-list") == []

    yaml_cfg = f"""
repos:
  - repo: https://github.com/org/repo
    rev: {SHA40}
    hooks:
      - id: lint
        additional_dependencies: ["pkg>=1.0,<2.0", "ruff==0.9.0", "empty=="]
"""
    findings = audit_config_text(yaml_cfg)
    assert len(findings) == 2
    assert all(f.rule_id == "PKL003" for f in findings)
    assert "pkg>=1.0,<2.0" in findings[0].message
    assert "empty==" in findings[1].message


def test_minimal_toml_fallback_parser() -> None:
    toml_txt = f"""
# top comment
[[repos]]
repo = "https://github.com/org/repo"
rev = "{SHA40}"

[[repos.hooks]]
id = "check"
alias = "my-check"
language = "python"
entry = "check-bin"
additional_dependencies = [
  "pkg>=1.0,<2.0",
  "mypy==1.15.0"
]
"""
    parsed = _minimal_toml_repos(toml_txt)
    repos = parsed["repos"]
    assert isinstance(repos, list) and len(repos) == 1
    assert repos[0]["hooks"][0]["additional_dependencies"] == ["pkg>=1.0,<2.0", "mypy==1.15.0"]


def test_toml_comment_collision_exact_line_numbers() -> None:
    toml_txt = """[[repos]]
repo = "https://github.com/org/a" # not v1.0
rev = "v1.0" # old v1.0

[[repos.hooks]]
id = "lint"
"""
    repos = parse_prek_toml(toml_txt)
    assert len(repos) == 1
    assert repos[0].line == 2
    assert repos[0].rev_line == 3
    assert repos[0].hooks[0].line == 6


def test_cli_module_execution_and_json_errors(tmp_path: pathlib.Path, capsys: object) -> None:
    cfg = tmp_path / ".pre-commit-config.yaml"
    cfg.write_text(
        "repos:\n  - repo: https://github.com/org/repo\n    rev: v1.0.0\n    hooks:\n      - id: lint\n",
        encoding="utf-8",
    )
    # Verify `python -m prek_lint.cli` actually executes (regression test for missing __main__ guard)
    cp = subprocess.run(
        [sys.executable, "-m", "prek_lint.cli", str(cfg), "--json"],
        capture_output=True,
        text=True,
    )
    assert cp.returncode == 1
    data = json.loads(cp.stdout)
    assert len(data) == 1 and data[0]["rule_id"] == "PKL001"

    # --allow-tags downgrades PKL001 to warning (exit code 0)
    cp_warn = subprocess.run(
        [sys.executable, "-m", "prek_lint.cli", str(cfg), "--allow-tags", "--format", "annotations"],
        capture_output=True,
        text=True,
    )
    assert cp_warn.returncode == 0
    assert "::warning " in cp_warn.stdout

    # Missing file with --json emits structured JSON error on stdout
    cp_missing = subprocess.run(
        [sys.executable, "-m", "prek_lint.cli", str(tmp_path / "missing.yaml"), "--json"],
        capture_output=True,
        text=True,
    )
    assert cp_missing.returncode == 2
    err_json = json.loads(cp_missing.stdout)
    assert err_json["exitCode"] == 2
    assert "missing.yaml" in err_json["error"]

    # Markdown output format
    cp_md = subprocess.run(
        [sys.executable, "-m", "prek_lint.cli", str(cfg), "--format", "markdown"],
        capture_output=True,
        text=True,
    )
    assert cp_md.returncode == 1
    assert "PKL001" in cp_md.stdout

    # Invalid TOML emits exit code 2
    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text("[[repos]\ninvalid = ", encoding="utf-8")
    assert run_cli([str(bad_toml), "--json"]) == 2


@settings(max_examples=120, deadline=None)
@given(
    repo=st.sampled_from([
        "https://github.com/org/repo",
        "http://github.com/org/repo",
        "git://github.com/org/repo.git",
        "local",
        "meta",
    ]),
    rev=st.sampled_from([SHA40, "v1.2.3", "main", ""]),
    dep=st.text(alphabet=st.characters(whitelist_categories=("Ll", "Nd"), whitelist_characters="-_=<>.,@*"), min_size=0, max_size=24),
)
def test_hypothesis_yaml_parser_and_sarif_invariants(repo: str, rev: str, dep: str) -> None:
    lines = ["repos:", f"  - repo: {repo}"]
    if rev:
        lines.append(f"    rev: {rev}")
    lines.extend([
        "    hooks:",
        "      - id: test-hook",
    ])
    if dep:
        lines.append(f'        additional_dependencies: ["{dep}"]')
    doc = "\n".join(lines) + "\n"
    repos = parse_pre_commit_yaml(doc)
    assert len(repos) == 1
    findings = audit_config_text(doc)
    sarif = findings_to_sarif(findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(findings)
    for res in sarif["runs"][0]["results"]:
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_cli_direct_in_process_coverage(tmp_path: pathlib.Path, capsys: object) -> None:
    cfg = tmp_path / ".pre-commit-config.yaml"
    cfg.write_text(
        "repos:\n  - repo: https://github.com/org/repo\n    rev: v1.0.0\n    hooks:\n      - id: lint\n",
        encoding="utf-8",
    )
    assert run_cli([str(cfg), "--format", "markdown"]) == 1
    assert run_cli([str(cfg), "--format", "annotations", "--allow-tags"]) == 0
    assert run_cli([str(tmp_path / "nope.yaml")]) == 2
    assert run_cli([str(tmp_path / "nope.yaml"), "--json"]) == 2
    out_md = tmp_path / "out.md"
    assert run_cli([str(cfg), "--format", "markdown", "-o", str(out_md)]) == 1
    assert "PKL001" in out_md.read_text(encoding="utf-8")
