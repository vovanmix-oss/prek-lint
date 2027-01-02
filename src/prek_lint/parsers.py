from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field


@dataclass
class HookSpec:
    id: str
    line: int
    alias: str | None = None
    language: str | None = None
    entry: str | None = None
    additional_dependencies: list[str] = field(default_factory=list)


@dataclass
class RepoSpec:
    repo: str
    line: int
    rev: str | None = None
    rev_line: int | None = None
    hooks: list[HookSpec] = field(default_factory=list)


def _strip_quotes(val: str) -> str:
    s = val.strip()
    if s and s[0] == '"':
        out: list[str] = []
        i = 1
        while i < len(s):
            ch = s[i]
            if ch == "\\" and i + 1 < len(s):
                out.append(s[i + 1])
                i += 2
                continue
            if ch == '"':
                return "".join(out)
            out.append(ch)
            i += 1
        return s[1:]
    if s and s[0] == "'":
        i = 1
        out_sq: list[str] = []
        while i < len(s):
            ch = s[i]
            if ch == "'" and i + 1 < len(s) and s[i + 1] == "'":
                out_sq.append("'")
                i += 2
                continue
            if ch == "'":
                return "".join(out_sq)
            out_sq.append(ch)
            i += 1
        return s[1:]
    m_comment = re.search(r"[ \t]#", s)
    if m_comment:
        s = s[: m_comment.start()].strip()
    return s.strip("'\"")


def _split_respecting_quotes(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    while i < len(inner):
        ch = inner[i]
        if quote is not None:
            if quote == '"' and ch == "\\" and i + 1 < len(inner):
                buf.append(ch)
                buf.append(inner[i + 1])
                i += 2
                continue
            if ch == quote:
                if quote == "'" and i + 1 < len(inner) and inner[i + 1] == "'":
                    buf.append("''")
                    i += 2
                    continue
                quote = None
            buf.append(ch)
        else:
            if ch in ('"', "'"):
                quote = ch
                buf.append(ch)
            elif ch == ",":
                parts.append("".join(buf))
                buf = []
            else:
                buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf))
    return parts


def _parse_inline_list(val: str) -> list[str]:
    s = val.strip()
    if not (s.startswith("[") and s.endswith("]")):
        return []
    inner = s[1:-1].strip()
    if not inner:
        return []
    result: list[str] = []
    for part in _split_respecting_quotes(inner):
        cleaned = _strip_quotes(part)
        if cleaned:
            result.append(cleaned)
    return result


def parse_pre_commit_yaml(text: str) -> list[RepoSpec]:
    """Zero-dependency line-accurate parser for `.pre-commit-config.yaml`."""
    repos: list[RepoSpec] = []
    cur_repo: RepoSpec | None = None
    cur_hook: HookSpec | None = None
    repo_prop_indent: int | None = None
    in_add_deps = False
    add_deps_indent = 0

    for idx, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))

        if in_add_deps:
            if indent > add_deps_indent and stripped.startswith("- "):
                if cur_hook is not None:
                    cur_hook.additional_dependencies.append(_strip_quotes(stripped[2:]))
                continue
            in_add_deps = False

        # Match `- repo: ...`
        m_repo = re.match(r"^-\s*repo:\s*(.+)$", stripped)
        if m_repo:
            cur_repo = RepoSpec(repo=_strip_quotes(m_repo.group(1)), line=idx)
            repos.append(cur_repo)
            cur_hook = None
            repo_prop_indent = indent + 2
            continue

        if cur_repo is None:
            continue

        # Handle `rev:` at repo level even if `hooks:` appeared earlier in the repo mapping
        m_rev = re.match(r"^rev:\s*(.+)$", stripped)
        if m_rev and (cur_hook is None or (repo_prop_indent is not None and indent <= repo_prop_indent)):
            cur_repo.rev = _strip_quotes(m_rev.group(1))
            cur_repo.rev_line = idx
            cur_hook = None
            continue

        m_hook = re.match(r"^-\s*id:\s*(.+)$", stripped)
        if m_hook:
            cur_hook = HookSpec(id=_strip_quotes(m_hook.group(1)), line=idx)
            cur_repo.hooks.append(cur_hook)
            continue

        if cur_hook is not None:
            m_kv = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*):\s*(.*)$", stripped)
            if m_kv:
                key, rest = m_kv.group(1), m_kv.group(2).strip()
                if key == "alias":
                    cur_hook.alias = _strip_quotes(rest)
                elif key == "language":
                    cur_hook.language = _strip_quotes(rest)
                elif key == "entry":
                    cur_hook.entry = _strip_quotes(rest)
                elif key == "additional_dependencies":
                    if rest.startswith("["):
                        cur_hook.additional_dependencies.extend(_parse_inline_list(rest))
                    elif not rest:
                        in_add_deps = True
                        add_deps_indent = indent
    return repos


def _find_key_line_after(lines: list[str], start_line: int, key: str, value: str) -> int:
    key_re = re.compile(rf"^\s*{re.escape(key)}\s*=\s*(.+)$")
    for idx in range(max(1, start_line), len(lines) + 1):
        m = key_re.match(lines[idx - 1])
        if m and _strip_quotes(m.group(1)) == value:
            return idx
    for idx, line in enumerate(lines, 1):
        m = key_re.match(line)
        if m and _strip_quotes(m.group(1)) == value:
            return idx
    return max(1, start_line)


def parse_prek_toml(text: str) -> list[RepoSpec]:
    """Parses `prek.toml` (`[[repos]]` and `[[repos.hooks]]`) via Python stdlib `tomllib` (or minimal 3.10 fallback)."""
    if sys.version_info >= (3, 11):
        import tomllib

        data: dict[str, object] = tomllib.loads(text)
    else:
        data = _minimal_toml_repos(text)

    lines = text.splitlines()
    cursor = 1
    out: list[RepoSpec] = []
    repos_raw = data.get("repos", [])
    if not isinstance(repos_raw, list):
        return out
    for r in repos_raw:
        if not isinstance(r, dict):
            continue
        repo_url = str(r.get("repo", ""))
        repo_line = _find_key_line_after(lines, cursor, "repo", repo_url) if repo_url else cursor
        cursor = repo_line + 1
        rev = str(r["rev"]) if "rev" in r and r["rev"] is not None else None
        rev_line = _find_key_line_after(lines, repo_line, "rev", rev) if rev else None
        if rev_line is not None:
            cursor = max(cursor, rev_line + 1)
        rspec = RepoSpec(
            repo=repo_url,
            line=repo_line,
            rev=rev,
            rev_line=rev_line,
        )
        hooks_raw = r.get("hooks", [])
        if not isinstance(hooks_raw, list):
            hooks_raw = []
        for h in hooks_raw:
            if not isinstance(h, dict) or "id" not in h:
                continue
            hid = str(h["id"])
            hook_line = _find_key_line_after(lines, cursor, "id", hid)
            cursor = max(cursor, hook_line + 1)
            deps_raw = h.get("additional_dependencies", [])
            deps = [str(x) for x in deps_raw] if isinstance(deps_raw, list) else []
            rspec.hooks.append(
                HookSpec(
                    id=hid,
                    line=hook_line,
                    alias=str(h["alias"]) if h.get("alias") else None,
                    language=str(h["language"]) if h.get("language") else None,
                    entry=str(h["entry"]) if h.get("entry") else None,
                    additional_dependencies=deps,
                )
            )
        out.append(rspec)
    return out


def _minimal_toml_repos(text: str) -> dict[str, object]:
    repos: list[dict[str, object]] = []
    cur_repo: dict[str, object] | None = None
    cur_hook: dict[str, object] | None = None
    pending_list_key: str | None = None
    pending_list_buf: list[str] = []

    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if pending_list_key is not None:
            pending_list_buf.append(s)
            if "]" in s:
                joined = " ".join(pending_list_buf)
                target = cur_hook if cur_hook is not None else cur_repo
                if target is not None:
                    target[pending_list_key] = _parse_inline_list(joined)
                pending_list_key = None
                pending_list_buf = []
            continue
        if s.startswith("["):
            if s == "[[repos]]":
                cur_repo = {"hooks": []}
                repos.append(cur_repo)
                cur_hook = None
            elif s == "[[repos.hooks]]" and cur_repo is not None:
                cur_hook = {}
                cur_repo["hooks"].append(cur_hook)  # type: ignore[attr-defined]
            elif (s.startswith("[[") and s.endswith("]]")) or (s.startswith("[") and not s.startswith("[[") and s.endswith("]")):
                cur_hook = None
            else:
                raise ValueError(f"Invalid TOML section header: {s!r}")
        elif "=" in s:
            k, v = [p.strip() for p in s.split("=", 1)]
            if not k or not v:
                raise ValueError(f"Invalid TOML assignment: {s!r}")
            target = cur_hook if cur_hook is not None else cur_repo
            if target is not None:
                if v.startswith("["):
                    if v.endswith("]"):
                        target[k] = _parse_inline_list(v)
                    else:
                        pending_list_key = k
                        pending_list_buf = [v]
                else:
                    target[k] = _strip_quotes(v)
        else:
            raise ValueError(f"Invalid TOML syntax: {s!r}")
    if pending_list_key is not None:
        raise ValueError(f"Unclosed TOML array for key {pending_list_key!r}")
    return {"repos": repos}
