from __future__ import annotations

import argparse
import json
import pathlib
import sys

from .linter import audit_config_file, findings_to_sarif


def _escape_gh_annotation(msg: str) -> str:
    return msg.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _emit_error(msg: str, json_mode: bool) -> int:
    if json_mode:
        sys.stdout.write(json.dumps({"error": msg, "exitCode": 2}, indent=2) + "\n")
    else:
        sys.stderr.write(f"Error: {msg}\n")
    return 2


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="prek-lint",
        description="Supply-chain linter for .pre-commit-config.yaml and prek.toml.",
    )
    parser.add_argument("inputs", nargs="*", default=[".pre-commit-config.yaml"], help="Config file path(s)")
    parser.add_argument("--format", choices=["markdown", "json", "sarif", "annotations"], default="markdown")
    parser.add_argument("--json", action="store_true", default=False, help="Shorthand for --format json")
    parser.add_argument("--require-sha", action="store_true", default=True, help="Require 40-char commit SHAs")
    parser.add_argument("--allow-tags", action="store_true", default=False, help="Downgrade mutable tag pins to warning")
    parser.add_argument("-o", "--output", default="-", help="Output path ('-' for stdout)")
    args = parser.parse_args(argv)

    fmt = "json" if args.json else args.format
    json_mode = fmt == "json"
    req_sha = not args.allow_tags
    all_findings = []
    for p_str in args.inputs:
        p = pathlib.Path(p_str)
        if not p.exists():
            return _emit_error(f"config file not found: {p_str}", json_mode)
        try:
            all_findings.extend(audit_config_file(p, require_sha=req_sha))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return _emit_error(f"failed to audit {p_str}: {exc}", json_mode)

    if fmt == "sarif":
        out_text = json.dumps(findings_to_sarif(all_findings), indent=2) + "\n"
    elif fmt == "json":
        out_text = json.dumps([f.__dict__ for f in all_findings], indent=2) + "\n"
    elif fmt == "annotations":
        lines = []
        for f in all_findings:
            cmd = "error" if f.level == "error" else "warning"
            lines.append(f"::{cmd} file={f.file},line={f.line},title={f.rule_id}::{_escape_gh_annotation(f.message)}")
        out_text = ("\n".join(lines) + "\n") if lines else ""
    else:
        lines = [f"### prek-lint Supply-Chain Audit ({len(all_findings)} findings)"]
        for f in all_findings:
            lines.append(f"- **[{f.level.upper()}] {f.rule_id}** (`{f.file}:{f.line}`): {f.message}")
        out_text = "\n".join(lines) + "\n"

    if args.output == "-":
        sys.stdout.write(out_text)
    else:
        pathlib.Path(args.output).write_text(out_text, encoding="utf-8")

    return 1 if any(f.level == "error" for f in all_findings) else 0


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()
