# prek-lint

Zero-dependency supply-chain security and hygiene linter for **`.pre-commit-config.yaml`** and **`prek.toml`** — fulfilling [`j178/prek#2270`](https://github.com/j178/prek/issues/2270) and [`zizmorcore/zizmor#2260`](https://github.com/zizmorcore/zizmor/issues/2260) with OASIS SARIF 2.1.0 output, `.pre-commit-hooks.yaml`, and a composite GitHub Action.

## Audit Rules

- **`PKL001` Mutable Tag/Branch `rev` Pin**: Flags remote hook repositories pinned to mutable tags (`v4.6.0`, `main`, `HEAD`) or missing `rev` instead of immutable 40/64-char commit SHAs.
- **`PKL002` Insecure Hook Repo Transport**: Rejects `http://` and unauthenticated `git://` repository URLs.
- **`PKL003` Unpinned `additional_dependencies`**: Flags extra dependencies lacking exact version pins (`pkg==1.2.3` or `pkg@1.2.3`) or using wildcards (`pkg==2.*`).
- **`PKL004` Inline Shell / Interpreter RCE Hazard**: Flags `bash -c`, `sh -c`, `python -c`, `node -e`, `perl -e`, `ruby -e`, `pwsh -c`, `powershell -c`, or `curl`/`wget` piped to a command inside `entry`.
- **`PKL005` Duplicate / Shadowed Hook IDs**: Detects duplicate unaliased hook IDs declared within the same repository.
- **`PKL006` Deprecated Hook Repositories**: Flags archived/superseded `mirrors-*` repositories with modern drop-in alternatives.

## CLI Usage

```bash
prek-lint .pre-commit-config.yaml --json
prek-lint prek.toml --format sarif -o results.sarif
prek-lint .pre-commit-config.yaml --allow-tags --format annotations
```

Exit codes: `0` (no error-level findings), `1` (one or more error-level findings), `2` (missing file, unreadable input, or invalid TOML). When `--json` is passed, errors are emitted as structured JSON on stdout.

## License

MIT
