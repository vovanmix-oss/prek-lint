# prek-lint

Zero-dependency supply-chain security and hygiene linter for **`.pre-commit-config.yaml`** and **`prek.toml`** — fulfilling [`j178/prek#2270`](https://github.com/j178/prek/issues/2270) and [`zizmorcore/zizmor#2260`](https://github.com/zizmorcore/zizmor/issues/2260) with OASIS SARIF 2.1.0 output, `.pre-commit-hooks.yaml`, and a composite GitHub Action.

## Audit Rules

- **`PKL001` Mutable Tag/Branch `rev` Pin**: Flags remote hook repositories pinned to mutable tags (`v4.6.0`, `main`, `HEAD`) instead of immutable 40/64-char commit SHAs.
- **`PKL002` Insecure Hook Repo Transport**: Rejects `http://` and unauthenticated `git://` repository URLs.
- **`PKL003` Unpinned `additional_dependencies`**: Flags extra dependencies lacking exact version pins (`pkg==1.2.3` or `pkg@1.2.3`).
- **`PKL004` Inline Shell / Interpreter RCE Hazard**: Flags `bash -c`, `sh -c`, `python -c`, `node -e`, or `curl | sh` inside `entry`.
- **`PKL005` Duplicate / Shadowed Hook IDs**: Detects duplicate unaliased hook IDs across repos.
- **`PKL006` Deprecated Hook Repositories**: Flags archived/superseded `mirrors-*` repositories with modern drop-in alternatives.

## License

MIT
