# Contributing to `guap-kit`

Thank you for contributing to `guap-kit`.

## Core Invariants

1. **Memory Safety (`#![forbid(unsafe_code)]`)**: Keep `#![forbid(unsafe_code)]` enforced on `guap-table`, `guap-export`, `guap-gui-iced`, and `guap-mcp`. Any unavoidable Win32 FFI or volume probe `unsafe` block must stay isolated inside `guap-gui-win32` (`native-host`) or `guap-volume` with an explicit `// SAFETY:` justification (`undocumented_unsafe_blocks = "deny"`).
2. **Pure-Rust Architecture**: Do not introduce Node.js, Electron, WebView2, or external runtime dependencies into `guap-kit`.
3. **Fail-Closed Safety Defaults**: Preserve `PolicyMode::ReadOnlyOnly` defaults, `-32003` precedence before `-32602`, protected evidence-root write guards, and offline CSP/formula-neutralization protections.
4. **Cross-Platform Support**: Target Windows (`x86_64`) and Linux (`x86_64`).

## Verification Before Opening a Pull Request

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny --locked check advisories bans licenses sources
```

On Linux hosts without Windows Common Controls, test `guap-gui-win32` headlessly via:

```bash
cargo test --workspace --exclude guap-gui-win32
cargo test -p guap-gui-win32 --no-default-features --lib
```

## Security Issues

Do not report security vulnerabilities through public GitHub issues. Follow [`SECURITY.md`](SECURITY.md).
