# guap-kit

Shared pure-Rust foundation crates for the GUAP `*2rust` ecosystem (`resolver = "2"`, Edition 2024, MSRV 1.88, Apache-2.0).

## Workspace Crates

| Crate | Purpose |
|---|---|
| `guap-table` | Typed `ColumnDef` / `Row` / `CellValue` / `TableProvider` traits, streaming filter/sort/regex, `GetNirQuery` expression parser, and `TableTextCompare` deterministic diff engine (`#![forbid(unsafe_code)]`). |
| `guap-export` | Forensic export engine for CSV (RFC-4180 + formula neutralization), TSV, JSON, JSONL, air-gapped CSP HTML (horizontal/vertical), pipe-escaped Markdown, and SHA-256/SHA-512 Merkle chain-of-custody manifests (`#![forbid(unsafe_code)]`). |
| `guap-gui-win32` | Reusable native Win32 virtual `SysListView32` host (`winsafe` `LVS_OWNERDATA` + `LVN_GETDISPINFO`, DWM/UxTheme dark mode, live filter bar, detail/hex inspector pane) with headless-testable `Win32GridState`. |
| `guap-gui-iced` | Reusable cross-platform `iced 0.14` paginated `IcedDataGrid` and hex/JSON inspector (`#![forbid(unsafe_code)]`). |
| `guap-mcp` | Reusable MCP JSON-RPC 2.0 (`2024-11-05`) stdio registry exposing `TableProvider` and `ActionCommand` tools with `PolicyMode` read-only vs. mutating policy gates (`-32003`) (`#![forbid(unsafe_code)]`). |

## Consuming from `*2rust` Suites

Reference crates via relative workspace paths in downstream `Cargo.toml`:

```toml
guap-table = { path = "../../guap-kit/crates/guap-table" }
guap-export = { path = "../../guap-kit/crates/guap-export" }
guap-gui-win32 = { path = "../../guap-kit/crates/guap-gui-win32" }
guap-gui-iced = { path = "../../guap-kit/crates/guap-gui-iced" }
guap-mcp = { path = "../../guap-kit/crates/guap-mcp" }
```

### `guap-gui-win32` Manifest & Feature Guidance

- **Native Win32 GUI binaries (`native-host` feature, enabled by default)**: `winsafe` links `COMCTL32.dll` v6 entrypoints (`TaskDialog`, `SetWindowSubclass`, `DefSubclassProc`). Downstream `*-win32` crates enabling `native-host` must embed a `Microsoft.Windows.Common-Controls` `6.0.0.0` `app.manifest` via `cargo:rustc-link-arg=` in `build.rs` (see `chrome2rust-win32/build.rs`) so both binaries and test executables launch cleanly without `0xc0000139` (`STATUS_ENTRYPOINT_NOT_FOUND`).
- **Headless state consumers without a manifest**: Depend on `guap-gui-win32 = { path = "../../guap-kit/crates/guap-gui-win32", default-features = false }` to use `Win32GridState`, `Win32TableHostConfig`, `format_hex_dump`, and `write_utf16_into_buf` with zero `winsafe`/`COMCTL32.dll` linkage (verified via `cargo test -p guap-gui-win32 --no-default-features`).

## Verification

```powershell
cargo fmt --check
cargo check --workspace
cargo check -p guap-gui-win32 --no-default-features
cargo test --workspace
cargo test -p guap-gui-win32 --no-default-features
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p guap-gui-win32 --no-default-features --all-targets -- -D warnings
cargo +stable-x86_64-pc-windows-msvc check --workspace
```
