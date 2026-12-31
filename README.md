# `guap-kit` — Shared Table, Forensic Export, Dual Win32/Iced GUI & Policy-Gated MCP Toolkit

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** GUAP and `guap-kit` are currently under active development; APIs, CLI flags, profiles, and packaging formats are subject to change and are not yet ready for production or public use. Beta builds are planned for Q1 2027.

> **Platform Support:** Windows (`x86_64`) and Linux (`x86_64`). macOS is currently not supported for the time being.

<!-- GUAP-ALPHA-START -->
## v1 Alpha Pre-Release

- **Initial v1 Alpha Release (`2026.12.20-824f`)**: [GUAP-Kit v1 Alpha (2026.12.20-824f)](https://github.com/TitanHold/guap-kit/releases/tag/2026.12.20-824f) *(Windows `x86_64` and Linux `x86_64`; macOS not currently supported)*.
<!-- GUAP-ALPHA-END -->

Part of the **GUAP** Ecosystem (`guap.ca`) • [**Ecosystem Hub: https://guap.ca**](https://guap.ca) • [**Project Wiki**](https://github.com/TitanHold/guap-kit/wiki)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust: 2024](https://img.shields.io/badge/Rust-2024%20(1.92%2B)-orange.svg)](Cargo.toml)
[![Workspace: 6 Crates](https://img.shields.io/badge/Workspace-6%20Crates-emerald.svg)](Cargo.toml)
[![Unsafe Code: Forbidden in Core Crates](https://img.shields.io/badge/%23!%5Bforbid(unsafe_code)%5D-guap--table%20%7C%20export%20%7C%20iced%20%7C%20mcp-blue.svg)](crates/guap-table/src/lib.rs)

**`guap-kit`** provides the shared pure-Rust infrastructure crates powering the GUAP `*2rust` suites (`forensics2rust`, `chrome2rust`, `mail2rust`, `mail2mail`, `android2rust`, `winctl2rust`, `net2rust`, `sys2rust`, `fs2rust`, and `robocopy2rust`). Every downstream domain suite plugs its tabular tools and mutating actions into `guap-kit` once to gain unified **`GuapQuery` filtering**, **7-format RFC-4180/XSS-safe exports**, **SHA-256/512 Merkle Chain-of-Custody manifests**, **virtualized native Win32 & cross-platform Iced GUIs**, and **policy-gated MCP JSON-RPC `2024-11-05` servers**.

---

## Comparison: Unified `guap-kit` Architecture vs. Bespoke Tooling

| Capability | `guap-kit` Foundation | Bespoke Per-Tool Code |
|---|---|---|
| **Tabular Query & Diff** | Shared `TableProvider`, streaming `GuapQuery`, & deterministic `TableTextCompare` diffing | Duplicated filter/sort parsers per binary |
| **Spreadsheets & XSS Safety** | Automatic RFC-4180 CSV quoting, CSV/TSV formula neutralization (`=`, `+`, `-`, `@`, `\t`), & CSP-strict HTML | Ad-hoc CSV formatting prone to formula injection |
| **Chain-of-Custody Integrity** | Deterministic SHA-256 + SHA-512 binary Merkle trees (`CustodyManifest`) with RFC-3161 hooks | Unhashed raw exports without tamper detection |
| **Desktop Rendering** | Zero-GPU virtual `SysListView32` (`winsafe` + `LVS_OWNERDATA`) & cross-platform `iced 0.14` `IcedDataGrid` | Separate GUI stacks per utility |
| **AI Agent Safety** | Strict `PolicyMode::ReadOnlyOnly` default (`-32003` SAFETY REFUSAL) & `confirm_destructive` schema injection | Unguarded tool calls |

---

## Workspace Architecture (6 Crates)

```text
guap-kit/
├── Cargo.toml                  # Workspace root (6 crates, resolver = "2", edition 2024, MSRV 1.92, Apache-2.0)
├── deny.toml                   # cargo-deny license & security advisory policy
├── rustfmt.toml                # Shared workspace formatting configuration
├── LICENSE / NOTICE            # Apache-2.0 license & attribution notices
└── crates/
    ├── guap-table/             # `#![forbid(unsafe_code)]` TableProvider, ColumnDef, Row, CellValue, GuapQuery, TableTextCompare
    ├── guap-export/            # `#![forbid(unsafe_code)]` 7-format exporter (CSV/TSV/JSON/JSONL/HTML/HTML-V/MD) + Merkle CustodyManifest
    ├── guap-gui-win32/         # Reusable native Win32 virtual SysListView32 host (`LVS_OWNERDATA`, DWM/UxTheme dark mode, hex pane)
    ├── guap-gui-iced/          # `#![forbid(unsafe_code)]` Reusable Iced 0.14 paginated IcedDataGrid & JSON/hex inspector
    ├── guap-mcp/               # `#![forbid(unsafe_code)]` MCP JSON-RPC 2.0 (2024-11-05) stdio registry with PolicyMode gates
    └── guap-volume/            # Read-only volume probes for Windows forensic evidence roots (Linux returns ProbeError::Unsupported; callers use `/proc/mounts`)
```

---

## Workspace Crates & Core Primitives

### 1. `guap-table` (`#![forbid(unsafe_code)]`)
- **Provider Abstraction**: `TableSchema`, `ColumnDef`, `ColumnType`, `CellValue`, `Row` (with structured `detail_json` & raw-byte inspection), and `TableProvider` (`is_read_only()`).
- **`GuapQuery` Engine**: Expression filter parser (`==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`, `~` regex, boolean `AND`/`OR`/`NOT` with nesting limits & numeric `> 2^53` precision preservation), column projection, multi-column sorting, and offset/limit pagination.
- **`TableTextCompare` & Unified Cockpit Shell (`guap_table::shell`)**: Deterministic row-keyed diff engine comparing two tables (`Added`, `Removed`, `Modified`, `Unchanged`) with duplicate-key validation, plus `GuapShellState` and `SuiteWorkbenchHost` (`approve_mutating_card()`, `undo_executed_card()`) shared by Win32 and Iced cockpits.

### 2. `guap-export` (`#![forbid(unsafe_code)]`)
- **7 Deterministic Export Formats**: `csv`, `tsv`, `json`, `jsonl`, `html` (horizontal table with strict offline CSP), `html-vertical` (record card view), and pipe-escaped `markdown`.
- **CSV / TSV Formula Injection Neutralization**: Prefixes dangerous leading triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, including after leading whitespace or UTF-8 BOM) so spreadsheet viewers never execute cells.
- **Merkle Chain-of-Custody (`CustodyManifest`)**: Computes per-leaf SHA-256 and SHA-512 hashes over every exported artifact and aggregates them into balanced `merkle_root_sha256` and `merkle_root_sha512` proofs.

### 3. `guap-gui-win32` & `guap-gui-iced`
- **`guap-gui-win32`**: Native Windows virtual list view (`LVS_OWNERDATA` + `LVN_GETDISPINFO`) capable of smooth 25,000+ row rendering over RDP and VMs without GPU acceleration, paired with a headless-testable `Win32GridState` (`default-features = false`) and 5-zone cockpit wiring (`GuapShellAction::ApproveCard`, `GuapShellAction::UndoExecutedCard`).
- **`guap-gui-iced`**: Pure-Rust cross-platform `iced 0.14` (`tiny-skia` software rendering, no `wgpu`) paginated `IcedDataGrid` supporting filter bars, sorting, detail JSON panes, hex dump viewers, and unified cockpit `Approve` / `Undo` callbacks.

### 4. `guap-mcp` (`#![forbid(unsafe_code)]`)
- **MCP Protocol `2024-11-05` + `guap/rollback`**: Full JSON-RPC 2.0 `stdio` loop (`initialize` advertising `capabilities.experimental.guapRollback = true`, `ping`, `notifications/initialized`, `tools/list`, `tools/call`, and `guap/rollback`) with strict `-32700` parse, `-32601` unknown-method, `-32602` invalid-params, and `-32003` policy errors.
- **Pure-Rust Schema Validation (`guap_mcp::schema::validate_against_schema`)**: Zero-dependency JSON Schema subset validator (`type` string/union, `properties`, `required`, `enum`, `minimum`/`maximum`, `minLength`/`maxLength`, `minItems`, `maxItems`, `items`, `additionalProperties`) with optional `null` tolerance vs. strict `required` `null` rejection, post-`ensure_action_schema_properties()` validation, `sort` string/array union support on `TableProvider`, and strict `-32003` (`POLICY_DENIED`) precedence before `-32602` (`INVALID_PARAMS`).
- **`PolicyGate` & Compensating Rollback (`RollbackSnapshot` / `RollbackStore`)**: Exposes read-only `TableProvider`s (`readOnlyHint: true`, `destructiveHint: false`) alongside `ActionCommand`s (`readOnlyHint: false`, `destructiveHint: true`, `supports_rollback()`, `rollback(&self, snapshot, dry_run)`), enforcing `ReadOnlyOnly` / `forensic_lock` / `validate_write_paths` / `restorable == true` checks and persisting atomic `RollbackStore` snapshots (`in_memory` or `with_dir` with `0700` Unix permissions) without altering `tools/list` counts.

### 5. `guap-volume`
- **Evidence-Root Volume Probes**: `probe_volume(path)` reports the volume under a forensic evidence root as a `MountVerification`. On Windows it requires `FILE_READ_ONLY_VOLUME` (`GetVolumeInformationW`) and a write-protected disk (`IOCTL_DISK_IS_WRITABLE` failing with `ERROR_WRITE_PROTECT`). On Linux `guap-volume` returns `ProbeError::Unsupported`; Linux callers verify `/proc/mounts` directly for `ro`, `noatime`, `nodev`, `noexec`, `nosuid`. A best-effort macOS `statfs(2)` helper is present in source, though macOS remains unsupported and untested in CI.
- **Per-Host Policy**: `HostPlatform::required_flags()` and `is_strict_for()` give Runbook #7 one place to decide whether triage may start. Every `unsafe` block carries a `// SAFETY:` note under `#![deny(clippy::undocumented_unsafe_blocks)]`; the probes open volumes with a zero access mask (metadata only).

---

## Consuming from `*2rust` Suites

Reference `guap-kit` crates via sibling relative workspace paths in downstream `Cargo.toml` files:

```toml
[workspace.dependencies]
guap-table = { path = "../guap-kit/crates/guap-table" }
guap-export = { path = "../guap-kit/crates/guap-export" }
guap-gui-win32 = { path = "../guap-kit/crates/guap-gui-win32" } # or default-features = false in headless crates
guap-gui-iced = { path = "../guap-kit/crates/guap-gui-iced" }
guap-mcp = { path = "../guap-kit/crates/guap-mcp" }
guap-volume = { path = "../guap-kit/crates/guap-volume" }
```

### `guap-gui-win32` Manifest & Feature Guidance

- **Native Win32 GUI binaries (`native-host` feature, enabled by default)**: `winsafe` links `COMCTL32.dll` v6 entrypoints (`TaskDialog`, `SetWindowSubclass`, `DefSubclassProc`). Downstream `*-win32` crates enabling `native-host` must embed a `Microsoft.Windows.Common-Controls` `6.0.0.0` `app.manifest` via `build.rs` so both binaries and test executables launch cleanly without `0xc0000139` (`STATUS_ENTRYPOINT_NOT_FOUND`).
- **Headless state consumers without a manifest**: Depend on `guap-gui-win32` with `default-features = false` to use `Win32GridState`, `Win32TableHostConfig`, `format_hex_dump`, and `write_utf16_into_buf` with zero `COMCTL32.dll` linkage.

---

## Building, Testing & Verification

```powershell
cargo fmt --check
cargo check --workspace --offline
cargo check -p guap-gui-win32 --no-default-features --offline
cargo test --workspace --exclude guap-gui-win32 --offline
cargo test -p guap-gui-win32 --no-default-features --lib --offline
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo deny --locked check advisories bans licenses sources
```

---

## Dual-Mode Support (`live-host` + `usb-forensics`)

See the flagship [GUAP Roadmap](https://github.com/TitanHold/guap/blob/main/ROADMAP.md) for the full ecosystem schedule:

- **Implemented (`guap-table`, `guap-export`, `guap-mcp`, `guap-volume`, `guap-gui-win32`, `guap-gui-iced`):** `TargetMode` (`live-host` | `offline-artifact` | `dual`) metadata tagging, `PolicyMode::ReadOnlyOnly` (`-32003` SAFETY REFUSAL) forensic lock under `--profile usb-forensics`, Windows host evidence-root volume verification via `guap-volume` (Linux callers use `/proc/mounts` because `guap-volume` returns `ProbeError::Unsupported` on Linux; a best-effort macOS `statfs` helper is present in source but unsupported/untested in CI), dual SHA-256 + SHA-512 Merkle `CustodyManifest` chaining, and `Profile` / `Mount` (`RO PASS` / `RW ALERT` / `UNVERIFIED`) cockpit indicators plus `evidence_root` export write guards across both `Win32CockpitWindow` and `IcedCockpitApp`.

---

## Wiki Documentation

Explore the full [`guap-kit` Project Wiki](https://github.com/TitanHold/guap-kit/wiki):
- [Architecture](https://github.com/TitanHold/guap-kit/wiki/Architecture)
- [Table Query & Diff Engine (`guap-table`)](https://github.com/TitanHold/guap-kit/wiki/Table-Query-and-Diff-Engine)
- [Exports & Merkle Custody (`guap-export`)](https://github.com/TitanHold/guap-kit/wiki/Exports-and-Merkle-Custody)
- [Dual GUI Hosts: Win32 & Iced](https://github.com/TitanHold/guap-kit/wiki/Dual-GUI-Hosts-Win32-and-Iced)
- [MCP Protocol & Policy Gates (`guap-mcp`)](https://github.com/TitanHold/guap-kit/wiki/MCP-Protocol-and-Policy-Gates)
- [Building, Testing & Downstream Integration](https://github.com/TitanHold/guap-kit/wiki/Building-Testing-and-Integration)
- [Security & Stability](https://github.com/TitanHold/guap-kit/wiki/Security-and-Stability)

## Hardening Standards & Roadmap

- [Rust Hardening & Verification Standards (`RUST_HARDENING_STANDARDS.md`)](docs/RUST_HARDENING_STANDARDS.md) — Workspace lints (`unsafe_code = "forbid"`, `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`), `zerocopy`/`proptest`, `cargo-vet`, `cargo-deny`, Kani, Miri, Nextest, and `cargo-mutants` gates.
- [Win32 UI Removal & Iced Consolidation Plan (`WIN32_UI_REMOVAL_PLAN.md`)](docs/WIN32_UI_REMOVAL_PLAN.md) — Planned retirement roadmap for the 11 Win32 UI crates and `winsafe` consolidation onto `guap-gui-iced` (`tiny-skia`).

## License

Licensed under the [**Apache License, Version 2.0**](LICENSE). See [`NOTICE`](NOTICE) for attribution.
