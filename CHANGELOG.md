# Changelog

All notable changes to **`guap-kit`** are documented in this file.
Releases follow GUAP Policy G10 (`YYYY.MM.DD-<h4>` Git tags; Cargo SemVer `YYYY.M.D+<h4>`).

## [Unreleased]

### Removed
- **Win32 Desktop UI Retirement (`guap-gui-win32`, `winsafe`)**: Removed `crates/guap-gui-win32` and the `winsafe` workspace dependency, consolidating GUAP desktop UI onto `guap-gui-iced` (`iced 0.14` with `tiny-skia` software rendering, `#![forbid(unsafe_code)]`). Read-only volume probes in `guap-volume` (`windows`) and NT device path guards remain intact.

### Changed
- **MSRV Alignment (`1.92`)**: Aligned declared `rust-version` and current docs from `1.89` to `1.92` to match resolved `rfd 0.18.0` (`rust-version = "1.92"`).

- **Evidence-Root Volume Probes (`guap-volume`, audit W05)**: New crate that verifies a forensic evidence root's volume is read-only on Windows (`FILE_READ_ONLY_VOLUME` plus `IOCTL_DISK_IS_WRITABLE` reporting `ERROR_WRITE_PROTECT`), with per-host `required_flags()` policy for Runbook #7. Linux returns `ProbeError::Unsupported` because Linux callers parse `/proc/mounts`; a best-effort macOS `statfs` implementation (`ro`/`noatime`/`nodev`/`noexec`/`nosuid`) is present in source, though macOS remains unsupported and untested in CI.
- **Strict Pure-Rust JSON Schema Validation (`guap-mcp::schema`)**: Added `validate_against_schema` covering `type` (string or union array), `properties`, `required`, `enum`, `minimum`/`maximum`, `minLength`/`maxLength`, `minItems`/`maxItems`, `items`, and `additionalProperties` (bool or subschema), with optional `null` tolerance vs. strict `required` `null` rejection, post-`ensure_action_schema_properties()` validation for `dry_run`/`confirm_destructive` under `additionalProperties: false`, `sort` string/array union support in `TableProvider` schemas, and strict **`-32003` (`POLICY_DENIED`) precedence before `-32602` (`INVALID_PARAMS`)** across both `ActionCommand` and `TableProvider` dispatch.
- **Vendor-Namespaced `guap/rollback` & `RollbackStore` (`guap-mcp`)**: Added `ActionCommand::supports_rollback()` and `rollback(&self, snapshot, dry_run)`, advertised `initialize.result.capabilities.experimental.guapRollback = true`, and added JSON-RPC `guap/rollback` dispatch gated by `PolicyGate` (`-32003` under `ReadOnlyOnly` / `forensic_lock`), `validate_write_paths`, and `snapshot.restorable == true` without modifying `tools/list` tool counts. Hardened `RollbackSnapshot` / `RollbackStore` (`in_memory` and atomic `with_dir` persistence with `0700` Unix directory permissions and `0600` temp/file mode).
- **Cockpit Approval & 1-Click Undo Hooks (`guap-table`, `guap-gui-win32`, `guap-gui-iced`)**: Added `SuiteWorkbenchHost::approve_mutating_card()` and `undo_executed_card()` hooks in `guap_table::shell` and wired `GuapShellAction::ApproveCard` / `UndoExecutedCard` execution into both Win32 and Iced 5-zone cockpits.
- Added `SECURITY.md`, `CHANGELOG.md`, and `.github/workflows/codeql.yml` (CodeQL scanning for Rust and GitHub Actions).
- Updated workspace `homepage` and `documentation` metadata to canonical `https://guap.ca/guap-kit/`, initially aligned MSRV to Rust `1.89` (subsequently raised to `1.92` above for `rfd 0.18.0`), and enforced `cargo-deny` (`advisories bans licenses sources`).
- Hardened `guap-export` Merkle custody with RFC 6962 `0x00`/`0x01` domain separation, `metadata_merkle_root_sha256`, `CustodyVerifyMode::StrictV2`, 64 KiB streaming dual SHA-256/SHA-512 hashing, and `<artifact>.custody.json` sidecars.

## [0.1.0] - 2026-11-28

- Initial shared pure-Rust workspace (`guap-table`, `guap-export`, `guap-gui-win32`, `guap-gui-iced`, `guap-mcp`).
- Switched `guap-gui-iced` to `tiny-skia` software rendering for zero-GPU portability.
