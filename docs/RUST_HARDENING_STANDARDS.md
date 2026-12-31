# GUAP Rust Hardening & Verification Standards (R7)

This document defines the mandatory Rust memory-safety, FFI isolation, supply-chain auditing, and automated verification standards across `guap-kit`, `guap`, `guap-e2e`, and all GUAP domain suites.

---

## 1. Workspace Compiler & Clippy Lints

Every GUAP workspace root `Cargo.toml` enforces `[workspace.lints.rust]` and `[workspace.lints.clippy]`, and every workspace member crate inherits them via `[lints] workspace = true`.

### Required `[workspace.lints.rust]`
- `unsafe_op_in_unsafe_fn = "deny"` — Even inside `unsafe fn`, every `unsafe` operation requires an explicit `unsafe { ... }` block with its own invariant comment.
- `unused_must_use = "deny"` — Ignoring `Result`, `Option`, or `#[must_use]` guard values is a hard compile error.
- `unexpected_cfgs = { level = "warn", check-cfg = ['cfg(kani)'] }` (in crates hosting Kani harnesses such as `guap-kit`).
- `unsafe_code = "forbid"` in all-safe workspaces (such as flagship `guap`).

### Required `[workspace.lints.clippy]`
- `undocumented_unsafe_blocks = "deny"` — Every `unsafe { ... }` block must be immediately preceded by a concrete `// SAFETY: ...` comment stating the exact upheld preconditions.
- `multiple_unsafe_ops_per_block = "deny"` — At most **one** unsafe operation per `unsafe { ... }` block (single FFI call, single pointer deref, single union field read, or single `unsafe` helper call).
- `ptr_as_ptr = "deny"` — Use `.cast::<T>()` / `.cast()` instead of `ptr as *const T` / `ptr as *mut T`.
- `borrow_as_ptr = "deny"` — Use `&raw const x` / `&raw mut x` when passing pointers to FFI APIs typed `*const T` / `*mut T` instead of implicit `&x` / `&mut x` coercions.
- `cast_possible_truncation = "warn"` (enforced as an error under CI `-D warnings`) — Use checked `try_from`, `.cast_unsigned()`, `.cast_signed()`, or bounded `.min(...)` conversions; narrow `#[allow(clippy::cast_possible_truncation)]` is reserved solely for intentional fixed-width binary fixture builders.

---

## 2. `#![forbid(unsafe_code)]` & OS-Leaf Isolation Architecture

Pure-logic crates (domain models, query engines, parsers, PE/NTFS/registry decoders, exporters, MCP servers, CLIs, Iced GUIs, and pure-Rust test suites) **must** carry `#![forbid(unsafe_code)]` at crate roots (`src/lib.rs`, `src/main.rs`, `tests/*.rs`).

Direct OS/Win32 FFI `unsafe` code is isolated strictly to dedicated OS/FFI leaf crates or OS-probe crates:
- **`guap-kit`**: `guap-table`, `guap-export`, `guap-mcp`, and `guap-gui-iced` enforce `#![forbid(unsafe_code)]`; Win32 volume probes live in `guap-volume`, and legacy Win32 desktop hosting is confined to `guap-gui-win32` (scheduled for retirement under [WIN32_UI_REMOVAL_PLAN.md](WIN32_UI_REMOVAL_PLAN.md)).
- **`guap`**: All 7 workspace crates enforce `unsafe_code = "forbid"` at the workspace level.
- **`fs2rust`**: Win32 filesystem FFI (`OsFileSystem` / `os_win32`) lives in `crates/fs2rust-os`; `fs2rust-core`, `fs2rust-search`, `fs2rust-data`, `fs2rust-report`, `fs2rust-mcp`, `fs2rust-cli`, `fs2rust-iced`, `fs2rust-win32`, and tests enforce `#![forbid(unsafe_code)]`. Raw disk/NTFS FFI remains isolated inside `fs2rust-ntfs`.
- **`sys2rust`**: Win32 process/token privilege probes (`diag.rs`) and `AlignedBufFfiExt`/`AlignedU16BufFfiExt` foreign-struct cast helpers live in `crates/sys2rust-os`; `sys2rust-core`, `sys2rust-pe`, `sys2rust-report`, `sys2rust-mcp`, `sys2rust-cli`, `sys2rust-iced`, and `sys2rust-win32` enforce `#![forbid(unsafe_code)]`. Live Win32 providers remain isolated inside `sys2rust-hw`, `sys2rust-proc`, and `sys2rust-shell`.

---

## 3. Checked Binary Parsing (`zerocopy` & Property Testing)

- **Zero-`unsafe` Wire/Header Casting (`google/zerocopy`):** Aligned buffer wrappers (`fs2rust-ntfs::AlignedBuf`, `sys2rust-core::AlignedBuf`) and binary header parsers (`sys2rust-pe::pe` `DosHeaderRaw`, `CoffHeaderRaw`, `SectionHeaderRaw` using `zerocopy::little_endian`) use `zerocopy` (`FromBytes`, `IntoBytes`, `KnownLayout`, `Immutable`) instead of pointer casts or `transmute`.
- **Property-Based Fuzzing (`proptest`):** Parser invariants (malformed, truncated, misaligned, and boundary inputs) are exercised continuously via `proptest` (`proptest_ntfs.rs`, `proptest_pe.rs`) with bounded case generation and offline cached crates.

---

## 4. Supply-Chain Security (`cargo-deny` & `cargo-vet`)

- **`cargo-deny`:** Every workspace enforces `cargo deny --locked check advisories bans licenses sources`, rejecting known RustSec advisories, unapproved licenses, wildcards, and non-crates.io sources.
- **`cargo-vet` (`guap-kit`):** `guap-kit/supply-chain/` maintains machine-verifiable supply-chain audits importing trusted audit sets from `google`, `mozilla`, and `bytecode-alliance`, with `[policy.*]` definitions for all workspace crates and CI verification via `cargo vet check --locked`.
- **Pinning & Pre-Check Policy:** All new or updated dependency pins are checked against GitHub Advisories (`gh api "advisories?ecosystem=rust&affects=<crate>"`) before locking `Cargo.lock` and populating local offline caches.

---

## 5. Deep Verification Pipelines (`.config/` & `.github/workflows/verify.yml`)

Complementing `.github/workflows/ci.yml` (which stays synchronized across consumer repositories), `.github/workflows/verify.yml` runs deep soundness and verification checks using 40-character commit-SHA-pinned Actions under `permissions: contents: read`:

1. **`cargo nextest run --profile ci --workspace --locked`** configured via `.config/nextest.toml` across `ubuntu-latest` and `windows-latest`.
2. **Miri (`-Zmiri-tree-borrows`)** on pure-Rust core/parser `--lib` targets (`cargo +nightly miri test --locked ...`).
3. **Kani Formal Verification (`#[cfg(kani)]`)** in `guap-kit` (`guap-mcp` `proof_policy_gate_forensic_lock` verifying that `ForensicCaseLock` and `UsbForensics` fail closed before schema checks).
4. **Mutation Testing (`cargo-mutants`)** in `guap-kit` configured via `.config/mutants.toml` covering `guap-table`, `guap-export`, and `guap-mcp` core logic.

---

## 6. R4 Clean-Room Boundary

Every repository continues to pass all **56** `guap-e2e --r4-check` rules across source AST, scripts, PE/ELF/Mach-O binaries, and CLI/MCP surfaces (`0` credential-access, injection, or hooking violations).
