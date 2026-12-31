# Win32 UI Removal & Iced (`tiny-skia`) Consolidation Plan (R5)

**Status:** Completed (`guap-gui-win32` and `winsafe` removed from `guap-kit`; downstream `guap-win32` and 9 `*-win32` crates retired in favor of unified `guap-gui-iced` with `tiny-skia` software rasterization).

---

## 1. Executive Summary & Architectural Goal

The GUAP workspace currently maintains **two parallel desktop UI stacks** across `guap-kit`, `guap`, and the 9 GUAP Win32/cross-platform domain suites:
1. A Windows-only native Win32 (`winsafe` + `ComCtl v6` + `SysListView32` + raw Win32 `HWND` message-loop) stack (`11` crates: `guap-gui-win32`, `guap-win32`, and `9` `*-win32` suite crates).
2. A cross-platform **Iced 0.14** stack built on `guap-gui-iced` with CPU software rasterization (`tiny-skia` fallback, zero mandatory GPU driver dependency), `guap-iced`, and `9` `*-iced` suite crates.

Maintaining `winsafe` + raw `HWND`/`LPARAM`/subclass `unsafe` FFI code alongside `guap-gui-iced` duplicates UI state management, increases Windows-only `unsafe` surface area (the single largest concentration of non-OS-probe `unsafe` blocks outside kernel/volume/NTFS leaves), splits packaging/MSI/Winget/Scoop/CI matrices, and requires maintaining dual GUI harnesses in `guap-ai` and `guap-e2e`.

**Objective:** Retire all `11` Win32 UI crates and remove the `winsafe` dependency from the entire ecosystem in a single coordinated `.guap-kit-rev` atomic wave, promoting `iced` (`tiny-skia` CPU renderer + `guap-gui-iced`) as the sole desktop GUI across Windows, Linux, and macOS (where supported).

---

## 2. Exact Win32 Crate & Dependency Inventory (`11` Crates)

| Repository | Crate to Remove | Workspace `Cargo.toml` / `Cargo.lock` Cleanup | Replacement / Retained GUI Crate |
| :--- | :--- | :--- | :--- |
| `guap-kit` | `crates/guap-gui-win32` | Remove `crates/guap-gui-win32` member and `winsafe` workspace dependency | `crates/guap-gui-iced` (`#![forbid(unsafe_code)]`) |
| `guap` | `crates/guap-win32` | Remove `crates/guap-win32` member and any `winsafe` / `guap-gui-win32` refs | `crates/guap-iced` |
| `android2rust` | `crates/android2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/android2rust-iced` |
| `chrome2rust` | `crates/chrome2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/chrome2rust-iced` |
| `forensics2rust` | `crates/forensics2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/forensics2rust-iced` |
| `fs2rust` | `crates/fs2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/fs2rust-iced` |
| `mail2rust` | `crates/mail2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/mail2rust-iced` |
| `net2rust` | `crates/net2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/net2rust-iced` |
| `robocopy2rust` | `crates/robocopy2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/robocopy2rust-iced` |
| `sys2rust` | `crates/sys2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/sys2rust-iced` |
| `winctl2rust` | `crates/winctl2rust-win32` | Remove member + `guap-gui-win32` / `winsafe` dep | `crates/winctl2rust-iced` |

*(Note: `mail2mail` is headless CLI + MCP only and does not contain a `*-win32` crate, though `guap.ca/mail2mail/index.html` must still be audited for shared footer/ecosystem Win32 copy.)*

### `winsafe` & Supply-Chain Removal
- Remove `winsafe` from `audit-root/guap-kit/Cargo.toml`, `audit-root/guap-kit/Cargo.lock`, and any suite `Cargo.toml` / `Cargo.lock` where present.
- Regenerate `audit-root/guap-kit/supply-chain/config.toml` and `imports.lock` via `cargo vet regenerate exemptions` after `winsafe` (and Windows ComCtl manifest build-script transitive crates only used by `*-win32`) leave the dependency graph.
- Remove `guap-gui-win32` `[policy.guap-gui-win32]` from `guap-kit/supply-chain/config.toml` and remove any Win32 exception clauses in `guap-kit/deny.toml` or `guap-kit/docs/RUST_HARDENING_STANDARDS.md`.

---

## 3. `iced` (`tiny-skia`) Parity & Headless/RDP Gate Checklist

Before removing `guap-gui-win32` or any `*-win32` crate, `guap-gui-iced` and all `10` Iced binaries (`guap-iced` + `9` suite `*-iced` binaries) must pass every parity requirement below:

1. **Zero-GPU Software Rasterization (RDP / Windows Sandbox / Headless CI)**:
   - Force or verify fallback to `iced` `tiny-skia` software backend (`ICED_BACKEND=tiny-skia` / `wgpu` fallback) inside Windows Server RDP sessions and Windows Sandbox (`wsb.exe`) without hardware Vulkan/DX12 adapters.
2. **Dark/Light Theme & High-DPI Parity**:
   - Port high-contrast table striping, column sort indicators, monospace hex/JSON detail inspector, and clipboard copy (`arboard`) parity.
3. **100% Tool & Sub-Tab Coverage**:
   - Verify offline fixture parity across all suite tool tables (`sys2rust`: 48 tools, `net2rust`, `forensics2rust`, `winctl2rust`, `fs2rust`, `chrome2rust`, `mail2rust`, `android2rust`, `robocopy2rust`, and `guap` Approval Cards / Runbooks / Job Profiles).
4. **Forensic Read-Only & Custody Locks**:
   - Verify `ForensicCaseLock` and `UsbForensics` `--profile usb-forensics` mutating button disablement / `-32003` policy banners in `guap-gui-iced` match `guap-gui-win32` (`GuapShellState`).
5. **File Dialogs & Native DPI**:
   - Validate `rfd` export dialogs (`CSV`, `TSV`, `JSON`, `HTML`, `Markdown`, `SQLite`, `Parquet`, plus Merkle custody manifests) without blocking the UI thread.
6. **Memory Safety (`#![forbid(unsafe_code)]`)**:
   - Retain `#![forbid(unsafe_code)]` at crate roots (`src/lib.rs`, `src/main.rs`, `tests/*.rs`) in `guap-gui-iced`, `guap-iced`, and all `9` `*-iced` crates.

---

## 4. Exact Cross-Repository Migration Matrix

### A. CLI Launchers (`*-cli/src/main.rs`)
CLI crates currently referencing `win32` or `iced` launchers (`android2rust-cli`, `chrome2rust-cli`, `guap-cli`, `mail2rust-cli`, `robocopy2rust-cli`, `sys2rust-cli`, plus checking `forensics2rust-cli`, `fs2rust-cli`, `net2rust-cli`, `winctl2rust-cli`):
- Remove any `--win32` / `gui-win32` subcommand or fallback binary lookup (`*-win32.exe`).
- Make `*-iced` (and `--iced` compatibility alias if scripts pass it) the default desktop UI launcher in `*-cli`.
- Update `guap/crates/guap-cli/src/bundle.rs` so portable bundles copy `guap-iced` (and suite `*-iced` binaries where bundled) instead of `guap-win32`.

### B. Workspace `metadata.json` Manifests (`10` Files)
Update `"binaries"`, `"description"`, and `"majorCapabilities"` to drop `*-win32` / `WinSafe` references across:
- `audit-root/guap/metadata.json`
- `audit-root/android2rust/metadata.json`
- `audit-root/chrome2rust/metadata.json`
- `audit-root/forensics2rust/metadata.json`
- `audit-root/fs2rust/metadata.json`
- `audit-root/mail2rust/metadata.json`
- `audit-root/net2rust/metadata.json`
- `audit-root/robocopy2rust/metadata.json`
- `audit-root/sys2rust/metadata.json`
- `audit-root/winctl2rust/metadata.json`

### C. `.guap-kit-rev` Atomic Parity Lockstep (`Tartarus` + `11` Consumer Repos)
Removal of `crates/guap-gui-win32` from `guap-kit` is a breaking workspace manifest change for all consumers pinning `../guap-kit` via `.guap-kit-rev`:
1. Land `guap-kit` PR removing `crates/guap-gui-win32` and `winsafe` -> capture new `guap-kit` commit SHA (`<NEW_KIT_SHA>`).
2. Update `.guap-kit-rev` atomically across all `11` consumer repositories (`guap`, `guap-e2e`, `android2rust`, `chrome2rust`, `forensics2rust`, `fs2rust`, `mail2rust`, `net2rust`, `robocopy2rust`, `sys2rust`, `winctl2rust`) together with removing their `*-win32` crates.
3. Update `DEFAULT_GUAP_KIT_REV` in `guap-ai/antigravity/bridge/scripts/sync-workflows.ts` and `Tartarus` bootstrap scripts to `<NEW_KIT_SHA>` before re-running workflow sync.

### D. `guap-e2e` (`e2e-r4` & `e2e-tiers`)
- `audit-root/guap-e2e/crates/e2e-r4/src/surface_fs/mod.rs`:
  - Remove `"crates/chrome2rust-win32/src/main.rs"`, `"crates/chrome2rust-win32/src/win32_app.rs"`, and `"crates/chrome2rust-win32/src/win32_state.rs"` from `CHROME2RUST_BASELINE_FILES` (once `chrome2rust-win32` is deleted).
- `audit-root/guap-e2e/crates/e2e-r4/src/surface_bin/mod.rs` & `pe_inspect.rs`:
  - Audit binary discovery and manifest parity tests so `--r4-check` no longer expects `*-win32.exe` artifacts.
- `audit-root/guap-e2e/crates/e2e-tiers`:
  - Update `catalog/` GUI smoke checks (if referencing `*-win32`) to target `*-iced` binaries under software rasterization.

### E. `guap-ai` Tooling, Matrix & Release Gate
- `guap-ai/antigravity/bridge/scripts/sync-workflows.ts`:
  - Update `DEFAULT_GUAP_KIT_REV` to `<NEW_KIT_SHA>`.
  - Remove `*-win32` binary names from `windowsBins` / release artifact matrices across all suites and `guap`.
- `guap-ai/antigravity/config/sandbox-gui-matrix.json`:
  - Remove `win32` GUI launch entries; validate every suite via its `*-iced` target with `ICED_BACKEND=tiny-skia`.
- `guap-ai/antigravity/scripts/sandbox-release-gate.ps1`:
  - Remove `*-win32.exe` build, smoke-launch, and checksum assertions; retain `*-iced` smoke verification inside Windows Sandbox (`wsb.exe`).
- `guap-ai/antigravity/bridge/src/factory.ts` & `guap-ai/antigravity/bridge/scripts/factory.ts`:
  - Remove Win32 crate scaffolding/gate references and update repo audit expectations to Iced-only UI.

### F. Packaging & Distribution (`guap/packaging/`)
- `audit-root/guap/packaging/msi/guap.wxs`:
  - Remove `<Component Id="GuapWin32Exe" ...>` (`guap-win32.exe`).
  - Retarget `<Shortcut Id="ApplicationStartMenuShortcut" ...>` from `Name="GUAP Console (Win32)"` / `[INSTALLFOLDER]guap-win32.exe` to `Name="GUAP Console"` / `[INSTALLFOLDER]guap-iced.exe`.
- `audit-root/guap/packaging/msi/build-msi.ps1` & `audit-root/guap/packaging/build-portable.ps1`:
  - Verify portable/MSI artifact checks assert `guap.exe`, `guap-mcp.exe`, and `guap-iced.exe` only.
- `audit-root/guap/packaging/scoop/guap.json`:
  - Remove `guap-win32.exe` from `"bin"` / `"shortcuts"`; point desktop shortcut to `guap-iced.exe`.
- `audit-root/guap/packaging/winget/manifests/t/TitanHold/guap/0.1.0/*`:
  - Update installer manifest metadata/descriptions to remove Win32 binary claims.
- `audit-root/guap/packaging/deb/build-deb.sh` & `audit-root/guap/packaging/homebrew/guap.rb`:
  - Remove Win32 wording/conditional exclusions; ensure `guap-iced` is packaged and symlinked cleanly.

### G. `guap.ca` Static Hub & Documentation (`11` Wikis)
- Update `audit-root/guap.ca/index.html`, `audit-root/guap.ca/README.md`, and all `11` subpages (`guap`, `sys2rust`, `net2rust`, `forensics2rust`, `winctl2rust`, `fs2rust`, `chrome2rust`, `mail2rust`, `mail2mail`, `android2rust`, `robocopy2rust`) to remove `*-win32` / `WinSafe` binary badges and showcase `Iced 0.14` (`tiny-skia` CPU software rasterizer) as the unified cross-platform UI.
- Update all `11` `.wiki` repositories (`guap-kit.wiki`, `guap.wiki`, `android2rust.wiki`, `chrome2rust.wiki`, `forensics2rust.wiki`, `fs2rust.wiki`, `mail2rust.wiki`, `net2rust.wiki`, `robocopy2rust.wiki`, `sys2rust.wiki`, `winctl2rust.wiki`), including replacing `guap-kit.wiki/Dual-GUI-Hosts-Win32-and-Iced.md` (redirect/update to Iced-only architecture) and updating `Architecture.md`, `Building-Testing-and-CI-CD.md`, and `Security-and-Stability.md`.

---

## 5. Sequenced Execution Waves & Rollback Strategy

1. **Wave 0 — Iced `tiny-skia` RDP & Sandbox Parity Sign-Off**: Run `sandbox-release-gate.ps1` with `ICED_BACKEND=tiny-skia` across all `10` Iced GUIs inside `wsb.exe` and Linux Xvfb/headless tests; confirm zero missing tool tables or export regressions.
2. **Wave 1 — `guap-kit` Win32 Removal**: Delete `crates/guap-gui-win32`, drop `winsafe` from `Cargo.toml`/`Cargo.lock`, update `supply-chain/`, run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo deny --locked check`, and `cargo vet check --locked`. Tag/push `guap-kit` -> `<NEW_KIT_SHA>`.
3. **Wave 2 — `guap-e2e` & `guap-ai` Tooling Update**: Update `.guap-kit-rev`, `e2e-r4` (`CHROME2RUST_BASELINE_FILES` + `surface_bin`), `sync-workflows.ts`, `sandbox-gui-matrix.json`, `sandbox-release-gate.ps1`, and `factory.ts`.
4. **Wave 3 — Flagship `guap` & `9` Domain Suites**: Atomically update `.guap-kit-rev` to `<NEW_KIT_SHA>`, delete the remaining `10` Win32 crates, update `*-cli`, `metadata.json`, and `guap/packaging/*`, sync workflows, and validate with `cargo test --workspace`, `cargo deny --locked`, and `guap-e2e --all --r4-check`.
5. **Wave 4 — `guap.ca` & `11` Wikis**: Update `guap.ca` and all `11` `.wiki` repos; validate `guap.ca` production build and wiki link integrity.

**Rollback Strategy:** Because Wave 0 verifies Iced parity *before* any deletion and Wave 1 pins `<NEW_KIT_SHA>` behind `.guap-kit-rev`, any downstream regression before Wave 3 release tagging can revert cleanly by keeping `.guap-kit-rev` on the prior SHA (`c68afdad...`) or reverting the single Win32-removal PR per repository.
