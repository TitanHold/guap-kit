#![deny(clippy::undocumented_unsafe_blocks)]

//! Reusable Win32 virtual `SysListView32` table host and headless grid state.
//!
//! # Features & Common-Controls v6 Manifest Requirement
//! - `native-host` (enabled by default): compiles the `winsafe` Win32 UI host
//!   (`run_win32_suite`, `host`, `dialogs`, `theme`) on non-test Windows targets.
//!   Because `winsafe` links `COMCTL32.dll` v6 entrypoints (`TaskDialog`,
//!   `SetWindowSubclass`, `DefSubclassProc`), downstream `*-win32` crates that
//!   enable `native-host` MUST embed a `Microsoft.Windows.Common-Controls` v6
//!   `app.manifest` via `cargo:rustc-link-arg=` (per `chrome2rust-win32/build.rs`)
//!   so both application binaries and test executables launch without
//!   `0xc0000139` (`STATUS_ENTRYPOINT_NOT_FOUND`).
//! - `default-features = false`: exposes `Win32GridState`,
//!   `Win32TableHostConfig`, `format_hex_dump`, and `write_utf16_into_buf` with
//!   zero `winsafe`/`COMCTL32.dll` linkage so headless consumers and
//!   unmanifested test suites can run cleanly (`cargo test -p guap-gui-win32 --no-default-features`).

pub mod cockpit;
pub mod state;

#[cfg(all(windows, feature = "native-host", not(test)))]
mod dialogs;
#[cfg(all(windows, feature = "native-host", not(test)))]
mod host;
#[cfg(all(windows, feature = "native-host", not(test)))]
mod theme;

pub use cockpit::{DiffTint, PivotMenuItem, Win32CockpitWindow, Win32ShellState, run_win32_cockpit};
pub use state::{
    BoundActionArgs, USB_FORENSICS_EXPORT_REFUSAL, Win32GridState, Win32TableHostConfig, format_hex_dump,
    validate_export_target, write_utf16_into_buf,
};

#[cfg(all(windows, feature = "native-host", not(test)))]
pub use host::run_win32_suite;

#[cfg(not(all(windows, feature = "native-host", not(test))))]
pub fn run_win32_suite(
    _config: Win32TableHostConfig,
    _providers: Vec<std::sync::Arc<dyn guap_table::TableProvider>>,
    _actions: Vec<std::sync::Arc<dyn guap_mcp::ActionCommand>>,
) -> anyhow::Result<()> {
    anyhow::bail!("guap-gui-win32 native host requires Windows, feature \"native-host\", and non-test build")
}
