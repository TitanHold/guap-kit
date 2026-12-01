#![forbid(unsafe_code)]

pub mod cockpit;
pub mod grid;
pub mod suite;

pub use cockpit::{
    AI_META_TOOLS, CockpitMessage, CockpitPalette, FLAGSHIP_RUNBOOKS, IcedCockpitApp, RunbookCardSpec, run_iced_cockpit,
};
pub use grid::{DataGridMessage, IcedDataGrid, format_hex_dump};
pub use suite::{IcedSuiteConfig, run_iced_suite};
