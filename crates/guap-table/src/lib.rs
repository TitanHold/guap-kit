#![forbid(unsafe_code)]

pub mod compare;
pub mod error;
pub mod filter;
pub mod model;
pub mod path_guard;
pub mod provider;
pub mod query;
pub mod shell;
pub mod target;

pub use compare::{CellChange, DiffKind, DiffRow, DiffSummary, TableDiff, TableTextCompare};
pub use error::TableError;
pub use filter::{CompareOp, CompiledFilter, FilterExpr};
pub use model::{CellValue, ColumnDef, ColumnType, Row, SortDirection, TableData, TableQuery, TableSchema};
pub use path_guard::{
    PathResolutionError, has_ntfs_ads, has_reserved_windows_device_name, has_reserved_windows_device_prefix,
    is_inside_root, sanitize_export_filename_stem, try_canonicalize_or_normalize, try_is_inside_root,
};
pub use provider::{InMemoryTableProvider, TableProvider, apply_query};
pub use query::GuapQuery;
pub use shell::{
    ApprovalCardViewModel, ApprovalStatus, DomainCategoryNode, DomainToolEntry, EvidenceMountStatus, ForensicCaseLock,
    GuapShellAction, GuapShellMode, GuapShellState, HostTargetPosture, InspectorTab, PivotEntity, RollbackContract,
    SuiteWorkbenchHost, TableProvidersWorkbenchHost, TableSnapshot, TargetEnvironment, UiPolicyPosture,
    pivot_entity_filter,
};
pub use target::{GuapToolTargetMetadata, OperatingSystem, TargetContext, TargetMode, TargetProfile};
