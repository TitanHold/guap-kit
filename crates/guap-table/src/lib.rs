#![forbid(unsafe_code)]

pub mod compare;
pub mod error;
pub mod filter;
pub mod model;
pub mod provider;
pub mod query;

pub use compare::{CellChange, DiffKind, DiffRow, DiffSummary, TableDiff, TableTextCompare};
pub use error::TableError;
pub use filter::{CompareOp, CompiledFilter, FilterExpr};
pub use model::{CellValue, ColumnDef, ColumnType, Row, SortDirection, TableData, TableQuery, TableSchema};
pub use provider::{InMemoryTableProvider, TableProvider, apply_query};
pub use query::GetNirQuery;
