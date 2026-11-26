use thiserror::Error;

#[derive(Debug, Error)]
pub enum TableError {
    #[error("invalid column: {0}")]
    InvalidColumn(String),

    #[error("column index {0} out of bounds")]
    InvalidColumnIndex(usize),

    #[error("invalid regular expression: {0}")]
    InvalidRegex(#[from] regex::Error),

    #[error("query parse error: {0}")]
    QueryParse(String),

    #[error("schema mismatch: {0}")]
    SchemaMismatch(String),

    #[error("invalid key columns: {0}")]
    InvalidKeyColumns(String),

    #[error("provider error: {0}")]
    Provider(String),
}
