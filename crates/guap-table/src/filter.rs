use std::cmp::Ordering;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::TableError;
use crate::model::{CellValue, Row, TableSchema, compare_semantic};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CompareOp {
    Eq,
    Ne,
    Gt,
    Gte,
    Lt,
    Lte,
    StartsWith,
    EndsWith,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FilterExpr {
    Contains {
        column: Option<String>,
        pattern: String,
        case_sensitive: bool,
    },
    Regex {
        column: Option<String>,
        pattern: String,
    },
    Compare {
        column: String,
        op: CompareOp,
        value: CellValue,
    },
    IsNull {
        column: String,
    },
    IsNotNull {
        column: String,
    },
    And(Vec<FilterExpr>),
    Or(Vec<FilterExpr>),
    Not(Box<FilterExpr>),
}

#[derive(Debug, Clone)]
pub enum CompiledFilter {
    Contains {
        column_idx: Option<usize>,
        filterable_indices: Vec<usize>,
        pattern: String,
        pattern_lower: String,
        case_sensitive: bool,
    },
    Regex {
        column_idx: Option<usize>,
        filterable_indices: Vec<usize>,
        regex: Regex,
    },
    Compare {
        column_idx: usize,
        op: CompareOp,
        value: CellValue,
    },
    IsNull {
        column_idx: usize,
    },
    IsNotNull {
        column_idx: usize,
    },
    And(Vec<CompiledFilter>),
    Or(Vec<CompiledFilter>),
    Not(Box<CompiledFilter>),
}

impl CompiledFilter {
    pub fn compile(schema: &TableSchema, expr: &FilterExpr) -> Result<Self, TableError> {
        let filterable_indices: Vec<usize> = schema
            .columns
            .iter()
            .enumerate()
            .filter_map(|(idx, col)| col.filterable.then_some(idx))
            .collect();

        match expr {
            FilterExpr::Contains {
                column,
                pattern,
                case_sensitive,
            } => {
                let column_idx = resolve_optional_col(schema, column.as_deref())?;
                Ok(Self::Contains {
                    column_idx,
                    filterable_indices,
                    pattern: pattern.clone(),
                    pattern_lower: pattern.to_lowercase(),
                    case_sensitive: *case_sensitive,
                })
            }
            FilterExpr::Regex { column, pattern } => {
                let column_idx = resolve_optional_col(schema, column.as_deref())?;
                let regex = Regex::new(pattern)?;
                Ok(Self::Regex {
                    column_idx,
                    filterable_indices,
                    regex,
                })
            }
            FilterExpr::Compare { column, op, value } => {
                let column_idx = schema
                    .column_index(column)
                    .ok_or_else(|| TableError::InvalidColumn(column.clone()))?;
                Ok(Self::Compare {
                    column_idx,
                    op: *op,
                    value: value.clone(),
                })
            }
            FilterExpr::IsNull { column } => {
                let column_idx = schema
                    .column_index(column)
                    .ok_or_else(|| TableError::InvalidColumn(column.clone()))?;
                Ok(Self::IsNull { column_idx })
            }
            FilterExpr::IsNotNull { column } => {
                let column_idx = schema
                    .column_index(column)
                    .ok_or_else(|| TableError::InvalidColumn(column.clone()))?;
                Ok(Self::IsNotNull { column_idx })
            }
            FilterExpr::And(items) => {
                let mut compiled = Vec::with_capacity(items.len());
                for item in items {
                    compiled.push(Self::compile(schema, item)?);
                }
                Ok(Self::And(compiled))
            }
            FilterExpr::Or(items) => {
                let mut compiled = Vec::with_capacity(items.len());
                for item in items {
                    compiled.push(Self::compile(schema, item)?);
                }
                Ok(Self::Or(compiled))
            }
            FilterExpr::Not(inner) => Ok(Self::Not(Box::new(Self::compile(schema, inner)?))),
        }
    }

    pub fn matches(&self, row: &Row) -> bool {
        match self {
            Self::Contains {
                column_idx,
                filterable_indices,
                pattern,
                pattern_lower,
                case_sensitive,
            } => {
                let match_cell = |cell: &CellValue| -> bool {
                    if cell.is_null() {
                        return pattern.is_empty();
                    }
                    let text = cell.to_string();
                    if *case_sensitive {
                        text.contains(pattern.as_str())
                    } else {
                        text.to_lowercase().contains(pattern_lower.as_str())
                    }
                };

                if let Some(idx) = column_idx {
                    row.cells.get(*idx).is_some_and(match_cell)
                } else {
                    filterable_indices
                        .iter()
                        .any(|&idx| row.cells.get(idx).is_some_and(match_cell))
                }
            }
            Self::Regex {
                column_idx,
                filterable_indices,
                regex,
            } => {
                let match_cell = |cell: &CellValue| -> bool {
                    if cell.is_null() {
                        return false;
                    }
                    regex.is_match(&cell.to_string())
                };

                if let Some(idx) = column_idx {
                    row.cells.get(*idx).is_some_and(match_cell)
                } else {
                    filterable_indices
                        .iter()
                        .any(|&idx| row.cells.get(idx).is_some_and(match_cell))
                }
            }
            Self::Compare { column_idx, op, value } => {
                let Some(cell) = row.cells.get(*column_idx) else {
                    return false;
                };
                eval_compare(cell, *op, value)
            }
            Self::IsNull { column_idx } => row.cells.get(*column_idx).is_none_or(CellValue::is_null),
            Self::IsNotNull { column_idx } => row.cells.get(*column_idx).is_some_and(|c| !c.is_null()),
            Self::And(items) => items.iter().all(|f| f.matches(row)),
            Self::Or(items) => items.iter().any(|f| f.matches(row)),
            Self::Not(inner) => !inner.matches(row),
        }
    }
}

fn resolve_optional_col(schema: &TableSchema, col: Option<&str>) -> Result<Option<usize>, TableError> {
    match col {
        Some(name) => schema
            .column_index(name)
            .map(Some)
            .ok_or_else(|| TableError::InvalidColumn(name.to_string())),
        None => Ok(None),
    }
}

fn eval_compare(cell: &CellValue, op: CompareOp, target: &CellValue) -> bool {
    match op {
        CompareOp::StartsWith => {
            if cell.is_null() || target.is_null() {
                return false;
            }
            cell.to_string().starts_with(&target.to_string())
        }
        CompareOp::EndsWith => {
            if cell.is_null() || target.is_null() {
                return false;
            }
            cell.to_string().ends_with(&target.to_string())
        }
        CompareOp::Eq => {
            if cell.is_null() || target.is_null() {
                cell.is_null() && target.is_null()
            } else {
                compare_semantic(cell, target) == Some(Ordering::Equal)
            }
        }
        CompareOp::Ne => {
            if cell.is_null() || target.is_null() {
                !(cell.is_null() && target.is_null())
            } else {
                compare_semantic(cell, target) != Some(Ordering::Equal)
            }
        }
        CompareOp::Gt => compare_semantic(cell, target) == Some(Ordering::Greater),
        CompareOp::Gte => matches!(
            compare_semantic(cell, target),
            Some(Ordering::Greater | Ordering::Equal)
        ),
        CompareOp::Lt => compare_semantic(cell, target) == Some(Ordering::Less),
        CompareOp::Lte => matches!(compare_semantic(cell, target), Some(Ordering::Less | Ordering::Equal)),
    }
}
