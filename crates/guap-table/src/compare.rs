use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::error::TableError;
use crate::model::{CellValue, ColumnDef, ColumnType, Row, TableData, TableSchema};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffKind {
    Added,
    Removed,
    Modified,
    Unchanged,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CellChange {
    pub column_id: String,
    pub left: CellValue,
    pub right: CellValue,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffRow {
    pub kind: DiffKind,
    pub key: Vec<CellValue>,
    pub left_row: Option<Row>,
    pub right_row: Option<Row>,
    pub changed_columns: Vec<CellChange>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffSummary {
    pub total_left: usize,
    pub total_right: usize,
    pub added: usize,
    pub removed: usize,
    pub modified: usize,
    pub unchanged: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TableDiff {
    pub key_columns: Vec<String>,
    pub columns: Vec<ColumnDef>,
    pub rows: Vec<DiffRow>,
    pub summary: DiffSummary,
}

impl TableDiff {
    pub fn to_table_data(&self) -> TableData {
        let mut columns = Vec::with_capacity(self.key_columns.len() + 3);
        columns.push(ColumnDef::new("diff_kind", "Diff", ColumnType::Text).with_width_hint(100));
        for key_col in &self.key_columns {
            let col_type = self
                .columns
                .iter()
                .find(|c| c.id == *key_col)
                .map_or(ColumnType::Text, |c| c.col_type);
            columns.push(ColumnDef::new(key_col.clone(), key_col.clone(), col_type).with_width_hint(140));
        }
        columns.push(ColumnDef::new("changed_fields", "Changed Fields", ColumnType::Text).with_width_hint(260));
        columns.push(ColumnDef::new("left_row_id", "Left Row ID", ColumnType::Uint).with_width_hint(100));
        columns.push(ColumnDef::new("right_row_id", "Right Row ID", ColumnType::Uint).with_width_hint(100));

        let rows: Vec<Row> = self
            .rows
            .iter()
            .enumerate()
            .map(|(idx, diff_row)| {
                let kind_str = match diff_row.kind {
                    DiffKind::Added => "Added",
                    DiffKind::Removed => "Removed",
                    DiffKind::Modified => "Modified",
                    DiffKind::Unchanged => "Unchanged",
                };
                let mut cells = Vec::with_capacity(self.key_columns.len() + 4);
                cells.push(CellValue::Text(kind_str.to_string()));
                for k in &diff_row.key {
                    cells.push(k.clone());
                }
                let changes_desc = diff_row
                    .changed_columns
                    .iter()
                    .map(|c| format!("{}: {} -> {}", c.column_id, c.left, c.right))
                    .collect::<Vec<_>>()
                    .join("; ");
                cells.push(CellValue::Text(changes_desc));
                cells.push(
                    diff_row
                        .left_row
                        .as_ref()
                        .map_or(CellValue::Null, |r| CellValue::Uint(r.id)),
                );
                cells.push(
                    diff_row
                        .right_row
                        .as_ref()
                        .map_or(CellValue::Null, |r| CellValue::Uint(r.id)),
                );
                Row::new(idx as u64, cells)
            })
            .collect();

        let total_rows = rows.len();
        TableData {
            schema: TableSchema::new("table_text_compare", "Table Text Compare Diff", columns),
            rows,
            total_rows,
        }
    }
}

pub struct TableTextCompare;

impl TableTextCompare {
    pub fn diff(left: &TableData, right: &TableData, key_cols: &[String]) -> Result<TableDiff, TableError> {
        if key_cols.is_empty() {
            return Err(TableError::InvalidKeyColumns(
                "at least one key column is required".into(),
            ));
        }

        let mut left_key_indices = Vec::with_capacity(key_cols.len());
        let mut right_key_indices = Vec::with_capacity(key_cols.len());
        let mut canonical_keys = Vec::with_capacity(key_cols.len());
        let mut seen_keys = BTreeSet::new();

        for key_col in key_cols {
            let l_idx = left
                .schema
                .column_index(key_col)
                .ok_or_else(|| TableError::InvalidColumn(key_col.clone()))?;
            let r_idx = right
                .schema
                .column_index(key_col)
                .ok_or_else(|| TableError::InvalidColumn(key_col.clone()))?;
            let canonical_id = left.schema.columns[l_idx].id.clone();
            if canonical_id != right.schema.columns[r_idx].id {
                return Err(TableError::SchemaMismatch(format!(
                    "key column '{}' resolves to '{}' on left and '{}' on right",
                    key_col, canonical_id, right.schema.columns[r_idx].id
                )));
            }
            if !seen_keys.insert(canonical_id.clone()) {
                return Err(TableError::InvalidKeyColumns(format!(
                    "duplicate key column '{canonical_id}'"
                )));
            }
            left_key_indices.push(l_idx);
            right_key_indices.push(r_idx);
            canonical_keys.push(canonical_id);
        }

        if left.schema.columns.len() != right.schema.columns.len() {
            return Err(TableError::SchemaMismatch(format!(
                "column count differs: left has {}, right has {}",
                left.schema.columns.len(),
                right.schema.columns.len()
            )));
        }

        let mut right_col_by_id = BTreeMap::new();
        for (idx, col) in right.schema.columns.iter().enumerate() {
            if right_col_by_id.insert(col.id.as_str(), idx).is_some() {
                return Err(TableError::SchemaMismatch(format!(
                    "duplicate column id '{}' in right schema",
                    col.id
                )));
            }
        }

        let mut seen_left = BTreeSet::new();
        let mut col_pairs = Vec::with_capacity(left.schema.columns.len());
        for (l_idx, l_col) in left.schema.columns.iter().enumerate() {
            if !seen_left.insert(l_col.id.as_str()) {
                return Err(TableError::SchemaMismatch(format!(
                    "duplicate column id '{}' in left schema",
                    l_col.id
                )));
            }
            let Some(&r_idx) = right_col_by_id.get(l_col.id.as_str()) else {
                return Err(TableError::SchemaMismatch(format!(
                    "column '{}' present in left schema but missing in right schema",
                    l_col.id
                )));
            };
            col_pairs.push((l_idx, r_idx, l_col.id.clone()));
        }

        let mut left_index: BTreeMap<Vec<CellValue>, Vec<usize>> = BTreeMap::new();
        for (row_idx, row) in left.rows.iter().enumerate() {
            let key: Vec<CellValue> = left_key_indices
                .iter()
                .map(|&idx| row.cells.get(idx).cloned().unwrap_or(CellValue::Null))
                .collect();
            left_index.entry(key).or_default().push(row_idx);
        }

        let mut right_index: BTreeMap<Vec<CellValue>, Vec<usize>> = BTreeMap::new();
        for (row_idx, row) in right.rows.iter().enumerate() {
            let key: Vec<CellValue> = right_key_indices
                .iter()
                .map(|&idx| row.cells.get(idx).cloned().unwrap_or(CellValue::Null))
                .collect();
            right_index.entry(key).or_default().push(row_idx);
        }

        let mut all_keys = BTreeSet::new();
        all_keys.extend(left_index.keys().cloned());
        all_keys.extend(right_index.keys().cloned());

        let mut diff_rows = Vec::new();
        let mut summary = DiffSummary {
            total_left: left.rows.len(),
            total_right: right.rows.len(),
            ..DiffSummary::default()
        };

        for key in all_keys {
            let l_list = left_index.get(&key).map(Vec::as_slice).unwrap_or(&[]);
            let r_list = right_index.get(&key).map(Vec::as_slice).unwrap_or(&[]);
            let paired = l_list.len().min(r_list.len());

            for i in 0..paired {
                let l_row = &left.rows[l_list[i]];
                let r_row = &right.rows[r_list[i]];
                let mut changed_columns = Vec::new();

                for (l_col_idx, r_col_idx, col_id) in &col_pairs {
                    let l_val = l_row.cells.get(*l_col_idx).cloned().unwrap_or(CellValue::Null);
                    let r_val = r_row.cells.get(*r_col_idx).cloned().unwrap_or(CellValue::Null);
                    if l_val != r_val {
                        changed_columns.push(CellChange {
                            column_id: col_id.clone(),
                            left: l_val,
                            right: r_val,
                        });
                    }
                }

                let kind = if changed_columns.is_empty() {
                    summary.unchanged += 1;
                    DiffKind::Unchanged
                } else {
                    summary.modified += 1;
                    DiffKind::Modified
                };

                diff_rows.push(DiffRow {
                    kind,
                    key: key.clone(),
                    left_row: Some(l_row.clone()),
                    right_row: Some(r_row.clone()),
                    changed_columns,
                });
            }

            for &l_row_idx in &l_list[paired..] {
                summary.removed += 1;
                diff_rows.push(DiffRow {
                    kind: DiffKind::Removed,
                    key: key.clone(),
                    left_row: Some(left.rows[l_row_idx].clone()),
                    right_row: None,
                    changed_columns: Vec::new(),
                });
            }

            for &r_row_idx in &r_list[paired..] {
                summary.added += 1;
                diff_rows.push(DiffRow {
                    kind: DiffKind::Added,
                    key: key.clone(),
                    left_row: None,
                    right_row: Some(right.rows[r_row_idx].clone()),
                    changed_columns: Vec::new(),
                });
            }
        }

        Ok(TableDiff {
            key_columns: canonical_keys,
            columns: left.schema.columns.clone(),
            rows: diff_rows,
            summary,
        })
    }
}
