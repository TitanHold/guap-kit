use std::cmp::Ordering;

use crate::error::TableError;
use crate::filter::CompiledFilter;
use crate::model::{Row, SortDirection, TableData, TableQuery, TableSchema};

pub trait TableProvider: Send + Sync {
    fn tool_id(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn schema(&self) -> TableSchema;
    fn is_read_only(&self) -> bool {
        true
    }
    fn query(&self, req: &TableQuery) -> Result<TableData, TableError>;
}

#[derive(Debug, Clone)]
pub struct InMemoryTableProvider {
    tool_id: &'static str,
    description: &'static str,
    schema: TableSchema,
    rows: Vec<Row>,
    read_only: bool,
}

impl InMemoryTableProvider {
    pub fn new(tool_id: &'static str, description: &'static str, schema: TableSchema, rows: Vec<Row>) -> Self {
        Self {
            tool_id,
            description,
            schema,
            rows,
            read_only: true,
        }
    }

    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn rows(&self) -> &[Row] {
        &self.rows
    }
}

impl TableProvider for InMemoryTableProvider {
    fn tool_id(&self) -> &'static str {
        self.tool_id
    }

    fn description(&self) -> &'static str {
        self.description
    }

    fn schema(&self) -> TableSchema {
        self.schema.clone()
    }

    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        apply_query(&self.schema, &self.rows, req)
    }
}

pub fn apply_query(schema: &TableSchema, rows: &[Row], req: &TableQuery) -> Result<TableData, TableError> {
    let col_count = schema.columns.len();

    let effective_sort: Vec<(usize, SortDirection)> = if !req.sort.is_empty() {
        for &(idx, _) in &req.sort {
            if idx >= col_count {
                return Err(TableError::InvalidColumnIndex(idx));
            }
        }
        req.sort.clone()
    } else if let Some(default_sort) = schema.default_sort {
        if default_sort.0 >= col_count {
            return Err(TableError::InvalidColumnIndex(default_sort.0));
        }
        vec![default_sort]
    } else {
        Vec::new()
    };

    let compiled_filter = match &req.filter {
        Some(expr) => Some(CompiledFilter::compile(schema, expr)?),
        None => None,
    };

    let projected_indices: Option<Vec<usize>> = match &req.columns {
        Some(cols) => {
            let mut indices = Vec::with_capacity(cols.len());
            for col_name in cols {
                let idx = schema
                    .column_index(col_name)
                    .ok_or_else(|| TableError::InvalidColumn(col_name.clone()))?;
                indices.push(idx);
            }
            Some(indices)
        }
        None => None,
    };

    let mut filtered: Vec<&Row> = match &compiled_filter {
        Some(filter) => rows.iter().filter(|r| filter.matches(r)).collect(),
        None => rows.iter().collect(),
    };

    let total_rows = filtered.len();

    if !effective_sort.is_empty() {
        filtered.sort_by(|a, b| {
            for &(col_idx, dir) in &effective_sort {
                let ord = match (a.cells.get(col_idx), b.cells.get(col_idx)) {
                    (Some(ca), Some(cb)) => ca.cmp(cb),
                    (None, Some(_)) => Ordering::Less,
                    (Some(_), None) => Ordering::Greater,
                    (None, None) => Ordering::Equal,
                };
                if ord != Ordering::Equal {
                    return match dir {
                        SortDirection::Asc => ord,
                        SortDirection::Desc => ord.reverse(),
                    };
                }
            }
            a.id.cmp(&b.id)
        });
    }

    let start = req.offset.min(filtered.len());
    let end = match req.limit {
        Some(limit) => start.saturating_add(limit).min(filtered.len()),
        None => filtered.len(),
    };

    let (out_schema, out_rows) = if let Some(indices) = projected_indices {
        let out_columns = indices.iter().map(|&idx| schema.columns[idx].clone()).collect();
        let out_default_sort = schema.default_sort.and_then(|(orig_idx, dir)| {
            indices
                .iter()
                .position(|&idx| idx == orig_idx)
                .map(|new_idx| (new_idx, dir))
        });
        let out_schema = TableSchema {
            tool_id: schema.tool_id.clone(),
            title: schema.title.clone(),
            columns: out_columns,
            default_sort: out_default_sort,
        };
        let out_rows = filtered[start..end]
            .iter()
            .map(|r| Row {
                id: r.id,
                cells: indices
                    .iter()
                    .map(|&idx| r.cells.get(idx).cloned().unwrap_or_default())
                    .collect(),
                detail_json: r.detail_json.clone(),
                raw_bytes: r.raw_bytes.clone(),
            })
            .collect();
        (out_schema, out_rows)
    } else {
        let out_rows = filtered[start..end].iter().map(|&r| r.clone()).collect();
        (schema.clone(), out_rows)
    };

    Ok(TableData {
        schema: out_schema,
        rows: out_rows,
        total_rows,
    })
}
