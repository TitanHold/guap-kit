use guap_table::{Row, TableData};
use serde_json::{Map, Value};

use crate::{ExportError, ExportOptions};

fn row_to_json_object(data: &TableData, row: &Row, include_detail: bool) -> Value {
    let mut map = Map::with_capacity(data.schema.columns.len() + usize::from(include_detail));
    for (idx, col) in data.schema.columns.iter().enumerate() {
        let val = row.cells.get(idx).map(|c| c.to_json_value()).unwrap_or(Value::Null);
        map.insert(col.id.clone(), val);
    }
    if include_detail && let Some(detail) = &row.detail_json {
        map.insert("detail_json".to_string(), detail.clone());
    }
    Value::Object(map)
}

pub fn render_json(data: &TableData, opts: &ExportOptions) -> Result<Vec<u8>, ExportError> {
    let items: Vec<Value> = data
        .rows
        .iter()
        .map(|row| row_to_json_object(data, row, opts.include_detail_json))
        .collect();
    let bytes = if opts.pretty_json {
        serde_json::to_vec_pretty(&items)?
    } else {
        serde_json::to_vec(&items)?
    };
    Ok(bytes)
}

pub fn render_jsonl(data: &TableData, opts: &ExportOptions) -> Result<Vec<u8>, ExportError> {
    let mut out = Vec::new();
    for row in &data.rows {
        let obj = row_to_json_object(data, row, opts.include_detail_json);
        let line = serde_json::to_string(&obj)?;
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    Ok(out)
}
