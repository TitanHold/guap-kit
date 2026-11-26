use std::fmt::Write as _;

use guap_table::TableData;

use crate::{ExportError, ExportOptions};

pub fn escape_markdown_cell(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push_str("<br>");
            }
            '\n' => out.push_str("<br>"),
            other => out.push(other),
        }
    }
    out
}

pub fn render_markdown(data: &TableData, opts: &ExportOptions) -> Result<Vec<u8>, ExportError> {
    let mut out = String::new();
    let title = opts.title_override.as_deref().unwrap_or(&data.schema.title);

    if !title.is_empty() {
        let _ = writeln!(out, "# {title}\n");
    }

    if data.schema.columns.is_empty() {
        return Ok(out.into_bytes());
    }

    if opts.include_header {
        out.push('|');
        for col in &data.schema.columns {
            let _ = write!(out, " {} |", escape_markdown_cell(&col.label));
        }
        if opts.include_detail_json {
            out.push_str(" detail_json |");
        }
        out.push('\n');

        out.push('|');
        for col in &data.schema.columns {
            if col.col_type.is_numeric() {
                out.push_str(" ---: |");
            } else {
                out.push_str(" :--- |");
            }
        }
        if opts.include_detail_json {
            out.push_str(" :--- |");
        }
        out.push('\n');
    }

    for row in &data.rows {
        out.push('|');
        for col_idx in 0..data.schema.columns.len() {
            let val = row
                .cells
                .get(col_idx)
                .map(|c| escape_markdown_cell(&c.to_string()))
                .unwrap_or_default();
            let _ = write!(out, " {val} |");
        }
        if opts.include_detail_json {
            let detail = row
                .detail_json
                .as_ref()
                .map(|v| escape_markdown_cell(&v.to_string()))
                .unwrap_or_default();
            let _ = write!(out, " {detail} |");
        }
        out.push('\n');
    }

    Ok(out.into_bytes())
}
