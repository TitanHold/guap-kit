use std::io::Write as _;

use guap_table::TableData;

use crate::{ExportError, ExportOptions};

pub fn neutralize_spreadsheet_cell(raw: &str) -> String {
    if raw.starts_with(['=', '+', '-', '@', '\t', '\r', '\n'])
        || raw
            .trim_start_matches([' ', '\t', '\r', '\n', '\u{FEFF}'])
            .starts_with(['=', '+', '-', '@'])
    {
        format!("'{raw}")
    } else {
        raw.to_string()
    }
}

pub fn render_csv(data: &TableData, opts: &ExportOptions) -> Result<Vec<u8>, ExportError> {
    let mut writer = csv::WriterBuilder::new()
        .terminator(csv::Terminator::CRLF)
        .from_writer(Vec::new());

    if opts.include_header {
        let mut headers: Vec<String> = data
            .schema
            .columns
            .iter()
            .map(|c| maybe_neutralize(&c.label, opts.neutralize_formulas))
            .collect();
        if opts.include_detail_json {
            headers.push("detail_json".to_string());
        }
        writer.write_record(&headers)?;
    }

    for row in &data.rows {
        let mut record = Vec::with_capacity(data.schema.columns.len() + usize::from(opts.include_detail_json));
        for col_idx in 0..data.schema.columns.len() {
            let raw = row.cells.get(col_idx).map(ToString::to_string).unwrap_or_default();
            record.push(maybe_neutralize(&raw, opts.neutralize_formulas));
        }
        if opts.include_detail_json {
            let detail = row
                .detail_json
                .as_ref()
                .map(serde_json::Value::to_string)
                .unwrap_or_default();
            record.push(maybe_neutralize(&detail, opts.neutralize_formulas));
        }
        writer.write_record(&record)?;
    }

    writer.flush()?;
    Ok(writer.into_inner().map_err(|e| e.into_error())?)
}

pub fn render_tsv(data: &TableData, opts: &ExportOptions) -> Result<Vec<u8>, ExportError> {
    let mut out = Vec::new();

    if opts.include_header {
        let mut headers: Vec<String> = data
            .schema
            .columns
            .iter()
            .map(|c| sanitize_tsv_cell(&maybe_neutralize(&c.label, opts.neutralize_formulas)))
            .collect();
        if opts.include_detail_json {
            headers.push("detail_json".to_string());
        }
        writeln!(out, "{}", headers.join("\t"))?;
    }

    for row in &data.rows {
        let mut record = Vec::with_capacity(data.schema.columns.len() + usize::from(opts.include_detail_json));
        for col_idx in 0..data.schema.columns.len() {
            let raw = row.cells.get(col_idx).map(ToString::to_string).unwrap_or_default();
            record.push(sanitize_tsv_cell(&maybe_neutralize(&raw, opts.neutralize_formulas)));
        }
        if opts.include_detail_json {
            let detail = row
                .detail_json
                .as_ref()
                .map(serde_json::Value::to_string)
                .unwrap_or_default();
            record.push(sanitize_tsv_cell(&maybe_neutralize(&detail, opts.neutralize_formulas)));
        }
        writeln!(out, "{}", record.join("\t"))?;
    }

    Ok(out)
}

fn maybe_neutralize(raw: &str, neutralize: bool) -> String {
    if neutralize {
        neutralize_spreadsheet_cell(raw)
    } else {
        raw.to_string()
    }
}

fn sanitize_tsv_cell(raw: &str) -> String {
    raw.replace(['\t', '\r', '\n'], " ")
}
