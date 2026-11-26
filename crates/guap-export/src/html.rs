use std::fmt::Write as _;

use guap_table::TableData;

use crate::{ExportError, ExportOptions};

const CSP_META: &str = r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';">"#;

pub fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

pub fn render_html(data: &TableData, opts: &ExportOptions, vertical: bool) -> Result<Vec<u8>, ExportError> {
    let title = opts.title_override.as_deref().unwrap_or(&data.schema.title);
    let escaped_title = escape_html(title);
    let escaped_tool = escape_html(&data.schema.tool_id);
    let escaped_version = escape_html(&opts.tool_version);

    let mut html = String::with_capacity(4096);
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\">");
    let _ = writeln!(html, "{CSP_META}");
    let _ = writeln!(html, "<title>{escaped_title}</title>");
    let _ = writeln!(
        html,
        "<style>
:root {{ color-scheme: dark; }}
body {{ background:#0f172a; color:#e2e8f0; font-family:ui-sans-serif,system-ui,sans-serif; margin:24px; }}
h1 {{ font-size:1.25rem; margin:0 0 6px 0; }}
.meta {{ color:#94a3b8; font-size:0.85rem; margin-bottom:16px; }}
table {{ border-collapse:collapse; width:100%; background:#1e293b; border:1px solid #334155; margin-bottom:16px; }}
th, td {{ border:1px solid #334155; padding:6px 10px; text-align:left; font-size:0.85rem; vertical-align:top; }}
th {{ background:#0b1220; color:#cbd5e1; font-weight:600; }}
tr:nth-child(even) td {{ background:#172033; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.card {{ border:1px solid #334155; border-radius:6px; overflow:hidden; margin-bottom:14px; }}
.card-head {{ background:#0b1220; padding:6px 10px; font-weight:600; font-size:0.85rem; color:#93c5fd; }}
</style>"
    );
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body>");
    let _ = writeln!(html, "<h1>{escaped_title}</h1>");
    let _ = writeln!(
        html,
        "<div class=\"meta\">Tool: <code>{escaped_tool}</code> | Version: <code>{escaped_version}</code> | Rows: {} (Total: {})</div>",
        data.rows.len(),
        data.total_rows
    );

    if vertical {
        for (row_idx, row) in data.rows.iter().enumerate() {
            let _ = writeln!(html, "<div class=\"card\">");
            let _ = writeln!(
                html,
                "<div class=\"card-head\">Row #{} (id={})</div>",
                row_idx + 1,
                row.id
            );
            let _ = writeln!(html, "<table><tbody>");
            for (col_idx, col) in data.schema.columns.iter().enumerate() {
                let label = escape_html(&col.label);
                let val = row
                    .cells
                    .get(col_idx)
                    .map(|c| escape_html(&c.to_string()))
                    .unwrap_or_default();
                let _ = writeln!(html, "<tr><th>{label}</th><td>{val}</td></tr>");
            }
            if opts.include_detail_json
                && let Some(detail) = &row.detail_json
            {
                let escaped_detail = escape_html(&detail.to_string());
                let _ = writeln!(html, "<tr><th>detail_json</th><td>{escaped_detail}</td></tr>");
            }
            let _ = writeln!(html, "</tbody></table></div>");
        }
    } else {
        let _ = writeln!(html, "<table>");
        if opts.include_header {
            let _ = writeln!(html, "<thead><tr>");
            for col in &data.schema.columns {
                let label = escape_html(&col.label);
                let cls = if col.col_type.is_numeric() {
                    " class=\"num\""
                } else {
                    ""
                };
                let _ = write!(html, "<th{cls}>{label}</th>");
            }
            if opts.include_detail_json {
                let _ = write!(html, "<th>detail_json</th>");
            }
            let _ = writeln!(html, "</tr></thead>");
        }
        let _ = writeln!(html, "<tbody>");
        for row in &data.rows {
            let _ = write!(html, "<tr>");
            for (col_idx, col) in data.schema.columns.iter().enumerate() {
                let val = row
                    .cells
                    .get(col_idx)
                    .map(|c| escape_html(&c.to_string()))
                    .unwrap_or_default();
                let cls = if col.col_type.is_numeric() {
                    " class=\"num\""
                } else {
                    ""
                };
                let _ = write!(html, "<td{cls}>{val}</td>");
            }
            if opts.include_detail_json {
                let detail = row
                    .detail_json
                    .as_ref()
                    .map(|v| escape_html(&v.to_string()))
                    .unwrap_or_default();
                let _ = write!(html, "<td>{detail}</td>");
            }
            let _ = writeln!(html, "</tr>");
        }
        let _ = writeln!(html, "</tbody></table>");
    }

    let _ = writeln!(html, "</body>");
    let _ = writeln!(html, "</html>");
    Ok(html.into_bytes())
}
