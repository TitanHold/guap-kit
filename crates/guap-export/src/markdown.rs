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
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            '`' => out.push_str("\\`"),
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

/// Sanitizes a Markdown ATX heading title so embedded newlines, control characters,
/// raw HTML tags, or Markdown syntax markers cannot break heading framing or inject markup.
pub fn escape_markdown_title(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut last_was_space = false;
    while let Some(ch) = chars.next() {
        match ch {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if !out.is_empty() && !last_was_space {
                    out.push(' ');
                    last_was_space = true;
                }
            }
            '\n' | '\t' => {
                if !out.is_empty() && !last_was_space {
                    out.push(' ');
                    last_was_space = true;
                }
            }
            c if c.is_control() => {}
            '&' => {
                out.push_str("&amp;");
                last_was_space = false;
            }
            '<' => {
                out.push_str("&lt;");
                last_was_space = false;
            }
            '>' => {
                out.push_str("&gt;");
                last_was_space = false;
            }
            '\\' | '#' | '[' | ']' | '`' | '|' => {
                out.push('\\');
                out.push(ch);
                last_was_space = false;
            }
            ' ' => {
                if !out.is_empty() && !last_was_space {
                    out.push(' ');
                    last_was_space = true;
                }
            }
            other => {
                out.push(other);
                last_was_space = false;
            }
        }
    }
    out.trim_end().to_string()
}

pub fn render_markdown(data: &TableData, opts: &ExportOptions) -> Result<Vec<u8>, ExportError> {
    let mut out = String::new();
    let title = opts.title_override.as_deref().unwrap_or(&data.schema.title);
    let escaped_title = escape_markdown_title(title);

    if !escaped_title.is_empty() {
        let _ = writeln!(out, "# {escaped_title}\n");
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
