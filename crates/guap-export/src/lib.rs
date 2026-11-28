#![forbid(unsafe_code)]

pub mod csv_tsv;
pub mod custody;
pub mod html;
pub mod json;
pub mod markdown;

use std::fmt;
use std::fs;
use std::path::Path;

use guap_table::TableData;
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;

pub use csv_tsv::neutralize_spreadsheet_cell;
pub use custody::{
    CustodyLeaf, CustodyManifest, build_custody_manifest, compute_merkle_root_sha256, compute_merkle_root_sha512,
    compute_metadata_merkle_root_sha256, encode_hex_lower, hash_file_streaming, sha256_hex, sha512_hex,
    verify_custody_manifest, write_custody_manifest_json,
};
pub use html::escape_html;
pub use markdown::escape_markdown_cell;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportFormat {
    Csv,
    Tsv,
    Json,
    Jsonl,
    Html,
    HtmlVertical,
    Markdown,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Result<Self, ExportError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "csv" => Ok(Self::Csv),
            "tsv" | "tab" => Ok(Self::Tsv),
            "json" => Ok(Self::Json),
            "jsonl" | "ndjson" => Ok(Self::Jsonl),
            "html" | "html-horizontal" | "html_horizontal" => Ok(Self::Html),
            "html-vertical" | "html_vertical" | "htmlv" => Ok(Self::HtmlVertical),
            "md" | "markdown" => Ok(Self::Markdown),
            other => Err(ExportError::InvalidFormat(other.to_string())),
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Html | Self::HtmlVertical => "html",
            Self::Markdown => "md",
        }
    }
}

impl fmt::Display for ExportFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Json => "json",
            Self::Jsonl => "jsonl",
            Self::Html => "html",
            Self::HtmlVertical => "html-vertical",
            Self::Markdown => "markdown",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOptions {
    pub include_header: bool,
    pub neutralize_formulas: bool,
    pub include_detail_json: bool,
    pub pretty_json: bool,
    pub title_override: Option<String>,
    pub tool_version: String,
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self {
            include_header: true,
            neutralize_formulas: true,
            include_detail_json: false,
            pretty_json: true,
            title_override: None,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

#[derive(Debug, Error)]
pub enum ExportError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("CSV serialization error: {0}")]
    Csv(#[from] csv::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("unsupported export format '{0}'")]
    InvalidFormat(String),

    #[error("UTF-8 encoding error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),

    #[error("custody manifest verification failed: {0}")]
    CustodyVerification(String),
}

pub fn export_table(data: &TableData, format: ExportFormat, opts: &ExportOptions) -> Result<Vec<u8>, ExportError> {
    match format {
        ExportFormat::Csv => csv_tsv::render_csv(data, opts),
        ExportFormat::Tsv => csv_tsv::render_tsv(data, opts),
        ExportFormat::Json => json::render_json(data, opts),
        ExportFormat::Jsonl => json::render_jsonl(data, opts),
        ExportFormat::Html => html::render_html(data, opts, false),
        ExportFormat::HtmlVertical => html::render_html(data, opts, true),
        ExportFormat::Markdown => markdown::render_markdown(data, opts),
    }
}

pub fn write_table_export(
    data: &TableData,
    path: &Path,
    format: ExportFormat,
    opts: &ExportOptions,
) -> Result<CustodyManifest, ExportError> {
    let bytes = export_table(data, format, opts)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, &bytes)?;

    let sha256 = encode_hex_lower(&Sha256::digest(&bytes));
    let sha512 = encode_hex_lower(&Sha512::digest(&bytes));
    let leaf = CustodyLeaf {
        index: 0,
        path: path.display().to_string(),
        size_bytes: bytes.len() as u64,
        sha256,
        sha512,
    };

    Ok(build_custody_manifest(
        &data.schema.tool_id,
        &opts.tool_version,
        vec![leaf],
    ))
}
