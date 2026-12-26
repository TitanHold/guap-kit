#![forbid(unsafe_code)]

pub mod csv_tsv;
pub mod custody;
pub mod html;
pub mod json;
pub mod markdown;

use std::fmt;
use std::path::{Path, PathBuf};

use guap_table::TableData;
pub use guap_table::{PathResolutionError, is_inside_root, try_is_inside_root};
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;

pub use csv_tsv::neutralize_spreadsheet_cell;
pub use custody::{
    CustodyLeaf, CustodyManifest, CustodyVerifyMode, EdgeCaseFlag, MountVerification, build_custody_manifest,
    compute_manifest_envelope_sha256, compute_merkle_root_sha256, compute_merkle_root_sha512,
    compute_metadata_merkle_root_sha256, encode_hex_lower, hash_file_streaming, sha256_hex, sha512_hex,
    try_build_custody_manifest, verify_custody_manifest, verify_custody_manifest_strict,
    verify_custody_manifest_with_mode, write_custody_manifest_json,
};
pub use html::escape_html;
pub use markdown::{escape_markdown_cell, escape_markdown_title};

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

/// Computes the canonical custody sidecar path (`<artifact_path>.custody.json`).
pub fn custody_sidecar_path(artifact_path: &Path) -> PathBuf {
    let mut os = artifact_path.as_os_str().to_os_string();
    os.push(".custody.json");
    PathBuf::from(os)
}

/// Writes an exported table to `path` and emits a sibling `<path>.custody.json` sidecar
/// using only the sanitized artifact basename (never embedding raw host directory paths).
pub fn write_table_export(
    data: &TableData,
    path: &Path,
    format: ExportFormat,
    opts: &ExportOptions,
) -> Result<CustodyManifest, ExportError> {
    let bytes = export_table(data, format, opts)?;
    custody::write_bytes_atomic_no_symlink(path, &bytes, "table export")?;

    let sha256 = encode_hex_lower(&Sha256::digest(&bytes));
    let sha512 = encode_hex_lower(&Sha512::digest(&bytes));
    let rel_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| format!("export.{}", format.extension()));
    let leaf = CustodyLeaf {
        index: 0,
        path: rel_name,
        size_bytes: bytes.len() as u64,
        sha256,
        sha512,
    };

    let manifest = try_build_custody_manifest(&data.schema.tool_id, &opts.tool_version, vec![leaf])?;
    let sidecar = custody_sidecar_path(path);
    write_custody_manifest_json(&manifest, &sidecar)?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexported_is_inside_root_works() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        std::fs::create_dir_all(&evidence_root).unwrap();
        assert!(is_inside_root(
            &evidence_root.join("nested").join("report.csv"),
            &evidence_root
        ));
        assert!(!is_inside_root(
            &tmp.path().join("custody").join("report.csv"),
            &evidence_root
        ));
    }

    #[test]
    fn write_table_export_writes_artifact_and_verified_sidecar() {
        let tmp = tempfile::tempdir().unwrap();
        let schema = guap_table::TableSchema::new(
            "t",
            "Test",
            vec![guap_table::ColumnDef::new("id", "ID", guap_table::ColumnType::Uint)],
        );
        let data = guap_table::TableData {
            schema,
            rows: vec![],
            total_rows: 0,
        };
        let opts = ExportOptions::default();

        let real_export = tmp.path().join("nested").join("real.csv");
        let manifest = write_table_export(&data, &real_export, ExportFormat::Csv, &opts).unwrap();
        verify_custody_manifest_strict(&manifest).unwrap();
        assert!(real_export.is_file());
        assert!(custody_sidecar_path(&real_export).is_file());
    }

    #[cfg(unix)]
    #[test]
    fn write_table_export_rejects_symlinks_and_sets_0600() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("victim.csv");
        std::fs::write(&target, b"original").unwrap();
        let link = tmp.path().join("export_link.csv");
        symlink(&target, &link).unwrap();

        let schema = guap_table::TableSchema::new(
            "t",
            "Test",
            vec![guap_table::ColumnDef::new("id", "ID", guap_table::ColumnType::Uint)],
        );
        let data = guap_table::TableData {
            schema,
            rows: vec![],
            total_rows: 0,
        };
        let opts = ExportOptions::default();

        assert!(matches!(
            write_table_export(&data, &link, ExportFormat::Csv, &opts),
            Err(ExportError::CustodyVerification(_))
        ));
        assert_eq!(std::fs::read(&target).unwrap(), b"original");

        let real_export = tmp.path().join("real.csv");
        write_table_export(&data, &real_export, ExportFormat::Csv, &opts).unwrap();
        let mode = std::fs::metadata(&real_export).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
