#![forbid(unsafe_code)]

pub mod csv_tsv;
pub mod custody;
pub mod html;
pub mod json;
pub mod markdown;

use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

use guap_table::TableData;
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;

pub use csv_tsv::neutralize_spreadsheet_cell;
pub use custody::{
    CustodyLeaf, CustodyManifest, CustodyVerifyMode, EdgeCaseFlag, MountVerification, build_custody_manifest,
    compute_merkle_root_sha256, compute_merkle_root_sha512, compute_metadata_merkle_root_sha256, encode_hex_lower,
    hash_file_streaming, sha256_hex, sha512_hex, try_build_custody_manifest, verify_custody_manifest,
    verify_custody_manifest_strict, verify_custody_manifest_with_mode, write_custody_manifest_json,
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
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, &bytes)?;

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

fn canonicalize_or_normalize(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }

    let mut suffix_rev: Vec<Component<'_>> = Vec::new();
    let mut cur = Some(path);
    while let Some(p) = cur {
        let probe = if p.as_os_str().is_empty() { Path::new(".") } else { p };
        if let Ok(canon_base) = fs::canonicalize(probe) {
            let mut out = canon_base;
            for comp in suffix_rev.into_iter().rev() {
                match comp {
                    Component::Normal(s) => out.push(s),
                    Component::CurDir => {}
                    Component::ParentDir => {
                        out.pop();
                    }
                    Component::RootDir | Component::Prefix(_) => {}
                }
            }
            return out;
        }
        let Some(last) = p.components().next_back() else {
            break;
        };
        match last {
            Component::Normal(_) | Component::ParentDir | Component::CurDir => {
                suffix_rev.push(last);
                cur = p.parent();
            }
            Component::RootDir | Component::Prefix(_) => break,
        }
    }

    // Fallback: purely lexical normalization if no existing ancestor exists.
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

/// Returns `true` if `candidate` resolves inside (or equal to) `root` after
/// deepest-existing-ancestor canonicalization and `..` (`ParentDir`) normalization.
pub fn is_inside_root(candidate: &Path, root: &Path) -> bool {
    if candidate.as_os_str().is_empty() || root.as_os_str().is_empty() {
        return false;
    }
    let canon_root = canonicalize_or_normalize(root);
    if canon_root.as_os_str().is_empty() {
        return false;
    }
    let canon_candidate = canonicalize_or_normalize(candidate);
    path_starts_with(&canon_candidate, &canon_root)
}

/// Component-wise prefix check.
///
/// On Windows, `fs::canonicalize` returns verbatim (`\\?\`) paths with on-disk casing,
/// while the lexical fallback keeps whatever the caller typed. Both sides are therefore
/// reduced to a non-verbatim form and compared case-insensitively so a differently cased
/// or differently prefixed path cannot slip past write-separation checks.
#[cfg(windows)]
fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    let cand = windows_comparable_components(candidate);
    let root = windows_comparable_components(root);
    cand.len() >= root.len() && cand[..root.len()] == root[..]
}

#[cfg(not(windows))]
fn path_starts_with(candidate: &Path, root: &Path) -> bool {
    candidate.starts_with(root)
}

#[cfg(windows)]
fn windows_comparable_components(path: &Path) -> Vec<String> {
    let raw = path.as_os_str().to_string_lossy();
    let plain = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    Path::new(&plain)
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_inside_root_handles_nested_nonexistent_subdirs_and_parent_dir_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let evidence_root = tmp.path().join("evidence");
        let custody_root = tmp.path().join("custody");
        let sibling_root = tmp.path().join("evidence_other");
        fs::create_dir_all(&evidence_root).unwrap();
        fs::create_dir_all(&custody_root).unwrap();
        fs::create_dir_all(&sibling_root).unwrap();

        // Exact root and nested nonexistent subdirs inside existing root
        assert!(is_inside_root(&evidence_root, &evidence_root));
        assert!(is_inside_root(
            &evidence_root.join("nested").join("deep").join("report.csv"),
            &evidence_root
        ));

        // Traversal through nonexistent intermediate into evidence_root
        assert!(is_inside_root(
            &custody_root
                .join("nonexistent")
                .join("..")
                .join("..")
                .join("evidence")
                .join("sub")
                .join("leak.csv"),
            &evidence_root
        ));

        // Traversal out of evidence_root to custody_root is allowed (not inside root)
        assert!(!is_inside_root(
            &evidence_root
                .join("nonexistent")
                .join("..")
                .join("..")
                .join("custody")
                .join("report.csv"),
            &evidence_root
        ));

        // Sibling directory sharing prefix and normal custody dir are outside root
        assert!(!is_inside_root(&sibling_root.join("report.csv"), &evidence_root));
        assert!(!is_inside_root(&custody_root.join("report.csv"), &evidence_root));

        // Empty paths never match
        assert!(!is_inside_root(Path::new(""), &evidence_root));
        assert!(!is_inside_root(&evidence_root, Path::new("")));

        // Lexical fallback when neither root nor candidate has an existing ancestor
        // (Windows drive-letter syntax only parses as a path prefix on Windows).
        #[cfg(windows)]
        assert_windows_lexical_fallback();
    }

    #[cfg(windows)]
    fn assert_windows_lexical_fallback() {
        let synth_root = Path::new("Z:\\nonexistent_usb_mount\\evidence");
        assert!(is_inside_root(
            Path::new("Z:\\nonexistent_usb_mount\\custody\\..\\evidence\\sub\\out.csv"),
            synth_root
        ));
        assert!(!is_inside_root(
            Path::new("Z:\\nonexistent_usb_mount\\evidence\\..\\custody\\out.csv"),
            synth_root
        ));

        // Case and verbatim-prefix differences must not bypass the check.
        assert!(is_inside_root(
            Path::new("z:\\NONEXISTENT_USB_MOUNT\\Evidence\\sub\\out.csv"),
            synth_root
        ));
        assert!(is_inside_root(
            Path::new("\\\\?\\Z:\\nonexistent_usb_mount\\evidence\\out.csv"),
            synth_root
        ));
        assert!(!is_inside_root(
            Path::new("Z:\\nonexistent_usb_mount\\evidence_other\\out.csv"),
            synth_root
        ));
    }

    #[test]
    fn is_inside_root_posix_lexical_fallback_resolves_parent_dirs() {
        let synth_root = Path::new("/nonexistent_guap_usb_mount/evidence");
        assert!(is_inside_root(
            Path::new("/nonexistent_guap_usb_mount/custody/../evidence/sub/out.csv"),
            synth_root
        ));
        assert!(!is_inside_root(
            Path::new("/nonexistent_guap_usb_mount/evidence/../custody/out.csv"),
            synth_root
        ));
        assert!(!is_inside_root(
            Path::new("/nonexistent_guap_usb_mount/evidence_other/out.csv"),
            synth_root
        ));
    }
}
