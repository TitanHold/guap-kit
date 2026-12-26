#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_SYMLINK_DEPTH: usize = 64;

/// Error returned when a path cannot be safely resolved for containment checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathResolutionError {
    /// Symlink resolution exceeded [`MAX_SYMLINK_DEPTH`] (cyclic or deeply chained symlinks).
    SymlinkDepthExceeded,
    /// Encountered a symlink whose target could not be read.
    UnresolvableSymlink,
}

impl fmt::Display for PathResolutionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SymlinkDepthExceeded => write!(f, "symlink resolution exceeded maximum depth ({MAX_SYMLINK_DEPTH})"),
            Self::UnresolvableSymlink => write!(f, "symlink target could not be read"),
        }
    }
}

impl std::error::Error for PathResolutionError {}

fn try_resolve_dangling_symlink(path: &Path, depth: usize) -> Result<Option<PathBuf>, PathResolutionError> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(None);
    };
    if !meta.file_type().is_symlink() {
        return Ok(None);
    }
    if depth >= MAX_SYMLINK_DEPTH {
        return Err(PathResolutionError::SymlinkDepthExceeded);
    }
    let target = fs::read_link(path).map_err(|_| PathResolutionError::UnresolvableSymlink)?;
    let joined = if target.is_absolute() {
        target
    } else {
        path.parent().unwrap_or_else(|| Path::new(".")).join(target)
    };
    Ok(Some(try_canonicalize_or_normalize_depth(&joined, depth + 1)?))
}

fn lexical_normalize(path: &Path) -> PathBuf {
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

/// Resolves `path` to its canonical path when it exists, or normalizes `..` / `.`
/// relative to the deepest existing canonical ancestor while resolving any existing
/// or dangling symlinks encountered along the path.
///
/// Falls back to lexical normalization if symlink resolution hits [`PathResolutionError`];
/// security-critical containment checks should use [`try_canonicalize_or_normalize`] or
/// [`try_is_inside_root`] / [`is_inside_root`].
pub fn canonicalize_or_normalize(path: &Path) -> PathBuf {
    try_canonicalize_or_normalize(path).unwrap_or_else(|_| lexical_normalize(path))
}

/// Fallible counterpart to [`canonicalize_or_normalize`] that returns an explicit
/// [`PathResolutionError`] instead of silently falling back to lexical normalization
/// when a symlink chain exceeds [`MAX_SYMLINK_DEPTH`] or cannot be read.
pub fn try_canonicalize_or_normalize(path: &Path) -> Result<PathBuf, PathResolutionError> {
    #[cfg(windows)]
    {
        if let Some(stripped) = strip_windows_prefix_for_resolution(path) {
            // Preserve verbatim `\\?\` for >260-char existing paths when canonicalize succeeds directly.
            let raw = path.as_os_str().to_string_lossy().replace('/', "\\");
            if raw.starts_with(r"\\?\")
                && let Ok(canon) = fs::canonicalize(path)
            {
                return Ok(canon);
            }
            return try_canonicalize_or_normalize_depth(&stripped, 0);
        }
    }
    try_canonicalize_or_normalize_depth(path, 0)
}

#[cfg(windows)]
fn strip_windows_prefix_for_resolution(path: &Path) -> Option<PathBuf> {
    let raw = path.as_os_str().to_string_lossy().replace('/', "\\");
    if raw.get(..8).is_some_and(|p| {
        p.eq_ignore_ascii_case(r"\\?\UNC\")
            || p.eq_ignore_ascii_case(r"\\.\UNC\")
            || p.eq_ignore_ascii_case(r"\??\UNC\")
    }) {
        Some(PathBuf::from(format!(r"\\{}", &raw[8..])))
    } else {
        raw.strip_prefix(r"\\?\")
            .or_else(|| raw.strip_prefix(r"\\.\"))
            .or_else(|| raw.strip_prefix(r"\??\"))
            .map(PathBuf::from)
    }
}

fn try_canonicalize_or_normalize_depth(path: &Path, depth: usize) -> Result<PathBuf, PathResolutionError> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Ok(canon);
    }
    if let Some(resolved) = try_resolve_dangling_symlink(path, depth)? {
        return Ok(resolved);
    }

    let mut suffix_rev: Vec<Component<'_>> = Vec::new();
    let mut cur = Some(path);
    while let Some(p) = cur {
        let probe = if p.as_os_str().is_empty() { Path::new(".") } else { p };
        if let Ok(canon_base) = fs::canonicalize(probe) {
            let mut out = canon_base;
            for comp in suffix_rev.into_iter().rev() {
                match comp {
                    Component::Normal(s) => {
                        out.push(s);
                        if let Ok(canon) = fs::canonicalize(&out) {
                            out = canon;
                        } else if let Some(resolved) = try_resolve_dangling_symlink(&out, depth)? {
                            out = resolved;
                        }
                    }
                    Component::CurDir => {}
                    Component::ParentDir => {
                        out.pop();
                    }
                    Component::RootDir | Component::Prefix(_) => {}
                }
            }
            return Ok(out);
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
    Ok(lexical_normalize(path))
}

/// Fallible containment check returning `Ok(true)` if `candidate` resolves inside (or equal to)
/// `root`, or `Err(PathResolutionError)` if symlink resolution fails or exceeds the safety depth
/// limit so callers can fail closed.
pub fn try_is_inside_root(candidate: &Path, root: &Path) -> Result<bool, PathResolutionError> {
    if candidate.as_os_str().is_empty() || root.as_os_str().is_empty() {
        return Ok(false);
    }
    let canon_root = try_canonicalize_or_normalize(root)?;
    if canon_root.as_os_str().is_empty() {
        return Ok(false);
    }
    let canon_candidate = try_canonicalize_or_normalize(candidate)?;
    Ok(path_starts_with(&canon_candidate, &canon_root))
}

/// Returns `true` if `candidate` resolves inside (or equal to) `root` after
/// deepest-existing-ancestor canonicalization, `..` (`ParentDir`) normalization,
/// and symlink resolution.
///
/// Fails closed (`true`) if symlink resolution hits [`PathResolutionError`] (for example,
/// a cyclic or >16-hop dangling symlink chain) so protected-root write guards never fail open.
pub fn is_inside_root(candidate: &Path, root: &Path) -> bool {
    try_is_inside_root(candidate, root).unwrap_or(true)
}

/// Sanitizes an export filename stem by replacing reserved path/filename
/// characters (`:`, `/`, `\`, `*`, `?`, `"`, `<`, `>`, `|`) and ASCII control
/// characters with `'_'`, trimming leading whitespace and trailing dots/spaces,
/// prefixing Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`,
/// `COM1`..`COM9`, `LPT1`..`LPT9`, with or without extension) with `'_'`, and
/// returning `"export"` if empty or dots-only.
pub fn sanitize_export_filename_stem(raw: &str) -> String {
    let sanitized: String = raw
        .chars()
        .map(|ch| {
            if matches!(ch, ':' | '/' | '\\' | '*' | '?' | '"' | '<' | '>' | '|') || ch.is_ascii_control() {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let trimmed = sanitized
        .trim_start()
        .trim_end_matches(|c: char| c.is_whitespace() || c == '.');
    if trimmed.is_empty() || trimmed.chars().all(|c| c == '.') {
        "export".to_string()
    } else if is_windows_reserved_device_name(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn is_windows_reserved_device_name(stem: &str) -> bool {
    let base = stem.split('.').next().unwrap_or(stem).trim_end();
    matches!(
        base.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Returns `true` if `path` contains an NTFS Alternate Data Stream (ADS) colon (`:`)
/// after a Windows drive-letter prefix (e.g. `C:\evidence:ads`) or UNC share prefix
/// (or in any normal path component on Windows).
pub fn has_ntfs_ads(path: &Path) -> bool {
    let raw = path.as_os_str().to_string_lossy().replace('/', "\\");
    let plain = strip_windows_namespace_prefix(&raw);
    if has_windows_drive_prefix(&plain) {
        return plain[2..].contains(':');
    }
    if let Some(unc_rest) = plain.strip_prefix(r"\\") {
        return unc_rest.contains(':');
    }
    #[cfg(windows)]
    {
        plain.contains(':')
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Returns `true` if `path` uses a non-canonical Win32 device namespace or NT object
/// manager prefix (`\\.\`, `\??\`, `\\?\GLOBALROOT\`, `\\?\Volume{...}`, `\\?\PIPE\`, etc.).
///
/// Standard canonical verbatim disk paths (`\\?\C:\...`) and verbatim UNC paths
/// (`\\?\UNC\server\share\...`, excluding `GLOBALROOT`) are permitted so paths returned
/// by `std::fs::canonicalize` on Windows remain valid.
pub fn has_reserved_windows_device_prefix(path: &Path) -> bool {
    let raw = path.as_os_str().to_string_lossy().replace('/', "\\");
    let Some(first4) = raw.get(..4) else {
        return false;
    };
    if first4 == r"\\.\" || first4 == r"\??\" {
        return true;
    }
    if first4 == r"\\?\" {
        let rest = &raw[4..];
        if let Some(unc_rest) = rest.get(..4)
            && unc_rest.eq_ignore_ascii_case(r"UNC\")
        {
            let target = &rest[4..];
            return target.get(..11).is_some_and(|p| p.eq_ignore_ascii_case(r"GLOBALROOT\"));
        }
        let bytes = rest.as_bytes();
        let is_drive = bytes.len() >= 2
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes.len() == 2 || bytes[2] == b'\\');
        return !is_drive;
    }
    false
}

/// Returns `true` if any path segment refers to a Windows reserved device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..`COM9`, `LPT1`..`LPT9`, with or without extensions
/// or NTFS ADS suffixes).
pub fn has_reserved_windows_device_name(path: &Path) -> bool {
    let raw = path.as_os_str().to_string_lossy().replace('/', "\\");
    let plain = strip_windows_namespace_prefix(&raw);
    let check_segments = {
        #[cfg(windows)]
        {
            true
        }
        #[cfg(not(windows))]
        {
            has_windows_drive_prefix(&plain) || plain.starts_with(r"\\") || raw != plain
        }
    };
    if !check_segments {
        return false;
    }
    let body = if has_windows_drive_prefix(&plain) {
        &plain[2..]
    } else if let Some(unc_rest) = plain.strip_prefix(r"\\") {
        unc_rest
    } else {
        &plain
    };
    body.split('\\').any(|seg| {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        let base = seg.split(':').next().unwrap_or(seg);
        is_windows_reserved_device_name(base)
    })
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn strip_windows_namespace_prefix(raw: &str) -> String {
    if raw.get(..8).is_some_and(|p| {
        p.eq_ignore_ascii_case(r"\\?\UNC\")
            || p.eq_ignore_ascii_case(r"\\.\UNC\")
            || p.eq_ignore_ascii_case(r"\??\UNC\")
    }) {
        format!(r"\\{}", &raw[8..])
    } else if let Some(rest) = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix(r"\\.\"))
        .or_else(|| raw.strip_prefix(r"\??\"))
    {
        rest.to_string()
    } else {
        raw.to_string()
    }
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
    let raw = path.as_os_str().to_string_lossy().replace('/', "\\");
    let plain = strip_windows_namespace_prefix(&raw);
    Path::new(&plain)
        .components()
        .filter_map(|c| match c {
            Component::CurDir => None,
            Component::Normal(seg) => {
                let lower = seg.to_string_lossy().to_lowercase();
                let base = lower.split(':').next().unwrap_or(&lower);
                let trimmed = base.trim_end_matches([' ', '.']);
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            other => Some(other.as_os_str().to_string_lossy().to_lowercase()),
        })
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
        assert!(is_inside_root(
            Path::new(r"\\.\Z:\nonexistent_usb_mount\evidence\out.csv"),
            synth_root
        ));
        assert!(is_inside_root(
            Path::new(r"\\?\unc\filesrv\share\evidence\out.csv"),
            Path::new(r"\\filesrv\share\evidence")
        ));
        assert!(is_inside_root(
            Path::new("//./Z:/nonexistent_usb_mount/evidence/out.csv"),
            synth_root
        ));
        assert!(is_inside_root(
            Path::new("//?/Z:/nonexistent_usb_mount/evidence/out.csv"),
            synth_root
        ));
        assert!(is_inside_root(
            Path::new("//?/UNC/filesrv/share/evidence/out.csv"),
            Path::new(r"\\filesrv\share\evidence")
        ));
        // NTFS Alternate Data Streams, NT object prefix (\??\), and trailing dots/spaces
        assert!(is_inside_root(Path::new(r"Z:\evidence:ads"), Path::new(r"Z:\evidence")));
        assert!(is_inside_root(
            Path::new(r"Z:\evidence:ads\sub\out.csv"),
            Path::new(r"Z:\evidence")
        ));
        assert!(is_inside_root(
            Path::new(r"Z:\evidence.\out.csv"),
            Path::new(r"Z:\evidence")
        ));
        assert!(is_inside_root(
            Path::new(r"Z:\evidence \out.csv"),
            Path::new(r"Z:\evidence")
        ));
        assert!(is_inside_root(
            Path::new(r"\??\Z:\nonexistent_usb_mount\evidence\out.csv"),
            synth_root
        ));
        assert!(is_inside_root(
            Path::new(r"/??/Z:/nonexistent_usb_mount/evidence/out.csv"),
            synth_root
        ));
        // Real existing directory accessed via NT object prefix (\??\) must still match its canonical root.
        let tmp = tempfile::tempdir().unwrap();
        let real_ev = tmp.path().join("evidence");
        fs::create_dir_all(&real_ev).unwrap();
        let canon_ev = fs::canonicalize(&real_ev).unwrap();
        let plain_ev = canon_ev
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .unwrap_or(&canon_ev.to_string_lossy())
            .to_string();
        assert!(is_inside_root(Path::new(&format!(r"\??\{plain_ev}\out.csv")), &real_ev));
        assert!(is_inside_root(Path::new(&format!(r"{plain_ev}:ads")), &real_ev));
    }

    #[test]
    fn detects_ntfs_ads_and_windows_device_paths_and_names() {
        // ADS detection
        assert!(has_ntfs_ads(Path::new(r"C:\evidence:ads")));
        assert!(has_ntfs_ads(Path::new(r"C:\evidence\file.txt:$DATA")));
        assert!(has_ntfs_ads(Path::new(r"\\?\C:\evidence:ads")));
        assert!(has_ntfs_ads(Path::new(r"\??\C:\evidence:stream")));
        assert!(has_ntfs_ads(Path::new(r"\\server\share\dir\file:ads")));
        assert!(!has_ntfs_ads(Path::new(r"C:\evidence\report.csv")));
        assert!(!has_ntfs_ads(Path::new(r"\\?\C:\evidence\report.csv")));
        assert!(!has_ntfs_ads(Path::new(r"\\?\UNC\server\share\report.csv")));

        // Device namespace prefix detection (canonical \\?\C:\ and \\?\UNC\ stay allowed)
        assert!(has_reserved_windows_device_prefix(Path::new(r"\\.\PhysicalDrive0")));
        assert!(has_reserved_windows_device_prefix(Path::new(
            r"\\.\C:\evidence\out.csv"
        )));
        assert!(has_reserved_windows_device_prefix(Path::new(
            r"\??\C:\evidence\out.csv"
        )));
        assert!(has_reserved_windows_device_prefix(Path::new(r"//./C:/evidence")));
        assert!(has_reserved_windows_device_prefix(Path::new(r"/??/C:/evidence")));
        assert!(has_reserved_windows_device_prefix(Path::new(
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\foo"
        )));
        assert!(has_reserved_windows_device_prefix(Path::new(
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\foo"
        )));
        assert!(has_reserved_windows_device_prefix(Path::new(r"\\?\PIPE\my_pipe")));
        assert!(!has_reserved_windows_device_prefix(Path::new(
            r"\\?\C:\evidence\out.csv"
        )));
        assert!(!has_reserved_windows_device_prefix(Path::new(
            r"\\?\UNC\filesrv\share\out.csv"
        )));
        assert!(!has_reserved_windows_device_prefix(Path::new(r"C:\evidence\out.csv")));

        // Reserved Windows device names (with/without extension or ADS suffix)
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\CON")));
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\con.txt")));
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\PRN\out.csv")));
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\AUX.log")));
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\NUL")));
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\COM1")));
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\com9.dat")));
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\LPT1")));
        assert!(has_reserved_windows_device_name(Path::new(r"C:\safe\lpt9.csv:ads")));
        assert!(!has_reserved_windows_device_name(Path::new(r"C:\safe\COM10.txt")));
        assert!(!has_reserved_windows_device_name(Path::new(r"C:\safe\console.log")));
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

    #[cfg(unix)]
    #[test]
    fn is_inside_root_catches_parent_dir_traversal_over_symlinked_root() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let protected_root = tmp.path().join("protected_root");
        let work_dir = tmp.path().join("work");
        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&protected_root).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let symlinked_protected_root = tmp.path().join("symlinked_protected_root");
        symlink(&protected_root, &symlinked_protected_root).unwrap();

        // Traversing through a nonexistent segment and `..` into a symlink pointing to protected_root
        let traversal = work_dir
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("symlinked_protected_root")
            .join("file");
        assert!(is_inside_root(&traversal, &protected_root));
        assert!(is_inside_root(&traversal, &symlinked_protected_root));

        // Traversing out to an unrelated directory remains outside protected_root
        let outside_traversal = work_dir
            .join("nonexistent")
            .join("..")
            .join("..")
            .join("outside")
            .join("file");
        assert!(!is_inside_root(&outside_traversal, &protected_root));
    }

    #[cfg(unix)]
    #[test]
    fn symlink_depth_exhaustion_fails_closed() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let protected_root = tmp.path().join("protected");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&protected_root).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        // Build an 18-hop dangling symlink chain pointing to a nonexistent file in protected_root
        let mut target = protected_root.join("not_yet_created.bin");
        for i in (0..=MAX_SYMLINK_DEPTH + 1).rev() {
            let link = work_dir.join(format!("hop_{i}"));
            symlink(&target, &link).unwrap();
            target = link;
        }
        assert_eq!(
            try_is_inside_root(&target, &protected_root),
            Err(PathResolutionError::SymlinkDepthExceeded)
        );
        assert!(
            is_inside_root(&target, &protected_root),
            "symlink depth exhaustion must fail closed (treated as protected)"
        );

        // Build a cyclic symlink loop -> must also fail closed
        let loop_a = work_dir.join("loop_a");
        let loop_b = work_dir.join("loop_b");
        symlink(&loop_b, &loop_a).unwrap();
        symlink(&loop_a, &loop_b).unwrap();
        assert_eq!(
            try_is_inside_root(&loop_a, &protected_root),
            Err(PathResolutionError::SymlinkDepthExceeded)
        );
        assert!(is_inside_root(&loop_a, &protected_root));
    }

    #[test]
    fn sanitize_export_filename_stem_replaces_unsafe_chars_and_handles_empty_or_dots() {
        assert_eq!(sanitize_export_filename_stem("proc_list"), "proc_list");
        assert_eq!(sanitize_export_filename_stem("adb.devices"), "adb.devices");
        assert_eq!(
            sanitize_export_filename_stem("runbook:health_and_security_posture"),
            "runbook_health_and_security_posture"
        );
        assert_eq!(
            sanitize_export_filename_stem("a:b/c\\d*e?f\"g<h>i|j"),
            "a_b_c_d_e_f_g_h_i_j"
        );
        assert_eq!(
            sanitize_export_filename_stem("foo\x00bar\n\t\x1f\x7fbaz"),
            "foo_bar____baz"
        );
        assert_eq!(sanitize_export_filename_stem(""), "export");
        assert_eq!(sanitize_export_filename_stem("   "), "export");
        assert_eq!(sanitize_export_filename_stem("."), "export");
        assert_eq!(sanitize_export_filename_stem(".."), "export");
        assert_eq!(sanitize_export_filename_stem("..."), "export");
        assert_eq!(sanitize_export_filename_stem(" .. "), "export");
        assert_eq!(sanitize_export_filename_stem("../secret"), ".._secret");
        assert_eq!(sanitize_export_filename_stem("report. "), "report");
        assert_eq!(sanitize_export_filename_stem("report..."), "report");
        assert_eq!(sanitize_export_filename_stem("CON"), "_CON");
        assert_eq!(sanitize_export_filename_stem("con.txt"), "_con.txt");
        assert_eq!(sanitize_export_filename_stem("PRN"), "_PRN");
        assert_eq!(sanitize_export_filename_stem("AUX"), "_AUX");
        assert_eq!(sanitize_export_filename_stem("nul.csv"), "_nul.csv");
        assert_eq!(sanitize_export_filename_stem("COM1"), "_COM1");
        assert_eq!(sanitize_export_filename_stem("COM9.log."), "_COM9.log");
        assert_eq!(sanitize_export_filename_stem("LPT1"), "_LPT1");
        assert_eq!(sanitize_export_filename_stem("lpt9 .txt"), "_lpt9 .txt");
        assert_eq!(sanitize_export_filename_stem("  NUL  "), "_NUL");
        assert_eq!(sanitize_export_filename_stem("COM10"), "COM10");
        assert_eq!(sanitize_export_filename_stem("console"), "console");
    }
}
