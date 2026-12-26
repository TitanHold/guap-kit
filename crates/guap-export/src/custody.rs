use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use guap_table::TargetProfile;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::ExportError;

static MANIFEST_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Hardware/OS mount verification metadata captured in forensic profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountVerification {
    pub block_device: String,
    pub fs_type: String,
    pub mount_flags: Vec<String>,
    pub is_read_only_verified: bool,
}

impl MountVerification {
    /// Returns true when read-only verification succeeded and all strict forensic
    /// mount flags (`ro`, `noatime`, `nodev`, `noexec`, `nosuid`) are present.
    ///
    /// Note: this check evaluates Unix mount flags only. On Windows, prefer
    /// `guap_volume::is_strict_for` to verify read-only volume and disk write-protection state.
    pub fn has_strict_forensic_flags(&self) -> bool {
        if !self.is_read_only_verified {
            return false;
        }
        let required_flags = ["ro", "noatime", "nodev", "noexec", "nosuid"];
        required_flags.iter().all(|rf| self.mount_flags.iter().any(|f| f == rf))
    }
}

/// Edge-case conditions observed during live or USB forensic triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EdgeCaseFlag {
    VolumeEncrypted,
    HibernationActive,
    LiveOnlySkipped,
    SystemHiveMissing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyLeaf {
    pub index: usize,
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub sha512: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyManifest {
    pub generated_at: DateTime<Utc>,
    pub tool_id: String,
    pub tool_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_version: Option<u32>,
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub merkle_root_sha256: String,
    pub merkle_root_sha512: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_merkle_root_sha256: Option<String>,
    pub leaves: Vec<CustodyLeaf>,
    #[serde(default)]
    pub target_profile: TargetProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_verification: Option<MountVerification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_manifest_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_manifest_sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_manifest_envelope_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub edge_case_flags: Vec<EdgeCaseFlag>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_envelope_sha256: Option<String>,
}

impl CustodyManifest {
    /// Cryptographically seals the v2 envelope digest across all manifest metadata fields.
    pub fn seal_envelope(&mut self) {
        self.manifest_envelope_sha256 = Some(compute_manifest_envelope_sha256(self));
    }

    /// Cryptographically chains this manifest to a parent baseline [`CustodyManifest`].
    pub fn chain_from_parent(&mut self, parent: &CustodyManifest) {
        self.parent_manifest_sha256 = Some(parent.merkle_root_sha256.clone());
        self.parent_manifest_sha512 = Some(parent.merkle_root_sha512.clone());
        self.parent_manifest_envelope_sha256 = parent.manifest_envelope_sha256.clone();
        self.seal_envelope();
    }

    /// Verifies that parent SHA-256/SHA-512 Merkle root links (and parent envelope seal when present) match `parent`.
    pub fn verify_parent_link(&self, parent: &CustodyManifest) -> bool {
        if parent.merkle_root_sha256.is_empty() || parent.merkle_root_sha512.is_empty() {
            return false;
        }
        let sha256_match = self.parent_manifest_sha256.as_deref() == Some(parent.merkle_root_sha256.as_str());
        let sha512_match = self.parent_manifest_sha512.as_deref() == Some(parent.merkle_root_sha512.as_str());
        let parent_is_v2 = parent.custody_version.is_some_and(|v| v >= 2);
        let env_match = match (&self.parent_manifest_envelope_sha256, &parent.manifest_envelope_sha256) {
            (Some(expected), Some(actual)) => expected == actual,
            (Some(_), None) => false,
            (None, Some(_)) => false,
            (None, None) => !parent_is_v2,
        };
        sha256_match && sha512_match && env_match
    }
}

/// Verification policy for [`CustodyManifest`] integrity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CustodyVerifyMode {
    /// Accepts genuine legacy v1 manifests (`custody_version` absent or `<= 1`) that
    /// predate `metadata_merkle_root_sha256`, while rejecting any v2+ manifest where
    /// `metadata_merkle_root_sha256` was stripped.
    #[default]
    CompatV1,
    /// Strictly requires `metadata_merkle_root_sha256` to be present and valid,
    /// defeating metadata-stripping downgrade attacks on all manifests.
    StrictV2,
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex_lower(&Sha256::digest(data))
}

pub fn sha512_hex(data: &[u8]) -> String {
    encode_hex_lower(&Sha512::digest(data))
}

#[cfg(windows)]
const WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
#[cfg(windows)]
const WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[cfg(unix)]
fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0x8000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            any(target_os = "linux", target_os = "android"),
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64"
            )
        )
    )))]
    {
        0x20000
    }
}

fn is_symlink_or_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & WINDOWS_FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Stream-hash a regular file (rejecting symlinks, Windows reparse points, and special files)
/// in 64 KiB chunks into simultaneous SHA-256 and SHA-512 digests so multi-gigabyte artifacts
/// (such as GGUF models) never cause OOM spikes.
pub fn hash_file_streaming(path: &Path) -> Result<(u64, String, String), ExportError> {
    let meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(ExportError::CustodyVerification(format!(
            "refusing to hash symlinked or non-regular file '{}'",
            path.display()
        )));
    }
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(unix_o_nofollow_flag());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        open_opts.custom_flags(WINDOWS_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = open_opts.open(path)?;
    let opened_meta = file.metadata()?;
    if is_symlink_or_reparse_point(&opened_meta) || !opened_meta.file_type().is_file() {
        return Err(ExportError::CustodyVerification(format!(
            "refusing to hash non-regular file '{}'",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
            return Err(ExportError::CustodyVerification(format!(
                "file '{}' changed while opening for custody hash",
                path.display()
            )));
        }
    }
    let mut hasher_256 = Sha256::new();
    let mut hasher_512 = Sha512::new();
    let mut buf = [0u8; 65_536];
    let mut total_bytes: u64 = 0;

    loop {
        let read = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        total_bytes = total_bytes.saturating_add(read as u64);
        hasher_256.update(&buf[..read]);
        hasher_512.update(&buf[..read]);
    }

    Ok((
        total_bytes,
        encode_hex_lower(&hasher_256.finalize()),
        encode_hex_lower(&hasher_512.finalize()),
    ))
}

const RFC6962_LEAF_PREFIX: u8 = 0x00;
const RFC6962_NODE_PREFIX: u8 = 0x01;

fn compute_merkle_root<D: Digest>(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return encode_hex_lower(&D::digest(b""));
    }
    let mut layer: Vec<Vec<u8>> = leaves
        .iter()
        .map(|leaf| {
            let mut hasher = D::new();
            hasher.update([RFC6962_LEAF_PREFIX]);
            hasher.update(leaf.as_bytes());
            hasher.finalize().to_vec()
        })
        .collect();

    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            if pair.len() == 2 {
                let mut hasher = D::new();
                hasher.update([RFC6962_NODE_PREFIX]);
                hasher.update(&pair[0]);
                hasher.update(&pair[1]);
                next.push(hasher.finalize().to_vec());
            } else {
                // Promote unpaired trailing node directly without duplication
                // so odd-count trees (e.g. [A, B, C]) never collide with [A, B, C, C].
                next.push(pair[0].clone());
            }
        }
        layer = next;
    }

    encode_hex_lower(&layer[0])
}

pub fn compute_merkle_root_sha256(leaves: &[String]) -> String {
    compute_merkle_root::<Sha256>(leaves)
}

pub fn compute_merkle_root_sha512(leaves: &[String]) -> String {
    compute_merkle_root::<Sha512>(leaves)
}

fn encode_leaf_metadata(leaf: &CustodyLeaf) -> String {
    format!(
        "{}|{}:{}|{}|{}:{}|{}:{}",
        leaf.index,
        leaf.path.len(),
        leaf.path,
        leaf.size_bytes,
        leaf.sha256.len(),
        leaf.sha256,
        leaf.sha512.len(),
        leaf.sha512,
    )
}

/// Compute the RFC 6962 SHA-256 Merkle root cryptographically binding every leaf's
/// `index`, `path`, `size_bytes`, `sha256`, and `sha512` using length-prefixed encoding.
pub fn compute_metadata_merkle_root_sha256(leaves: &[CustodyLeaf]) -> String {
    let encoded: Vec<String> = leaves.iter().map(encode_leaf_metadata).collect();
    compute_merkle_root_sha256(&encoded)
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn update_opt_str(hasher: &mut Sha256, opt: Option<&str>) {
    match opt {
        Some(s) => {
            hasher.update([1u8]);
            update_len_prefixed(hasher, s.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

/// Computes the deterministic, domain-separated, length-prefixed SHA-256 v2 envelope
/// seal covering all custody manifest metadata and chain-linkage fields.
pub fn compute_manifest_envelope_sha256(manifest: &CustodyManifest) -> String {
    let mut hasher = Sha256::new();
    update_len_prefixed(&mut hasher, b"guap-custody-envelope-v2");
    update_len_prefixed(
        &mut hasher,
        manifest
            .generated_at
            .to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
            .as_bytes(),
    );
    update_len_prefixed(&mut hasher, manifest.tool_id.as_bytes());
    update_len_prefixed(&mut hasher, manifest.tool_version.as_bytes());

    match manifest.custody_version {
        Some(v) => {
            hasher.update([1u8]);
            hasher.update(v.to_le_bytes());
        }
        None => hasher.update([0u8]),
    }

    hasher.update((manifest.artifact_count as u64).to_le_bytes());
    hasher.update(manifest.total_bytes.to_le_bytes());
    update_len_prefixed(&mut hasher, manifest.merkle_root_sha256.as_bytes());
    update_len_prefixed(&mut hasher, manifest.merkle_root_sha512.as_bytes());
    update_opt_str(&mut hasher, manifest.metadata_merkle_root_sha256.as_deref());

    let profile_tag = match manifest.target_profile {
        TargetProfile::LiveHost => b"live-host".as_slice(),
        TargetProfile::UsbForensics => b"usb-forensics".as_slice(),
    };
    update_len_prefixed(&mut hasher, profile_tag);

    match &manifest.mount_verification {
        Some(mv) => {
            hasher.update([1u8]);
            update_len_prefixed(&mut hasher, mv.block_device.as_bytes());
            update_len_prefixed(&mut hasher, mv.fs_type.as_bytes());
            hasher.update((mv.mount_flags.len() as u64).to_le_bytes());
            for flag in &mv.mount_flags {
                update_len_prefixed(&mut hasher, flag.as_bytes());
            }
            hasher.update([u8::from(mv.is_read_only_verified)]);
        }
        None => hasher.update([0u8]),
    }

    update_opt_str(&mut hasher, manifest.parent_manifest_sha256.as_deref());
    update_opt_str(&mut hasher, manifest.parent_manifest_sha512.as_deref());
    update_opt_str(&mut hasher, manifest.parent_manifest_envelope_sha256.as_deref());

    hasher.update((manifest.edge_case_flags.len() as u64).to_le_bytes());
    for flag in &manifest.edge_case_flags {
        let tag = match flag {
            EdgeCaseFlag::VolumeEncrypted => b"VolumeEncrypted".as_slice(),
            EdgeCaseFlag::HibernationActive => b"HibernationActive".as_slice(),
            EdgeCaseFlag::LiveOnlySkipped => b"LiveOnlySkipped".as_slice(),
            EdgeCaseFlag::SystemHiveMissing => b"SystemHiveMissing".as_slice(),
        };
        update_len_prefixed(&mut hasher, tag);
    }

    encode_hex_lower(&hasher.finalize())
}

/// Builds a v2 [`CustodyManifest`] with overflow-checked `total_bytes` summation
/// and RFC 6962 dual SHA-256/SHA-512 + leaf-metadata Merkle roots + v2 envelope seal.
pub fn try_build_custody_manifest(
    tool_id: impl Into<String>,
    tool_version: impl Into<String>,
    leaves: Vec<CustodyLeaf>,
) -> Result<CustodyManifest, ExportError> {
    let mut total_bytes: u64 = 0;
    let mut sha256_leaves = Vec::with_capacity(leaves.len());
    let mut sha512_leaves = Vec::with_capacity(leaves.len());
    for leaf in &leaves {
        total_bytes = total_bytes.checked_add(leaf.size_bytes).ok_or_else(|| {
            ExportError::CustodyVerification("total_bytes overflow while summing leaf sizes".to_string())
        })?;
        sha256_leaves.push(leaf.sha256.clone());
        sha512_leaves.push(leaf.sha512.clone());
    }
    let metadata_merkle_root_sha256 = Some(compute_metadata_merkle_root_sha256(&leaves));

    let mut manifest = CustodyManifest {
        generated_at: Utc::now(),
        tool_id: tool_id.into(),
        tool_version: tool_version.into(),
        custody_version: Some(2),
        artifact_count: leaves.len(),
        total_bytes,
        merkle_root_sha256: compute_merkle_root_sha256(&sha256_leaves),
        merkle_root_sha512: compute_merkle_root_sha512(&sha512_leaves),
        metadata_merkle_root_sha256,
        leaves,
        target_profile: TargetProfile::default(),
        mount_verification: None,
        parent_manifest_sha256: None,
        parent_manifest_sha512: None,
        parent_manifest_envelope_sha256: None,
        edge_case_flags: Vec::new(),
        manifest_envelope_sha256: None,
    };
    manifest.seal_envelope();
    Ok(manifest)
}

/// Builds a v2 [`CustodyManifest`] with fail-closed `total_bytes` overflow saturation
/// (`u64::MAX`, which [`verify_custody_manifest`] rejects).
///
/// Prefer [`try_build_custody_manifest`] in new code so overflow is propagated explicitly.
pub fn build_custody_manifest(
    tool_id: impl Into<String>,
    tool_version: impl Into<String>,
    leaves: Vec<CustodyLeaf>,
) -> CustodyManifest {
    let sha256_leaves: Vec<String> = leaves.iter().map(|l| l.sha256.clone()).collect();
    let sha512_leaves: Vec<String> = leaves.iter().map(|l| l.sha512.clone()).collect();
    let total_bytes = leaves
        .iter()
        .try_fold(0u64, |acc, l| acc.checked_add(l.size_bytes))
        .unwrap_or(u64::MAX);
    let metadata_merkle_root_sha256 = Some(compute_metadata_merkle_root_sha256(&leaves));

    let mut manifest = CustodyManifest {
        generated_at: Utc::now(),
        tool_id: tool_id.into(),
        tool_version: tool_version.into(),
        custody_version: Some(2),
        artifact_count: leaves.len(),
        total_bytes,
        merkle_root_sha256: compute_merkle_root_sha256(&sha256_leaves),
        merkle_root_sha512: compute_merkle_root_sha512(&sha512_leaves),
        metadata_merkle_root_sha256,
        leaves,
        target_profile: TargetProfile::default(),
        mount_verification: None,
        parent_manifest_sha256: None,
        parent_manifest_sha512: None,
        parent_manifest_envelope_sha256: None,
        edge_case_flags: Vec::new(),
        manifest_envelope_sha256: None,
    };
    manifest.seal_envelope();
    manifest
}

/// Cryptographically verify the structural and Merkle integrity of a [`CustodyManifest`]:
/// - `artifact_count == leaves.len()`
/// - `total_bytes == sum(leaf.size_bytes)` (checked against overflow)
/// - sequential `leaf.index == i`
/// - `merkle_root_sha256` and `merkle_root_sha512` match recomputed RFC 6962 roots
/// - `metadata_merkle_root_sha256` matches recomputed leaf-metadata root (fails if stripped
///   on any manifest claiming `custody_version >= 2`; legacy v1 manifests without
///   `custody_version` remain accepted unless verified with [`verify_custody_manifest_strict`])
/// - `manifest_envelope_sha256` matches recomputed v2 envelope seal (fails if stripped on v2
///   manifests or in strict mode)
///
/// **Security note:** Default `CompatV1` mode cannot distinguish a genuine legacy v1 manifest
/// from a v2 manifest whose `custody_version`, `metadata_merkle_root_sha256`, and
/// `manifest_envelope_sha256` were all stripped by an attacker without an external version or
/// seal reference. Consumers expecting v2 manifests MUST call [`verify_custody_manifest_strict`].
pub fn verify_custody_manifest(manifest: &CustodyManifest) -> Result<(), ExportError> {
    verify_custody_manifest_with_mode(manifest, CustodyVerifyMode::CompatV1)
}

/// Strictly verify a [`CustodyManifest`], requiring `custody_version >= 2`,
/// `metadata_merkle_root_sha256`, and `manifest_envelope_sha256` to be present and valid.
pub fn verify_custody_manifest_strict(manifest: &CustodyManifest) -> Result<(), ExportError> {
    verify_custody_manifest_with_mode(manifest, CustodyVerifyMode::StrictV2)
}

/// Cryptographically verify a [`CustodyManifest`] under the specified [`CustodyVerifyMode`].
pub fn verify_custody_manifest_with_mode(
    manifest: &CustodyManifest,
    mode: CustodyVerifyMode,
) -> Result<(), ExportError> {
    if mode == CustodyVerifyMode::StrictV2 && !manifest.custody_version.is_some_and(|v| v >= 2) {
        return Err(ExportError::CustodyVerification(format!(
            "strict v2 custody verification requires custody_version >= 2 (found {:?})",
            manifest.custody_version
        )));
    }
    if manifest.artifact_count != manifest.leaves.len() {
        return Err(ExportError::CustodyVerification(format!(
            "artifact_count mismatch: declared {}, found {} leaves",
            manifest.artifact_count,
            manifest.leaves.len()
        )));
    }

    let mut sum_bytes: u64 = 0;
    let mut sha256_leaves = Vec::with_capacity(manifest.leaves.len());
    let mut sha512_leaves = Vec::with_capacity(manifest.leaves.len());
    for (i, leaf) in manifest.leaves.iter().enumerate() {
        if leaf.index != i {
            return Err(ExportError::CustodyVerification(format!(
                "non-sequential leaf index at position {i}: found {}",
                leaf.index
            )));
        }
        sum_bytes = sum_bytes.checked_add(leaf.size_bytes).ok_or_else(|| {
            ExportError::CustodyVerification("total_bytes overflow while summing leaf sizes".to_string())
        })?;
        sha256_leaves.push(leaf.sha256.clone());
        sha512_leaves.push(leaf.sha512.clone());
    }

    if manifest.total_bytes != sum_bytes {
        return Err(ExportError::CustodyVerification(format!(
            "total_bytes mismatch: declared {}, computed {sum_bytes}",
            manifest.total_bytes
        )));
    }

    let expected_sha256 = compute_merkle_root_sha256(&sha256_leaves);
    if manifest.merkle_root_sha256 != expected_sha256 {
        return Err(ExportError::CustodyVerification(format!(
            "merkle_root_sha256 mismatch: declared {}, computed {expected_sha256}",
            manifest.merkle_root_sha256
        )));
    }

    let expected_sha512 = compute_merkle_root_sha512(&sha512_leaves);
    if manifest.merkle_root_sha512 != expected_sha512 {
        return Err(ExportError::CustodyVerification(format!(
            "merkle_root_sha512 mismatch: declared {}, computed {expected_sha512}",
            manifest.merkle_root_sha512
        )));
    }

    match manifest.metadata_merkle_root_sha256 {
        Some(ref declared_meta_root) => {
            let expected_meta_root = compute_metadata_merkle_root_sha256(&manifest.leaves);
            if declared_meta_root != &expected_meta_root {
                return Err(ExportError::CustodyVerification(format!(
                    "metadata_merkle_root_sha256 mismatch: declared {declared_meta_root}, computed {expected_meta_root}"
                )));
            }
        }
        None => {
            if mode == CustodyVerifyMode::StrictV2 {
                return Err(ExportError::CustodyVerification(
                    "missing metadata_merkle_root_sha256 (required in strict v2 custody verification mode)".to_string(),
                ));
            }
            if manifest.custody_version.is_some_and(|v| v >= 2) {
                return Err(ExportError::CustodyVerification(
                    "metadata_merkle_root_sha256 stripped on v2 custody manifest".to_string(),
                ));
            }
        }
    }

    match manifest.manifest_envelope_sha256 {
        Some(ref declared_envelope) => {
            let expected_envelope = compute_manifest_envelope_sha256(manifest);
            if declared_envelope != &expected_envelope {
                return Err(ExportError::CustodyVerification(format!(
                    "manifest_envelope_sha256 mismatch: declared {declared_envelope}, computed {expected_envelope}"
                )));
            }
        }
        None => {
            if mode == CustodyVerifyMode::StrictV2 {
                return Err(ExportError::CustodyVerification(
                    "missing manifest_envelope_sha256 (required in strict v2 custody verification mode)".to_string(),
                ));
            }
            if manifest.custody_version.is_some_and(|v| v >= 2) {
                return Err(ExportError::CustodyVerification(
                    "manifest_envelope_sha256 stripped on v2 custody manifest".to_string(),
                ));
            }
        }
    }

    Ok(())
}

fn ensure_not_symlink_if_present(path: &Path, label: &str) -> Result<(), ExportError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse_point(&meta) => Err(ExportError::CustodyVerification(format!(
            "refusing to write {label} through symbolic link or reparse point '{}'",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn ensure_ancestors_not_symlinks(dir: &Path, label: &str) -> Result<(), ExportError> {
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        ensure_not_symlink_if_present(ancestor, label)?;
    }
    Ok(())
}

/// Atomically writes `bytes` to `path` while refusing symlinks, Windows reparse points,
/// and non-regular destination files. Uses a `create_new` sibling temporary file (`0o600` on
/// Unix) followed by `sync_all()` and atomic rename.
pub(crate) fn write_bytes_atomic_no_symlink(path: &Path, bytes: &[u8], label: &str) -> Result<(), ExportError> {
    let dir_label = format!("{label} directory");
    let parent_dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            ensure_ancestors_not_symlinks(parent, &dir_label)?;
            fs::create_dir_all(parent)?;
            ensure_ancestors_not_symlinks(parent, &dir_label)?;
            parent
        }
        _ => Path::new("."),
    };
    ensure_not_symlink_if_present(path, label)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(ExportError::CustodyVerification(format!(
            "refusing to overwrite non-regular {label} '{}'",
            path.display()
        )));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ExportError::CustodyVerification(format!("invalid {label} path '{}'", path.display())))?;

    for _ in 0..64 {
        let seq = MANIFEST_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
        let nonce = nanos
            .wrapping_mul(6364136223846793005)
            .wrapping_add(seq.wrapping_mul(1442695040888963407));
        let tmp_path = parent_dir.join(format!(".{file_name}.tmp.{}.{nonce:016x}", std::process::id()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(unix_o_nofollow_flag());
        }
        match opts.open(&tmp_path) {
            Ok(mut file) => {
                let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
                drop(file);
                if let Err(err) = write_res {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err.into());
                }
                if let Err(err) = ensure_not_symlink_if_present(path, label) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err);
                }
                if let Err(err) = fs::rename(&tmp_path, path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err.into());
                }
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }

    Err(io::Error::other(format!(
        "failed to create unique temporary file for {label} in '{}'",
        parent_dir.display()
    ))
    .into())
}

pub fn write_custody_manifest_json(manifest: &CustodyManifest, path: &Path) -> Result<(), ExportError> {
    let json = if manifest.custody_version.is_some_and(|v| v >= 2) {
        let mut sealed = manifest.clone();
        sealed.seal_envelope();
        serde_json::to_vec_pretty(&sealed)?
    } else {
        serde_json::to_vec_pretty(manifest)?
    };
    write_bytes_atomic_no_symlink(path, &json, "custody manifest")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_verification_checks_strict_forensic_flags() {
        let strict = MountVerification {
            block_device: "/dev/nvme0n1p3".to_string(),
            fs_type: "ntfs".to_string(),
            mount_flags: vec![
                "ro".to_string(),
                "noatime".to_string(),
                "nodev".to_string(),
                "noexec".to_string(),
                "nosuid".to_string(),
            ],
            is_read_only_verified: true,
        };
        assert!(strict.has_strict_forensic_flags());

        let missing_noexec = MountVerification {
            mount_flags: vec!["ro".to_string(), "noatime".to_string(), "nodev".to_string()],
            ..strict.clone()
        };
        assert!(!missing_noexec.has_strict_forensic_flags());

        let missing_nosuid = MountVerification {
            mount_flags: vec![
                "ro".to_string(),
                "noatime".to_string(),
                "nodev".to_string(),
                "noexec".to_string(),
            ],
            ..strict.clone()
        };
        assert!(!missing_nosuid.has_strict_forensic_flags());

        let unverified = MountVerification {
            is_read_only_verified: false,
            ..strict
        };
        assert!(!unverified.has_strict_forensic_flags());
    }

    #[test]
    fn custody_manifest_chaining_verification_and_backwards_compat() {
        let parent_leaves = vec![CustodyLeaf {
            index: 0,
            path: "baseline.csv".to_string(),
            size_bytes: 64,
            sha256: sha256_hex(b"baseline"),
            sha512: sha512_hex(b"baseline"),
        }];
        let parent = try_build_custody_manifest("guap-baseline", "0.1.0", parent_leaves).unwrap();
        verify_custody_manifest(&parent).unwrap();

        let child_leaves = vec![CustodyLeaf {
            index: 0,
            path: "post_incident.json".to_string(),
            size_bytes: 128,
            sha256: sha256_hex(b"post"),
            sha512: sha512_hex(b"post"),
        }];
        let mut child = try_build_custody_manifest("guap-usb-triage", "0.1.0", child_leaves).unwrap();
        child.target_profile = TargetProfile::UsbForensics;
        child.edge_case_flags = vec![EdgeCaseFlag::HibernationActive, EdgeCaseFlag::LiveOnlySkipped];
        child.mount_verification = Some(MountVerification {
            block_device: "/dev/sdb1".to_string(),
            fs_type: "ntfs".to_string(),
            mount_flags: vec![
                "ro".to_string(),
                "noatime".to_string(),
                "nodev".to_string(),
                "noexec".to_string(),
            ],
            is_read_only_verified: true,
        });
        assert!(!child.verify_parent_link(&parent));

        child.chain_from_parent(&parent);
        assert!(child.verify_parent_link(&parent));
        verify_custody_manifest(&child).unwrap();
        verify_custody_manifest_strict(&child).unwrap();

        // Tampering with either parent hash or parent envelope breaks verify_parent_link
        let mut tampered_256 = child.clone();
        tampered_256.parent_manifest_sha256 = Some(sha256_hex(b"forged"));
        assert!(!tampered_256.verify_parent_link(&parent));

        let mut tampered_512 = child.clone();
        tampered_512.parent_manifest_sha512 = Some(sha512_hex(b"forged"));
        assert!(!tampered_512.verify_parent_link(&parent));

        let mut tampered_parent = parent.clone();
        tampered_parent.generated_at += chrono::Duration::seconds(60);
        tampered_parent.seal_envelope();
        assert!(!child.verify_parent_link(&tampered_parent));

        // Stripping parent_manifest_envelope_sha256 from child MUST fail against a sealed v2 parent
        let mut stripped_child_env = child.clone();
        stripped_child_env.parent_manifest_envelope_sha256 = None;
        assert!(!stripped_child_env.verify_parent_link(&parent));

        // Stripping manifest_envelope_sha256 from v2 parent MUST also fail
        let mut stripped_parent_env = parent.clone();
        stripped_parent_env.manifest_envelope_sha256 = None;
        assert!(!stripped_child_env.verify_parent_link(&stripped_parent_env));

        // Genuine legacy v1 parent (custody_version None, no envelope seal) still links cleanly
        let mut legacy_parent = parent.clone();
        legacy_parent.custody_version = None;
        legacy_parent.manifest_envelope_sha256 = None;
        assert!(stripped_child_env.verify_parent_link(&legacy_parent));

        // Tampering with generated_at invalidates strict v2 envelope verification
        let mut tampered_ts = child.clone();
        tampered_ts.generated_at += chrono::Duration::seconds(5);
        assert!(verify_custody_manifest_strict(&tampered_ts).is_err());

        // Legacy JSON missing new additive fields deserializes cleanly via #[serde(default)]
        let mut legacy_val = serde_json::to_value(&parent).unwrap();
        let obj = legacy_val.as_object_mut().unwrap();
        obj.remove("target_profile");
        obj.remove("mount_verification");
        obj.remove("parent_manifest_sha256");
        obj.remove("parent_manifest_sha512");
        obj.remove("edge_case_flags");
        let deserialized: CustodyManifest = serde_json::from_value(legacy_val).unwrap();
        assert_eq!(deserialized.target_profile, TargetProfile::LiveHost);
        assert!(deserialized.edge_case_flags.is_empty());
        verify_custody_manifest(&deserialized).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn hash_file_streaming_and_write_manifest_reject_symlinks_and_set_0600() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real.bin");
        fs::write(&target, b"evidence").unwrap();
        let link = tmp.path().join("link.bin");
        symlink(&target, &link).unwrap();

        assert!(matches!(
            hash_file_streaming(&link),
            Err(ExportError::CustodyVerification(_))
        ));

        let leaves = vec![CustodyLeaf {
            index: 0,
            path: "real.bin".to_string(),
            size_bytes: 8,
            sha256: sha256_hex(b"evidence"),
            sha512: sha512_hex(b"evidence"),
        }];
        let manifest = try_build_custody_manifest("guap-test", "0.1.0", leaves).unwrap();

        let manifest_path = tmp.path().join("manifest.custody.json");
        write_custody_manifest_json(&manifest, &manifest_path).unwrap();
        let mode = fs::metadata(&manifest_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let manifest_link = tmp.path().join("manifest_link.custody.json");
        symlink(&target, &manifest_link).unwrap();
        assert!(matches!(
            write_custody_manifest_json(&manifest, &manifest_link),
            Err(ExportError::CustodyVerification(_))
        ));
    }
}
