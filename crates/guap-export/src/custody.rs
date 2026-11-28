use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::ExportError;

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
    pub artifact_count: usize,
    pub total_bytes: u64,
    pub merkle_root_sha256: String,
    pub merkle_root_sha512: String,
    pub leaves: Vec<CustodyLeaf>,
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

/// Stream-hash a file in 64 KiB chunks into simultaneous SHA-256 and SHA-512 digests
/// so multi-gigabyte artifacts (such as GGUF models) never cause OOM spikes.
pub fn hash_file_streaming(path: &Path) -> Result<(u64, String, String), ExportError> {
    let mut file = File::open(path)?;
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

fn compute_merkle_root<D: Digest>(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return encode_hex_lower(&D::digest(b""));
    }
    let mut layer: Vec<Vec<u8>> = leaves.iter().map(|leaf| D::digest(leaf.as_bytes()).to_vec()).collect();

    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let mut hasher = D::new();
            hasher.update(&pair[0]);
            if pair.len() == 2 {
                hasher.update(&pair[1]);
            } else {
                hasher.update(&pair[0]);
            }
            next.push(hasher.finalize().to_vec());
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

pub fn build_custody_manifest(
    tool_id: impl Into<String>,
    tool_version: impl Into<String>,
    leaves: Vec<CustodyLeaf>,
) -> CustodyManifest {
    let sha256_leaves: Vec<String> = leaves.iter().map(|l| l.sha256.clone()).collect();
    let sha512_leaves: Vec<String> = leaves.iter().map(|l| l.sha512.clone()).collect();
    let total_bytes = leaves.iter().map(|l| l.size_bytes).sum();

    CustodyManifest {
        generated_at: Utc::now(),
        tool_id: tool_id.into(),
        tool_version: tool_version.into(),
        artifact_count: leaves.len(),
        total_bytes,
        merkle_root_sha256: compute_merkle_root_sha256(&sha256_leaves),
        merkle_root_sha512: compute_merkle_root_sha512(&sha512_leaves),
        leaves,
    }
}

pub fn write_custody_manifest_json(manifest: &CustodyManifest, path: &Path) -> Result<(), ExportError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(manifest)?;
    fs::write(path, json)?;
    Ok(())
}
