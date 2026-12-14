use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::McpToolError;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

const MAX_SNAPSHOT_ID_LEN: usize = 128;
const ROLLBACK_FILE_SUFFIX: &str = ".rollback.json";

/// Canonical rollback receipt shared by GUAP domain suites and `guap-router`.
///
/// Captures the pre-mutation state of a target so Approval Cards and operators
/// can inspect before-state and execute or guide restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackSnapshot {
    pub snapshot_id: String,
    pub action: String,
    pub target: String,
    pub captured_at_utc: String,
    pub before_state: Value,
    pub restore_hint: String,
    pub restorable: bool,
}

impl RollbackSnapshot {
    /// Creates a new rollback snapshot with a generated collision-resistant ID
    /// and current UTC RFC 3339 timestamp.
    pub fn new(
        action: impl Into<String>,
        target: impl Into<String>,
        before_state: Value,
        restore_hint: impl Into<String>,
        restorable: bool,
    ) -> Self {
        let now = SystemTime::now();
        let unix_ms = now.duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        let pid = std::process::id();
        let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
        Self {
            snapshot_id: format!("rb-{unix_ms}-{pid}-{seq:04}"),
            action: action.into(),
            target: target.into(),
            captured_at_utc: format_system_time_rfc3339_utc(now),
            before_state,
            restore_hint: restore_hint.into(),
            restorable,
        }
    }

    /// Convenience constructor for irreversible operations where pre-state is
    /// still captured for auditability, with `restorable = false`.
    pub fn non_restorable(
        action: impl Into<String>,
        target: impl Into<String>,
        before_state: Value,
        restore_hint: impl Into<String>,
    ) -> Self {
        Self::new(action, target, before_state, restore_hint, false)
    }

    /// Overrides the generated `snapshot_id` (validated when persisted to a [`RollbackStore`]).
    pub fn with_snapshot_id(mut self, snapshot_id: impl Into<String>) -> Self {
        self.snapshot_id = snapshot_id.into();
        self
    }

    /// Overrides the generated UTC timestamp (primarily for deterministic tests).
    pub fn with_captured_at_utc(mut self, captured_at_utc: impl Into<String>) -> Self {
        self.captured_at_utc = captured_at_utc.into();
        self
    }
}

/// Thread-safe in-memory or JSON-file-backed store for [`RollbackSnapshot`] receipts.
#[derive(Debug)]
pub struct RollbackStore {
    dir: Option<PathBuf>,
    entries: Mutex<BTreeMap<String, RollbackSnapshot>>,
}

impl Default for RollbackStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl RollbackStore {
    /// Creates an ephemeral in-memory rollback store (no disk I/O).
    pub fn in_memory() -> Self {
        Self {
            dir: None,
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates or opens a directory-backed rollback store where each snapshot is
    /// persisted as `<dir>/<snapshot_id>.rollback.json`.
    pub fn with_dir(dir: impl Into<PathBuf>) -> Result<Self, McpToolError> {
        let dir = dir.into();
        fs::create_dir_all(&dir)
            .map_err(|e| McpToolError::ExecutionFailed(format!("failed creating rollback store directory: {e}")))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                McpToolError::ExecutionFailed(format!("failed setting rollback store directory permissions: {e}"))
            })?;
        }

        let mut loaded = BTreeMap::new();
        let read_dir = fs::read_dir(&dir)
            .map_err(|e| McpToolError::ExecutionFailed(format!("failed reading rollback store directory: {e}")))?;

        for entry_res in read_dir {
            let entry = entry_res.map_err(|e| {
                McpToolError::ExecutionFailed(format!("failed iterating rollback store directory: {e}"))
            })?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(ROLLBACK_FILE_SUFFIX) || name.starts_with('.') {
                continue;
            }
            let expected_stem = name.strip_suffix(ROLLBACK_FILE_SUFFIX).unwrap_or(name);
            let bytes = fs::read(&path).map_err(|e| {
                McpToolError::ExecutionFailed(format!("failed reading rollback snapshot '{}': {e}", name))
            })?;
            let snapshot: RollbackSnapshot = serde_json::from_slice(&bytes)?;
            validate_snapshot_id(&snapshot.snapshot_id)?;
            if snapshot.snapshot_id != expected_stem {
                return Err(McpToolError::InvalidParams(format!(
                    "rollback snapshot id mismatch on disk: file '{}' contains snapshot_id '{}'",
                    name, snapshot.snapshot_id
                )));
            }
            loaded.insert(snapshot.snapshot_id.clone(), snapshot);
        }

        Ok(Self {
            dir: Some(dir),
            entries: Mutex::new(loaded),
        })
    }

    /// Returns the backing directory path if this store persists to disk.
    pub fn storage_dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    /// Validates, persists (if directory-backed), and indexes a [`RollbackSnapshot`].
    pub fn record(&self, snapshot: RollbackSnapshot) -> Result<RollbackSnapshot, McpToolError> {
        validate_snapshot_id(&snapshot.snapshot_id)?;
        if snapshot.action.trim().is_empty() {
            return Err(McpToolError::InvalidParams(
                "rollback snapshot 'action' must not be empty".to_string(),
            ));
        }

        let mut guard = self
            .entries
            .lock()
            .map_err(|_| McpToolError::ExecutionFailed("rollback store lock poisoned".to_string()))?;

        if let Some(ref dir) = self.dir {
            let target_path = dir.join(format!("{}{ROLLBACK_FILE_SUFFIX}", snapshot.snapshot_id));
            let payload = serde_json::to_vec_pretty(&snapshot)?;
            write_file_atomic(dir, &target_path, &snapshot.snapshot_id, &payload)?;
        }

        guard.insert(snapshot.snapshot_id.clone(), snapshot.clone());
        Ok(snapshot)
    }

    /// Looks up a snapshot by `snapshot_id`.
    pub fn get(&self, snapshot_id: &str) -> Result<Option<RollbackSnapshot>, McpToolError> {
        validate_snapshot_id(snapshot_id)?;
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| McpToolError::ExecutionFailed("rollback store lock poisoned".to_string()))?;

        if let Some(found) = guard.get(snapshot_id) {
            return Ok(Some(found.clone()));
        }

        if let Some(ref dir) = self.dir {
            let path = dir.join(format!("{snapshot_id}{ROLLBACK_FILE_SUFFIX}"));
            if path.is_file() {
                let bytes = fs::read(&path).map_err(|e| {
                    McpToolError::ExecutionFailed(format!("failed reading rollback snapshot '{snapshot_id}': {e}"))
                })?;
                let snapshot: RollbackSnapshot = serde_json::from_slice(&bytes)?;
                if snapshot.snapshot_id != snapshot_id {
                    return Err(McpToolError::ExecutionFailed(format!(
                        "rollback snapshot ID mismatch in '{}': expected '{snapshot_id}', found '{}'",
                        path.display(),
                        snapshot.snapshot_id
                    )));
                }
                guard.insert(snapshot.snapshot_id.clone(), snapshot.clone());
                return Ok(Some(snapshot));
            }
        }

        Ok(None)
    }

    /// Lists all recorded snapshots sorted deterministically by `snapshot_id`.
    pub fn list(&self) -> Result<Vec<RollbackSnapshot>, McpToolError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| McpToolError::ExecutionFailed("rollback store lock poisoned".to_string()))?;
        Ok(guard.values().cloned().collect())
    }

    /// Returns the most recent snapshot matching `(action, target)` ordered by
    /// `(captured_at_utc, snapshot_id)`.
    pub fn latest_for_target(&self, action: &str, target: &str) -> Result<Option<RollbackSnapshot>, McpToolError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| McpToolError::ExecutionFailed("rollback store lock poisoned".to_string()))?;
        let best = guard
            .values()
            .filter(|s| s.action == action && s.target == target)
            .max_by(|a, b| {
                a.captured_at_utc
                    .cmp(&b.captured_at_utc)
                    .then_with(|| a.snapshot_id.cmp(&b.snapshot_id))
            })
            .cloned();
        Ok(best)
    }

    /// Removes a snapshot from memory and (if directory-backed) deletes its JSON file.
    pub fn remove(&self, snapshot_id: &str) -> Result<Option<RollbackSnapshot>, McpToolError> {
        validate_snapshot_id(snapshot_id)?;
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| McpToolError::ExecutionFailed("rollback store lock poisoned".to_string()))?;

        if let Some(ref dir) = self.dir {
            let path = dir.join(format!("{snapshot_id}{ROLLBACK_FILE_SUFFIX}"));
            if path.exists() {
                fs::remove_file(&path).map_err(|e| {
                    McpToolError::ExecutionFailed(format!("failed deleting rollback snapshot '{snapshot_id}': {e}"))
                })?;
            }
        }

        Ok(guard.remove(snapshot_id))
    }

    /// Returns the number of indexed snapshots.
    pub fn len(&self) -> Result<usize, McpToolError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| McpToolError::ExecutionFailed("rollback store lock poisoned".to_string()))?;
        Ok(guard.len())
    }

    /// Returns `true` if no snapshots are stored.
    pub fn is_empty(&self) -> Result<bool, McpToolError> {
        Ok(self.len()? == 0)
    }
}

fn validate_snapshot_id(snapshot_id: &str) -> Result<(), McpToolError> {
    if snapshot_id.is_empty() || snapshot_id.len() > MAX_SNAPSHOT_ID_LEN {
        return Err(McpToolError::InvalidParams(format!(
            "rollback snapshot_id must be 1..={MAX_SNAPSHOT_ID_LEN} characters"
        )));
    }
    if snapshot_id.contains("..")
        || snapshot_id.starts_with('.')
        || !snapshot_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(McpToolError::InvalidParams(format!(
            "invalid rollback snapshot_id '{snapshot_id}': only ASCII [A-Za-z0-9._-] without leading '.' or '..' is permitted"
        )));
    }
    Ok(())
}

fn write_file_atomic(dir: &Path, dst: &Path, snapshot_id: &str, bytes: &[u8]) -> Result<(), McpToolError> {
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(".{snapshot_id}.{}.{seq}.tmp", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(McpToolError::ExecutionFailed(format!(
            "failed writing temporary rollback snapshot: {err}"
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, dst) {
        // `std::fs::rename` replaces existing destinations atomically on both POSIX and Windows
        // (`MOVEFILE_REPLACE_EXISTING`). Only fall back if the underlying filesystem explicitly
        // rejects overwriting an existing destination.
        if err.kind() == std::io::ErrorKind::AlreadyExists && dst.exists() {
            let bak_path = dir.join(format!(".{snapshot_id}.{}.{seq}.bak", std::process::id()));
            if fs::rename(dst, &bak_path).is_ok() {
                if fs::rename(&tmp_path, dst).is_ok() {
                    let _ = fs::remove_file(&bak_path);
                    return Ok(());
                }
                let _ = fs::rename(&bak_path, dst);
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(McpToolError::ExecutionFailed(format!(
            "failed persisting rollback snapshot '{}': {err}",
            snapshot_id
        )));
    }

    Ok(())
}

/// Pure-Rust UTC RFC 3339 formatter using Howard Hinnant's civil-from-days algorithm
/// (avoids adding a `chrono` dependency to `guap-mcp`).
fn format_system_time_rfc3339_utc(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format_unix_secs_rfc3339_utc(secs)
}

fn format_unix_secs_rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn utc_rfc3339_formatter_matches_known_dates() {
        assert_eq!(format_unix_secs_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_secs_rfc3339_utc(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(format_unix_secs_rfc3339_utc(1_709_251_200), "2024-03-01T00:00:00Z");
        assert_eq!(format_unix_secs_rfc3339_utc(1_795_894_159), "2026-11-28T19:29:19Z");
    }

    #[test]
    fn rollback_store_in_memory_roundtrip_and_latest_lookup() {
        let store = RollbackStore::in_memory();
        assert!(store.is_empty().unwrap());

        let s1 = RollbackSnapshot::new(
            "hw_service_control",
            "Spooler",
            json!({ "start_type": "Auto", "running": true }),
            "Restore start_type=Auto and start Spooler",
            true,
        )
        .with_snapshot_id("rb-001")
        .with_captured_at_utc("2026-11-28T10:00:00Z");

        let s2 = RollbackSnapshot::new(
            "hw_service_control",
            "Spooler",
            json!({ "start_type": "Demand", "running": false }),
            "Restore start_type=Demand",
            true,
        )
        .with_snapshot_id("rb-002")
        .with_captured_at_utc("2026-11-28T11:00:00Z");

        let s3 = RollbackSnapshot::non_restorable(
            "proc_terminate",
            "pid:4242",
            json!({ "pid": 4242, "image": "notepad.exe" }),
            "Process termination is irreversible; re-launch notepad.exe manually",
        )
        .with_snapshot_id("rb-003");

        store.record(s1.clone()).unwrap();
        store.record(s2.clone()).unwrap();
        store.record(s3.clone()).unwrap();

        assert_eq!(store.len().unwrap(), 3);
        assert_eq!(store.get("rb-001").unwrap(), Some(s1));
        assert!(!store.get("rb-003").unwrap().unwrap().restorable);

        let latest = store.latest_for_target("hw_service_control", "Spooler").unwrap();
        assert_eq!(latest, Some(s2));

        assert!(store.remove("rb-002").unwrap().is_some());
        assert!(store.get("rb-002").unwrap().is_none());
        assert_eq!(store.len().unwrap(), 2);
    }

    #[test]
    fn rollback_store_file_backed_persists_reloads_and_blocks_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RollbackStore::with_dir(tmp.path()).unwrap();

        let snap = RollbackSnapshot::new(
            "shell_edit_filetype",
            ".txt",
            json!({ "prog_id": "txtfile" }),
            "Set HKCR\\.txt default back to txtfile",
            true,
        );
        let id = snap.snapshot_id.clone();
        store.record(snap.clone()).unwrap();

        let file_path = tmp.path().join(format!("{id}.rollback.json"));
        assert!(file_path.is_file());

        // Reload in a brand-new RollbackStore instance
        let reloaded = RollbackStore::with_dir(tmp.path()).unwrap();
        assert_eq!(reloaded.get(&id).unwrap(), Some(snap));
        assert_eq!(reloaded.list().unwrap().len(), 1);

        // Reject path traversal & invalid IDs
        for bad_id in ["", "../escape", "a/b", "a\\b", ".hidden", "foo..bar", "space id"] {
            let bad = RollbackSnapshot::new("act", "tgt", json!({}), "hint", true).with_snapshot_id(bad_id);
            assert!(reloaded.record(bad).is_err(), "expected rejection for {bad_id:?}");
            assert!(reloaded.get(bad_id).is_err(), "expected get rejection for {bad_id:?}");
        }

        // Remove deletes on-disk JSON receipt too
        assert!(reloaded.remove(&id).unwrap().is_some());
        assert!(!file_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn rollback_store_with_dir_enforces_0700_and_0600_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let new_dir = tmp.path().join("rb_new");
        let store = RollbackStore::with_dir(&new_dir).unwrap();
        let mode = fs::metadata(&new_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);

        let snap = RollbackSnapshot::new("set_value", "tgt", json!({ "k": "v" }), "restore", true);
        let id = snap.snapshot_id.clone();
        store.record(snap).unwrap();
        let file_mode = fs::metadata(new_dir.join(format!("{id}.rollback.json")))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(file_mode, 0o600);

        // Pre-existing directory with permissive 0o755 gets tightened to 0o700
        let existing_dir = tmp.path().join("rb_existing");
        fs::create_dir_all(&existing_dir).unwrap();
        fs::set_permissions(&existing_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let _store2 = RollbackStore::with_dir(&existing_dir).unwrap();
        let tightened = fs::metadata(&existing_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(tightened, 0o700);
    }

    #[test]
    fn rollback_store_get_rejects_snapshot_id_mismatch_and_record_overwrites_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let store = RollbackStore::with_dir(tmp.path()).unwrap();

        // Write a receipt whose on-disk snapshot_id differs from the filename stem
        let mismatched =
            RollbackSnapshot::new("act", "tgt", json!({ "v": 1 }), "hint", true).with_snapshot_id("rb-spoofed");
        let spoof_path = tmp.path().join("rb-expected.rollback.json");
        fs::write(&spoof_path, serde_json::to_vec_pretty(&mismatched).unwrap()).unwrap();

        let err = store.get("rb-expected").unwrap_err();
        assert!(err.to_string().contains("mismatch"));
        // Mismatched entry must not be cached under either key, and with_dir must also reject it
        assert!(store.list().unwrap().is_empty());
        assert!(
            RollbackStore::with_dir(tmp.path())
                .unwrap_err()
                .to_string()
                .contains("mismatch")
        );
        fs::remove_file(&spoof_path).unwrap();

        // Overwriting an existing snapshot via record() succeeds cleanly and leaves no .tmp/.bak files
        let first = RollbackSnapshot::new("svc", "Spooler", json!({ "gen": 1 }), "restore 1", true)
            .with_snapshot_id("rb-overwrite");
        store.record(first).unwrap();

        let updated = RollbackSnapshot::new("svc", "Spooler", json!({ "gen": 2 }), "restore 2", true)
            .with_snapshot_id("rb-overwrite");
        store.record(updated.clone()).unwrap();

        assert_eq!(store.get("rb-overwrite").unwrap(), Some(updated.clone()));
        let reloaded = RollbackStore::with_dir(tmp.path()).unwrap();
        assert_eq!(reloaded.get("rb-overwrite").unwrap(), Some(updated));

        let leftover_temps: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "unexpected leftover temp files: {leftover_temps:?}"
        );
    }
}
