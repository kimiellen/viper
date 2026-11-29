//! Audit log (DESIGN.md §8; spec stories 25–26): every secret read is
//! logged — client fingerprint, 条目引用, time, result (including
//! denials) — to an append-only `audit.log` in the core data directory.
//! The format is JSONL (one JSON object per line) and retention rolls
//! over to the last [`DEFAULT_CAP`] entries. It is a per-device security
//! record: never inside vault.json, never synced (spec story 43).

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// File name inside the data directory (DESIGN.md §11.3).
pub const AUDIT_FILE: &str = "audit.log";

/// Rolling retention: the last 1000 entries are kept (spec story 26).
pub const DEFAULT_CAP: usize = 1000;

/// One audit entry (JSONL line): who read what, when, and how it ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    /// Epoch milliseconds (consistent with vault timestamps, DESIGN.md §4).
    pub time: u64,
    /// Client fingerprint (pairing handle).
    pub client: String,
    /// 条目引用 (`<bookmark-id>/<record-name>`).
    pub reference: String,
    /// Outcome: `ok` or a kebab-case error code (`locked`, `not-found`,
    /// `pending`, …). Denials are logged too (spec story 25).
    pub result: String,
}

/// Append-only audit log with rolling in-memory retention, write-through
/// to disk. Audit failures are reported to the caller but must never
/// interrupt secret serving (iron rule 2 spirit, DESIGN.md §6.3).
pub struct AuditLog {
    path: PathBuf,
    cap: usize,
    entries: VecDeque<AuditEntry>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("path", &self.path)
            .field("cap", &self.cap)
            .field("len", &self.entries.len())
            .finish()
    }
}

impl AuditLog {
    /// Open `audit.log` in the data directory with the default retention.
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        Self::open_with_cap(dir.join(AUDIT_FILE), DEFAULT_CAP)
    }

    /// An empty in-memory log over the data directory's `audit.log`: the
    /// degradation path when the existing file cannot be read. Serving
    /// secrets must never be blocked by an audit IO failure.
    pub(crate) fn detached(dir: &Path) -> Self {
        AuditLog {
            path: dir.join(AUDIT_FILE),
            cap: DEFAULT_CAP,
            entries: VecDeque::new(),
        }
    }

    /// As [`AuditLog::open`], with an explicit path and retention cap
    /// (tests).
    pub fn open_with_cap(path: PathBuf, cap: usize) -> std::io::Result<Self> {        let mut entries = VecDeque::new();
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<AuditEntry>(line) {
                        Ok(entry) => entries.push_back(entry),
                        Err(e) => eprintln!(
                            "viper-core: skipping unparseable audit line in {}: {e}",
                            path.display()
                        ),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        while entries.len() > cap {
            entries.pop_front();
        }
        Ok(AuditLog {
            path,
            cap,
            entries,
        })
    }

    /// The retained entries, oldest first.
    pub fn entries(&self) -> &VecDeque<AuditEntry> {
        &self.entries
    }

    /// Number of retained entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no entries are retained.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The last `limit` retained entries, NEWEST first (the `read-audit`
    /// op's view of the rolling log).
    pub fn latest(&self, limit: usize) -> Vec<AuditEntry> {
        self.entries
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    /// Log one secret-read outcome. Appends a line when under the cap;
    /// once the log is full, rolls over: the oldest entry is dropped and
    /// the file is rewritten with exactly the last `cap` entries.
    pub fn log(&mut self, client: &str, reference: &str, result: &str) -> std::io::Result<()> {
        let entry = AuditEntry {
            time: now_ms(),
            client: client.to_string(),
            reference: reference.to_string(),
            result: result.to_string(),
        };
        let full = self.entries.len() >= self.cap;
        self.entries.push_back(entry);
        if full {
            self.entries.pop_front();
            self.rewrite()
        } else {
            self.append(self.entries.back().expect("just pushed"))
        }
    }

    fn append(&self, entry: &AuditEntry) -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        let mut line = serde_json::to_string(entry)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        line.push('\n');
        file.write_all(line.as_bytes())?;
        file.sync_all()
    }

    fn rewrite(&self) -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        for entry in &self.entries {
            let mut line = serde_json::to_string(entry)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
            line.push('\n');
            file.write_all(line.as_bytes())?;
        }
        file.sync_all()
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logged_entries_persist_and_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUDIT_FILE);
        {
            let mut log = AuditLog::open_with_cap(path.clone(), 10).unwrap();
            log.log("fp-alice", "id-1/api-key", "ok").unwrap();
            log.log("fp-bob", "id-2/token", "not-found").unwrap();
        }
        let reopened = AuditLog::open_with_cap(path.clone(), 10).unwrap();
        let entries: Vec<_> = reopened.entries().iter().collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].client, "fp-alice");
        assert_eq!(entries[0].reference, "id-1/api-key");
        assert_eq!(entries[0].result, "ok");
        assert!(entries[0].time > 0);
        assert_eq!(entries[1].result, "not-found");

        // The file is JSONL: every line parses as one entry.
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        for line in text.lines() {
            serde_json::from_str::<AuditEntry>(line).unwrap();
        }
    }

    #[test]
    fn rolls_over_to_the_last_cap_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUDIT_FILE);
        let mut log = AuditLog::open_with_cap(path.clone(), 3).unwrap();
        for i in 0..5 {
            log.log("fp", &format!("id/r{i}"), "ok").unwrap();
        }
        let names: Vec<_> = log.entries().iter().map(|e| e.reference.clone()).collect();
        assert_eq!(names, ["id/r2", "id/r3", "id/r4"]);

        // The file itself is rolled, not just memory.
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert!(!text.contains("id/r0"));
        assert!(text.contains("id/r4"));

        // Rollover survives a reopen.
        let reopened = AuditLog::open_with_cap(path, 3).unwrap();
        assert_eq!(reopened.len(), 3);
        assert_eq!(reopened.entries().front().unwrap().reference, "id/r2");
    }

    #[test]
    fn unparseable_lines_are_skipped_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(AUDIT_FILE);
        std::fs::write(&path, "garbage\n{\"time\":1,\"client\":\"c\",\"reference\":\"i/r\",\"result\":\"ok\"}\n").unwrap();
        let log = AuditLog::open_with_cap(path, 10).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log.entries().front().unwrap().client, "c");
    }

    #[test]
    fn missing_file_is_empty_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(dir.path()).unwrap();
        assert_eq!(log.len(), 0);
    }
}
