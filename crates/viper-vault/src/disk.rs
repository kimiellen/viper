//! Atomic disk protocol (DESIGN.md §6).
//!
//! Write path: validate the model (iron rule 3) -> deterministic
//! serialization -> keep the previous good copy as `vault.json.bak` ->
//! write `.vault.json.<pid>.tmp` (0600) -> fsync(tmp) -> atomic rename over
//! `vault.json` -> fsync(dir). A `flock` on `vault.lock` guarantees a
//! single writer (defense against a second core instance).
//!
//! Iron rule 1: [`VaultStore::load`] surfaces parse failures; nothing here
//! ever creates or overwrites a vault implicitly.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;

use crate::error::{Error, Result};
use crate::model::Vault;
use crate::ser;

const VAULT_FILE: &str = "vault.json";
const BAK_FILE: &str = "vault.json.bak";
const LOCK_FILE: &str = "vault.lock";

/// Test-only crash-injection switch (DESIGN.md §6.4, spec story 27). When
/// set to one of `after-bak`, `after-tmp-write`, `after-tmp-fsync`,
/// `after-rename`, `after-dir-fsync`, the process aborts instantly (no
/// destructors, like kill -9) the moment that write step completes.
/// Production runs must leave it unset; anyone able to set the writer's
/// environment is already inside the threat model's accepted boundary
/// (same-UID, DESIGN.md §13).
pub const CRASH_AT_ENV: &str = "VIPER_CRASH_AT";

/// Fire the crash-injection hook if `step` is armed (see [`CRASH_AT_ENV`]).
fn crash_point(step: &str) {
    if std::env::var(CRASH_AT_ENV).as_deref() == Ok(step) {
        std::process::abort();
    }
}

/// An exclusive-writer handle on a vault directory. The flock is held for
/// the lifetime of the handle and released on drop.
pub struct VaultStore {
    dir: PathBuf,
    _lock: File,
}

impl std::fmt::Debug for VaultStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultStore")
            .field("dir", &self.dir)
            .finish()
    }
}

impl Drop for VaultStore {
    fn drop(&mut self) {
        // Release the writer flock explicitly instead of relying on the
        // lock file's close(): recent kernels defer the final fput (and
        // with it the lock teardown) to a workqueue, so the flock can
        // outlive close() by tens of microseconds. A restart that reopens
        // the same data directory in that window — a fast daemon restart,
        // or the reboot tests — then spuriously fails with Error::Locked.
        // LOCK_UN removes the lock synchronously, in this syscall.
        let _ = self._lock.unlock();
    }
}

impl VaultStore {
    /// Open `dir` as a vault directory, creating it if needed, and acquire
    /// the single-writer flock. Fails with [`Error::Locked`] if another
    /// writer holds it.
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let lock_path = dir.join(LOCK_FILE);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        lock.try_lock_exclusive().map_err(|e| {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                Error::Locked
            } else {
                Error::Io(e)
            }
        })?;
        // The flock guarantees no live writer, so any tmp file here belongs
        // to a crashed one (DESIGN.md §6.4 crash-injection): remove it.
        clean_stale_tmps(dir);
        Ok(VaultStore {
            dir: dir.to_path_buf(),
            _lock: lock,
        })
    }

    /// Path of the vault file itself.
    pub fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT_FILE)
    }

    /// The data directory (also home of the per-device security records:
    /// `clients.json`, `audit.log`, `shim.identity` — DESIGN.md §11.3).
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Whether a vault file exists.
    pub fn exists(&self) -> bool {
        self.vault_path().is_file()
    }

    /// Clear local vault data (ADR-0001 恢复合同 step 1: the user holds a
    /// plaintext export and starts over with a new master password).
    /// Removes `vault.json` and `vault.json.bak`; missing files are fine.
    /// Per-device security records (`clients.json`, `audit.log`,
    /// `shim.identity`) are NOT touched.
    pub fn destroy(&self) -> Result<()> {
        for path in [self.vault_path(), self.dir.join(BAK_FILE)] {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
        Ok(())
    }

    /// Read and parse the vault. Parse failure is a stall (iron rule 1):
    /// the error propagates and the file is left untouched.
    pub fn load(&self) -> Result<Vault> {
        let bytes = std::fs::read_to_string(self.vault_path())?;
        ser::parse(&bytes)
    }

    /// Write the vault atomically (write-through, DESIGN.md §6.2). The
    /// model is fully validated before a single byte is written (iron
    /// rule 3). The previous good copy is kept as `vault.json.bak`.
    pub fn store(&self, vault: &Vault) -> Result<()> {
        // Iron rule 3: validate first, write nothing on failure.
        vault.validate()?;
        let bytes = ser::serialize(vault)?;

        let vault_path = self.vault_path();
        let bak_path = self.dir.join(BAK_FILE);
        let tmp_path = self
            .dir
            .join(format!(".{VAULT_FILE}.{}.tmp", std::process::id()));

        let result = self.store_inner(&bytes, &vault_path, &bak_path, &tmp_path);
        if result.is_err() {
            // Best-effort cleanup; never leave a stray tmp that a later
            // rename could trip over.
            let _ = std::fs::remove_file(&tmp_path);
        }
        result
    }

    fn store_inner(
        &self,
        bytes: &str,
        vault_path: &Path,
        bak_path: &Path,
        tmp_path: &Path,
    ) -> Result<()> {
        // Keep the previous good copy as .bak before the rename.
        if vault_path.is_file() {
            std::fs::copy(vault_path, bak_path)?;
            fsync_file(bak_path)?;
        }
        crash_point("after-bak");

        // Write tmp in the same directory (same filesystem for the rename),
        // owner-only from the start.
        let mut tmp = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        tmp.write_all(bytes.as_bytes())?;
        crash_point("after-tmp-write");
        tmp.sync_all()?; // fsync(tmp)
        crash_point("after-tmp-fsync");
        drop(tmp);

        std::fs::rename(tmp_path, vault_path)?; // atomic replace
        crash_point("after-rename");
        fsync_dir(&self.dir)?; // dir fsync: persist the rename
        crash_point("after-dir-fsync");
        Ok(())
    }
}

/// Remove `.vault.json.*.tmp` leftovers from a crashed writer. Callers must
/// hold the flock. Best-effort: a removal failure is not fatal to opening
/// (the next successful write truncates away any same-pid name anyway).
fn clean_stale_tmps(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.starts_with(&format!(".{VAULT_FILE}.")) && name.ends_with(".tmp") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn fsync_file(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn fsync_dir(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}
