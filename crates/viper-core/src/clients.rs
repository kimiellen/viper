//! Pairing registry (DESIGN.md §3, §8; ADR-0003): `clients.json` binds
//! client fingerprints to a user-given name, a pairing state, and — once
//! approved — a capability level. It lives as a local file in the core data
//! directory: never inside vault.json, never synced (spec story 43).
//!
//! New clients are registered as **pending** on first connect and get
//! NOTHING until approved. Approval is out-of-band
//! (`viper-cli pairing approve <fingerprint>`); revocation deletes the
//! fingerprint and is effective immediately. The capability is derived at
//! approval time, never claimed by the client: the shim's dedicated
//! identity (the `shim.identity` key file in the data directory) maps to
//! [`Capability::Full`]; every other client maps to
//! [`Capability::GetExposed`].
//!
//! This matrix is a management boundary, not a security boundary
//! (ADR-0003): same-UID malware is outside its threat model.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use viper_vault::channel::Identity;
use viper_vault::{Error, Result};

/// File name inside the data directory (DESIGN.md §11.3).
pub const CLIENTS_FILE: &str = "clients.json";

/// Client capability level (GLOSSARY: 能力矩阵), bound at approval time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    /// Full read/write + management operations. The shim's dedicated
    /// identity is the ONLY full client (ADR-0003).
    Full,
    /// `get` by 条目引用 only; no list/enumeration, no management.
    GetExposed,
    /// `status` + `unlock` only — the PAM pass-through channel
    /// (DESIGN.md §7.2, bound to the `pam.identity` fingerprint). No
    /// secret reads at all: the PAM module only ever delivers the
    /// captured login password.
    SessionUnlock,
}

/// Pairing state of a registered client.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientState {
    /// Registered on first connect; gets NOTHING until approved.
    Pending,
    /// Out-of-band approved; the bound capability applies.
    Approved,
}

/// One registered client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRecord {
    /// User-given display name (self-reported at registration).
    pub name: String,
    pub state: ClientState,
    /// Bound at approval; always `None` while pending.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<Capability>,
}

/// The pairing registry: in-memory state write-through to `clients.json`.
pub struct ClientRegistry {
    path: PathBuf,
    clients: BTreeMap<String, ClientRecord>,
}

impl std::fmt::Debug for ClientRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientRegistry")
            .field("path", &self.path)
            .field("clients", &self.clients)
            .finish()
    }
}

impl ClientRegistry {
    /// Load `clients.json` from the data directory; a missing file is an
    /// empty registry. A corrupt file is a hard error (failing closed: no
    /// client is silently re-paired or dropped).
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join(CLIENTS_FILE);
        let clients = match std::fs::read_to_string(&path) {
            Ok(text) => {
                let file: ClientsFile = serde_json::from_str(&text).map_err(|e| {
                    Error::Parse(format!("{} failed to parse: {e}", path.display()))
                })?;
                file.clients
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(Error::Io(e)),
        };
        Ok(ClientRegistry { path, clients })
    }

    /// Look up a registered client by fingerprint.
    pub fn get(&self, fingerprint: &str) -> Option<&ClientRecord> {
        self.clients.get(fingerprint)
    }

    /// An empty registry bound to the data directory — the fail-closed
    /// companion to [`ClientRegistry::load`]: when `clients.json` is
    /// corrupt, the core keeps an empty in-memory registry (no client is
    /// served) and never writes over the bad file.
    pub fn empty(dir: &Path) -> Self {
        ClientRegistry {
            path: dir.join(CLIENTS_FILE),
            clients: BTreeMap::new(),
        }
    }

    /// The capability of an approved client; `None` for unknown or
    /// pending clients.
    pub fn capability_of(&self, fingerprint: &str) -> Option<Capability> {
        self.clients.get(fingerprint).and_then(|r| {
            (r.state == ClientState::Approved)
                .then_some(r.capability)
                .flatten()
        })
    }

    /// Number of approved clients (drives the out-of-band bootstrap rule).
    pub fn approved_count(&self) -> usize {
        self.clients
            .values()
            .filter(|r| r.state == ClientState::Approved)
            .count()
    }

    /// All registered clients, sorted by fingerprint (BTreeMap order) —
    /// the `pairing list` projection.
    pub fn list(&self) -> impl Iterator<Item = (&str, &ClientRecord)> {
        self.clients.iter().map(|(fp, r)| (fp.as_str(), r))
    }

    /// First-connect registration: unknown fingerprints enter as pending
    /// (DESIGN.md §3). Re-connecting pending clients may refresh their
    /// self-reported name; approved clients keep the approved record.
    pub fn register(&mut self, fingerprint: &str, name: &str) -> Result<()> {
        match self.clients.get_mut(fingerprint) {
            Some(record) => {
                if record.state == ClientState::Pending && record.name != name {
                    record.name = name.to_string();
                    self.save()?;
                }
            }
            None => {
                self.clients.insert(
                    fingerprint.to_string(),
                    ClientRecord {
                        name: name.to_string(),
                        state: ClientState::Pending,
                        capability: None,
                    },
                );
                self.save()?;
            }
        }
        Ok(())
    }

    /// Approve a registered client, binding its capability. The capability
    /// is derived by the caller (core), never claimed by the client.
    /// Approving an already-approved client re-binds idempotently.
    pub fn approve(&mut self, fingerprint: &str, capability: Capability) -> Result<Capability> {
        let Some(record) = self.clients.get_mut(fingerprint) else {
            return Err(Error::InvalidRequest(format!(
                "no registered client with fingerprint {fingerprint:?}"
            )));
        };
        record.state = ClientState::Approved;
        record.capability = Some(capability);
        self.save()?;
        Ok(capability)
    }

    /// Revoke a client: delete the fingerprint (DESIGN.md §3). Effective
    /// immediately — subsequent requests find no record. Returns `false`
    /// when the fingerprint was not registered.
    pub fn revoke(&mut self, fingerprint: &str) -> Result<bool> {
        if self.clients.remove(fingerprint).is_none() {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Write-through persistence: tmp + fsync + atomic rename + dir fsync,
    /// mirroring the vault disk protocol (DESIGN.md §6.2), minus `.bak`
    /// (clients.json is a per-device security record, not the vault).
    fn save(&self) -> Result<()> {
        let file = ClientsFile {
            clients: self.clients.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&file).map_err(|e| Error::Serialize(e.to_string()))?;
        atomic_write(&self.path, &bytes)
    }
}

/// On-disk shape: a JSON object keyed by fingerprint (BTreeMap keeps the
/// serialization deterministic).
#[derive(Serialize, Deserialize)]
struct ClientsFile {
    clients: BTreeMap<String, ClientRecord>,
}

/// The fingerprint of the shim's dedicated identity, read from the
/// `shim.identity` key file in the data directory (ADR-0003). Read lazily
/// at approval time: the file is created by the shim before its first
/// connect, which may be after the core booted. `None` when the shim has
/// never run (or the file is unreadable — it then simply cannot approve
/// as `full`).
pub fn shim_fingerprint(dir: &Path) -> Option<String> {
    identity_fingerprint(dir, "shim.identity")
}

/// The fingerprint of the PAM channel's dedicated identity, read from the
/// `pam.identity` key file in the data directory (DESIGN.md §7.2). Same
/// lazy-read semantics as [`shim_fingerprint`]: `None` until the deploy
/// script generates the identity.
pub fn pam_fingerprint(dir: &Path) -> Option<String> {
    identity_fingerprint(dir, "pam.identity")
}

fn identity_fingerprint(dir: &Path, file: &str) -> Option<String> {
    let path = dir.join(file);
    let bytes = std::fs::read(&path).ok()?;
    let raw: [u8; 32] = bytes.try_into().ok()?;
    let identity = Identity::from_raw(raw);
    Some(identity.fingerprint())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".clients.json.{}.tmp", std::process::id()));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent() {
            std::fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP_A: &str = "aaaa1111";
    const FP_B: &str = "bbbb2222";

    fn registry() -> (ClientRegistry, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        (ClientRegistry::load(dir.path()).unwrap(), dir)
    }

    #[test]
    fn first_connect_registers_pending_with_name() {
        let (mut reg, _dir) = registry();
        assert_eq!(reg.get(FP_A), None);
        reg.register(FP_A, "alice's cli").unwrap();
        assert_eq!(
            reg.get(FP_A),
            Some(&ClientRecord {
                name: "alice's cli".into(),
                state: ClientState::Pending,
                capability: None,
            })
        );
        // Pending clients hold no capability.
        assert_eq!(reg.capability_of(FP_A), None);
        assert_eq!(reg.approved_count(), 0);
    }

    #[test]
    fn reregister_pending_refreshes_name_but_stays_pending() {
        let (mut reg, _dir) = registry();
        reg.register(FP_A, "old name").unwrap();
        reg.register(FP_A, "new name").unwrap();
        assert_eq!(reg.get(FP_A).unwrap().name, "new name");
        assert_eq!(reg.get(FP_A).unwrap().state, ClientState::Pending);
    }

    #[test]
    fn approve_binds_capability_and_persists() {
        let (mut reg, dir) = registry();
        reg.register(FP_A, "alice").unwrap();
        reg.register(FP_B, "bob").unwrap();

        assert_eq!(reg.approve(FP_A, Capability::GetExposed).unwrap(), Capability::GetExposed);
        assert_eq!(reg.approve(FP_B, Capability::Full).unwrap(), Capability::Full);
        assert_eq!(reg.capability_of(FP_A), Some(Capability::GetExposed));
        assert_eq!(reg.capability_of(FP_B), Some(Capability::Full));
        assert_eq!(reg.approved_count(), 2);
        // Re-registration after approval must not demote or rename.
        reg.register(FP_A, "renamed").unwrap();
        assert_eq!(reg.get(FP_A).unwrap().name, "alice");
        assert_eq!(reg.capability_of(FP_A), Some(Capability::GetExposed));

        // Write-through: a fresh load sees the same state.
        let reloaded = ClientRegistry::load(dir.path()).unwrap();
        assert_eq!(reloaded.get(FP_A), reg.get(FP_A));
        assert_eq!(reloaded.get(FP_B), reg.get(FP_B));
        assert!(dir.path().join(CLIENTS_FILE).exists());
        // Never inside vault.json: the pairing file is a sibling.
        assert!(!std::fs::read_to_string(dir.path().join(CLIENTS_FILE))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn approve_unknown_fingerprint_fails() {
        let (mut reg, _dir) = registry();
        assert!(reg.approve("nope", Capability::GetExposed).is_err());
    }

    #[test]
    fn revoke_deletes_fingerprint_and_persists() {
        let (mut reg, dir) = registry();
        reg.register(FP_A, "alice").unwrap();
        reg.approve(FP_A, Capability::GetExposed).unwrap();

        assert!(reg.revoke(FP_A).unwrap());
        assert_eq!(reg.get(FP_A), None);
        assert_eq!(reg.capability_of(FP_A), None);
        assert!(!reg.revoke(FP_A).unwrap(), "second revoke is a no-op");

        let reloaded = ClientRegistry::load(dir.path()).unwrap();
        assert_eq!(reloaded.get(FP_A), None);
    }

    #[test]
    fn missing_file_is_empty_registry() {
        let dir = tempfile::tempdir().unwrap();
        let reg = ClientRegistry::load(dir.path()).unwrap();
        assert_eq!(reg.approved_count(), 0);
    }

    #[test]
    fn empty_registry_serves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let reg = ClientRegistry::empty(dir.path());
        assert_eq!(reg.approved_count(), 0);
        assert_eq!(reg.get(FP_A), None);
        assert_eq!(reg.capability_of(FP_A), None);
    }

    #[test]
    fn corrupt_clients_json_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CLIENTS_FILE), "{ not json").unwrap();
        assert!(ClientRegistry::load(dir.path()).is_err());
    }
}
