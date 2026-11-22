//! Seam 2 (spec §Testing Decisions): the wave-1 core operations over the
//! wire against a real spawned `viper-core` daemon — `touch` /
//! lastUsedAt auto-touch, settings + 自动归档, `read-audit`, tag /
//! linkedInfo CRUD and account CRUD. Unit-level coverage lives in
//! `viper_core::state` tests; this file proves the same behavior
//! end-to-end through the UDS transport, the channel crypto, the pairing
//! gate and the disk protocol.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use viper_vault::channel::Identity;
use viper_vault::model::BookmarkStatus;
use viper_vault::wire::{ErrorCode, ListBookmark, RecordInput, Request, Response};

struct CoreHandle {
    child: Child,
    _tmp: TempDir,
    data_dir: PathBuf,
    socket: PathBuf,
}

fn wait_for_core(socket: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if std::os::unix::net::UnixStream::connect(socket).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "core did not start listening");
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl CoreHandle {
    fn spawn() -> Self {
        Self::spawn_with_env(&[])
    }

    fn spawn_with_env(extra: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let runtime_dir = tmp.path().join("run");
        let config_dir = tmp.path().join("config");
        Self::spawn_on(tmp, data_dir, runtime_dir, config_dir, extra)
    }

    fn spawn_on(
        tmp: TempDir,
        data_dir: PathBuf,
        runtime_dir: PathBuf,
        config_dir: PathBuf,
        extra: &[(&str, &str)],
    ) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_viper-core"));
        command
            .env("XDG_DATA_HOME", &data_dir)
            .env("XDG_CONFIG_HOME", &config_dir)
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("VIPER_KDF_PROFILE", "testing")
            .env("VIPER_FLUSH_RETRY_MS", "100")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in extra {
            command.env(k, v);
        }
        let child = command.spawn().expect("spawn viper-core");
        let socket = runtime_dir.join("viper/core.sock");
        wait_for_core(&socket);
        CoreHandle {
            child,
            _tmp: tmp,
            data_dir,
            socket,
        }
    }

    fn call(&self, identity: &Identity, request: &Request) -> Response {
        viper_core::daemon::call(&self.socket, identity, request).expect("call")
    }

    /// The management client: the shim's dedicated identity (ADR-0003),
    /// approved through the out-of-band first-run bootstrap, with a vault
    /// created (unlocked).
    fn approved_shim_with_vault(&self) -> Identity {
        let shim = Identity::generate();
        shim.save(&self.data_dir.join("viper/shim.identity")).unwrap();
        let fp = shim.fingerprint();
        assert_eq!(
            self.call(
                &shim,
                &Request::ApproveClient {
                    fingerprint: fp.clone()
                }
            ),
            Response::Ok,
            "bootstrap approval of the shim identity"
        );
        assert_eq!(
            self.call(
                &shim,
                &Request::Create {
                    master_password: "hunter2".into()
                }
            ),
            Response::Ok
        );
        shim
    }

    fn vault_json(&self) -> String {
        std::fs::read_to_string(self.data_dir.join("viper/vault.json")).unwrap()
    }
}

impl Drop for CoreHandle {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn create_bookmark(core: &CoreHandle, id: &Identity, title: &str) -> String {
    let Response::BookmarkCreated { bookmark_id } = core.call(
        id,
        &Request::CreateBookmark {
            title: title.into(),
            remarks: String::new(),
            tags: vec![],
            linked_infos: vec![],
            urls: vec![],
        },
    ) else {
        panic!("create-bookmark {title:?} failed")
    };
    bookmark_id
}

fn list(core: &CoreHandle, id: &Identity) -> Vec<ListBookmark> {
    let Response::List { bookmarks } = core.call(id, &Request::List) else {
        panic!("list failed")
    };
    bookmarks
}

/// `touch` refreshes lastUsedAt over the wire; the implicit use paths
/// (`get`, `get-accounts`) refresh it too, and the refresh is
/// write-through to vault.json.
#[test]
fn touch_paths_refresh_last_used_at_over_the_wire() {
    let core = CoreHandle::spawn();
    let shim = core.approved_shim_with_vault();
    let bid = create_bookmark(&core, &shim, "mail");
    core.call(
        &shim,
        &Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: None,
            },
        },
    );
    let used0 = list(&core, &shim)[0].last_used_at;
    std::thread::sleep(Duration::from_millis(5));

    // Explicit touch (the extension's "opened in browser" signal).
    assert_eq!(
        core.call(
            &shim,
            &Request::Touch {
                bookmark_id: bid.clone()
            }
        ),
        Response::Ok
    );
    let used1 = list(&core, &shim)[0].last_used_at;
    assert!(used1 > used0, "touch must advance lastUsedAt");

    // Implicit: a served `get` touches too.
    std::thread::sleep(Duration::from_millis(5));
    assert!(matches!(
        core.call(
            &shim,
            &Request::Get {
                reference: format!("{bid}/api-key"),
                wait_seconds: None,
            },
        ),
        Response::Secret { .. }
    ));
    let used2 = list(&core, &shim)[0].last_used_at;
    assert!(used2 > used1, "a served get is a use");

    // Implicit: autofill (`get-accounts`) touches.
    std::thread::sleep(Duration::from_millis(5));
    assert!(matches!(
        core.call(&shim, &Request::GetAccounts { bookmark_id: bid.clone() }),
        Response::Accounts { .. }
    ));
    let used3 = list(&core, &shim)[0].last_used_at;
    assert!(used3 > used2, "autofill is a use");

    // Write-through: the vault file carries the same timestamp.
    let on_disk: serde_json::Value = serde_json::from_str(&core.vault_json()).unwrap();
    assert_eq!(
        on_disk["bookmarks"][0]["lastUsedAt"].as_u64().unwrap(),
        used3,
        "touch must be write-through"
    );

    // Touch is management-only: get-exposed clients are forbidden.
    let cli = Identity::generate();
    let cli_fp = cli.fingerprint();
    core.call(&cli, &Request::Status); // registers as pending
    assert_eq!(
        core.call(
            &shim,
            &Request::ApproveClient {
                fingerprint: cli_fp
            }
        ),
        Response::Ok
    );
    assert!(matches!(
        core.call(&cli, &Request::Touch { bookmark_id: bid }),
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

/// 自动归档 (GLOSSARY): with `autoArchiveDays` set, the scheduler archives
/// active bookmarks whose lastUsedAt is older than the threshold and
/// audit-logs the count; fresh bookmarks stay active; `0` disables the
/// scheduler entirely (it must short-circuit, else everything archives).
/// The interval is the test knob `VIPER_AUTO_ARCHIVE_MS`.
#[test]
fn auto_archive_threshold_semantics_over_the_wire() {
    let core = CoreHandle::spawn_with_env(&[("VIPER_AUTO_ARCHIVE_MS", "150")]);
    let shim = core.approved_shim_with_vault();
    // autoArchiveDays = 1: anything unused for > 1 day archives. Force a
    // stale bookmark by writing lastUsedAt straight into the vault file
    // while the core holds it... no — use the wire: create both bookmarks
    // fresh, then rewrite the stale one's timestamp via a vault.json edit
    // is racy with the running core. Instead set the threshold so "now"
    // is stale for nobody, then flip one bookmark stale by waiting? Days
    // are too coarse for a test. Use set-settings with a tiny day value
    // is impossible (u64 days). So: set autoArchiveDays = 1, and craft
    // the stale bookmark by touching the vault file BEFORE the core
    // starts — see the startup-run test below. Here: fresh bookmarks must
    // survive, and 0 must short-circuit.
    assert_eq!(
        core.call(
            &shim,
            &Request::SetSettings {
                auto_archive_days: 1,
            },
        ),
        Response::Ok
    );
    let fresh = create_bookmark(&core, &shim, "fresh");
    // Let the scheduler tick several times: a fresh bookmark stays active.
    std::thread::sleep(Duration::from_millis(500));
    let b = list(&core, &shim);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].status, BookmarkStatus::Active);
    assert_eq!(b[0].bookmark_id, fresh);

    // 0 = off: short-circuit, nothing archives even after ticks.
    assert_eq!(
        core.call(
            &shim,
            &Request::SetSettings {
                auto_archive_days: 0,
            },
        ),
        Response::Ok
    );
    assert_eq!(
        core.call(&shim, &Request::GetSettings),
        Response::Settings {
            auto_archive_days: 0,
        }
    );
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(list(&core, &shim)[0].status, BookmarkStatus::Active);
}

/// The scheduler runs at core startup: a vault whose bookmark is already
/// stale (lastUsedAt older than the threshold) is archived before the
/// first client call, and the run is audit-logged with the count.
#[test]
fn auto_archive_runs_at_startup_and_audit_logs_the_count() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let runtime_dir = tmp.path().join("run");
    let config_dir = tmp.path().join("config");

    // Boot 1 (no scheduler): create the vault, one bookmark, threshold 1d.
    let bid = {
        let tmp1 = tempfile::tempdir().unwrap();
        // Boot 1 shares tmp's dirs; the TempDir handle is only a lifetime
        // guard, so hand spawn_on a throwaway guard and keep `tmp`.
        let core = CoreHandle::spawn_on(
            tmp1,
            data_dir.clone(),
            runtime_dir.clone(),
            config_dir.clone(),
            // Long interval: boot 1 must NOT archive on its own.
            &[("VIPER_AUTO_ARCHIVE_MS", "600000")],
        );
        let shim = core.approved_shim_with_vault();
        let bid = create_bookmark(&core, &shim, "stale-site");
        assert_eq!(
            core.call(
                &shim,
                &Request::SetSettings {
                    auto_archive_days: 1,
                },
            ),
            Response::Ok
        );
        bid
        // CoreHandle::drop kills boot 1, releasing the flock.
    };

    // Make the bookmark stale: lastUsedAt 2 days back, editing the file
    // while no core is running.
    let vault_path = data_dir.join("viper/vault.json");
    let mut doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&vault_path).unwrap()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let stale = now - 2 * 86_400_000;
    for b in doc["bookmarks"].as_array_mut().unwrap() {
        b["lastUsedAt"] = serde_json::json!(stale);
    }
    std::fs::write(&vault_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

    // Boot 2 (scheduler armed): the startup run archives the stale
    // bookmark before any client call, and audit-logs the count.
    let tmp2 = tempfile::tempdir().unwrap();
    let core = CoreHandle::spawn_on(
        tmp2,
        data_dir.clone(),
        runtime_dir,
        config_dir,
        &[("VIPER_AUTO_ARCHIVE_MS", "600000")],
    );
    // Boot 1's shim.identity and clients.json persist in the shared data
    // dir, so the shim fingerprint is still approved as `full`.
    let shim = Identity::load_or_generate(&core.data_dir.join("viper/shim.identity")).unwrap();

    // Wait for the startup auto-archive run to land (it races the socket
    // bind; poll the vault state via list).
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let b = list(&core, &shim);
        if b.len() == 1 && b[0].status == BookmarkStatus::Archived {
            break;
        }
        assert!(Instant::now() < deadline, "startup auto-archive did not run");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(list(&core, &shim)[0].bookmark_id, bid);

    // The run is audited with the archived count.
    let Response::Audit { entries } = core.call(&shim, &Request::ReadAudit { limit: 100 }) else {
        panic!("read-audit failed")
    };
    let run = entries
        .iter()
        .find(|e| e.reference == "$auto-archive")
        .expect("auto-archive run must be audited");
    assert_eq!(run.result, "archived:1");
}

/// `read-audit` returns the last N entries, newest first, over the wire.
#[test]
fn read_audit_returns_rolled_entries_newest_first() {
    let core = CoreHandle::spawn();
    let shim = core.approved_shim_with_vault();
    let bid = create_bookmark(&core, &shim, "mail");
    core.call(
        &shim,
        &Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: None,
            },
        },
    );
    // Three audited reads (two ok, one not-found).
    for reference in [
        format!("{bid}/api-key"),
        format!("{bid}/api-key"),
        format!("{bid}/nope"),
    ] {
        core.call(
            &shim,
            &Request::Get {
                reference,
                wait_seconds: None,
            },
        );
    }

    let Response::Audit { entries } = core.call(&shim, &Request::ReadAudit { limit: 2 }) else {
        panic!("read-audit failed")
    };
    assert_eq!(entries.len(), 2, "limit caps the result");
    assert_eq!(entries[0].result, "not-found", "newest first");
    assert_eq!(entries[1].result, "ok");
    assert!(entries[0].time >= entries[1].time);

    // A generous limit returns everything retained.
    let Response::Audit { entries } = core.call(&shim, &Request::ReadAudit { limit: 100 }) else {
        panic!("read-audit failed")
    };
    assert_eq!(entries.len(), 3);

    // Management-only: get-exposed clients are forbidden.
    let cli = Identity::generate();
    let cli_fp = cli.fingerprint();
    core.call(&cli, &Request::Status);
    core.call(
        &shim,
        &Request::ApproveClient {
            fingerprint: cli_fp,
        },
    );
    assert!(matches!(
        core.call(&cli, &Request::ReadAudit { limit: 10 }),
        Response::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

/// Tag / linkedInfo CRUD over the wire: global uniqueness, and deleting
/// a tag/linkedInfo that bookmarks still reference is REJECTED
/// (vipper `assertNotReferenced` semantics — user decision).
#[test]
fn tag_and_linked_info_crud_over_the_wire() {
    let core = CoreHandle::spawn();
    let shim = core.approved_shim_with_vault();

    let Response::TagCreated { id: tag_id } = core.call(
        &shim,
        &Request::CreateTag {
            name: "work".into(),
            color: "blue".into(),
        },
    ) else {
        panic!("create-tag failed")
    };
    // Global name uniqueness.
    assert!(matches!(
        core.call(
            &shim,
            &Request::CreateTag {
                name: "work".into(),
                color: "red".into(),
            },
        ),
        Response::Error {
            code: ErrorCode::Duplicate,
            ..
        }
    ));

    // Reference it from a bookmark; delete is then rejected.
    let bid = create_bookmark(&core, &shim, "mail");
    assert_eq!(
        core.call(
            &shim,
            &Request::UpdateBookmark {
                bookmark_id: bid.clone(),
                title: "mail".into(),
                remarks: String::new(),
                tags: vec![viper_vault::wire::TagInput {
                    id: Some(tag_id.clone()),
                    name: "work".into(),
                    color: "blue".into(),
                }],
                linked_infos: vec![],
                urls: vec![],
            },
        ),
        Response::Ok
    );
    assert_eq!(list(&core, &shim)[0].tags.len(), 1);
    assert!(matches!(
        core.call(
            &shim,
            &Request::DeleteTag {
                id: tag_id.clone()
            }
        ),
        Response::Error {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));
    assert_eq!(
        list(&core, &shim)[0].tags.len(),
        1,
        "rejected delete keeps the reference"
    );
    // Unbind, then the delete succeeds.
    assert_eq!(
        core.call(
            &shim,
            &Request::UpdateBookmark {
                bookmark_id: bid.clone(),
                title: "mail".into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![],
            },
        ),
        Response::Ok
    );
    assert_eq!(
        core.call(
            &shim,
            &Request::DeleteTag {
                id: tag_id.clone()
            }
        ),
        Response::Ok
    );
    assert!(list(&core, &shim)[0].tags.is_empty());
    // Recreate + update (rename) keeps uniqueness excluding itself.
    let Response::TagCreated { id: tag2 } = core.call(
        &shim,
        &Request::CreateTag {
            name: "home".into(),
            color: "green".into(),
        },
    ) else {
        panic!("create-tag failed")
    };
    assert_eq!(
        core.call(
            &shim,
            &Request::UpdateTag {
                id: tag2.clone(),
                name: "home-2026".into(),
                color: "teal".into(),
            },
        ),
        Response::Ok
    );

    // Linked infos: same shape; delete of a referenced entry is rejected.
    let Response::LinkedInfoCreated { id: li_id } = core.call(
        &shim,
        &Request::CreateLinkedInfo {
            name: "backup".into(),
            value: "backup@example.com".into(),
        },
    ) else {
        panic!("create-linked-info failed")
    };
    assert!(matches!(
        core.call(
            &shim,
            &Request::CreateLinkedInfo {
                name: "backup".into(),
                value: "other".into(),
            },
        ),
        Response::Error {
            code: ErrorCode::Duplicate,
            ..
        }
    ));
    assert_eq!(
        core.call(
            &shim,
            &Request::UpdateBookmark {
                bookmark_id: bid.clone(),
                title: "mail".into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![viper_vault::wire::LinkedInfoInput {
                    id: Some(li_id.clone()),
                    name: "backup".into(),
                    value: "backup@example.com".into(),
                }],
                urls: vec![],
            },
        ),
        Response::Ok
    );
    assert!(matches!(
        core.call(&shim, &Request::DeleteLinkedInfo { id: li_id.clone() }),
        Response::Error {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));
    assert_eq!(
        core.call(
            &shim,
            &Request::UpdateBookmark {
                bookmark_id: bid.clone(),
                title: "mail".into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![],
            },
        ),
        Response::Ok
    );
    assert_eq!(
        core.call(&shim, &Request::DeleteLinkedInfo { id: li_id }),
        Response::Ok
    );
    assert!(list(&core, &shim)[0].linked_infos.is_empty());

    // Unknown ids are not-found.
    assert!(matches!(
        core.call(
            &shim,
            &Request::DeleteTag {
                id: "00000000-0000-4000-8000-000000000000".into()
            }
        ),
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
}

/// Account CRUD over the wire: create/update (by username) / delete, with
/// the password re-encrypted on every write — the vault file never holds
/// the plaintext, and two writes of the same password differ (fresh
/// nonce).
#[test]
fn account_crud_roundtrip_with_re_encryption() {
    let core = CoreHandle::spawn();
    let shim = core.approved_shim_with_vault();
    let bid = create_bookmark(&core, &shim, "mail");

    assert_eq!(
        core.call(
            &shim,
            &Request::CreateAccount {
                bookmark_id: bid.clone(),
                username: "alice".into(),
                password: "p@ss-1".into(),
            },
        ),
        Response::Ok
    );
    // Username is the per-bookmark handle: duplicates are rejected.
    assert!(matches!(
        core.call(
            &shim,
            &Request::CreateAccount {
                bookmark_id: bid.clone(),
                username: "alice".into(),
                password: "other".into(),
            },
        ),
        Response::Error {
            code: ErrorCode::Duplicate,
            ..
        }
    ));

    // Update by username: the new password is re-encrypted (fresh
    // envelope) and get-accounts serves the new value.
    let before = core.vault_json();
    assert_eq!(
        core.call(
            &shim,
            &Request::UpdateAccount {
                bookmark_id: bid.clone(),
                username: "alice".into(),
                password: "p@ss-2".into(),
            },
        ),
        Response::Ok
    );
    let after = core.vault_json();
    assert_ne!(before, after, "re-encrypted on write");
    assert!(!after.contains("p@ss-2"), "never plaintext at rest");
    let Response::Accounts { accounts, .. } =
        core.call(&shim, &Request::GetAccounts { bookmark_id: bid.clone() })
    else {
        panic!("get-accounts failed")
    };
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].password, "p@ss-2");

    // Re-writing the SAME password still produces a fresh nonce.
    assert_eq!(
        core.call(
            &shim,
            &Request::UpdateAccount {
                bookmark_id: bid.clone(),
                username: "alice".into(),
                password: "p@ss-2".into(),
            },
        ),
        Response::Ok
    );
    assert_ne!(core.vault_json(), after, "fresh nonce per encryption");

    // Unknown username / unknown bookmark are not-found.
    assert!(matches!(
        core.call(
            &shim,
            &Request::UpdateAccount {
                bookmark_id: bid.clone(),
                username: "bob".into(),
                password: "x".into(),
            },
        ),
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    // Delete by username.
    assert_eq!(
        core.call(
            &shim,
            &Request::DeleteAccount {
                bookmark_id: bid.clone(),
                username: "alice".into(),
            },
        ),
        Response::Ok
    );
    let Response::Accounts { accounts, .. } =
        core.call(&shim, &Request::GetAccounts { bookmark_id: bid })
    else {
        panic!("get-accounts failed")
    };
    assert!(accounts.is_empty());
}

/// Account writes are NOT audited (only secret READS are — consistent
/// with save-login); read-audit after account CRUD shows no write
/// entries.
#[test]
fn account_writes_are_not_audited() {
    let core = CoreHandle::spawn();
    let shim = core.approved_shim_with_vault();
    let bid = create_bookmark(&core, &shim, "mail");
    for request in [
        Request::CreateAccount {
            bookmark_id: bid.clone(),
            username: "alice".into(),
            password: "p@ss".into(),
        },
        Request::UpdateAccount {
            bookmark_id: bid.clone(),
            username: "alice".into(),
            password: "p@ss2".into(),
        },
        Request::DeleteAccount {
            bookmark_id: bid,
            username: "alice".into(),
        },
    ] {
        assert_eq!(core.call(&shim, &request), Response::Ok);
    }
    let Response::Audit { entries } = core.call(&shim, &Request::ReadAudit { limit: 100 }) else {
        panic!("read-audit failed")
    };
    assert!(
        entries.is_empty(),
        "account writes are not audited (reads only), got {entries:?}"
    );
}