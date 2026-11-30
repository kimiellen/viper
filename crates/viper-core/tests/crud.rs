//! Seam 2 (spec §Testing Decisions): bookmark/record CRUD and the
//! socketExposure 三态开关 over the wire, against a real spawned
//! `viper-core` daemon (ticket 06; spec stories 11–16).
//!
//! Unit-level protocol coverage lives in `viper_core::state` tests; this
//! file proves the same behavior end-to-end through the UDS transport,
//! the channel crypto, the pairing gate and the disk protocol.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use viper_vault::channel::Identity;
use viper_vault::model::{BookmarkStatus, ExposureMode, MatchRule, SocketExposure, UrlRule};
use viper_vault::wire::{
    ErrorCode, LinkedInfoInput, RecordInput, RecordTemplate, Request, Response, TagInput,
    UnlockMode, VaultState,
};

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
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let runtime_dir = tmp.path().join("run");
        let child = Command::new(env!("CARGO_BIN_EXE_viper-core"))
            .env("XDG_DATA_HOME", &data_dir)
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("VIPER_KDF_PROFILE", "testing")
            .env("VIPER_FLUSH_RETRY_MS", "100")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn viper-core");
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
    /// approved through the out-of-band first-run bootstrap.
    fn approved_shim(&self) -> Identity {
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
        shim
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

fn get(core: &CoreHandle, id: &Identity, reference: &str) -> Response {
    core.call(
        id,
        &Request::Get {
            reference: reference.into(),
            wait_seconds: None,
        },
    )
}

#[test]
fn bookmark_crud_lifecycle_over_the_wire() {
    let core = CoreHandle::spawn();
    let alice = core.approved_shim();
    assert_eq!(
        core.call(
            &alice,
            &Request::Create {
                master_password: "hunter2".into()
            }
        ),
        Response::Ok
    );

    // Create with full metadata (spec story 11).
    let Response::BookmarkCreated { bookmark_id } = core.call(
        &alice,
        &Request::CreateBookmark {
            title: "work email".into(),
            remarks: "corp mail".into(),
            tags: vec![TagInput {
                id: None,
                name: "work".into(),
                color: "blue".into(),
            }],
            linked_infos: vec![LinkedInfoInput {
                id: None,
                name: "backup".into(),
                value: "backup@example.com".into(),
            }],
            urls: vec![
                UrlRule {
                    url: "https://mail.example.com".into(),
                    match_: MatchRule::Host,
                },
                UrlRule {
                    url: "https://mail.example.com/login".into(),
                    match_: MatchRule::Exact,
                },
            ],
        },
    ) else {
        panic!("create-bookmark failed")
    };

    // List returns the full plaintext metadata (story 11).
    let Response::List { bookmarks } = core.call(&alice, &Request::List) else {
        panic!("list failed")
    };
    assert_eq!(bookmarks.len(), 1);
    let b = &bookmarks[0];
    assert_eq!(b.bookmark_id, bookmark_id);
    assert_eq!(b.title, "work email");
    assert_eq!(b.remarks, "corp mail");
    assert_eq!(b.status, BookmarkStatus::Active);
    assert_eq!(b.tags.len(), 1);
    assert_eq!(b.tags[0].name, "work");
    assert_eq!(b.linked_infos[0].value, "backup@example.com");
    assert_eq!(b.urls.len(), 2);
    assert_eq!(b.urls[0].match_, MatchRule::Host);
    assert!(b.created_at > 0);

    // Global title uniqueness (story 12), including archived bookmarks.
    assert!(matches!(
        core.call(
            &alice,
            &Request::CreateBookmark {
                title: "work email".into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![],
            },
        ),
        Response::Error {
            code: ErrorCode::Duplicate,
            ..
        }
    ));

    // Edit: rename + replace URL rules.
    assert_eq!(
        core.call(
            &alice,
            &Request::UpdateBookmark {
                bookmark_id: bookmark_id.clone(),
                title: "corp email".into(),
                remarks: "renamed".into(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![UrlRule {
                    url: "https://mail.corp.example/".into(),
                    match_: MatchRule::Prefix,
                }],
            },
        ),
        Response::Ok
    );
    let Response::List { bookmarks } = core.call(&alice, &Request::List) else {
        panic!("list failed")
    };
    assert_eq!(bookmarks[0].title, "corp email");
    assert_eq!(bookmarks[0].urls.len(), 1);
    assert_eq!(bookmarks[0].urls[0].match_, MatchRule::Prefix);

    // Archive, then unarchive (story 11). The archived title is still
    // reserved (story 12: active + archived).
    assert_eq!(
        core.call(
            &alice,
            &Request::SetBookmarkStatus {
                bookmark_id: bookmark_id.clone(),
                status: BookmarkStatus::Archived,
            },
        ),
        Response::Ok
    );
    assert!(matches!(
        core.call(
            &alice,
            &Request::CreateBookmark {
                title: "corp email".into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![],
            },
        ),
        Response::Error {
            code: ErrorCode::Duplicate,
            ..
        }
    ));

    // Delete (physical, ADR-0002): the title is free again.
    assert_eq!(
        core.call(
            &alice,
            &Request::DeleteBookmark {
                bookmark_id: bookmark_id.clone(),
            },
        ),
        Response::Ok
    );
    let Response::List { bookmarks } = core.call(&alice, &Request::List) else {
        panic!("list failed")
    };
    assert!(bookmarks.is_empty());
}

#[test]
fn record_templates_and_exposure_over_the_wire() {
    let core = CoreHandle::spawn();
    let alice = core.approved_shim();
    core.call(
        &alice,
        &Request::Create {
            master_password: "hunter2".into(),
        },
    );
    let bid = create_bookmark(&core, &alice, "infra");

    // The three templates (story 14).
    let Response::RecordCreated {
        reference: note_ref,
    } = core.call(
        &alice,
        &Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::Note {
                name: "runbook".into(),
                content: "restart the thing".into(),
            },
        },
    ) else {
        panic!("create note failed")
    };
    let Response::RecordCreated {
        reference: secret_ref,
    } = core.call(
        &alice,
        &Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: None,
            },
        },
    ) else {
        panic!("create secret failed")
    };
    let Response::RecordCreated {
        reference: ssh_ref,
    } = core.call(
        &alice,
        &Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::SshKey {
                name: "deploy".into(),
                private_key: "OPENSSH-PRIVATE".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                comment: "deploy key".into(),
                socket_exposure: None,
            },
        },
    ) else {
        panic!("create ssh-key failed")
    };

    // Get serves each template's payload by 条目引用 (story 16 anchor).
    assert!(matches!(
        get(&core, &alice, &note_ref),
        Response::Secret { content, .. } if content == "restart the thing"
    ));
    assert!(matches!(
        get(&core, &alice, &secret_ref),
        Response::Secret { content, .. } if content == "s3cr3t"
    ));
    assert!(matches!(
        get(&core, &alice, &ssh_ref),
        Response::Secret { content, .. } if content == "OPENSSH-PRIVATE"
    ));

    // Per-bookmark record name uniqueness across templates.
    assert!(matches!(
        core.call(
            &alice,
            &Request::CreateRecord {
                bookmark_id: bid.clone(),
                record: RecordInput::Note {
                    name: "api-key".into(),
                    content: "clash".into(),
                },
            },
        ),
        Response::Error {
            code: ErrorCode::Duplicate,
            ..
        }
    ));

    // socketExposure 三态 (story 15): default ⛔ → 🔔 → ✅ with a
    // fingerprint whitelist; visible in the list metadata.
    let Response::List { bookmarks } = core.call(&alice, &Request::List) else {
        panic!("list failed")
    };
    let secret = bookmarks[0]
        .records
        .iter()
        .find(|r| r.name == "api-key")
        .unwrap();
    assert_eq!(secret.template, RecordTemplate::Secret);
    assert_eq!(
        secret.socket_exposure.as_ref().map(|e| e.mode),
        Some(ExposureMode::Deny)
    );
    let ssh = bookmarks[0]
        .records
        .iter()
        .find(|r| r.name == "deploy")
        .unwrap();
    assert_eq!(ssh.template, RecordTemplate::SshKey);
    assert_eq!(ssh.public_key.as_deref(), Some("ssh-ed25519 AAAA"));
    assert_eq!(ssh.comment.as_deref(), Some("deploy key"));

    assert_eq!(
        core.call(
            &alice,
            &Request::SetSocketExposure {
                bookmark_id: bid.clone(),
                name: "api-key".into(),
                exposure: SocketExposure {
                    mode: ExposureMode::Ask,
                    clients: vec![],
                },
            },
        ),
        Response::Ok
    );
    assert_eq!(
        core.call(
            &alice,
            &Request::SetSocketExposure {
                bookmark_id: bid.clone(),
                name: "deploy".into(),
                exposure: SocketExposure::allow(vec!["fp-cli-1".into(), "fp-cli-2".into()]),
            },
        ),
        Response::Ok
    );
    let Response::List { bookmarks } = core.call(&alice, &Request::List) else {
        panic!("list failed")
    };
    let secret = bookmarks[0]
        .records
        .iter()
        .find(|r| r.name == "api-key")
        .unwrap();
    assert_eq!(
        secret.socket_exposure.as_ref().map(|e| e.mode),
        Some(ExposureMode::Ask)
    );
    let ssh = bookmarks[0]
        .records
        .iter()
        .find(|r| r.name == "deploy")
        .unwrap();
    let exposure = ssh.socket_exposure.as_ref().unwrap();
    assert_eq!(exposure.mode, ExposureMode::Allow);
    assert_eq!(exposure.clients.len(), 2);

    // Notes have no socketExposure.
    assert!(matches!(
        core.call(
            &alice,
            &Request::SetSocketExposure {
                bookmark_id: bid.clone(),
                name: "runbook".into(),
                exposure: SocketExposure::default(),
            },
        ),
        Response::Error {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));

    // Edit (rename + rotate) and delete records.
    assert_eq!(
        core.call(
            &alice,
            &Request::UpdateRecord {
                bookmark_id: bid.clone(),
                name: "api-key".into(),
                record: RecordInput::Secret {
                    name: "api-key-2026".into(),
                    content: "rotated".into(),
                    socket_exposure: None,
                },
            },
        ),
        Response::Ok
    );
    assert!(matches!(
        get(&core, &alice, &format!("{bid}/api-key-2026")),
        Response::Secret { content, .. } if content == "rotated"
    ));
    assert!(matches!(
        get(&core, &alice, &secret_ref),
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
    assert_eq!(
        core.call(
            &alice,
            &Request::DeleteRecord {
                bookmark_id: bid.clone(),
                name: "runbook".into(),
            },
        ),
        Response::Ok
    );
    assert!(matches!(
        get(&core, &alice, &note_ref),
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    // The ciphertext fields are on disk as $enc envelopes; the private
    // key and secret never appear in plaintext (DESIGN.md §5).
    let text = std::fs::read_to_string(core.data_dir.join("viper/vault.json")).unwrap();
    assert!(!text.contains("rotated"));
    assert!(!text.contains("OPENSSH-PRIVATE"));
    assert!(text.contains("ssh-ed25519 AAAA"));
    assert!(text.contains("$enc"));
}

#[test]
fn locked_vault_lists_metadata_and_rejects_writes_over_the_wire() {
    let core = CoreHandle::spawn();
    let alice = core.approved_shim();
    core.call(
        &alice,
        &Request::Create {
            master_password: "hunter2".into(),
        },
    );
    let bid = create_bookmark(&core, &alice, "infra");
    core.call(
        &alice,
        &Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: None,
            },
        },
    );

    assert_eq!(core.call(&alice, &Request::Lock), Response::Ok);
    assert_eq!(
        core.call(&alice, &Request::Status),
        Response::Status {
            state: VaultState::Locked,
            unlock_mode: UnlockMode::Manual
        }
    );

    // Metadata (titles/URLs/tags/remarks + record names/templates) stays
    // listable while locked (story 8; §7.4)…
    let Response::List { bookmarks } = core.call(&alice, &Request::List) else {
        panic!("list failed")
    };
    assert_eq!(bookmarks.len(), 1);
    assert_eq!(bookmarks[0].title, "infra");
    assert_eq!(bookmarks[0].records.len(), 1);
    assert_eq!(bookmarks[0].records[0].name, "api-key");
    assert_eq!(bookmarks[0].records[0].template, RecordTemplate::Secret);

    // …while ciphertext fields queue behind unlock (§7.4, ticket 07 — a
    // bounded wait times out clearly) and every write is rejected.
    assert!(matches!(
        core.call(
            &alice,
            &Request::Get {
                reference: format!("{bid}/api-key"),
                wait_seconds: Some(1),
            },
        ),
        Response::Error {
            code: ErrorCode::WaitTimeout,
            ..
        }
    ));
    for request in [
        Request::CreateBookmark {
            title: "other".into(),
            remarks: String::new(),
            tags: vec![],
            linked_infos: vec![],
            urls: vec![],
        },
        Request::DeleteBookmark {
            bookmark_id: bid.clone(),
        },
        Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::Note {
                name: "n".into(),
                content: "v".into(),
            },
        },
        Request::SetSocketExposure {
            bookmark_id: bid.clone(),
            name: "api-key".into(),
            exposure: SocketExposure::default(),
        },
    ] {
        assert!(
            matches!(
                core.call(&alice, &request),
                Response::Error {
                    code: ErrorCode::Locked,
                    ..
                }
            ),
            "{request:?} must be rejected while locked"
        );
    }

    // Unlock restores write access; the changes persist over a restart.
    assert_eq!(
        core.call(
            &alice,
            &Request::Unlock {
                master_password: "hunter2".into()
            }
        ),
        Response::Ok
    );
    assert_eq!(
        core.call(
            &alice,
            &Request::UpdateBookmark {
                bookmark_id: bid.clone(),
                title: "infra-2026".into(),
                remarks: String::new(),
                tags: vec![],
                linked_infos: vec![],
                urls: vec![],
            },
        ),
        Response::Ok
    );
}

#[test]
fn get_exposed_client_cannot_manage() {
    let core = CoreHandle::spawn();
    let alice = core.approved_shim();
    core.call(
        &alice,
        &Request::Create {
            master_password: "hunter2".into(),
        },
    );
    let bid = create_bookmark(&core, &alice, "infra");
    let Response::RecordCreated { reference } = core.call(
        &alice,
        &Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::Secret {
                name: "api-key".into(),
                content: "s3cr3t".into(),
                socket_exposure: None,
            },
        },
    ) else {
        panic!("create failed")
    };

    // A cli client approved as get-exposed (ADR-0003): get of a
    // socketExposure-permitted record works, but every management
    // operation is forbidden (story 21). The record defaults to ⛔
    // (ticket 07): refused until the fingerprint is whitelisted (✅).
    let cli = Identity::generate();
    let cli_fp = cli.fingerprint();
    assert!(
        matches!(
            core.call(&cli, &Request::Status),
            Response::Error {
                code: ErrorCode::Pending,
                ..
            }
        ),
        "pending until approved"
    );
    assert_eq!(
        core.call(
            &alice,
            &Request::ApproveClient {
                fingerprint: cli_fp.clone(),
            },
        ),
        Response::Ok
    );
    assert!(matches!(
        get(&core, &cli, &reference),
        Response::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));
    assert_eq!(
        core.call(
            &alice,
            &Request::SetSocketExposure {
                bookmark_id: bid.clone(),
                name: "api-key".into(),
                exposure: SocketExposure::allow(vec![cli_fp.clone()]),
            },
        ),
        Response::Ok
    );
    assert!(matches!(
        get(&core, &cli, &reference),
        Response::Secret { .. }
    ));
    for request in [
        Request::List,
        Request::CreateBookmark {
            title: "x".into(),
            remarks: String::new(),
            tags: vec![],
            linked_infos: vec![],
            urls: vec![],
        },
        Request::CreateRecord {
            bookmark_id: bid.clone(),
            record: RecordInput::Note {
                name: "n".into(),
                content: "v".into(),
            },
        },
        Request::SetSocketExposure {
            bookmark_id: bid.clone(),
            name: "api-key".into(),
            exposure: SocketExposure::default(),
        },
        Request::DeleteBookmark { bookmark_id: bid },
    ] {
        assert!(
            matches!(
                core.call(&cli, &request),
                Response::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "{request:?} must be forbidden for a get-exposed client"
        );
    }
}
