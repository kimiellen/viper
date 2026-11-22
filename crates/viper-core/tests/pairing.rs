//! Seam 2 (spec §Testing Decisions): the ticket-03 demonstration against a
//! real spawned `viper-core` daemon — unpaired client refused → out-of-band
//! approve → allowed → audit entries appear → revoke → refused again; and
//! the capability matrix (`get-exposed` cannot list or manage).

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use viper_core::audit::AuditEntry;
use viper_vault::channel::Identity;
use viper_vault::wire::{ErrorCode, Request, Response};

struct Rig {
    child: Child,
    _tmp: TempDir,
    data_dir: PathBuf,
    socket: PathBuf,
}

impl Rig {
    fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let runtime_dir = tmp.path().join("run");
        let child = Command::new(env!("CARGO_BIN_EXE_viper-core"))
            .env("XDG_DATA_HOME", &data_dir)
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("VIPER_KDF_PROFILE", "testing")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn viper-core");
        let socket = runtime_dir.join("viper/core.sock");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                break;
            }
            assert!(Instant::now() < deadline, "core did not start listening");
            std::thread::sleep(Duration::from_millis(20));
        }
        Rig {
            child,
            _tmp: tmp,
            data_dir,
            socket,
        }
    }

    fn call(&self, identity: &Identity, request: &Request) -> Response {
        viper_core::daemon::call(&self.socket, identity, request).expect("call")
    }

    fn approve(&self, caller: &Identity, fingerprint: &str) -> Response {
        self.call(
            caller,
            &Request::ApproveClient {
                fingerprint: fingerprint.into(),
            },
        )
    }

    /// Parsed audit.log entries (JSONL).
    fn audit_entries(&self) -> Vec<AuditEntry> {
        let path = self.data_dir.join("viper/audit.log");
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// The ticket-03 demo, end to end: unpaired → approved → audited →
/// revoked → refused; get-exposed cannot list.
#[test]
fn pairing_capability_audit_lifecycle() {
    let rig = Rig::start();

    // The management channel: the shim's dedicated identity (its key file
    // lives in the data dir, ADR-0003). It connects, registering pending.
    let shim = Identity::generate();
    shim.save(&rig.data_dir.join("viper/shim.identity")).unwrap();
    let shim_fp = shim.fingerprint();
    assert!(matches!(
        rig.call(&shim, &Request::Status),
        Response::Error {
            code: ErrorCode::Pending,
            ..
        }
    ));

    // Out-of-band approval while zero clients are approved (the first-run
    // bootstrap, exactly `viper-cli pairing approve <fp>`): the shim's
    // dedicated identity derives `full`.
    let approver = Identity::generate();
    assert_eq!(rig.approve(&approver, &shim_fp), Response::Ok);

    // clients.json is persisted in the data dir, binding fingerprint →
    // capability; it is a sibling of vault.json, never inside it.
    let clients: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(rig.data_dir.join("viper/clients.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(clients["clients"][&shim_fp]["state"], "approved");
    assert_eq!(clients["clients"][&shim_fp]["capability"], "full");

    // Post-bootstrap pairing admin (review fix 2): approve/revoke/list are
    // accepted from ANY same-UID local client — peercred already proves
    // the local user and the capability matrix is a management boundary,
    // not a security boundary (ADR-0003). A pending client can even
    // approve itself — the equivalent of the user typing
    // `viper-cli pairing approve <fp>`; story 20's "no silent access"
    // still holds because SOMEONE must run the approve command.
    let mallory = Identity::generate();
    assert_eq!(rig.approve(&mallory, &mallory.fingerprint()), Response::Ok);
    // …and revoke again, effective immediately (story 24).
    assert_eq!(
        rig.call(
            &mallory,
            &Request::RevokeClient {
                fingerprint: mallory.fingerprint()
            }
        ),
        Response::Ok
    );
    assert!(matches!(
        rig.call(&mallory, &Request::Status),
        Response::Error {
            code: ErrorCode::Pending,
            ..
        }
    ));

    // `pairing list` (ticket 13): the registry is discoverable from any
    // local client — fingerprints, names, states, capabilities.
    let Response::Clients { clients } = rig.call(&mallory, &Request::ListClients) else {
        panic!("list-clients must succeed for any local client")
    };
    let shim_info = clients
        .iter()
        .find(|c| c.fingerprint == shim_fp)
        .expect("the shim is listed");
    assert_eq!(shim_info.state, "approved");
    assert_eq!(shim_info.capability.as_deref(), Some("full"));
    // The revoked mallory is no longer approved (this very ListClients
    // connection re-registered it — as pending again).
    let mallory_info = clients
        .iter()
        .find(|c| c.fingerprint == mallory.fingerprint())
        .expect("mallory re-registered on reconnect");
    assert_eq!(mallory_info.state, "pending");
    assert_eq!(mallory_info.capability, None);

    // Set up a vault through the full channel.
    assert_eq!(
        rig.call(
            &shim,
            &Request::Create {
                master_password: "pw".into()
            }
        ),
        Response::Ok
    );
    let Response::PutSecret { reference } = rig.call(
        &shim,
        &Request::PutSecret {
            bookmark_title: "work email".into(),
            record_name: "api-key".into(),
            content: "s3cr3t-value".into(),
        },
    ) else {
        panic!("put-secret failed")
    };

    // An unpaired cli client gets NOTHING — not even Status (spec story 20).
    let cli = Identity::generate();
    let cli_fp = cli.fingerprint();
    for request in [
        Request::Status,
        Request::List,
        Request::Get {
            reference: reference.clone(),
            wait_seconds: None,
        },
    ] {
        assert!(
            matches!(
                rig.call(&cli, &request),
                Response::Error {
                    code: ErrorCode::Pending,
                    ..
                }
            ),
            "pending client must be refused: {request:?}"
        );
    }
    // Its fingerprint + self-reported name landed in clients.json as
    // pending (registration happened on first connect).
    let clients: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(rig.data_dir.join("viper/clients.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(clients["clients"][&cli_fp]["state"], "pending");
    assert_eq!(clients["clients"][&cli_fp]["name"], "test-client");

    // Out-of-band approval by the full client: cli derives get-exposed.
    assert_eq!(rig.approve(&shim, &cli_fp), Response::Ok);
    let clients: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(rig.data_dir.join("viper/clients.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(clients["clients"][&cli_fp]["capability"], "get-exposed");

    // The record is ⛔ by default (spec story 22, ticket 07): even an
    // approved get-exposed client is refused…
    assert!(matches!(
        rig.call(
            &cli,
            &Request::Get {
                reference: reference.clone(),
                wait_seconds: None,
            }
        ),
        Response::Error {
            code: ErrorCode::Denied,
            ..
        }
    ));
    // …until the user whitelists the fingerprint on the record (✅).
    let (bookmark_id, name) = reference.split_once('/').unwrap();
    assert_eq!(
        rig.call(
            &shim,
            &Request::SetSocketExposure {
                bookmark_id: bookmark_id.into(),
                name: name.into(),
                exposure: viper_vault::model::SocketExposure::allow(vec![cli_fp.clone()]),
            }
        ),
        Response::Ok
    );
    // Now get by 条目引用 works…
    assert_eq!(
        rig.call(
            &cli,
            &Request::Get {
                reference: reference.clone(),
            wait_seconds: None
            }
        ),
        Response::Secret {
            reference: reference.clone(),
            content: "s3cr3t-value".into()
        }
    );

    // …but the capability matrix holds: no list/enumeration, no
    // management (spec story 21; ADR-0003).
    for request in [
        Request::List,
        Request::PutSecret {
            bookmark_title: "x".into(),
            record_name: "y".into(),
            content: "z".into(),
        },
        Request::Create {
            master_password: "pw".into(),
        },
        Request::Lock,
    ] {
        assert!(
            matches!(
                rig.call(&cli, &request),
                Response::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "get-exposed client must be refused: {request:?}"
        );
    }
    // The full client CAN list (and sees plaintext metadata only).
    let Response::List { bookmarks } = rig.call(&shim, &Request::List) else {
        panic!("full client must be able to list")
    };
    assert_eq!(bookmarks.len(), 1);
    assert_eq!(bookmarks[0].title, "work email");
    assert_eq!(bookmarks[0].records.len(), 1);
    assert_eq!(bookmarks[0].records[0].name, "api-key");
    assert_eq!(
        bookmarks[0].records[0].template,
        viper_vault::wire::RecordTemplate::Secret
    );
    assert_eq!(
        format!("{}/api-key", bookmarks[0].bookmark_id),
        reference,
        "the listed metadata yields the 条目引用"
    );

    // Audit: every secret read is logged with fingerprint, 条目引用,
    // time, result — denials included (spec story 25).
    let entries = rig.audit_entries();
    let denied = entries
        .iter()
        .find(|e| e.client == cli_fp && e.result == "pending")
        .expect("the pending denial is audited");
    assert_eq!(denied.reference, reference);
    let ok = entries
        .iter()
        .find(|e| e.client == cli_fp && e.result == "ok")
        .expect("the allowed read is audited");
    assert_eq!(ok.reference, reference);
    assert!(ok.time > 0);

    // Revocation = delete the fingerprint, effective immediately
    // (spec story 24): the very next request is refused.
    assert_eq!(
        rig.call(
            &shim,
            &Request::RevokeClient {
                fingerprint: cli_fp.clone()
            }
        ),
        Response::Ok
    );
    let clients: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(rig.data_dir.join("viper/clients.json")).unwrap(),
    )
    .unwrap();
    assert!(clients["clients"].get(&cli_fp).is_none());
    assert!(matches!(
        rig.call(
            &cli,
            &Request::Get {
                reference: reference.clone(),
            wait_seconds: None
            }
        ),
        Response::Error {
            code: ErrorCode::Pending,
            ..
        }
    ));

    // The pairing/audit state never touches vault.json (spec story 43).
    // Note: the ✅ whitelist — record POLICY, synced with the vault —
    // legitimately names client fingerprints (ticket 06's socketExposure);
    // what stays local is the pairing state itself (clients.json
    // capability bindings) and the audit trail.
    let vault_text =
        std::fs::read_to_string(rig.data_dir.join("viper/vault.json")).unwrap();
    assert!(!vault_text.contains("get-exposed"));
    assert!(!vault_text.contains(&shim_fp));
    assert!(
        rig.data_dir.join("viper/clients.json").exists(),
        "pairing state is a separate local file"
    );
    assert!(
        rig.data_dir.join("viper/audit.log").exists(),
        "audit state is a separate local file"
    );
}

/// Approving a fingerprint that never connected is a clear not-found.
#[test]
fn approve_unknown_fingerprint_is_not_found() {
    let rig = Rig::start();
    let approver = Identity::generate();
    assert!(matches!(
        rig.approve(&approver, "deadbeef".repeat(8).as_str()),
        Response::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
}
