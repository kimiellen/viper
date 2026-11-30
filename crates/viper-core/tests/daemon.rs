//! Seam 2 (spec §Testing Decisions): the wire protocol against a real
//! spawned `viper-core` daemon on a temp socket.
//!
//! Enforced here: the channel handshake, the peercred pid check, pairing
//! registration basics (ticket 03), and the lock semantics. The full
//! pairing/capability/audit lifecycle lives in `tests/pairing.rs`.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use viper_vault::channel::{self, Identity};
use viper_vault::wire::{ErrorCode, Request, Response, UnlockMode, VaultState};

struct CoreHandle {
    child: Child,
    _tmp: TempDir,
    data_dir: PathBuf,
    socket: PathBuf,
}

/// Poll until the daemon accepts connections (a stale socket file from a
/// previous core is not enough).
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
        Self::spawn_in(tmp)
    }

    fn spawn_in(tmp: TempDir) -> Self {
        let data_dir = tmp.path().join("data");
        let runtime_dir = tmp.path().join("run");
        let child = Command::new(env!("CARGO_BIN_EXE_viper-core"))
            .env("XDG_DATA_HOME", &data_dir)
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            // Test-only fast KDF; production defaults are exercised in
            // viper-vault's crypto tests.
            .env("VIPER_KDF_PROFILE", "testing")
            // Fast iron-rule-2 retry loop so tests don't wait seconds.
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

    /// An identity holding the shim's dedicated key file (ADR-0003): the
    /// capability derivation binds it `full`. The identity connects once
    /// (registering pending) and approves itself through the out-of-band
    /// first-run bootstrap (`ApproveClient` while zero clients are
    /// approved — exactly what `viper-cli pairing approve` does on a
    /// fresh deployment).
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

fn put(core: &CoreHandle, id: &Identity, title: &str, name: &str, content: &str) -> String {
    let Response::PutSecret { reference } = core.call(
        id,
        &Request::PutSecret {
            bookmark_title: title.into(),
            record_name: name.into(),
            content: content.into(),
        },
    ) else {
        panic!("put-secret failed")
    };
    reference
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

/// As [`get`], but bounded: `get --wait N` semantics (spec story 10) —
/// the fetch queues at most `seconds` while locked/prompt-pending.
fn get_waiting(core: &CoreHandle, id: &Identity, reference: &str, seconds: u64) -> Response {
    core.call(
        id,
        &Request::Get {
            reference: reference.into(),
            wait_seconds: Some(seconds),
        },
    )
}

#[test]
fn full_lifecycle_over_the_wire() {
    let core = CoreHandle::spawn();
    // The management client: shim identity, approved out-of-band.
    let alice = core.approved_shim();

    // First run: no vault, awaiting creation (DESIGN.md §3 首跑序列).
    assert_eq!(
        core.call(&alice, &Request::Status),
        Response::Status {
            state: VaultState::NoVault,
            unlock_mode: UnlockMode::Manual
        }
    );
    assert!(matches!(
        get(&core, &alice, "x/y"),
        Response::Error {
            code: ErrorCode::NoVault,
            ..
        }
    ));

    // Create the vault (sets the master password); starts unlocked.
    assert_eq!(
        core.call(
            &alice,
            &Request::Create {
                master_password: "hunter2".into()
            }
        ),
        Response::Ok
    );
    assert_eq!(
        core.call(&alice, &Request::Status),
        Response::Status {
            state: VaultState::Unlocked,
            unlock_mode: UnlockMode::Manual
        }
    );

    // Put a secret, fetch it back by 条目引用.
    let reference = put(&core, &alice, "work email", "api-key", "s3cr3t-value");
    assert_eq!(
        get(&core, &alice, &reference),
        Response::Secret {
            reference: reference.clone(),
            content: "s3cr3t-value".into()
        }
    );

    // A second local client (different identity) is pending and gets
    // NOTHING until out-of-band approval (ticket 03).
    let bob = Identity::generate();
    assert!(matches!(
        get(&core, &bob, &reference),
        Response::Error {
            code: ErrorCode::Pending,
            ..
        }
    ));

    // Lock: secret fetches now QUEUE (§7.4, ticket 07) instead of
    // erroring — a bounded wait surfaces the clear wait-timeout code.
    assert_eq!(core.call(&alice, &Request::Lock), Response::Ok);
    let err = get_waiting(&core, &alice, &reference, 1);
    assert!(
        matches!(
            err,
            Response::Error {
                code: ErrorCode::WaitTimeout,
                ..
            }
        ),
        "locked get must queue then time out, got {err:?}"
    );

    // Wrong password is a clear rejection; the vault stays locked.
    assert!(matches!(
        core.call(
            &alice,
            &Request::Unlock {
                master_password: "hunter3".into()
            }
        ),
        Response::Error {
            code: ErrorCode::WrongPassword,
            ..
        }
    ));
    assert!(matches!(
        get_waiting(&core, &alice, &reference, 1),
        Response::Error {
            code: ErrorCode::WaitTimeout,
            ..
        }
    ));

    // Right password unlocks; the secret is back.
    assert_eq!(
        core.call(
            &alice,
            &Request::Unlock {
                master_password: "hunter2".into()
            }
        ),
        Response::Ok
    );
    assert!(matches!(
        get(&core, &alice, &reference),
        Response::Secret { .. }
    ));
}

#[test]
fn peer_lying_about_its_pid_is_rejected() {
    let core = CoreHandle::spawn();
    let identity = Identity::generate();
    let mut stream = std::os::unix::net::UnixStream::connect(&core.socket).unwrap();
    // The kernel reports our real pid via SO_PEERCRED; claiming a different
    // one in $peer.hello must get the connection dropped.
    let fake_pid = std::process::id().wrapping_add(1);
    let mut session = channel::client_handshake(&mut stream, &identity, fake_pid, "liar")
        .expect("handshake itself completes; rejection follows");
    let plaintext = serde_json::to_vec(&Request::Status).unwrap();
    let packet = session.seal(&plaintext).unwrap();
    channel::write_json_frame(&mut stream, &packet).ok();
    let result: viper_vault::Result<viper_vault::wire::Packet> =
        channel::read_json_frame(&mut stream);
    assert!(result.is_err(), "lying peer must be cut off");
}

#[cfg(unix)]
#[test]
fn failed_write_is_retried_by_the_daemon_until_the_disk_recovers() {
    // Iron rule 2 end-to-end (spec story 29): a failed write-through keeps
    // the daemon alive and serving from memory; the background retry loop
    // persists the change once the disk recovers — no client action needed.
    use std::os::unix::fs::PermissionsExt;

    let core = CoreHandle::spawn();
    // Approved full client (shim identity, ADR-0003): pending clients are
    // refused everything by the pairing gate (ticket 03).
    let alice = core.approved_shim();
    core.call(
        &alice,
        &Request::Create {
            master_password: "hunter2".into(),
        },
    );
    let vault_json = core.data_dir.join("viper/vault.json");
    let bytes_before = std::fs::read(&vault_json).unwrap();

    // The disk "fills up": no new files (tmp, .bak) can be created.
    let vault_dir = core.data_dir.join("viper");
    std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let err = core.call(
        &alice,
        &Request::PutSecret {
            bookmark_title: "b".into(),
            record_name: "n".into(),
            content: "kept-in-memory".into(),
        },
    );
    assert!(
        matches!(
            err,
            Response::Error {
                code: ErrorCode::DiskWrite,
                ..
            }
        ),
        "the failed write must be reported, got {err:?}"
    );

    // The daemon is alive, still unlocked, and the on-disk vault is
    // untouched (the change lives in memory only).
    assert_eq!(
        core.call(&alice, &Request::Status),
        Response::Status {
            state: VaultState::Unlocked,
            unlock_mode: UnlockMode::Manual
        }
    );
    assert_eq!(std::fs::read(&vault_json).unwrap(), bytes_before);

    // The disk recovers; the retry loop flushes without any client action.
    std::fs::set_permissions(&vault_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let flushed = loop {
        let bytes = std::fs::read(&vault_json).unwrap();
        if bytes != bytes_before {
            break bytes; // the retry persisted the in-memory change
        }
        assert!(
            Instant::now() < deadline,
            "the retry loop never flushed the pending change"
        );
        std::thread::sleep(Duration::from_millis(100));
    };

    // The flushed vault is intact and really contains the once-failed write.
    let vault = viper_vault::ser::parse(&String::from_utf8(flushed).unwrap()).unwrap();
    assert_eq!(vault.bookmarks.len(), 1);
    assert_eq!(vault.bookmarks[0].title, "b");
    assert_eq!(vault.bookmarks[0].records[0].name(), "n");
}

#[test]
fn corrupt_vault_at_startup_is_read_only_error_state() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(data_dir.join("viper")).unwrap();
    std::fs::write(
        data_dir.join("viper/vault.json"),
        "<<<<<<< HEAD\nconflicted",
    )
    .unwrap();
    let core = CoreHandle::spawn_in(tmp);
    let alice = core.approved_shim();

    assert_eq!(
        core.call(&alice, &Request::Status),
        Response::Status {
            state: VaultState::Corrupt,
            unlock_mode: UnlockMode::Manual
        }
    );
    // Iron rule 1: writes are refused and the bad file is never overwritten.
    assert!(matches!(
        core.call(
            &alice,
            &Request::Create {
                master_password: "pw".into()
            }
        ),
        Response::Error {
            code: ErrorCode::Corrupt,
            ..
        }
    ));
    assert_eq!(
        std::fs::read_to_string(core.data_dir.join("viper/vault.json")).unwrap(),
        "<<<<<<< HEAD\nconflicted"
    );
}

#[test]
fn vault_survives_core_restart() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let runtime_dir = tmp.path().join("run");
    // The shim identity key file persists in the data dir across restarts;
    // the approved pairing (clients.json) must survive too.
    let alice = Identity::generate();
    std::fs::create_dir_all(data_dir.join("viper")).unwrap();
    alice.save(&data_dir.join("viper/shim.identity")).unwrap();

    let reference = {
        let mut child = Command::new(env!("CARGO_BIN_EXE_viper-core"))
            .env("XDG_DATA_HOME", &data_dir)
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("VIPER_KDF_PROFILE", "testing")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let socket = runtime_dir.join("viper/core.sock");
        wait_for_core(&socket);
        let call = |req: &Request| viper_core::daemon::call(&socket, &alice, req).unwrap();
        assert_eq!(
            call(&Request::ApproveClient {
                fingerprint: alice.fingerprint(),
            }),
            Response::Ok,
            "bootstrap approval"
        );
        call(&Request::Create {
            master_password: "pw".into(),
        });
        let Response::PutSecret { reference } = call(&Request::PutSecret {
            bookmark_title: "b".into(),
            record_name: "n".into(),
            content: "persisted".into(),
        }) else {
            panic!("put failed")
        };
        child.kill().ok();
        child.wait().ok();
        reference
    };

    // Second boot: the vault loads locked; the client is still approved
    // (no re-pairing needed); unlock + get recover the secret.
    let socket = runtime_dir.join("viper/core.sock");
    std::fs::remove_file(&socket).ok(); // stale socket from the killed core
    let mut child = Command::new(env!("CARGO_BIN_EXE_viper-core"))
        .env("XDG_DATA_HOME", &data_dir)
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .env("XDG_RUNTIME_DIR", &runtime_dir)
        .env("VIPER_KDF_PROFILE", "testing")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for_core(&socket);
    let call = |req: &Request| viper_core::daemon::call(&socket, &alice, req).unwrap();
    assert_eq!(
        call(&Request::Status),
        Response::Status {
            state: VaultState::Locked,
            unlock_mode: UnlockMode::Manual
        }
    );
    // The vault boots locked: a bounded get queues and times out
    // (§7.4 queueing, ticket 07).
    assert!(matches!(
        call(&Request::Get {
            reference: reference.clone(),
            wait_seconds: Some(1)
        }),
        Response::Error {
            code: ErrorCode::WaitTimeout,
            ..
        }
    ));
    assert_eq!(
        call(&Request::Unlock {
            master_password: "pw".into()
        }),
        Response::Ok
    );
    assert!(matches!(
        call(&Request::Get {
            reference,
            wait_seconds: None
        }),
        Response::Secret { content, .. } if content == "persisted"
    ));
    child.kill().ok();
    child.wait().ok();
}

#[test]
fn unlock_mode_config_is_reported_in_status() {
    // DESIGN.md §7: the core boots with the unlock mode from
    // $XDG_CONFIG_HOME/viper/unlock.mode and reports it in `status`.
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("config/viper");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("unlock.mode"), "login\n").unwrap();
    let core = CoreHandle::spawn_in(tmp);
    let alice = core.approved_shim();
    assert_eq!(
        core.call(&alice, &Request::Status),
        Response::Status {
            state: VaultState::NoVault,
            unlock_mode: UnlockMode::Login
        }
    );
}

#[test]
fn set_unlock_mode_over_the_wire() {
    // DESIGN.md §7: `set-unlock-mode` persists the config file and takes
    // effect immediately; the login switch verifies the submitted
    // password against the CURRENT vault key.
    let tmp = tempfile::tempdir().unwrap();
    let config = tmp.path().join("config/viper/unlock.mode");
    let core = CoreHandle::spawn_in(tmp);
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
    // Wrong password: wrong-password, nothing written, mode unchanged.
    assert!(matches!(
        core.call(
            &alice,
            &Request::SetUnlockMode {
                mode: UnlockMode::Login,
                master_password: "hunter3".into()
            }
        ),
        Response::Error {
            code: ErrorCode::WrongPassword,
            ..
        }
    ));
    assert!(!config.exists());
    // The right password (== the master key) switches and persists.
    assert_eq!(
        core.call(
            &alice,
            &Request::SetUnlockMode {
                mode: UnlockMode::Login,
                master_password: "hunter2".into()
            }
        ),
        Response::Ok
    );
    assert_eq!(std::fs::read_to_string(&config).unwrap(), "login\n");
    assert_eq!(
        core.call(&alice, &Request::Status),
        Response::Status {
            state: VaultState::Unlocked,
            unlock_mode: UnlockMode::Login
        }
    );
}
