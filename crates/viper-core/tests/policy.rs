//! Seam 2 (spec §Testing Decisions): the 三态放行 policy, tokens and
//! locked-state queueing against a real spawned `viper-core` daemon
//! (spec stories 9–10, 22–23; ticket 07).
//!
//! Covered here:
//! - locked-queue → unlock → resume per record policy (✅ auto-token);
//! - 🔔 approve (token issued, no re-prompt within TTL) and deny;
//! - ✅ auto-token + TTL expiry (test knob `VIPER_TOKEN_TTL_MS`) +
//!   wipe-on-lock;
//! - ⛔ refused (audited);
//! - `--wait` semantics on the wire: bounded queue → `wait-timeout`.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use viper_vault::channel::Identity;
use viper_vault::model::{ExposureMode, SocketExposure};
use viper_vault::wire::{ErrorCode, Request, Response};

struct Rig {
    child: Child,
    _tmp: TempDir,
    data_dir: PathBuf,
    socket: PathBuf,
}

impl Rig {
    /// Spawn a daemon; `token_ttl_ms` sets the test-only TTL knob.
    fn spawn(token_ttl_ms: Option<u64>) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let runtime_dir = tmp.path().join("run");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_viper-core"));
        cmd.env("XDG_DATA_HOME", &data_dir)
            .env("XDG_CONFIG_HOME", tmp.path().join("config"))
            .env("XDG_RUNTIME_DIR", &runtime_dir)
            .env("VIPER_KDF_PROFILE", "testing")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(ms) = token_ttl_ms {
            cmd.env("VIPER_TOKEN_TTL_MS", ms.to_string());
        }
        let child = cmd.spawn().expect("spawn viper-core");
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

    /// The approved `full` client (shim identity, ADR-0003 bootstrap).
    fn approved_shim(&self) -> Identity {
        let shim = Identity::generate();
        std::fs::create_dir_all(self.data_dir.join("viper")).unwrap();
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
            "bootstrap approval"
        );
        shim
    }

    /// An approved `get-exposed` cli client (registered on first connect,
    /// approved by the full client). The identity is also saved under the
    /// temp dir so background threads can load a second handle to the
    /// same keypair (`Identity` is not `Clone`).
    fn approved_cli(&self, shim: &Identity) -> Identity {
        let cli = Identity::generate();
        cli.save(&self._tmp.path().join("cli.identity")).unwrap();
        // First connect registers the fingerprint as pending.
        assert!(matches!(
            self.call(&cli, &Request::Status),
            Response::Error {
                code: ErrorCode::Pending,
                ..
            }
        ));
        assert_eq!(
            self.call(
                shim,
                &Request::ApproveClient {
                    fingerprint: cli.fingerprint(),
                }
            ),
            Response::Ok
        );
        cli
    }

    /// A second handle to the approved cli identity (for background
    /// threads).
    fn cli_handle(&self) -> Identity {
        Identity::load_or_generate(&self._tmp.path().join("cli.identity")).unwrap()
    }

    /// Unlocked vault with one secret record; returns its 条目引用.
    fn provision(&self, shim: &Identity) -> String {
        assert_eq!(
            self.call(
                shim,
                &Request::Create {
                    master_password: "pw".into()
                }
            ),
            Response::Ok
        );
        let Response::PutSecret { reference } = self.call(
            shim,
            &Request::PutSecret {
                bookmark_title: "work email".into(),
                record_name: "api-key".into(),
                content: "s3cr3t-value".into(),
            },
        ) else {
            panic!("put-secret failed")
        };
        reference
    }

    fn set_exposure(&self, shim: &Identity, reference: &str, exposure: SocketExposure) {
        let (bookmark_id, name) = reference.split_once('/').unwrap();
        assert_eq!(
            self.call(
                shim,
                &Request::SetSocketExposure {
                    bookmark_id: bookmark_id.into(),
                    name: name.into(),
                    exposure,
                }
            ),
            Response::Ok
        );
    }

    fn audit_results(&self) -> Vec<String> {
        let text =
            std::fs::read_to_string(self.data_dir.join("viper/audit.log")).unwrap_or_default();
        text.lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["result"].to_string())
            .map(|s| s.trim_matches('"').to_string())
            .collect()
    }

    fn pending_prompts(&self, shim: &Identity) -> Vec<viper_vault::wire::PromptInfo> {
        let Response::Prompts { prompts } = self.call(shim, &Request::PendingPrompts) else {
            panic!("pending-prompts failed")
        };
        prompts
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

fn get(reference: &str, wait_seconds: Option<u64>) -> Request {
    Request::Get {
        reference: reference.into(),
        wait_seconds,
    }
}

/// Run a (blocking) get on a thread; returns the join handle.
fn get_in_background(
    socket: PathBuf,
    identity: Identity,
    reference: String,
    wait_seconds: Option<u64>,
) -> std::thread::JoinHandle<Response> {
    std::thread::spawn(move || {
        viper_core::daemon::call(&socket, &identity, &get(&reference, wait_seconds))
            .expect("background get call")
    })
}

#[test]
fn locked_fetch_queues_and_resumes_on_unlock() {
    let rig = Rig::spawn(None);
    let shim = rig.approved_shim();
    let cli = rig.approved_cli(&shim);
    let reference = rig.provision(&shim);
    rig.set_exposure(
        &shim,
        &reference,
        SocketExposure::allow(vec![cli.fingerprint()]),
    );
    assert_eq!(rig.call(&shim, &Request::Lock), Response::Ok);

    // The dsh-startup demo (ticket 07): a background tool fetches while
    // locked — it hangs, it does not crash…
    let pending = get_in_background(rig.socket.clone(), rig.cli_handle(), reference.clone(), None);
    std::thread::sleep(Duration::from_millis(300));
    assert!(!pending.is_finished(), "locked fetch must queue, not error");

    // …and proceeds once the user unlocks (✅ policy → auto token).
    assert_eq!(
        rig.call(
            &shim,
            &Request::Unlock {
                master_password: "pw".into()
            }
        ),
        Response::Ok
    );
    let response = pending.join().unwrap();
    assert!(
        matches!(
            response,
            Response::Secret { ref content, .. } if content == "s3cr3t-value"
        ),
        "queued fetch resumed after unlock, got {response:?}"
    );
}

#[test]
fn wait_bounded_fetch_times_out_clearly() {
    let rig = Rig::spawn(None);
    let shim = rig.approved_shim();
    let cli = rig.approved_cli(&shim);
    let reference = rig.provision(&shim);
    rig.set_exposure(
        &shim,
        &reference,
        SocketExposure::allow(vec![cli.fingerprint()]),
    );
    assert_eq!(rig.call(&shim, &Request::Lock), Response::Ok);

    let started = Instant::now();
    let response = rig.call(&cli, &get(&reference, Some(1)));
    assert!(
        matches!(
            response,
            Response::Error {
                code: ErrorCode::WaitTimeout,
                ..
            }
        ),
        "bounded wait must fail with wait-timeout, got {response:?}"
    );
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(1), "waited the full bound");
    assert!(elapsed < Duration::from_secs(5), "and not much longer");
    // The timeout is audited (spec story 25).
    assert_eq!(rig.audit_results().last().unwrap(), "wait-timeout");
}

#[test]
fn deny_state_is_refused_and_audited() {
    let rig = Rig::spawn(None);
    let shim = rig.approved_shim();
    let cli = rig.approved_cli(&shim);
    let reference = rig.provision(&shim);
    // Default ⛔: refused immediately (no queue), with a clear code…
    let response = rig.call(&cli, &get(&reference, None));
    assert!(
        matches!(
            response,
            Response::Error {
                code: ErrorCode::Denied,
                ..
            }
        ),
        "⛔ record must be unreachable, got {response:?}"
    );
    // …and audited (spec stories 22, 25). The full client is unaffected.
    assert_eq!(rig.audit_results().last().unwrap(), "denied");
    assert!(matches!(
        rig.call(&shim, &get(&reference, None)),
        Response::Secret { .. }
    ));
}

#[test]
fn ask_state_prompts_the_extension_approve_and_deny() {
    let rig = Rig::spawn(None);
    let shim = rig.approved_shim();
    let cli = rig.approved_cli(&shim);
    let cli_fp = cli.fingerprint();
    let reference = rig.provision(&shim);
    rig.set_exposure(
        &shim,
        &reference,
        SocketExposure {
            mode: ExposureMode::Ask,
            clients: vec![],
        },
    );

    // The fetch queues; the extension (polled over the shim channel,
    // ticket 07's documented flow) sees the prompt.
    let pending = get_in_background(rig.socket.clone(), rig.cli_handle(), reference.clone(), Some(30));
    let prompts = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let prompts = rig.pending_prompts(&shim);
            if !prompts.is_empty() {
                break prompts;
            }
            assert!(Instant::now() < deadline, "prompt never surfaced");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    assert_eq!(prompts.len(), 1);
    assert_eq!(prompts[0].client, cli_fp);
    assert_eq!(prompts[0].reference, reference);

    // Deny: the queued fetch fails with a clear, audited refusal.
    assert_eq!(
        rig.call(
            &shim,
            &Request::ResolvePrompt {
                id: prompts[0].id.clone(),
                allow: false,
            }
        ),
        Response::Ok
    );
    let response = pending.join().unwrap();
    assert!(
        matches!(
            response,
            Response::Error {
                code: ErrorCode::Denied,
                ..
            }
        ),
        "denied prompt must refuse the fetch, got {response:?}"
    );

    // Approve this time: token issued, the fetch serves — and repeats
    // within the TTL do NOT re-prompt (spec stories 22–23).
    let pending = get_in_background(rig.socket.clone(), rig.cli_handle(), reference.clone(), Some(30));
    let prompts = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let prompts = rig.pending_prompts(&shim);
            if !prompts.is_empty() {
                break prompts;
            }
            assert!(Instant::now() < deadline, "prompt never surfaced");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    assert_eq!(
        rig.call(
            &shim,
            &Request::ResolvePrompt {
                id: prompts[0].id.clone(),
                allow: true,
            }
        ),
        Response::Ok
    );
    let response = pending.join().unwrap();
    assert!(
        matches!(response, Response::Secret { ref content, .. } if content == "s3cr3t-value"),
        "approved prompt must serve, got {response:?}"
    );
    // Within the TTL: straight through, no new prompt.
    assert!(matches!(
        rig.call(&cli, &get(&reference, None)),
        Response::Secret { .. }
    ));
    assert!(rig.pending_prompts(&shim).is_empty());
    // The whole flow is attributable in the audit log.
    let results = rig.audit_results();
    for expected in ["prompt-asked", "prompt-denied", "denied", "prompt-approved", "token-issued"]
    {
        assert!(results.iter().any(|r| r == expected), "missing {expected} in {results:?}");
    }
}

#[test]
fn allow_state_token_expires_with_ttl_and_is_wiped_on_lock() {
    // Test knob: 400ms token TTL.
    let rig = Rig::spawn(Some(400));
    let shim = rig.approved_shim();
    let cli = rig.approved_cli(&shim);
    let reference = rig.provision(&shim);
    rig.set_exposure(
        &shim,
        &reference,
        SocketExposure::allow(vec![cli.fingerprint()]),
    );

    // First fetch: policy grant + token issuance; second: the token serves.
    assert!(matches!(
        rig.call(&cli, &get(&reference, None)),
        Response::Secret { .. }
    ));
    assert!(matches!(
        rig.call(&cli, &get(&reference, None)),
        Response::Secret { .. }
    ));
    assert_eq!(rig.audit_results(), ["token-issued", "ok", "ok-token"]);

    // TTL expiry: past 400ms the policy re-applies and a fresh token is
    // issued.
    std::thread::sleep(Duration::from_millis(500));
    assert!(matches!(
        rig.call(&cli, &get(&reference, None)),
        Response::Secret { .. }
    ));
    assert_eq!(
        rig.audit_results(),
        ["token-issued", "ok", "ok-token", "token-issued", "ok"]
    );

    // Wipe on lock (spec story 23): after lock + unlock the token is
    // gone, the policy re-applies (✅ → fresh token).
    assert_eq!(rig.call(&shim, &Request::Lock), Response::Ok);
    assert_eq!(
        rig.call(
            &shim,
            &Request::Unlock {
                master_password: "pw".into()
            }
        ),
        Response::Ok
    );
    assert!(matches!(
        rig.call(&cli, &get(&reference, None)),
        Response::Secret { .. }
    ));
    assert_eq!(
        rig.audit_results(),
        [
            "token-issued",
            "ok",
            "ok-token",
            "token-issued",
            "ok",
            "token-issued",
            "ok"
        ]
    );
}

#[test]
fn queued_fetch_resumes_per_policy_after_unlock() {
    // A 🔔 fetch queued while locked: on unlock it raises its prompt
    // (✅ would auto-issue; digest ambiguity #5 resolved as re-raise).
    let rig = Rig::spawn(None);
    let shim = rig.approved_shim();
    let _cli = rig.approved_cli(&shim);
    let reference = rig.provision(&shim);
    rig.set_exposure(
        &shim,
        &reference,
        SocketExposure {
            mode: ExposureMode::Ask,
            clients: vec![],
        },
    );
    assert_eq!(rig.call(&shim, &Request::Lock), Response::Ok);

    let pending = get_in_background(rig.socket.clone(), rig.cli_handle(), reference.clone(), Some(30));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!pending.is_finished());
    // Unlock: the fetch wakes, the 🔔 policy raises a prompt…
    assert_eq!(
        rig.call(
            &shim,
            &Request::Unlock {
                master_password: "pw".into()
            }
        ),
        Response::Ok
    );
    let prompts = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let prompts = rig.pending_prompts(&shim);
            if !prompts.is_empty() {
                break prompts;
            }
            assert!(Instant::now() < deadline, "prompt never surfaced after unlock");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    // …approval releases it.
    assert_eq!(
        rig.call(
            &shim,
            &Request::ResolvePrompt {
                id: prompts[0].id.clone(),
                allow: true,
            }
        ),
        Response::Ok
    );
    let response = pending.join().unwrap();
    assert!(
        matches!(response, Response::Secret { ref content, .. } if content == "s3cr3t-value"),
        "got {response:?}"
    );
}
