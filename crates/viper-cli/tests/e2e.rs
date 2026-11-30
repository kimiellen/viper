//! Seam 2 end-to-end (spec §Testing Decisions): the real `viper-cli`
//! binary against the real `viper-core` daemon on a temp socket.
//!
//! Ticket 03 changed the loop: the cli identity is `get-exposed` (get by
//! 条目引用 only, ADR-0003), so `create`/`unlock`/`lock`/`list` run
//! through the shim channel (protocol level here; the shim binary is a
//! later ticket). The cli binary's job: `get`, and the out-of-band
//! `pairing approve`/`revoke`.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use viper_vault::channel::Identity;
use viper_vault::wire::{Request, Response};

struct Rig {
    _tmp: TempDir,
    core: Child,
    socket: PathBuf,
    data_home: PathBuf,
    runtime_dir: PathBuf,
    shim: Identity,
}

impl Rig {
    fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let data_home = tmp.path().join("data-home");
        let runtime_dir = tmp.path().join("run");
        // The shim's dedicated identity key file (ADR-0003) lives in the
        // data dir; deployed by the (later-ticket) shim itself.
        std::fs::create_dir_all(data_home.join("viper")).unwrap();
        let shim = Identity::generate();
        shim.save(&data_home.join("viper/shim.identity")).unwrap();
        let core = Command::new(viper_core_bin())
            .env("XDG_DATA_HOME", &data_home)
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
            _tmp: tmp,
            core,
            socket,
            data_home,
            runtime_dir,
            shim,
        }
    }

    /// Run the real viper-cli binary with the rig's environment.
    fn cli(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_viper-cli"))
            .args(args)
            .env("XDG_DATA_HOME", &self.data_home)
            .env("XDG_CONFIG_HOME", self.data_home.join("../config"))
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn viper-cli");
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Protocol-level call through the shim channel (`full` capability).
    fn shim_call(&self, request: &Request) -> Response {
        viper_core::daemon::call(&self.socket, &self.shim, request).unwrap()
    }

    /// The fingerprint of the cli binary's identity (created on its first
    /// invocation).
    fn cli_fingerprint(&self) -> String {
        Identity::load_or_generate(&self.data_home.join("viper/cli.identity"))
            .unwrap()
            .fingerprint()
    }

    /// Full setup: approve the shim (via the cli binary, exercising the
    /// out-of-band bootstrap), create the vault, put one secret; returns
    /// the 条目引用.
    fn provision(&self) -> String {
        // The shim registers (first connect: pending, refused).
        assert!(matches!(
            self.shim_call(&Request::Status),
            Response::Error { .. }
        ));
        // Out-of-band approval through the real cli binary — the first-run
        // bootstrap (zero approved clients), exactly the deployed flow.
        let out = self.cli(&["pairing", "approve", &self.shim.fingerprint()], "");
        assert!(
            out.status.success(),
            "pairing approve failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            self.shim_call(&Request::Create {
                master_password: "pw".into(),
            }),
            Response::Ok
        );
        let Response::PutSecret { reference } = self.shim_call(&Request::PutSecret {
            bookmark_title: "work email".into(),
            record_name: "api-key".into(),
            content: "s3cr3t-value".into(),
        }) else {
            panic!("put-secret failed")
        };
        reference
    }

    fn approve(&self, fingerprint: &str) {
        assert_eq!(
            self.shim_call(&Request::ApproveClient {
                fingerprint: fingerprint.into(),
            }),
            Response::Ok
        );
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.core.kill().ok();
        self.core.wait().ok();
    }
}

/// The workspace builds both binaries into the same target dir.
fn viper_core_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_viper-cli"))
        .parent()
        .unwrap()
        .join("viper-core")
}

#[test]
fn cli_get_loop_with_pairing_and_capability_matrix() {
    let rig = Rig::start();
    let reference = rig.provision();

    // The cli identity key exists, owner-only (DESIGN.md §3), and is
    // registered pending: get is refused with an actionable message.
    let identity_path: &Path = &rig.data_home.join("viper/cli.identity");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(identity_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "identity private key must be 0600");
    }
    let out = rig.cli(&["get", &reference], "");
    assert!(!out.status.success(), "pending get must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pending pairing approval"),
        "clear rejection, got: {stderr}"
    );

    // Out-of-band approval (via the full channel): the cli identity is
    // bound get-exposed.
    rig.approve(&rig.cli_fingerprint());

    // The record is ⛔ by default (spec story 22, ticket 07): approved
    // yet refused, with an actionable message.
    let out = rig.cli(&["get", &reference], "");
    assert!(!out.status.success(), "⛔ get must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("⛔"), "clear denial, got: {stderr}");

    // ✅ whitelist the cli fingerprint on the record (extension path:
    // here at protocol level through the shim).
    let (bookmark_id, name) = reference.split_once('/').unwrap();
    assert_eq!(
        rig.shim_call(&Request::SetSocketExposure {
            bookmark_id: bookmark_id.into(),
            name: name.into(),
            exposure: viper_vault::model::SocketExposure::allow(vec![rig.cli_fingerprint()]),
        }),
        Response::Ok
    );
    let out = rig.cli(&["get", &reference], "");
    assert!(
        out.status.success(),
        "get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Stable-interface contract (ADR-0004): stdout is the secret VERBATIM,
    // byte-exact — no added trailing newline (PEM keys end in one already).
    assert_eq!(out.stdout, b"s3cr3t-value");

    // Capability matrix: get-exposed means get-only — no list, no
    // create/unlock/lock (spec story 21).
    for args in [
        vec!["list"],
        vec!["create"],
        vec!["lock"],
        vec!["unlock"],
    ] {
        let out = rig.cli(&args, "pw\n");
        assert!(!out.status.success(), "{args:?} must fail for get-exposed");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("get-exposed"),
            "{args:?}: clear capability rejection, got: {stderr}"
        );
    }

    // The full channel drives the vault lifecycle. Locked fetches QUEUE
    // (§7.4, spec story 9): a `--wait 1` fetch fails with a clear timeout…
    assert_eq!(rig.shim_call(&Request::Lock), Response::Ok);
    let started = Instant::now();
    let out = rig.cli(&["get", "--wait", "1", &reference], "");
    assert!(!out.status.success(), "--wait must fail while locked");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("timed out after 1s"),
        "clear wait-timeout error, got: {stderr}"
    );
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert!(started.elapsed() < Duration::from_secs(10));

    // …while an unbounded fetch blocks until unlock and then succeeds —
    // the dsh-startup-script demo (ticket 07): get in the background,
    // unlock later, the script proceeds with the key.
    let out = std::thread::scope(|scope| {
        let handle = scope.spawn(|| rig.cli(&["get", &reference], ""));
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            rig.shim_call(&Request::Unlock {
                master_password: "pw".into(),
            }),
            Response::Ok
        );
        handle.join().unwrap()
    });
    assert!(
        out.status.success(),
        "queued get must resume after unlock: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"s3cr3t-value");

    // Revocation is immediate (spec story 24).
    assert_eq!(
        rig.shim_call(&Request::RevokeClient {
            fingerprint: rig.cli_fingerprint(),
        }),
        Response::Ok
    );
    let out = rig.cli(&["get", &reference], "");
    assert!(!out.status.success(), "revoked get must fail");
    assert!(String::from_utf8_lossy(&out.stderr).contains("pending pairing approval"));
}

/// Stable-interface contract (ADR-0004): stdout is the secret VERBATIM.
/// A multi-line secret whose content already ends in a newline (PEM-style
/// keys do) round-trips byte-exact — the cli must not add a newline of
/// its own, or the two trailing newlines would be indistinguishable.
#[test]
fn get_stdout_is_byte_exact_for_multiline_secrets() {
    let rig = Rig::start();
    rig.provision();
    rig.approve(&rig.cli_fingerprint());
    let pem_like = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc123\ndef456\n-----END OPENSSH PRIVATE KEY-----\n";
    let Response::PutSecret {
        reference: pem_ref,
    } = rig.shim_call(&Request::PutSecret {
        bookmark_title: "deploy box".into(),
        record_name: "ssh-private".into(),
        content: pem_like.into(),
    })
    else {
        panic!("put-secret failed")
    };
    whitelist(&rig, &pem_ref);

    let out = rig.cli(&["get", &pem_ref], "");
    assert!(
        out.status.success(),
        "get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, pem_like.as_bytes(), "byte-exact, no added newline");
}

#[test]
fn pairing_revoke_via_cli_binary() {
    let rig = Rig::start();
    // A random client connects (registers pending). Revoke it via the cli
    // binary — pairing admin works from any same-UID local client, both
    // during the first-run bootstrap (zero approved)…
    let stranger = Identity::generate();
    assert!(matches!(
        viper_core::daemon::call(&rig.socket, &stranger, &Request::Status).unwrap(),
        Response::Error { .. }
    ));
    let out = rig.cli(&["pairing", "revoke", &stranger.fingerprint()], "");
    assert!(
        out.status.success(),
        "revoke failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // …and after it (review fix 2, ticket 03): the pending cli identity
    // still administers pairing — peercred already proved the local user;
    // the capability matrix is a management boundary (ADR-0003). (The
    // stranger reconnects first: the revoke above deleted its
    // registration.)
    assert!(matches!(
        viper_core::daemon::call(&rig.socket, &stranger, &Request::Status).unwrap(),
        Response::Error { .. }
    ));
    rig.approve(&rig.shim.fingerprint());
    let out = rig.cli(&["pairing", "approve", &stranger.fingerprint()], "");
    assert!(
        out.status.success(),
        "post-bootstrap approve must work from the cli: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn unknown_reference_fails_clearly() {
    let rig = Rig::start();
    rig.provision();
    rig.approve(&rig.cli_fingerprint());
    let out = rig.cli(&["get", "00000000-0000-4000-8000-000000000000/nope"], "");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no bookmark"));
}

#[test]
fn cli_without_core_fails_clearly() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_viper-cli"))
        .args(["get", "x/y"])
        .env("XDG_DATA_HOME", tmp.path().join("data"))
        .env("XDG_RUNTIME_DIR", tmp.path().join("run"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot reach viper-core"));
}

/// Whitelist the cli fingerprint on a record (extension path at
/// protocol level, via the shim) so `get`/`run` fetches succeed.
fn whitelist(rig: &Rig, reference: &str) {
    let (bookmark_id, name) = reference.split_once('/').unwrap();
    assert_eq!(
        rig.shim_call(&Request::SetSocketExposure {
            bookmark_id: bookmark_id.into(),
            name: name.into(),
            exposure: viper_vault::model::SocketExposure::allow(vec![rig.cli_fingerprint()]),
        }),
        Response::Ok
    );
}

/// 消费模式 3 (docs/external-integration.md, spec story 45): `run`
/// fetches each `-e` serially, injects them into the child's
/// environment, and execs the child — the shell observes the child's
/// own exit status (here 42), not a cli-invented one.
#[test]
fn run_injects_env_and_passes_through_exit_status() {
    let rig = Rig::start();
    let reference = rig.provision();
    rig.approve(&rig.cli_fingerprint());
    whitelist(&rig, &reference);
    let Response::PutSecret {
        reference: second,
    } = rig.shim_call(&Request::PutSecret {
        bookmark_title: "deploy box".into(),
        record_name: "token".into(),
        content: "t0k3n".into(),
    })
    else {
        panic!("second put-secret failed")
    };
    whitelist(&rig, &second);

    let out = rig.cli(
        &[
            "run",
            "-e",
            &format!("MY_KEY={reference}"),
            "--env",
            &format!("DEPLOY_TOKEN={second}"),
            "--",
            "sh",
            "-c",
            "printf '%s/%s' \"$MY_KEY\" \"$DEPLOY_TOKEN\"; exit 42",
        ],
        "",
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "s3cr3t-value/t0k3n",
        "both -e values injected: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(42), "child exit status passed through");
}

/// A failed fetch aborts the whole command BEFORE the child starts
/// (never launch with half an environment); exit 1, naming the VAR.
#[test]
fn run_aborts_before_spawn_on_fetch_failure() {
    let rig = Rig::start();
    let reference = rig.provision();
    rig.approve(&rig.cli_fingerprint());
    whitelist(&rig, &reference);

    let out = rig.cli(
        &[
            "run",
            "-e",
            &format!("GOOD={reference}"),
            "-e",
            "MY_KEY=00000000-0000-4000-8000-000000000000/nope",
            "--",
            "sh",
            "-c",
            "echo SHOULD_NOT_RUN",
        ],
        "",
    );
    assert_eq!(out.status.code(), Some(1), "fetch failure exits 1");
    assert!(
        out.stdout.is_empty(),
        "child must not start: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("MY_KEY"), "error names the VAR: {stderr}");
    assert!(stderr.contains("no bookmark"), "root cause kept: {stderr}");
}

/// Locked fetches QUEUE (§7.4): `run` blocks until unlock, then execs
/// the child with the secret — the autostart scenario that vipper made
/// callers poll around.
#[test]
fn run_queues_while_locked_and_resumes_after_unlock() {
    let rig = Rig::start();
    let reference = rig.provision();
    rig.approve(&rig.cli_fingerprint());
    whitelist(&rig, &reference);
    assert_eq!(rig.shim_call(&Request::Lock), Response::Ok);

    let out = std::thread::scope(|scope| {
        let handle = scope.spawn(|| {
            rig.cli(
                &[
                    "run",
                    "-e",
                    &format!("MY_KEY={reference}"),
                    "--",
                    "sh",
                    "-c",
                    "printf %s \"$MY_KEY\"",
                ],
                "",
            )
        });
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            rig.shim_call(&Request::Unlock {
                master_password: "pw".into(),
            }),
            Response::Ok
        );
        handle.join().unwrap()
    });
    assert!(
        out.status.success(),
        "queued run must resume after unlock: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "s3cr3t-value");
}

/// `run --wait N` bounds EACH fetch (spec story 45;
/// docs/external-integration.md 模式 3): locked and unbounded by
/// unlock, the fetch times out and the child never starts.
#[test]
fn run_wait_times_out_while_locked() {
    let rig = Rig::start();
    let reference = rig.provision();
    rig.approve(&rig.cli_fingerprint());
    whitelist(&rig, &reference);
    assert_eq!(rig.shim_call(&Request::Lock), Response::Ok);

    let started = Instant::now();
    let out = rig.cli(
        &[
            "run",
            "--wait",
            "1",
            "-e",
            &format!("MY_KEY={reference}"),
            "--",
            "sh",
            "-c",
            "echo SHOULD_NOT_RUN",
        ],
        "",
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "child must not start");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("MY_KEY"), "error names the VAR: {stderr}");
    assert!(
        stderr.contains("timed out after 1s"),
        "wait-timeout error: {stderr}"
    );
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// `unlock-mode manual` (DESIGN.md §7): the cli binary switches the mode
/// back and the core persists the config; status reflects it. (The
/// `login` switch's PAM step runs against the REAL login stack — covered
/// by the v1.1 manual acceptance checklist; the core's key-verification
/// half is covered in viper-core's daemon tests.)
#[test]
fn unlock_mode_manual_via_cli_binary() {
    let rig = Rig::start();
    rig.provision();
    let config = rig.data_home.join("../config/viper/unlock.mode");

    let out = rig.cli(&["unlock-mode", "manual"], "");
    assert!(
        out.status.success(),
        "unlock-mode manual failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&config).unwrap(), "manual\n");
}

#[test]
fn unlock_mode_login_rejects_via_pam_check_before_touching_the_core() {
    let rig = Rig::start();
    rig.provision();
    let config = rig.data_home.join("../config/viper/unlock.mode");
    // A password that is NOT the real login password fails step ① (the
    // local login-PAM authentication) before any core contact — the
    // config is never written.
    let out = rig.cli(&["unlock-mode", "login"], "definitely-not-the-login-password\n");
    assert!(!out.status.success(), "login switch must fail");
    assert!(!config.exists(), "the config must not be written");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("login PAM stack"),
        "clear double-verification message, got: {stderr}"
    );
}

/// Usage errors exit 2 across ALL subcommands, before any network I/O
/// (spec story 45: the uniform usage=2 deliberately extends to
/// pre-existing subcommands like `get`).
#[test]
fn usage_errors_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_viper-cli"))
            .args(args)
            .env("XDG_DATA_HOME", tmp.path().join("data"))
            .env("XDG_RUNTIME_DIR", tmp.path().join("run"))
            .output()
            .unwrap()
    };
    for args in [
        &[][..],                                // no subcommand
        &["bogus"][..],                         // unknown subcommand
        &["get"][..],                           // get without a reference
        &["get", "x/y", "z/w"][..],             // get with two references
        &["get", "--wait", "abc", "x/y"][..],   // --wait not a number
        &["get", "--wait", "1", "--wait", "2", "x/y"][..], // --wait twice
        &["pairing"][..],                       // pairing without an action
        &["unlock-mode"][..],                   // unlock-mode without a mode
        &["unlock-mode", "bogus"][..],          // unlock-mode with an unknown mode
    ] {
        let out = cli(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} must be a usage error, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// `run`'s exec failure exits 127 (shell convention: command not
/// found), after all fetches succeeded.
#[test]
fn run_exec_failure_exits_127() {
    let rig = Rig::start();
    let reference = rig.provision();
    rig.approve(&rig.cli_fingerprint());
    whitelist(&rig, &reference);

    let out = rig.cli(
        &[
            "run",
            "-e",
            &format!("MY_KEY={reference}"),
            "--",
            "/nonexistent/viper-test-binary",
        ],
        "",
    );
    assert_eq!(
        out.status.code(),
        Some(127),
        "exec failure must exit 127: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("cannot exec"),
        "clear exec error: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Usage errors exit 2, before any network I/O (no core needed):
/// malformed/missing `-e`, invalid or duplicated VAR, missing `--`.
#[test]
fn run_usage_errors_exit_2() {
    let tmp = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_viper-cli"))
            .args(args)
            .env("XDG_DATA_HOME", tmp.path().join("data"))
            .env("XDG_RUNTIME_DIR", tmp.path().join("run"))
            .output()
            .unwrap()
    };
    for args in [
        &["run"][..],                                        // no -e, no --
        &["run", "--", "true"][..],                          // -- without any -e
        &["run", "-e", "A=x/y"][..],                         // -e without --
        &["run", "-e"][..],                                  // -e without a value
        &["run", "-e", "1BAD=x/y", "--", "true"][..],        // invalid VAR name
        &["run", "-e", "A B=x/y", "--", "true"][..],         // invalid VAR name
        &["run", "-e", "A=x/1", "-e", "A=x/2", "--", "true"][..], // duplicate VAR
        &["run", "-e", "A=x/y", "--wat", "1", "--", "true"][..], // unknown flag
        &["run", "--wait", "--", "true"][..],                // --wait without a number
    ] {
        let out = run(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?} must be a usage error, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Review fix 2 (spec stories 20/24; tickets 03/13): after the shim is
/// approved, pairing administration still works from the plain
/// (never-approved) cli identity — `pairing list` discovers pending
/// fingerprints, `pairing approve`/`revoke` succeed. Pairing admin is a
/// management boundary, not a security boundary (ADR-0003); peercred
/// already proved the same-UID local user.
#[test]
fn pairing_admin_from_a_plain_cli_identity() {
    let rig = Rig::start();
    // The shim connects first (registering pending), then the bootstrap
    // approve runs through the cli binary — whose first connection also
    // registers the cli identity as pending.
    assert!(matches!(
        rig.shim_call(&Request::Status),
        Response::Error { .. }
    ));
    let out = rig.cli(&["pairing", "approve", &rig.shim.fingerprint()], "");
    assert!(
        out.status.success(),
        "bootstrap approve: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // `pairing list` (ticket 13) shows the approved shim (full) and the
    // cli identity itself (pending).
    let shim_fp = rig.shim.fingerprint();
    let cli_fp = rig.cli_fingerprint();
    let out = rig.cli(&["pairing", "list"], "");
    assert!(
        out.status.success(),
        "pairing list: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("{shim_fp}\tapproved\tfull")),
        "shim row: {stdout}"
    );
    assert!(
        stdout.contains(&format!("{cli_fp}\tpending\t-")),
        "cli row: {stdout}"
    );

    // Post-bootstrap: the still-pending cli identity approves ITSELF…
    let out = rig.cli(&["pairing", "approve", &cli_fp], "");
    assert!(
        out.status.success(),
        "post-bootstrap approve: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = rig.cli(&["pairing", "list"], "");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("{cli_fp}\tapproved\tget-exposed")),
        "cli row after approve: {stdout}"
    );

    // …and revokes again, effective immediately.
    let out = rig.cli(&["pairing", "revoke", &cli_fp], "");
    assert!(
        out.status.success(),
        "revoke: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = rig.cli(&["pairing", "list"], "");
    let stdout = String::from_utf8_lossy(&out.stdout);
    // The approval is gone: the very list invocation re-registered the
    // cli identity — as PENDING again (revocation took effect).
    assert!(
        stdout.contains(&format!("{cli_fp}\tpending\t-")),
        "cli row after revoke: {stdout}"
    );
}
