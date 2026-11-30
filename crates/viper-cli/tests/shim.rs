//! Seam 2 (spec §Testing Decisions): the real `viper-cli native-shim`
//! binary as a dumb frame forwarder against the real `viper-core` socket.
//!
//! The shim holds its dedicated identity keypair (`shim.identity`, 0600 —
//! ADR-0003) but holds NO keys and makes NO decisions: every frame the
//! extension writes to its stdin is forwarded verbatim to the UDS socket
//! and vice versa (DESIGN.md §3). The one shim-local frame is the startup
//! announcement `$shim.hello` { identity, pid }: the extension must claim
//! the shim's identity in `$peer.hello`, and the pid the core's peercred
//! check observes is the shim's.
//!
//! These tests play the extension's exact role: native-messaging frames
//! (4-byte LE length + JSON, isomorphic to the UDS framing) over the shim
//! child's stdio, the `$peer.hello` handshake claiming the shim identity,
//! then encrypted request/response traffic. Any byte the shim altered
//! would break AES-GCM authentication, so a successful session proves the
//! pipe is verbatim.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde_json::Value;
use tempfile::TempDir;
use viper_vault::channel::{self, Identity};
use viper_vault::wire::{ErrorCode, Request, Response, UnlockMode, VaultState};

/// The shim child's pipes combined into one `Read + Write` stream, so the
/// channel helpers run over it exactly as the extension's transport does.
struct Pipe {
    r: ChildStdout,
    w: ChildStdin,
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.r.read(buf)
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.w.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.w.flush()
    }
}

struct Rig {
    _tmp: TempDir,
    core: Child,
    data_home: PathBuf,
    runtime_dir: PathBuf,
}

impl Rig {
    /// Start a real core on a temp socket. The shim identity file is NOT
    /// created here: creating it (0600) is the shim's job on first run.
    fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let data_home = tmp.path().join("data-home");
        let runtime_dir = tmp.path().join("run");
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
            data_home,
            runtime_dir,
        }
    }

    fn env<'a>(&self, cmd: &'a mut Command) -> &'a mut Command {
        cmd.env("XDG_DATA_HOME", &self.data_home)
            .env("XDG_CONFIG_HOME", self.data_home.join("../config"))
            .env("XDG_RUNTIME_DIR", &self.runtime_dir)
    }

    /// Spawn the real shim binary the way Chrome's native messaging would
    /// (piped stdio; Chrome passes the extension origin as argv[1]).
    fn spawn_shim(&self, args: &[&str]) -> ShimProcess {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_viper-cli"));
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        self.env(&mut cmd);
        let mut child = cmd.spawn().expect("spawn viper-cli native-shim");
        let pipe = Pipe {
            r: child.stdout.take().unwrap(),
            w: child.stdin.take().unwrap(),
        };
        ShimProcess {
            child,
            pipe: Some(pipe),
        }
    }

    /// Out-of-band approval through the real cli binary (first-run
    /// bootstrap: zero approved clients), exactly the deployed flow.
    fn approve(&self, fingerprint: &str) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_viper-cli"));
        cmd.args(["pairing", "approve", fingerprint])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        self.env(&mut cmd);
        let out = cmd.output().expect("run pairing approve");
        assert!(
            out.status.success(),
            "pairing approve failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        self.core.kill().ok();
        self.core.wait().ok();
    }
}

struct ShimProcess {
    child: Child,
    pipe: Option<Pipe>,
}

impl ShimProcess {
    /// The first frame the shim writes on startup: its self-announcement.
    fn read_hello(&mut self) -> (String, u32) {
        let frame = channel::read_frame(self.pipe.as_mut().unwrap())
            .expect("read $shim.hello frame");
        let json: Value = serde_json::from_slice(&frame).expect("$shim.hello is JSON");
        assert_eq!(json["type"], "$shim.hello");
        let identity = json["identity"].as_str().expect("identity b64").to_string();
        assert_eq!(
            B64.decode(&identity).expect("identity is base64").len(),
            32,
            "identity is a raw X25519 pubkey"
        );
        let pid = json["pid"].as_u64().expect("pid") as u32;
        assert_eq!(pid, self.child.id(), "announced pid is the shim process");
        (identity, pid)
    }

    fn wait_exit(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(_status) = self.child.try_wait().expect("try_wait") {
                return true;
            }
            if Instant::now() >= deadline {
                self.child.kill().ok();
                self.child.wait().ok();
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ShimProcess {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// The workspace builds both binaries into the same target dir.
fn viper_core_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_viper-cli"))
        .parent()
        .unwrap()
        .join("viper-core")
}

/// One encrypted request through the shim pipe, as the extension does it.
fn call(pipe: &mut Pipe, session: &mut channel::Session, request: &Request) -> Response {
    let plaintext = serde_json::to_vec(request).unwrap();
    let packet = session.seal(&plaintext).unwrap();
    channel::write_json_frame(pipe, &packet).unwrap();
    let packet: viper_vault::wire::Packet = channel::read_json_frame(pipe).unwrap();
    let plaintext = session.open(&packet).unwrap();
    serde_json::from_slice(&plaintext).unwrap()
}

#[test]
fn shim_forwards_full_extension_session_verbatim() {
    let rig = Rig::start();
    let mut shim = rig.spawn_shim(&["native-shim"]);

    // Startup announcement: the identity the extension must claim, and the
    // shim's pid (what the core's peercred check observes).
    let (identity_b64, pid) = shim.read_hello();

    // First run created the dedicated identity key file, owner-only
    // (DESIGN.md §3), and the announcement matches the file.
    let identity_path = rig.data_home.join("viper/shim.identity");
    let identity = Identity::load_or_generate(&identity_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&identity_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "shim identity private key must be 0600");
    }
    assert_eq!(B64.encode(identity.public_key()), identity_b64);

    // Pairing handshake, claiming the shim identity (what the extension
    // does): first connect registers pending and gets NOTHING.
    let pipe = shim.pipe.as_mut().unwrap();
    let mut session = channel::client_handshake(pipe, &identity, pid, "viper-extension").unwrap();
    assert!(matches!(
        call(pipe, &mut session, &Request::Status),
        Response::Error {
            code: ErrorCode::Pending,
            ..
        }
    ));

    // Out-of-band approval (deploy-time `pairing approve`): the shim's
    // dedicated identity is derived as `full` (ADR-0003).
    rig.approve(&identity.fingerprint());
    assert_eq!(
        call(pipe, &mut session, &Request::Status),
        Response::Status {
            state: VaultState::NoVault,
            unlock_mode: UnlockMode::Manual
        }
    );

    // First run: create the master password; the vault starts unlocked.
    assert_eq!(
        call(
            pipe,
            &mut session,
            &Request::Create {
                master_password: "pw".into(),
            }
        ),
        Response::Ok
    );
    let reference = {
        let response = call(
            pipe,
            &mut session,
            &Request::PutSecret {
                bookmark_title: "work email".into(),
                record_name: "api-key".into(),
                content: "s3cr3t-value".into(),
            },
        );
        let Response::PutSecret { reference } = response else {
            panic!("put-secret failed: {response:?}")
        };
        reference
    };

    // Lock button: secret fetches QUEUE while locked (§7.4, ticket 07) —
    // a bounded wait times out clearly — but the plaintext metadata stays
    // readable.
    assert_eq!(call(pipe, &mut session, &Request::Lock), Response::Ok);
    assert!(matches!(
        call(
            pipe,
            &mut session,
            &Request::Get {
                reference: reference.clone(),
                wait_seconds: Some(1),
            }
        ),
        Response::Error {
            code: ErrorCode::WaitTimeout,
            ..
        }
    ));
    let Response::List { bookmarks } = call(pipe, &mut session, &Request::List) else {
        panic!("list failed")
    };
    assert_eq!(bookmarks.len(), 1);
    assert_eq!(
        bookmarks[0].bookmark_id,
        reference.split('/').next().unwrap()
    );
    assert_eq!(bookmarks[0].title, "work email");
    assert_eq!(bookmarks[0].records.len(), 1);
    assert_eq!(bookmarks[0].records[0].name, "api-key");

    // Unlock: wrong password is a clear rejection; the right one restores.
    assert!(matches!(
        call(
            pipe,
            &mut session,
            &Request::Unlock {
                master_password: "nope".into(),
            }
        ),
        Response::Error {
            code: ErrorCode::WrongPassword,
            ..
        }
    ));
    assert_eq!(
        call(
            pipe,
            &mut session,
            &Request::Unlock {
                master_password: "pw".into(),
            }
        ),
        Response::Ok
    );
    assert_eq!(
        call(
            pipe,
            &mut session,
            &Request::Get {
                reference: reference.clone(),
            wait_seconds: None
            }
        ),
        Response::Secret {
            reference,
            content: "s3cr3t-value".into(),
        }
    );
}

#[test]
fn chrome_origin_argument_dispatches_to_native_shim() {
    // Chrome executes the manifest's `path` with the extension origin as
    // argv[1]; the cli must treat that as `native-shim`.
    let rig = Rig::start();
    let mut shim = rig.spawn_shim(&["chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef/"]);
    let (identity_b64, _pid) = shim.read_hello();
    assert_eq!(B64.decode(&identity_b64).unwrap().len(), 32);
}

#[test]
fn shim_exits_when_either_side_disconnects() {
    // Chrome navigated away / disconnected the native port: stdin EOF.
    let rig = Rig::start();
    let mut shim = rig.spawn_shim(&["native-shim"]);
    // Chrome closed the native port: stdin EOF (and stdout closed).
    drop(shim.pipe.take());
    // Closing the pipe must make the shim exit promptly.
    assert!(
        shim.wait_exit(Duration::from_secs(10)),
        "shim must exit when the extension disconnects (stdin EOF)"
    );
}

#[test]
fn shim_exits_when_core_socket_closes() {
    let mut rig = Rig::start();
    let mut shim = rig.spawn_shim(&["native-shim"]);
    shim.read_hello();
    // Core died: the UDS read hits EOF and the shim must exit (Chrome will
    // respawn it on the next connectNative).
    rig.core.kill().ok();
    rig.core.wait().ok();
    assert!(
        shim.wait_exit(Duration::from_secs(10)),
        "shim must exit when the core socket closes"
    );
}

#[test]
fn shim_without_core_fails_without_speaking() {
    // No core listening: the shim cannot announce itself and exits non-zero
    // with nothing on stdout (native messaging would only get noise).
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_viper-cli"))
        .args(["native-shim"])
        .env("XDG_DATA_HOME", tmp.path().join("data"))
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .env("XDG_RUNTIME_DIR", tmp.path().join("run"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}
