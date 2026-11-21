//! Seam 2 end-to-end (spec §Testing Decisions): the real `viper-cli`
//! binary against the real `viper-core` daemon on a temp socket — the
//! ticket-02 minimal loop: create → unlock → put → get → lock → get
//! rejected → unlock → get.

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
}

impl Rig {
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
            socket,
            data_home,
            runtime_dir,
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

    /// Protocol-level put (no `put` cli subcommand in ticket 02; the wire
    /// message exists for the extension/CRUD tickets).
    fn put(&self, title: &str, name: &str, content: &str) -> String {
        let identity = Identity::generate();
        let Response::PutSecret { reference } = viper_core::daemon::call(
            &self.socket,
            &identity,
            &Request::PutSecret {
                bookmark_title: title.into(),
                record_name: name.into(),
                content: content.into(),
            },
        )
        .unwrap() else {
            panic!("put-secret failed")
        };
        reference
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
fn minimal_loop_via_real_binaries() {
    let rig = Rig::start();

    // create: master password on stdin; the vault starts unlocked.
    let out = rig.cli(&["create"], "correct horse\n");
    assert!(
        out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The cli identity key exists, owner-only (DESIGN.md §3).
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

    // put a secret (protocol level), get it back via the real cli.
    let reference = rig.put("work email", "api-key", "s3cr3t-value");
    let out = rig.cli(&["get", &reference], "");
    assert!(
        out.status.success(),
        "get failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "s3cr3t-value\n");

    // lock: the same get is rejected with a clear message.
    let out = rig.cli(&["lock"], "");
    assert!(out.status.success());
    let out = rig.cli(&["get", &reference], "");
    assert!(!out.status.success(), "locked get must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("locked"), "clear rejection, got: {stderr}");

    // unlock with the wrong password fails; with the right one, get works.
    let out = rig.cli(&["unlock"], "wrong password\n");
    assert!(!out.status.success());
    let out = rig.cli(&["unlock"], "correct horse\n");
    assert!(out.status.success());
    let out = rig.cli(&["get", &reference], "");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "s3cr3t-value\n");
}

#[test]
fn unknown_reference_fails_clearly() {
    let rig = Rig::start();
    assert!(rig.cli(&["create"], "pw\n").status.success());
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
