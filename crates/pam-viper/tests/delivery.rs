//! The delivery seam against a REAL viper-core daemon on a temp socket
//! (Q9: the thick library is fully tested; only the thin PAM shell is
//! manual-checklist covered): the happy path unlocks, and a changed
//! login password enters 待恢复态 (DESIGN.md §7.2).

use std::time::{Duration, Instant};

use viper_vault::channel::Identity;
use viper_vault::crypto::KdfParams;
use viper_vault::wire::{Request, Response, UnlockMode, VaultState};
use zeroize::Zeroizing;

/// uid/gid for the delivery: tests never run as root, so the
/// privilege-drop path is inactive; XDG envs (set below) drive both
/// path resolutions, so these values are placeholders.
const UNUSED_ID: u32 = 0;

#[test]
fn delivery_unlocks_and_a_changed_password_enters_recovery_pending() {
    let tmp = tempfile::tempdir().unwrap();
    let data_home = tmp.path().join("data");
    // The daemon binds <runtime_dir>/core.sock; the delivery resolves
    // $XDG_RUNTIME_DIR/viper/core.sock — so the daemon's runtime dir is
    // the "viper" subdir of the env value (same layout as production).
    let xdg_runtime = tmp.path().join("run");
    let runtime_dir = xdg_runtime.join("viper");
    let socket = runtime_dir.join("core.sock");
    // The delivery resolves paths from env exactly like a PAM context
    // would (sddm has /run/user/<uid>; the test just points XDG at tmp).
    std::env::set_var("XDG_RUNTIME_DIR", &xdg_runtime);
    std::env::set_var("XDG_DATA_HOME", &data_home);
    // The dedicated identities the deploy script would create (§11.4).
    let data_dir = data_home.join("viper");
    std::fs::create_dir_all(&data_dir).unwrap();
    let shim = Identity::generate();
    shim.save(&data_dir.join("shim.identity")).unwrap();
    let pam = Identity::generate();
    pam.save(&data_dir.join("pam.identity")).unwrap();

    // Boot the core in login mode on a background thread (it runs
    // forever, like the real daemon).
    let store_dir = data_dir.clone();
    let run_dir = runtime_dir.clone();
    std::thread::spawn(move || {
        viper_core::daemon::run_with_paths(
            store_dir,
            run_dir,
            KdfParams::for_testing(),
            UnlockMode::Login,
        )
        .unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::os::unix::net::UnixStream::connect(&socket).is_err() {
        assert!(Instant::now() < deadline, "core did not start listening");
        std::thread::sleep(Duration::from_millis(20));
    }

    let call = |req: &Request| viper_core::daemon::call(&socket, &shim, req).unwrap();
    // Out-of-band bootstrap (deploy flow), create the vault, lock.
    assert_eq!(
        call(&Request::ApproveClient {
            fingerprint: shim.fingerprint(),
        }),
        Response::Ok
    );
    assert_eq!(
        call(&Request::Create {
            master_password: "pw".into(),
        }),
        Response::Ok
    );
    // One encrypted field, so wrong-password verification has something
    // to trial-decrypt (an EMPTY vault cannot verify any key, §7 note in
    // state.rs).
    assert!(matches!(
        call(&Request::PutSecret {
            bookmark_title: "work email".into(),
            record_name: "api-key".into(),
            content: "s3cr3t".into(),
        }),
        Response::PutSecret { .. }
    ));
    // The PAM identity approves as session-unlock (DESIGN.md §8). First
    // connect registers it pending, exactly like a first pam_viper run.
    assert!(matches!(
        viper_core::daemon::call(&socket, &pam, &Request::Status).unwrap(),
        Response::Error { .. }
    ));
    assert_eq!(
        call(&Request::ApproveClient {
            fingerprint: pam.fingerprint(),
        }),
        Response::Ok
    );
    assert_eq!(call(&Request::Lock), Response::Ok);

    // Happy path (sddm login / viper-lock screen unlock): the captured
    // password unlocks the vault.
    pam_viper::deliver_unlock(&Zeroizing::new("pw".to_string()), UNUSED_ID, UNUSED_ID, tmp.path());
    assert!(
        matches!(
            call(&Request::Status),
            Response::Status {
                state: VaultState::Unlocked,
                ..
            }
        ),
        "the delivered password must unlock the vault"
    );

    // The login password changed since → the captured password no longer
    // derives the key: 待恢复态, never a retry storm (§7.2).
    assert_eq!(call(&Request::Lock), Response::Ok);
    pam_viper::deliver_unlock(
        &Zeroizing::new("changed-login-password".to_string()),
        UNUSED_ID,
        UNUSED_ID,
        tmp.path(),
    );
    assert!(
        matches!(
            call(&Request::Status),
            Response::Status {
                state: VaultState::RecoveryPending,
                ..
            }
        ),
        "a changed login password must enter 待恢复态"
    );
}
