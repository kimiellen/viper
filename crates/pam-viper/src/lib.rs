//! pam_viper — PAM pass-through unlock for viper-core (DESIGN.md §7.2).
//!
//! Two PAM stacks use this module:
//!
//! - `/etc/pam.d/sddm` (desktop login): `sm_authenticate` CAPTURES the
//!   password and holds it in module data (no staging file); the
//!   `sm_open_session` phase — which runs only after a fully successful
//!   authentication — delivers it to the core. `pam_viper.so` runs as
//!   root there and drops effective privileges to the session user just
//!   for the socket delivery (peercred, DESIGN.md §3).
//! - `/etc/pam.d/viper-lock` (screen unlock, ADR-0005): quickshell's PAM
//!   helper only calls `pam_authenticate`, so no module can observe the
//!   overall result — the dedicated stack's jump syntax guarantees
//!   `pam_viper` runs only after a successful password check, and the
//!   `direct` argument delivers immediately from `sm_authenticate`.
//!
//! The module is `optional` in every stack: every failure is logged and
//! swallowed, never fails the login/lockscreen. This library is the
//! thick, testable core; the PAM entry points in [`pam_hooks`] are the
//! thin shell.

use std::ffi::CStr;
use std::path::{Path, PathBuf};

use viper_vault::channel::{self, Identity};
use viper_vault::wire::{Packet, Request, Response};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod pam_hooks;

/// How the captured password reaches the core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryMode {
    /// Hold the authtok in module data; the session phase delivers it
    /// (the sddm stack — session runs only after full auth success).
    Hold,
    /// Deliver immediately from `sm_authenticate` (the viper-lock stack:
    /// its jump syntax runs pam_viper only after a successful password
    /// check, ADR-0005). Selected by the bare `direct` module argument.
    Direct,
}

/// Parse the module arguments: the bare token `direct` selects
/// [`DeliveryMode::Direct`]; anything else (including nothing) keeps the
/// default [`DeliveryMode::Hold`]. Unknown arguments are ignored — PAM
/// passes them verbatim and a typo must not break a login.
pub fn delivery_mode(args: &[&CStr]) -> DeliveryMode {
    if args.iter().any(|a| a.to_bytes() == b"direct") {
        DeliveryMode::Direct
    } else {
        DeliveryMode::Hold
    }
}

/// The core's unix socket for `uid` (DESIGN.md §11.3): the user's
/// `XDG_RUNTIME_DIR` when set, else the standard `/run/user/<uid>` (the
/// sddm PAM context has no session env), else the `~/.local/run` fallback
/// (macOS-style; used by tests).
pub fn socket_path_for(uid: u32, home: &Path) -> PathBuf {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let runtime = match runtime {
        Some(dir) if dir.is_absolute() => dir,
        _ => {
            let per_user = PathBuf::from(format!("/run/user/{uid}"));
            if per_user.is_dir() {
                per_user
            } else {
                home.join(".local/run")
            }
        }
    };
    runtime.join("viper/core.sock")
}

/// The PAM channel's dedicated identity private key (DESIGN.md §7.2):
/// `$XDG_DATA_HOME/viper/pam.identity` when set, else the user's data
/// home. The deploy script generates it; the module NEVER generates one
/// (its fingerprint must be pre-approved in clients.json).
pub fn identity_path_for(home: &Path) -> PathBuf {
    let data = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
    match data {
        Some(dir) if dir.is_absolute() => dir.join("viper/pam.identity"),
        _ => home.join(".local/share/viper/pam.identity"),
    }
}

/// Deliver the captured password to the core: connect to the user's
/// socket, handshake with the dedicated `pam.identity`, send `unlock`,
/// log the outcome. ALL failures are logged and swallowed — the module
/// is `optional` in every stack and must never fail a login.
pub fn deliver_unlock(password: &Zeroizing<String>, uid: u32, gid: u32, home: &Path) {
    if let Err(e) = try_deliver(password, uid, gid, home) {
        log(&format!("unlock delivery failed: {e}"));
    }
}

/// Diagnostic logging. The PAM helper that loads this module (quickshell's
/// pam subprocess) often DISCARDS the module's stderr — the journal would
/// show nothing — so messages go to syslog (journald captures /dev/log)
/// under the `pam_viper` ident instead.
#[cfg(target_os = "linux")]
fn log(message: &str) {
    // Prefix with the module ident: syslog derives its own ident from the
    // CALLING process (quickshell's pam helper), so `journalctl | grep
    // pam_viper` only works if the text itself carries it.
    let message = format!("pam_viper: {message}");
    if let Ok(c) = std::ffi::CString::new(message) {
        // SAFETY: "%s" is a valid NUL-terminated format string and the
        // single argument is a live NUL-terminated C string.
        unsafe {
            libc::syslog(
                libc::LOG_AUTHPRIV | libc::LOG_INFO,
                c"%s".as_ptr(),
                c.as_ptr(),
            );
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn log(message: &str) {
    eprintln!("pam_viper: {message}");
}

/// Privilege handling (DESIGN.md §7.2): in the sddm context the module
/// runs as ROOT, but the core's socket requires same-UID (peercred,
/// DESIGN.md §3) — so delivery drops the EFFECTIVE uid/gid to the
/// session user just for the socket round-trip and restores them before
/// returning: the caller (sddm) continues privileged. Quickshell's PAM
/// helper already runs as the user; no drop is needed there.
#[cfg(target_os = "linux")]
fn try_deliver(
    password: &Zeroizing<String>,
    uid: u32,
    gid: u32,
    home: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    // SAFETY: geteuid/getegid have no failure mode.
    let (saved_uid, saved_gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let drop_privileges = saved_uid == 0 && uid != 0;
    if drop_privileges {
        // SAFETY: running as root; switching the effective credentials to
        // the session user so peercred observes that uid. Both are
        // restored below before any further use.
        if unsafe { libc::setegid(gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if unsafe { libc::seteuid(uid) } != 0 {
            // SAFETY: restoring the saved gid before reporting the error.
            unsafe { libc::setegid(saved_gid) };
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let result = deliver_as_user(password, uid, home);
    if drop_privileges {
        // SAFETY: restoring the saved (root) credentials; failures here
        // are logged, not propagated — the caller must not fail over
        // pam_viper's bookkeeping.
        unsafe {
            if libc::seteuid(saved_uid) != 0 || libc::setegid(saved_gid) != 0 {
                eprintln!("pam_viper: failed to restore root credentials");
            }
        }
    }
    result
}

#[cfg(not(target_os = "linux"))]
fn try_deliver(
    password: &Zeroizing<String>,
    uid: u32,
    _gid: u32,
    home: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    deliver_as_user(password, uid, home)
}

/// The socket round-trip as the session user: load the dedicated
/// identity, handshake, send `unlock`, read the response. A rejection is
/// an OUTCOME to log (e.g. 待恢复态 after a login-password change), not
/// a delivery failure.
fn deliver_as_user(
    password: &Zeroizing<String>,
    uid: u32,
    home: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let identity_bytes = std::fs::read(identity_path_for(home))?;
    let raw: [u8; 32] = identity_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "pam.identity is not a 32-byte identity key")?;
    let identity = Identity::from_raw(raw);
    let mut stream = std::os::unix::net::UnixStream::connect(socket_path_for(uid, home))?;
    let mut session = channel::client_handshake(&mut stream, &identity, std::process::id(), "pam_viper")?;
    let request = Request::Unlock {
        master_password: password.as_str().to_owned(),
    };
    let plaintext = serde_json::to_vec(&request)?;
    let packet = session.seal(&plaintext)?;
    channel::write_json_frame(&mut stream, &packet)?;
    let packet: Packet = channel::read_json_frame(&mut stream)?;
    let plaintext = session.open(&packet)?;
    let response: Response = serde_json::from_slice(&plaintext)?;
    match response {
        Response::Ok => {
            log("vault unlocked (login pass-through)");
            Ok(())
        }
        Response::Error { code, message } => {
            log(&format!("core rejected unlock ({code:?}): {message}"));
            Ok(())
        }
        other => Err(format!("unexpected core response: {other:?}").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_arg_selects_direct_mode_everything_else_holds() {
        use std::ffi::CString;
        let direct = CString::new("direct").unwrap();
        let other = CString::new("use_first_pass").unwrap();
        assert_eq!(delivery_mode(&[]), DeliveryMode::Hold);
        assert_eq!(delivery_mode(&[&other]), DeliveryMode::Hold);
        assert_eq!(delivery_mode(&[&direct]), DeliveryMode::Direct);
        assert_eq!(delivery_mode(&[&other, &direct]), DeliveryMode::Direct);
    }
}
