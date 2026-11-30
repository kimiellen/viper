//! The thin PAM shell (DESIGN.md §7.2): entry points only; every
//! decision lives in the library above. Linux only — quickshell's PAM
//! helper and sddm are Linux targets; macOS keychain unlock (§7.3) is a
//! separate mechanism.

use std::ffi::{CStr, CString};
use std::path::PathBuf;

use pam::constants::{PamFlag, PamResultCode, PAM_PROMPT_ECHO_OFF};
use pam::conv::Conv;
use pam::items::AuthTok;
use pam::module::{PamHandle, PamHooks};
use pam::pam_hooks;
use zeroize::Zeroizing;

use crate::{deliver_unlock, delivery_mode, log, DeliveryMode};

/// The module-data key holding the authtok across auth → session (the
/// sddm stack; no staging file, §7.2).
const AUTHTOK_DATA: &str = "viper.authtok";

struct PamViper;
pam_hooks!(PamViper);

impl PamHooks for PamViper {
    /// Capture the login password. `direct` (the viper-lock stack):
    /// deliver immediately — the stack's jump syntax already guarantees
    /// the password checked out. Default: hold it in module data for the
    /// session phase (the sddm stack).
    fn sm_authenticate(pamh: &mut PamHandle, args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        let mode = delivery_mode(&args);
        let Some(password) = capture_password(pamh) else {
            log("could not capture the login password (no AUTHTOK and the conversation failed)");
            return PamResultCode::PAM_AUTHINFO_UNAVAIL;
        };
        match mode {
            DeliveryMode::Hold => {
                if pamh.set_data(AUTHTOK_DATA, Box::new(password)).is_err() {
                    return PamResultCode::PAM_BUF_ERR;
                }
            }
            DeliveryMode::Direct => {
                let Some(user) = resolve_user(pamh) else {
                    return PamResultCode::PAM_SYSTEM_ERR;
                };
                deliver_unlock(&password, user.uid, user.gid, &user.home);
            }
        }
        PamResultCode::PAM_SUCCESS
    }

    /// sddm's session phase (runs only after a fully successful auth):
    /// deliver the held authtok. The module is `optional` — delivery
    /// outcomes never affect the login.
    fn sm_open_session(pamh: &mut PamHandle, _args: Vec<&CStr>, _flags: PamFlag) -> PamResultCode {
        // SAFETY: the data was stored by our own sm_authenticate with the
        // same key and type. Copy out immediately so the borrow ends
        // before resolve_user's &mut handle access.
        let password: Option<Zeroizing<String>> = unsafe {
            pamh
                .get_data::<Zeroizing<String>>(AUTHTOK_DATA)
                .ok()
                .map(|held| Zeroizing::new(held.as_str().to_owned()))
        };
        if let Some(password) = password {
            if let Some(user) = resolve_user(pamh) {
                deliver_unlock(&password, user.uid, user.gid, &user.home);
            }
        }
        PamResultCode::PAM_SUCCESS
    }
}

/// The PAM user being authenticated, resolved to uid/gid/home (the sddm
/// context has no session environment to read HOME from).
struct PamUser {
    uid: u32,
    gid: u32,
    home: PathBuf,
}

fn resolve_user(pamh: &mut PamHandle) -> Option<PamUser> {
    let name = pamh.get_user(None).ok()?;
    let cname = CString::new(name).ok()?;
    // SAFETY: getpwnam's returned pointer is valid for the process
    // lifetime; pw_dir is a NUL-terminated string owned by libc.
    unsafe {
        let pw = libc::getpwnam(cname.as_ptr());
        if pw.is_null() {
            return None;
        }
        let pw = &*pw;
        let home = CStr::from_ptr(pw.pw_dir).to_str().ok()?;
        Some(PamUser {
            uid: pw.pw_uid,
            gid: pw.pw_gid,
            home: PathBuf::from(home),
        })
    }
}

/// Capture the password: the PAM_AUTHTOK item first (set by pam_unix's
/// own prompt); fall back to asking via the conversation when the stack
/// put pam_viper first. The result is zeroized on drop.
fn capture_password(pamh: &mut PamHandle) -> Option<Zeroizing<String>> {
    match pamh.get_item::<AuthTok>() {
        Ok(Some(tok)) => {
            let secret = tok.to_owned_secret();
            let s = secret.as_str().ok()?;
            return Some(Zeroizing::new(s.to_string()));
        }
        Ok(None) => {}
        Err(_) => return None,
    }
    let conv = pamh.get_item::<Conv>().ok()??;
    let secret = conv.send(PAM_PROMPT_ECHO_OFF, "Password: ").ok()??;
    let s = secret.as_str().ok()?;
    Some(Zeroizing::new(s.to_string()))
}
