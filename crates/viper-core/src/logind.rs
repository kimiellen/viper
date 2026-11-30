//! logind `LockedHint` watcher (DESIGN.md §7.2) — active only in the
//! `login` unlock mode on Linux. Polls the desktop session's `LockedHint`
//! property over the D-Bus system bus; a rising edge locks the vault
//! (keys zeroed). Fail-open (DESIGN.md §13): when no logind desktop
//! session is observable, the core warns loudly and simply never
//! auto-locks — manual locking still works.
//!
//! Testing seam: session SELECTION and the lock decision are pure
//! functions (unit-tested here); the D-Bus transport is a thin shell,
//! exercised on a real machine by the v1.1 manual acceptance checklist
//! (docs/) — a CI runner has no logind session to observe.

use std::sync::Arc;
use std::time::Duration;

use viper_vault::wire::UnlockMode;
use zbus::blocking::Connection;
use zbus::zvariant::OwnedObjectPath;

use crate::daemon::Shared;

/// Environment variable overriding the `LockedHint` poll interval
/// (milliseconds; default 1000). Test-only knob, same accepted boundary
/// as `VIPER_KDF_PROFILE`.
pub const POLL_INTERVAL_ENV: &str = "VIPER_LOCKED_HINT_POLL_MS";

const LOGIN1: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER_IFACE: &str = "org.freedesktop.login1.Manager";
const SESSION_IFACE: &str = "org.freedesktop.login1.Session";
const PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";

/// One logind session, reduced to what the selection decision needs
/// (the pure seam). Built from `ListSessions` + per-session properties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    /// Session object path (e.g. `/org/freedesktop/login1/session/_1`).
    pub path: String,
    pub uid: u32,
    /// The session's `Type` property: `wayland` / `x11` / `tty` / …
    pub session_type: String,
    /// The session's `State` property: `active` / `online` / `closing`.
    pub state: String,
}

/// Pure seam: pick the desktop session owned by `uid` — an ACTIVE
/// graphical (wayland/x11) session, falling back to any graphical session
/// of the user's (transitional states). `None` = no observable desktop
/// session: the fail-open path (DESIGN.md §13).
pub fn select_desktop_session(sessions: &[SessionInfo], uid: u32) -> Option<&SessionInfo> {
    let graphical = |s: &&SessionInfo| {
        s.uid == uid && (s.session_type == "wayland" || s.session_type == "x11")
    };
    sessions
        .iter()
        .find(|s| graphical(s) && s.state == "active")
        .or_else(|| sessions.iter().find(graphical))
}

/// Spawn the watcher thread (daemon entry, `login` mode only).
pub fn spawn_locked_hint_watcher(core: Arc<Shared>) {
    let poll = std::env::var(POLL_INTERVAL_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_secs(1));
    std::thread::spawn(move || {
        // SAFETY: getuid has no failure mode.
        let uid = unsafe { libc::getuid() };
        let mut conn: Option<Connection> = None;
        let mut bus_failure_reported = false;
        let mut session_path: Option<String> = None;
        let mut reported_missing = false;
        // `None` = we just entered login mode: the next poll is a fresh
        // episode (a screen already locked at that moment must lock).
        let mut prev_hint: Option<bool> = None;
        loop {
            // The mode is read EVERY poll: `set-unlock-mode` takes effect
            // without a core restart, and manual mode simply never acts on
            // the signal (chrome.idle owns that mode, DESIGN.md §7.1).
            let mode = core.unlock_mode();
            if mode != UnlockMode::Login {
                session_path = None;
                reported_missing = false;
                prev_hint = None;
                std::thread::sleep(poll);
                continue;
            }
            if conn.is_none() {
                match Connection::system() {
                    Ok(c) => conn = Some(c),
                    Err(e) => {
                        if !bus_failure_reported {
                            eprintln!(
                                "viper-core: login mode is configured but the D-Bus system bus \
                                 is unreachable ({e}); screen-lock auto-lock is DISABLED \
                                 (fail-open, DESIGN.md §13) — manual locking still works"
                            );
                            bus_failure_reported = true;
                        }
                        std::thread::sleep(poll);
                        continue;
                    }
                }
            }
            let Some(conn) = conn.as_ref() else {
                unreachable!("connection established above");
            };
            if session_path.is_none() {
                session_path = fetch_sessions(conn, uid)
                    .ok()
                    .and_then(|sessions| {
                        select_desktop_session(&sessions, uid).map(|s| s.path.clone())
                    });
                match (&session_path, reported_missing) {
                    (None, false) => {
                        eprintln!(
                            "viper-core: login mode is configured but no ACTIVE graphical \
                             logind session is observable for uid {uid}; screen-lock auto-lock \
                             is DISABLED (fail-open, DESIGN.md §13) — manual locking still works"
                        );
                        reported_missing = true;
                    }
                    (Some(_), true) => {
                        eprintln!(
                            "viper-core: a logind desktop session appeared; screen-lock \
                             auto-lock is now active"
                        );
                        reported_missing = false;
                    }
                    _ => {}
                }
            }
            if let Some(path) = session_path.clone() {
                match locked_hint(conn, &path) {
                    Ok(hint) => {
                        if should_lock(mode, hint, prev_hint) {
                            // Rising edge (or freshly entering login mode
                            // with the screen already locked): zero the
                            // keys (DESIGN.md §7.2).
                            eprintln!(
                                "viper-core: screen locked (logind LockedHint); vault keys zeroed"
                            );
                            core.lock_now();
                        }
                        prev_hint = Some(hint);
                    }
                    Err(_) => {
                        // The session object vanished (re-login); resolve
                        // again on the next poll.
                        session_path = None;
                    }
                }
            }
            std::thread::sleep(poll);
        }
    });
}

/// Pure decision seam: with `prev` = the previous poll's LockedHint
/// (`None` right after entering login mode), should this poll lock?
/// Only `login` mode ever acts (DESIGN.md §7); a rising edge, the first
/// poll of an episode, or a screen already locked at that moment locks.
fn should_lock(mode: UnlockMode, hint: bool, prev: Option<bool>) -> bool {
    mode == UnlockMode::Login && hint && prev != Some(true)
}

/// `ListSessions` → per-candidate `Type`/`State` properties, restricted
/// to sessions owned by `uid`.
fn fetch_sessions(
    conn: &Connection,
    uid: u32,
) -> Result<Vec<SessionInfo>, Box<dyn std::error::Error>> {
    let reply = conn.call_method(
        Some(LOGIN1),
        MANAGER_PATH,
        Some(MANAGER_IFACE),
        "ListSessions",
        &(),
    )?;
    let sessions: Vec<(String, u32, String, String, OwnedObjectPath)> =
        reply.body().deserialize()?;
    sessions
        .into_iter()
        .filter(|(_, session_uid, _, _, _)| *session_uid == uid)
        .map(|(_, session_uid, _, _, path)| {
            let session_type = session_property(conn, path.as_str(), "Type")?;
            let state = session_property(conn, path.as_str(), "State")?;
            Ok(SessionInfo {
                path: path.to_string(),
                uid: session_uid,
                session_type,
                state,
            })
        })
        .collect()
}

fn locked_hint(conn: &Connection, path: &str) -> Result<bool, Box<dyn std::error::Error>> {
    let value = get_property(conn, path, "LockedHint")?;
    Ok(value.downcast_ref::<bool>()?)
}

fn session_property(
    conn: &Connection,
    path: &str,
    name: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let value = get_property(conn, path, name)?;
    Ok(value.downcast_ref::<&str>()?.to_owned())
}

fn get_property(
    conn: &Connection,
    path: &str,
    name: &str,
) -> Result<zbus::zvariant::OwnedValue, Box<dyn std::error::Error>> {
    let reply = conn.call_method(
        Some(LOGIN1),
        path,
        Some(PROPERTIES_IFACE),
        "Get",
        &(SESSION_IFACE, name),
    )?;
    Ok(reply.body().deserialize()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(path: &str, uid: u32, session_type: &str, state: &str) -> SessionInfo {
        SessionInfo {
            path: path.to_string(),
            uid,
            session_type: session_type.to_string(),
            state: state.to_string(),
        }
    }

    #[test]
    fn selects_the_active_graphical_session_of_the_user() {
        let sessions = [
            // Another user's desktop session: never selected.
            session("/org/freedesktop/login1/session/_1", 1001, "wayland", "active"),
            // Our tty session: not graphical.
            session("/org/freedesktop/login1/session/_2", 1000, "tty", "active"),
            // Our graphical desktop session.
            session("/org/freedesktop/login1/session/_3", 1000, "x11", "active"),
        ];
        let selected = select_desktop_session(&sessions, 1000).unwrap();
        assert_eq!(selected.path, "/org/freedesktop/login1/session/_3");
    }

    #[test]
    fn falls_back_to_a_non_active_graphical_session() {
        // Screen-off transition: no session reports `active` yet.
        let sessions = [session("/s/_1", 1000, "wayland", "online")];
        assert!(select_desktop_session(&sessions, 1000).is_some());
    }

    #[test]
    fn should_lock_only_in_login_mode_on_a_rising_edge() {
        assert!(!should_lock(UnlockMode::Manual, true, None));
        assert!(!should_lock(UnlockMode::Manual, true, Some(false)));
        // Entering login mode with the screen already locked: lock.
        assert!(should_lock(UnlockMode::Login, true, None));
        // Rising edge locks; a steady locked screen does not re-lock.
        assert!(should_lock(UnlockMode::Login, true, Some(false)));
        assert!(!should_lock(UnlockMode::Login, true, Some(true)));
        assert!(!should_lock(UnlockMode::Login, false, Some(true)));
    }

    #[test]
    fn no_graphical_session_is_fail_open() {
        let sessions = [
            session("/s/_1", 1000, "tty", "active"),
            session("/s/_2", 1001, "wayland", "active"),
        ];
        assert!(select_desktop_session(&sessions, 1000).is_none());
        assert!(select_desktop_session(&[], 1000).is_none());
    }
}
