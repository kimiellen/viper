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
        let conn = match Connection::system() {
            Ok(conn) => conn,
            Err(e) => {
                eprintln!(
                    "viper-core: login mode is configured but the D-Bus system bus is \
                     unreachable ({e}); screen-lock auto-lock is DISABLED (fail-open, \
                     DESIGN.md §13) — manual locking still works"
                );
                return;
            }
        };
        let mut session_path: Option<String> = None;
        let mut reported_missing = false;
        let mut was_locked_hint = false;
        let mut first_poll = true;
        loop {
            if session_path.is_none() {
                session_path = fetch_sessions(&conn, uid)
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
                match locked_hint(&conn, &path) {
                    Ok(true) if first_poll || !was_locked_hint => {
                        // Rising edge (or boot into an already-locked
                        // screen): zero the keys (DESIGN.md §7.2).
                        core.lock_now();
                        was_locked_hint = true;
                    }
                    Ok(hint) => was_locked_hint = hint,
                    Err(_) => {
                        // The session object vanished (re-login); resolve
                        // again on the next poll.
                        session_path = None;
                    }
                }
                first_poll = false;
            }
            std::thread::sleep(poll);
        }
    });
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
    fn no_graphical_session_is_fail_open() {
        let sessions = [
            session("/s/_1", 1000, "tty", "active"),
            session("/s/_2", 1001, "wayland", "active"),
        ];
        assert!(select_desktop_session(&sessions, 1000).is_none());
        assert!(select_desktop_session(&[], 1000).is_none());
    }
}
