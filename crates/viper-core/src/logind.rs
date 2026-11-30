//! logind session-lock watcher (DESIGN.md §7.2) — active only in the
//! `login` unlock mode on Linux.
//!
//! **观测点是 `org.freedesktop.login1.Session` 的 `Lock` 信号,不是
//! `LockedHint` 属性**(v1.1 真机发现):DESIGN 原稿的 LockedHint 依赖
//! 会话方调 `SetLockedHint`——GNOME/mutter 会调,但 Hyprland 栈上
//! (hypridle + quickshell 锁屏)没有任何组件调它,属性永远为 false。
//! 而 `Lock` 信号由 `loginctl lock-session` 无条件发出(hypridle 的
//! `lock_cmd` 正是靠它拉起锁屏),是该栈上唯一可靠的锁屏观测点。
//!
//! 结构:login 模式下每秒解析一次桌面会话(纯函数 seam,单测),然后
//! 阻塞在 logind 信号流上;`Lock` → 落锁,`SessionRemoved`(本会话)→
//! 重新解析。Fail-open(DESIGN.md §13):观测不到 logind 会话时响亮警告、
//! 不落锁;手工锁定不受影响。
//!
//! 已知边界(记录在案):login 模式下通过非 loginctl 途径启动的锁屏
//! (直接跑 lock.sh)不产生 Lock 信号,vault 不落锁——部署契约
//! (§7.2)要求锁屏触发链必须带 `loginctl lock-session`;信号流没有
//! "当前状态"可言,切入 login 模式时屏幕已锁的角落不补锁。

use std::sync::Arc;
use std::time::Duration;

use viper_vault::wire::UnlockMode;
use zbus::blocking::{Connection, MessageIterator};
use zbus::zvariant::OwnedObjectPath;

use crate::daemon::Shared;

/// Environment variable overriding the session-resolution retry interval
/// (milliseconds; default 1000). Test-only knob, same accepted boundary
/// as `VIPER_KDF_PROFILE`.
pub const POLL_INTERVAL_ENV: &str = "VIPER_LOCKED_HINT_POLL_MS";

const LOGIN1: &str = "org.freedesktop.login1";
const MANAGER_PATH: &str = "/org/freedesktop/login1";
const MANAGER_IFACE: &str = "org.freedesktop.login1.Manager";
const SESSION_IFACE: &str = "org.freedesktop.login1.Session";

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
    let graphical =
        |s: &&SessionInfo| s.uid == uid && (s.session_type == "wayland" || s.session_type == "x11");
    sessions
        .iter()
        .find(|s| graphical(s) && s.state == "active")
        .or_else(|| sessions.iter().find(graphical))
}

/// What a logind signal means for the watched session (pure seam).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    /// `Session.Lock` on the watched session path: lock the vault.
    Lock,
    /// `Manager.SessionRemoved` carrying the watched session's path:
    /// re-resolve (the user re-logged; the old path is dead).
    SessionGone,
    /// Anything else (Unlock, other sessions, other interfaces).
    Other,
}

/// Classify one logind broadcast signal. `body_path` is the object path
/// inside a `SessionRemoved` body (`(session_id, path)`); `None` for
/// other signals.
pub fn classify_signal(
    interface: Option<&str>,
    member: Option<&str>,
    path: Option<&str>,
    body_path: Option<&str>,
    watched_session: &str,
) -> SessionEvent {
    match (interface, member) {
        (Some(SESSION_IFACE), Some("Lock")) if path == Some(watched_session) => SessionEvent::Lock,
        (Some(MANAGER_IFACE), Some("SessionRemoved")) if body_path == Some(watched_session) => {
            SessionEvent::SessionGone
        }
        _ => SessionEvent::Other,
    }
}

/// Spawn the watcher thread (daemon entry). It reads the CURRENT unlock
/// mode on every resolution pass and on every signal, so a
/// `set-unlock-mode` switch takes effect without a core restart; in
/// `manual` mode it idles without touching D-Bus (chrome.idle owns that
/// mode, DESIGN.md §7.1).
pub fn spawn_session_lock_watcher(core: Arc<Shared>) {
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
        let mut reported_missing = false;
        loop {
            if core.unlock_mode() != UnlockMode::Login {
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
            let Some(conn_ref) = conn.as_ref() else {
                unreachable!("connection established above");
            };
            let Some(session) = fetch_sessions(conn_ref, uid)
                .ok()
                .and_then(|sessions| select_desktop_session(&sessions, uid).cloned())
            else {
                if !reported_missing {
                    eprintln!(
                        "viper-core: login mode is configured but no ACTIVE graphical \
                         logind session is observable for uid {uid}; screen-lock auto-lock \
                         is DISABLED (fail-open, DESIGN.md §13) — manual locking still works"
                    );
                    reported_missing = true;
                }
                std::thread::sleep(poll);
                continue;
            };
            if reported_missing {
                eprintln!(
                    "viper-core: a logind desktop session appeared; screen-lock auto-lock \
                     is now active"
                );
                reported_missing = false;
            }
            eprintln!(
                "viper-core: watching logind session {} for Lock signals",
                session.path
            );
            if watch_session_lock(conn_ref, &session.path, &core).is_err() {
                // The D-Bus connection died; reconnect on the next pass.
                conn = None;
            }
        }
    });
}

/// Block on the logind signal stream until the watched session locks or
/// vanishes. Broad match rule (all logind signals — low volume), each
/// message classified by the pure seam.
fn watch_session_lock(
    conn: &Connection,
    session_path: &str,
    core: &Arc<Shared>,
) -> Result<(), Box<dyn std::error::Error>> {
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .sender(LOGIN1)?
        .build();
    let iter = MessageIterator::for_match_rule(rule, conn, None)?;
    for msg in iter {
        let msg = msg?; // a stream error ends the watch; caller reconnects
        let header = msg.header();
        let interface = header.interface().map(|i| i.as_str());
        let member = header.member().map(|m| m.as_str());
        let path = header.path().map(|p| p.as_str());
        // SessionRemoved's watched path lives in the body, not the header.
        let body_path: Option<String> = if member == Some("SessionRemoved") {
            msg.body()
                .deserialize::<(String, OwnedObjectPath)>()
                .ok()
                .map(|(_, p)| p.to_string())
        } else {
            None
        };
        match classify_signal(interface, member, path, body_path.as_deref(), session_path) {
            SessionEvent::Lock => {
                // Read the mode at signal time (not arm time): a switch to
                // manual while armed must not lock on the next signal.
                if core.unlock_mode() == UnlockMode::Login {
                    eprintln!(
                        "viper-core: screen locked (logind Session.Lock); vault keys zeroed"
                    );
                    core.lock_now();
                }
            }
            SessionEvent::SessionGone => return Ok(()), // re-resolve
            SessionEvent::Other => {}
        }
    }
    Ok(())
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
        Some("org.freedesktop.DBus.Properties"),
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

    #[test]
    fn classifies_lock_only_on_the_watched_session_path() {
        let watched = "/org/freedesktop/login1/session/_3";
        // Lock on the watched session.
        assert_eq!(
            classify_signal(Some(SESSION_IFACE), Some("Lock"), Some(watched), None, watched),
            SessionEvent::Lock
        );
        // Lock on a DIFFERENT session (multi-seat): ignore.
        assert_eq!(
            classify_signal(
                Some(SESSION_IFACE),
                Some("Lock"),
                Some("/org/freedesktop/login1/session/_9"),
                None,
                watched
            ),
            SessionEvent::Other
        );
        // Unlock on the watched session: not a lock trigger.
        assert_eq!(
            classify_signal(Some(SESSION_IFACE), Some("Unlock"), Some(watched), None, watched),
            SessionEvent::Other
        );
    }

    #[test]
    fn classifies_session_removed_by_body_path() {
        let watched = "/org/freedesktop/login1/session/_3";
        let manager = "/org/freedesktop/login1";
        assert_eq!(
            classify_signal(
                Some(MANAGER_IFACE),
                Some("SessionRemoved"),
                Some(manager),
                Some(watched),
                watched
            ),
            SessionEvent::SessionGone
        );
        // Another session's removal: keep watching.
        assert_eq!(
            classify_signal(
                Some(MANAGER_IFACE),
                Some("SessionRemoved"),
                Some(manager),
                Some("/org/freedesktop/login1/session/_9"),
                watched
            ),
            SessionEvent::Other
        );
        // Unrelated interfaces/members never act.
        assert_eq!(
            classify_signal(Some(MANAGER_IFACE), Some("UserNew"), Some(manager), None, watched),
            SessionEvent::Other
        );
        assert_eq!(classify_signal(None, None, None, None, watched), SessionEvent::Other);
    }
}
