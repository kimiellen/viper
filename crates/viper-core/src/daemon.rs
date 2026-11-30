//! Daemon bootstrap and connection serving.
//!
//! Startup: open the data directory (flock single writer, DESIGN.md §6.2) →
//! load vault.json if present (parse failure = read-only error state, iron
//! rule 1) → bind the UDS socket (0600) → serve connections. Blocking IO
//! with one thread per connection; the runtime choice is deliberately
//! threads (spec §Dependencies leaves tokio-or-threads open; a single-user
//! daemon does not need an async runtime).

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};

use viper_vault::channel;
use viper_vault::crypto::KdfParams;
use viper_vault::disk::VaultStore;
use viper_vault::wire::{Request, Response};
use viper_vault::{paths, Error};

use crate::peers;
use crate::state::{Core, GetAttempt};

/// Environment variable selecting the lighter, test-only KDF profile
/// (`KdfParams::for_testing`). Production runs must leave it unset; anyone
/// able to set the core's environment is already inside the threat model's
/// accepted boundary (same-UID, DESIGN.md §13).
pub const KDF_PROFILE_ENV: &str = "VIPER_KDF_PROFILE";

/// Environment variable overriding the iron-rule-2 retry interval
/// (milliseconds; default 1000). Test-only knob, same accepted boundary as
/// [`KDF_PROFILE_ENV`].
pub const FLUSH_RETRY_ENV: &str = "VIPER_FLUSH_RETRY_MS";

/// Environment variable overriding the token TTL (milliseconds; default
/// 8h = [`crate::state::DEFAULT_TOKEN_TTL_MS`]). Test-only knob, same
/// accepted boundary as [`KDF_PROFILE_ENV`].
pub const TOKEN_TTL_ENV: &str = "VIPER_TOKEN_TTL_MS";

/// Environment variable overriding the 自动归档 scheduler interval
/// (milliseconds; default 24h). Test-only knob, same accepted boundary
/// as [`KDF_PROFILE_ENV`].
pub const AUTO_ARCHIVE_ENV: &str = "VIPER_AUTO_ARCHIVE_MS";

/// Default 自动归档 interval: 24h.
const AUTO_ARCHIVE_DEFAULT_MS: u64 = 24 * 3600 * 1000;

/// Shared core plus the change condvar (§7.4 queueing): queued `get`
/// waiters sleep on `changed`; EVERY handled request notifies (unlock,
/// lock, prompt resolution, CRUD — any of them can release a waiter).
pub struct Shared {
    core: Mutex<Core>,
    changed: Condvar,
}

impl Shared {
    fn new(core: Core) -> Self {
        Shared {
            core: Mutex::new(core),
            changed: Condvar::new(),
        }
    }

    fn lock_core(&self) -> std::sync::MutexGuard<'_, Core> {
        // A poisoned core cannot serve; match the existing handling
        // (refuse the request with a protocol error upstream).
        self.core.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// System-driven lock (DESIGN.md §7.2 logind `LockedHint` watcher):
    /// zero the keys and wake every queued waiter (§7.4) so it
    /// re-evaluates against the locked vault.
    pub fn lock_now(&self) {
        self.lock_core().lock_now();
        self.changed.notify_all();
    }

    /// The CURRENT unlock mode — read by the logind watcher on every poll,
    /// so a `set-unlock-mode` switch takes effect without a restart.
    pub fn unlock_mode(&self) -> viper_vault::wire::UnlockMode {
        self.lock_core().unlock_mode()
    }
}

/// Run the daemon until the process is killed. Returns only on startup
/// failure.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    run_with_paths(
        paths::data_dir(),
        paths::runtime_dir(),
        create_kdf_params(),
        crate::mode::load_unlock_mode(),
    )
}

fn create_kdf_params() -> KdfParams {
    if std::env::var(KDF_PROFILE_ENV).as_deref() == Ok("testing") {
        KdfParams::for_testing()
    } else {
        KdfParams::production()
    }
}

/// As [`run`], with explicit directories and unlock mode (tests).
pub fn run_with_paths(
    data_dir: PathBuf,
    runtime_dir: PathBuf,
    kdf_for_create: KdfParams,
    unlock_mode: viper_vault::wire::UnlockMode,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(&data_dir)?;
    std::fs::create_dir_all(&runtime_dir)?;
    set_mode(&runtime_dir, 0o700)?;

    // The flock is acquired before the socket is bound: a second core
    // instance fails here before it can answer any client (DESIGN.md §6.2).
    let store = VaultStore::open(&data_dir)?;
    let mut booted =
        Core::boot_with_mode(store, kdf_for_create, unlock_mode, paths::unlock_mode_path());
    // Test-only token TTL knob (same accepted boundary as KDF_PROFILE_ENV).
    if let Ok(ms) = std::env::var(TOKEN_TTL_ENV) {
        if let Ok(ms) = ms.parse::<u64>() {
            booted.set_token_ttl_ms(ms);
        }
    }
    let core = Arc::new(Shared::new(booted));

    // logind session-lock watcher (DESIGN.md §7.2): spawned
    // unconditionally — it reads the CURRENT unlock mode on every
    // resolution pass and every signal, so switching modes via
    // `set-unlock-mode` takes effect immediately (and manual mode never
    // acts on the signal; chrome.idle owns that mode). Fail-open when no
    // session is observable (warned loudly whenever login mode is active).
    crate::logind::spawn_session_lock_watcher(Arc::clone(&core));

    // Iron rule 2 (spec story 29): after a failed write-through the core
    // keeps serving from memory; this loop retries the flush until the disk
    // recovers, without any client action.
    let retry_interval = std::env::var(FLUSH_RETRY_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(std::time::Duration::from_millis)
        .unwrap_or(std::time::Duration::from_secs(1));
    let retry_core = Arc::clone(&core);
    std::thread::spawn(move || loop {
        std::thread::sleep(retry_interval);
        retry_core.lock_core().flush_if_dirty();
    });

    // 自动归档 scheduler (GLOSSARY): run at core startup and then every
    // interval (default 24h; VIPER_AUTO_ARCHIVE_MS test knob, same
    // accepted boundary as KDF_PROFILE_ENV). Archiving flips a plaintext
    // status flag, so the startup run works while the vault is still
    // locked; autoArchiveDays = 0 short-circuits inside the pass.
    let archive_interval = std::env::var(AUTO_ARCHIVE_ENV)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(AUTO_ARCHIVE_DEFAULT_MS);
    let archive_core = Arc::clone(&core);
    std::thread::spawn(move || {
        archive_core.lock_core().run_auto_archive();
        loop {
            std::thread::sleep(std::time::Duration::from_millis(archive_interval));
            archive_core.lock_core().run_auto_archive();
        }
    });

    let socket_path = runtime_dir.join("core.sock");
    if socket_path.exists() {
        std::fs::remove_file(&socket_path)?;
    }
    let listener = UnixListener::bind(&socket_path)?;
    set_mode(&socket_path, 0o600)?;
    println!("viper-core: listening on {}", socket_path.display());

    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let core = Arc::clone(&core);
                std::thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, core) {
                        if !matches!(e, Error::Disconnected) {
                            eprintln!("viper-core: connection ended: {e}");
                        }
                    }
                });
            }
            Err(e) => eprintln!("viper-core: accept failed: {e}"),
        }
    }
    Ok(())
}

fn handle_connection(mut stream: UnixStream, core: Arc<Shared>) -> viper_vault::Result<()> {
    let (mut session, intro) = channel::server_handshake(&mut stream)?;
    peers::verify_peer(&stream, intro.pid).map_err(Error::Protocol)?;
    // Pairing registration (DESIGN.md §3): first connect enters the
    // fingerprint (+ user-given name) into clients.json as pending.
    core.lock_core()
        .register_client(&intro.fingerprint, &intro.name);
    loop {
        let packet: viper_vault::wire::Packet = channel::read_json_frame(&mut stream)?;
        let plaintext = session.open(&packet)?;
        let request: Request = serde_json::from_slice(&plaintext)
            .map_err(|e| Error::Protocol(format!("bad request JSON: {e}")))?;
        let response = match &request {
            // §7.4 queueing: secret fetches arriving while locked (or
            // awaiting a 🔔 decision) QUEUE — this connection's thread
            // sleeps on the change condvar until the fetch resolves or
            // the client's --wait deadline expires. Every other request
            // notifies the waiters.
            Request::Get {
                reference,
                wait_seconds,
            } => get_blocking(&core, reference, *wait_seconds, &intro.fingerprint),
            _ => {
                let response = core.lock_core().handle(&request, &intro.fingerprint);
                core.changed.notify_all();
                response
            }
        };
        let plaintext =
            serde_json::to_vec(&response).map_err(|e| Error::Serialize(e.to_string()))?;
        let packet = session.seal(&plaintext)?;
        channel::write_json_frame(&mut stream, &packet)?;
    }
}

/// One fetch with §7.4 queueing semantics: poll the non-blocking policy
/// attempt; while queued, sleep on the change condvar (woken by any
/// state change — unlock, lock, prompt resolution). `wait_seconds`
/// (cli `--wait N`) bounds the total wait; expiry is a clear, audited
/// `wait-timeout` error (spec story 10).
fn get_blocking(
    core: &Shared,
    reference: &str,
    wait_seconds: Option<u64>,
    client: &str,
) -> Response {
    let deadline = wait_seconds
        .map(|s| std::time::Instant::now() + std::time::Duration::from_secs(s));
    let mut guard = core.lock_core();
    loop {
        match guard.handle_get(reference, client) {
            GetAttempt::Done(response) => {
                // A terminal get may have raised a 🔔 prompt (queued
                // behind it) — wake pollers either way.
                core.changed.notify_all();
                return response;
            }
            GetAttempt::Queued(_) => {
                let now = std::time::Instant::now();
                match deadline {
                    _ if deadline.is_some_and(|d| now >= d) => {
                        return guard.get_wait_timeout(client, reference, wait_seconds.unwrap_or(0));
                    }
                    Some(d) => {
                        let (g, timeout) = core
                            .changed
                            .wait_timeout(guard, d - now)
                            .unwrap_or_else(|e| e.into_inner());
                        guard = g;
                        if timeout.timed_out() {
                            return guard.get_wait_timeout(
                                client,
                                reference,
                                wait_seconds.unwrap_or(0),
                            );
                        }
                    }
                    None => {
                        guard = core.changed.wait(guard).unwrap_or_else(|e| e.into_inner());
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &std::path::Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Client-side helper shared by tests and benches: one request over a fresh
/// connection. Not part of the daemon; here to avoid duplicating the
/// request/response plumbing.
pub fn call(
    socket_path: &std::path::Path,
    identity: &channel::Identity,
    request: &Request,
) -> viper_vault::Result<Response> {
    let mut stream = UnixStream::connect(socket_path)?;
    let mut session =
        channel::client_handshake(&mut stream, identity, std::process::id(), "test-client")?;
    let plaintext = serde_json::to_vec(request).map_err(|e| Error::Serialize(e.to_string()))?;
    let packet = session.seal(&plaintext)?;
    channel::write_json_frame(&mut stream, &packet)?;
    let packet: viper_vault::wire::Packet = channel::read_json_frame(&mut stream)?;
    let plaintext = session.open(&packet)?;
    serde_json::from_slice(&plaintext).map_err(|e| Error::Protocol(format!("bad response: {e}")))
}
