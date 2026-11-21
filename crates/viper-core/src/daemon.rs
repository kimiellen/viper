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
use std::sync::{Arc, Mutex};

use viper_vault::channel;
use viper_vault::crypto::KdfParams;
use viper_vault::disk::VaultStore;
use viper_vault::wire::{Request, Response};
use viper_vault::{paths, Error};

use crate::peers;
use crate::state::Core;

/// Environment variable selecting the lighter, test-only KDF profile
/// (`KdfParams::for_testing`). Production runs must leave it unset; anyone
/// able to set the core's environment is already inside the threat model's
/// accepted boundary (same-UID, DESIGN.md §13).
pub const KDF_PROFILE_ENV: &str = "VIPER_KDF_PROFILE";

/// Environment variable overriding the iron-rule-2 retry interval
/// (milliseconds; default 1000). Test-only knob, same accepted boundary as
/// [`KDF_PROFILE_ENV`].
pub const FLUSH_RETRY_ENV: &str = "VIPER_FLUSH_RETRY_MS";

/// Run the daemon until the process is killed. Returns only on startup
/// failure.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    run_with_paths(paths::data_dir(), paths::runtime_dir(), create_kdf_params())
}

fn create_kdf_params() -> KdfParams {
    if std::env::var(KDF_PROFILE_ENV).as_deref() == Ok("testing") {
        KdfParams::for_testing()
    } else {
        KdfParams::production()
    }
}

/// As [`run`], with explicit directories (tests).
pub fn run_with_paths(
    data_dir: PathBuf,
    runtime_dir: PathBuf,
    kdf_for_create: KdfParams,
) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::create_dir_all(&data_dir)?;
    std::fs::create_dir_all(&runtime_dir)?;
    set_mode(&runtime_dir, 0o700)?;

    // The flock is acquired before the socket is bound: a second core
    // instance fails here before it can answer any client (DESIGN.md §6.2).
    let store = VaultStore::open(&data_dir)?;
    let core = Arc::new(Mutex::new(Core::boot(store, kdf_for_create)));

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
        match retry_core.lock() {
            Ok(mut core) => {
                core.flush_if_dirty();
            }
            // A poisoned core cannot serve anyway; stop retrying.
            Err(_) => return,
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

fn handle_connection(mut stream: UnixStream, core: Arc<Mutex<Core>>) -> viper_vault::Result<()> {
    let (mut session, intro) = channel::server_handshake(&mut stream)?;
    peers::verify_peer(&stream, intro.pid).map_err(Error::Protocol)?;
    // Pairing registration (DESIGN.md §3): first connect enters the
    // fingerprint (+ user-given name) into clients.json as pending.
    core.lock()
        .map_err(|_| Error::Protocol("core state poisoned".to_string()))?
        .register_client(&intro.fingerprint, &intro.name);
    loop {
        let packet: viper_vault::wire::Packet = channel::read_json_frame(&mut stream)?;
        let plaintext = session.open(&packet)?;
        let request: Request = serde_json::from_slice(&plaintext)
            .map_err(|e| Error::Protocol(format!("bad request JSON: {e}")))?;
        let response = core
            .lock()
            .map_err(|_| Error::Protocol("core state poisoned".to_string()))?
            .handle(&request, &intro.fingerprint);
        let plaintext =
            serde_json::to_vec(&response).map_err(|e| Error::Serialize(e.to_string()))?;
        let packet = session.seal(&plaintext)?;
        channel::write_json_frame(&mut stream, &packet)?;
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
