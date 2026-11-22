//! viper-cli: the local client (GLOSSARY: client).
//!
//! Subcommands: `create` (first-run master password), `unlock`, `lock`,
//! `get <条目引用>`, `list`, `pairing approve <fingerprint>`,
//! `pairing revoke <fingerprint>`, `native-shim`. The master password is
//! read from stdin (one line); `get` prints the secret on stdout.
//!
//! Pairing (DESIGN.md §3; ADR-0003): every cli identity is `get-exposed`
//! (get by 条目引用 only). `create`/`unlock`/`lock`/`list` are `full`
//! operations exercised through the shim/extension channel. The out-of-band
//! `pairing approve` works while no client is approved yet (first-run
//! bootstrap); afterwards it requires an approved `full` client.
//!
//! Every invocation: load (or generate) the long-term X25519 identity
//! (private key 0600), connect to the core's UDS socket, run the
//! `$peer.hello` handshake (self-reported pid verified by the core), then
//! one encrypted request (DESIGN.md §3). The display name registered in
//! `clients.json` comes from `$VIPER_CLIENT_NAME` (default `viper-cli`).
//!
//! `native-shim` (GLOSSARY: shim) is the dumb pipe Chrome's native
//! messaging spawns (the manifest `path` is this binary; Chrome passes the
//! extension origin as argv[1], which is treated as `native-shim`). It
//! holds its dedicated identity keypair (`shim.identity`, 0600) so the core
//! can derive its `full` capability at approval time — but it holds no
//! vault keys and makes no decisions: after announcing itself with one
//! `$shim.hello` frame ({ identity pubkey, pid } — what the extension must
//! claim in `$peer.hello`, and the pid the core's peercred check observes),
//! every stdio frame is forwarded verbatim to the UDS socket and back
//! (DESIGN.md §3: stdio frames are isomorphic to UDS frames).

use std::io::{BufWriter, Read, Write};
use std::process::ExitCode;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use viper_vault::channel::{self, Identity};
use viper_vault::paths;
use viper_vault::wire::{Request, Response};
use zeroize::Zeroizing;

const USAGE: &str = "usage:
  viper-cli create              create the vault; master password on stdin
  viper-cli unlock              unlock the vault; master password on stdin
  viper-cli lock                lock the vault (keys zeroed)
  viper-cli get <bookmark-id>/<record-name>   print the secret on stdout
  viper-cli list                list vault metadata (full capability only)
  viper-cli pairing approve <fingerprint>     approve a pending client (out-of-band)
  viper-cli pairing revoke <fingerprint>      revoke a client, effective immediately
  viper-cli native-shim         native messaging shim: stdio frames <-> UDS frames, verbatim";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("viper-cli: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    // Chrome native messaging executes the manifest's `path` with the
    // extension origin as argv[1]; route that to the shim. The shim does
    // NOT validate the origin (ADR-0003 rejected origin checks: any local
    // process could fake the argument; peercred + pairing is the gate).
    match args.first().map(String::as_str) {
        Some("native-shim") if args.len() == 1 => return native_shim(),
        Some(origin) if args.len() == 1 && origin.starts_with("chrome-extension://") => {
            return native_shim()
        }
        _ => {}
    }
    let request = match args.first().map(String::as_str) {
        Some("create") if args.len() == 1 => Request::Create {
            master_password: read_password()?,
        },
        Some("unlock") if args.len() == 1 => Request::Unlock {
            master_password: read_password()?,
        },
        Some("lock") if args.len() == 1 => Request::Lock,
        Some("get") if args.len() == 2 => Request::Get {
            reference: args[1].clone(),
        },
        Some("list") if args.len() == 1 => Request::List,
        Some("pairing") if args.len() == 3 && args[1] == "approve" => Request::ApproveClient {
            fingerprint: args[2].clone(),
        },
        Some("pairing") if args.len() == 3 && args[1] == "revoke" => Request::RevokeClient {
            fingerprint: args[2].clone(),
        },
        _ => return Err(USAGE.to_string()),
    };

    let response = call(&request).map_err(|e| format!("cannot reach viper-core: {e}"))?;
    match response {
        Response::Ok => Ok(()),
        Response::Secret { content, .. } => {
            println!("{content}");
            Ok(())
        }
        Response::Status { state } => {
            println!("{state:?}");
            Ok(())
        }
        Response::PutSecret { reference } | Response::RecordCreated { reference } => {
            println!("{reference}");
            Ok(())
        }
        Response::BookmarkCreated { bookmark_id } => {
            println!("{bookmark_id}");
            Ok(())
        }
        Response::List { bookmarks } => {
            for b in bookmarks {
                if b.records.is_empty() {
                    println!("{}\t{}", b.bookmark_id, b.title);
                }
                for r in b.records {
                    println!("{}/{}\t{}", b.bookmark_id, r.name, b.title);
                }
            }
            Ok(())
        }
        Response::Error { message, .. } => Err(message),
        // The cli has no autofill subcommands (they are the extension's
        // channel); the arms exist only for exhaustiveness.
        Response::Accounts { accounts, .. } => {
            for a in accounts {
                println!("{}\t{}", a.username, a.password);
            }
            Ok(())
        }
        Response::LoginSaved {
            bookmark_id,
            title,
            username,
            updated,
        } => {
            println!("{bookmark_id}\t{title}\t{username}\tupdated:{updated}");
            Ok(())
        }
        // The cli has no export subcommand (plaintext export lives in the
        // extension, spec story 36); the arm exists for exhaustiveness.
        Response::Exported { json, .. } => {
            print!("{json}");
            Ok(())
        }
        Response::GitStatus { initialized, remote } => {
            println!("initialized: {initialized}");
            println!("remote: {}", remote.as_deref().unwrap_or("(none)"));
            Ok(())
        }
        Response::GitOutput {
            command,
            exit_code,
            stdout,
            stderr,
        } => {
            eprintln!("$ {command}");
            print!("{stdout}");
            eprint!("{stderr}");
            if exit_code == 0 {
                Ok(())
            } else {
                Err(format!("git exited with code {exit_code}"))
            }
        }
    }
}

/// The master password arrives on stdin (single line); the buffer is
/// zeroed after use.
fn read_password() -> Result<String, String> {
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin()
        .read_line(&mut buf)
        .map_err(|e| format!("failed to read the master password from stdin: {e}"))?;
    let trimmed = buf.trim_end_matches(['\n', '\r']).to_string();
    if trimmed.is_empty() {
        return Err("empty master password".to_string());
    }
    Ok(trimmed)
}

fn call(request: &Request) -> viper_vault::Result<Response> {
    let identity = Identity::load_or_generate(&paths::cli_identity_path())?;
    let mut stream = std::os::unix::net::UnixStream::connect(paths::socket_path())?;
    let name = std::env::var("VIPER_CLIENT_NAME").unwrap_or_else(|_| "viper-cli".to_string());
    let mut session = channel::client_handshake(&mut stream, &identity, std::process::id(), &name)?;
    let plaintext =
        serde_json::to_vec(request).map_err(|e| viper_vault::Error::Serialize(e.to_string()))?;
    let packet = session.seal(&plaintext)?;
    channel::write_json_frame(&mut stream, &packet)?;
    let packet: viper_vault::wire::Packet = channel::read_json_frame(&mut stream)?;
    let plaintext = session.open(&packet)?;
    serde_json::from_slice(&plaintext)
        .map_err(|e| viper_vault::Error::Protocol(format!("bad response: {e}")))
}

/// The native messaging shim (GLOSSARY: shim): a dumb pipe between the
/// extension's stdio frames and the core's UDS frames. Startup: load (or
/// generate) the dedicated identity (`shim.identity`, 0600 — the file the
/// core reads to derive the `full` fingerprint at approval time), connect
/// to the core socket, announce `$shim.hello` { identity, pid }, then
/// forward every frame verbatim in both directions until either side
/// closes. No vault keys, no decisions (DESIGN.md §3).
///
/// The native messaging host must never write anything but frames to
/// stdout; diagnostics go to stderr.
fn native_shim() -> Result<(), String> {
    let identity = Identity::load_or_generate(&paths::shim_identity_path())
        .map_err(|e| format!("cannot load the shim identity: {e}"))?;
    let stream = std::os::unix::net::UnixStream::connect(paths::socket_path())
        .map_err(|e| format!("cannot reach viper-core: {e}"))?;

    let mut stdout = BufWriter::new(std::io::stdout());
    let hello = serde_json::json!({
        "type": "$shim.hello",
        "identity": B64.encode(identity.public_key()),
        "pid": std::process::id(),
    });
    channel::write_json_frame(&mut stdout, &hello)
        .map_err(|e| format!("cannot announce the shim identity: {e}"))?;

    // Extension → core: verbatim frames, on a thread (stdin reads block
    // even after the core side closes; the process exit reaps it).
    let mut to_core = stream
        .try_clone()
        .map_err(|e| format!("cannot clone the core socket: {e}"))?;
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        loop {
            match channel::read_frame(&mut stdin) {
                Ok(frame) => {
                    if channel::write_frame(&mut to_core, &frame).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        // The extension hung up: wake the core→extension loop via EOF.
        let _ = to_core.shutdown(std::net::Shutdown::Both);
    });

    // Core → extension: verbatim frames, on the main thread; when this
    // loop ends the process exits (Chrome respawns on the next
    // connectNative).
    let mut from_core = stream;
    loop {
        match channel::read_frame(&mut from_core) {
            Ok(frame) => {
                if channel::write_frame(&mut stdout, &frame).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    Ok(())
}
