//! viper-cli: the local client (GLOSSARY: client).
//!
//! Subcommands: `create` (first-run master password), `unlock`, `lock`,
//! `get <条目引用>`, `list`, `pairing approve <fingerprint>`,
//! `pairing revoke <fingerprint>`. The master password is read from stdin
//! (one line); `get` prints the secret on stdout.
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

use std::process::ExitCode;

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
  viper-cli pairing revoke <fingerprint>      revoke a client, effective immediately";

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
        Response::PutSecret { reference } => {
            println!("{reference}");
            Ok(())
        }
        Response::List { bookmarks } => {
            for b in bookmarks {
                if b.records.is_empty() {
                    println!("{}\t{}", b.bookmark_id, b.title);
                }
                for r in b.records {
                    println!("{}/{r}\t{}", b.bookmark_id, b.title);
                }
            }
            Ok(())
        }
        Response::Error { message, .. } => Err(message),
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
