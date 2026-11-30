//! viper-cli: the local client (GLOSSARY: client).
//!
//! Subcommands: `create` (first-run master password), `unlock`, `lock`,
//! `get <条目引用>`, `run -e VAR=<条目引用> -- <cmd> [args...]`,
//! `pairing list`, `pairing approve <fingerprint>`,
//! `pairing revoke <fingerprint>`, `native-shim`. The master password is
//! read from stdin (one line); `get` prints the secret on stdout.
//! `run` is 消费模式 3 (docs/external-integration.md): it fetches each
//! `-e` secret serially and then REPLACES itself with the child command
//! via exec — see run_command for why exec rather than spawn.
//!
//! Pairing (DESIGN.md §3; ADR-0003): every cli identity is `get-exposed`
//! (get by 条目引用 only — no `list`, no management operations). Pairing
//! administration (`pairing list/approve/revoke`) is accepted from any
//! same-UID local client regardless of pairing state: peercred already
//! proves the local user, and the capability matrix is a management
//! boundary, not a security boundary (ADR-0003).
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

use std::io::BufWriter;
use std::process::ExitCode;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use viper_vault::channel::{self, Identity};
use viper_vault::paths;
use viper_vault::wire::{Request, Response, UnlockMode};
use zeroize::Zeroizing;

const USAGE: &str = "usage:
  viper-cli create              create the vault; master password on stdin
  viper-cli unlock              unlock the vault; master password on stdin
  viper-cli lock                lock the vault (keys zeroed)
  viper-cli get [--wait N] <bookmark-id>/<record-name>   print the secret on stdout, byte-exact
                  (no added newline; queues while locked or awaiting a 🔔 decision;
                  --wait N bounds that to N seconds)
  viper-cli run [--wait N] -e VAR=<bookmark-id>/<record-name> [-e ...] -- <cmd> [args...]
                  fetch each VAR serially, then exec <cmd> with them injected into its
                  environment (消费模式 3, docs/external-integration.md); --wait N
                  bounds EACH fetch; a failed fetch aborts before the child starts
  viper-cli pairing list                        list paired/pending clients (fingerprints, state, capability)
  viper-cli pairing approve <fingerprint>     approve a pending client (out-of-band)
  viper-cli pairing revoke <fingerprint>      revoke a client, effective immediately
  viper-cli unlock-mode manual|login    switch the unlock mode (DESIGN.md §7); `login` reads the
                  master password from stdin and verifies it twice: against the login PAM
                  stack locally AND against the current vault key in core
  viper-cli native-shim         native messaging shim: stdio frames <-> UDS frames, verbatim";

/// Exit-code taxonomy: usage errors exit 2 (bad arguments, before any
/// network I/O); runtime failures exit 1; `run` exec failure exits 127
/// (shell convention for "command not found"); a `run` child's exit
/// status is passed through by construction (exec, see run_command).
struct Failure {
    message: String,
    code: u8,
}

impl Failure {
    fn runtime(message: String) -> Self {
        Failure { message, code: 1 }
    }

    fn usage(message: String) -> Self {
        Failure { message, code: 2 }
    }

    /// `run`'s exec failed (shell convention: 127 = command not found /
    /// not executable).
    fn exec_failure(message: String) -> Self {
        Failure { message, code: 127 }
    }
}

/// Pre-existing error paths are runtime failures (exit 1).
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Failure::runtime(message)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("viper-cli: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}

fn run(args: Vec<String>) -> Result<(), Failure> {
    // Chrome native messaging executes the manifest's `path` with the
    // extension origin as argv[1]; route that to the shim. The shim does
    // NOT validate the origin (ADR-0003 rejected origin checks: any local
    // process could fake the argument; peercred + pairing is the gate).
    match args.first().map(String::as_str) {
        Some("native-shim") if args.len() == 1 => return native_shim().map_err(Failure::runtime),
        Some(origin) if args.len() == 1 && origin.starts_with("chrome-extension://") => {
            return native_shim().map_err(Failure::runtime)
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
        Some("get") => parse_get_args(&args[1..])?,
        Some("run") => return run_command(&args[1..]),
        // Deliberately NOT in the usage text: cli identities are
        // get-exposed (ADR-0003), so `list` can never succeed here — the
        // arm only forwards to the core for its clear capability error.
        Some("list") if args.len() == 1 => Request::List,
        Some("pairing") if args.len() == 2 && args[1] == "list" => Request::ListClients,
        Some("pairing") if args.len() == 3 && args[1] == "approve" => Request::ApproveClient {
            fingerprint: args[2].clone(),
        },
        Some("pairing") if args.len() == 3 && args[1] == "revoke" => Request::RevokeClient {
            fingerprint: args[2].clone(),
        },
        Some("unlock-mode") if args.len() == 2 => unlock_mode_request(&args[1])?,
        _ => return Err(Failure::usage(USAGE.to_string())),
    };

    let response = call(&request).map_err(|e| format!("cannot reach viper-core: {e}"))?;
    match response {
        Response::Ok => Ok(()),
        Response::Secret { content, .. } => {
            // Stable interface (ADR-0004): the secret VERBATIM on stdout —
            // no cli-added newline (PEM-style secrets end in one already,
            // so an added byte would make the two indistinguishable).
            // Explicit write+flush: block-buffered stdout must not lose
            // bytes on the exit path.
            use std::io::Write as _;
            let mut stdout = std::io::stdout().lock();
            write!(stdout, "{content}")
                .and_then(|()| stdout.flush())
                .map_err(|e| Failure::runtime(format!("cannot write the secret to stdout: {e}")))?;
            Ok(())
        }
        Response::Status { state, unlock_mode } => {
            println!("{state:?}\t{unlock_mode:?}");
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
        // `pairing list`: one line per client — fingerprint, state,
        // capability (`-` while pending), name.
        Response::Clients { clients } => {
            for c in clients {
                println!(
                    "{}\t{}\t{}\t{}",
                    c.fingerprint,
                    c.state,
                    c.capability.as_deref().unwrap_or("-"),
                    c.name
                );
            }
            Ok(())
        }
        // The cli never asks for prompts (that's the extension's channel);
        // the arm exists for exhaustiveness.
        Response::Prompts { prompts } => {
            for p in prompts {
                println!("{}\t{}\t{}", p.id, p.client, p.reference);
            }
            Ok(())
        }
        Response::Error { message, .. } => Err(Failure::runtime(message)),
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
        // The cli has no sync-status subcommand (the wui three-button UI
        // is its surface); the arm exists for exhaustiveness.
        Response::GitSyncStatus {
            initialized,
            remote_configured,
            dirty,
            ahead,
            behind,
        } => {
            println!("initialized: {initialized}");
            println!("remote_configured: {remote_configured}");
            println!("dirty: {dirty}");
            println!("ahead: {ahead}");
            println!("behind: {behind}");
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
                Err(Failure::runtime(format!("git exited with code {exit_code}")))
            }
        }
        // The cli has no settings/audit/management-table subcommands
        // (they are the extension's channel); the arms exist only for
        // exhaustiveness.
        Response::Settings {
            auto_archive_days, ..
        } => {
            println!("autoArchiveDays: {auto_archive_days}");
            Ok(())
        }
        Response::Audit { entries } => {
            for e in entries {
                println!("{}\t{}\t{}\t{}", e.time, e.client, e.reference, e.result);
            }
            Ok(())
        }
        Response::TagCreated { id } | Response::LinkedInfoCreated { id } => {
            println!("{id}");
            Ok(())
        }
    }
}

/// Parse `unlock-mode <manual|login>` (DESIGN.md §7). The `login` switch
/// is double-verified: ① locally against the login PAM stack (proves the
/// password IS the desktop login password), ② in core against the current
/// vault key (proves it IS the master password). `manual` needs nothing —
/// it is always a safe fallback.
fn unlock_mode_request(mode_arg: &str) -> Result<Request, Failure> {
    let mode = match mode_arg {
        "manual" => UnlockMode::Manual,
        "login" => UnlockMode::Login,
        _ => return Err(Failure::usage(USAGE.to_string())),
    };
    let master_password = if mode == UnlockMode::Login {
        let password = read_password()?;
        verify_against_login_pam(&password)?;
        password
    } else {
        String::new()
    };
    Ok(Request::SetUnlockMode {
        mode,
        master_password,
    })
}

/// `unlock-mode login` step ①: authenticate the current user against the
/// `login` PAM stack (pam_authenticate). Only when this passes does the
/// cli proceed to step ② (the core's key verification).
#[cfg(target_os = "linux")]
fn verify_against_login_pam(password: &str) -> Result<(), Failure> {
    use pam_client::{Context, ConversationHandler, ErrorCode, Flag};

    /// Feeds the stdin password to every PAM prompt; info/error messages
    /// go to stderr (they explain WHY a check failed, e.g. faillock).
    struct Conv<'a> {
        password: &'a str,
    }
    impl ConversationHandler for Conv<'_> {
        fn prompt_echo_on(
            &mut self,
            _prompt: &std::ffi::CStr,
        ) -> Result<std::ffi::CString, ErrorCode> {
            std::ffi::CString::new(self.password).map_err(|_| ErrorCode::BUF_ERR)
        }
        fn prompt_echo_off(
            &mut self,
            _prompt: &std::ffi::CStr,
        ) -> Result<std::ffi::CString, ErrorCode> {
            std::ffi::CString::new(self.password).map_err(|_| ErrorCode::BUF_ERR)
        }
        fn text_info(&mut self, msg: &std::ffi::CStr) {
            eprintln!("pam login: {}", msg.to_string_lossy());
        }
        fn error_msg(&mut self, msg: &std::ffi::CStr) {
            eprintln!("pam login: {}", msg.to_string_lossy());
        }
    }

    let username = std::env::var("USER").map_err(|_| {
        Failure::runtime(
            "USER is not set; cannot resolve the current user for the login PAM check".to_string(),
        )
    })?;
    let mut context = Context::new("login", Some(&username), Conv { password })
        .map_err(|e| Failure::runtime(format!("cannot open the login PAM context: {e}")))?;
    context.authenticate(Flag::NONE).map_err(|e| {
        Failure::runtime(format!(
            "the submitted password does not authenticate against the login PAM stack ({e}); \
             `unlock-mode login` requires 主密码 == 登录密码"
        ))
    })?;
    Ok(())
}

/// The PAM login check exists only on Linux (§7.2); on other platforms
/// `unlock-mode login` is not yet supported (macOS keychain unlock is the
/// v1.1 second batch, §7.3).
#[cfg(not(target_os = "linux"))]
fn verify_against_login_pam(_password: &str) -> Result<(), Failure> {
    Err(Failure::usage(
        "unlock-mode login is not supported on this platform yet".to_string(),
    ))
}

/// Parse `get` arguments: `get <条目引用> [--wait N]` (flag order-free).
/// `--wait N` bounds the locked/🔔-prompt queueing to N seconds
/// (spec story 10); absent = wait indefinitely (story 9).
fn parse_get_args(args: &[String]) -> Result<Request, Failure> {
    let mut reference: Option<String> = None;
    let mut wait_seconds: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--wait" {
            let seconds = parse_wait_value(args, i)?;
            if wait_seconds.replace(seconds).is_some() {
                return Err(Failure::usage("--wait given twice".to_string()));
            }
            i += 2;
        } else if reference.is_none() {
            reference = Some(args[i].clone());
            i += 1;
        } else {
            return Err(Failure::usage(USAGE.to_string()));
        }
    }
    let reference = reference.ok_or_else(|| Failure::usage(USAGE.to_string()))?;
    Ok(Request::Get {
        reference,
        wait_seconds,
    })
}

/// The value of a `--wait` flag at `args[i]` (shared by `get` and
/// `run`; N bounds EACH fetch server-side — the same `wait_seconds`
/// wire field, sent per request).
fn parse_wait_value(args: &[String], i: usize) -> Result<u64, Failure> {
    let value = args
        .get(i + 1)
        .ok_or_else(|| Failure::usage("--wait needs a number of seconds".to_string()))?;
    value
        .parse()
        .map_err(|_| Failure::usage(format!("--wait needs a non-negative integer, got {value:?}")))
}

/// Environment variable names follow the shell convention
/// `[A-Za-z_][A-Za-z0-9_]*`; anything else is a usage error, not an
/// env entry the child may or may not be able to read.
fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    match bytes.next() {
        Some(b) if b == b'_' || b.is_ascii_alphabetic() => {}
        _ => return false,
    }
    bytes.all(|b| b == b'_' || b.is_ascii_alphanumeric())
}

/// One `-e VAR=<条目引用>` pair from the `run` command line.
struct EnvInjection {
    name: String,
    reference: String,
}

/// An injection whose secret has been fetched; the plaintext is wiped
/// on drop.
struct FetchedEnv {
    name: String,
    content: Zeroizing<String>,
}

/// `run` — 消费模式 3 (spec story 45; docs/external-integration.md):
/// inject secrets into a child command's environment.
///
/// Contract: fetch every `-e VAR=<条目引用>` SERIALLY (reusing the
/// plain `Get` wire request; core and protocol are untouched); any
/// failed fetch aborts the whole command (exit 1, naming the VAR)
/// BEFORE the child starts — never launch with half an environment.
/// The child inherits this process's environment and stdio.
///
/// The child is started with exec, not spawn: after the last fetch the
/// process image is REPLACED. exec destroys the address space — the
/// strongest possible hygiene for the fetched plaintext (vipper could
/// only `delete env[name]` and drop a JS string reference) — and makes
/// signal handling and exit-status passthrough non-issues: only one
/// process exists, so the terminal's Ctrl-C reaches the child directly
/// and the shell observes the child's own exit code / 128+signal. The
/// cost: an exec failure (command not found) exits 127 and nothing can
/// run after the child finishes — nothing needs to (YAGNI).
fn run_command(args: &[String]) -> Result<(), Failure> {
    let mut injections: Vec<EnvInjection> = Vec::new();
    let mut wait_seconds: Option<u64> = None;
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        match args[i].as_str() {
            "-e" | "--env" => {
                let spec = args.get(i + 1).ok_or_else(|| {
                    Failure::usage("-e needs VAR=<bookmark-id>/<record-name>".to_string())
                })?;
                let (name, reference) = spec.split_once('=').ok_or_else(|| {
                    Failure::usage(format!("-e expects VAR=<条目引用>, got {spec:?}"))
                })?;
                if !valid_env_name(name) {
                    return Err(Failure::usage(format!(
                        "-e expects a valid environment variable name, got {name:?}"
                    )));
                }
                if injections.iter().any(|seen| seen.name == name) {
                    return Err(Failure::usage(format!("-e {name} given twice")));
                }
                injections.push(EnvInjection {
                    name: name.to_string(),
                    reference: reference.to_string(),
                });
                i += 2;
            }
            "--wait" => {
                let seconds = parse_wait_value(args, i)?;
                if wait_seconds.replace(seconds).is_some() {
                    return Err(Failure::usage("--wait given twice".to_string()));
                }
                i += 2;
            }
            other => {
                return Err(Failure::usage(format!(
                    "unknown run argument {other:?} (only -e/--env and --wait before --)"
                )));
            }
        }
    }
    let command = args.get(i + 1);
    let command_args = &args[(i + 2).min(args.len())..];
    if args.get(i).map(String::as_str) != Some("--") || command.is_none() || injections.is_empty()
    {
        return Err(Failure::usage(USAGE.to_string()));
    }
    let command = command.unwrap();

    // Serial fetch; any failure aborts before exec, naming the VAR.
    let mut secrets: Vec<FetchedEnv> = Vec::with_capacity(injections.len());
    for EnvInjection { name, reference } in &injections {
        let response = call(&Request::Get {
            reference: reference.clone(),
            wait_seconds,
        })
        .map_err(|e| {
            Failure::runtime(format!("-e {name}={reference}: cannot reach viper-core: {e}"))
        })?;
        match response {
            Response::Secret { content, .. } => {
                secrets.push(FetchedEnv {
                    name: name.clone(),
                    content: Zeroizing::new(content),
                });
            }
            Response::Error { message, .. } => {
                return Err(Failure::runtime(format!("-e {name}={reference}: {message}")));
            }
            other => {
                return Err(Failure::runtime(format!(
                    "-e {name}={reference}: unexpected response: {other:?}"
                )));
            }
        }
    }

    let error = {
        let mut child = std::process::Command::new(command);
        child.args(command_args);
        for FetchedEnv { name, content } in &secrets {
            child.env(name, content.as_str());
        }
        // exec returns only on failure; on success this process IS the
        // child (exit status and signals are the child's own).
        use std::os::unix::process::CommandExt;
        child.exec()
        // Reached only when exec failed: `child` drops here, freeing
        // its env copies (freed, not wiped — the process exits
        // immediately after, so the OS reclaims them).
    };
    // Our own copies are wiped as `secrets` (Zeroizing) drops.
    Err(Failure::exec_failure(format!(
        "cannot exec {command:?}: {error}"
    )))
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
        while let Ok(frame) = channel::read_frame(&mut stdin) {
            if channel::write_frame(&mut to_core, &frame).is_err() {
                break;
            }
        }
        // The extension hung up: wake the core→extension loop via EOF.
        let _ = to_core.shutdown(std::net::Shutdown::Both);
    });

    // Core → extension: verbatim frames, on the main thread; when this
    // loop ends the process exits (Chrome respawns on the next
    // connectNative).
    let mut from_core = stream;
    while let Ok(frame) = channel::read_frame(&mut from_core) {
        if channel::write_frame(&mut stdout, &frame).is_err() {
            break;
        }
    }
    Ok(())
}
