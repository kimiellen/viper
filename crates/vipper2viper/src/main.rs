//! vipper2viper: one-shot migration from vipper's VaultExport v2 plaintext
//! export to a viper vault (DESIGN.md §10).
//!
//! Usage:
//!   vipper2viper <export.json> [--data-dir <dir>]
//!
//! The new master password is read from stdin (one line). The vault is
//! written atomically to `<data-dir>/vault.json` (default
//! `$XDG_DATA_HOME/viper` resp. `~/.local/share/viper`). Entry counts and
//! any automatic renames are reported to stderr. Exit code 0 on success
//! (including a no-op re-run), 1 on any failure — a failure never writes a
//! single byte (iron rule 3, DESIGN.md §6.3).

use std::path::PathBuf;
use std::process::ExitCode;

use viper_vault::crypto::KdfParams;
use viper_vault::disk::VaultStore;
use vipper2viper::{migrate, RandomNonce, VaultExport};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    match run() {
        Ok(report) => {
            eprint!("{report}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("vipper2viper: error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> vipper2viper::Result<vipper2viper::MigrationReport> {
    let (export_path, data_dir) = parse_args()?;

    // Validate EVERYTHING before opening the vault directory (iron rule 3).
    let bytes = std::fs::read_to_string(&export_path)?;
    let export = VaultExport::parse(&bytes)?;

    let password = read_password()?;
    let store = VaultStore::open(&data_dir)?;
    migrate(
        &store,
        &export,
        password.as_bytes(),
        &KdfParams::production(),
        &mut RandomNonce,
    )
}

fn parse_args() -> vipper2viper::Result<(PathBuf, PathBuf)> {
    let mut export: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--data-dir" => {
                let value = args.next().ok_or_else(usage)?;
                data_dir = Some(PathBuf::from(value));
            }
            "-h" | "--help" => {
                eprintln!(
                    "usage: vipper2viper <export.json> [--data-dir <dir>]\n\
                     reads the new master password (one line) from stdin"
                );
                std::process::exit(0);
            }
            _ if arg.starts_with('-') => return Err(usage()),
            _ => {
                if export.is_some() {
                    return Err(usage());
                }
                export = Some(PathBuf::from(arg));
            }
        }
    }
    let export = export.ok_or_else(usage)?;
    let data_dir = match data_dir {
        Some(d) => d,
        None => default_data_dir().ok_or_else(usage)?,
    };
    Ok((export, data_dir))
}

fn usage() -> vipper2viper::Error {
    vipper2viper::Error::Export(
        "usage: vipper2viper <export.json> [--data-dir <dir>]".to_string(),
    )
}

fn default_data_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("viper"));
        }
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share/viper"))
}

/// Read the master password as one line from stdin. The bytes are zeroed on
/// drop (DESIGN.md §5 memory hygiene, as far as a one-shot process goes).
fn read_password() -> vipper2viper::Result<Zeroizing<String>> {
    eprint!("master password: ");
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin().read_line(&mut buf)?;
    let trimmed = buf.trim_end_matches(['\r', '\n']).to_string();
    Ok(Zeroizing::new(trimmed))
}
