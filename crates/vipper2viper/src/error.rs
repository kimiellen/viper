//! Error type for the migration tool.

use std::fmt;

/// Errors surfaced by `vipper2viper`. Every variant is fatal for the run:
/// iron rule 3 (DESIGN.md §6.3) means a single invalid byte in the export —
/// or any vault-side failure — aborts before anything is written.
#[derive(Debug)]
pub enum Error {
    /// The export failed structural or referential validation.
    Export(String),
    /// A viper-vault failure (parse of an existing vault, crypto, disk).
    Vault(viper_vault::Error),
    /// Reading the export file failed.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Export(m) => write!(f, "invalid VaultExport: {m}"),
            Error::Vault(e) => write!(f, "vault error: {e}"),
            Error::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<viper_vault::Error> for Error {
    fn from(e: viper_vault::Error) -> Self {
        Error::Vault(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
