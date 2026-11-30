//! viper-core: the daemon and sole trust anchor (GLOSSARY: core).
//!
//! - Owns the in-memory vault model (runtime source of truth; vault.json is
//!   a write-through snapshot, DESIGN.md §6.2).
//! - Sole holder of key material: keys live in memory only (best-effort
//!   `mlock` against swap) and are zeroed on lock (DESIGN.md §5, §7).
//! - Serves the wire protocol (serde types in `viper-vault`) over a UDS
//!   socket (0600), with peercred same-UID + pid verification against the
//!   `$peer.hello` frame (DESIGN.md §3).

pub mod audit;
pub mod clients;
pub mod daemon;
pub mod git;
pub mod logind;
pub mod mode;
pub mod peers;
pub mod state;
