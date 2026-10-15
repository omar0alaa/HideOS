//! HideOS vault core.
//!
//! A vault is one file encrypted with XChaCha20-Poly1305 under a random vault
//! key. The vault key is wrapped by a key derived from the master password with
//! Argon2id. See [`format`] for the byte layout.
//!
//! ```no_run
//! use hide_core::{Entry, KdfParams, Vault};
//!
//! let mut vault = Vault::create("vault.hide", "correct horse", KdfParams::default())?;
//! vault.add(Entry::api_key("Claude", "anthropic", "sk-ant-...", Some("ANTHROPIC_API_KEY")))?;
//! vault.save()?;
//! # Ok::<(), hide_core::Error>(())
//! ```

pub mod crypto;
pub mod entry;
pub mod error;
pub mod format;
pub mod secret;
pub mod vault;

pub use crypto::KdfParams;
pub use entry::{Entry, EntryKind, HistoryItem, TotpAlgorithm, TotpConfig};
pub use error::{Error, Result};
pub use secret::SecretString;
pub use vault::Vault;
