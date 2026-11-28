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

pub mod attachment;
pub mod backups;
pub mod card;
pub mod crypto;
pub mod entry;
pub mod error;
pub mod filecrypt;
pub mod format;
pub mod generator;
pub mod health;
pub mod import;
pub mod keyfile;
pub mod merge;
pub mod passkey;
pub mod paths;
pub mod profile;
pub mod project;
pub mod scan;
pub mod secret;
pub mod ssh;
pub mod templates;
pub mod totp;
pub mod trash;
pub mod vault;
mod words;

pub use attachment::Attachment;
pub use backups::{BackupInfo, BackupKind, RestoreMode, RestoreSummary};
pub use crypto::KdfParams;
pub use entry::{
    CustomField, Entry, EntryKind, Field, FieldRef, HistoryItem, TotpAlgorithm, TotpConfig,
};
pub use error::{Error, Result};
pub use generator::{PassphraseOptions, PasswordOptions};
pub use keyfile::KeyFile;
pub use merge::{MergeOptions, MergeReport, Replica, Tombstone};
pub use paths::default_vault_path;
pub use profile::{EnvSpec, Profile, ProfileVar, ResolvedVar, VarRef};
pub use project::{PROJECT_FILE_NAME, Project, ProjectFile, TrustedProject};
pub use secret::SecretString;
pub use templates::{KeyTemplate, TemplateField};
pub use totp::TotpCode;
pub use trash::{TrashReason, Trashed};
pub use uuid::Uuid;
pub use vault::Vault;
