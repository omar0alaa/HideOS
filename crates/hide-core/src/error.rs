use std::{io, path::PathBuf};

use uuid::Uuid;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("not a HideOS vault file")]
    NotAVault,

    #[error("invalid vault file: {0}")]
    InvalidFormat(&'static str),

    #[error("unsupported vault format version {0}")]
    UnsupportedVersion(u16),

    #[error("invalid key-derivation parameters: {0}")]
    InvalidKdfParams(String),

    /// The vault key could not be unwrapped. Either the password is wrong or the
    /// KDF section of the header (params, salt) was modified; the two are
    /// cryptographically indistinguishable.
    #[error("wrong master password")]
    WrongPassword,

    /// The password was right but the payload failed authentication.
    #[error("vault contents failed authentication: the file is corrupted or was tampered with")]
    Corrupted,

    #[error("wrong password, or this isn't a file HideOS encrypted")]
    WrongFileKey,

    #[error("the encrypted file is damaged or incomplete")]
    FileDamaged,

    #[error("this file was encrypted by a newer version of HideOS")]
    NewerFile,

    #[error("the file is too large to encrypt")]
    FileTooLarge,

    #[error("the file's name can't be stored (too long, or not valid text)")]
    BadFileName,

    #[error("cancelled")]
    Cancelled,

    #[error("passkey: {0}")]
    Passkey(&'static str),

    #[error("this vault also needs its key file")]
    KeyFileRequired,

    #[error("that isn't a HideOS key file")]
    BadKeyFile,

    #[error("no recovery code is set up for this vault")]
    NoRecovery,

    #[error("that isn't this vault's recovery code")]
    WrongRecoveryCode,

    /// The file on disk has a new vault key: the master password was changed
    /// by another program while this vault was open.
    #[error("the master password was changed in another program; unlock again")]
    Rekeyed,

    #[error(
        "vault was modified elsewhere (expected revision {expected}, found {found}); reopen it before saving"
    )]
    Conflict { expected: u64, found: u64 },

    #[error("a vault already exists at {}", .0.display())]
    AlreadyExists(PathBuf),

    #[error("vault file is missing: {}", .0.display())]
    Missing(PathBuf),

    #[error("no entry with id {0}")]
    EntryNotFound(Uuid),

    #[error("an entry with id {0} already exists")]
    DuplicateEntry(Uuid),

    /// Deliberately carries no serde message: those can quote decrypted values.
    #[error("vault payload is malformed ({0})")]
    Payload(String),

    #[error("encryption failed")]
    Encryption,

    #[error("system random number generator failed: {0}")]
    Random(String),

    #[error("{0}")]
    Generator(String),

    /// A custom field's name or value was rejected.
    #[error("{0}")]
    Field(String),

    /// An attachment was rejected: too large, too many, or a bad name.
    #[error("{0}")]
    Attachment(String),

    #[error("{0}")]
    Profile(String),

    #[error("no profile named {0:?}")]
    ProfileNotFound(String),

    /// One line per problem, e.g. a missing entry or an invalid variable name.
    #[error("couldn't build the environment:
  {}", .0.join("
  "))]
    Env(Vec<String>),

    #[error("{0}")]
    Project(String),

    #[error("{0}")]
    Lookup(String),

    #[error("{0}")]
    Totp(String),

    #[error("{0}")]
    Import(String),
}

impl Error {
    pub(crate) fn payload(e: &serde_json::Error) -> Self {
        Error::Payload(format!(
            "{:?} error at line {}, column {}",
            e.classify(),
            e.line(),
            e.column()
        ))
    }
}
