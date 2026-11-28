use std::io;

/// Why pairing or a sync failed. The `Display` text is fit for the phone's UI.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("That isn't a HideOS pairing code ({0}).")]
    InvalidPairingUri(&'static str),
    #[error("That isn't a valid device key.")]
    InvalidKey,
    /// The PC at the QR code's address isn't the one that made the QR code.
    #[error("The PC that answered isn't the one that showed the QR code.")]
    WrongDesktopKey,
    /// The PC closed the connection during the handshake: this phone isn't
    /// (or is no longer) paired, the pairing code expired or was used, or too
    /// many failed attempts came from this address.
    #[error(
        "The PC refused the connection. If this phone was removed from HideOS on your PC, pair it again."
    )]
    Rejected,
    #[error("Pairing was declined on the PC.")]
    PairingDenied,
    #[error("Unlock HideOS on your PC to sync.")]
    Locked,
    #[error("The PC has a different vault than this phone.")]
    DifferentVault,
    /// The other device speaks another version of the sync protocol. `theirs`
    /// is its version, when known.
    #[error("{}", unsupported_protocol(.theirs))]
    UnsupportedProtocol { theirs: Option<u32> },
    /// Both sides merged but didn't end up identical, even after retrying.
    #[error("The PC and this phone didn't end up identical. Sync again.")]
    Mismatch,
    #[error("The other side broke the sync protocol: {0}")]
    Protocol(String),
    #[error("The other side reported an error: {0}")]
    Remote(String),
    #[error("Couldn't read or save the vault: {0}")]
    Store(String),
    /// A handshake or decryption failure: a wrong key, or a message that was
    /// tampered with or replayed.
    #[error("The encrypted connection failed: {0}")]
    Noise(String),
    #[error("Network error: {0}")]
    Io(#[from] io::Error),
}

fn unsupported_protocol(theirs: &Option<u32>) -> &'static str {
    match theirs {
        Some(v) if *v < crate::PROTOCOL_VERSION => {
            "The other device has an older version of HideOS. Update HideOS on the other device to sync."
        }
        Some(_) => {
            "The other device has a newer version of HideOS. Update HideOS on this device to sync."
        }
        None => {
            "The other device has a different version of HideOS. Update HideOS on both devices."
        }
    }
}

impl From<snow::Error> for SyncError {
    fn from(e: snow::Error) -> Self {
        SyncError::Noise(format!("{e:?}"))
    }
}

impl From<crate::store::StoreError> for SyncError {
    fn from(e: crate::store::StoreError) -> Self {
        SyncError::Store(e.0)
    }
}

impl SyncError {
    /// Worth retrying later without the user doing anything.
    pub fn is_transient(&self) -> bool {
        matches!(
            self,
            SyncError::Locked | SyncError::Io(_) | SyncError::Mismatch
        )
    }

    pub(crate) fn protocol(message: impl Into<String>) -> Self {
        SyncError::Protocol(message.into())
    }
}
