//! Wi-Fi sync between HideOS on the PC (the hub) and phones. The design is
//! `docs/sync.md`; this crate is everything both ends share:
//!
//! - [`pairing`]: the `hideos-pair:1?…` URI in the QR code.
//! - [`channel`]: the Noise channel over TCP. Pairing uses
//!   `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` with the QR code's one-time
//!   secret as the PSK and the PC's static key pinned from the QR code; every
//!   later connection uses `Noise_KK_25519_ChaChaPoly_BLAKE2s`, so only keys
//!   that were paired can connect.
//! - [`protocol`]: the messages, JSON inside the Noise transport, split into
//!   numbered chunks when larger than one Noise message.
//! - [`server`] (the PC) and [`client`] (a phone): blocking, one thread per
//!   connection. Both sides run [`hide_core::merge::merge`] on the same
//!   inputs and confirm with a hash that they ended up identical.
//! - [`store::SyncStore`]: how sync reads and writes a vault, so the app
//!   controls locking, and tests can use in-memory vaults.
//!
//! The 4-word key fingerprints use the EFF short word list (see [`keys`]).

pub mod channel;
pub mod client;
mod error;
pub mod keys;
pub mod pairing;
pub mod protocol;
pub mod server;
mod session;
pub mod store;
#[cfg(test)]
mod version_tests;
mod words;

pub use client::{ClientOptions, Paired, PairedDesktop, pair, pair_with, sync, sync_with};
pub use error::SyncError;
pub use keys::{PublicKey, StaticKeypair};
pub use pairing::{PairingSecret, PairingUri};
pub use server::{PairingRequest, Server, ServerConfig, SyncHost};
pub use session::check_replica;
pub use store::{MemoryStore, StoreError, SyncStore, VaultStore};

/// Bumped on incompatible protocol changes; sent in `Hello` and
/// `PairRequest`, and both sides refuse any other version before records
/// travel. Version 2 (HideOS 0.10) adds entry kinds and attachments that a
/// version 1 device can't read.
pub const PROTOCOL_VERSION: u32 = 2;
/// The PC listens here unless the user picks another port.
pub const DEFAULT_PORT: u16 = 48217;
/// The PC advertises itself under this mDNS service type.
pub const SERVICE_TYPE: &str = "_hideos-sync._tcp.local.";
/// mDNS TXT key holding [`PublicKey::key_hash`] of the PC's static key.
pub const TXT_KEY_HASH: &str = "kh";

/// What a sync did, as seen from the side that gets the report.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SyncReport {
    /// The other side's name, e.g. "OMAR-PC" or "Pixel 9".
    pub peer_name: String,
    pub vault_id: hide_core::Uuid,
    pub merge: hide_core::MergeReport,
    /// Whether this side's vault changed.
    pub changed: bool,
}
