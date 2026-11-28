//! The phone side: pair with a PC from its QR code, then sync with it.
//!
//! ```no_run
//! use hide_sync::{MemoryStore, StaticKeypair};
//!
//! // Once per install; keep it in Keystore-protected settings.
//! let keys = StaticKeypair::generate()?;
//! println!("This phone: {}", keys.public().fingerprint_text());
//!
//! // Scanned from Settings → Devices → Pair a phone on the PC.
//! let fresh = MemoryStore::default();
//! let paired = hide_sync::pair("hideos-pair:1?h=…", "Pixel 9", &keys, &fresh)?;
//! let desktop = paired.desktop; // store it: key, name, last address
//! paired.sync?; // `fresh` now holds the PC's vault
//!
//! // Later, with the phone's own vault:
//! let report = hide_sync::sync(desktop.address, &desktop.public_key, "Pixel 9", &keys, &fresh)?;
//! # Ok::<(), hide_sync::SyncError>(())
//! ```

use std::{
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use chrono::{DateTime, Utc};
use hide_core::Uuid;
use serde::{Deserialize, Serialize};

use crate::{
    PROTOCOL_VERSION, PublicKey, StaticKeypair, SyncError, SyncReport,
    channel::{self, Channel},
    pairing::{PairingUri, clean_name},
    protocol::{ErrorCode, Manifest, Message},
    session,
    store::SyncStore,
};

#[derive(Clone, Debug)]
pub struct ClientOptions {
    /// Connecting, and each read or write.
    pub timeout: Duration,
    /// How long to wait for the user to approve pairing on the PC (the PC
    /// gives up after 2 minutes).
    pub approval_timeout: Duration,
    /// Syncs are retried this many times in all when either vault changed
    /// while syncing.
    pub attempts: u32,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(20),
            approval_timeout: Duration::from_secs(150),
            attempts: 3,
        }
    }
}

/// What a phone keeps about its PC (outside the vault).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedDesktop {
    pub name: String,
    pub public_key: PublicKey,
    /// Where it was last reached; try this first, then mDNS.
    pub address: SocketAddr,
    /// `None` only if the first sync after pairing didn't finish.
    pub vault_id: Option<Uuid>,
    pub paired_at: DateTime<Utc>,
}

/// Pairing succeeded; the first sync may still have failed (e.g. the PC
/// locked meanwhile). Keep `desktop` either way: the PC has kept this phone.
#[derive(Debug)]
pub struct Paired {
    pub desktop: PairedDesktop,
    pub sync: Result<SyncReport, SyncError>,
}

fn connect(addr: SocketAddr, options: &ClientOptions) -> Result<TcpStream, SyncError> {
    let stream = TcpStream::connect_timeout(&addr, options.timeout)?;
    stream.set_read_timeout(Some(options.timeout))?;
    stream.set_write_timeout(Some(options.timeout))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

pub fn pair(
    uri: &str,
    phone_name: &str,
    keys: &StaticKeypair,
    store: &dyn SyncStore,
) -> Result<Paired, SyncError> {
    pair_with(uri, phone_name, keys, store, &ClientOptions::default())
}

/// Pairs using the scanned QR code, then runs the first sync into `store`.
/// `store` should be empty (a fresh phone vault, or a [`crate::MemoryStore`]):
/// it takes the PC's vault id. A non-empty store must already be a copy of
/// the PC's vault.
pub fn pair_with(
    uri: &str,
    phone_name: &str,
    keys: &StaticKeypair,
    store: &dyn SyncStore,
    options: &ClientOptions,
) -> Result<Paired, SyncError> {
    let uri = PairingUri::parse(uri)?;
    let address = SocketAddr::from((uri.host, uri.port));
    let stream = connect(address, options)?;
    let mut ch = channel::pair_initiator(stream, keys, &uri.key, &uri.secret)?;
    ch.send(&Message::PairRequest {
        protocol: PROTOCOL_VERSION,
        device_name: clean_name(phone_name),
    })?;
    ch.stream()
        .set_read_timeout(Some(options.approval_timeout))?;
    // A wrong or used secret fails the handshake on the PC, which then hangs up.
    let answer = ch.recv::<Message>().map_err(|e| match e {
        SyncError::Io(io) if channel::hung_up(&io) => SyncError::Rejected,
        other => other,
    })?;
    match answer {
        Message::PairAnswer { approved: true } => {}
        Message::PairAnswer { approved: false } => return Err(SyncError::PairingDenied),
        Message::Error {
            code,
            message,
            protocol,
        } => return Err(remote_error(code, message, protocol)),
        _ => return Err(SyncError::protocol("expected a pairing answer")),
    }
    ch.stream().set_read_timeout(Some(options.timeout))?;
    let mut desktop = PairedDesktop {
        name: uri.name.clone(),
        public_key: uri.key,
        address,
        vault_id: None,
        paired_at: Utc::now(),
    };
    let sync = match run(&mut ch, store, phone_name, true) {
        Ok(Outcome::Done(report)) => Ok(report),
        Ok(Outcome::Again) => sync_with(address, &uri.key, phone_name, keys, store, options),
        Err(e) => Err(e),
    };
    if let Ok(report) = &sync {
        desktop.vault_id = Some(report.vault_id);
    }
    Ok(Paired { desktop, sync })
}

pub fn sync(
    address: SocketAddr,
    desktop_key: &PublicKey,
    phone_name: &str,
    keys: &StaticKeypair,
    store: &dyn SyncStore,
) -> Result<SyncReport, SyncError> {
    sync_with(
        address,
        desktop_key,
        phone_name,
        keys,
        store,
        &ClientOptions::default(),
    )
}

/// Syncs `store` with the paired PC at `address`. [`SyncError::Rejected`]
/// means the PC doesn't know this phone (any more): "This phone was removed
/// from HideOS on your PC".
pub fn sync_with(
    address: SocketAddr,
    desktop_key: &PublicKey,
    phone_name: &str,
    keys: &StaticKeypair,
    store: &dyn SyncStore,
    options: &ClientOptions,
) -> Result<SyncReport, SyncError> {
    for _ in 0..options.attempts.max(1) {
        let stream = connect(address, options)?;
        let mut ch = channel::sync_initiator(stream, keys, desktop_key)?;
        match run(&mut ch, store, phone_name, false)? {
            Outcome::Done(report) => return Ok(report),
            Outcome::Again => continue,
        }
    }
    Err(SyncError::Mismatch)
}

enum Outcome {
    Done(SyncReport),
    /// Saved, but the two sides differ (a vault changed during the sync).
    Again,
}

fn remote_error(code: ErrorCode, message: String, protocol: Option<u32>) -> SyncError {
    match code {
        ErrorCode::DifferentVault => SyncError::DifferentVault,
        // A PC on version 1 refuses without saying its version.
        ErrorCode::UnsupportedProtocol => SyncError::UnsupportedProtocol {
            theirs: Some(protocol.unwrap_or(1)),
        },
        _ => SyncError::Remote(message),
    }
}

fn unexpected(m: Message, wanted: &str) -> SyncError {
    match m {
        Message::Locked => SyncError::Locked,
        Message::Error {
            code,
            message,
            protocol,
        } => remote_error(code, message, protocol),
        _ => SyncError::protocol(format!("expected {wanted}")),
    }
}

fn run(
    ch: &mut Channel<TcpStream>,
    store: &dyn SyncStore,
    phone_name: &str,
    pairing: bool,
) -> Result<Outcome, SyncError> {
    let local = store
        .snapshot()?
        .ok_or_else(|| SyncError::Store("this phone's vault is locked".into()))?;
    // A fresh vault takes the PC's id.
    let fresh = pairing && local.is_empty();
    let mut base = local.clone();
    if fresh {
        base.vault_id = None;
    }
    ch.send(&Message::Hello {
        protocol: PROTOCOL_VERSION,
        device_name: clean_name(phone_name),
        vault_id: base.vault_id,
        time: None,
    })?;
    let (peer_name, vault_id, time) = match ch.recv()? {
        Message::Hello {
            protocol,
            device_name,
            vault_id: Some(id),
            time: Some(time),
        } if protocol == PROTOCOL_VERSION => (clean_name(&device_name), id, time),
        Message::Hello { protocol, .. } if protocol != PROTOCOL_VERSION => {
            return Err(SyncError::UnsupportedProtocol {
                theirs: Some(protocol),
            });
        }
        other => return Err(unexpected(other, "hello")),
    };
    if base.vault_id.is_some_and(|id| id != vault_id) {
        return Err(SyncError::DifferentVault);
    }
    ch.send(&Message::Manifest(Manifest::of(&base)))?;
    let theirs = match ch.recv()? {
        Message::Manifest(m) => m,
        other => return Err(unexpected(other, "a manifest")),
    };
    ch.send(&Message::Records(session::needed(&base, &theirs)))?;
    let records = match ch.recv()? {
        Message::Records(r) => r,
        other => return Err(unexpected(other, "records")),
    };
    let remote = session::reconstruct(&base, theirs, records, Some(vault_id), time)?;
    let (merged, report) = session::merge(&base, &remote, time)?;
    let (pc_hash, settled) = match ch.recv()? {
        Message::Done {
            vault_hash,
            settled,
        } => (vault_hash, settled),
        other => return Err(unexpected(other, "done")),
    };
    let saved = session::save(store, &local, &merged, time)?
        .ok_or_else(|| SyncError::Store("this phone's vault locked during the sync".into()))?;
    let hash = session::hash_hex(&saved);
    ch.send(&Message::Done {
        vault_hash: hash.clone(),
        settled: true,
    })?;
    let report = SyncReport {
        peer_name,
        vault_id,
        merge: report,
        changed: saved != local,
    };
    Ok(if hash == pc_hash && settled {
        Outcome::Done(report)
    } else {
        Outcome::Again
    })
}
