//! The messages inside the Noise channel. Each is one JSON object with a
//! `type` field (JSON rather than CBOR: the vault is JSON already, record
//! hashes are over its JSON, and it's easy to inspect). The flow:
//!
//! ```text
//! pairing only:  phone → PairRequest      PC → PairAnswer (after the user decides)
//! every sync:    phone → Hello            PC → Hello | Locked | Error
//!                phone → Manifest         PC → Manifest
//!                phone → Records          PC → Records
//!                (both merge)             PC → Done (after saving)
//!                phone → Done (after saving)
//! ```

use chrono::{DateTime, Utc};
use hide_core::{Entry, Profile, Replica, Tombstone, Uuid, merge::record_hash};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Message {
    /// Phone → PC, first thing after a pairing handshake.
    PairRequest {
        protocol: u32,
        device_name: String,
    },
    /// PC → phone once the user has decided.
    PairAnswer {
        approved: bool,
    },
    Hello {
        protocol: u32,
        device_name: String,
        /// `None` from a phone whose vault is still empty while pairing: it
        /// takes the PC's.
        vault_id: Option<Uuid>,
        /// The PC's clock. Both sides prune deletion records older than this
        /// minus 180 days, so they prune the same ones.
        #[serde(default)]
        time: Option<DateTime<Utc>>,
    },
    /// PC → phone: unlock HideOS on the PC first.
    Locked,
    Error {
        code: ErrorCode,
        #[serde(default)]
        message: String,
        /// The sender's [`crate::PROTOCOL_VERSION`], with `UnsupportedProtocol`.
        /// Version 1 never sends it, so a refusal without it comes from 1.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol: Option<u32>,
    },
    Manifest(Manifest),
    Records(Records),
    Done {
        /// Hex SHA-256 of the saved replica ([`Replica::content_hash`]).
        vault_hash: String,
        /// PC → phone: `false` if the PC's vault changed during the sync, so
        /// it saved more than the merge; the phone syncs again.
        #[serde(default = "yes")]
        settled: bool,
    },
}

fn yes() -> bool {
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    DifferentVault,
    UnsupportedProtocol,
    InvalidData,
    Internal,
    #[serde(other)]
    Unknown,
}

/// One record as listed in a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub id: Uuid,
    pub rev: u64,
    pub updated: DateTime<Utc>,
    /// Hex SHA-256 of the record's JSON.
    pub hash: String,
}

/// Everything a side has, without secrets. Deletion records are small and
/// hold nothing secret, so they travel whole.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub entries: Vec<Summary>,
    pub profiles: Vec<Summary>,
    pub deleted_entries: Vec<Tombstone>,
    pub deleted_profiles: Vec<Tombstone>,
}

/// The full records the other side lacks or has in another version.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Records {
    pub entries: Vec<Entry>,
    pub profiles: Vec<Profile>,
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn summary<T: Serialize>(
    id: Uuid,
    rev: u64,
    updated: DateTime<Utc>,
    record: &T,
) -> Summary {
    Summary {
        id,
        rev,
        updated,
        hash: hex(&record_hash(record)),
    }
}

impl Manifest {
    pub fn of(r: &Replica) -> Self {
        Self {
            entries: r
                .entries
                .iter()
                .map(|e| summary(e.id, e.rev, e.updated, e))
                .collect(),
            profiles: r
                .profiles
                .iter()
                .map(|p| summary(p.id, p.rev, p.updated, p))
                .collect(),
            deleted_entries: r.deleted_entries.clone(),
            deleted_profiles: r.deleted_profiles.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_shapes() {
        let hello = Message::Hello {
            protocol: 1,
            device_name: "Pixel".into(),
            vault_id: None,
            time: None,
        };
        let json = serde_json::to_value(&hello).unwrap();
        assert_eq!(json["type"], "hello");
        let m: Message = serde_json::from_value(serde_json::json!({ "type": "locked" })).unwrap();
        assert!(matches!(m, Message::Locked));
        let m: Message =
            serde_json::from_value(serde_json::json!({ "type": "error", "code": "something_new" }))
                .unwrap();
        assert!(matches!(
            m,
            Message::Error {
                code: ErrorCode::Unknown,
                ..
            }
        ));
        let m: Message =
            serde_json::from_value(serde_json::json!({ "type": "manifest", "entries": [], "profiles": [], "deleted_entries": [], "deleted_profiles": [] }))
                .unwrap();
        assert!(matches!(m, Message::Manifest(_)));
        let m: Message =
            serde_json::from_value(serde_json::json!({ "type": "done", "vault_hash": "00" }))
                .unwrap();
        assert!(matches!(m, Message::Done { settled: true, .. }));
    }

    #[test]
    fn version_refusals_say_which_version_refused() {
        // What a version 1 device sends.
        let old: Message = serde_json::from_value(serde_json::json!({
            "type": "error", "code": "unsupported_protocol", "message": "unsupported protocol version"
        }))
        .unwrap();
        assert!(matches!(old, Message::Error { protocol: None, .. }));
        let new = serde_json::to_value(Message::Error {
            code: ErrorCode::UnsupportedProtocol,
            message: "unsupported protocol version".into(),
            protocol: Some(crate::PROTOCOL_VERSION),
        })
        .unwrap();
        assert_eq!(new["code"], "unsupported_protocol");
        assert_eq!(new["protocol"], crate::PROTOCOL_VERSION);
        // Other errors look exactly as they did.
        let other = serde_json::to_value(Message::Error {
            code: ErrorCode::Internal,
            message: "x".into(),
            protocol: None,
        })
        .unwrap();
        assert!(other.get("protocol").is_none());
    }
}
