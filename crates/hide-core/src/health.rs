//! An offline security report: weak, reused and old secrets, and expiry.
//! Breach and key-validity checks need the network and live in `hide-net`.
//!
//! Custom fields are deliberately out of scope: they hold things like client
//! IDs and webhook secrets rather than passwords, so scoring their strength or
//! counting them as reuse would be noise.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    entry::{Entry, EntryKind},
    vault::Vault,
};

/// Passwords older than this are flagged.
pub const OLD_PASSWORD_DAYS: i64 = 365;
/// API keys and tokens older than this are due for rotation.
pub const KEY_ROTATION_DAYS: i64 = 90;
/// Expiry dates within this many days are flagged.
pub const EXPIRING_SOON_DAYS: i64 = 14;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRef {
    pub id: Uuid,
    pub title: String,
    pub kind: &'static str,
}

impl From<&Entry> for EntryRef {
    fn from(e: &Entry) -> Self {
        Self {
            id: e.id,
            title: e.title.clone(),
            kind: e.kind.type_name(),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WeakPassword {
    pub entry: EntryRef,
    /// zxcvbn score, 0 (trivial) to 4 (strong).
    pub score: u8,
    pub warning: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Aged {
    pub entry: EntryRef,
    pub age_days: i64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Expiry {
    pub entry: EntryRef,
    pub expires_at: DateTime<Utc>,
    /// Negative once expired.
    pub days_left: i64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthReport {
    pub generated: DateTime<Utc>,
    /// 0–100, for an at-a-glance summary.
    pub score: u8,
    pub weak: Vec<WeakPassword>,
    /// Groups of logins sharing one password.
    pub reused: Vec<Vec<EntryRef>>,
    /// Groups of API keys and tokens holding the very same secret: usually a
    /// key saved twice, so rotating one copy leaves the other stale.
    pub duplicate_keys: Vec<Vec<EntryRef>>,
    pub old_passwords: Vec<Aged>,
    pub keys_to_rotate: Vec<Aged>,
    pub expired: Vec<Expiry>,
    pub expiring: Vec<Expiry>,
}

impl HealthReport {
    pub fn issue_count(&self) -> usize {
        self.weak.len()
            + self.reused.iter().map(Vec::len).sum::<usize>()
            + self.duplicate_keys.iter().map(Vec::len).sum::<usize>()
            + self.old_passwords.len()
            + self.keys_to_rotate.len()
            + self.expired.len()
            + self.expiring.len()
    }
}

/// The main secret of an API key or token, trimmed, or `None` for other kinds.
fn key_secret(e: &Entry) -> Option<&str> {
    match &e.kind {
        EntryKind::ApiKey { key: s, .. } | EntryKind::Token { token: s, .. } => {
            Some(s.expose().trim()).filter(|s| !s.is_empty())
        }
        _ => None,
    }
}

/// API keys and tokens whose main secret equals `secret` (ignoring surrounding
/// whitespace), except `exclude`. Used to warn before saving a key twice.
pub fn entries_with_key(vault: &Vault, secret: &str, exclude: Option<Uuid>) -> Vec<EntryRef> {
    let secret = secret.trim();
    if secret.is_empty() {
        return Vec::new();
    }
    vault
        .entries()
        .iter()
        .filter(|e| Some(e.id) != exclude && key_secret(e) == Some(secret))
        .map(EntryRef::from)
        .collect()
}

impl Entry {
    /// When the main secret was last set: the latest history entry, or creation.
    pub fn secret_changed_at(&self) -> DateTime<Utc> {
        self.history.last().map_or(self.created, |h| h.replaced_at)
    }
}

/// zxcvbn score (0–4) and its warning, using the title and username as
/// context so passwords built from them count as weak.
pub fn password_strength(password: &str, context: &[&str]) -> (u8, Option<String>) {
    let estimate = zxcvbn::zxcvbn(password, context);
    let warning = estimate
        .feedback()
        .and_then(|f| f.warning())
        .map(|w| w.to_string());
    (u8::from(estimate.score()), warning)
}

pub fn report(vault: &Vault, now: DateTime<Utc>) -> HealthReport {
    let mut weak = Vec::new();
    let mut by_password: HashMap<&str, Vec<&Entry>> = HashMap::new();
    let mut by_key: HashMap<&str, Vec<&Entry>> = HashMap::new();
    let mut old_passwords = Vec::new();
    let mut keys_to_rotate = Vec::new();
    let mut expired = Vec::new();
    let mut expiring = Vec::new();

    for e in vault.entries() {
        let age_days = (now - e.secret_changed_at()).num_days();
        if let Some(secret) = key_secret(e) {
            by_key.entry(secret).or_default().push(e);
        }
        match &e.kind {
            EntryKind::Password {
                username, password, ..
            } if !password.is_empty() => {
                let (score, warning) =
                    password_strength(password.expose(), &[e.title.as_str(), username.as_str()]);
                if score <= 2 {
                    weak.push(WeakPassword {
                        entry: e.into(),
                        score,
                        warning,
                    });
                }
                by_password.entry(password.expose()).or_default().push(e);
                if age_days > OLD_PASSWORD_DAYS {
                    old_passwords.push(Aged {
                        entry: e.into(),
                        age_days,
                    });
                }
            }
            EntryKind::ApiKey { .. } | EntryKind::Token { .. } if age_days > KEY_ROTATION_DAYS => {
                keys_to_rotate.push(Aged {
                    entry: e.into(),
                    age_days,
                });
            }
            _ => {}
        }
        // A card past its expiry month counts too.
        if let Some(at) = e.expiry() {
            let item = Expiry {
                entry: e.into(),
                expires_at: at,
                days_left: (at - now).num_days(),
            };
            if at <= now {
                expired.push(item);
            } else if item.days_left <= EXPIRING_SOON_DAYS {
                expiring.push(item);
            }
        }
    }

    let mut reused: Vec<Vec<EntryRef>> = by_password
        .into_values()
        .filter(|group| group.len() > 1)
        .map(|group| group.into_iter().map(EntryRef::from).collect())
        .collect();
    reused.sort_by(|a, b| a[0].title.cmp(&b[0].title));
    let mut duplicate_keys: Vec<Vec<EntryRef>> = by_key
        .into_values()
        .filter(|group| group.len() > 1)
        .map(|group| group.into_iter().map(EntryRef::from).collect())
        .collect();
    duplicate_keys.sort_by(|a, b| a[0].title.cmp(&b[0].title));
    weak.sort_by_key(|w| w.score);
    old_passwords.sort_by_key(|a| -a.age_days);
    keys_to_rotate.sort_by_key(|a| -a.age_days);
    expired.sort_by_key(|x| x.days_left);
    expiring.sort_by_key(|x| x.days_left);

    let penalty = weak.len() * 10
        + reused.len() * 10
        + duplicate_keys.len() * 5
        + expired.len() * 10
        + old_passwords.len() * 3
        + keys_to_rotate.len() * 3
        + expiring.len() * 2;
    HealthReport {
        generated: now,
        score: 100u8.saturating_sub(penalty.min(100) as u8),
        weak,
        reused,
        duplicate_keys,
        old_passwords,
        keys_to_rotate,
        expired,
        expiring,
    }
}
