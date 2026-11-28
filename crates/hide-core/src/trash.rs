//! The trash: entries deleted on this device, or removed from it by a sync,
//! kept for [`TRASH_DAYS`] so they can be brought back.
//!
//! The trash lives in the vault file but, like the local secret, it belongs
//! to this device: it isn't part of [`crate::Replica`], so it doesn't sync and
//! no other device can empty it, and it isn't exported. A restored entry gets
//! a `rev` past its deletion, so the restore wins the next sync and the entry
//! comes back on the other devices too.

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    entry::{Entry, EntryKind},
    error::{Error, Result},
    vault::Vault,
};

/// Entries older than this are purged on save.
pub const TRASH_DAYS: i64 = 30;
/// At most this many entries are kept; the oldest go first.
pub const TRASH_LIMIT: usize = 500;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Trashed {
    pub entry: Entry,
    pub trashed_at: DateTime<Utc>,
    pub reason: TrashReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrashReason {
    /// Deleted on this device.
    Deleted,
    /// A sync took it away: another device deleted it (or claimed to).
    RemovedBySync,
}

/// Drops what's past [`TRASH_DAYS`] and keeps the newest [`TRASH_LIMIT`].
pub(crate) fn prune(trash: &mut Vec<Trashed>, now: DateTime<Utc>) {
    let cutoff = now - TimeDelta::days(TRASH_DAYS);
    trash.retain(|t| t.trashed_at >= cutoff);
    trash.sort_by_key(|t| t.trashed_at);
    let excess = trash.len().saturating_sub(TRASH_LIMIT);
    trash.drain(..excess);
}

impl Vault {
    /// What's in the trash, oldest first.
    pub fn trash(&self) -> &[Trashed] {
        &self.data.trash
    }

    pub(crate) fn put_in_trash(&mut self, entry: Entry, reason: TrashReason, now: DateTime<Utc>) {
        let trash = &mut self.data.trash;
        trash.retain(|t| t.entry.id != entry.id);
        trash.push(Trashed {
            entry,
            trashed_at: now,
            reason,
        });
        let excess = trash.len().saturating_sub(TRASH_LIMIT);
        trash.drain(..excess);
        self.dirty = true;
    }

    /// Brings an entry back from the trash, under the same id, and returns
    /// its title (changed if another entry took it meanwhile). Save afterwards.
    pub fn restore_from_trash(&mut self, id: Uuid) -> Result<String> {
        let entry = self
            .data
            .trash
            .iter()
            .find(|t| t.entry.id == id)
            .map(|t| t.entry.clone())
            .ok_or_else(not_in_trash)?;
        self.revive(entry)
    }

    /// Removes one entry from the trash for good. Save afterwards.
    pub fn delete_from_trash(&mut self, id: Uuid) -> Result<()> {
        let before = self.data.trash.len();
        self.data.trash.retain(|t| t.entry.id != id);
        if self.data.trash.len() == before {
            return Err(not_in_trash());
        }
        self.dirty = true;
        Ok(())
    }

    /// Removes everything from the trash for good; returns how many. Save afterwards.
    pub fn empty_trash(&mut self) -> usize {
        let count = self.data.trash.len();
        if count > 0 {
            self.data.trash.clear();
            self.dirty = true;
        }
        count
    }

    /// Makes `entry` live again under its own id: `updated` is now and its
    /// `rev` goes past its own, its deletion record's and any trashed copy's,
    /// so the next sync takes it to the other devices instead of deleting it
    /// again. Drops the deletion record and the trashed copy. Returns the
    /// title, which gets [`Vault::free_title`] if another entry has it.
    pub(crate) fn revive(&mut self, mut entry: Entry) -> Result<String> {
        if self.get(entry.id).is_some() {
            return Err(Error::DuplicateEntry(entry.id));
        }
        let mut rev = entry.rev;
        if let Some(i) = self.data.deleted.iter().position(|t| t.id == entry.id) {
            rev = rev.max(self.data.deleted.remove(i).rev);
        }
        if let Some(i) = self.data.trash.iter().position(|t| t.entry.id == entry.id) {
            rev = rev.max(self.data.trash.remove(i).entry.rev);
        }
        entry.rev = rev.saturating_add(1);
        entry.updated = Utc::now();
        entry.title = self.free_title(&entry.title, username(&entry));
        let title = entry.title.clone();
        self.data.entries.push(entry);
        self.dirty = true;
        Ok(title)
    }

    /// A title no live entry uses: `github.com`, then `github.com (omar)`,
    /// then `github.com 2`, …
    pub fn free_title(&self, base: &str, user: &str) -> String {
        let base = base.trim();
        let taken = |t: &str| self.find_by_title(t).is_some();
        if !taken(base) {
            return base.to_owned();
        }
        let user = user.trim();
        if !user.is_empty() {
            let with_user = format!("{base} ({user})");
            if !taken(&with_user) {
                return with_user;
            }
        }
        (2..)
            .map(|n| format!("{base} {n}"))
            .find(|t| !taken(t))
            .expect("some number is free")
    }
}

pub(crate) fn username(entry: &Entry) -> &str {
    match &entry.kind {
        EntryKind::Password { username, .. } => username,
        _ => "",
    }
}

fn not_in_trash() -> Error {
    Error::Lookup("That entry isn't in the Trash any more.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trashed(title: &str, days_ago: i64, now: DateTime<Utc>) -> Trashed {
        Trashed {
            entry: Entry::note(title, "x"),
            trashed_at: now - TimeDelta::days(days_ago),
            reason: TrashReason::Deleted,
        }
    }

    #[test]
    fn prune_drops_old_entries_and_caps_the_rest() {
        let now = Utc::now();
        let mut trash = vec![
            trashed("old", TRASH_DAYS + 1, now),
            trashed("recent", 2, now),
            trashed("just inside", TRASH_DAYS - 1, now),
        ];
        prune(&mut trash, now);
        let titles: Vec<&str> = trash.iter().map(|t| t.entry.title.as_str()).collect();
        assert_eq!(titles, ["just inside", "recent"]);

        let mut trash: Vec<Trashed> = (0..TRASH_LIMIT + 20)
            .map(|i| Trashed {
                entry: Entry::note(format!("n{i}"), "x"),
                trashed_at: now - TimeDelta::minutes(i as i64),
                reason: TrashReason::RemovedBySync,
            })
            .collect();
        prune(&mut trash, now);
        assert_eq!(trash.len(), TRASH_LIMIT);
        // The 20 oldest went.
        assert!(trash.iter().all(|t| {
            let n: usize = t.entry.title[1..].parse().unwrap();
            n < TRASH_LIMIT
        }));
    }
}
