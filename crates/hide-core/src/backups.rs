//! Restoring from the copies a vault keeps next to itself in
//! [`Vault::backup_dir`]: the rolling `rev….hide` copies (one per save) and the
//! `before-sync-YYYY-MM-DD.hide` copies (the first synced save of each day).

use std::{collections::HashSet, fs, path::Path};

use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use uuid::Uuid;

use crate::{
    entry::{Entry, HistoryItem, MAX_HISTORY},
    error::{Error, Result},
    trash::username,
    vault::{Vault, is_backup_name, is_sync_backup_name},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupKind {
    /// The file as it was before one of the last saves.
    Rolling,
    /// The file as it was before the first sync of a day.
    BeforeSync,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupInfo {
    pub file_name: String,
    pub kind: BackupKind,
    /// When the copy was written.
    pub saved_at: Option<DateTime<Utc>>,
    pub revision: u64,
    /// `None` when the current key doesn't open it: it needs the master
    /// password it was saved with.
    pub entries: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreMode {
    /// Entries in the copy that aren't in the vault now come back.
    Missing,
    /// The vault goes back to the copy: missing entries come back, entries
    /// that differ get the copy's version, and entries the copy doesn't have
    /// go to the trash.
    Replace,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreSummary {
    pub restored: usize,
    pub replaced: usize,
    pub trashed: usize,
}

impl Vault {
    /// The copies in [`Vault::backup_dir`], newest first. Files that aren't
    /// vault files are left out.
    pub fn backups(&self) -> Result<Vec<BackupInfo>> {
        let dir = self.backup_dir();
        let Ok(files) = fs::read_dir(&dir) else {
            return Ok(Vec::new());
        };
        let mut found = Vec::new();
        for path in files.filter_map(|e| e.ok().map(|e| e.path())) {
            let kind = if is_backup_name(&path) {
                BackupKind::Rolling
            } else if is_sync_backup_name(&path) {
                BackupKind::BeforeSync
            } else {
                continue;
            };
            let Ok((revision, data)) = self.read_backup(&path) else {
                continue;
            };
            let file_name = path.file_name().unwrap_or_default().to_string_lossy();
            let saved_at = fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .map(DateTime::<Utc>::from)
                .or_else(|| sync_backup_day(&file_name));
            found.push(BackupInfo {
                file_name: file_name.into_owned(),
                kind,
                saved_at,
                revision,
                entries: data.map(|d| d.entries.len()),
            });
        }
        found.sort_by(|a, b| {
            (b.saved_at, b.revision, &b.file_name).cmp(&(a.saved_at, a.revision, &a.file_name))
        });
        Ok(found)
    }

    /// Restores entries from the copy called `file_name` in
    /// [`Vault::backup_dir`]. Restored and replaced entries get a `rev` past
    /// what this vault has, so the next sync takes them to the other devices.
    /// Save afterwards; that save keeps the current file as a backup too.
    pub fn restore_backup(&mut self, file_name: &str, mode: RestoreMode) -> Result<RestoreSummary> {
        let name = Path::new(file_name);
        let plain = name.file_name().is_some_and(|n| n == name.as_os_str());
        if !plain || !(is_backup_name(name) || is_sync_backup_name(name)) {
            return Err(Error::Lookup(format!(
                "{file_name:?} isn't one of the backups."
            )));
        }
        let path = self.backup_dir().join(name);
        if !path.is_file() {
            return Err(Error::Lookup(format!(
                "{file_name:?} isn't one of the backups."
            )));
        }
        let copy = self.read_backup(&path)?.1.ok_or_else(|| {
            Error::Lookup("That copy needs the master password it was saved with.".into())
        })?;

        let mut summary = RestoreSummary::default();
        let in_copy: HashSet<Uuid> = copy.entries.iter().map(|e| e.id).collect();
        if mode == RestoreMode::Replace {
            let extra: Vec<Uuid> = self
                .entries()
                .iter()
                .map(|e| e.id)
                .filter(|id| !in_copy.contains(id))
                .collect();
            for id in extra {
                self.remove(id)?;
                summary.trashed += 1;
            }
        }
        let mut seen = HashSet::new();
        for entry in copy.entries {
            // A vault never has duplicate ids; a damaged copy might.
            if !seen.insert(entry.id) {
                continue;
            }
            if self.get(entry.id).is_none() {
                self.revive(entry)?;
                summary.restored += 1;
            } else if mode == RestoreMode::Replace && self.replace_with(entry) {
                summary.replaced += 1;
            }
        }
        Ok(summary)
    }

    /// Puts `older` in place of the live entry with its id, unless they only
    /// differ in `rev`, `updated`, `last_used` or history. The current main
    /// secret and history are kept in the history. Returns whether anything
    /// changed.
    fn replace_with(&mut self, mut older: Entry) -> bool {
        let Some(index) = self.data.entries.iter().position(|e| e.id == older.id) else {
            return false;
        };
        let current = &self.data.entries[index];
        let mut same = older.clone();
        same.rev = current.rev;
        same.updated = current.updated;
        same.last_used = current.last_used;
        same.history = current.history.clone();
        if same == *current {
            return false;
        }
        let current = self.data.entries.remove(index);
        let now = Utc::now();
        older.rev = current.rev.max(older.rev).saturating_add(1);
        older.updated = now;
        older.last_used = current.last_used.max(older.last_used);
        let replaced = HistoryItem {
            value: current.primary_secret().clone(),
            replaced_at: now,
        };
        for item in current.history.into_iter().chain([replaced]) {
            if !item.value.is_empty()
                && item.value != *older.primary_secret()
                && !older.history.iter().any(|h| h.value == item.value)
            {
                older.history.push(item);
            }
        }
        older.history.sort_by_key(|h| h.replaced_at);
        let excess = older.history.len().saturating_sub(MAX_HISTORY);
        older.history.drain(..excess);
        older.title = self.free_title(&older.title, username(&older));
        self.data.entries.insert(index, older);
        self.dirty = true;
        true
    }
}

/// `before-sync-2026-11-28.hide` → that day, for when the file's time is unknown.
fn sync_backup_day(file_name: &str) -> Option<DateTime<Utc>> {
    let day = file_name
        .strip_prefix("before-sync-")?
        .strip_suffix(".hide")?;
    let date = NaiveDate::parse_from_str(day, "%Y-%m-%d").ok()?;
    Some(date.and_hms_opt(0, 0, 0)?.and_utc())
}
