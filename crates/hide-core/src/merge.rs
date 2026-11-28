//! Merging two copies of a vault, for Wi-Fi sync between the PC and phones.
//! The rules are in `docs/sync.md`; in short, per entry or profile id:
//!
//! 1. A deletion (a [`Tombstone`]) wins over the version it deleted. A live
//!    version wins over a deletion only if it was edited past it: a higher
//!    `rev`, or the same `rev` with a different `updated` (an edit made on
//!    the other device at the same time, not the version that was deleted).
//!    No clocks are compared, so a phone with a wrong clock can't bring a
//!    deleted entry back or delete an edited one.
//! 2. If both sides have it, the higher `rev` wins; equal `rev` → the later
//!    `updated`; still equal → the higher canonical-JSON hash. The loser's
//!    main secret and history are folded into the winner's `history`, so no
//!    password is lost to a conflict. `last_used` keeps the later of the two.
//!    When this makes a version neither side had, it gets `rev = max + 1`, so
//!    it beats both originals wherever they still exist.
//! 3. Records only one side has are copied to the other.
//!
//! [`merge`] is pure: the same two inputs give the same output in either
//! order, and merging a result with itself changes nothing.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashSet},
};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    entry::{Entry, HistoryItem, MAX_HISTORY},
    profile::{MAX_PROFILE_NAME_LEN, Profile},
};

/// Deletion records older than this are dropped. A device that hasn't synced
/// for longer may bring entries deleted elsewhere back.
pub const TOMBSTONE_TTL: TimeDelta = TimeDelta::days(180);

/// A record of a deleted entry or profile, so sync can delete it elsewhere too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    pub id: Uuid,
    pub deleted_at: DateTime<Utc>,
    /// `rev` of the version that was deleted.
    #[serde(default)]
    pub rev: u64,
    /// `updated` of the version that was deleted. A version with the same
    /// `rev` but another `updated` is a concurrent edit, which survives.
    pub updated: DateTime<Utc>,
}

impl Tombstone {
    pub fn of_entry(e: &Entry, deleted_at: DateTime<Utc>) -> Self {
        Self {
            id: e.id,
            deleted_at,
            rev: e.rev,
            updated: e.updated,
        }
    }

    pub fn of_profile(p: &Profile, deleted_at: DateTime<Utc>) -> Self {
        Self {
            id: p.id,
            deleted_at,
            rev: p.rev,
            updated: p.updated,
        }
    }
}

/// Everything in a vault that syncs. App settings, trusted project files,
/// quick unlock and pairings stay on each device.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Replica {
    #[serde(default)]
    pub vault_id: Option<Uuid>,
    #[serde(default)]
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub deleted_entries: Vec<Tombstone>,
    #[serde(default)]
    pub deleted_profiles: Vec<Tombstone>,
}

impl Replica {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
            && self.profiles.is_empty()
            && self.deleted_entries.is_empty()
            && self.deleted_profiles.is_empty()
    }

    /// SHA-256 over the content in id order, so two replicas with the same
    /// records in a different order hash the same. Sync compares these to
    /// confirm both sides ended up identical.
    pub fn content_hash(&self) -> [u8; 32] {
        fn sorted<T: Clone>(items: &[T], id: impl Fn(&T) -> Uuid) -> Vec<T> {
            let mut v = items.to_vec();
            v.sort_by_key(|x| id(x));
            v
        }
        let canonical = Replica {
            vault_id: self.vault_id,
            entries: sorted(&self.entries, |e| e.id),
            profiles: sorted(&self.profiles, |p| p.id),
            deleted_entries: sorted(&self.deleted_entries, |t| t.id),
            deleted_profiles: sorted(&self.deleted_profiles, |t| t.id),
        };
        record_hash(&canonical)
    }
}

/// SHA-256 of a record's JSON. Struct fields serialize in declaration order
/// and nothing here holds a map, so this is stable across devices.
pub fn record_hash<T: Serialize>(record: &T) -> [u8; 32] {
    let json = zeroize::Zeroizing::new(serde_json::to_vec(record).expect("records serialize"));
    Sha256::digest(json.as_slice()).into()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergeOptions {
    /// Tombstones deleted before this are dropped from the result. Both sides
    /// of a sync must pass the same value (the PC's clock minus
    /// [`TOMBSTONE_TTL`]) or they'd end up different.
    pub prune_before: Option<DateTime<Utc>>,
}

/// What a merge changed, seen from the `local` side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReport {
    /// Entries and profiles added or changed on the local side.
    pub received: usize,
    /// Entries and profiles added or changed on the remote side.
    pub sent: usize,
    /// Local entries and profiles removed because the other side deleted them.
    pub deleted: usize,
    /// Records both sides changed at the same `rev`; the loser's main secret
    /// went into the winner's history.
    pub conflicts: usize,
    /// Profiles renamed because each side had a different one with the same name.
    pub renamed_profiles: usize,
    /// Local entries removed because the other side deleted them (`deleted`
    /// counts profiles too). Worth telling the user about.
    #[serde(default)]
    pub entries_removed: usize,
    /// Local entries whose content the other side's version replaced (an
    /// older value may be in the entry's history). Worth telling the user about.
    #[serde(default)]
    pub entries_replaced: usize,
}

impl MergeReport {
    pub fn changed_local(&self) -> bool {
        self.received > 0 || self.deleted > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MergeError {
    #[error("these are two different vaults")]
    DifferentVault,
}

/// Merges two replicas. Commutative in the result, and idempotent.
pub fn merge(
    local: &Replica,
    remote: &Replica,
    options: MergeOptions,
) -> Result<(Replica, MergeReport), MergeError> {
    let vault_id = match (local.vault_id, remote.vault_id) {
        (Some(a), Some(b)) if a != b => return Err(MergeError::DifferentVault),
        (a, b) => a.or(b),
    };
    let mut conflicts = 0;
    let mut entries_replaced = 0;
    let (mut entries, mut deleted_entries) = merge_records(
        &local.entries,
        &local.deleted_entries,
        &remote.entries,
        &remote.deleted_entries,
        &mut conflicts,
        &mut entries_replaced,
    );
    let (mut profiles, mut deleted_profiles) = merge_records(
        &local.profiles,
        &local.deleted_profiles,
        &remote.profiles,
        &remote.deleted_profiles,
        &mut conflicts,
        &mut 0,
    );

    entries.sort_by_key(|e| (e.created, e.id));
    profiles.sort_by_key(|p| (p.created, p.id));
    let live: HashSet<Uuid> = entries.iter().map(|e| e.id).collect();
    for p in &mut profiles {
        let before = p.vars.len();
        p.vars.retain(|v| live.contains(&v.entry));
        if p.vars.len() != before {
            p.rev = p.rev.saturating_add(1);
        }
    }
    let renamed_profiles = dedupe_profile_names(&mut profiles);

    if let Some(cutoff) = options.prune_before {
        deleted_entries.retain(|t| t.deleted_at >= cutoff);
        deleted_profiles.retain(|t| t.deleted_at >= cutoff);
    }
    deleted_entries.sort_by_key(|t| t.id);
    deleted_profiles.sort_by_key(|t| t.id);

    let merged = Replica {
        vault_id,
        entries,
        profiles,
        deleted_entries,
        deleted_profiles,
    };
    let report = MergeReport {
        received: changed(&local.entries, &merged.entries)
            + changed(&local.profiles, &merged.profiles),
        sent: changed(&remote.entries, &merged.entries)
            + changed(&remote.profiles, &merged.profiles),
        deleted: gone(&local.entries, &merged.entries) + gone(&local.profiles, &merged.profiles),
        conflicts,
        renamed_profiles,
        entries_removed: gone(&local.entries, &merged.entries),
        entries_replaced,
    };
    Ok((merged, report))
}

trait Record: Clone + PartialEq + Serialize {
    fn id(&self) -> Uuid;
    fn rev(&self) -> u64;
    fn updated(&self) -> DateTime<Utc>;
    fn set_rev(&mut self, rev: u64);
    /// The winner, with whatever of the loser must survive folded in.
    fn combine(winner: &Self, loser: &Self) -> Self;
    /// Equal but for local usage stats, which a merge only takes the later of.
    fn same_content(&self, other: &Self) -> bool {
        self == other
    }
}

impl Record for Entry {
    fn id(&self) -> Uuid {
        self.id
    }
    fn rev(&self) -> u64 {
        self.rev
    }
    fn updated(&self) -> DateTime<Utc> {
        self.updated
    }
    fn set_rev(&mut self, rev: u64) {
        self.rev = rev;
    }

    fn same_content(&self, other: &Self) -> bool {
        let mut a = self.clone();
        a.last_used = other.last_used;
        a == *other
    }

    fn combine(w: &Self, l: &Self) -> Self {
        let mut m = w.clone();
        m.last_used = w.last_used.max(l.last_used);
        let mut added = false;
        let mut keep = |m: &mut Entry, item: HistoryItem| {
            if item.value.is_empty()
                || item.value == *m.primary_secret()
                || m.history.iter().any(|h| h.value == item.value)
            {
                return;
            }
            m.history.push(item);
            added = true;
        };
        for h in &l.history {
            keep(&mut m, h.clone());
        }
        keep(
            &mut m,
            HistoryItem {
                value: l.primary_secret().clone(),
                replaced_at: l.updated,
            },
        );
        if added {
            // A total order (values are unique by now), so which items the cap
            // keeps depends only on the set: merging again keeps the same ones.
            m.history.sort_by(|a, b| {
                (a.replaced_at, a.value.expose()).cmp(&(b.replaced_at, b.value.expose()))
            });
            let excess = m.history.len().saturating_sub(MAX_HISTORY);
            m.history.drain(..excess);
        }
        m
    }
}

impl Record for Profile {
    fn id(&self) -> Uuid {
        self.id
    }
    fn rev(&self) -> u64 {
        self.rev
    }
    fn updated(&self) -> DateTime<Utc> {
        self.updated
    }
    fn set_rev(&mut self, rev: u64) {
        self.rev = rev;
    }
    fn combine(w: &Self, _: &Self) -> Self {
        w.clone()
    }
}

/// Higher rev, then later `updated`, then higher hash.
fn newer<T: Record>(a: &T, b: &T) -> Ordering {
    a.rev()
        .cmp(&b.rev())
        .then(a.updated().cmp(&b.updated()))
        .then_with(|| record_hash(a).cmp(&record_hash(b)))
}

/// Merges `a` (local) and `b` (remote); also returns whether `b` won.
fn merge_pair<T: Record>(a: &T, b: &T, conflicts: &mut usize) -> (T, bool) {
    if a == b {
        return (a.clone(), false);
    }
    if a.rev() == b.rev() {
        *conflicts += 1;
    }
    let remote_won = newer(a, b) != Ordering::Greater;
    let (w, l) = if remote_won { (b, a) } else { (a, b) };
    let mut m = T::combine(w, l);
    if m != *w && m != *l {
        m.set_rev(w.rev().max(l.rev()).saturating_add(1));
    }
    (m, remote_won)
}

/// The later deletion: higher rev, then later `updated`, then later `deleted_at`.
fn later_tombstone<'a>(a: &'a Tombstone, b: &'a Tombstone) -> &'a Tombstone {
    let key = |t: &Tombstone| (t.rev, t.updated, t.deleted_at, t.id);
    if key(a) >= key(b) { a } else { b }
}

/// Whether a live version was edited past the version a tombstone deleted.
fn survives<T: Record>(record: &T, t: &Tombstone) -> bool {
    record.rev() > t.rev || (record.rev() == t.rev && record.updated() != t.updated)
}

/// `replaced` counts local records whose content the remote version replaced.
fn merge_records<T: Record>(
    local: &[T],
    local_dead: &[Tombstone],
    remote: &[T],
    remote_dead: &[Tombstone],
    conflicts: &mut usize,
    replaced: &mut usize,
) -> (Vec<T>, Vec<Tombstone>) {
    fn index<X>(items: &[X], id: impl Fn(&X) -> Uuid) -> BTreeMap<Uuid, &X> {
        // On a duplicate id the first one counts; a vault never has duplicates.
        let mut map = BTreeMap::new();
        for x in items {
            map.entry(id(x)).or_insert(x);
        }
        map
    }
    let (la, ra) = (index(local, T::id), index(remote, T::id));
    let (ld, rd) = (index(local_dead, |t| t.id), index(remote_dead, |t| t.id));
    let ids: BTreeSet<Uuid> = la
        .keys()
        .chain(ra.keys())
        .chain(ld.keys())
        .chain(rd.keys())
        .copied()
        .collect();

    let mut live = Vec::new();
    let mut dead = Vec::new();
    for id in ids {
        let tomb = match (ld.get(&id), rd.get(&id)) {
            (Some(a), Some(b)) => Some(later_tombstone(a, b)),
            (a, b) => a.or(b).copied(),
        };
        let mut remote_won = false;
        let record = match (la.get(&id), ra.get(&id)) {
            (Some(a), Some(b)) => {
                let (m, won) = merge_pair(*a, *b, conflicts);
                remote_won = won;
                Some(m)
            }
            (a, b) => a.or(b).map(|r| (*r).clone()),
        };
        match (record, tomb) {
            (Some(r), Some(t)) if !survives(&r, t) => dead.push(t.clone()),
            (Some(r), _) => {
                if remote_won && la.get(&id).is_some_and(|l| !l.same_content(&r)) {
                    *replaced += 1;
                }
                live.push(r);
            }
            (None, Some(t)) => dead.push(t.clone()),
            (None, None) => {}
        }
    }
    (live, dead)
}

/// Two devices can each make a profile called `dev`. The older one keeps the
/// name; the others become `dev-2`, `dev-3`, … Returns how many were renamed.
/// `profiles` must already be in their final (created, id) order.
fn dedupe_profile_names(profiles: &mut [Profile]) -> usize {
    let mut taken: HashSet<String> = HashSet::new();
    let mut renamed = 0;
    let mut clashes = Vec::new();
    for (i, p) in profiles.iter().enumerate() {
        if !taken.insert(p.name.to_ascii_lowercase()) {
            clashes.push(i);
        }
    }
    for i in clashes {
        let base = profiles[i].name.clone();
        let mut n = 2;
        let name = loop {
            let suffix = format!("-{n}");
            let keep = MAX_PROFILE_NAME_LEN.saturating_sub(suffix.len());
            let candidate = format!("{}{suffix}", truncate(&base, keep));
            if taken.insert(candidate.to_ascii_lowercase()) {
                break candidate;
            }
            n += 1;
        };
        let p = &mut profiles[i];
        p.name = name;
        p.rev = p.rev.saturating_add(1);
        renamed += 1;
    }
    renamed
}

fn truncate(s: &str, max_bytes: usize) -> &str {
    let mut end = s.len().min(max_bytes);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Records in `after` that are new or different compared with `before`.
fn changed<T: Record>(before: &[T], after: &[T]) -> usize {
    let before: BTreeMap<Uuid, &T> = before.iter().map(|r| (r.id(), r)).collect();
    after
        .iter()
        .filter(|r| before.get(&r.id()).is_none_or(|b| *b != *r))
        .count()
}

/// Records in `before` that `after` no longer has.
fn gone<T: Record>(before: &[T], after: &[T]) -> usize {
    let after: HashSet<Uuid> = after.iter().map(T::id).collect();
    before.iter().filter(|r| !after.contains(&r.id())).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("abc", 2), "ab");
        assert_eq!(truncate("é", 1), "");
        assert_eq!(truncate("ab", 10), "ab");
    }

    fn login(secret: &str, rev: u64) -> Entry {
        let mut e = Entry::password("Site", "me", secret);
        e.id = Uuid::from_u128(7);
        e.rev = rev;
        e
    }

    #[test]
    fn the_report_counts_what_the_other_side_removed_or_replaced() {
        let kept = Entry::note("Kept", "1");
        let gone = Entry::note("Gone", "2");
        let mine = login("old", 1);
        let local = Replica {
            entries: vec![kept.clone(), gone.clone(), mine.clone()],
            ..Default::default()
        };
        let mut theirs = mine.clone();
        theirs.rev = 2;
        if let crate::EntryKind::Password { password, .. } = &mut theirs.kind {
            *password = "new".into();
        }
        let remote = Replica {
            entries: vec![kept.clone(), theirs],
            deleted_entries: vec![Tombstone::of_entry(&gone, Utc::now())],
            ..Default::default()
        };
        let (_, report) = merge(&local, &remote, MergeOptions::default()).unwrap();
        assert_eq!((report.entries_removed, report.entries_replaced), (1, 1));
        assert_eq!(report.deleted, 1);

        // Seen from the other side, nothing of its own was removed or replaced.
        let (_, report) = merge(&remote, &local, MergeOptions::default()).unwrap();
        assert_eq!((report.entries_removed, report.entries_replaced), (0, 0));

        // Only `last_used` differs: nothing was replaced.
        let mut used = mine.clone();
        used.last_used = Some(Utc::now());
        let (_, report) = merge(
            &Replica {
                entries: vec![mine.clone()],
                ..Default::default()
            },
            &Replica {
                entries: vec![used],
                ..Default::default()
            },
            MergeOptions::default(),
        )
        .unwrap();
        assert_eq!(report.entries_replaced, 0);

        // A conflict the local side wins keeps its value: not replaced either.
        let mut rival = mine.clone();
        rival.rev = 0;
        let (merged, report) = merge(
            &Replica {
                entries: vec![mine.clone()],
                ..Default::default()
            },
            &Replica {
                entries: vec![rival],
                ..Default::default()
            },
            MergeOptions::default(),
        )
        .unwrap();
        assert_eq!(merged.entries[0].primary_secret().expose(), "old");
        assert_eq!(report.entries_replaced, 0);
    }

    #[test]
    fn content_hash_ignores_order() {
        let a = Entry::note("A", "1");
        let b = Entry::note("B", "2");
        let r1 = Replica {
            entries: vec![a.clone(), b.clone()],
            ..Default::default()
        };
        let r2 = Replica {
            entries: vec![b, a],
            ..Default::default()
        };
        assert_eq!(r1.content_hash(), r2.content_hash());
    }
}
