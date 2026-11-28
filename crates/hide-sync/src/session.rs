//! The parts of a sync both sides run the same way.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use hide_core::{
    Entry, MergeOptions, MergeReport, Profile, Replica, Uuid,
    merge::{self, MergeError, TOMBSTONE_TTL, record_hash},
    profile::{is_valid_env_var, is_valid_profile_name},
};
use serde::Serialize;

use crate::{
    SyncError,
    protocol::{Manifest, Records, Summary, hex},
};

/// More records than any real vault has; anything above is refused.
const MAX_RECORDS: usize = 200_000;

/// The records `local` should send: those the other side lacks or has in
/// another version.
pub(crate) fn needed(local: &Replica, theirs: &Manifest) -> Records {
    fn pick<T: Clone + Serialize>(
        mine: &[T],
        id: impl Fn(&T) -> Uuid,
        theirs: &[Summary],
    ) -> Vec<T> {
        let theirs: HashMap<Uuid, &str> = theirs.iter().map(|s| (s.id, s.hash.as_str())).collect();
        mine.iter()
            .filter(|r| theirs.get(&id(r)) != Some(&hex(&record_hash(*r)).as_str()))
            .cloned()
            .collect()
    }
    Records {
        entries: pick(&local.entries, |e: &Entry| e.id, &theirs.entries),
        profiles: pick(&local.profiles, |p: &Profile| p.id, &theirs.profiles),
    }
}

/// Rebuilds the other side's full replica from its manifest, the records it
/// sent, and our own copies of the records that are the same on both sides.
/// Every record must match its hash in the manifest.
pub(crate) fn reconstruct(
    local: &Replica,
    theirs: Manifest,
    records: Records,
    vault_id: Option<Uuid>,
) -> Result<Replica, SyncError> {
    fn build<T: Clone + Serialize>(
        summaries: &[Summary],
        received: Vec<T>,
        mine: &[T],
        id: impl Fn(&T) -> Uuid,
    ) -> Result<Vec<T>, SyncError> {
        if summaries.len() > MAX_RECORDS {
            return Err(SyncError::protocol("too many records"));
        }
        let wanted: HashMap<Uuid, &str> =
            summaries.iter().map(|s| (s.id, s.hash.as_str())).collect();
        if wanted.len() != summaries.len() {
            return Err(SyncError::protocol("duplicate id in manifest"));
        }
        let mut got: HashMap<Uuid, T> = HashMap::new();
        for r in received {
            let rid = id(&r);
            match wanted.get(&rid) {
                Some(hash) if *hash == hex(&record_hash(&r)) => {}
                Some(_) => return Err(SyncError::protocol("record doesn't match its hash")),
                None => return Err(SyncError::protocol("record not in manifest")),
            }
            if got.insert(rid, r).is_some() {
                return Err(SyncError::protocol("record sent twice"));
            }
        }
        let mine: HashMap<Uuid, &T> = mine.iter().map(|r| (id(r), r)).collect();
        summaries
            .iter()
            .map(|s| match got.remove(&s.id) {
                Some(r) => Ok(r),
                None => mine
                    .get(&s.id)
                    .filter(|r| hex(&record_hash(**r)) == s.hash)
                    .map(|r| (*r).clone())
                    .ok_or_else(|| SyncError::protocol("a record was listed but not sent")),
            })
            .collect()
    }
    let tombstones = theirs.deleted_entries.len() + theirs.deleted_profiles.len();
    if tombstones > MAX_RECORDS {
        return Err(SyncError::protocol("too many deletion records"));
    }
    let remote = Replica {
        vault_id,
        entries: build(&theirs.entries, records.entries, &local.entries, |e| e.id)?,
        profiles: build(&theirs.profiles, records.profiles, &local.profiles, |p| {
            p.id
        })?,
        deleted_entries: theirs.deleted_entries,
        deleted_profiles: theirs.deleted_profiles,
    };
    validate(&remote)?;
    check_revs(local, &remote)?;
    Ok(remote)
}

/// A `rev` counts the edits to one record, so no honest device is ever this
/// far ahead of us on a single record.
const MAX_REV_LEAD: u64 = 1_000_000;

/// Refuses a replica with a `rev` far beyond ours. The higher `rev` wins a
/// merge, so a broken or hostile paired device could otherwise pin a record
/// (or its deletion) at a `rev` no later edit can beat.
fn check_revs(local: &Replica, remote: &Replica) -> Result<(), SyncError> {
    fn revs(r: &Replica) -> impl Iterator<Item = (Uuid, u64)> + '_ {
        let dead = r.deleted_entries.iter().chain(&r.deleted_profiles);
        (r.entries.iter().map(|e| (e.id, e.rev)))
            .chain(r.profiles.iter().map(|p| (p.id, p.rev)))
            .chain(dead.map(|t| (t.id, t.rev)))
    }
    let mut ours: HashMap<Uuid, u64> = HashMap::new();
    for (id, rev) in revs(local) {
        let known = ours.entry(id).or_default();
        *known = rev.max(*known);
    }
    for (id, rev) in revs(remote) {
        let known = ours.get(&id).copied().unwrap_or(0);
        if rev > known.saturating_add(MAX_REV_LEAD) {
            return Err(SyncError::protocol("invalid data: revision number"));
        }
    }
    Ok(())
}

/// What the other side sent must look like a vault this code would write.
fn validate(r: &Replica) -> Result<(), SyncError> {
    let bad = |what: &str| Err(SyncError::protocol(format!("invalid data: {what}")));
    let mut ids = HashSet::new();
    for e in &r.entries {
        if !ids.insert(e.id) {
            return bad("duplicate entry");
        }
        if e.fields.len() > hide_core::entry::MAX_CUSTOM_FIELDS {
            return bad("too many fields");
        }
    }
    let mut names = HashSet::new();
    for p in &r.profiles {
        if !ids.insert(p.id) || !names.insert(p.name.to_ascii_lowercase()) {
            return bad("duplicate profile");
        }
        if !is_valid_profile_name(&p.name) || !p.vars.iter().all(|v| is_valid_env_var(&v.env_var)) {
            return bad("profile names");
        }
    }
    Ok(())
}

pub(crate) fn options(pc_time: DateTime<Utc>) -> MergeOptions {
    MergeOptions {
        prune_before: Some(pc_time - TOMBSTONE_TTL),
    }
}

pub(crate) fn merge(
    local: &Replica,
    remote: &Replica,
    pc_time: DateTime<Utc>,
) -> Result<(Replica, MergeReport), SyncError> {
    merge::merge(local, remote, options(pc_time)).map_err(|e| match e {
        MergeError::DifferentVault => SyncError::DifferentVault,
    })
}

/// Saves `merged`. If the vault changed since `base` was read (an edit made
/// during the sync), that change is merged in rather than overwritten.
/// Returns what was saved; `None` if the vault locked meanwhile.
pub(crate) fn save(
    store: &dyn crate::SyncStore,
    base: &Replica,
    merged: &Replica,
    pc_time: DateTime<Utc>,
) -> Result<Option<Replica>, SyncError> {
    let mut failure = None;
    let saved = store.update(&mut |current| {
        if current == base {
            return merged.clone();
        }
        match merge::merge(current, merged, options(pc_time)) {
            Ok((m, _)) => m,
            Err(e) => {
                failure = Some(e);
                current.clone()
            }
        }
    })?;
    if failure.is_some() {
        return Err(SyncError::DifferentVault);
    }
    Ok(saved)
}

pub(crate) fn hash_hex(r: &Replica) -> String {
    hex(&r.content_hash())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_differing_records_travel_and_rebuild_exactly() {
        let shared = Entry::note("Shared", "1");
        let mut changed_here = Entry::note("Changed", "a");
        let mut changed_there = changed_here.clone();
        changed_here.rev = 2;
        changed_there.rev = 3;
        let only_there = Entry::note("Only there", "x");
        let here = Replica {
            entries: vec![shared.clone(), changed_here.clone()],
            ..Default::default()
        };
        let there = Replica {
            entries: vec![shared.clone(), changed_there.clone(), only_there.clone()],
            ..Default::default()
        };
        let to_here = needed(&there, &Manifest::of(&here));
        let titles: Vec<&str> = to_here.entries.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(titles, ["Changed", "Only there"]);
        let rebuilt = reconstruct(&here, Manifest::of(&there), to_here, None).unwrap();
        assert_eq!(rebuilt, there);
    }

    #[test]
    fn revs_far_beyond_ours_are_refused() {
        let mut mine = Entry::note("Bank", "1");
        mine.rev = 4;
        let here = Replica {
            entries: vec![mine.clone()],
            ..Default::default()
        };
        let rebuild = |there: &Replica| {
            reconstruct(
                &here,
                Manifest::of(there),
                needed(there, &Manifest::of(&here)),
                None,
            )
        };

        // A busy other device is fine, for a record we have and for a new one.
        let mut edited = mine.clone();
        edited.rev = 4 + MAX_REV_LEAD;
        let mut new = Entry::note("New", "x");
        new.rev = MAX_REV_LEAD;
        let busy = Replica {
            entries: vec![edited, new],
            ..Default::default()
        };
        assert!(rebuild(&busy).is_ok());

        // An entry no later edit could ever beat.
        let mut pinned = mine.clone();
        pinned.rev = u64::MAX;
        let hostile = Replica {
            entries: vec![pinned],
            ..Default::default()
        };
        assert!(matches!(rebuild(&hostile), Err(SyncError::Protocol(_))));

        // The same for a deletion.
        let mut gone = hide_core::merge::Tombstone::of_entry(&mine, mine.updated);
        gone.rev = 5 + MAX_REV_LEAD;
        let wiping = Replica {
            deleted_entries: vec![gone],
            ..Default::default()
        };
        assert!(matches!(rebuild(&wiping), Err(SyncError::Protocol(_))));
    }

    #[test]
    fn tampered_or_missing_records_are_refused() {
        let e = Entry::note("N", "1");
        let there = Replica {
            entries: vec![e.clone()],
            ..Default::default()
        };
        let here = Replica::default();
        let manifest = Manifest::of(&there);
        let missing = reconstruct(&here, manifest.clone(), Records::default(), None);
        assert!(matches!(missing, Err(SyncError::Protocol(_))));
        let mut forged = e.clone();
        forged.title = "Forged".into();
        let records = Records {
            entries: vec![forged],
            profiles: vec![],
        };
        assert!(reconstruct(&here, manifest.clone(), records, None).is_err());
        let twice = Records {
            entries: vec![e.clone(), e],
            profiles: vec![],
        };
        assert!(reconstruct(&here, manifest, twice, None).is_err());
    }
}
