//! The sync merge rules (docs/sync.md), on replicas built by hand and on real
//! vaults edited at random.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use chrono::{DateTime, Duration, TimeZone, Utc};
use hide_core::{
    Entry, KdfParams, Profile, Replica, Tombstone, Uuid, Vault,
    entry::MAX_HISTORY,
    merge::{MergeError, MergeOptions, TOMBSTONE_TTL, merge},
};
use proptest::prelude::*;

const PW: &str = "correct horse battery staple";

fn cheap() -> KdfParams {
    KdfParams::new(1024, 1, 1).unwrap()
}

fn t(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_800_000_000 + secs, 0).unwrap()
}

fn vid() -> Uuid {
    Uuid::from_u128(0x5eed)
}

fn replica(entries: Vec<Entry>) -> Replica {
    Replica {
        vault_id: Some(vid()),
        entries,
        ..Default::default()
    }
}

/// A login with a fixed id and times, so tests control every field.
fn login(id: u128, secret: &str, rev: u64, updated: i64) -> Entry {
    let mut e = Entry::password("Site", "me", secret);
    e.id = Uuid::from_u128(id);
    e.created = t(0);
    e.updated = t(updated);
    e.rev = rev;
    e
}

fn tomb(e: &Entry, at: i64) -> Tombstone {
    Tombstone::of_entry(e, t(at))
}

/// Merges both ways, checks both sides end identical, that merging again
/// changes nothing, and returns the result.
fn sync(a: &Replica, b: &Replica) -> Replica {
    let (ab, _) = merge(a, b, MergeOptions::default()).unwrap();
    let (ba, _) = merge(b, a, MergeOptions::default()).unwrap();
    assert_eq!(ab, ba, "merge isn't commutative");
    let (again, report) = merge(&ab, &ab, MergeOptions::default()).unwrap();
    assert_eq!(again, ab, "merge isn't idempotent");
    assert_eq!(report.received + report.sent + report.deleted, 0);
    for side in [a, b] {
        let (once_more, _) = merge(side, &ab, MergeOptions::default()).unwrap();
        assert_eq!(
            once_more, ab,
            "re-merging an input with the result changed it"
        );
    }
    ab
}

fn secrets(e: &Entry) -> Vec<String> {
    let mut all: Vec<String> = e
        .history
        .iter()
        .map(|h| h.value.expose().to_owned())
        .collect();
    all.push(e.primary_secret().expose().to_owned());
    all
}

#[test]
fn one_sided_records_are_copied_both_ways() {
    let a = replica(vec![login(1, "a", 0, 0)]);
    let b = replica(vec![login(2, "b", 0, 0)]);
    let (m, report) = merge(&a, &b, MergeOptions::default()).unwrap();
    assert_eq!(m.entries.len(), 2);
    assert_eq!((report.received, report.sent, report.deleted), (1, 1, 0));
    assert_eq!(sync(&a, &b), m);
}

#[test]
fn higher_rev_wins_even_against_a_later_clock() {
    // The phone's clock is a year ahead, but the PC edited more times.
    let pc = replica(vec![login(1, "pc-pass", 7, 0)]);
    let phone = replica(vec![login(1, "phone-pass", 6, 365 * 86_400)]);
    let m = sync(&pc, &phone);
    let e = &m.entries[0];
    assert_eq!(e.primary_secret().expose(), "pc-pass");
    assert_eq!(e.rev, 8, "the winner gained history, so it's a new version");
    assert!(
        secrets(e).contains(&"phone-pass".to_owned()),
        "loser kept in history"
    );
}

#[test]
fn equal_rev_falls_back_to_updated_then_hash() {
    let early = replica(vec![login(1, "early", 3, 10)]);
    let late = replica(vec![login(1, "late", 3, 20)]);
    let m = sync(&early, &late);
    assert_eq!(m.entries[0].primary_secret().expose(), "late");
    assert_eq!(m.entries[0].history[0].value.expose(), "early");
    let (_, report) = merge(&early, &late, MergeOptions::default()).unwrap();
    assert_eq!(report.conflicts, 1);

    // Same rev and same time: the hash decides, the same way from both sides.
    let x = replica(vec![login(1, "x", 3, 10)]);
    let y = replica(vec![login(1, "y", 3, 10)]);
    let m = sync(&x, &y);
    let e = &m.entries[0];
    let mut both = secrets(e);
    both.sort();
    assert_eq!(both, ["x", "y"]);
}

#[test]
fn the_loser_keeps_its_history_too() {
    let mut a = login(1, "a0", 0, 0);
    for (i, s) in ["a1", "a2"].into_iter().enumerate() {
        a.set_primary_secret(s);
        a.history.last_mut().unwrap().replaced_at = t(i as i64 + 1);
    }
    a.rev = 2;
    a.updated = t(5);
    let mut b = login(1, "a0", 0, 0);
    b.set_primary_secret("b1");
    b.history.last_mut().unwrap().replaced_at = t(3);
    b.rev = 1;
    b.updated = t(9);
    let m = sync(&replica(vec![a]), &replica(vec![b]));
    let e = &m.entries[0];
    assert_eq!(e.primary_secret().expose(), "a2");
    let mut all = secrets(e);
    all.sort();
    assert_eq!(all, ["a0", "a1", "a2", "b1"]);
    assert!(
        e.history
            .windows(2)
            .all(|w| w[0].replaced_at <= w[1].replaced_at)
    );
}

#[test]
fn history_stays_capped() {
    let mut a = login(1, "a", 1, 10);
    let mut b = login(1, "b", 1, 20);
    for i in 0..MAX_HISTORY {
        a.history.push(hide_core::HistoryItem {
            value: format!("a-old-{i}").into(),
            replaced_at: t(i as i64),
        });
        b.history.push(hide_core::HistoryItem {
            value: format!("b-old-{i}").into(),
            replaced_at: t(i as i64),
        });
    }
    let m = sync(&replica(vec![a]), &replica(vec![b]));
    assert_eq!(m.entries[0].history.len(), MAX_HISTORY);
    let h = &m.entries[0].history;
    assert!(h.windows(2).all(|w| w[0].replaced_at <= w[1].replaced_at));
    assert_eq!(
        h.last().unwrap().replaced_at,
        t(MAX_HISTORY as i64 - 1),
        "the newest are kept"
    );
}

#[test]
fn last_used_is_merged_without_a_new_version() {
    let a = login(1, "s", 2, 10);
    let mut b = a.clone();
    b.last_used = Some(t(100));
    let m = sync(&replica(vec![a]), &replica(vec![b.clone()]));
    assert_eq!(m.entries[0], b, "same rev, only the later use kept");
}

#[test]
fn delete_of_an_unchanged_entry_deletes_it_everywhere() {
    let e = login(1, "s", 4, 10);
    let a = Replica {
        deleted_entries: vec![tomb(&e, 50)],
        ..replica(vec![])
    };
    let b = replica(vec![e.clone()]);
    let m = sync(&a, &b);
    assert!(m.entries.is_empty());
    assert_eq!(m.deleted_entries, vec![tomb(&e, 50)]);
    let (_, report) = merge(&b, &a, MergeOptions::default()).unwrap();
    assert_eq!(report.deleted, 1);
}

#[test]
fn delete_wins_whatever_the_clocks_say() {
    // The deleting device's clock is behind: deleted_at is before `updated`.
    let e = login(1, "s", 4, 1_000);
    let a = Replica {
        deleted_entries: vec![tomb(&e, -86_400)],
        ..replica(vec![])
    };
    let m = sync(&a, &replica(vec![e]));
    assert!(m.entries.is_empty());
}

#[test]
fn an_edit_after_the_delete_wins_in_either_order() {
    let base = login(1, "old", 4, 10);
    let mut edited = base.clone();
    edited.set_primary_secret("new");
    edited.rev = 5;
    edited.updated = t(20);
    let a = Replica {
        deleted_entries: vec![tomb(&base, 30)],
        ..replica(vec![])
    };
    let b = replica(vec![edited.clone()]);
    let m = sync(&a, &b);
    assert_eq!(m.entries, vec![edited]);
    assert!(m.deleted_entries.is_empty(), "the tombstone is dropped");
}

#[test]
fn a_concurrent_edit_at_the_same_rev_survives_the_delete() {
    let deleted_version = login(1, "a", 5, 10);
    let other_edit = login(1, "b", 5, 11);
    let a = Replica {
        deleted_entries: vec![tomb(&deleted_version, 12)],
        ..replica(vec![])
    };
    let m = sync(&a, &replica(vec![other_edit.clone()]));
    assert_eq!(m.entries, vec![other_edit]);
}

#[test]
fn an_older_version_loses_to_a_later_delete() {
    // A edited twice then deleted; B only has the version before that.
    let older = login(1, "a", 3, 10);
    let mut newer = older.clone();
    newer.rev = 5;
    newer.updated = t(20);
    let a = Replica {
        deleted_entries: vec![tomb(&newer, 30)],
        ..replica(vec![])
    };
    let m = sync(&a, &replica(vec![older]));
    assert!(m.entries.is_empty());
}

#[test]
fn tombstones_merge_and_prune() {
    let e1 = login(1, "a", 1, 0);
    let e2 = login(2, "b", 1, 0);
    let mut later = tomb(&e1, 40);
    later.rev = 2;
    let a = Replica {
        deleted_entries: vec![tomb(&e1, 30), tomb(&e2, 1)],
        ..replica(vec![])
    };
    let b = Replica {
        deleted_entries: vec![later.clone()],
        ..replica(vec![e2.clone()])
    };
    let m = sync(&a, &b);
    assert!(m.entries.is_empty());
    assert_eq!(m.deleted_entries, vec![later.clone(), tomb(&e2, 1)]);

    // Pruning drops old records, but only after they've done their job: e2
    // is still deleted on the side that had it.
    let options = MergeOptions {
        prune_before: Some(t(10)),
    };
    let (pruned, _) = merge(&a, &b, options).unwrap();
    let (pruned_ba, _) = merge(&b, &a, options).unwrap();
    assert_eq!(pruned, pruned_ba);
    assert!(pruned.entries.is_empty());
    assert_eq!(pruned.deleted_entries, vec![later]);
}

#[test]
fn different_vaults_dont_merge_and_a_new_phone_adopts_the_id() {
    let a = replica(vec![]);
    let b = Replica {
        vault_id: Some(Uuid::from_u128(9)),
        ..Default::default()
    };
    assert_eq!(
        merge(&a, &b, MergeOptions::default()).unwrap_err(),
        MergeError::DifferentVault
    );
    let fresh = Replica::default();
    assert_eq!(sync(&a, &fresh).vault_id, Some(vid()));
}

#[test]
fn a_combined_version_beats_both_originals_on_a_third_device() {
    // PC and phone 1 conflict; phone 2 still has the PC's original.
    let pc_version = login(1, "pc", 3, 10);
    let phone1_version = login(1, "p1", 3, 20);
    let pc = replica(vec![pc_version.clone()]);
    let merged = sync(&pc, &replica(vec![phone1_version]));
    let phone2 = replica(vec![pc_version]);
    let m = sync(&merged, &phone2);
    let mut all = secrets(&m.entries[0]);
    all.sort();
    assert_eq!(
        all,
        ["p1", "pc"],
        "phone 2's sync must not lose the history"
    );
}

fn profile(id: u128, name: &str, rev: u64, created: i64) -> Profile {
    let mut p = Profile::new(name);
    p.id = Uuid::from_u128(id);
    p.created = t(created);
    p.updated = t(created);
    p.rev = rev;
    p
}

#[test]
fn profiles_follow_the_same_rules() {
    let e = login(1, "s", 0, 0);
    let mut p_old = profile(100, "dev", 1, 0);
    p_old.set_var("API_KEY", e.id, None);
    let mut p_new = p_old.clone();
    p_new.description = "edited".into();
    p_new.rev = 2;
    let m = sync(
        &Replica {
            profiles: vec![p_old.clone()],
            ..replica(vec![e.clone()])
        },
        &Replica {
            profiles: vec![p_new.clone()],
            ..replica(vec![e.clone()])
        },
    );
    assert_eq!(m.profiles, vec![p_new.clone()]);

    // Deleted on one side, unchanged on the other.
    let a = Replica {
        deleted_profiles: vec![Tombstone::of_profile(&p_new, t(50))],
        ..replica(vec![e.clone()])
    };
    let b = Replica {
        profiles: vec![p_new.clone()],
        ..replica(vec![e])
    };
    let m = sync(&a, &b);
    assert!(m.profiles.is_empty());
    assert_eq!(m.deleted_profiles.len(), 1);
}

#[test]
fn profile_vars_to_deleted_entries_are_dropped() {
    let e = login(1, "s", 0, 0);
    let keep = login(2, "k", 0, 0);
    let mut p = profile(100, "dev", 1, 0);
    p.set_var("GONE", e.id, None);
    p.set_var("KEPT", keep.id, None);
    let a = Replica {
        deleted_entries: vec![tomb(&e, 10)],
        ..replica(vec![keep.clone()])
    };
    let b = Replica {
        profiles: vec![p.clone()],
        ..replica(vec![e, keep])
    };
    let m = sync(&a, &b);
    let merged = &m.profiles[0];
    assert_eq!(merged.vars.len(), 1);
    assert_eq!(merged.vars[0].env_var, "KEPT");
    assert_eq!(merged.rev, 2);
}

#[test]
fn profiles_with_the_same_name_are_renamed_not_lost() {
    let a = Replica {
        profiles: vec![profile(100, "dev", 0, 5)],
        ..replica(vec![])
    };
    let b = Replica {
        profiles: vec![profile(200, "DEV", 0, 9), profile(300, "dev-2", 0, 1)],
        ..replica(vec![])
    };
    let m = sync(&a, &b);
    let names: Vec<&str> = m.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["dev-2", "dev", "DEV-3"]);
    let (_, report) = merge(&a, &b, MergeOptions::default()).unwrap();
    assert_eq!(report.renamed_profiles, 1);
}

// --- Through the Vault API ---------------------------------------------------

fn new_vault(dir: &tempfile::TempDir, name: &str) -> Vault {
    Vault::create(dir.path().join(name), PW, cheap()).unwrap()
}

#[test]
fn vault_changes_bump_rev_and_record_deletions() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(&dir, "v.hide");
    assert!(v.vault_id().is_some());
    let id = v.add(Entry::note("N", "1")).unwrap();
    assert_eq!(v.get(id).unwrap().rev, 0);
    v.update(id, |e| e.title = "N2".into()).unwrap();
    v.update(id, |e| e.set_primary_secret("2")).unwrap();
    assert_eq!(v.get(id).unwrap().rev, 2);
    v.mark_used(id).unwrap();
    assert_eq!(v.get(id).unwrap().rev, 2, "using an entry isn't a change");

    let mut p = Profile::new("dev");
    p.set_var("X", id, None);
    let pid = v.add_profile(p).unwrap();
    v.update_profile(pid, |p| p.description = "d".into())
        .unwrap();
    assert_eq!(v.profile(pid).unwrap().rev, 1);

    let removed = v.remove(id).unwrap();
    assert_eq!(v.deleted_entries().len(), 1);
    assert_eq!(v.deleted_entries()[0].rev, 2);
    assert_eq!(v.profile(pid).unwrap().rev, 2, "losing a var is a change");

    // Restoring it (e.g. from a backup) revives it past the deletion.
    v.add(removed).unwrap();
    assert!(v.deleted_entries().is_empty());
    assert_eq!(v.get(id).unwrap().rev, 3);

    let gone = v.remove_profile(pid).unwrap();
    assert_eq!(v.deleted_profiles()[0].id, gone.id);
    v.add_profile(gone).unwrap();
    assert!(v.deleted_profiles().is_empty());
    assert_eq!(v.profile(pid).unwrap().rev, 3);

    v.save().unwrap();
    let reopened = Vault::open(v.path(), PW).unwrap();
    assert_eq!(reopened.replica(), v.replica());
}

#[test]
fn old_tombstones_are_pruned_on_delete() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(&dir, "v.hide");
    let mut r = v.replica();
    let ancient = login(9, "x", 0, 0);
    r.deleted_entries.push(Tombstone::of_entry(
        &ancient,
        Utc::now() - TOMBSTONE_TTL - Duration::days(1),
    ));
    v.apply_replica(r);
    assert_eq!(v.deleted_entries().len(), 1);
    let id = v.add(Entry::note("N", "1")).unwrap();
    v.remove(id).unwrap();
    assert_eq!(v.deleted_entries().len(), 1);
    assert_eq!(v.deleted_entries()[0].id, id);
}

#[test]
fn apply_replica_only_dirties_on_change_and_keeps_the_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = new_vault(&dir, "v.hide");
    v.add(Entry::note("N", "1")).unwrap();
    v.save().unwrap();
    let id = v.vault_id();
    let mut r = v.replica();
    v.apply_replica(r.clone());
    assert!(!v.is_dirty());
    r.vault_id = None;
    r.entries.clear();
    v.apply_replica(r);
    assert!(v.is_dirty());
    assert_eq!(v.vault_id(), id);
    assert!(v.entries().is_empty());
}

// --- Random edits on three devices -------------------------------------------

/// One step: `(op, device, a, b)`, interpreted by [`apply`].
type Step = (u8, u8, u8, u8);

struct World {
    _dir: tempfile::TempDir,
    /// 0 is the PC; phones only sync with it.
    devices: Vec<Vault>,
    /// Every main secret each entry id ever had, on any device.
    seen: BTreeMap<Uuid, BTreeSet<String>>,
    counter: u32,
}

impl World {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pc = new_vault(&dir, "pc.hide");
        let id = pc.vault_id().unwrap();
        let mut devices = vec![pc];
        for i in 1..3 {
            let mut phone = new_vault(&dir, &format!("phone{i}.hide"));
            phone.set_vault_id(id);
            devices.push(phone);
        }
        Self {
            _dir: dir,
            devices,
            seen: BTreeMap::new(),
            counter: 0,
        }
    }

    fn fresh(&mut self, prefix: &str) -> String {
        self.counter += 1;
        format!("{prefix}{}", self.counter)
    }

    fn sync(&mut self, phone: usize) {
        let a = self.devices[0].replica();
        let b = self.devices[phone].replica();
        let merged = sync(&a, &b);
        self.devices[0].apply_replica(merged.clone());
        self.devices[phone].apply_replica(merged);
    }

    fn apply(&mut self, (op, dev, a, b): Step, deletes: bool) {
        let d = usize::from(dev % 3);
        let entry_at = |v: &Vault, i: u8| {
            v.entries()
                .get(usize::from(i) % v.entries().len().max(1))
                .map(|e| e.id)
        };
        let profile_at = |v: &Vault, i: u8| {
            v.profiles()
                .get(usize::from(i) % v.profiles().len().max(1))
                .map(|p| p.id)
        };
        match op % 13 {
            0 | 1 => {
                let secret = self.fresh("s");
                let e = Entry::password(self.fresh("title"), "me", secret.as_str());
                self.seen.entry(e.id).or_default().insert(secret);
                self.devices[d].add(e).unwrap();
            }
            2 | 3 => {
                if let Some(id) = entry_at(&self.devices[d], a) {
                    let secret = self.fresh("s");
                    self.seen.entry(id).or_default().insert(secret.clone());
                    self.devices[d]
                        .update(id, |e| e.set_primary_secret(secret))
                        .unwrap();
                }
            }
            4 => {
                if let Some(id) = entry_at(&self.devices[d], a) {
                    let title = self.fresh("t");
                    self.devices[d].update(id, |e| e.title = title).unwrap();
                }
            }
            5 => {
                if let Some(id) = entry_at(&self.devices[d], a) {
                    self.devices[d].mark_used(id).unwrap();
                }
            }
            6 if deletes => {
                if let Some(id) = entry_at(&self.devices[d], a) {
                    self.devices[d].remove(id).unwrap();
                }
            }
            7 => {
                let name = ["dev", "prod", "test"][usize::from(a % 3)];
                let _ = self.devices[d].add_profile(Profile::new(name));
            }
            8 => {
                let v = &mut self.devices[d];
                if let (Some(pid), Some(eid)) = (profile_at(v, a), entry_at(v, b)) {
                    let var = ["A", "B", "C"][usize::from(b % 3)];
                    v.update_profile(pid, |p| p.set_var(var, eid, None))
                        .unwrap();
                }
            }
            9 if deletes && a % 2 == 0 => {
                if let Some(pid) = profile_at(&self.devices[d], b) {
                    self.devices[d].remove_profile(pid).unwrap();
                }
            }
            _ => self.sync(1 + usize::from(a % 2)),
        }
    }

    fn settle(&mut self) {
        for phone in [1, 2, 1] {
            self.sync(phone);
        }
        let hashes: HashSet<[u8; 32]> = self
            .devices
            .iter()
            .map(|v| v.replica().content_hash())
            .collect();
        assert_eq!(hashes.len(), 1, "devices didn't converge");
        check_invariants(&self.devices[0].replica());
    }
}

fn check_invariants(r: &Replica) {
    let live: HashSet<Uuid> = r.entries.iter().map(|e| e.id).collect();
    assert_eq!(live.len(), r.entries.len(), "duplicate entry ids");
    assert!(
        r.deleted_entries.iter().all(|t| !live.contains(&t.id)),
        "live and deleted"
    );
    let profiles: HashSet<Uuid> = r.profiles.iter().map(|p| p.id).collect();
    assert!(r.deleted_profiles.iter().all(|t| !profiles.contains(&t.id)));
    let names: HashSet<String> = r
        .profiles
        .iter()
        .map(|p| p.name.to_ascii_lowercase())
        .collect();
    assert_eq!(names.len(), r.profiles.len(), "duplicate profile names");
    for p in &r.profiles {
        assert!(hide_core::profile::is_valid_profile_name(&p.name));
        assert!(
            p.vars.iter().all(|v| live.contains(&v.entry)),
            "dangling profile var"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

    #[test]
    fn random_edits_converge(steps in prop::collection::vec(any::<Step>(), 0..60)) {
        let mut world = World::new();
        for step in steps {
            world.apply(step, true);
        }
        world.settle();
    }

    #[test]
    fn without_deletes_no_secret_is_ever_lost(steps in prop::collection::vec(any::<Step>(), 0..40)) {
        let mut world = World::new();
        for step in steps {
            world.apply(step, false);
        }
        world.settle();
        let r = world.devices[0].replica();
        for e in &r.entries {
            let have: BTreeSet<String> = secrets(e).into_iter().collect();
            let seen = &world.seen[&e.id];
            if seen.len() <= MAX_HISTORY {
                prop_assert!(seen.is_subset(&have), "lost a secret of {}", e.title);
            }
        }
        prop_assert_eq!(r.entries.len(), world.seen.len());
    }
}
