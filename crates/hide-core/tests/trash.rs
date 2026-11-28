use std::{fs, path::PathBuf};

use chrono::Utc;
use hide_core::{
    BackupKind, Entry, EntryKind, KdfParams, MergeOptions, Replica, RestoreMode, TrashReason,
    Vault, merge::merge, trash::TRASH_LIMIT,
};
use tempfile::TempDir;

const PW: &str = "correct horse battery staple";

fn cheap() -> KdfParams {
    KdfParams::new(1024, 1, 1).unwrap()
}

fn setup() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.hide");
    (dir, path)
}

fn titles(vault: &Vault) -> Vec<String> {
    let mut t: Vec<String> = vault.entries().iter().map(|e| e.title.clone()).collect();
    t.sort();
    t
}

fn sync(a: &Replica, b: &Replica) -> Replica {
    merge(a, b, MergeOptions::default()).unwrap().0
}

#[test]
fn deleting_keeps_the_entry_in_the_trash_on_this_device_only() {
    let (dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let id = vault.add(Entry::password("GitHub", "omar", "pw1")).unwrap();
    vault.add(Entry::note("Other", "x")).unwrap();
    vault.save().unwrap();

    vault.remove(id).unwrap();
    assert_eq!(titles(&vault), ["Other"]);
    assert_eq!(vault.deleted_entries().len(), 1, "still deleted everywhere");
    assert_eq!(vault.trash().len(), 1);
    assert_eq!(vault.trash()[0].entry.id, id);
    assert_eq!(vault.trash()[0].reason, TrashReason::Deleted);
    vault.save().unwrap();

    let vault = Vault::open(&path, PW).unwrap();
    assert_eq!(vault.trash().len(), 1);
    // Not in what syncs, and not in an exported copy.
    let synced = serde_json::to_string(&vault.replica()).unwrap();
    assert!(!synced.contains("pw1"));
    let copy = dir.path().join("copy.hide");
    vault.export_encrypted(&copy, PW, cheap()).unwrap();
    assert!(Vault::open(&copy, PW).unwrap().trash().is_empty());
}

#[test]
fn a_restore_wins_over_a_peer_that_still_has_the_deletion() {
    let (dir, path) = setup();
    let mut pc = Vault::create(&path, PW, cheap()).unwrap();
    let id = pc.add(Entry::password("GitHub", "omar", "pw1")).unwrap();
    pc.update(id, |e| e.set_primary_secret("pw2")).unwrap();
    let mut phone = Vault::create(dir.path().join("phone.hide"), PW, cheap()).unwrap();
    phone.set_vault_id(pc.vault_id().unwrap());
    let both = sync(&pc.replica(), &phone.replica());
    pc.apply_replica(both.clone());
    phone.apply_replica(both);

    // Deleted on the PC, synced: the phone deletes it too, into its trash.
    let before = pc.get(id).unwrap().rev;
    pc.remove(id).unwrap();
    let both = sync(&pc.replica(), &phone.replica());
    pc.apply_replica(both.clone());
    phone.apply_replica(both);
    assert!(phone.get(id).is_none());
    assert_eq!(phone.trash()[0].reason, TrashReason::RemovedBySync);
    let peer = phone.replica();
    assert_eq!(peer.deleted_entries.len(), 1);

    // Restored on the PC: same id, past the deletion, no tombstone left.
    assert_eq!(pc.restore_from_trash(id).unwrap(), "GitHub");
    let restored = pc.get(id).unwrap();
    assert!(restored.rev > before);
    assert!(restored.rev > peer.deleted_entries[0].rev);
    assert_eq!(restored.primary_secret().expose(), "pw2");
    assert!(Utc::now() - restored.updated < chrono::Duration::minutes(1));
    assert!(pc.deleted_entries().is_empty());
    assert!(pc.trash().is_empty());

    // The phone, which still has the tombstone, gets it back, in either order.
    for merged in [sync(&pc.replica(), &peer), sync(&peer, &pc.replica())] {
        assert!(merged.entries.iter().any(|e| e.id == id));
        assert!(merged.deleted_entries.is_empty());
    }
    let both = sync(&pc.replica(), &peer);
    phone.apply_replica(both);
    assert_eq!(phone.get(id).unwrap().primary_secret().expose(), "pw2");
    assert!(phone.trash().is_empty(), "live again, so out of the trash");
}

#[test]
fn a_replica_that_drops_everything_fills_the_trash() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    for i in 0..5 {
        vault.add(Entry::note(format!("note {i}"), "x")).unwrap();
    }
    vault.save().unwrap();

    // No tombstones, a vault id of its own: whatever a device sends.
    let hostile = Replica {
        vault_id: Some(hide_core::Uuid::new_v4()),
        ..Default::default()
    };
    vault.apply_replica(hostile);
    assert!(vault.entries().is_empty());
    assert_eq!(vault.trash().len(), 5);
    assert!(
        vault
            .trash()
            .iter()
            .all(|t| t.reason == TrashReason::RemovedBySync)
    );
    vault.save().unwrap();

    // All of it comes back, and the next sync with that device keeps it.
    let ids: Vec<_> = vault.trash().iter().map(|t| t.entry.id).collect();
    for id in ids {
        vault.restore_from_trash(id).unwrap();
    }
    assert_eq!(vault.entries().len(), 5);
    let merged = sync(&vault.replica(), &Replica::default());
    assert_eq!(merged.entries.len(), 5);
}

#[test]
fn a_restored_entry_whose_title_was_taken_gets_a_free_one() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let id = vault.add(Entry::password("GitHub", "omar", "a")).unwrap();
    vault.remove(id).unwrap();
    vault.add(Entry::password("GitHub", "work", "b")).unwrap();
    assert_eq!(vault.restore_from_trash(id).unwrap(), "GitHub (omar)");
    assert_eq!(titles(&vault), ["GitHub", "GitHub (omar)"]);

    let note = vault.add(Entry::note("Codes", "1")).unwrap();
    vault.remove(note).unwrap();
    vault.add(Entry::note("Codes", "2")).unwrap();
    assert_eq!(vault.restore_from_trash(note).unwrap(), "Codes 2");
}

#[test]
fn delete_forever_empty_and_the_cap() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let a = vault.add(Entry::note("A", "1")).unwrap();
    let b = vault.add(Entry::note("B", "2")).unwrap();
    vault.remove(a).unwrap();
    vault.remove(b).unwrap();
    vault.delete_from_trash(a).unwrap();
    assert!(vault.delete_from_trash(a).is_err());
    assert!(vault.restore_from_trash(a).is_err());
    assert_eq!(vault.trash().len(), 1);
    assert_eq!(vault.empty_trash(), 1);
    assert!(vault.trash().is_empty());
    vault.save().unwrap();
    assert!(Vault::open(&path, PW).unwrap().trash().is_empty());

    // Deleting the same entry again keeps one copy, the latest.
    let c = vault.add(Entry::note("C", "1")).unwrap();
    vault.remove(c).unwrap();
    vault.restore_from_trash(c).unwrap();
    vault.remove(c).unwrap();
    assert_eq!(vault.trash().len(), 1);

    // The oldest go first past the limit.
    let mut wide = vault.replica();
    for i in 0..TRASH_LIMIT + 5 {
        wide.entries.push(Entry::note(format!("n{i}"), "x"));
    }
    vault.apply_replica(wide);
    let mut empty = vault.replica();
    empty.entries.clear();
    vault.apply_replica(empty);
    assert_eq!(vault.trash().len(), TRASH_LIMIT);
    assert!(vault.trash().iter().all(|t| t.entry.id != c));
    vault.save().unwrap();
    assert_eq!(Vault::open(&path, PW).unwrap().trash().len(), TRASH_LIMIT);
}

/// A vault with three saved states: {A1}, {A1, B}, then {A2, C}.
fn vault_with_history(path: &PathBuf) -> (Vault, [hide_core::Uuid; 3]) {
    let mut vault = Vault::create(path, PW, cheap()).unwrap();
    let a = vault.add(Entry::password("A", "me", "a1")).unwrap();
    vault.save().unwrap();
    let b = vault.add(Entry::note("B", "b")).unwrap();
    vault.save().unwrap();
    vault.update(a, |e| e.set_primary_secret("a2")).unwrap();
    vault.remove(b).unwrap();
    vault.empty_trash();
    let c = vault.add(Entry::note("C", "c")).unwrap();
    vault.save().unwrap();
    (vault, [a, b, c])
}

fn backup_with(vault: &Vault, entries: usize) -> String {
    vault
        .backups()
        .unwrap()
        .into_iter()
        .find(|b| b.kind == BackupKind::Rolling && b.entries == Some(entries))
        .unwrap()
        .file_name
}

#[test]
fn backups_are_listed_with_what_they_hold() {
    let (_dir, path) = setup();
    let (mut vault, _) = vault_with_history(&path);
    let mut wiped = vault.replica();
    wiped.entries.clear();
    vault.apply_replica(wiped);
    vault.save().unwrap();
    // Something that isn't a vault, and a copy under another key.
    let dir = vault.backup_dir();
    fs::write(dir.join("rev99999999999999999999.hide"), b"junk").unwrap();
    let other = Vault::create(dir.join("other.hide"), "another password", cheap()).unwrap();
    drop(other);
    fs::rename(
        dir.join("other.hide"),
        dir.join("before-sync-2020-01-01.hide"),
    )
    .unwrap();

    let list = vault.backups().unwrap();
    let names: Vec<&str> = list.iter().map(|b| b.file_name.as_str()).collect();
    assert!(!names.contains(&"rev99999999999999999999.hide"));
    let foreign = list
        .iter()
        .find(|b| b.file_name == "before-sync-2020-01-01.hide")
        .unwrap();
    assert_eq!(
        foreign.entries, None,
        "needs the password it was saved with"
    );
    let today = list
        .iter()
        .find(|b| b.kind == BackupKind::BeforeSync && b.entries.is_some())
        .unwrap();
    assert_eq!(today.entries, Some(2));
    let rolling: Vec<_> = list
        .iter()
        .filter(|b| b.kind == BackupKind::Rolling)
        .collect();
    assert_eq!(rolling.len(), 4);
    assert!(rolling.windows(2).all(|w| w[0].revision > w[1].revision));
    assert!(list.iter().all(|b| b.saved_at.is_some()));

    assert!(
        vault
            .restore_backup("before-sync-2020-01-01.hide", RestoreMode::Missing)
            .is_err()
    );
    for bad in ["../vault.hide", "vault.hide", "rev1.hide/..", "nope.hide"] {
        assert!(vault.restore_backup(bad, RestoreMode::Missing).is_err());
    }
}

#[test]
fn bringing_back_what_is_missing_leaves_the_rest_alone() {
    let (_dir, path) = setup();
    let (mut vault, [a, b, c]) = vault_with_history(&path);
    let tombstone_rev = vault.deleted_entries()[0].rev;
    let copy = backup_with(&vault, 2);
    let revision = vault.revision();

    let summary = vault.restore_backup(&copy, RestoreMode::Missing).unwrap();
    assert_eq!(
        (summary.restored, summary.replaced, summary.trashed),
        (1, 0, 0)
    );
    assert_eq!(titles(&vault), ["A", "B", "C"]);
    assert_eq!(vault.get(a).unwrap().primary_secret().expose(), "a2");
    assert!(vault.get(b).unwrap().rev > tombstone_rev);
    assert!(vault.get(c).is_some());
    assert!(vault.deleted_entries().is_empty());
    vault.save().unwrap();
    // The file it replaced was kept as a backup first.
    let newest = &vault.backups().unwrap()[0];
    assert_eq!(newest.revision, revision);
    assert_eq!(newest.entries, Some(2));

    // Nothing is missing any more.
    let again = vault.restore_backup(&copy, RestoreMode::Missing).unwrap();
    assert_eq!(again, Default::default());
}

#[test]
fn going_back_to_a_copy_replaces_and_trashes() {
    let (dir, path) = setup();
    let (mut vault, [a, b, c]) = vault_with_history(&path);
    let mut phone = Vault::create(dir.path().join("phone.hide"), PW, cheap()).unwrap();
    phone.set_vault_id(vault.vault_id().unwrap());
    phone.apply_replica(sync(&vault.replica(), &phone.replica()));
    let a_rev = vault.get(a).unwrap().rev;
    let copy = backup_with(&vault, 2);

    let summary = vault.restore_backup(&copy, RestoreMode::Replace).unwrap();
    assert_eq!(
        (summary.restored, summary.replaced, summary.trashed),
        (1, 1, 1)
    );
    assert_eq!(titles(&vault), ["A", "B"]);
    let restored = vault.get(a).unwrap();
    assert_eq!(restored.primary_secret().expose(), "a1");
    assert!(restored.rev > a_rev);
    assert!(restored.history.iter().any(|h| h.value.expose() == "a2"));
    assert!(matches!(restored.kind, EntryKind::Password { .. }));
    assert_eq!(vault.trash().len(), 1);
    assert_eq!(vault.trash()[0].entry.id, c);
    assert_eq!(vault.trash()[0].reason, TrashReason::Deleted);
    vault.save().unwrap();

    // The other device follows on its next sync.
    let merged = sync(&phone.replica(), &vault.replica());
    phone.apply_replica(merged);
    assert_eq!(titles(&phone), ["A", "B"]);
    assert_eq!(phone.get(a).unwrap().primary_secret().expose(), "a1");
    assert!(phone.get(b).is_some());
    assert_eq!(phone.trash()[0].entry.id, c);

    // Going back to the same copy again changes nothing.
    let again = vault.restore_backup(&copy, RestoreMode::Replace).unwrap();
    assert_eq!(again, Default::default());
}
