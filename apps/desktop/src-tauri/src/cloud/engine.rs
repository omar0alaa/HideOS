//! A sync run through a cloud folder, without Tauri: this PC's vault on one
//! side (through [`LocalVault`]), the file in the folder on the other.
//!
//! The file, `HideOS sync.hide`, is an ordinary vault file under its own
//! passphrase that holds only what syncs (the [`Replica`]). A run opens it,
//! checks it like a replica from a paired phone ([`hide_sync::check_replica`]),
//! merges it into this PC's vault (which keeps a "before sync" copy and puts
//! removed entries in the Trash), and writes the result back only if it
//! differs. Anything that can't be read (the cloud client is mid-download, the
//! file is locked or cut short) means "try again later": nothing is changed
//! and nothing is overwritten. Conflict copies the cloud client made
//! (`HideOS sync (1).hide`, `HideOS sync-DESKTOP-ABC.hide`, …) that open with
//! the passphrase are merged in too, then deleted; others are left alone.

use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    time::SystemTime,
};

use chrono::{DateTime, Utc};
use hide_core::{
    Error, KdfParams, MergeReport, PassphraseOptions, Replica, Vault, generator,
    merge::{self, MergeOptions, TOMBSTONE_TTL},
};
use hide_sync::SyncError;
use zeroize::Zeroizing;

/// The one file HideOS keeps in the folder.
pub(crate) const FILE_NAME: &str = "HideOS sync.hide";
/// A passphrase the user types must be at least this long.
pub(crate) const MIN_PASSPHRASE_CHARS: usize = 12;
/// Words in a generated passphrase: about 90 bits.
const PASSPHRASE_WORDS: usize = 7;
/// No vault this code writes comes near this; a bigger file isn't read.
const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Tries when another PC writes the file between our read and our write.
const ATTEMPTS: usize = 3;

/// Key derivation for the cloud file: it can be copied and attacked offline
/// for years, so it costs more than the vault's own (512 MiB, 3 passes). The
/// key is derived once per unlock; later runs reuse it.
pub(crate) fn kdf() -> KdfParams {
    KdfParams::new(512 * 1024, 3, 4).expect("valid parameters")
}

pub(crate) fn generate_passphrase() -> hide_core::Result<Zeroizing<String>> {
    let generated = generator::passphrase(&PassphraseOptions {
        words: PASSPHRASE_WORDS,
        separator: "-".into(),
        capitalize: false,
        include_number: false,
    })?;
    Ok(Zeroizing::new(generated.value.expose().to_owned()))
}

pub(crate) fn check_passphrase(passphrase: &str) -> Result<(), String> {
    if passphrase.trim().chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(format!(
            "Use at least {MIN_PASSPHRASE_CHARS} characters for the passphrase."
        ));
    }
    Ok(())
}

/// Why a run (or setting up, or joining) didn't go through. In every case
/// nothing was lost: this PC's vault and the file are as they were, or hold
/// a merge of both.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CloudError {
    /// The folder isn't there: a drive unplugged, a cloud client not running.
    FolderMissing,
    /// The folder is there, the sync file isn't.
    FileMissing,
    /// Setting up in a folder that already has a sync file.
    AlreadyThere,
    WrongPassphrase,
    /// The file holds another vault.
    DifferentVault,
    /// Couldn't read or open the file just now: try again later.
    Unreadable(String),
    /// Couldn't write to the folder.
    Unwritable(String),
    /// The file opened but what's in it was refused.
    Refused(String),
    /// Another PC kept writing the file between our read and our write.
    Busy,
    Locked,
    /// This PC's vault couldn't be read or saved.
    Local(String),
}

impl CloudError {
    /// Worth trying again by itself; the others need the user (or a new file).
    pub(crate) fn is_transient(&self) -> bool {
        matches!(
            self,
            Self::FolderMissing
                | Self::FileMissing
                | Self::Unreadable(_)
                | Self::Unwritable(_)
                | Self::Busy
                | Self::Local(_)
        )
    }
}

fn unreadable(e: Error) -> CloudError {
    CloudError::Unreadable(e.to_string())
}

fn unwritable(e: Error) -> CloudError {
    CloudError::Unwritable(e.to_string())
}

fn refused(e: SyncError) -> CloudError {
    CloudError::Refused(match e {
        SyncError::Protocol(m) => m,
        other => other.to_string(),
    })
}

/// The folder and the passphrase, as this PC keeps them in its vault.
pub(crate) struct Link {
    pub(crate) folder: PathBuf,
    pub(crate) passphrase: Zeroizing<String>,
}

impl Link {
    pub(crate) fn file(&self) -> PathBuf {
        self.folder.join(FILE_NAME)
    }
}

/// A file's size and modified time, to notice when the cloud client changed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
}

pub(crate) fn stamp(path: &Path) -> Option<Stamp> {
    let meta = fs::metadata(path).ok()?;
    Some(Stamp {
        len: meta.len(),
        modified: meta.modified().ok(),
    })
}

/// Kept between runs while this PC is unlocked.
#[derive(Default)]
pub(crate) struct Cache {
    /// The cloud file, open, so its key is derived once rather than every run.
    main: Option<Vault>,
    /// Conflict copies that didn't open or were refused: tried again only
    /// once they change.
    skipped: HashMap<PathBuf, Stamp>,
}

/// What a run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// Changes to this PC's vault, as a merge sees them from here.
    pub(crate) report: MergeReport,
    pub(crate) changed_local: bool,
    pub(crate) wrote_cloud: bool,
    /// Conflict copies merged in and deleted.
    pub(crate) merged_copies: usize,
    /// Joining gave this PC's vault the file's vault id.
    pub(crate) adopted: bool,
    /// `content_hash` of what this PC's vault syncs after the run: it
    /// differs once something changes here.
    pub(crate) local_hash: [u8; 32],
}

/// What the local step of a run did, for the steps after it.
#[derive(Default)]
pub(crate) struct Applied {
    merged: Replica,
    report: MergeReport,
    changed: bool,
    adopted: bool,
    /// Conflict copies merged in, to delete once the result is written.
    copies: Vec<PathBuf>,
    /// Conflict copies that opened but were refused (another vault, invalid).
    refused: Vec<PathBuf>,
}

/// This PC's vault. `update` runs `f` on it with changes made elsewhere
/// picked up, then saves if it changed; on an error nothing is saved.
pub(crate) trait LocalVault {
    fn update(
        &mut self,
        f: &mut dyn FnMut(&mut Vault) -> Result<Applied, CloudError>,
    ) -> Result<Applied, CloudError>;
}

impl LocalVault for Vault {
    fn update(
        &mut self,
        f: &mut dyn FnMut(&mut Vault) -> Result<Applied, CloudError>,
    ) -> Result<Applied, CloudError> {
        let local = |e: Error| CloudError::Local(e.to_string());
        self.refresh().map_err(local)?;
        let out = f(self);
        if self.is_dirty() {
            let saved = match &out {
                Ok(_) => self.save().map_err(local),
                Err(_) => Ok(()),
            };
            if out.is_err() || saved.is_err() {
                let _ = self.revert();
            }
            saved?;
        }
        out
    }
}

fn options(now: DateTime<Utc>) -> MergeOptions {
    MergeOptions {
        prune_before: Some(now - TOMBSTONE_TTL),
    }
}

/// `r` without the deletion records a merge at `now` would prune. Clocks
/// differ a little between PCs; one a bit ahead mustn't rewrite the file
/// only to drop records the others still keep.
fn pruned(r: &Replica, now: DateTime<Utc>) -> Replica {
    let cutoff = now - TOMBSTONE_TTL;
    let mut r = r.clone();
    r.deleted_entries.retain(|t| t.deleted_at >= cutoff);
    r.deleted_profiles.retain(|t| t.deleted_at >= cutoff);
    r
}

/// Opens `HideOS sync.hide` into `cache.main`, rereading it with the key
/// already derived when possible.
fn open_main(link: &Link, cache: &mut Cache) -> Result<(), CloudError> {
    let path = link.file();
    match fs::metadata(&path) {
        Ok(m) if m.len() > MAX_FILE_BYTES => {
            return Err(CloudError::Refused("the file is too large".into()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(match link.folder.is_dir() {
                true => CloudError::FileMissing,
                false => CloudError::FolderMissing,
            });
        }
        Err(e) => return Err(CloudError::Unreadable(e.to_string())),
    }
    if cache.main.as_ref().is_some_and(|v| v.path() != path) {
        cache.main = None;
    }
    if let Some(main) = cache.main.as_mut() {
        // Always the whole file: a cloud client may put another PC's file in
        // place under the same revision number.
        match main.revert() {
            Ok(()) => return Ok(()),
            // A new key: made again, or the passphrase changed elsewhere.
            Err(Error::Rekeyed) => cache.main = None,
            Err(e) => return Err(unreadable(e)),
        }
    }
    let mut main = Vault::open(&path, &link.passphrase).map_err(|e| match e {
        Error::WrongPassword | Error::KeyFileRequired => CloudError::WrongPassphrase,
        e => unreadable(e),
    })?;
    // Rolling backups would fill the cloud folder.
    main.set_backup_count(0);
    cache.main = Some(main);
    Ok(())
}

/// A conflict copy's name: `HideOS sync (1).hide`, `HideOS sync-PC.hide`,
/// `HideOS sync (Omar's conflicted copy).hide`,
/// `HideOS sync.sync-conflict-….hide`.
fn is_copy_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_lowercase();
    name.starts_with("hideos sync") && name.ends_with(".hide") && name != FILE_NAME.to_lowercase()
}

/// The conflict copies that open with the cloud file's key or the passphrase.
fn open_copies(link: &Link, cache: &mut Cache) -> Vec<(PathBuf, Replica)> {
    let Ok(dir) = fs::read_dir(&link.folder) else {
        return Vec::new();
    };
    let key = cache.main.as_ref().map(Vault::vault_key_bytes);
    let mut paths: Vec<PathBuf> = dir
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| is_copy_name(p) && p.is_file())
        .collect();
    paths.sort();
    let mut copies = Vec::new();
    for path in paths {
        let Some(st) = stamp(&path) else { continue };
        if cache.skipped.get(&path) == Some(&st) {
            continue;
        }
        // Most copies are another PC's write under the same key; a copy of a
        // file made again has a new key but the same passphrase.
        let opened = (st.len <= MAX_FILE_BYTES)
            .then(|| {
                key.as_ref()
                    .and_then(|k| Vault::open_with_key(&path, k).ok())
                    .or_else(|| Vault::open(&path, &link.passphrase).ok())
            })
            .flatten();
        match opened {
            Some(copy) => copies.push((path, copy.replica())),
            None => {
                cache.skipped.insert(path, st);
            }
        }
    }
    copies
}

/// The local step: checks what came from the folder, merges it into this
/// PC's vault and applies the result. Joining takes the file's vault id.
fn merge_into(
    v: &mut Vault,
    remote: &Replica,
    copies: &[(PathBuf, Replica)],
    now: DateTime<Utc>,
    join: bool,
) -> Result<Applied, CloudError> {
    v.ensure_vault_id();
    let mine = v.replica();
    let check = |r: &Replica| hide_sync::check_replica(&mine, r, now).map_err(refused);
    check(remote)?;
    let mut base = mine.clone();
    let adopted = join && remote.vault_id.is_some() && remote.vault_id != mine.vault_id;
    if adopted {
        base.vault_id = None;
    }
    let (mut merged, _) =
        merge::merge(&base, remote, options(now)).map_err(|_| CloudError::DifferentVault)?;
    let mut applied = Applied {
        adopted,
        ..Applied::default()
    };
    for (path, copy) in copies {
        let fits = copy.vault_id == merged.vault_id && check(copy).is_ok();
        match fits.then(|| merge::merge(&merged, copy, options(now))) {
            Some(Ok((m, _))) => {
                merged = m;
                applied.copies.push(path.clone());
            }
            _ => applied.refused.push(path.clone()),
        }
    }
    // What changed here, as one merge with the final result sees it.
    let (_, report) =
        merge::merge(&base, &merged, options(now)).map_err(|_| CloudError::DifferentVault)?;
    applied.report = report;
    applied.changed = mine.content_hash() != merged.content_hash();
    v.apply_replica(merged.clone());
    applied.merged = merged;
    Ok(applied)
}

/// The vault's save leaves its lock file next to the cloud file; it means
/// nothing to the other PCs.
fn tidy(link: &Link) {
    let mut lock = link.file().into_os_string();
    lock.push(".lock");
    let _ = fs::remove_file(PathBuf::from(lock));
}

/// One sync between this PC's vault and the folder. With `join`, a file of
/// another vault is adopted (this PC takes its vault id, both sides' entries
/// are kept) instead of refused.
pub(crate) fn run(
    local: &mut dyn LocalVault,
    link: &Link,
    cache: &mut Cache,
    now: DateTime<Utc>,
    join: bool,
) -> Result<Outcome, CloudError> {
    if !link.folder.is_dir() {
        return Err(CloudError::FolderMissing);
    }
    let mut outcome = Outcome::default();
    for _ in 0..ATTEMPTS {
        open_main(link, cache)?;
        let remote = cache.main.as_ref().expect("opened").replica();
        let copies = open_copies(link, cache);
        let applied = local.update(&mut |v| merge_into(v, &remote, &copies, now, join))?;
        let r = &mut outcome.report;
        r.received += applied.report.received;
        r.deleted += applied.report.deleted;
        r.conflicts += applied.report.conflicts;
        r.renamed_profiles += applied.report.renamed_profiles;
        r.entries_removed += applied.report.entries_removed;
        r.entries_replaced += applied.report.entries_replaced;
        outcome.changed_local |= applied.changed;
        outcome.local_hash = applied.merged.content_hash();
        outcome.adopted |= applied.adopted;
        for path in &applied.refused {
            if let Some(st) = stamp(path) {
                cache.skipped.insert(path.clone(), st);
            }
        }

        let main = cache.main.as_mut().expect("opened");
        if applied.merged.content_hash() != pruned(&remote, now).content_hash() {
            main.apply_replica(applied.merged);
            // Entries the merge removed went to the file's own trash; that
            // belongs to no PC and would only keep them around in the cloud.
            main.empty_trash();
            match main.save() {
                Ok(()) => outcome.wrote_cloud = true,
                // Another PC wrote meanwhile: read that and merge again.
                Err(Error::Conflict { .. }) => continue,
                Err(e) => {
                    if main.revert().is_err() {
                        cache.main = None;
                    }
                    tidy(link);
                    return Err(unwritable(e));
                }
            }
            tidy(link);
        }
        // Everything in them is in the file now.
        for path in applied.copies {
            if fs::remove_file(&path).is_ok() {
                outcome.merged_copies += 1;
            }
            cache.skipped.remove(&path);
        }
        return Ok(outcome);
    }
    Err(CloudError::Busy)
}

/// Makes the sync file in `link.folder` from this PC's vault.
pub(crate) fn create(
    local: &mut dyn LocalVault,
    link: &Link,
    cache: &mut Cache,
    kdf: KdfParams,
) -> Result<Outcome, CloudError> {
    if !link.folder.is_dir() {
        return Err(CloudError::FolderMissing);
    }
    let path = link.file();
    if path.exists() {
        return Err(CloudError::AlreadyThere);
    }
    let applied = local.update(&mut |v| {
        v.ensure_vault_id();
        Ok(Applied {
            merged: v.replica(),
            ..Applied::default()
        })
    })?;
    let mut cloud = Vault::create(&path, &link.passphrase, kdf).map_err(|e| match e {
        Error::AlreadyExists(_) => CloudError::AlreadyThere,
        e => unwritable(e),
    })?;
    cloud.set_backup_count(0);
    let local_hash = applied.merged.content_hash();
    cloud.apply_replica(applied.merged);
    if let Err(e) = cloud.save() {
        drop(cloud);
        let _ = fs::remove_file(&path);
        tidy(link);
        return Err(unwritable(e));
    }
    tidy(link);
    cache.main = Some(cloud);
    cache.skipped.clear();
    Ok(Outcome {
        wrote_cloud: true,
        local_hash,
        ..Outcome::default()
    })
}

#[cfg(test)]
mod tests {
    use hide_core::{Entry, Tombstone, TrashReason};

    use super::*;

    const PASS: &str = "correct-horse-battery-staple-ink";

    fn fast() -> KdfParams {
        KdfParams::new(1024, 1, 1).unwrap()
    }

    /// A PC: its own vault in its own folder.
    struct Pc {
        vault: Vault,
        cache: Cache,
    }

    impl Pc {
        fn new(dir: &Path, name: &str, titles: &[&str]) -> Self {
            let mut vault = Vault::create(dir.join(name), "master password", fast()).unwrap();
            for t in titles {
                vault.add(Entry::note(*t, "body")).unwrap();
            }
            vault.save().unwrap();
            Self {
                vault,
                cache: Cache::default(),
            }
        }

        fn sync(&mut self, link: &Link) -> Result<Outcome, CloudError> {
            run(&mut self.vault, link, &mut self.cache, Utc::now(), false)
        }

        fn join(&mut self, link: &Link) -> Result<Outcome, CloudError> {
            run(&mut self.vault, link, &mut self.cache, Utc::now(), true)
        }

        fn titles(&self) -> Vec<String> {
            let mut t: Vec<String> = self
                .vault
                .entries()
                .iter()
                .map(|e| e.title.clone())
                .collect();
            t.sort();
            t
        }

        fn id_of(&self, title: &str) -> hide_core::Uuid {
            self.vault.find_by_title(title).unwrap().id
        }
    }

    fn link(folder: &Path, passphrase: &str) -> Link {
        Link {
            folder: folder.to_path_buf(),
            passphrase: Zeroizing::new(passphrase.into()),
        }
    }

    struct World {
        _dir: tempfile::TempDir,
        folder: PathBuf,
        home: Pc,
        work: Pc,
    }

    /// Two PCs, set up and joined through a temp "cloud" folder.
    fn world() -> World {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("OneDrive").join("HideOS");
        fs::create_dir_all(&folder).unwrap();
        let mut home = Pc::new(dir.path(), "home.hide", &["Bank", "Email"]);
        let mut work = Pc::new(dir.path(), "work.hide", &["VPN"]);
        let l = link(&folder, PASS);
        create(&mut home.vault, &l, &mut home.cache, fast()).unwrap();
        work.join(&l).unwrap();
        home.sync(&l).unwrap();
        World {
            _dir: dir,
            folder,
            home,
            work,
        }
    }

    fn file_bytes(w: &World) -> Vec<u8> {
        fs::read(w.folder.join(FILE_NAME)).unwrap()
    }

    #[test]
    fn two_pcs_converge_through_the_folder() {
        let mut w = world();
        let l = link(&w.folder, PASS);
        assert_eq!(w.home.titles(), ["Bank", "Email", "VPN"]);
        assert_eq!(w.work.titles(), ["Bank", "Email", "VPN"]);

        // An edit on one PC reaches the other.
        let bank = w.work.id_of("Bank");
        w.work
            .vault
            .update(bank, |e| e.title = "Bank (joint)".into())
            .unwrap();
        w.work.vault.add(Entry::note("Wi-Fi", "x")).unwrap();
        w.work.vault.save().unwrap();
        let out = w.work.sync(&l).unwrap();
        assert!(out.wrote_cloud && !out.changed_local);
        let out = w.home.sync(&l).unwrap();
        assert!(out.changed_local && !out.wrote_cloud);
        assert_eq!(out.report.received, 2);
        assert_eq!(w.home.titles(), ["Bank (joint)", "Email", "VPN", "Wi-Fi"]);
        assert_eq!(
            w.home.vault.replica().content_hash(),
            w.work.vault.replica().content_hash()
        );

        // In step: a run reads and writes nothing.
        let before = file_bytes(&w);
        let out = w.home.sync(&l).unwrap();
        assert!(!out.wrote_cloud && !out.changed_local && out.merged_copies == 0);
        assert_eq!(out.report, MergeReport::default());
        assert_eq!(out.local_hash, w.home.vault.replica().content_hash());
        assert_eq!(file_bytes(&w), before);
        // No backups or lock files next to the cloud file.
        let names: Vec<String> = fs::read_dir(&w.folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [FILE_NAME]);
    }

    #[test]
    fn joining_adopts_the_vault_id_and_keeps_both_sides() {
        let dir = tempfile::tempdir().unwrap();
        let mut home = Pc::new(dir.path(), "home.hide", &["Bank"]);
        let mut work = Pc::new(dir.path(), "work.hide", &["VPN"]);
        assert_ne!(home.vault.vault_id(), work.vault.vault_id());
        let l = link(dir.path(), PASS);
        create(&mut home.vault, &l, &mut home.cache, fast()).unwrap();

        // Without joining, a file of another vault is refused.
        let mut other = Cache::default();
        let err = run(&mut work.vault, &l, &mut other, Utc::now(), false).unwrap_err();
        assert_eq!(err, CloudError::DifferentVault);
        assert_eq!(work.titles(), ["VPN"]);

        let out = work.join(&l).unwrap();
        assert!(out.adopted && out.wrote_cloud && out.changed_local);
        assert_eq!(work.vault.vault_id(), home.vault.vault_id());
        assert_eq!(work.titles(), ["Bank", "VPN"]);
        home.sync(&l).unwrap();
        assert_eq!(home.titles(), ["Bank", "VPN"]);
        // From now on it's an ordinary sync.
        assert!(!work.join(&l).unwrap().adopted);
    }

    #[test]
    fn a_delete_reaches_the_other_pc_and_lands_in_its_trash() {
        let mut w = world();
        let l = link(&w.folder, PASS);
        let email = w.home.id_of("Email");
        w.home.vault.remove(email).unwrap();
        w.home.vault.save().unwrap();
        w.home.sync(&l).unwrap();

        let out = w.work.sync(&l).unwrap();
        assert_eq!(out.report.entries_removed, 1);
        assert_eq!(w.work.titles(), ["Bank", "VPN"]);
        let trash = w.work.vault.trash();
        assert_eq!(trash.len(), 1);
        assert_eq!(trash[0].entry.title, "Email");
        assert_eq!(trash[0].reason, TrashReason::RemovedBySync);
        // The cloud file keeps no trash of its own.
        let cloud = Vault::open(w.folder.join(FILE_NAME), PASS).unwrap();
        assert!(cloud.trash().is_empty());
        assert!(cloud.get(email).is_none());
    }

    #[test]
    fn conflict_copies_are_merged_and_removed() {
        let mut w = world();
        let l = link(&w.folder, PASS);
        // The cloud client kept both of two writes: one as a copy.
        let copy = w.folder.join("HideOS sync-DESKTOP-ABC.hide");
        fs::copy(w.folder.join(FILE_NAME), &copy).unwrap();
        {
            let mut v = Vault::open(&copy, PASS).unwrap();
            v.set_backup_count(0);
            v.add(Entry::note("From the copy", "x")).unwrap();
            v.save().unwrap();
        }
        let _ = fs::remove_file(w.folder.join("HideOS sync-DESKTOP-ABC.hide.lock"));
        // One that doesn't open with the passphrase is left alone.
        let stranger = w.folder.join("HideOS sync (1).hide");
        fs::write(&stranger, b"not a vault").unwrap();

        let out = w.home.sync(&l).unwrap();
        assert_eq!(out.merged_copies, 1);
        assert!(out.wrote_cloud);
        assert!(!copy.exists());
        assert!(stranger.exists());
        assert!(w.home.titles().contains(&"From the copy".to_string()));
        w.work.sync(&l).unwrap();
        assert!(w.work.titles().contains(&"From the copy".to_string()));
        // The stranger isn't tried again until it changes.
        assert!(w.home.cache.skipped.contains_key(&stranger));
        assert_eq!(w.home.sync(&l).unwrap().merged_copies, 0);
    }

    #[test]
    fn a_cut_short_or_half_written_file_changes_nothing() {
        let mut w = world();
        let l = link(&w.folder, PASS);
        w.work.vault.add(Entry::note("Unsent", "x")).unwrap();
        w.work.vault.save().unwrap();
        let full = file_bytes(&w);
        let rev = w.work.vault.revision();
        let path = w.folder.join(FILE_NAME);
        for broken in [
            full[..full.len() / 2].to_vec(),
            full[..40].to_vec(),
            Vec::new(),
            vec![0; full.len()],
        ] {
            fs::write(&path, &broken).unwrap();
            // With the key kept from earlier runs, and from scratch.
            for fresh in [false, true] {
                if fresh {
                    w.work.cache = Cache::default();
                }
                let err = w.work.sync(&l).unwrap_err();
                assert!(
                    err.is_transient() || err == CloudError::WrongPassphrase,
                    "{err:?}"
                );
                assert_eq!(fs::read(&path).unwrap(), broken, "never overwritten");
                assert_eq!(w.work.vault.revision(), rev, "this PC's vault untouched");
            }
        }
        // Once the download finishes, it syncs.
        fs::write(&path, &full).unwrap();
        assert!(w.work.sync(&l).unwrap().wrote_cloud);
    }

    #[test]
    fn a_wrong_passphrase_changes_nothing() {
        let mut w = world();
        let before = file_bytes(&w);
        let rev = w.work.vault.revision();
        let mut cache = Cache::default();
        let err = run(
            &mut w.work.vault,
            &link(&w.folder, "not the passphrase at all"),
            &mut cache,
            Utc::now(),
            false,
        )
        .unwrap_err();
        assert_eq!(err, CloudError::WrongPassphrase);
        assert_eq!(file_bytes(&w), before);
        assert_eq!(w.work.vault.revision(), rev);
    }

    #[test]
    fn a_new_passphrase_set_elsewhere_is_asked_for() {
        let mut w = world();
        let l = link(&w.folder, PASS);
        // Another PC makes the file again under a new passphrase.
        let path = w.folder.join(FILE_NAME);
        let replica = Vault::open(&path, PASS).unwrap().replica();
        fs::remove_file(&path).unwrap();
        let mut again = Vault::create(&path, "a brand new passphrase", fast()).unwrap();
        again.set_backup_count(0);
        again.apply_replica(replica);
        again.save().unwrap();
        // The kept key no longer opens it, and neither does the old passphrase.
        assert_eq!(w.home.sync(&l).unwrap_err(), CloudError::WrongPassphrase);
        assert!(
            w.home
                .sync(&link(&w.folder, "a brand new passphrase"))
                .is_ok()
        );
    }

    #[test]
    fn a_hostile_file_is_refused_or_everything_stays_recoverable() {
        let mut w = world();
        let l = link(&w.folder, PASS);
        let path = w.folder.join(FILE_NAME);
        let rev = w.home.vault.revision();

        // An entry pinned at a rev no later edit could beat.
        {
            let mut cloud = Vault::open(&path, PASS).unwrap();
            cloud.set_backup_count(0);
            let mut r = cloud.replica();
            r.entries[0].rev = u64::MAX;
            cloud.apply_replica(r);
            cloud.save().unwrap();
        }
        let before = fs::read(&path).unwrap();
        assert!(matches!(w.home.sync(&l), Err(CloudError::Refused(_))));
        assert_eq!(w.home.vault.revision(), rev);
        assert_eq!(fs::read(&path).unwrap(), before);

        // Everything deleted: it goes through, and every entry is in the
        // Trash, with a copy from before the sync among the backups.
        {
            let mut cloud = Vault::open(&path, PASS).unwrap();
            cloud.set_backup_count(0);
            let mut r = w.home.vault.replica();
            r.deleted_entries = r
                .entries
                .drain(..)
                .map(|e| Tombstone::of_entry(&e, Utc::now()))
                .collect();
            cloud.apply_replica(r);
            cloud.save().unwrap();
        }
        let out = w.home.sync(&l).unwrap();
        assert_eq!(out.report.entries_removed, 3);
        assert!(w.home.vault.entries().is_empty());
        let mut trashed: Vec<&str> = (w.home.vault.trash().iter())
            .map(|t| t.entry.title.as_str())
            .collect();
        trashed.sort();
        assert_eq!(trashed, ["Bank", "Email", "VPN"]);
        let backups = fs::read_dir(w.home.vault.backup_dir()).unwrap();
        assert!(backups.into_iter().any(|e| {
            e.unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("before-sync-")
        }));
    }

    #[test]
    fn missing_folder_file_and_other_vaults_get_their_own_errors() {
        let mut w = world();
        let gone = link(&w.folder.join("unplugged"), PASS);
        assert_eq!(w.home.sync(&gone).unwrap_err(), CloudError::FolderMissing);
        let empty = w.folder.join("empty");
        fs::create_dir(&empty).unwrap();
        assert_eq!(
            w.home.sync(&link(&empty, PASS)).unwrap_err(),
            CloudError::FileMissing
        );
        // Setting up where a file already is.
        let l = link(&w.folder, PASS);
        assert_eq!(
            create(&mut w.work.vault, &l, &mut Cache::default(), fast()).unwrap_err(),
            CloudError::AlreadyThere
        );

        // The folder now holds another vault's file under the same passphrase.
        let dir = tempfile::tempdir().unwrap();
        let mut stranger = Pc::new(dir.path(), "other.hide", &["Not yours"]);
        fs::remove_file(w.folder.join(FILE_NAME)).unwrap();
        create(&mut stranger.vault, &l, &mut stranger.cache, fast()).unwrap();
        let rev = w.home.vault.revision();
        assert_eq!(w.home.sync(&l).unwrap_err(), CloudError::DifferentVault);
        assert_eq!(w.home.vault.revision(), rev);
        assert!(!w.home.titles().contains(&"Not yours".to_string()));
    }

    /// This PC's vault, with another PC writing the cloud file just while
    /// this one merges.
    struct Racing<'a> {
        vault: &'a mut Vault,
        other: &'a mut Pc,
        link: &'a Link,
        times: usize,
    }

    impl LocalVault for Racing<'_> {
        fn update(
            &mut self,
            f: &mut dyn FnMut(&mut Vault) -> Result<Applied, CloudError>,
        ) -> Result<Applied, CloudError> {
            if self.times > 0 {
                self.times -= 1;
                let title = format!("Racing {}", self.times);
                self.other.vault.add(Entry::note(title, "x")).unwrap();
                self.other.vault.save().unwrap();
                self.other.sync(self.link).unwrap();
            }
            LocalVault::update(&mut *self.vault, f)
        }
    }

    #[test]
    fn a_write_from_another_pc_meanwhile_is_merged_not_overwritten() {
        let mut w = world();
        let l = link(&w.folder, PASS);
        w.home.vault.add(Entry::note("Mine", "x")).unwrap();
        w.home.vault.save().unwrap();
        let mut racing = Racing {
            vault: &mut w.home.vault,
            other: &mut w.work,
            link: &l,
            times: 1,
        };
        let out = run(&mut racing, &l, &mut w.home.cache, Utc::now(), false).unwrap();
        assert!(out.wrote_cloud);
        let cloud = Vault::open(w.folder.join(FILE_NAME), PASS).unwrap();
        let titles: Vec<&str> = cloud.entries().iter().map(|e| e.title.as_str()).collect();
        assert!(
            titles.contains(&"Mine") && titles.contains(&"Racing 0"),
            "{titles:?}"
        );
        assert!(w.home.titles().contains(&"Racing 0".to_string()));

        // Someone writing on every try: give up for now, losing nothing.
        w.home.vault.add(Entry::note("Mine too", "x")).unwrap();
        w.home.vault.save().unwrap();
        let mut racing = Racing {
            vault: &mut w.home.vault,
            other: &mut w.work,
            link: &l,
            times: ATTEMPTS,
        };
        assert_eq!(
            run(&mut racing, &l, &mut w.home.cache, Utc::now(), false).unwrap_err(),
            CloudError::Busy
        );
        assert!(w.home.sync(&l).is_ok());
        assert_eq!(w.home.vault.replica().content_hash(), {
            w.work.sync(&l).unwrap();
            w.work.vault.replica().content_hash()
        });
    }

    #[test]
    fn copy_names() {
        for yes in [
            "HideOS sync (1).hide",
            "HideOS sync-DESKTOP-ABC.hide",
            "HideOS sync (Omar's conflicted copy 2026-11-28).hide",
            "HideOS sync.sync-conflict-20261128-101500-ABCDEFG.hide",
            "hideos SYNC (2).HIDE",
        ] {
            assert!(is_copy_name(Path::new(yes)), "{yes}");
        }
        for no in [
            FILE_NAME,
            "HideOS sync.hide.tmp",
            "HideOS sync.hide.lock",
            "vault.hide",
            "Other sync.hide",
        ] {
            assert!(!is_copy_name(Path::new(no)), "{no}");
        }
    }

    #[test]
    fn passphrases() {
        let p = generate_passphrase().unwrap();
        assert_eq!(p.split('-').count(), PASSPHRASE_WORDS);
        assert!(check_passphrase(&p).is_ok());
        assert!(check_passphrase("short one").is_err());
        assert!(check_passphrase("   eleven ch   ").is_err());
        assert!(check_passphrase("twelve chars").is_ok());
    }
}
