use std::{
    collections::HashSet,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    crypto::{self, KdfParams, Key},
    entry::Entry,
    error::{Error, Result},
    format::{HEADER_LEN, Header, KDF_SECTION_LEN, WRAPPED_KEY_LEN},
    keyfile::KeyFile,
    merge::{Replica, TOMBSTONE_TTL, Tombstone},
    profile::Profile,
    project::TrustedProject,
    secret::SecretString,
    trash::{TrashReason, Trashed},
};

pub const DEFAULT_BACKUP_COUNT: usize = 10;
/// How many "before sync" copies are kept; at most one is made per day.
pub const SYNC_BACKUP_COUNT: usize = 30;

/// Decrypted payload. New fields must be `#[serde(default)]` so older vaults
/// keep opening.
#[derive(Default, Serialize, Deserialize)]
pub(crate) struct VaultData {
    /// Identifies this vault for sync: copies of one vault share it. Made on
    /// create, or on the first save of a vault from before sync existed.
    #[serde(default)]
    pub vault_id: Option<Uuid>,
    #[serde(default)]
    pub entries: Vec<Entry>,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub trusted_projects: Vec<TrustedProject>,
    /// Deleted entries, so sync deletes them on other devices too.
    #[serde(default)]
    pub deleted: Vec<Tombstone>,
    #[serde(default)]
    pub deleted_profiles: Vec<Tombstone>,
    /// 32 random bytes in hex that never leave this file: not synced, not
    /// exported. See [`Vault::local_key`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_secret: Option<SecretString>,
    /// One-time steps already taken on this file; see [`Vault::first_time`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub done_once: Vec<String>,
    /// Small secrets that belong to this device's copy only; see
    /// [`Vault::local_value`].
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub local_values: std::collections::BTreeMap<String, SecretString>,
    /// The recovery code, if one is set up, so it can be shown again and so a
    /// change of master password can re-wrap the new key under it. Like
    /// `local_secret`, it never leaves this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_code: Option<SecretString>,
    /// Deleted entries, kept for a while so they can be restored. Like
    /// `local_secret`, each device has its own: not synced, not exported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trash: Vec<Trashed>,
}

/// An unlocked vault. Dropping it wipes the vault key and all secrets.
///
/// Changes stay in memory until [`Vault::save`]. Saves are atomic and refuse to
/// overwrite a newer revision written by another process ([`Error::Conflict`]).
pub struct Vault {
    path: PathBuf,
    header: Header,
    vault_key: Key,
    pub(crate) data: VaultData,
    pub(crate) dirty: bool,
    backup_count: usize,
    /// The next save writes what a sync merged in, so the file it replaces is
    /// also kept as a "before sync" copy.
    synced: bool,
    /// Opened with the recovery code: a new master password can be set
    /// without the old one.
    recovered: bool,
    /// The key file, for a vault that uses one, when this instance was opened
    /// with it (or given it since). Checking or changing the password needs it.
    key_file: Option<KeyFile>,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("path", &self.path)
            .field("revision", &self.header.revision)
            .field("entries", &self.data.entries.len())
            .field("dirty", &self.dirty)
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Creates a new, empty vault file. Fails if `path` already exists.
    pub fn create(path: impl AsRef<Path>, password: &str, params: KdfParams) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            return Err(Error::AlreadyExists(path));
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let vault_key = Key::generate()?;
        let header = wrap_vault_key(&vault_key, password, None, params, 0)?;
        let mut vault = Self {
            path,
            header,
            vault_key,
            data: VaultData {
                vault_id: Some(Uuid::new_v4()),
                ..VaultData::default()
            },
            dirty: true,
            backup_count: DEFAULT_BACKUP_COUNT,
            synced: false,
            recovered: false,
            key_file: None,
        };
        vault.persist(false)?;
        Ok(vault)
    }

    /// Opens and decrypts an existing vault. One that uses a key file needs
    /// [`Vault::open_with_key_file`]; here it fails with [`Error::KeyFileRequired`].
    pub fn open(path: impl AsRef<Path>, password: &str) -> Result<Self> {
        Self::open_inner(path.as_ref(), password, None)
    }

    /// Opens a vault that takes a key file besides the password. A wrong key
    /// file fails like a wrong password; one the vault doesn't use is ignored.
    pub fn open_with_key_file(
        path: impl AsRef<Path>,
        password: &str,
        key_file: &KeyFile,
    ) -> Result<Self> {
        Self::open_inner(path.as_ref(), password, Some(key_file))
    }

    fn open_inner(path: &Path, password: &str, key_file: Option<&KeyFile>) -> Result<Self> {
        let path = path.to_path_buf();
        let bytes = read_vault_file(&path)?;
        let (header, ciphertext) = Header::decode(&bytes)?;
        let vault_key = unwrap_vault_key(&header, &bytes[..KDF_SECTION_LEN], password, key_file)?;
        let data = decrypt_payload(&vault_key, &header, &bytes, ciphertext)?;
        Ok(Self {
            path,
            key_file: key_file.filter(|_| header.key_file).cloned(),
            header,
            vault_key,
            data,
            dirty: false,
            backup_count: DEFAULT_BACKUP_COUNT,
            synced: false,
            recovered: false,
        })
    }

    /// Whether the vault file at `path` takes a key file, so the unlock
    /// screen can ask for one. Reads only the header.
    pub fn needs_key_file(path: impl AsRef<Path>) -> Result<bool> {
        let bytes = read_vault_file(path.as_ref())?;
        Ok(Header::decode(&bytes)?.0.key_file)
    }

    pub fn uses_key_file(&self) -> bool {
        self.header.key_file
    }

    /// Hands over the key file of a vault that was opened without it (by PIN
    /// or Windows Hello), so the password can be checked or changed. It isn't
    /// checked here: a wrong one makes those fail like a wrong password.
    pub fn provide_key_file(&mut self, key_file: &KeyFile) {
        if self.header.key_file {
            self.key_file = Some(key_file.clone());
        }
    }

    /// Adds, replaces or (with `None`) removes the key file, and saves
    /// immediately. Like a change of password, this gives the vault a new
    /// key and turns off PIN, Windows Hello and fingerprint unlock.
    pub fn set_key_file(&mut self, password: &str, key_file: Option<&KeyFile>) -> Result<()> {
        self.verify_password(password)?;
        self.replace_credentials(password, None, key_file.cloned())
    }

    /// Opens with the raw vault key instead of the password, for device unlock
    /// (Windows Hello). A wrong key fails like a wrong password.
    pub fn open_with_key(path: impl AsRef<Path>, key: &[u8; crypto::KEY_LEN]) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let bytes = read_vault_file(&path)?;
        let (header, ciphertext) = Header::decode(&bytes)?;
        let vault_key = Key::from_slice(key).expect("KEY_LEN bytes");
        let data = decrypt_payload(&vault_key, &header, &bytes, ciphertext)
            .map_err(|_| Error::WrongPassword)?;
        Ok(Self {
            path,
            header,
            vault_key,
            data,
            dirty: false,
            backup_count: DEFAULT_BACKUP_COUNT,
            synced: false,
            recovered: false,
            key_file: None,
        })
    }

    /// The raw vault key, for wrapping under a device key (Windows Hello).
    /// It unlocks everything: keep it in memory only, and only as long as needed.
    pub fn vault_key_bytes(&self) -> Zeroizing<[u8; crypto::KEY_LEN]> {
        Zeroizing::new(*self.vault_key.as_bytes())
    }

    /// Picks up a newer revision saved by another process (e.g. the CLI while
    /// the GUI is open), using the in-memory vault key, so no password is
    /// needed.
    ///
    /// Returns whether anything was reloaded. Fails with [`Error::Conflict`]
    /// if the file changed while this instance has unsaved changes, and with
    /// [`Error::Rekeyed`] if the master password was changed elsewhere: that
    /// gives the vault a new key, so this instance has to be opened again.
    pub fn refresh(&mut self) -> Result<bool> {
        let bytes = read_vault_file(&self.path)?;
        let found = Header::decode(&bytes)?.0.revision;
        if found == self.header.revision {
            return Ok(false);
        }
        if self.dirty {
            return Err(Error::Conflict {
                expected: self.header.revision,
                found,
            });
        }
        self.load(&bytes)?;
        Ok(true)
    }

    /// Discards unsaved changes by reloading the file with the in-memory key.
    pub fn revert(&mut self) -> Result<()> {
        let bytes = read_vault_file(&self.path)?;
        self.load(&bytes)
    }

    fn load(&mut self, bytes: &[u8]) -> Result<()> {
        let (header, ciphertext) = Header::decode(bytes)?;
        self.data = match decrypt_payload(&self.vault_key, &header, bytes, ciphertext) {
            Err(Error::Corrupted) if header.wrapped_key != self.header.wrapped_key => {
                return Err(Error::Rekeyed);
            }
            data => data?,
        };
        self.header = header;
        self.dirty = false;
        self.synced = false;
        Ok(())
    }

    pub fn save(&mut self) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        self.persist(true)
    }

    /// Checks `password` against this vault without changing anything, e.g.
    /// before revealing a secret or exporting.
    pub fn verify_password(&self, password: &str) -> Result<()> {
        let kdf_section = &self.header.encode()[..KDF_SECTION_LEN];
        unwrap_vault_key(&self.header, kdf_section, password, self.key_file.as_ref()).map(drop)
    }

    /// Sets a new master password (optionally with new KDF params) and saves
    /// immediately.
    ///
    /// The vault gets a new key as well. Every earlier copy of the file holds
    /// the old key wrapped under the old password, so keeping that key would
    /// let someone with the old password and an old copy read everything
    /// saved from now on. For the same reason the backups next to the vault
    /// are re-encrypted under the new key and password. Copies made elsewhere
    /// (a cloud folder, a USB stick) still open with the old password.
    ///
    /// Anything that stored the old key (PIN, Windows Hello or fingerprint
    /// unlock) stops working and has to be set up again.
    pub fn change_password(
        &mut self,
        current: &str,
        new: &str,
        params: Option<KdfParams>,
    ) -> Result<()> {
        self.verify_password(current)?;
        // The key file stays as it is.
        self.replace_credentials(new, params, self.key_file.clone())
    }

    fn replace_credentials(
        &mut self,
        new: &str,
        params: Option<KdfParams>,
        key_file: Option<KeyFile>,
    ) -> Result<()> {
        let params = params.unwrap_or(self.header.kdf);
        let new_key = Key::generate()?;
        let rewrapped = wrap_vault_key(
            &new_key,
            new,
            key_file.as_ref(),
            params,
            self.header.revision,
        )?;
        // The recovery code has to open the new key too. Its file is made
        // ready first and swapped in once the vault itself is saved.
        let recovery = match &self.data.recovery_code {
            Some(code) => Some(recovery_file(&new_key, code.expose())?),
            None => None,
        };
        let pending = sibling(&self.recovery_path(), ".tmp");
        if let Some(bytes) = &recovery {
            fs::write(&pending, bytes)?;
        }
        let old_header = std::mem::replace(&mut self.header, rewrapped);
        let old_key = std::mem::replace(&mut self.vault_key, new_key);
        let was_dirty = std::mem::replace(&mut self.dirty, true);
        if let Err(e) = self.persist(true) {
            self.header = old_header;
            self.vault_key = old_key;
            self.dirty = was_dirty;
            let _ = fs::remove_file(&pending);
            return Err(e);
        }
        self.key_file = key_file;
        if recovery.is_some() {
            fs::rename(&pending, self.recovery_path())?;
        }
        self.rekey_backups(&old_key);
        Ok(())
    }

    // --- Recovery code --------------------------------------------------------

    /// `vault.hide` → `vault.hide.recovery`: the vault key sealed under the
    /// recovery code. Useless without the code, which has 150 random bits.
    fn recovery_path(&self) -> PathBuf {
        sibling(&self.path, RECOVERY_SUFFIX)
    }

    /// Whether the vault at `path` has a recovery file next to it, so the
    /// unlock screen can offer "use my recovery code".
    pub fn has_recovery(path: impl AsRef<Path>) -> bool {
        sibling(path.as_ref(), RECOVERY_SUFFIX).is_file()
    }

    /// The recovery code, if one is set up: 30 letters and digits in groups
    /// of five. Anyone who has it and the files can open the vault.
    pub fn recovery_code(&self) -> Option<&str> {
        self.data.recovery_code.as_ref().map(SecretString::expose)
    }

    /// Makes a new recovery code (replacing any earlier one) and saves
    /// immediately. With it, a forgotten master password can be replaced:
    /// [`Vault::open_with_recovery`], then [`Vault::set_password_after_recovery`].
    pub fn enable_recovery(&mut self) -> Result<String> {
        let code = new_recovery_code()?;
        let bytes = recovery_file(&self.vault_key, &code)?;
        let previous = self
            .data
            .recovery_code
            .replace(SecretString::new(code.as_str()));
        let was_dirty = std::mem::replace(&mut self.dirty, true);
        // The vault first: a code that's stored but has no file yet can be
        // fixed by asking again; a file whose code was never stored can't.
        if let Err(e) = self.persist(true) {
            self.data.recovery_code = previous;
            self.dirty = was_dirty;
            return Err(e);
        }
        atomic_write(&self.recovery_path(), &bytes)?;
        Ok(code.to_string())
    }

    /// Removes the recovery code and its file, and saves immediately.
    pub fn disable_recovery(&mut self) -> Result<()> {
        let _ = fs::remove_file(self.recovery_path());
        if self.data.recovery_code.take().is_some() {
            self.dirty = true;
            self.persist(true)?;
        }
        Ok(())
    }

    /// Opens with the recovery code instead of the master password. The code
    /// is forgiving about case, spaces, dashes and look-alike characters.
    /// Afterwards [`Vault::set_password_after_recovery`] sets a new password.
    pub fn open_with_recovery(path: impl AsRef<Path>, code: &str) -> Result<Self> {
        let path = path.as_ref();
        let stored = match fs::read(sibling(path, RECOVERY_SUFFIX)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(Error::NoRecovery),
            Err(e) => return Err(e.into()),
        };
        let stored: RecoveryFile =
            serde_json::from_slice(&stored).map_err(|_| Error::WrongRecoveryCode)?;
        let code = normalize_recovery_code(code).ok_or(Error::WrongRecoveryCode)?;
        let key = stored.open(&code).ok_or(Error::WrongRecoveryCode)?;
        let mut vault = Self::open_with_key(path, &key).map_err(|e| match e {
            // The file is for an earlier key of this vault, or another vault.
            Error::WrongPassword => Error::WrongRecoveryCode,
            other => other,
        })?;
        vault.recovered = true;
        Ok(vault)
    }

    /// Sets a new master password on a vault opened with its recovery code,
    /// without the old password, and saves immediately. As with
    /// [`Vault::change_password`], the vault gets a new key; the recovery
    /// code stays the same. A key file is dropped, since it may be what was
    /// lost; add one again afterwards. Refused on a vault opened any other way.
    pub fn set_password_after_recovery(&mut self, new: &str) -> Result<()> {
        if !self.recovered {
            return Err(Error::NoRecovery);
        }
        self.replace_credentials(new, None, None)?;
        self.recovered = false;
        Ok(())
    }

    /// Re-encrypts, in place, every backup that `old_key` opens under the
    /// current key and password. A copy that can't be rewritten is removed
    /// rather than left readable with the old password. Files the old key
    /// doesn't open aren't this vault's and are left alone.
    fn rekey_backups(&self, old_key: &Key) {
        let _lock = LockFile::acquire(&sibling(&self.path, ".lock"));
        let Ok(dir) = fs::read_dir(self.backup_dir()) else {
            return;
        };
        let backups = dir
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| is_backup_name(p) || is_sync_backup_name(p));
        for path in backups {
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            let Ok((old, ciphertext)) = Header::decode(&bytes) else {
                continue;
            };
            let Some(plaintext) = crypto::open(
                old_key,
                &old.payload_nonce,
                &bytes[..HEADER_LEN],
                ciphertext,
            ) else {
                continue;
            };
            if self.reseal(&path, old.revision, &plaintext).is_err() {
                let _ = fs::remove_file(&path);
            }
        }
    }

    /// Writes `plaintext` to `path` as a vault file under the current key and
    /// password, keeping the revision it had.
    fn reseal(&self, path: &Path, revision: u64, plaintext: &[u8]) -> Result<()> {
        let mut header = self.header.clone();
        header.revision = revision;
        header.payload_nonce = crypto::random_array()?;
        let header_bytes = header.encode();
        let ciphertext = crypto::seal(
            &self.vault_key,
            &header.payload_nonce,
            &header_bytes,
            plaintext,
        )?;
        let mut file_bytes = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        file_bytes.extend_from_slice(&header_bytes);
        file_bytes.extend_from_slice(&ciphertext);
        atomic_write(path, &file_bytes)
    }

    /// A copy in [`Vault::backup_dir`]: its revision, and its contents if the
    /// current key opens it. Opened the way [`Vault::rekey_backups`] opens
    /// them; a copy the key doesn't open gives `None`.
    pub(crate) fn read_backup(&self, path: &Path) -> Result<(u64, Option<VaultData>)> {
        let bytes = read_vault_file(path)?;
        let (header, ciphertext) = Header::decode(&bytes)?;
        let Some(plaintext) = crypto::open(
            &self.vault_key,
            &header.payload_nonce,
            &bytes[..HEADER_LEN],
            ciphertext,
        ) else {
            return Ok((header.revision, None));
        };
        let data = serde_json::from_slice(&plaintext).map_err(|e| Error::payload(&e))?;
        Ok((header.revision, Some(data)))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn revision(&self) -> u64 {
        self.header.revision
    }

    pub fn kdf_params(&self) -> KdfParams {
        self.header.kdf
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Number of previous revisions kept in [`Vault::backup_dir`]; 0 disables backups.
    pub fn set_backup_count(&mut self, count: usize) {
        self.backup_count = count;
    }

    pub fn backup_dir(&self) -> PathBuf {
        sibling(&self.path, ".backups")
    }

    pub fn entries(&self) -> &[Entry] {
        &self.data.entries
    }

    pub fn get(&self, id: Uuid) -> Option<&Entry> {
        self.data.entries.iter().find(|e| e.id == id)
    }

    /// Case-insensitive exact title match, for CLI lookups like `hide get github`.
    pub fn find_by_title(&self, title: &str) -> Option<&Entry> {
        let title = title.trim();
        self.data
            .entries
            .iter()
            .find(|e| e.title.eq_ignore_ascii_case(title))
    }

    /// Exact title first, then a search that must match exactly one entry.
    /// This is how the CLI and the agent turn a name into an entry.
    pub fn lookup(&self, name: &str) -> Result<&Entry> {
        if let Some(e) = self.find_by_title(name) {
            return Ok(e);
        }
        let matches: Vec<&Entry> = self.search(name).collect();
        match matches.as_slice() {
            [] => Err(Error::Lookup(format!("no entry matches {name:?}"))),
            [one] => Ok(one),
            many => Err(Error::Lookup(format!(
                "{name:?} matches {} entries: {}; use the exact title",
                many.len(),
                many.iter()
                    .map(|e| format!("{:?}", e.title))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    pub fn search(&self, query: &str) -> impl Iterator<Item = &Entry> + use<'_> {
        let query = query.to_owned();
        self.data.entries.iter().filter(move |e| e.matches(&query))
    }

    /// Adds an entry. Re-adding a deleted one (e.g. from a backup) drops its
    /// deletion record and bumps `rev`, so sync brings it back everywhere.
    pub fn add(&mut self, mut entry: Entry) -> Result<Uuid> {
        if self.get(entry.id).is_some() {
            return Err(Error::DuplicateEntry(entry.id));
        }
        self.data.trash.retain(|t| t.entry.id != entry.id);
        if let Some(i) = self.data.deleted.iter().position(|t| t.id == entry.id) {
            let tombstone = self.data.deleted.remove(i);
            entry.rev = entry.rev.max(tombstone.rev) + 1;
            entry.updated = Utc::now();
        }
        let id = entry.id;
        self.data.entries.push(entry);
        self.dirty = true;
        Ok(id)
    }

    /// Edits an entry in place and bumps `updated` and `rev`. The id can't be changed.
    pub fn update(&mut self, id: Uuid, edit: impl FnOnce(&mut Entry)) -> Result<()> {
        let entry = self.entry_mut(id)?;
        let rev = entry.rev;
        edit(entry);
        entry.id = id;
        entry.updated = Utc::now();
        entry.rev = rev.saturating_add(1);
        self.dirty = true;
        Ok(())
    }

    /// Deletes an entry everywhere (sync takes the deletion to other
    /// devices) and keeps it in this device's trash for a while.
    pub fn remove(&mut self, id: Uuid) -> Result<Entry> {
        let index = self
            .data
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or(Error::EntryNotFound(id))?;
        self.dirty = true;
        let now = Utc::now();
        for profile in &mut self.data.profiles {
            let before = profile.vars.len();
            profile.vars.retain(|v| v.entry != id);
            if profile.vars.len() != before {
                profile.updated = now;
                profile.rev = profile.rev.saturating_add(1);
            }
        }
        let entry = self.data.entries.remove(index);
        prune_tombstones(&mut self.data.deleted, now);
        self.data.deleted.retain(|t| t.id != id);
        self.data.deleted.push(Tombstone::of_entry(&entry, now));
        self.put_in_trash(entry.clone(), TrashReason::Deleted, now);
        Ok(entry)
    }

    pub(crate) fn record_deleted_profile(&mut self, profile: &Profile) {
        let now = Utc::now();
        prune_tombstones(&mut self.data.deleted_profiles, now);
        self.data.deleted_profiles.retain(|t| t.id != profile.id);
        self.data
            .deleted_profiles
            .push(Tombstone::of_profile(profile, now));
    }

    /// Like [`Vault::add`] for entries: re-adding a deleted profile revives it.
    pub(crate) fn revive_profile(&mut self, profile: &mut Profile) {
        if let Some(i) = self
            .data
            .deleted_profiles
            .iter()
            .position(|t| t.id == profile.id)
        {
            let tombstone = self.data.deleted_profiles.remove(i);
            profile.rev = profile.rev.max(tombstone.rev) + 1;
            profile.updated = Utc::now();
        }
    }

    /// This vault's sync identity, if it has one yet (see [`Vault::ensure_vault_id`]).
    pub fn vault_id(&self) -> Option<Uuid> {
        self.data.vault_id
    }

    /// Gives an older vault its sync identity; save afterwards to keep it.
    pub fn ensure_vault_id(&mut self) -> Uuid {
        if let Some(id) = self.data.vault_id {
            return id;
        }
        let id = Uuid::new_v4();
        self.data.vault_id = Some(id);
        self.dirty = true;
        id
    }

    /// A key for `context` that only this vault file can produce, or `None`
    /// before [`Vault::ensure_local_key`] has made its secret.
    ///
    /// Files kept outside the vault (paired devices, paired browsers) are
    /// authenticated or sealed with these, so only someone with the vault
    /// open can write or read them: another program can't quietly add its own
    /// device to a list. The secret behind them isn't synced or exported, and
    /// it survives a change of master password.
    pub fn local_key(&self, context: &[u8]) -> Option<Key> {
        let secret = self.data.local_secret.as_ref()?;
        Some(crypto::key_from_material(
            context,
            secret.expose().as_bytes(),
        ))
    }

    /// [`Vault::local_key`], making the secret first if this vault has none
    /// yet; save afterwards to keep it.
    pub fn ensure_local_key(&mut self, context: &[u8]) -> Result<Key> {
        if self.data.local_secret.is_none() {
            let bytes = Zeroizing::new(crypto::random_array::<32>()?);
            self.data.local_secret = Some(SecretString::new(hex(&bytes[..])));
            self.dirty = true;
        }
        Ok(self.local_key(context).expect("just made"))
    }

    /// A small secret kept with this device's copy of the vault under `name`:
    /// say, the key of the file this PC syncs through a cloud folder. Like
    /// the local secret it is encrypted with the vault, and never synced or
    /// exported.
    pub fn local_value(&self, name: &str) -> Option<&str> {
        self.data.local_values.get(name).map(SecretString::expose)
    }

    /// Sets or (with `None`) removes a [`Vault::local_value`]; save afterwards.
    pub fn set_local_value(&mut self, name: &str, value: Option<&str>) {
        let changed = match value {
            Some(value) if self.local_value(name) == Some(value) => false,
            Some(value) => {
                self.data
                    .local_values
                    .insert(name.to_owned(), SecretString::new(value));
                true
            }
            None => self.data.local_values.remove(name).is_some(),
        };
        self.dirty |= changed;
    }

    /// Whether `step` is being asked about for the first time on this vault
    /// file. It is recorded, so the answer is `true` exactly once; save
    /// afterwards to keep it.
    ///
    /// For one-time steps that must not be repeatable from outside the
    /// vault, such as adopting a list of paired browsers written before such
    /// lists were authenticated. If "already adopted" were noted in that list
    /// itself, whoever can edit the list could erase the note and have their
    /// own additions adopted. Like the local secret, this isn't synced or
    /// exported.
    pub fn first_time(&mut self, step: &str) -> bool {
        if self.data.done_once.iter().any(|done| done == step) {
            return false;
        }
        self.data.done_once.push(step.to_owned());
        self.dirty = true;
        true
    }

    /// For a phone creating its copy of the PC's vault when pairing.
    pub fn set_vault_id(&mut self, id: Uuid) {
        if self.data.vault_id != Some(id) {
            self.data.vault_id = Some(id);
            self.dirty = true;
        }
    }

    /// Deletion records of entries, kept for [`crate::merge::TOMBSTONE_TTL`].
    pub fn deleted_entries(&self) -> &[Tombstone] {
        &self.data.deleted
    }

    pub fn deleted_profiles(&self) -> &[Tombstone] {
        &self.data.deleted_profiles
    }

    /// A copy of everything that syncs.
    pub fn replica(&self) -> Replica {
        Replica {
            vault_id: self.data.vault_id,
            entries: self.data.entries.clone(),
            profiles: self.data.profiles.clone(),
            deleted_entries: self.data.deleted.clone(),
            deleted_profiles: self.data.deleted_profiles.clone(),
        }
    }

    /// Replaces everything that syncs with `replica`, usually the result of
    /// [`crate::merge::merge`]. Trusted project files stay. Marks the vault
    /// dirty only if something changed; save afterwards.
    ///
    /// That save also keeps the file it replaces as a "before sync" copy (the
    /// first one each day, [`SYNC_BACKUP_COUNT`] of them). The other device
    /// decides what gets merged in, deletions included, and the rolling backups
    /// alone could all be replaced by a few more syncs.
    ///
    /// Every entry the replica no longer has goes to the trash, whatever the
    /// reason: the trash isn't part of the replica, so no device can empty it.
    pub fn apply_replica(&mut self, replica: Replica) {
        let Replica {
            vault_id,
            entries,
            profiles,
            deleted_entries,
            deleted_profiles,
        } = replica;
        let vault_id = vault_id.or(self.data.vault_id);
        if self.data.vault_id == vault_id
            && self.data.entries == entries
            && self.data.profiles == profiles
            && self.data.deleted == deleted_entries
            && self.data.deleted_profiles == deleted_profiles
        {
            return;
        }
        self.data.vault_id = vault_id;
        let now = Utc::now();
        let kept: HashSet<Uuid> = entries.iter().map(|e| e.id).collect();
        let removed: Vec<Entry> = std::mem::take(&mut self.data.entries)
            .into_iter()
            .filter(|e| !kept.contains(&e.id))
            .collect();
        for entry in removed {
            self.put_in_trash(entry, TrashReason::RemovedBySync, now);
        }
        // An entry that came back to life elsewhere isn't in the trash any more.
        self.data.trash.retain(|t| !kept.contains(&t.entry.id));
        self.data.entries = entries;
        self.data.profiles = profiles;
        self.data.deleted = deleted_entries;
        self.data.deleted_profiles = deleted_profiles;
        self.dirty = true;
        self.synced = true;
    }

    pub fn mark_used(&mut self, id: Uuid) -> Result<()> {
        self.entry_mut(id)?.last_used = Some(Utc::now());
        self.dirty = true;
        Ok(())
    }

    fn entry_mut(&mut self, id: Uuid) -> Result<&mut Entry> {
        self.data
            .entries
            .iter_mut()
            .find(|e| e.id == id)
            .ok_or(Error::EntryNotFound(id))
    }

    /// Encrypts and writes the vault. Holds the lock file for the whole
    /// read-check-write so two processes can't interleave saves.
    fn persist(&mut self, must_exist: bool) -> Result<()> {
        let _lock = LockFile::acquire(&sibling(&self.path, ".lock"))?;

        let existing = match fs::read(&self.path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let next_revision = match (&existing, must_exist) {
            (Some(_), false) => return Err(Error::AlreadyExists(self.path.clone())),
            (None, true) => return Err(Error::Missing(self.path.clone())),
            (None, false) => 1,
            (Some(bytes), true) => {
                let on_disk = Header::decode(bytes)?.0.revision;
                if on_disk != self.header.revision {
                    return Err(Error::Conflict {
                        expected: self.header.revision,
                        found: on_disk,
                    });
                }
                on_disk + 1
            }
        };

        self.data.vault_id.get_or_insert_with(Uuid::new_v4);
        crate::trash::prune(&mut self.data.trash, Utc::now());
        let mut header = self.header.clone();
        header.revision = next_revision;
        header.payload_nonce = crypto::random_array()?;
        let header_bytes = header.encode();
        let plaintext = crate::secret::to_json(&self.data).map_err(|e| Error::payload(&e))?;
        let ciphertext = crypto::seal(
            &self.vault_key,
            &header.payload_nonce,
            &header_bytes,
            &plaintext,
        )?;
        let mut file_bytes = Vec::with_capacity(HEADER_LEN + ciphertext.len());
        file_bytes.extend_from_slice(&header_bytes);
        file_bytes.extend_from_slice(&ciphertext);

        if let Some(old) = &existing {
            self.write_backup(old, self.header.revision)?;
            if self.synced {
                self.write_sync_backup(old)?;
            }
        }
        atomic_write(&self.path, &file_bytes)?;

        self.header = header;
        self.dirty = false;
        self.synced = false;
        // The save is on disk; failing to tidy old backups doesn't undo it.
        let _ = self.prune_backups();
        Ok(())
    }

    fn write_backup(&self, bytes: &[u8], revision: u64) -> Result<()> {
        if self.backup_count == 0 {
            return Ok(());
        }
        let dir = self.backup_dir();
        fs::create_dir_all(&dir)?;
        atomic_write(&dir.join(backup_name(revision)), bytes)
    }

    /// Keeps `bytes` (the file a synced save is about to replace) as today's
    /// "before sync" copy, unless today already has one: the day's first copy
    /// is the one from before anything was merged in.
    fn write_sync_backup(&self, bytes: &[u8]) -> Result<()> {
        if self.backup_count == 0 {
            return Ok(());
        }
        let dir = self.backup_dir();
        fs::create_dir_all(&dir)?;
        let today = dir.join(sync_backup_name(Utc::now()));
        if !today.exists() {
            atomic_write(&today, bytes)?;
        }
        Ok(())
    }

    fn prune_backups(&self) -> Result<()> {
        let dir = self.backup_dir();
        if !dir.is_dir() {
            return Ok(());
        }
        let files: Vec<PathBuf> = fs::read_dir(&dir)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        // Zero-padded revision numbers and ISO dates both sort chronologically.
        for (is_kind, keep) in [
            (is_backup_name as fn(&Path) -> bool, self.backup_count),
            (is_sync_backup_name, SYNC_BACKUP_COUNT),
        ] {
            let mut backups: Vec<&PathBuf> = files.iter().filter(|p| is_kind(p)).collect();
            backups.sort();
            let excess = backups.len().saturating_sub(keep);
            for old in &backups[..excess] {
                fs::remove_file(old)?;
            }
        }
        Ok(())
    }
}

fn prune_tombstones(tombstones: &mut Vec<Tombstone>, now: DateTime<Utc>) {
    tombstones.retain(|t| t.deleted_at >= now - TOMBSTONE_TTL);
}

fn wrap_vault_key(
    vault_key: &Key,
    password: &str,
    key_file: Option<&KeyFile>,
    kdf: KdfParams,
    revision: u64,
) -> Result<Header> {
    kdf.validate()?;
    let mut header = Header {
        key_file: key_file.is_some(),
        kdf,
        salt: crypto::random_array()?,
        revision,
        wrap_nonce: crypto::random_array()?,
        wrapped_key: [0; WRAPPED_KEY_LEN],
        payload_nonce: [0; crypto::NONCE_LEN],
    };
    let kek = key_encryption_key(&header, password, key_file)?;
    let kdf_section = &header.encode()[..KDF_SECTION_LEN];
    let wrapped = crypto::seal(&kek, &header.wrap_nonce, kdf_section, vault_key.as_bytes())?;
    header.wrapped_key = wrapped
        .as_slice()
        .try_into()
        .map_err(|_| Error::Encryption)?;
    Ok(header)
}

/// Argon2id over the password, or over the password and the key file when
/// the header says the vault uses one.
fn key_encryption_key(header: &Header, password: &str, key_file: Option<&KeyFile>) -> Result<Key> {
    match (header.key_file, key_file) {
        (false, _) => crypto::derive_key(password.as_bytes(), &header.salt, &header.kdf),
        (true, Some(key_file)) => {
            crypto::derive_key(&key_file.with_password(password), &header.salt, &header.kdf)
        }
        (true, None) => Err(Error::KeyFileRequired),
    }
}

fn unwrap_vault_key(
    header: &Header,
    kdf_section: &[u8],
    password: &str,
    key_file: Option<&KeyFile>,
) -> Result<Key> {
    let kek = key_encryption_key(header, password, key_file)?;
    let raw = crypto::open(&kek, &header.wrap_nonce, kdf_section, &header.wrapped_key)
        .ok_or(Error::WrongPassword)?;
    Key::from_slice(&raw).ok_or(Error::InvalidFormat("wrapped key has wrong length"))
}

fn decrypt_payload(
    vault_key: &Key,
    header: &Header,
    file: &[u8],
    ciphertext: &[u8],
) -> Result<VaultData> {
    let plaintext = crypto::open(
        vault_key,
        &header.payload_nonce,
        &file[..HEADER_LEN],
        ciphertext,
    )
    .ok_or(Error::Corrupted)?;
    serde_json::from_slice(&plaintext).map_err(|e| Error::payload(&e))
}

fn read_vault_file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Error::Missing(path.to_path_buf()),
        _ => e.into(),
    })
}

/// Writes to `<path>.tmp`, flushes it to disk, then renames over `path`, so a
/// crash leaves either the old file or the new one, never a partial write.
fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = sibling(path, ".tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// `vault.hide` + `.lock` → `vault.hide.lock`
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn backup_name(revision: u64) -> String {
    format!("rev{revision:020}.hide")
}

pub(crate) fn is_backup_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("rev") && n.ends_with(".hide"))
}

const RECOVERY_SUFFIX: &str = ".recovery";
const RECOVERY_CONTEXT: &[u8] = b"hideos-recovery-code-v1";
/// Crockford's base32: no I, L, O or U, so nothing looks like something else.
const RECOVERY_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RECOVERY_CHARS: usize = 30;

/// What's in `vault.hide.recovery`.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecoveryFile {
    version: u32,
    nonce: String,
    wrapped_key: String,
}

impl RecoveryFile {
    fn open(&self, code: &str) -> Option<Zeroizing<[u8; crypto::KEY_LEN]>> {
        let nonce: [u8; crypto::NONCE_LEN] = unhex(&self.nonce)?.try_into().ok()?;
        let wrapped = unhex(&self.wrapped_key)?;
        let key = crypto::key_from_material(RECOVERY_CONTEXT, code.as_bytes());
        let plain = crypto::open(&key, &nonce, RECOVERY_CONTEXT, &wrapped)?;
        let mut out = Zeroizing::new([0u8; crypto::KEY_LEN]);
        (plain.len() == out.len()).then(|| {
            out.copy_from_slice(&plain);
            out
        })
    }
}

/// The recovery file for `vault_key` under `code` (dashes and all).
fn recovery_file(vault_key: &Key, code: &str) -> Result<Vec<u8>> {
    let code = normalize_recovery_code(code).ok_or(Error::WrongRecoveryCode)?;
    let nonce: [u8; crypto::NONCE_LEN] = crypto::random_array()?;
    // The code is 150 random bits, so a plain hash is enough: there is
    // nothing to guess, unlike a password.
    let key = crypto::key_from_material(RECOVERY_CONTEXT, code.as_bytes());
    let file = RecoveryFile {
        version: 1,
        nonce: hex(&nonce),
        wrapped_key: hex(&crypto::seal(
            &key,
            &nonce,
            RECOVERY_CONTEXT,
            vault_key.as_bytes(),
        )?),
    };
    serde_json::to_vec_pretty(&file).map_err(|e| Error::payload(&e))
}

/// 30 random characters in groups of five: `7K2QF-…`.
fn new_recovery_code() -> Result<Zeroizing<String>> {
    let random = Zeroizing::new(crypto::random_array::<RECOVERY_CHARS>()?);
    let mut code = Zeroizing::new(String::with_capacity(RECOVERY_CHARS + RECOVERY_CHARS / 5));
    for (i, byte) in random.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            code.push('-');
        }
        // 32 divides 256, so every character is equally likely.
        code.push(RECOVERY_ALPHABET[(byte & 31) as usize] as char);
    }
    Ok(code)
}

/// The bare 30 characters, or `None` if it can't be a code. Forgives case,
/// spaces and dashes, and reads I and L as 1 and O as 0.
fn normalize_recovery_code(code: &str) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(RECOVERY_CHARS));
    for c in code.chars() {
        let c = match c.to_ascii_uppercase() {
            ' ' | '-' | '\t' | '\n' | '\r' => continue,
            'I' | 'L' => '1',
            'O' => '0',
            c => c,
        };
        if !c.is_ascii() || !RECOVERY_ALPHABET.contains(&(c as u8)) {
            return None;
        }
        out.push(c);
    }
    (out.len() == RECOVERY_CHARS).then_some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn sync_backup_name(day: DateTime<Utc>) -> String {
    format!("before-sync-{}.hide", day.format("%Y-%m-%d"))
}

pub(crate) fn is_sync_backup_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("before-sync-") && n.ends_with(".hide"))
}

/// Exclusive OS lock on a separate lock file, released when dropped. A separate
/// file is used because Windows can't rename over a file we hold locked.
struct LockFile(File);

impl LockFile {
    fn acquire(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)?;
        file.lock()?;
        Ok(Self(file))
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
