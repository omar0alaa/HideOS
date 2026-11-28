//! The phone's side of Wi-Fi sync with the PC (`docs/sync.md`).
//!
//! Pairing scans the PC's QR code and receives its vault: into a new vault
//! if the phone has none yet (the user then picks this phone's master
//! password), else merged with the phone's own items, which go to the PC on
//! the next sync. After that the phone syncs when it's unlocked, when the
//! app comes back to the foreground, a few seconds after every change, and
//! from "Sync now". Syncs go through the same session lock as everything
//! else and never need the master password on the wire.
//!
//! Outside the vault, in the app's private data folder: `sync-key.json`, this
//! phone's static Noise key sealed under the vault's local key and then
//! wrapped by an Android Keystore key, so it's usable only while the vault is
//! unlocked; and `paired-desktop.json`, the PC's public key, name and last
//! address, with an HMAC under the vault's local key over the PC's key and
//! the pairing date, so nothing else can point this phone at another PC.
//! Files from 0.9.0 are adopted on the first unlock of a vault that has no
//! local secret yet ([`unlocked`]).
//!
//! The plain functions up here are tested on every platform, and the sealing
//! and local-key helpers are shared with the PC side (`sync.rs`).

#![cfg_attr(desktop, allow(dead_code))]

use hide_core::{
    Replica,
    crypto::{self, Key},
    merge::{self, MergeOptions},
};
use hide_sync::{PairedDesktop, PublicKey, StaticKeypair, SyncError};

use crate::{
    AppState,
    dto::{CmdResult, CommandError},
};

/// Contexts for [`hide_core::Vault::local_key`], one per use.
pub(crate) const IDENTITY_CONTEXT: &[u8] = b"hideos sync identity";
pub(crate) const PAIRED_DESKTOP_CONTEXT: &[u8] = b"hideos sync paired desktop";
/// Associated data of a sealed sync key, with its public key after it.
const IDENTITY_AAD: &[u8] = b"hideos-sync-identity-v2/";
/// Bound into the paired PC record's HMAC.
const PAIRED_DESKTOP_LABEL: &str = "hideos paired desktop v2";

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// This device's sync key sealed under the vault's local key: a nonce, then
/// the ciphertext. The keystore wrap (DPAPI, Android Keystore) goes around it.
pub(crate) fn seal_identity(local: &Key, keys: &StaticKeypair) -> CmdResult<Vec<u8>> {
    let nonce: [u8; crypto::NONCE_LEN] = crypto::random_array()?;
    let aad = [IDENTITY_AAD, keys.public().as_bytes()].concat();
    let sealed = crypto::seal(local, &nonce, &aad, keys.private_bytes().as_slice())?;
    Ok([nonce.as_slice(), &sealed].concat())
}

/// The key [`seal_identity`] sealed, if `local` opens it and it's `public`'s.
pub(crate) fn open_identity(
    local: &Key,
    public: &PublicKey,
    sealed: &[u8],
) -> Option<StaticKeypair> {
    let (nonce, ciphertext) = sealed.split_at_checked(crypto::NONCE_LEN)?;
    let aad = [IDENTITY_AAD, public.as_bytes()].concat();
    let plain = crypto::open(local, nonce.try_into().ok()?, &aad, ciphertext)?;
    let keys = StaticKeypair::from_private(plain.as_slice().try_into().ok()?);
    (keys.public() == public).then_some(keys)
}

fn paired_desktop_input(desktop: &PairedDesktop) -> Vec<u8> {
    serde_json::to_vec(&(PAIRED_DESKTOP_LABEL, &desktop.public_key, desktop.paired_at))
        .expect("serializes")
}

/// The HMAC kept with the paired PC: its key and when it was paired. Its name
/// and address may change without one.
pub(crate) fn paired_desktop_tag(local: &Key, desktop: &PairedDesktop) -> String {
    hex(&crypto::mac(local, &paired_desktop_input(desktop)))
}

pub(crate) fn paired_desktop_trusted(
    local: &Key,
    desktop: &PairedDesktop,
    tag: Option<&str>,
) -> bool {
    tag.and_then(unhex)
        .is_some_and(|tag| crypto::mac_matches(local, &paired_desktop_input(desktop), &tag))
}

/// The open vault's local key for `context`; `None` while locked or before
/// the vault has a local secret.
pub(crate) fn local_key(state: &AppState, context: &[u8]) -> Option<Key> {
    state.session().vault.as_ref()?.local_key(context)
}

/// Runs `f` with the open vault's local key for `context`, making the vault's
/// local secret first if it has none (and saving it once `f` succeeded). `f`
/// also learns whether this is the first time this vault is asked for
/// `context`: the first unlock since 0.9.1, when sync files from before are
/// adopted as they are. That is noted inside the vault
/// ([`hide_core::Vault::first_time`]), per context, so it doesn't matter
/// which feature gave the vault its local secret, and editing a file outside
/// the vault can't bring the moment back.
/// Holds the session lock throughout.
pub(crate) fn with_local_key<T>(
    state: &AppState,
    context: &[u8],
    f: impl FnOnce(&Key, bool) -> CmdResult<T>,
) -> CmdResult<T> {
    let mut session = state.session();
    let vault = session.vault.as_mut().ok_or(CommandError::Locked)?;
    vault.refresh()?;
    let step = format!("adopt 0.9.0 files: {}", String::from_utf8_lossy(context));
    let first = vault.first_time(&step);
    let key = vault.ensure_local_key(context)?;
    let out = f(&key, first);
    if vault.is_dirty() {
        // A new secret, and the note of this first time, are kept only if `f`
        // worked; else the next unlock tries again.
        let saved = match &out {
            Ok(_) => vault.save().map_err(CommandError::from),
            Err(_) => Ok(()),
        };
        if out.is_err() || saved.is_err() {
            let _ = vault.revert();
        }
        saved?;
    }
    out
}

/// What to tell the user after a sync that removed or replaced entries on
/// this device, e.g. "Sync with Pixel 9 removed 3 entries. Removed entries are
/// in the Trash." `None` if it did neither.
pub(crate) fn sync_notice(device: &str, removed: usize, replaced: usize) -> Option<String> {
    let entries = |n: usize| match n {
        1 => "1 entry".to_owned(),
        n => format!("{n} entries"),
    };
    let what = match (removed, replaced) {
        (0, 0) => return None,
        (r, 0) => format!("removed {}", entries(r)),
        (0, c) => format!("changed {}", entries(c)),
        (r, c) => format!("removed {} and changed {c}", entries(r)),
    };
    let after = if removed > 0 {
        "Removed entries are in the Trash."
    } else {
        "A copy from before the sync is kept with your backups."
    };
    Some(format!("Sync with {device} {what}. {after}"))
}

/// Shows [`sync_notice`] as a system notification, best effort.
pub(crate) fn notify_sync(app: &tauri::AppHandle, notice: &str) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app
        .notification()
        .builder()
        .title("HideOS sync")
        .body(notice)
        .show();
}

/// Pairing a phone that already has its own vault: keep both. The phone's
/// vault takes the PC's id; items only the phone has are kept (and sent to
/// the PC on the next sync), items both have merge as in any sync.
pub(crate) fn adopt(phone: &Replica, received: &Replica) -> Result<Replica, String> {
    let mut local = phone.clone();
    local.vault_id = None;
    merge::merge(&local, received, MergeOptions::default())
        .map(|(merged, _)| merged)
        .map_err(|e| e.to_string())
}

/// When to try again after the `failures`-th transient failure in a row (the
/// PC asleep, locked or briefly off the Wi-Fi): 15 s, 30 s, 1 min, 2 min, then
/// not until the next change, unlock or return to the app.
pub(crate) fn retry_delay(e: &SyncError, failures: u32) -> Option<std::time::Duration> {
    const RETRIES: u32 = 4;
    (e.is_transient() && (1..=RETRIES).contains(&failures))
        .then(|| std::time::Duration::from_secs(15 << (failures - 1)))
}

/// A failed sync in words for the phone, and whether the PC dropped this phone.
pub(crate) fn describe(e: &SyncError) -> (String, bool) {
    match e {
        SyncError::Rejected => (
            "This phone was removed from HideOS on your PC (or the PC refused it). Pair it again."
                .into(),
            true,
        ),
        SyncError::Io(_) => (
            "Couldn't reach your PC. Check that HideOS is open there with Sync with phones on, and that both are on the same Wi-Fi."
                .into(),
            false,
        ),
        // A locked PC can't complete the handshake, so it answers "locked".
        SyncError::Locked => (
            "Your PC is locked or can't be reached right now. Unlock HideOS there and this phone syncs again by itself."
                .into(),
            false,
        ),
        other => (other.to_string(), false),
    }
}

#[cfg(mobile)]
pub(crate) use mobile::*;

#[cfg(mobile)]
mod mobile {
    use std::{
        fs,
        net::{IpAddr, SocketAddr},
        path::PathBuf,
        sync::{
            Condvar, Mutex, MutexGuard, OnceLock,
            atomic::{AtomicBool, AtomicU32, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };

    use chrono::{DateTime, Utc};
    use hide_core::{KdfParams, Replica, Vault, crypto::Key};
    use hide_sync::{
        ClientOptions, MemoryStore, PairedDesktop, PairingUri, PublicKey, SERVICE_TYPE,
        StaticKeypair, StoreError, SyncError, SyncReport, SyncStore, TXT_KEY_HASH,
    };
    use serde::{Deserialize, Serialize};
    use tauri::{AppHandle, Emitter, Manager};
    use tauri_plugin_hideos_keystore::{KeystoreExt, Purpose, Sealed};
    use zeroize::Zeroizing;

    use super::{
        IDENTITY_CONTEXT, PAIRED_DESKTOP_CONTEXT, adopt, describe, hex, local_key, notify_sync,
        open_identity, paired_desktop_tag, paired_desktop_trusted, retry_delay, seal_identity,
        sync_notice, unhex, with_local_key,
    };
    use crate::{
        AppState,
        activity::{self, Event, Kind, Opened},
        blocking,
        dto::{CmdResult, CommandError},
    };

    /// Changes are batched: a sync starts this long after the last one.
    const CHANGE_DELAY: Duration = Duration::from_secs(3);
    /// How long to look for the PC over mDNS when its last address fails.
    const DISCOVERY_TIME: Duration = Duration::from_secs(4);
    /// Sealed under the vault's local key inside the Keystore wrap.
    const KEY_FILE_VERSION: u32 = 2;
    /// 0.9.0: the Keystore wrap only. Read once, then sealed.
    const LEGACY_KEY_FILE_VERSION: u32 = 1;
    /// `paired-desktop.json` with its HMAC.
    const PAIRED_FILE_VERSION: u32 = 2;
    /// The Keystore wrap's associated data, so the PIN's blob can't stand in.
    const KEY_CONTEXT: &[u8] = b"hideos-sync-static-key-v1";
    const UNTRUSTED: &str = "The pairing with your PC was changed outside HideOS, so it isn't used. Remove the pairing and pair again.";

    fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn failed(e: impl std::fmt::Display) -> CommandError {
        CommandError::Failed(e.to_string())
    }

    /// What pairing received while the phone has no vault yet. Nothing is
    /// written until `phone_pair_finish` makes the vault the files are
    /// sealed and signed under.
    struct Received {
        replica: Replica,
        paired: Paired,
    }

    #[derive(Default)]
    pub(crate) struct PhoneSync {
        app: OnceLock<AppHandle>,
        /// One pairing or sync at a time.
        running: Mutex<()>,
        syncing: AtomicBool,
        /// Transient failures in a row, for the retry backoff.
        failures: AtomicU32,
        /// When the next automatic sync is due.
        due: Mutex<Option<Instant>>,
        wake: Condvar,
        received: Mutex<Option<Received>>,
        /// This phone's sync key while it has no vault to seal it under
        /// (pairing into a new vault). Kept for the app's lifetime, so pairing
        /// again after backing out uses the same key.
        pending_identity: Mutex<Option<StaticKeypair>>,
        /// One reader or maker of the key file at a time.
        identity_lock: Mutex<()>,
        /// This phone's public key once known, for the status while locked.
        public_key: Mutex<Option<PublicKey>>,
        name: OnceLock<String>,
    }

    impl PhoneSync {
        /// Syncs after `delay`, unless one is already due sooner.
        pub(crate) fn soon(&self, delay: Duration) {
            // Something new happened: retries start over.
            self.failures.store(0, Ordering::SeqCst);
            self.due_in(delay);
        }

        fn due_in(&self, delay: Duration) {
            let at = Instant::now() + delay;
            let mut due = guard(&self.due);
            if due.is_none_or(|d| at < d) {
                *due = Some(at);
            }
            self.wake.notify_all();
        }

        /// The phone's vault changed: sync shortly, batching quick edits.
        pub(crate) fn local_change(&self) {
            self.failures.store(0, Ordering::SeqCst);
            *guard(&self.due) = Some(Instant::now() + CHANGE_DELAY);
            self.wake.notify_all();
        }

        /// The app came back to the foreground.
        pub(crate) fn resumed(&self) {
            self.soon(Duration::ZERO);
        }

        fn wait_until_due(&self) {
            let mut due = guard(&self.due);
            loop {
                match *due {
                    None => due = self.wake.wait(due).unwrap_or_else(|p| p.into_inner()),
                    Some(at) => {
                        let now = Instant::now();
                        if at <= now {
                            *due = None;
                            return;
                        }
                        due = self
                            .wake
                            .wait_timeout(due, at - now)
                            .unwrap_or_else(|p| p.into_inner())
                            .0;
                    }
                }
            }
        }
    }

    pub(crate) fn setup(app: &AppHandle) {
        let state = app.state::<AppState>();
        let _ = state.phone.app.set(app.clone());
        let app = app.clone();
        thread::spawn(move || {
            loop {
                app.state::<AppState>().phone.wait_until_due();
                let _ = run_sync(&app);
            }
        });
    }

    /// After any unlock. On the first unlock of a vault that has no local
    /// secret yet (the first since 0.9.1), the paired PC on file is trusted
    /// as it is, once, and a 0.9.0 sync key is sealed under the vault:
    /// nobody has to pair again.
    pub(crate) fn unlocked(app: &AppHandle) {
        let state = app.state::<AppState>();
        let adopted = with_local_key(
            &state,
            PAIRED_DESKTOP_CONTEXT,
            |key, first| match read_paired(app) {
                Some(mut paired) if first => {
                    sign(&mut paired, key);
                    write_paired(app, &paired)
                }
                _ => Ok(()),
            },
        );
        if let Err(e) = adopted {
            eprintln!("[sync] couldn't adopt the paired PC: {e:?}");
        }
        match identity(app, false) {
            Ok(_) | Err(CommandError::Locked) => {}
            Err(e) => eprintln!("[sync] {e:?}"),
        }
    }

    // --- Files -------------------------------------------------------------

    fn data_dir(app: &AppHandle) -> CmdResult<PathBuf> {
        app.path().app_local_data_dir().map_err(failed)
    }

    fn write_atomically(path: &PathBuf, bytes: &[u8]) -> CmdResult<()> {
        let fail = |e: std::io::Error| CommandError::Failed(format!("Couldn't save: {e}"));
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(fail)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, bytes).map_err(fail)?;
        fs::rename(&tmp, path).map_err(fail)
    }

    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct KeyFile {
        version: u32,
        /// Version 2: whose key it is, bound into the seal.
        #[serde(default)]
        public_key: Option<PublicKey>,
        iv: String,
        ciphertext: String,
    }

    fn key_path(app: &AppHandle) -> CmdResult<PathBuf> {
        Ok(data_dir(app)?.join("sync-key.json"))
    }

    fn read_key_file(path: &PathBuf) -> Option<KeyFile> {
        serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
    }

    /// The key in `file`, and whether it's a 0.9.0 one that should be sealed.
    fn open_key(app: &AppHandle, file: &KeyFile, local: &Key) -> Option<(StaticKeypair, bool)> {
        let sealed = Sealed {
            iv: unhex(&file.iv)?,
            ciphertext: unhex(&file.ciphertext)?,
        };
        let plain = app
            .keystore()
            .unwrap(Purpose::Sync, KEY_CONTEXT, &sealed)
            .ok()?;
        match file.version {
            KEY_FILE_VERSION => open_identity(local, &file.public_key?, &plain).map(|k| (k, false)),
            LEGACY_KEY_FILE_VERSION => Some((
                StaticKeypair::from_private(plain.as_slice().try_into().ok()?),
                true,
            )),
            _ => None,
        }
    }

    fn write_key(app: &AppHandle, keys: &StaticKeypair, local: &Key) -> CmdResult<()> {
        let inner = seal_identity(local, keys)?;
        let sealed = app
            .keystore()
            .wrap(Purpose::Sync, KEY_CONTEXT, &inner)
            .map_err(|e| CommandError::Failed(format!("Android Keystore: {e}")))?;
        let file = KeyFile {
            version: KEY_FILE_VERSION,
            public_key: Some(*keys.public()),
            iv: hex(&sealed.iv),
            ciphertext: hex(&sealed.ciphertext),
        };
        write_atomically(
            &key_path(app)?,
            &serde_json::to_vec_pretty(&file).map_err(failed)?,
        )
    }

    /// This phone's sync key. With a vault, it's sealed under the vault's
    /// local key inside the Keystore wrap, so it needs the vault unlocked
    /// ([`CommandError::Locked`] otherwise); a 0.9.0 key file gets sealed
    /// here. Before there's a vault (pairing into a new one), a key kept in
    /// memory until `phone_pair_finish` saves it. With `make`, a missing key
    /// is made, and so is a new one if the file can't be opened (the
    /// Keystore key is gone, or the file was changed), forgetting the
    /// pairing, which the PC knows by the old key. Without `make` neither.
    fn identity(app: &AppHandle, make: bool) -> CmdResult<StaticKeypair> {
        let state = app.state::<AppState>();
        let phone = &state.phone;
        let _g = guard(&phone.identity_lock);
        if !state.path.exists() {
            let mut pending = guard(&phone.pending_identity);
            let keys = match &*pending {
                Some(keys) => keys.clone(),
                None => pending
                    .insert(StaticKeypair::generate().map_err(failed)?)
                    .clone(),
            };
            *guard(&phone.public_key) = Some(*keys.public());
            return Ok(keys);
        }
        let path = key_path(app)?;
        let file = read_key_file(&path);
        if !make && file.is_none() {
            return Err(CommandError::Locked);
        }
        if make {
            with_local_key(&state, IDENTITY_CONTEXT, |_, _| Ok(()))?;
        }
        let local = local_key(&state, IDENTITY_CONTEXT).ok_or(CommandError::Locked)?;
        let keys = match file.as_ref().and_then(|f| open_key(app, f, &local)) {
            Some((keys, legacy)) => {
                if legacy {
                    write_key(app, &keys, &local)?;
                }
                keys
            }
            None if !make => return Err(failed("this phone's sync key couldn't be opened")),
            None => {
                if path.exists() {
                    // The PC won't know a new key, so the pairing goes too.
                    forget_pairing(app);
                }
                let keys = StaticKeypair::generate().map_err(failed)?;
                write_key(app, &keys, &local)?;
                keys
            }
        };
        *guard(&phone.public_key) = Some(*keys.public());
        Ok(keys)
    }

    fn phone_name(app: &AppHandle) -> String {
        let phone = &app.state::<AppState>().inner().phone;
        phone
            .name
            .get_or_init(|| {
                app.keystore()
                    .device_name()
                    .ok()
                    .map(|n| n.trim().to_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| "Android phone".into())
            })
            .clone()
    }

    /// The PC this phone is paired with, and how the last sync went.
    #[derive(Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Paired {
        desktop: PairedDesktop,
        last_sync_at: Option<DateTime<Utc>>,
        last_error: Option<String>,
        /// The PC refused this phone's key: it was removed there.
        removed: bool,
        /// 0 for a 0.9.0 file.
        #[serde(default)]
        version: u32,
        /// [`paired_desktop_tag`] under the vault's local key. A record
        /// without a matching one isn't used.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mac: Option<String>,
    }

    fn sign(paired: &mut Paired, key: &Key) {
        paired.mac = Some(paired_desktop_tag(key, &paired.desktop));
        paired.version = PAIRED_FILE_VERSION;
    }

    /// Whether the record checks out against the open vault; `None` while
    /// locked.
    fn trusted(state: &AppState, paired: &Paired) -> Option<bool> {
        let key = local_key(state, PAIRED_DESKTOP_CONTEXT)?;
        Some(paired_desktop_trusted(
            &key,
            &paired.desktop,
            paired.mac.as_deref(),
        ))
    }

    fn paired_path(app: &AppHandle) -> CmdResult<PathBuf> {
        Ok(data_dir(app)?.join("paired-desktop.json"))
    }

    fn read_paired(app: &AppHandle) -> Option<Paired> {
        let text = fs::read_to_string(paired_path(app).ok()?).ok()?;
        serde_json::from_str(&text).ok()
    }

    fn write_paired(app: &AppHandle, paired: &Paired) -> CmdResult<()> {
        write_atomically(
            &paired_path(app)?,
            &serde_json::to_vec_pretty(paired).map_err(failed)?,
        )
    }

    /// Drops the pairing (the vault stays). Called when a new vault is made.
    pub(crate) fn forget_pairing(app: &AppHandle) {
        if let Ok(path) = paired_path(app) {
            let _ = fs::remove_file(path);
        }
    }

    // --- Status ------------------------------------------------------------

    #[derive(Clone, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PhoneSyncStatus {
        paired: bool,
        desktop_name: Option<String>,
        desktop_fingerprint: Option<String>,
        phone_name: String,
        phone_fingerprint: String,
        address: Option<String>,
        last_sync_at: Option<DateTime<Utc>>,
        last_error: Option<String>,
        removed: bool,
        /// The pairing record doesn't check out against the open vault: it
        /// isn't used, and should be removed.
        untrusted: bool,
        syncing: bool,
    }

    fn status(app: &AppHandle) -> PhoneSyncStatus {
        let state = app.state::<AppState>();
        let paired = read_paired(app);
        let untrusted = paired
            .as_ref()
            .is_some_and(|p| trusted(&state, p) == Some(false));
        let known = *guard(&state.phone.public_key);
        let phone_key = known.or_else(|| identity(app, false).ok().map(|k| *k.public()));
        PhoneSyncStatus {
            paired: paired.is_some(),
            desktop_name: paired.as_ref().map(|p| p.desktop.name.clone()),
            desktop_fingerprint: paired
                .as_ref()
                .map(|p| p.desktop.public_key.fingerprint_text()),
            phone_name: phone_name(app),
            phone_fingerprint: phone_key.map(|k| k.fingerprint_text()).unwrap_or_default(),
            address: paired.as_ref().map(|p| p.desktop.address.to_string()),
            last_sync_at: paired.as_ref().and_then(|p| p.last_sync_at),
            last_error: match untrusted {
                true => Some(UNTRUSTED.into()),
                false => paired.as_ref().and_then(|p| p.last_error.clone()),
            },
            removed: paired.as_ref().is_some_and(|p| p.removed),
            untrusted,
            syncing: state.phone.syncing.load(Ordering::SeqCst),
        }
    }

    fn announce(app: &AppHandle) {
        let _ = app.emit("phone-sync-status", status(app));
    }

    // --- Syncing -----------------------------------------------------------

    /// The phone's unlocked vault, through the session lock.
    struct SessionStore<'a>(&'a AppState);

    impl SyncStore for SessionStore<'_> {
        fn snapshot(&self) -> Result<Option<Replica>, StoreError> {
            let mut session = self.0.session();
            let Some(vault) = session.vault.as_mut() else {
                return Ok(None);
            };
            vault.refresh()?;
            Ok(Some(vault.replica()))
        }

        fn update(
            &self,
            f: &mut dyn FnMut(&Replica) -> Replica,
        ) -> Result<Option<Replica>, StoreError> {
            let mut session = self.0.session();
            let Some(vault) = session.vault.as_mut() else {
                return Ok(None);
            };
            vault.refresh()?;
            let next = f(&vault.replica());
            vault.apply_replica(next);
            if vault.is_dirty()
                && let Err(e) = vault.save()
            {
                let _ = vault.revert();
                return Err(e.into());
            }
            Ok(Some(vault.replica()))
        }
    }

    fn options() -> ClientOptions {
        ClientOptions {
            // A PC on another network shouldn't keep "Syncing…" up for long.
            timeout: Duration::from_secs(10),
            ..ClientOptions::default()
        }
    }

    /// Looks for the PC over mDNS (its TXT record carries a hash of its key).
    fn discover(app: &AppHandle, key: &PublicKey) -> Option<SocketAddr> {
        let keystore = app.keystore();
        let _ = keystore.multicast_lock(true);
        let found = (|| {
            let daemon = mdns_sd::ServiceDaemon::new().ok()?;
            let events = daemon.browse(SERVICE_TYPE).ok()?;
            let wanted = key.key_hash();
            let deadline = Instant::now() + DISCOVERY_TIME;
            let mut found = None;
            while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                let Ok(event) = events.recv_timeout(left) else {
                    break;
                };
                if let mdns_sd::ServiceEvent::ServiceResolved(info) = event
                    && info.get_property_val_str(TXT_KEY_HASH) == Some(wanted.as_str())
                    && let Some(ip) = info.get_addresses_v4().into_iter().next()
                {
                    found = Some(SocketAddr::new(IpAddr::V4(ip), info.get_port()));
                    break;
                }
            }
            let _ = daemon.shutdown();
            found
        })();
        let _ = keystore.multicast_lock(false);
        found
    }

    /// Tries the last address, then looks the PC up if it isn't there.
    fn sync_desktop(
        app: &AppHandle,
        desktop: &PairedDesktop,
        store: &dyn SyncStore,
    ) -> Result<(SyncReport, SocketAddr), SyncError> {
        let keys = identity(app, false).map_err(|e| {
            SyncError::Store(match e {
                CommandError::Invalid(m) | CommandError::Failed(m) => m,
                _ => "this phone's sync key is unavailable".into(),
            })
        })?;
        let name = phone_name(app);
        let attempt = |addr: SocketAddr| {
            hide_sync::sync_with(addr, &desktop.public_key, &name, &keys, store, &options())
                .map(|r| (r, addr))
        };
        match attempt(desktop.address) {
            Err(SyncError::Io(e)) => match discover(app, &desktop.public_key) {
                Some(addr) if addr != desktop.address => attempt(addr),
                _ => Err(SyncError::Io(e)),
            },
            other => other,
        }
    }

    #[derive(Clone, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct VaultSynced {
        device: String,
        changed: bool,
        received: usize,
        deleted: usize,
        /// Entries this sync removed here, and entries whose content it replaced.
        removed: usize,
        replaced: usize,
        /// For a toast when it removed or replaced any.
        notice: Option<String>,
    }

    /// One sync, if paired and unlocked. Returns the error message if it failed.
    fn run_sync(app: &AppHandle) -> CmdResult<()> {
        let state = app.state::<AppState>();
        let phone = &state.phone;
        let Some(mut paired) = read_paired(app) else {
            return Ok(());
        };
        match trusted(&state, &paired) {
            None => return Err(CommandError::Locked),
            Some(false) => return Err(CommandError::Invalid(UNTRUSTED.into())),
            Some(true) => {}
        }
        let _running = guard(&phone.running);
        phone.syncing.store(true, Ordering::SeqCst);
        announce(app);
        let result = sync_desktop(app, &paired.desktop, &SessionStore(&state));
        // A pairing removed meanwhile (e.g. "Remove pairing") stays removed.
        if read_paired(app).is_none() {
            phone.syncing.store(false, Ordering::SeqCst);
            announce(app);
            return Ok(());
        }
        let outcome = match result {
            Ok((report, address)) => {
                paired.desktop.address = address;
                paired.desktop.vault_id = Some(report.vault_id);
                paired.desktop.name = report.peer_name.clone();
                paired.last_sync_at = Some(Utc::now());
                paired.last_error = None;
                paired.removed = false;
                phone.failures.store(0, Ordering::SeqCst);
                if let Some(event) = Event::synced(&report.peer_name, &report.merge) {
                    state.activity.record(event);
                }
                if report.changed {
                    let (removed, replaced) =
                        (report.merge.entries_removed, report.merge.entries_replaced);
                    let notice = sync_notice(&report.peer_name, removed, replaced);
                    if let Some(text) = &notice {
                        notify_sync(app, text);
                    }
                    let _ = app.emit(
                        "vault-synced",
                        VaultSynced {
                            device: report.peer_name.clone(),
                            changed: true,
                            received: report.merge.received,
                            deleted: report.merge.deleted,
                            removed,
                            replaced,
                            notice,
                        },
                    );
                }
                Ok(())
            }
            Err(e) => {
                let (message, removed) = describe(&e);
                paired.last_error = Some(message.clone());
                paired.removed = removed;
                let failures = phone.failures.fetch_add(1, Ordering::SeqCst) + 1;
                if let Some(delay) = retry_delay(&e, failures) {
                    phone.due_in(delay);
                }
                Err(CommandError::Invalid(message))
            }
        };
        let saved = write_paired(app, &paired);
        phone.syncing.store(false, Ordering::SeqCst);
        announce(app);
        saved.and(outcome)
    }

    // --- Commands ----------------------------------------------------------

    #[tauri::command]
    pub async fn phone_sync_status(app: AppHandle) -> CmdResult<PhoneSyncStatus> {
        blocking(move || Ok(status(&app))).await
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PairPreview {
        desktop_name: String,
        address: String,
        desktop_fingerprint: Vec<String>,
        phone_fingerprint: Vec<String>,
        phone_name: String,
    }

    fn words(key: &PublicKey) -> Vec<String> {
        key.fingerprint().iter().map(|w| (*w).to_owned()).collect()
    }

    fn parse(uri: &str) -> CmdResult<PairingUri> {
        PairingUri::parse(uri.trim()).map_err(|e| CommandError::Invalid(e.to_string()))
    }

    /// Reads the scanned code without connecting, to show both fingerprints.
    #[tauri::command]
    pub async fn phone_pair_preview(app: AppHandle, uri: String) -> CmdResult<PairPreview> {
        let uri = Zeroizing::new(uri);
        blocking(move || {
            let parsed = parse(&uri)?;
            Ok(PairPreview {
                desktop_name: parsed.name.clone(),
                address: SocketAddr::from((parsed.host, parsed.port)).to_string(),
                desktop_fingerprint: words(&parsed.key),
                phone_fingerprint: words(identity(&app, true)?.public()),
                phone_name: phone_name(&app),
            })
        })
        .await
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct PairResult {
        desktop_name: String,
        received: usize,
        needs_password: bool,
        sync_error: Option<String>,
    }

    /// Pairs with the PC from its QR code and receives its vault. Waits for
    /// the user to approve on the PC (up to about 2.5 minutes).
    #[tauri::command]
    pub async fn phone_pair(app: AppHandle, uri: String) -> CmdResult<PairResult> {
        let uri = Zeroizing::new(uri);
        blocking(move || {
            let state = app.state::<AppState>();
            parse(&uri)?;
            let has_vault = state.path.exists();
            if has_vault && state.session().vault.is_none() {
                return Err(CommandError::Invalid(
                    "Unlock HideOS on this phone first.".into(),
                ));
            }
            let _running = guard(&state.phone.running);
            let keys = identity(&app, true)?;
            let received = MemoryStore::default();
            let paired =
                hide_sync::pair_with(&uri, &phone_name(&app), &keys, &received, &options())
                    .map_err(|e| CommandError::Invalid(describe(&e).0))?;
            let replica = received.contents();
            let sync_error = paired.sync.as_ref().err().map(|e| describe(e).0);
            let synced_ok = paired.sync.is_ok();
            let mut record = Paired {
                desktop: paired.desktop.clone(),
                last_sync_at: synced_ok.then(Utc::now),
                last_error: sync_error.clone(),
                removed: false,
                version: 0,
                mac: None,
            };
            let count = replica.entries.len();
            state.activity.record(
                Event::new(Kind::DevicePaired)
                    .who(&paired.desktop.name)
                    .count(count),
            );
            let needs_password = !has_vault;
            if needs_password {
                *guard(&state.phone.received) = Some(Received {
                    replica,
                    paired: record,
                });
            } else {
                with_local_key(&state, PAIRED_DESKTOP_CONTEXT, |key, _| {
                    sign(&mut record, key);
                    Ok(())
                })?;
                write_paired(&app, &record)?;
                // Keep the phone's own items; the next sync sends them to the PC.
                let mut session = state.session();
                let vault = session.vault.as_mut().ok_or(CommandError::Locked)?;
                vault.refresh()?;
                let merged = adopt(&vault.replica(), &replica).map_err(CommandError::Failed)?;
                vault.apply_replica(merged);
                if let Err(e) = vault.save() {
                    let _ = vault.revert();
                    return Err(e.into());
                }
                drop(session);
                let _ = app.emit(
                    "vault-synced",
                    VaultSynced {
                        device: paired.desktop.name.clone(),
                        changed: true,
                        received: count,
                        deleted: 0,
                        removed: 0,
                        replaced: 0,
                        notice: None,
                    },
                );
                state.phone.soon(Duration::ZERO);
            }
            announce(&app);
            Ok(PairResult {
                desktop_name: paired.desktop.name,
                received: count,
                needs_password,
                sync_error,
            })
        })
        .await
    }

    /// Creates this phone's vault from what the PC sent, and unlocks it. The
    /// sync key used for pairing and the paired PC are saved now, sealed and
    /// signed under the new vault.
    #[tauri::command]
    pub async fn phone_pair_finish(app: AppHandle, password: String) -> CmdResult<()> {
        let password = Zeroizing::new(password);
        crate::check_new_password(&password)?;
        blocking(move || {
            let state = app.state::<AppState>();
            if state.path.exists() {
                return Err(CommandError::Invalid(
                    "This phone already has a vault.".into(),
                ));
            }
            let received = guard(&state.phone.received).take().ok_or_else(|| {
                CommandError::Invalid("Nothing was received from the PC. Pair again.".into())
            })?;
            let keys = guard(&state.phone.pending_identity)
                .clone()
                .ok_or_else(|| {
                    CommandError::Invalid("Nothing was received from the PC. Pair again.".into())
                })?;
            let mut vault = Vault::create(&state.path, &password, KdfParams::default())?;
            vault.apply_replica(received.replica);
            let mut paired = received.paired;
            sign(
                &mut paired,
                &vault.ensure_local_key(PAIRED_DESKTOP_CONTEXT)?,
            );
            let sealing = vault.ensure_local_key(IDENTITY_CONTEXT)?;
            vault.save()?;
            write_key(&app, &keys, &sealing)?;
            write_paired(&app, &paired)?;
            *guard(&state.phone.public_key) = Some(*keys.public());
            crate::pin::password_verified(&app, &vault.vault_key_bytes());
            crate::set_unlocked(&app, vault, Opened::Created);
            Ok(())
        })
        .await
    }

    /// The user backed out of choosing a password: forget what was received.
    #[tauri::command]
    pub async fn phone_pair_abandon(app: AppHandle) -> CmdResult<()> {
        blocking(move || {
            let state = app.state::<AppState>();
            if guard(&state.phone.received).take().is_some() && !state.path.exists() {
                // No vault came of it, so the pairing has nothing to sync.
                forget_pairing(&app);
            }
            announce(&app);
            Ok(())
        })
        .await
    }

    #[tauri::command]
    pub async fn phone_sync_now(app: AppHandle) -> CmdResult<PhoneSyncStatus> {
        blocking(move || {
            if read_paired(&app).is_none() {
                return Err(CommandError::Invalid(
                    "This phone isn't paired with a PC.".into(),
                ));
            }
            run_sync(&app)?;
            Ok(status(&app))
        })
        .await
    }

    #[tauri::command]
    pub async fn phone_unpair(app: AppHandle) -> CmdResult<()> {
        blocking(move || {
            if let Some(paired) = read_paired(&app) {
                activity::record(
                    &app,
                    Event::new(Kind::DeviceRemoved).who(&paired.desktop.name),
                );
            }
            forget_pairing(&app);
            announce(&app);
            Ok(())
        })
        .await
    }

    /// When the PC can't be found: its address, e.g. "192.168.1.23:48217".
    #[tauri::command]
    pub async fn phone_set_address(app: AppHandle, address: String) -> CmdResult<PhoneSyncStatus> {
        blocking(move || {
            let address = address.trim();
            let addr: SocketAddr = address
                .parse()
                .or_else(|_| {
                    address
                        .parse::<IpAddr>()
                        .map(|ip| SocketAddr::new(ip, hide_sync::DEFAULT_PORT))
                })
                .map_err(|_| {
                    CommandError::Invalid("Enter the PC's address, like 192.168.1.23:48217.".into())
                })?;
            let mut paired = read_paired(&app).ok_or_else(|| {
                CommandError::Invalid("This phone isn't paired with a PC.".into())
            })?;
            // The address isn't covered by the HMAC; the PC's key still is.
            paired.desktop.address = addr;
            write_paired(&app, &paired)?;
            app.state::<AppState>().phone.soon(Duration::ZERO);
            Ok(status(&app))
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use hide_core::{Entry, KdfParams, Uuid, Vault};

    use super::*;

    fn vault_with(dir: &std::path::Path, name: &str, titles: &[&str]) -> Vault {
        let mut v = Vault::create(
            dir.join(name),
            "correct horse",
            KdfParams::new(1024, 1, 1).unwrap(),
        )
        .unwrap();
        for t in titles {
            v.add(Entry::api_key(*t, "openai", "sk-test-1234567890", None))
                .unwrap();
        }
        v
    }

    #[test]
    fn adopting_keeps_both_sides_and_takes_the_pcs_id() {
        let dir = tempfile::tempdir().unwrap();
        let mut pc = vault_with(dir.path(), "pc.hide", &["PC key", "Shared"]);
        let pc_id = pc.ensure_vault_id();
        let mut phone = vault_with(dir.path(), "phone.hide", &["Phone key"]);
        let phone_id = phone.ensure_vault_id();
        assert_ne!(pc_id, phone_id);

        let merged = adopt(&phone.replica(), &pc.replica()).unwrap();
        assert_eq!(merged.vault_id, Some(pc_id));
        let mut titles: Vec<_> = merged.entries.iter().map(|e| e.title.as_str()).collect();
        titles.sort();
        assert_eq!(titles, ["PC key", "Phone key", "Shared"]);

        // Applied to the phone's vault, the next sync is an ordinary one.
        phone.apply_replica(merged.clone());
        assert_eq!(phone.vault_id(), Some(pc_id));
        let (again, _) = merge::merge(&phone.replica(), &merged, MergeOptions::default()).unwrap();
        assert_eq!(again, merged);
    }

    #[test]
    fn adopting_into_an_empty_phone_is_the_pcs_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut pc = vault_with(dir.path(), "pc.hide", &["One", "Two"]);
        pc.ensure_vault_id();
        let empty = Replica {
            vault_id: Some(Uuid::new_v4()),
            ..Replica::default()
        };
        let merged = adopt(&empty, &pc.replica()).unwrap();
        assert_eq!(merged.vault_id, pc.vault_id());
        assert_eq!(merged.entries.len(), 2);
    }

    #[test]
    fn errors_read_well_and_flag_removal() {
        let (msg, removed) = describe(&SyncError::Rejected);
        assert!(removed && msg.contains("removed from HideOS on your PC"));
        let io = SyncError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        let (msg, removed) = describe(&io);
        assert!(!removed && msg.contains("Couldn't reach your PC"));
        let (msg, removed) = describe(&SyncError::Locked);
        assert!(!removed && msg.contains("Your PC is locked") && msg.contains("Unlock HideOS"));
    }

    fn local(n: u8) -> Key {
        crypto::key_from_material(b"test vault", &[n])
    }

    #[test]
    fn a_sealed_sync_key_needs_the_vaults_local_key() {
        let keys = StaticKeypair::generate().unwrap();
        let sealed = seal_identity(&local(1), &keys).unwrap();
        let secret = keys.private_bytes();
        assert!(!sealed.windows(secret.len()).any(|w| w == secret.as_slice()));
        let opened = open_identity(&local(1), keys.public(), &sealed).unwrap();
        assert_eq!(opened.public(), keys.public());
        assert!(open_identity(&local(2), keys.public(), &sealed).is_none());
        let other = StaticKeypair::generate().unwrap();
        assert!(open_identity(&local(1), other.public(), &sealed).is_none());
        let mut flipped = sealed.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert!(open_identity(&local(1), keys.public(), &flipped).is_none());
        assert!(open_identity(&local(1), keys.public(), &sealed[..10]).is_none());
    }

    #[test]
    fn the_paired_pc_record_is_signed() {
        let desktop = PairedDesktop {
            name: "OMAR-PC".into(),
            public_key: PublicKey::from_bytes([5; 32]),
            address: "192.168.1.20:48217".parse().unwrap(),
            vault_id: None,
            paired_at: chrono::Utc::now(),
        };
        let tag = paired_desktop_tag(&local(1), &desktop);
        assert!(paired_desktop_trusted(&local(1), &desktop, Some(&tag)));
        assert!(!paired_desktop_trusted(&local(1), &desktop, None), "0.9.0");
        assert!(!paired_desktop_trusted(&local(2), &desktop, Some(&tag)));

        // Its address, name and vault id change in normal use.
        let mut moved = desktop.clone();
        moved.address = "10.0.0.9:5000".parse().unwrap();
        moved.name = "Renamed".into();
        moved.vault_id = Some(Uuid::new_v4());
        assert!(paired_desktop_trusted(&local(1), &moved, Some(&tag)));

        // Another PC's key doesn't.
        let mut swapped = desktop.clone();
        swapped.public_key = PublicKey::from_bytes([6; 32]);
        assert!(!paired_desktop_trusted(&local(1), &swapped, Some(&tag)));
        assert!(!paired_desktop_trusted(&local(1), &desktop, Some("zz")));
    }

    #[test]
    fn sync_notices_say_what_was_removed_or_changed() {
        assert_eq!(sync_notice("Pixel 9", 0, 0), None);
        assert_eq!(
            sync_notice("Pixel 9", 3, 0).unwrap(),
            "Sync with Pixel 9 removed 3 entries. Removed entries are in the Trash."
        );
        assert!(
            sync_notice("OMAR-PC", 0, 1)
                .unwrap()
                .starts_with("Sync with OMAR-PC changed 1 entry. ")
        );
        assert!(
            sync_notice("OMAR-PC", 1, 2)
                .unwrap()
                .starts_with("Sync with OMAR-PC removed 1 entry and changed 2. ")
        );
    }

    #[test]
    fn transient_failures_back_off_then_stop() {
        use std::time::Duration;
        let io = SyncError::Io(std::io::Error::from(std::io::ErrorKind::TimedOut));
        let delays: Vec<_> = (1..=5).map(|n| retry_delay(&io, n)).collect();
        assert_eq!(
            delays,
            [15, 30, 60, 120]
                .map(|s| Some(Duration::from_secs(s)))
                .into_iter()
                .chain([None])
                .collect::<Vec<_>>()
        );
        assert_eq!(
            retry_delay(&SyncError::Locked, 1),
            Some(Duration::from_secs(15))
        );
        // Not worth retrying: the PC refused this phone.
        assert_eq!(retry_delay(&SyncError::Rejected, 1), None);
        assert_eq!(retry_delay(&io, 0), None);
    }
}
