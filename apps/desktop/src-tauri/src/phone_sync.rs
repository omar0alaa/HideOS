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
//! phone's static Noise key wrapped by an Android Keystore key, and
//! `paired-desktop.json`, the PC's public key, name and last address.
//!
//! [`adopt`] and [`describe`] are plain functions, tested on every platform.

#![cfg_attr(desktop, allow(dead_code))]

use hide_core::{
    Replica,
    merge::{self, MergeOptions},
};
use hide_sync::SyncError;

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
    use hide_core::{KdfParams, Replica, Vault};
    use hide_sync::{
        ClientOptions, MemoryStore, PairedDesktop, PairingUri, PublicKey, SERVICE_TYPE,
        StaticKeypair, StoreError, SyncError, SyncReport, SyncStore, TXT_KEY_HASH,
    };
    use serde::{Deserialize, Serialize};
    use tauri::{AppHandle, Emitter, Manager};
    use tauri_plugin_hideos_keystore::{KeystoreExt, Purpose, Sealed};
    use zeroize::Zeroizing;

    use super::{adopt, describe, retry_delay};
    use crate::{
        AppState, blocking,
        dto::{CmdResult, CommandError},
    };

    /// Changes are batched: a sync starts this long after the last one.
    const CHANGE_DELAY: Duration = Duration::from_secs(3);
    /// How long to look for the PC over mDNS when its last address fails.
    const DISCOVERY_TIME: Duration = Duration::from_secs(4);
    const KEY_FILE_VERSION: u32 = 1;
    /// The Keystore wrap's associated data, so the PIN's blob can't stand in.
    const KEY_CONTEXT: &[u8] = b"hideos-sync-static-key-v1";

    fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn failed(e: impl std::fmt::Display) -> CommandError {
        CommandError::Failed(e.to_string())
    }

    /// What pairing received while the phone has no vault yet.
    struct Received {
        replica: Replica,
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
        identity: OnceLock<StaticKeypair>,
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
        iv: String,
        ciphertext: String,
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

    fn load_identity(app: &AppHandle) -> CmdResult<StaticKeypair> {
        let path = data_dir(app)?.join("sync-key.json");
        let keystore = app.keystore();
        if let Some(file) = fs::read_to_string(&path)
            .ok()
            .and_then(|t| serde_json::from_str::<KeyFile>(&t).ok())
            .filter(|f| f.version == KEY_FILE_VERSION)
        {
            let sealed = unhex(&file.iv).zip(unhex(&file.ciphertext));
            if let Some((iv, ciphertext)) = sealed
                && let Ok(plain) =
                    keystore.unwrap(Purpose::Sync, KEY_CONTEXT, &Sealed { iv, ciphertext })
                && let Ok(private) = <[u8; 32]>::try_from(plain.as_slice())
            {
                return Ok(StaticKeypair::from_private(private));
            }
            // Unreadable (the Keystore key is gone): the PC won't know a new
            // key, so the pairing goes too.
            forget_pairing(app);
        }
        let keys = StaticKeypair::generate().map_err(failed)?;
        let sealed = keystore
            .wrap(Purpose::Sync, KEY_CONTEXT, keys.private_bytes().as_slice())
            .map_err(|e| CommandError::Failed(format!("Android Keystore: {e}")))?;
        let file = KeyFile {
            version: KEY_FILE_VERSION,
            iv: hex(&sealed.iv),
            ciphertext: hex(&sealed.ciphertext),
        };
        write_atomically(&path, &serde_json::to_vec_pretty(&file).map_err(failed)?)?;
        Ok(keys)
    }

    fn identity(app: &AppHandle) -> CmdResult<&StaticKeypair> {
        let phone = &app.state::<AppState>().inner().phone;
        if let Some(keys) = phone.identity.get() {
            return Ok(keys);
        }
        let keys = load_identity(app)?;
        Ok(phone.identity.get_or_init(|| keys))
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
        syncing: bool,
    }

    fn status(app: &AppHandle) -> PhoneSyncStatus {
        let paired = read_paired(app);
        PhoneSyncStatus {
            paired: paired.is_some(),
            desktop_name: paired.as_ref().map(|p| p.desktop.name.clone()),
            desktop_fingerprint: paired
                .as_ref()
                .map(|p| p.desktop.public_key.fingerprint_text()),
            phone_name: phone_name(app),
            phone_fingerprint: identity(app)
                .map(|k| k.public().fingerprint_text())
                .unwrap_or_default(),
            address: paired.as_ref().map(|p| p.desktop.address.to_string()),
            last_sync_at: paired.as_ref().and_then(|p| p.last_sync_at),
            last_error: paired.as_ref().and_then(|p| p.last_error.clone()),
            removed: paired.as_ref().is_some_and(|p| p.removed),
            syncing: app.state::<AppState>().phone.syncing.load(Ordering::SeqCst),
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
        let keys = identity(app).map_err(|e| {
            SyncError::Store(match e {
                CommandError::Invalid(m) | CommandError::Failed(m) => m,
                _ => "this phone's sync key is unavailable".into(),
            })
        })?;
        let name = phone_name(app);
        let attempt = |addr: SocketAddr| {
            hide_sync::sync_with(addr, &desktop.public_key, &name, keys, store, &options())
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
    }

    /// One sync, if paired and unlocked. Returns the error message if it failed.
    fn run_sync(app: &AppHandle) -> CmdResult<()> {
        let state = app.state::<AppState>();
        let phone = &state.phone;
        let Some(mut paired) = read_paired(app) else {
            return Ok(());
        };
        if state.session().vault.is_none() {
            return Err(CommandError::Locked);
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
                if report.changed {
                    let _ = app.emit(
                        "vault-synced",
                        VaultSynced {
                            device: report.peer_name.clone(),
                            changed: true,
                            received: report.merge.received,
                            deleted: report.merge.deleted,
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
                phone_fingerprint: words(identity(&app)?.public()),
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
            let keys = identity(&app)?;
            let received = MemoryStore::default();
            let paired = hide_sync::pair_with(&uri, &phone_name(&app), keys, &received, &options())
                .map_err(|e| CommandError::Invalid(describe(&e).0))?;
            let replica = received.contents();
            let sync_error = paired.sync.as_ref().err().map(|e| describe(e).0);
            let synced_ok = paired.sync.is_ok();
            write_paired(
                &app,
                &Paired {
                    desktop: paired.desktop.clone(),
                    last_sync_at: synced_ok.then(Utc::now),
                    last_error: sync_error.clone(),
                    removed: false,
                },
            )?;
            let count = replica.entries.len();
            let needs_password = !has_vault;
            if needs_password {
                *guard(&state.phone.received) = Some(Received { replica });
            } else {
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

    /// Creates this phone's vault from what the PC sent, and unlocks it.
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
            let mut vault = Vault::create(&state.path, &password, KdfParams::default())?;
            vault.apply_replica(received.replica);
            vault.save()?;
            crate::pin::password_verified(&app, &vault.vault_key_bytes());
            crate::set_unlocked(&app, vault);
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
        assert!(!removed && msg.contains("Unlock HideOS on your PC"));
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
