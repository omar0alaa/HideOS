//! Unlock with a USB key: any USB stick, made into a physical key for the
//! vault. With the stick plugged in, HideOS unlocks at a click; without it
//! that way of unlocking doesn't exist, and the master password is used.
//!
//! The key is in two halves that are useless apart:
//!
//! - **On the stick**, one small file (`HideOS key\<id>.usbkey`): a random
//!   32-byte secret, itself encrypted under a key that only this PC has. Read
//!   on any other computer the file is noise; it holds nothing derived from
//!   the vault or the master password, so there is nothing in it to attack.
//! - **On this PC** (`usbkey.json`): a second random secret, protected by
//!   Windows for this user (DPAPI), and the vault key sealed under
//!   `SHA-256(PC secret || stick secret || the stick's volume serial number)`.
//!
//! So the stick opens nothing without this PC and this Windows account, the
//! PC opens nothing without the stick, and a copy of the stick's file on
//! another stick doesn't work (another volume serial). Nothing is formatted:
//! whatever else is on the stick stays.
//!
//! Like Windows Hello, it stands in for the master password for 14 days at a
//! time. A second part of `usbkey.json`, sealed with a key from the PC secret
//! alone, holds when the master password was last used; a password unlock
//! refreshes it without the stick, and editing it breaks the seal.
//!
//! Someone who has both the stick and this PC signed in as you can unlock,
//! which is what a key is. That's why pulling the stick out locks the vault
//! (unless turned off), and why the master password is still asked for every
//! 14 days.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use chrono::{DateTime, TimeDelta, Utc};
use hide_core::{Vault, crypto};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use windows::core::w;
use zeroize::Zeroizing;

use crate::{
    AppState,
    activity::{self, Event, Kind, Method, Opened},
    blocking,
    dto::{CmdResult, CommandError},
};

const VERSION: u32 = 1;
const VALID_FOR: TimeDelta = TimeDelta::days(14);
/// A "last password" time this far in the future means the clock was moved.
const CLOCK_SLACK: TimeDelta = TimeDelta::minutes(5);
const FOLDER: &str = "HideOS key";
const FILE_EXT: &str = "usbkey";
const NOTE: &str = "A HideOS USB key. It only works with the PC it was made on. Deleting this file turns the key off.";
const FILE_CONTEXT: &[u8] = b"hideos-usbkey-file-v1";
const WRAP_CONTEXT: &[u8] = b"hideos-usbkey-wrap-v1";
const STATE_CONTEXT: &[u8] = b"hideos-usbkey-state-v1";
const CHECK_CONTEXT: &[u8] = b"hideos-usbkey-vault-check-v1";
const CHECK_PLAINTEXT: &[u8] = b"hideos-usbkey-vault-check";
/// Extra DPAPI entropy, so the blob can't be unprotected as another feature's.
const PC_SECRET_CONTEXT: &[u8] = b"hideos-usbkey-pc-secret-v1";
/// Told to the UI when the key is plugged in or pulled out.
const CHANGED_EVENT: &str = "usbkey-changed";

type Secret = Zeroizing<[u8; crypto::KEY_LEN]>;

/// A drive a key can live on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Drive {
    /// `E:\`
    root: PathBuf,
    label: String,
    /// The volume serial number, which a copy of the files doesn't carry.
    serial: u32,
    removable: bool,
}

/// What's on the stick.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StickFile {
    version: u32,
    note: String,
    key_id: String,
    nonce: String,
    /// The stick secret, sealed under a key from the PC secret.
    sealed: String,
}

/// What's in `usbkey.json` on the PC.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Blob {
    version: u32,
    vault_path: String,
    key_id: String,
    volume_serial: u32,
    /// The stick's name when it was set up, to tell the user which one to plug in.
    label: String,
    created: DateTime<Utc>,
    /// The PC secret, protected by Windows for this user.
    pc_secret: String,
    nonce: String,
    /// The vault key, sealed under both secrets and the volume serial.
    wrapped_key: String,
    state_nonce: String,
    /// [`Tracked`], sealed under a key from the PC secret alone.
    state: String,
    #[serde(default = "yes")]
    lock_on_remove: bool,
}

fn yes() -> bool {
    true
}

/// The part that changes without the stick: when the password was last used.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tracked {
    password_verified_at: DateTime<Utc>,
    /// Seals a constant under a key from the vault key, so a password unlock
    /// can tell whether this wrap still belongs to the open vault.
    check_nonce: String,
    check: String,
}

impl Blob {
    /// Binds everything that identifies this key to the wrapped vault key.
    fn wrap_aad(&self) -> Vec<u8> {
        format!(
            "usbkey-wrap|{}|{}|{}|{}|{}",
            self.version,
            self.vault_path,
            self.key_id,
            self.volume_serial,
            self.created.to_rfc3339()
        )
        .into_bytes()
    }

    fn state_aad(&self) -> Vec<u8> {
        format!(
            "usbkey-state|{}|{}|{}|{}",
            self.version, self.vault_path, self.key_id, self.wrapped_key
        )
        .into_bytes()
    }
}

fn damaged() -> CommandError {
    CommandError::Invalid(
        "The USB key data on this PC is damaged, so USB key unlock was turned off. Use your master password.".into(),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    unhex_vec(s)?.try_into().ok()
}

fn file_key(pc: &[u8; crypto::KEY_LEN]) -> crypto::Key {
    crypto::key_from_material(FILE_CONTEXT, pc)
}

fn state_key(pc: &[u8; crypto::KEY_LEN]) -> crypto::Key {
    crypto::key_from_material(STATE_CONTEXT, pc)
}

/// The key the vault key is sealed under: both halves and the stick itself.
fn wrap_key(
    pc: &[u8; crypto::KEY_LEN],
    stick: &[u8; crypto::KEY_LEN],
    volume_serial: u32,
) -> crypto::Key {
    let mut material = Zeroizing::new(Vec::with_capacity(2 * crypto::KEY_LEN + 4));
    material.extend_from_slice(pc);
    material.extend_from_slice(stick);
    material.extend_from_slice(&volume_serial.to_le_bytes());
    crypto::key_from_material(WRAP_CONTEXT, &material)
}

fn stick_path(root: &Path, key_id: &str) -> PathBuf {
    root.join(FOLDER).join(format!("{key_id}.{FILE_EXT}"))
}

/// A key id is 32 hex characters; it ends up in a file name, so anything else
/// (from an edited `usbkey.json`) is refused.
fn valid_key_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn vault_check(vault_key: &[u8; crypto::KEY_LEN]) -> CmdResult<(String, String)> {
    let nonce = crypto::random_array::<{ crypto::NONCE_LEN }>()?;
    let key = crypto::key_from_material(CHECK_CONTEXT, vault_key);
    Ok((
        hex(&nonce),
        hex(&crypto::seal(&key, &nonce, b"", CHECK_PLAINTEXT)?),
    ))
}

fn matches_vault(tracked: &Tracked, vault_key: &[u8; crypto::KEY_LEN]) -> bool {
    let (Some(nonce), Some(sealed)) = (
        unhex::<{ crypto::NONCE_LEN }>(&tracked.check_nonce),
        unhex_vec(&tracked.check),
    ) else {
        return false;
    };
    let key = crypto::key_from_material(CHECK_CONTEXT, vault_key);
    crypto::open(&key, &nonce, b"", &sealed).is_some_and(|p| p.as_slice() == CHECK_PLAINTEXT)
}

fn read_tracked(blob: &Blob, pc: &[u8; crypto::KEY_LEN]) -> CmdResult<Tracked> {
    let nonce: [u8; crypto::NONCE_LEN] = unhex(&blob.state_nonce).ok_or_else(damaged)?;
    let sealed = unhex_vec(&blob.state).ok_or_else(damaged)?;
    let plain =
        crypto::open(&state_key(pc), &nonce, &blob.state_aad(), &sealed).ok_or_else(damaged)?;
    serde_json::from_slice(&plain).map_err(|_| damaged())
}

fn write_tracked(blob: &mut Blob, pc: &[u8; crypto::KEY_LEN], tracked: &Tracked) -> CmdResult<()> {
    let nonce = crypto::random_array::<{ crypto::NONCE_LEN }>()?;
    let plain = serde_json::to_vec(tracked).map_err(|e| CommandError::Failed(e.to_string()))?;
    blob.state_nonce = hex(&nonce);
    blob.state = hex(&crypto::seal(
        &state_key(pc),
        &nonce,
        &blob.state_aad(),
        &plain,
    )?);
    Ok(())
}

fn due_at(tracked: &Tracked) -> DateTime<Utc> {
    tracked.password_verified_at + VALID_FOR
}

/// Whether the master password has to come first: the 14 days are up, or the
/// date is in the future (the clock was moved back).
fn password_due(tracked: &Tracked, now: DateTime<Utc>) -> bool {
    now >= due_at(tracked) || tracked.password_verified_at > now + CLOCK_SLACK
}

/// Makes `drive` the key: writes its file and builds the PC's side.
/// `pc_secret` (the Windows-protected copy) is left for the caller to fill in.
fn enroll(
    drive: &Drive,
    pc: &[u8; crypto::KEY_LEN],
    vault_key: &[u8; crypto::KEY_LEN],
    vault_path: &str,
    password_verified_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> CmdResult<Blob> {
    let stick: Secret = Zeroizing::new(crypto::random_array()?);
    let key_id = hex(&crypto::random_array::<16>()?);

    // The stick's file: its secret, readable only with the PC secret.
    let file_nonce = crypto::random_array::<{ crypto::NONCE_LEN }>()?;
    let file = StickFile {
        version: VERSION,
        note: NOTE.into(),
        key_id: key_id.clone(),
        nonce: hex(&file_nonce),
        sealed: hex(&crypto::seal(
            &file_key(pc),
            &file_nonce,
            key_id.as_bytes(),
            &stick[..],
        )?),
    };
    let path = stick_path(&drive.root, &key_id);
    let cant_write = |e: std::io::Error| {
        CommandError::Failed(format!(
            "Couldn't write the key to {}: {e}. Check the drive isn't full or write-protected.",
            drive.root.display()
        ))
    };
    fs::create_dir_all(drive.root.join(FOLDER)).map_err(cant_write)?;
    let written = (|| {
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        out.write_all(&serde_json::to_vec_pretty(&file).unwrap_or_default())?;
        out.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&path);
        return Err(cant_write(e));
    }

    let built = (|| {
        let nonce = crypto::random_array::<{ crypto::NONCE_LEN }>()?;
        let mut blob = Blob {
            version: VERSION,
            vault_path: vault_path.to_owned(),
            key_id,
            volume_serial: drive.serial,
            label: drive.label.clone(),
            created: now,
            pc_secret: String::new(),
            nonce: hex(&nonce),
            wrapped_key: String::new(),
            state_nonce: String::new(),
            state: String::new(),
            lock_on_remove: true,
        };
        blob.wrapped_key = hex(&crypto::seal(
            &wrap_key(pc, &stick, drive.serial),
            &nonce,
            &blob.wrap_aad(),
            vault_key,
        )?);
        let (check_nonce, check) = vault_check(vault_key)?;
        write_tracked(
            &mut blob,
            pc,
            &Tracked {
                password_verified_at,
                check_nonce,
                check,
            },
        )?;
        Ok(blob)
    })();
    if built.is_err() {
        // Don't leave a key file that no PC has the other half of.
        let _ = fs::remove_file(&path);
    }
    built
}

/// The plugged-in drive that is this key: the right volume, holding its file.
fn find<'a>(blob: &Blob, drives: &'a [Drive]) -> Option<&'a Drive> {
    if !valid_key_id(&blob.key_id) {
        return None;
    }
    drives
        .iter()
        .find(|d| d.serial == blob.volume_serial && stick_path(&d.root, &blob.key_id).is_file())
}

/// The stick's half, from its file. Fails for a file made for another PC.
fn read_stick(drive: &Drive, blob: &Blob, pc: &[u8; crypto::KEY_LEN]) -> CmdResult<Secret> {
    let unreadable = || {
        CommandError::Invalid(
            "This USB key's file can't be read on this PC. Use your master password, then set the key up again in Settings.".into(),
        )
    };
    let path = stick_path(&drive.root, &blob.key_id);
    // The file is a few hundred bytes; don't slurp something huge put in its place.
    if fs::metadata(&path).map_err(|_| unreadable())?.len() > 8192 {
        return Err(unreadable());
    }
    let file: StickFile = serde_json::from_slice(&fs::read(&path).map_err(|_| unreadable())?)
        .map_err(|_| unreadable())?;
    if file.key_id != blob.key_id {
        return Err(unreadable());
    }
    let nonce: [u8; crypto::NONCE_LEN] = unhex(&file.nonce).ok_or_else(unreadable)?;
    let sealed = unhex_vec(&file.sealed).ok_or_else(unreadable)?;
    let plain = crypto::open(&file_key(pc), &nonce, blob.key_id.as_bytes(), &sealed)
        .ok_or_else(unreadable)?;
    let mut out: Secret = Zeroizing::new([0u8; crypto::KEY_LEN]);
    if plain.len() != out.len() {
        return Err(unreadable());
    }
    out.copy_from_slice(&plain);
    Ok(out)
}

/// The vault key, given both halves. `None` if they don't fit this wrap.
fn unwrap(
    blob: &Blob,
    pc: &[u8; crypto::KEY_LEN],
    stick: &[u8; crypto::KEY_LEN],
) -> Option<Secret> {
    let nonce: [u8; crypto::NONCE_LEN] = unhex(&blob.nonce)?;
    let wrapped = unhex_vec(&blob.wrapped_key)?;
    let plain = crypto::open(
        &wrap_key(pc, stick, blob.volume_serial),
        &nonce,
        &blob.wrap_aad(),
        &wrapped,
    )?;
    let mut out: Secret = Zeroizing::new([0u8; crypto::KEY_LEN]);
    (plain.len() == out.len()).then(|| {
        out.copy_from_slice(&plain);
        out
    })
}

/// Removes the key's file from the stick, and its folder if that leaves it empty.
fn remove_from_stick(blob: &Blob, drives: &[Drive]) {
    if let Some(drive) = find(blob, drives) {
        let _ = fs::remove_file(stick_path(&drive.root, &blob.key_id));
        // Fails, as it should, if anything else is in there.
        let _ = fs::remove_dir(drive.root.join(FOLDER));
    }
}

// --- Windows: the drives, and the PC secret at rest ---------------------------

/// Drives a key could be on: removable ones, and other drives that aren't
/// the Windows drive (an external SSD shows up as a fixed disk).
fn drives() -> Vec<Drive> {
    use windows::{
        Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW},
        core::HSTRING,
    };
    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;

    let system = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".into())
        .to_ascii_uppercase();
    // SAFETY: plain Win32 calls; every buffer outlives its call.
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::new();
    for i in 0..26u8 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = char::from(b'A' + i);
        if format!("{letter}:") == system {
            continue;
        }
        let root = format!("{letter}:\\");
        let wide = HSTRING::from(root.as_str());
        let kind = unsafe { GetDriveTypeW(&wide) };
        if kind != DRIVE_REMOVABLE && kind != DRIVE_FIXED {
            continue;
        }
        let mut name = [0u16; 261];
        let mut serial = 0u32;
        // Fails for a reader with no card in it: not a drive right now.
        let known = unsafe {
            GetVolumeInformationW(&wide, Some(&mut name), Some(&mut serial), None, None, None)
        };
        if known.is_err() {
            continue;
        }
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        out.push(Drive {
            root: PathBuf::from(root),
            label: String::from_utf16_lossy(&name[..len]),
            serial,
            removable: kind == DRIVE_REMOVABLE,
        });
    }
    out
}

fn protect(pc: &[u8; crypto::KEY_LEN]) -> CmdResult<String> {
    crate::pin::dpapi_with(pc, true, PC_SECRET_CONTEXT, w!("HideOS USB key")).map(|p| hex(&p))
}

/// Fails on another PC or Windows account.
fn unprotect(blob: &Blob) -> CmdResult<Secret> {
    let stored = unhex_vec(&blob.pc_secret).ok_or_else(damaged)?;
    let plain = crate::pin::dpapi_with(&stored, false, PC_SECRET_CONTEXT, w!("HideOS USB key"))
        .map_err(|_| damaged())?;
    let mut out: Secret = Zeroizing::new([0u8; crypto::KEY_LEN]);
    if plain.len() != out.len() {
        return Err(damaged());
    }
    out.copy_from_slice(&plain);
    Ok(out)
}

// --- Storage and state -----------------------------------------------------------

/// Whether the open vault was opened with the key, which is when pulling the
/// key out locks it.
#[derive(Default)]
pub(crate) struct UsbKeyState {
    opened_by_key: AtomicBool,
}

impl UsbKeyState {
    pub(crate) fn on_lock(&self) {
        self.opened_by_key.store(false, Ordering::SeqCst);
    }
}

fn blob_path(app: &AppHandle) -> CmdResult<PathBuf> {
    crate::local_data_dir(app)
        .map(|d| d.join("usbkey.json"))
        .map_err(|e| CommandError::Failed(e.to_string()))
}

/// This vault's key record, if a key is set up for it.
fn read_blob(app: &AppHandle) -> Option<Blob> {
    let text = fs::read_to_string(blob_path(app).ok()?).ok()?;
    let blob: Blob = serde_json::from_str(&text).ok()?;
    let path = app.state::<AppState>().path.display().to_string();
    (blob.version == VERSION && blob.vault_path.eq_ignore_ascii_case(&path)).then_some(blob)
}

fn write_blob(app: &AppHandle, blob: &Blob) -> CmdResult<()> {
    let fail = |e: std::io::Error| CommandError::Failed(format!("Couldn't save: {e}"));
    let file = blob_path(app)?;
    if let Some(dir) = file.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let tmp = file.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(blob).unwrap_or_default()).map_err(fail)?;
    fs::rename(&tmp, &file).map_err(fail)
}

fn remove_blob(app: &AppHandle) {
    if let Ok(path) = blob_path(app) {
        let _ = fs::remove_file(path);
    }
}

/// Turns USB key unlock off: forgets the PC's half and, if the stick is
/// plugged in, deletes its file. Used when another quick unlock is turned on
/// and when the master password changes (the vault key it sealed is gone).
pub(crate) fn turn_off(app: &AppHandle) {
    if let Some(blob) = read_blob(app) {
        remove_from_stick(&blob, &drives());
    }
    remove_blob(app);
}

/// Call after every successful master-password unlock: restarts the 14 days,
/// without the stick. A record made for a different vault key is removed.
pub(crate) fn password_verified(app: &AppHandle, vault_key: &[u8; crypto::KEY_LEN]) {
    let Some(mut blob) = read_blob(app) else {
        return;
    };
    let refreshed = (|| -> CmdResult<()> {
        let pc = unprotect(&blob)?;
        let mut tracked = read_tracked(&blob, &pc)?;
        if !matches_vault(&tracked, vault_key) {
            return Err(damaged());
        }
        tracked.password_verified_at = Utc::now();
        write_tracked(&mut blob, &pc, &tracked)?;
        write_blob(app, &blob)
    })();
    if refreshed.is_err() {
        // Made for another vault key (the password changed): it can never
        // work again, so the stick's file goes too if it's plugged in.
        turn_off(app);
    }
}

// --- Commands ------------------------------------------------------------------------

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbKeyStatus {
    /// A key is set up for this vault.
    enrolled: bool,
    /// It is plugged in right now.
    present: bool,
    /// The stick's name when it was set up.
    label: Option<String>,
    /// When the master password is needed again.
    password_due_at: Option<DateTime<Utc>>,
    password_due: bool,
    lock_on_remove: bool,
}

#[tauri::command]
pub async fn usbkey_status(app: AppHandle) -> CmdResult<UsbKeyStatus> {
    blocking(move || {
        let none = UsbKeyStatus {
            enrolled: false,
            present: false,
            label: None,
            password_due_at: None,
            password_due: false,
            lock_on_remove: true,
        };
        let Some(blob) = read_blob(&app) else {
            return Ok(none);
        };
        let Ok(tracked) = unprotect(&blob).and_then(|pc| read_tracked(&blob, &pc)) else {
            // Another PC's or account's record, or an edited one: of no use.
            remove_blob(&app);
            return Ok(none);
        };
        Ok(UsbKeyStatus {
            enrolled: true,
            present: find(&blob, &drives()).is_some(),
            label: Some(blob.label.clone()),
            password_due_at: Some(due_at(&tracked)),
            password_due: password_due(&tracked, Utc::now()),
            lock_on_remove: blob.lock_on_remove,
        })
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveInfo {
    /// `E:\`, to pass back to `usbkey_enable`.
    path: String,
    label: String,
    removable: bool,
}

/// The drives a key can be put on.
#[tauri::command]
pub async fn usbkey_drives() -> CmdResult<Vec<DriveInfo>> {
    blocking(|| {
        Ok(drives()
            .into_iter()
            .map(|d| DriveInfo {
                path: d.root.display().to_string(),
                label: d.label,
                removable: d.removable,
            })
            .collect())
    })
    .await
}

/// Makes the drive at `drive` (one of [`usbkey_drives`]) this vault's key.
#[tauri::command]
pub async fn usbkey_enable(
    app: AppHandle,
    state: State<'_, AppState>,
    drive: String,
) -> CmdResult<()> {
    let vault_key = state.with_vault(|v| Ok(v.vault_key_bytes()))?;
    let vault_path = state.path.display().to_string();
    blocking(move || {
        // The 14 days count from the last password unlock, not from now.
        let last_password = crate::pin::password_last_used(&app, &vault_key);
        let now = Utc::now();
        let since =
            crate::pin::quick_unlock_start(last_password, VALID_FOR, now).ok_or_else(|| {
                CommandError::Invalid(
                    "Unlock with your master password once, then set up your USB key.".into(),
                )
            })?;
        // Only a drive that's really there, never a path the webview made up.
        let all = drives();
        let target = all
            .iter()
            .find(|d| d.root.display().to_string().eq_ignore_ascii_case(&drive))
            .ok_or_else(|| CommandError::Invalid("That drive isn't plugged in any more.".into()))?;
        let replaced = read_blob(&app);
        let pc: Secret = Zeroizing::new(crypto::random_array()?);
        let mut blob = enroll(target, &pc, &vault_key, &vault_path, since, now)?;
        let saved = protect(&pc).and_then(|protected| {
            blob.pc_secret = protected;
            write_blob(&app, &blob)
        });
        if let Err(e) = saved {
            let _ = fs::remove_file(stick_path(&target.root, &blob.key_id));
            return Err(e);
        }
        // The key it replaces, if that stick is plugged in too.
        if let Some(old) = replaced {
            remove_from_stick(&old, &all);
        }
        // Only one quick-unlock method at a time.
        crate::pin::turn_off(&app);
        crate::hello::turn_off(&app);
        activity::record(&app, Event::new(Kind::UsbKeyOn));
        let _ = app.emit(CHANGED_EVENT, true);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn usbkey_disable(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        if read_blob(&app).is_some() {
            turn_off(&app);
            activity::record(&app, Event::new(Kind::UsbKeyOff));
        }
        let _ = app.emit(CHANGED_EVENT, false);
        Ok(())
    })
    .await
}

/// Whether pulling the key out locks a vault that was opened with it.
#[tauri::command]
pub async fn usbkey_set_lock_on_remove(app: AppHandle, enabled: bool) -> CmdResult<bool> {
    blocking(move || {
        let mut blob =
            read_blob(&app).ok_or_else(|| CommandError::Invalid("No USB key is set up.".into()))?;
        blob.lock_on_remove = enabled;
        write_blob(&app, &blob)?;
        Ok(enabled)
    })
    .await
}

#[tauri::command]
pub async fn usbkey_unlock(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        let state = app.state::<AppState>();
        let blob = read_blob(&app)
            .ok_or_else(|| CommandError::Invalid("No USB key is set up.".into()))?;
        let pc = match unprotect(&blob).and_then(|pc| Ok((read_tracked(&blob, &pc)?, pc))) {
            Ok((tracked, _)) if password_due(&tracked, Utc::now()) => {
                return Err(CommandError::Invalid(
                    "It's been 14 days. Enter your master password to keep using your USB key."
                        .into(),
                ));
            }
            Ok((_, pc)) => pc,
            Err(e) => {
                remove_blob(&app);
                return Err(e);
            }
        };
        let all = drives();
        let drive = find(&blob, &all).ok_or_else(|| {
            CommandError::Invalid(format!(
                "Plug in your USB key{}.",
                if blob.label.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", blob.label)
                }
            ))
        })?;
        let stick = read_stick(drive, &blob, &pc)?;
        let key = unwrap(&blob, &pc, &stick).ok_or_else(|| {
            CommandError::Invalid(
                "This USB key doesn't fit this PC's record of it. Use your master password, then set the key up again in Settings.".into(),
            )
        })?;
        let vault = match Vault::open_with_key(&state.path, &key) {
            Ok(v) => v,
            Err(hide_core::Error::WrongPassword) => {
                // The vault has a new key (its password changed elsewhere):
                // this record can never work again.
                turn_off(&app);
                return Err(CommandError::Invalid(
                    "This vault no longer matches your USB key. Use your master password.".into(),
                ));
            }
            Err(e) => return Err(e.into()),
        };
        crate::set_unlocked(&app, vault, Opened::Unlocked(Method::UsbKey));
        state.usbkey.opened_by_key.store(true, Ordering::SeqCst);
        Ok(())
    })
    .await
}

/// Watches for the key being plugged in or pulled out: tells the UI, and
/// locks a vault that was opened with the key when the key goes.
pub(crate) fn setup(app: &AppHandle) {
    let app = app.clone();
    thread::spawn(move || {
        let mut was_present = None;
        loop {
            thread::sleep(Duration::from_secs(2));
            // Nothing to watch, and no drives to poll, until a key is set up.
            let Some(blob) = read_blob(&app) else {
                was_present = None;
                continue;
            };
            let present = find(&blob, &drives()).is_some();
            if was_present != Some(present) {
                was_present = Some(present);
                let _ = app.emit(CHANGED_EVENT, present);
            }
            let state = app.state::<AppState>();
            if !present
                && blob.lock_on_remove
                && state.usbkey.opened_by_key.load(Ordering::SeqCst)
                && state.session().vault.is_some()
            {
                activity::record(&app, Event::new(Kind::UsbKeyRemoved));
                state.lock_all();
                let _ = app.emit("vault-locked", "usbkey");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "C:\\v.hide";
    const KEY: [u8; 32] = [7u8; 32];
    const PC: [u8; 32] = [9u8; 32];

    /// A folder standing in for a plugged-in stick.
    fn stick(dir: &tempfile::TempDir, name: &str, serial: u32) -> Drive {
        let root = dir.path().join(name);
        fs::create_dir_all(&root).unwrap();
        Drive {
            root,
            label: name.to_owned(),
            serial,
            removable: true,
        }
    }

    fn made(drive: &Drive, verified: DateTime<Utc>) -> Blob {
        enroll(drive, &PC, &KEY, PATH, verified, Utc::now()).unwrap()
    }

    fn open(blob: &Blob, pc: &[u8; 32], drives: &[Drive]) -> Option<Secret> {
        let drive = find(blob, drives)?;
        let stick = read_stick(drive, blob, pc).ok()?;
        unwrap(blob, pc, &stick)
    }

    #[test]
    fn the_stick_and_the_pc_open_the_vault_together() {
        let dir = tempfile::tempdir().unwrap();
        let usb = stick(&dir, "KINGSTON", 0x1234_abcd);
        let blob = made(&usb, Utc::now());
        assert_eq!(blob.label, "KINGSTON");
        assert!(valid_key_id(&blob.key_id));
        let key = open(&blob, &PC, std::slice::from_ref(&usb)).unwrap();
        assert_eq!(*key, KEY);
        // It survives being written to disk and read back.
        let reread: Blob = serde_json::from_str(&serde_json::to_string(&blob).unwrap()).unwrap();
        assert_eq!(
            *open(&reread, &PC, std::slice::from_ref(&usb)).unwrap(),
            KEY
        );
    }

    #[test]
    fn each_half_alone_gives_nothing_away() {
        let dir = tempfile::tempdir().unwrap();
        let usb = stick(&dir, "USB", 77);
        let blob = made(&usb, Utc::now());

        // What a finder of the stick has: one file.
        let files: Vec<_> = fs::read_dir(usb.root.join(FOLDER))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1);
        let on_stick = fs::read_to_string(&files[0]).unwrap();
        assert!(!on_stick.contains(&hex(&KEY)), "no vault key");
        assert!(!on_stick.contains(&hex(&PC)), "no PC secret");
        assert!(!on_stick.contains("v.hide"), "not even which vault");
        // On another PC (another PC secret) the file is noise, and so is the
        // wrap even if that PC had a copy of this one's record.
        let other_pc = [3u8; 32];
        assert!(read_stick(&usb, &blob, &other_pc).is_err());
        assert!(open(&blob, &other_pc, std::slice::from_ref(&usb)).is_none());

        // What the PC has without the stick: a record that opens nothing.
        let on_pc = serde_json::to_string(&blob).unwrap();
        assert!(!on_pc.contains(&hex(&KEY)));
        assert!(find(&blob, &[]).is_none());
        assert!(open(&blob, &PC, &[]).is_none());
        // Guessing the stick's half doesn't work either.
        assert!(unwrap(&blob, &PC, &[0u8; 32]).is_none());
    }

    #[test]
    fn a_copy_of_the_file_on_another_stick_is_not_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let usb = stick(&dir, "REAL", 1111);
        let blob = made(&usb, Utc::now());
        // Same files, different stick (a different volume serial).
        let copy = stick(&dir, "COPY", 2222);
        fs::create_dir_all(copy.root.join(FOLDER)).unwrap();
        fs::copy(
            stick_path(&usb.root, &blob.key_id),
            stick_path(&copy.root, &blob.key_id),
        )
        .unwrap();
        assert!(find(&blob, std::slice::from_ref(&copy)).is_none());
        // Even a record edited to name the copy's serial doesn't open: the
        // serial is part of the key and of what the seal covers.
        let mut edited = blob.clone();
        edited.volume_serial = 2222;
        assert!(open(&edited, &PC, std::slice::from_ref(&copy)).is_none());
        // A stick with the right serial but no file isn't it either.
        let empty = stick(&dir, "EMPTY", 1111);
        assert!(find(&blob, std::slice::from_ref(&empty)).is_none());
        // The real one among others is found.
        let all = [copy, empty.clone(), usb.clone()];
        assert_eq!(find(&blob, &all), Some(&usb));
    }

    #[test]
    fn editing_the_record_or_the_file_breaks_it() {
        let dir = tempfile::tempdir().unwrap();
        let usb = stick(&dir, "USB", 5);
        let blob = made(&usb, Utc::now());
        let drives = std::slice::from_ref(&usb);

        let mut moved = blob.clone();
        moved.vault_path = "D:\\other.hide".into();
        assert!(open(&moved, &PC, drives).is_none());
        assert!(read_tracked(&moved, &PC).is_err());

        let mut redated = blob.clone();
        redated.created += TimeDelta::days(1);
        assert!(open(&redated, &PC, drives).is_none());

        // The password date can't be pushed forward by hand.
        let mut state = unhex_vec(&blob.state).unwrap();
        state[5] ^= 1;
        let mut edited = blob.clone();
        edited.state = hex(&state);
        assert!(read_tracked(&edited, &PC).is_err());
        // Nor swapped in from another key's record.
        let other = made(&stick(&dir, "OTHER", 6), Utc::now());
        let mut swapped = blob.clone();
        swapped.state = other.state.clone();
        swapped.state_nonce = other.state_nonce.clone();
        assert!(read_tracked(&swapped, &PC).is_err());

        // A key id that isn't one never reaches the file system.
        let mut odd = blob.clone();
        odd.key_id = "..\\..\\Windows\\win".into();
        assert!(find(&odd, drives).is_none());

        // A damaged file on the stick is refused, not trusted.
        let path = stick_path(&usb.root, &blob.key_id);
        let mut file: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let sealed = file["sealed"].as_str().unwrap().to_owned();
        let flipped = if sealed.starts_with('0') { "1" } else { "0" };
        file["sealed"] = format!("{flipped}{}", &sealed[1..]).into();
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert!(read_stick(&usb, &blob, &PC).is_err());
    }

    #[test]
    fn the_master_password_is_needed_every_fourteen_days() {
        let dir = tempfile::tempdir().unwrap();
        let usb = stick(&dir, "USB", 9);
        let now = Utc::now();

        let fresh = made(&usb, now - TimeDelta::days(13));
        let tracked = read_tracked(&fresh, &PC).unwrap();
        assert!(!password_due(&tracked, now));
        assert!(matches_vault(&tracked, &KEY));
        assert!(!matches_vault(&tracked, &[8u8; 32]), "another vault key");

        let mut stale = made(&usb, now - VALID_FOR - TimeDelta::minutes(1));
        let mut tracked = read_tracked(&stale, &PC).unwrap();
        assert!(password_due(&tracked, now));
        // A password unlock restarts the 14 days, without the stick.
        tracked.password_verified_at = now;
        write_tracked(&mut stale, &PC, &tracked).unwrap();
        assert!(!password_due(&read_tracked(&stale, &PC).unwrap(), now));
        assert_eq!(*open(&stale, &PC, std::slice::from_ref(&usb)).unwrap(), KEY);

        // A date in the future means the clock was moved back.
        let ahead = made(&usb, now + TimeDelta::days(1));
        assert!(password_due(&read_tracked(&ahead, &PC).unwrap(), now));
    }

    #[test]
    fn turning_it_off_cleans_the_stick_and_leaves_other_files() {
        let dir = tempfile::tempdir().unwrap();
        let usb = stick(&dir, "USB", 42);
        fs::write(usb.root.join("holiday.jpg"), b"photo").unwrap();
        let blob = made(&usb, Utc::now());
        let drives = std::slice::from_ref(&usb);
        assert!(stick_path(&usb.root, &blob.key_id).is_file());

        remove_from_stick(&blob, drives);
        assert!(!usb.root.join(FOLDER).exists(), "its own folder goes");
        assert_eq!(fs::read(usb.root.join("holiday.jpg")).unwrap(), b"photo");
        assert!(find(&blob, drives).is_none());

        // If the user keeps something of their own in that folder, it stays.
        let blob = made(&usb, Utc::now());
        fs::write(usb.root.join(FOLDER).join("notes.txt"), b"mine").unwrap();
        remove_from_stick(&blob, drives);
        assert!(usb.root.join(FOLDER).join("notes.txt").is_file());
        assert!(!stick_path(&usb.root, &blob.key_id).exists());
    }

    #[test]
    fn a_stick_that_cant_be_written_leaves_nothing_half_made() {
        let dir = tempfile::tempdir().unwrap();
        let gone = Drive {
            // A file where the drive's folder should be: nothing can be made in it.
            root: dir.path().join("not-a-drive"),
            label: "X".into(),
            serial: 1,
            removable: true,
        };
        fs::write(&gone.root, b"").unwrap();
        assert!(enroll(&gone, &PC, &KEY, PATH, Utc::now(), Utc::now()).is_err());
    }

    /// The real drive list: whatever is plugged in here, read-only.
    #[test]
    fn real_drives_leave_out_the_windows_drive() {
        let system = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        for drive in drives() {
            let root = drive.root.display().to_string();
            assert!(
                !root
                    .to_ascii_uppercase()
                    .starts_with(&system.to_ascii_uppercase())
            );
            assert!(root.ends_with(":\\"), "{root}");
        }
    }

    #[test]
    fn the_pc_secret_round_trips_through_windows_protection() {
        let mut blob = {
            let dir = tempfile::tempdir().unwrap();
            made(&stick(&dir, "USB", 3), Utc::now())
        };
        blob.pc_secret = protect(&PC).unwrap();
        assert!(!blob.pc_secret.contains(&hex(&PC)));
        assert_eq!(*unprotect(&blob).unwrap(), PC);
        blob.pc_secret = hex(&[1, 2, 3, 4]);
        assert!(unprotect(&blob).is_err());
    }
}
