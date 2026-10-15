//! Unlock with a 6-digit PIN, with the master password needed every 3 days.
//!
//! A PIN alone is only 10^6 guesses, so it never protects the vault key by
//! itself. Enrolling makes a random 32-byte device secret and stores it
//! encrypted with Windows DPAPI (this user, this PC). The vault key is sealed
//! under `Argon2id(device secret || PIN)`, so guessing PINs offline needs the
//! device secret first, which only this Windows account can unprotect. A copy
//! of `pin.json` on another PC or account is useless.
//!
//! A second part of the file, sealed with a key derived from the device secret
//! alone, holds the wrong-PIN counter and when the master password was last
//! entered. Password unlocks refresh it without knowing the PIN, and editing
//! it breaks the seal. After 5 wrong PINs in a row the file is deleted.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use chrono::{DateTime, TimeDelta, Utc};
use hide_core::{KdfParams, Vault, crypto};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    },
    core::w,
};
use zeroize::Zeroizing;

use crate::{
    AppState, blocking,
    dto::{CmdResult, CommandError},
};

const VERSION: u32 = 1;
const PIN_LEN: usize = 6;
pub const MAX_ATTEMPTS: u32 = 5;
const PASSWORD_EVERY: TimeDelta = TimeDelta::days(3);
/// A "last password" time this far in the future means the clock was moved.
const CLOCK_SLACK: TimeDelta = TimeDelta::minutes(5);
const STATE_CONTEXT: &[u8] = b"hideos-pin-state-v1";
const CHECK_CONTEXT: &[u8] = b"hideos-pin-vault-check-v1";
const CHECK_PLAINTEXT: &[u8] = b"hideos-pin-vault-check";
/// Extra DPAPI entropy, so a generic DPAPI decrypt of the blob doesn't work.
const DPAPI_ENTROPY: &[u8] = b"hideos-pin-device-secret-v1";

/// 64 MiB, 3 passes: a few hundred ms per guess, on top of the device secret.
fn pin_kdf() -> KdfParams {
    KdfParams {
        memory_kib: 64 * 1024,
        iterations: 3,
        parallelism: 4,
    }
}

type DeviceSecret = Zeroizing<[u8; crypto::KEY_LEN]>;

/// What's stored in `pin.json`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Blob {
    version: u32,
    vault_path: String,
    created: DateTime<Utc>,
    /// The device secret, encrypted by DPAPI for the current Windows user.
    device_secret: String,
    salt: String,
    wrap_nonce: String,
    /// The vault key, sealed under Argon2id(device secret || PIN).
    wrapped_key: String,
    state_nonce: String,
    /// [`Tracked`], sealed under a key derived from the device secret alone.
    state: String,
}

/// The part that changes without the PIN: counter and password date.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Tracked {
    password_verified_at: DateTime<Utc>,
    failures: u32,
    /// Seals a constant under a key derived from the vault key, so a password
    /// unlock can tell whether this wrap still belongs to the open vault.
    check_nonce: String,
    check: String,
}

impl Blob {
    fn wrap_aad(&self) -> Vec<u8> {
        format!(
            "pin-wrap|{}|{}|{}|{}",
            self.version,
            self.vault_path,
            self.created.to_rfc3339(),
            self.salt
        )
        .into_bytes()
    }

    fn state_aad(&self) -> Vec<u8> {
        format!(
            "pin-state|{}|{}|{}|{}|{}",
            self.version,
            self.vault_path,
            self.created.to_rfc3339(),
            self.salt,
            self.wrapped_key
        )
        .into_bytes()
    }
}

fn damaged() -> CommandError {
    CommandError::Invalid(
        "The PIN unlock data is damaged, so PIN unlock was turned off. Use your master password."
            .into(),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex_vec(s: &str) -> CmdResult<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err(damaged());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| damaged()))
        .collect()
}

fn unhex<const N: usize>(s: &str) -> CmdResult<[u8; N]> {
    unhex_vec(s)?.try_into().map_err(|_| damaged())
}

/// Checks the PIN's shape, and turns down ones that are guessed first.
pub fn check_pin_format(pin: &str) -> CmdResult<()> {
    if pin.len() != PIN_LEN || !pin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CommandError::Invalid(
            "The PIN must be exactly 6 digits.".into(),
        ));
    }
    Ok(())
}

pub fn check_new_pin(pin: &str) -> CmdResult<()> {
    check_pin_format(pin)?;
    let d: Vec<i8> = pin.bytes().map(|b| (b - b'0') as i8).collect();
    let steps: Vec<i8> = d.windows(2).map(|w| w[1] - w[0]).collect();
    let trivial = [0, 1, -1].iter().any(|s| steps.iter().all(|x| x == s));
    if trivial {
        return Err(CommandError::Invalid(
            "That PIN is too easy to guess. Avoid repeated digits and runs like 123456.".into(),
        ));
    }
    Ok(())
}

fn pin_key(
    device: &[u8; crypto::KEY_LEN],
    pin: &str,
    salt: &[u8; crypto::SALT_LEN],
    kdf: &KdfParams,
) -> CmdResult<crypto::Key> {
    let mut input = Zeroizing::new(Vec::with_capacity(device.len() + pin.len()));
    input.extend_from_slice(device);
    input.extend_from_slice(pin.as_bytes());
    Ok(crypto::derive_key(&input, salt, kdf)?)
}

fn state_key(device: &[u8; crypto::KEY_LEN]) -> crypto::Key {
    crypto::key_from_material(STATE_CONTEXT, device)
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
    let (Ok(nonce), Ok(sealed)) = (
        unhex::<{ crypto::NONCE_LEN }>(&tracked.check_nonce),
        unhex_vec(&tracked.check),
    ) else {
        return false;
    };
    let key = crypto::key_from_material(CHECK_CONTEXT, vault_key);
    crypto::open(&key, &nonce, b"", &sealed).is_some_and(|p| p.as_slice() == CHECK_PLAINTEXT)
}

fn read_tracked(blob: &Blob, device: &[u8; crypto::KEY_LEN]) -> CmdResult<Tracked> {
    let nonce: [u8; crypto::NONCE_LEN] = unhex(&blob.state_nonce)?;
    let sealed = unhex_vec(&blob.state)?;
    let plain =
        crypto::open(&state_key(device), &nonce, &blob.state_aad(), &sealed).ok_or_else(damaged)?;
    serde_json::from_slice(&plain).map_err(|_| damaged())
}

fn write_tracked(
    blob: &mut Blob,
    device: &[u8; crypto::KEY_LEN],
    tracked: &Tracked,
) -> CmdResult<()> {
    let nonce = crypto::random_array::<{ crypto::NONCE_LEN }>()?;
    let plain = serde_json::to_vec(tracked).map_err(|e| CommandError::Failed(e.to_string()))?;
    blob.state_nonce = hex(&nonce);
    blob.state = hex(&crypto::seal(
        &state_key(device),
        &nonce,
        &blob.state_aad(),
        &plain,
    )?);
    Ok(())
}

/// Builds a new wrap. `device_secret` (the DPAPI-protected copy) is left for
/// the caller to fill in.
fn new_blob(
    device: &[u8; crypto::KEY_LEN],
    pin: &str,
    vault_key: &[u8; crypto::KEY_LEN],
    vault_path: &str,
    password_verified_at: DateTime<Utc>,
    now: DateTime<Utc>,
    kdf: &KdfParams,
) -> CmdResult<Blob> {
    let salt = crypto::random_array::<{ crypto::SALT_LEN }>()?;
    let wrap_nonce = crypto::random_array::<{ crypto::NONCE_LEN }>()?;
    let mut blob = Blob {
        version: VERSION,
        vault_path: vault_path.to_owned(),
        created: now,
        device_secret: String::new(),
        salt: hex(&salt),
        wrap_nonce: hex(&wrap_nonce),
        wrapped_key: String::new(),
        state_nonce: String::new(),
        state: String::new(),
    };
    let key = pin_key(device, pin, &salt, kdf)?;
    blob.wrapped_key = hex(&crypto::seal(
        &key,
        &wrap_nonce,
        &blob.wrap_aad(),
        vault_key,
    )?);
    let (check_nonce, check) = vault_check(vault_key)?;
    let tracked = Tracked {
        password_verified_at,
        failures: 0,
        check_nonce,
        check,
    };
    write_tracked(&mut blob, device, &tracked)?;
    Ok(blob)
}

fn unwrap_key(
    blob: &Blob,
    device: &[u8; crypto::KEY_LEN],
    pin: &str,
    kdf: &KdfParams,
) -> CmdResult<Option<Zeroizing<[u8; crypto::KEY_LEN]>>> {
    let salt: [u8; crypto::SALT_LEN] = unhex(&blob.salt)?;
    let nonce: [u8; crypto::NONCE_LEN] = unhex(&blob.wrap_nonce)?;
    let wrapped = unhex_vec(&blob.wrapped_key)?;
    let key = pin_key(device, pin, &salt, kdf)?;
    let Some(plain) = crypto::open(&key, &nonce, &blob.wrap_aad(), &wrapped) else {
        return Ok(None);
    };
    let mut out = Zeroizing::new([0u8; crypto::KEY_LEN]);
    if plain.len() != out.len() {
        return Err(damaged());
    }
    out.copy_from_slice(&plain);
    Ok(Some(out))
}

fn due_at(tracked: &Tracked) -> DateTime<Utc> {
    tracked.password_verified_at + PASSWORD_EVERY
}

fn password_due(tracked: &Tracked, now: DateTime<Utc>) -> bool {
    now >= due_at(tracked) || tracked.password_verified_at > now + CLOCK_SLACK
}

enum Attempt {
    Unlocked(Zeroizing<[u8; crypto::KEY_LEN]>),
    Wrong { left: u32 },
    LockedOut,
    PasswordDue,
}

/// One PIN try. The failure is counted and saved (through `persist`) before
/// the PIN is checked, so killing the app mid-check doesn't give a free try.
fn attempt(
    blob: &mut Blob,
    device: &[u8; crypto::KEY_LEN],
    pin: &str,
    now: DateTime<Utc>,
    kdf: &KdfParams,
    mut persist: impl FnMut(&Blob) -> CmdResult<()>,
) -> CmdResult<Attempt> {
    let mut tracked = read_tracked(blob, device)?;
    if tracked.failures >= MAX_ATTEMPTS {
        return Ok(Attempt::LockedOut);
    }
    if password_due(&tracked, now) {
        return Ok(Attempt::PasswordDue);
    }
    tracked.failures += 1;
    write_tracked(blob, device, &tracked)?;
    persist(blob)?;
    match unwrap_key(blob, device, pin, kdf)? {
        Some(key) => {
            tracked.failures = 0;
            write_tracked(blob, device, &tracked)?;
            persist(blob)?;
            Ok(Attempt::Unlocked(key))
        }
        None if tracked.failures >= MAX_ATTEMPTS => Ok(Attempt::LockedOut),
        None => Ok(Attempt::Wrong {
            left: MAX_ATTEMPTS - tracked.failures,
        }),
    }
}

// --- Windows DPAPI -------------------------------------------------------

fn dpapi(data: &[u8], protect: bool) -> CmdResult<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| damaged())?,
        pbData: data.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: DPAPI_ENTROPY.len() as u32,
        pbData: DPAPI_ENTROPY.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input blobs point at live slices that DPAPI only reads; on
    // success `out` is a LocalAlloc'd buffer that we copy, wipe and free.
    let result = unsafe {
        if protect {
            CryptProtectData(
                &input,
                w!("HideOS PIN unlock"),
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &input,
                None,
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
    };
    result
        .map_err(|e| CommandError::Failed(format!("Windows data protection: {}", e.message())))?;
    if out.pbData.is_null() {
        return Err(damaged());
    }
    // SAFETY: DPAPI returned `cbData` bytes at `pbData`, which we own until freed.
    let bytes = unsafe {
        let slice = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
        let copy = Zeroizing::new(slice.to_vec());
        zeroize::Zeroize::zeroize(slice);
        let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
        copy
    };
    Ok(bytes)
}

fn protect_device_secret(device: &[u8; crypto::KEY_LEN]) -> CmdResult<String> {
    Ok(hex(&dpapi(device, true)?))
}

fn unprotect_device_secret(blob: &Blob) -> CmdResult<DeviceSecret> {
    let protected = unhex_vec(&blob.device_secret)?;
    // Fails on another PC or Windows account.
    let plain = dpapi(&protected, false).map_err(|_| damaged())?;
    let mut out = Zeroizing::new([0u8; crypto::KEY_LEN]);
    if plain.len() != out.len() {
        return Err(damaged());
    }
    out.copy_from_slice(&plain);
    Ok(out)
}

// --- Storage -------------------------------------------------------------

/// Serializes PIN work, so two tries can't race on the counter. Also keeps the
/// last master-password unlock of this run, for enrolling a first PIN.
#[derive(Default)]
pub struct PinState {
    busy: Mutex<()>,
    password_at: Mutex<Option<DateTime<Utc>>>,
}

impl PinState {
    fn busy(&self) -> MutexGuard<'_, ()> {
        self.busy.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn password_at(&self) -> MutexGuard<'_, Option<DateTime<Utc>>> {
        self.password_at.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn blob_path(app: &AppHandle) -> CmdResult<PathBuf> {
    app.path()
        .app_local_data_dir()
        .map(|d| d.join("pin.json"))
        .map_err(|e| CommandError::Failed(e.to_string()))
}

fn read_blob_at(file: &Path, vault_path: &str) -> Option<Blob> {
    let text = fs::read_to_string(file).ok()?;
    let blob: Blob = serde_json::from_str(&text).ok()?;
    (blob.version == VERSION && blob.vault_path.eq_ignore_ascii_case(vault_path)).then_some(blob)
}

/// Writes through a temporary file, so a crash never leaves half a file.
fn write_blob_at(file: &Path, blob: &Blob) -> CmdResult<()> {
    let fail = |e: std::io::Error| CommandError::Failed(format!("Couldn't save the PIN: {e}"));
    if let Some(dir) = file.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let tmp = file.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(blob).map_err(|e| CommandError::Failed(e.to_string()))?;
    fs::write(&tmp, bytes).map_err(fail)?;
    fs::rename(&tmp, file).map_err(fail)
}

fn remove_blob_at(file: &Path) {
    let _ = fs::remove_file(file);
}

fn vault_path(app: &AppHandle) -> String {
    app.state::<AppState>().path.display().to_string()
}

/// Call after every successful master-password unlock (and create / change).
/// Restarts the 3-day window and clears the wrong-PIN count, without the PIN.
/// A wrap made for a different vault key is removed.
pub fn password_verified(app: &AppHandle, vault_key: &[u8; crypto::KEY_LEN]) {
    let state = app.state::<AppState>();
    let now = Utc::now();
    *state.pin.password_at() = Some(now);
    let _busy = state.pin.busy();
    let Ok(file) = blob_path(app) else {
        return;
    };
    let Some(mut blob) = read_blob_at(&file, &vault_path(app)) else {
        return;
    };
    let refreshed = (|| -> CmdResult<()> {
        let device = unprotect_device_secret(&blob)?;
        let mut tracked = read_tracked(&blob, &device)?;
        if !matches_vault(&tracked, vault_key) {
            return Err(damaged());
        }
        tracked.password_verified_at = now;
        tracked.failures = 0;
        write_tracked(&mut blob, &device, &tracked)?;
        write_blob_at(&file, &blob)
    })();
    if refreshed.is_err() {
        remove_blob_at(&file);
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PinStatus {
    enrolled: bool,
    password_due_at: Option<DateTime<Utc>>,
    password_due: bool,
    attempts_left: u32,
}

#[tauri::command]
pub async fn pin_status(app: AppHandle) -> CmdResult<PinStatus> {
    blocking(move || {
        let state = app.state::<AppState>();
        let _busy = state.pin.busy();
        let file = blob_path(&app)?;
        let none = PinStatus {
            enrolled: false,
            password_due_at: None,
            password_due: false,
            attempts_left: 0,
        };
        let Some(blob) = read_blob_at(&file, &vault_path(&app)) else {
            return Ok(none);
        };
        let tracked = unprotect_device_secret(&blob).and_then(|d| read_tracked(&blob, &d));
        match tracked {
            Ok(t) if t.failures < MAX_ATTEMPTS => Ok(PinStatus {
                enrolled: true,
                password_due_at: Some(due_at(&t)),
                password_due: password_due(&t, Utc::now()),
                attempts_left: MAX_ATTEMPTS - t.failures,
            }),
            _ => {
                remove_blob_at(&file);
                Ok(none)
            }
        }
    })
    .await
}

/// Sets or replaces the PIN for the open vault.
#[tauri::command]
pub async fn pin_enable(app: AppHandle, state: State<'_, AppState>, pin: String) -> CmdResult<()> {
    let pin = Zeroizing::new(pin);
    check_new_pin(&pin)?;
    let vault_key = state.with_vault(|v| Ok(v.vault_key_bytes()))?;
    blocking(move || {
        let state = app.state::<AppState>();
        let _busy = state.pin.busy();
        let file = blob_path(&app)?;
        let path = vault_path(&app);
        // Changing the PIN keeps the password date; it mustn't extend it.
        let previous = read_blob_at(&file, &path).and_then(|blob| {
            let device = unprotect_device_secret(&blob).ok()?;
            let tracked = read_tracked(&blob, &device).ok()?;
            matches_vault(&tracked, &vault_key).then_some(tracked.password_verified_at)
        });
        // Unlocked some other way (e.g. Windows Hello) with no earlier date:
        // the PIN starts working after the next password unlock.
        let verified_at = previous
            .max(*state.pin.password_at())
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
        let device: DeviceSecret = Zeroizing::new(crypto::random_array()?);
        let mut blob = new_blob(
            &device,
            &pin,
            &vault_key,
            &path,
            verified_at,
            Utc::now(),
            &pin_kdf(),
        )?;
        blob.device_secret = protect_device_secret(&device)?;
        write_blob_at(&file, &blob)?;
        // Only one quick-unlock method at a time.
        crate::hello::turn_off(&app);
        Ok(())
    })
    .await
}

/// Removes the PIN wrap, e.g. when Windows Hello is turned on instead.
pub(crate) fn turn_off(app: &AppHandle) {
    let state = app.state::<AppState>();
    let _busy = state.pin.busy();
    if let Ok(file) = blob_path(app) {
        remove_blob_at(&file);
    }
}

#[tauri::command]
pub async fn pin_disable(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        turn_off(&app);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn pin_unlock(app: AppHandle, pin: String) -> CmdResult<()> {
    let pin = Zeroizing::new(pin);
    check_pin_format(&pin).map_err(|_| CommandError::Invalid("Enter your 6-digit PIN.".into()))?;
    blocking(move || {
        let state = app.state::<AppState>();
        let _busy = state.pin.busy();
        let file = blob_path(&app)?;
        let mut blob = read_blob_at(&file, &vault_path(&app))
            .ok_or_else(|| CommandError::Invalid("PIN unlock isn't set up.".into()))?;
        let outcome = unprotect_device_secret(&blob).and_then(|device| {
            attempt(&mut blob, &device, &pin, Utc::now(), &pin_kdf(), |b| {
                write_blob_at(&file, b)
            })
        });
        let key = match outcome {
            Ok(Attempt::Unlocked(key)) => key,
            Ok(Attempt::Wrong { left }) => {
                return Err(CommandError::Invalid(if left == 1 {
                    "Wrong PIN. 1 try left before your master password is required.".into()
                } else {
                    format!("Wrong PIN. {left} tries left.")
                }));
            }
            Ok(Attempt::LockedOut) => {
                remove_blob_at(&file);
                return Err(CommandError::Invalid(format!(
                    "{MAX_ATTEMPTS} wrong PINs in a row, so PIN unlock was turned off. Use your master password, then set a new PIN in Settings."
                )));
            }
            Ok(Attempt::PasswordDue) => {
                return Err(CommandError::Invalid(
                    "It's been 3 days. Enter your master password to keep using your PIN.".into(),
                ));
            }
            Err(e) => {
                remove_blob_at(&file);
                return Err(e);
            }
        };
        let vault = match Vault::open_with_key(&state.path, &key) {
            Ok(v) => v,
            Err(hide_core::Error::WrongPassword) => {
                // The vault file was replaced; this wrap can never work again.
                remove_blob_at(&file);
                return Err(CommandError::Invalid(
                    "This vault no longer matches your PIN. Use your master password.".into(),
                ));
            }
            Err(e) => return Err(e.into()),
        };
        {
            let mut session = state.session();
            session.vault = Some(vault);
            session.last_activity = std::time::Instant::now();
        }
        crate::security::remind(&app);
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "C:\\v.hide";
    const KEY: [u8; 32] = [7u8; 32];
    const DEVICE: [u8; 32] = [9u8; 32];

    fn cheap() -> KdfParams {
        KdfParams::new(1024, 1, 1).unwrap()
    }

    fn blob(verified: DateTime<Utc>) -> Blob {
        new_blob(
            &DEVICE,
            "246810",
            &KEY,
            PATH,
            verified,
            Utc::now(),
            &cheap(),
        )
        .unwrap()
    }

    fn try_pin(b: &mut Blob, pin: &str, now: DateTime<Utc>) -> Attempt {
        attempt(b, &DEVICE, pin, now, &cheap(), |_| Ok(())).unwrap()
    }

    fn reparse(b: &Blob) -> Blob {
        serde_json::from_str(&serde_json::to_string(b).unwrap()).unwrap()
    }

    #[test]
    fn round_trip_and_wrong_pin() {
        let b = blob(Utc::now());
        let key = unwrap_key(&b, &DEVICE, "246810", &cheap())
            .unwrap()
            .unwrap();
        assert_eq!(*key, KEY);
        assert!(
            unwrap_key(&b, &DEVICE, "246811", &cheap())
                .unwrap()
                .is_none()
        );
        // The right PIN is useless without the device secret.
        assert!(
            unwrap_key(&b, &[1u8; 32], "246810", &cheap())
                .unwrap()
                .is_none()
        );
        let json = serde_json::to_string(&b).unwrap();
        assert!(!json.contains(&hex(&KEY)), "the raw key must not be stored");
        assert!(!json.contains("246810"), "the PIN must not be stored");
    }

    #[test]
    fn tampering_breaks_the_seals() {
        let b = blob(Utc::now());

        let mut moved = reparse(&b);
        moved.vault_path = "D:\\other.hide".into();
        assert!(
            unwrap_key(&moved, &DEVICE, "246810", &cheap())
                .unwrap()
                .is_none()
        );
        assert!(read_tracked(&moved, &DEVICE).is_err());

        let mut redated = reparse(&b);
        redated.created += TimeDelta::days(1);
        assert!(
            unwrap_key(&redated, &DEVICE, "246810", &cheap())
                .unwrap()
                .is_none()
        );
        assert!(read_tracked(&redated, &DEVICE).is_err());

        // Flipping a byte of the counter / date section breaks it.
        let mut edited = reparse(&b);
        let mut bytes = unhex_vec(&edited.state).unwrap();
        bytes[3] ^= 1;
        edited.state = hex(&bytes);
        assert!(read_tracked(&edited, &DEVICE).is_err());

        // So does swapping in a state sealed for another wrap.
        let other = blob(Utc::now());
        let mut swapped = reparse(&b);
        swapped.state_nonce = other.state_nonce.clone();
        swapped.state = other.state.clone();
        assert!(read_tracked(&swapped, &DEVICE).is_err());
    }

    #[test]
    fn attempt_limit_locks_out() {
        let now = Utc::now();
        let mut b = blob(now);
        for left in (1..MAX_ATTEMPTS).rev() {
            assert!(
                matches!(try_pin(&mut b, "111112", now), Attempt::Wrong { left: l } if l == left)
            );
        }
        assert!(matches!(try_pin(&mut b, "111112", now), Attempt::LockedOut));
        // Even the right PIN no longer works.
        assert!(matches!(try_pin(&mut b, "246810", now), Attempt::LockedOut));
    }

    #[test]
    fn success_resets_the_count_and_failures_are_saved_first() {
        let now = Utc::now();
        let mut b = blob(now);
        assert!(matches!(
            try_pin(&mut b, "000001", now),
            Attempt::Wrong { left: 4 }
        ));
        let mut saved = Vec::new();
        let result = attempt(&mut b, &DEVICE, "246810", now, &cheap(), |x| {
            saved.push(read_tracked(x, &DEVICE).unwrap().failures);
            Ok(())
        })
        .unwrap();
        assert!(matches!(result, Attempt::Unlocked(k) if *k == KEY));
        assert_eq!(saved, vec![2, 0], "the try is counted before checking");
        assert_eq!(read_tracked(&b, &DEVICE).unwrap().failures, 0);
    }

    #[test]
    fn password_needed_after_three_days() {
        let now = Utc::now();
        let mut b = blob(now - TimeDelta::days(3) - TimeDelta::minutes(1));
        assert!(matches!(
            try_pin(&mut b, "246810", now),
            Attempt::PasswordDue
        ));
        // Not counted as a wrong try, and the wrap stays.
        assert_eq!(read_tracked(&b, &DEVICE).unwrap().failures, 0);

        // A password unlock restarts the window without the PIN.
        let mut t = read_tracked(&b, &DEVICE).unwrap();
        assert!(matches_vault(&t, &KEY));
        assert!(!matches_vault(&t, &[8u8; 32]));
        t.password_verified_at = now;
        write_tracked(&mut b, &DEVICE, &t).unwrap();
        assert!(matches!(
            try_pin(&mut b, "246810", now),
            Attempt::Unlocked(_)
        ));

        let mut b = blob(now - TimeDelta::days(2));
        assert!(matches!(
            try_pin(&mut b, "246810", now),
            Attempt::Unlocked(_)
        ));
        // A date in the future means the clock moved: ask for the password.
        let b = blob(now + TimeDelta::days(1));
        assert!(password_due(&read_tracked(&b, &DEVICE).unwrap(), now));
    }

    #[test]
    fn trivial_pins_are_rejected() {
        for pin in [
            "000000", "111111", "123456", "234567", "987654", "654321", "012345",
        ] {
            assert!(check_new_pin(pin).is_err(), "{pin} should be rejected");
        }
        for pin in ["12345", "1234567", "12a456", "١٢٣٤٥٦", " 24681"] {
            assert!(check_new_pin(pin).is_err(), "{pin} should be rejected");
        }
        for pin in ["246810", "135790", "112233", "908172"] {
            assert!(check_new_pin(pin).is_ok(), "{pin} should be allowed");
        }
    }

    #[test]
    fn dpapi_round_trip() {
        let protected = protect_device_secret(&DEVICE).unwrap();
        assert!(!protected.contains(&hex(&DEVICE)));
        let mut b = blob(Utc::now());
        b.device_secret = protected;
        assert_eq!(*unprotect_device_secret(&b).unwrap(), DEVICE);
        b.device_secret = hex(&[1, 2, 3, 4]);
        assert!(unprotect_device_secret(&b).is_err());
    }

    #[test]
    fn file_round_trip() {
        let dir = std::env::temp_dir().join(format!("hideos-pin-test-{}", std::process::id()));
        let file = dir.join("pin.json");
        let b = blob(Utc::now());
        write_blob_at(&file, &b).unwrap();
        assert!(read_blob_at(&file, &PATH.to_lowercase()).is_some());
        assert!(read_blob_at(&file, "D:\\other.hide").is_none());
        remove_blob_at(&file);
        assert!(read_blob_at(&file, PATH).is_none());
        let _ = fs::remove_dir_all(dir);
    }
}
