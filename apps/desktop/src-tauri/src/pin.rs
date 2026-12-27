//! Unlock with a 6-digit PIN, with the master password needed every 3 days.
//!
//! A PIN alone is only 10^6 guesses, so it never protects the vault key by
//! itself. Enrolling makes a random 32-byte device secret and stores it
//! encrypted by the OS ([`SecretProtector`]): Windows DPAPI (this user, this
//! PC), or on Android an AES key in the Keystore that never leaves the
//! phone's secure hardware. The vault key is sealed under
//! `Argon2id(device secret || PIN)`, so guessing PINs offline needs the
//! device secret first, which only this Windows account (or this phone) can
//! unprotect. A copy of `pin.json` elsewhere is useless.
//!
//! On a PC with a security chip (TPM) there is a third input,
//! `Argon2id(device secret || PIN || chip secret)`: a random secret that the
//! chip hands out only for the right PIN ([`PinHardware`]). The chip counts
//! wrong tries itself and makes the next ones wait, so even a program running
//! as this Windows user, which can unprotect the device secret, can't run
//! through the million PINs. Without a chip the PIN is as before.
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
#[cfg(windows)]
use windows::{
    Win32::{
        Foundation::{HLOCAL, LocalFree},
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    },
    core::{PCWSTR, w},
};
use zeroize::Zeroizing;

use crate::{
    AppState,
    activity::{self, Event, Kind, Method, Opened},
    blocking,
    dto::{CmdResult, CommandError},
    shared::Shared,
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
const CHIP_AUTH_CONTEXT: &[u8] = b"hideos-pin-chip-auth-v1";
/// Extra DPAPI entropy (on Android: the AES-GCM associated data), so the
/// blob can't be unprotected by a generic call, or as another feature's.
pub(crate) const DEVICE_SECRET_CONTEXT: &[u8] = b"hideos-pin-device-secret-v1";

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
    /// The device secret, as encrypted by the [`SecretProtector`] (DPAPI for
    /// the current Windows user, or the Android Keystore).
    device_secret: String,
    salt: String,
    wrap_nonce: String,
    /// The vault key, sealed under Argon2id(device secret || PIN).
    wrapped_key: String,
    state_nonce: String,
    /// [`Tracked`], sealed under a key derived from the device secret alone.
    state: String,
    /// The chip's part, when this PC has one. Dropping it from the file
    /// doesn't downgrade the PIN: the wrap needs the chip's secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hardware: Option<HardwareRef>,
}

/// Where the chip's secret is: a key in the chip's store that needs the PIN,
/// and the secret encrypted to that key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HardwareRef {
    key: String,
    sealed: String,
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

pub(crate) fn damaged() -> CommandError {
    CommandError::Invalid(
        "The PIN unlock data is damaged, so PIN unlock was turned off. Use your master password."
            .into(),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex_vec(s: &str) -> CmdResult<Vec<u8>> {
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
    chip: Option<&[u8; crypto::KEY_LEN]>,
    salt: &[u8; crypto::SALT_LEN],
    kdf: &KdfParams,
) -> CmdResult<crypto::Key> {
    let mut input = Zeroizing::new(Vec::with_capacity(
        device.len() + pin.len() + crypto::KEY_LEN,
    ));
    input.extend_from_slice(device);
    input.extend_from_slice(pin.as_bytes());
    // Last, after the fixed-length PIN, so the two layouts can't be confused.
    if let Some(chip) = chip {
        input.extend_from_slice(chip);
    }
    Ok(crypto::derive_key(&input, salt, kdf)?)
}

/// What the chip is asked to check instead of the bare PIN: a hash of the
/// device secret and the PIN. Asking the chip then needs the device secret
/// too, and the chip never sees the PIN itself.
fn chip_auth(device: &[u8; crypto::KEY_LEN], pin: &str) -> Zeroizing<String> {
    let key = crypto::key_from_material(CHIP_AUTH_CONTEXT, device);
    Zeroizing::new(hex(&crypto::mac(&key, pin.as_bytes())))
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

/// Builds a new wrap. `device_secret` (the OS-protected copy) is left for
/// the caller to fill in. `chip` is what [`PinHardware::enroll`] returned for
/// this device secret and PIN, if the PC has a chip.
#[allow(clippy::too_many_arguments)]
fn new_blob(
    device: &[u8; crypto::KEY_LEN],
    pin: &str,
    vault_key: &[u8; crypto::KEY_LEN],
    vault_path: &str,
    password_verified_at: DateTime<Utc>,
    now: DateTime<Utc>,
    kdf: &KdfParams,
    chip: Option<&(HardwareRef, ChipSecret)>,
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
        hardware: chip.map(|(stored, _)| stored.clone()),
    };
    let key = pin_key(device, pin, chip.map(|(_, secret)| &**secret), &salt, kdf)?;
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
    chip: Option<&[u8; crypto::KEY_LEN]>,
    kdf: &KdfParams,
) -> CmdResult<Option<Zeroizing<[u8; crypto::KEY_LEN]>>> {
    let salt: [u8; crypto::SALT_LEN] = unhex(&blob.salt)?;
    let nonce: [u8; crypto::NONCE_LEN] = unhex(&blob.wrap_nonce)?;
    let wrapped = unhex_vec(&blob.wrapped_key)?;
    let key = pin_key(device, pin, chip, &salt, kdf)?;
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
    Wrong {
        left: u32,
    },
    LockedOut,
    PasswordDue,
    /// The chip wouldn't check a PIN just now. Not counted as a try.
    ChipBusy,
}

/// One PIN try. The failure is counted and saved (through `persist`) before
/// the PIN is checked, so killing the app mid-check doesn't give a free try.
fn attempt(
    blob: &mut Blob,
    device: &[u8; crypto::KEY_LEN],
    pin: &str,
    now: DateTime<Utc>,
    kdf: &KdfParams,
    hardware: &dyn PinHardware,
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
    let wrong = |failures: u32| {
        if failures >= MAX_ATTEMPTS {
            Attempt::LockedOut
        } else {
            Attempt::Wrong {
                left: MAX_ATTEMPTS - failures,
            }
        }
    };
    let chip = match blob.hardware.clone() {
        None => None,
        Some(stored) => match hardware.release(&stored, &chip_auth(device, pin)) {
            Released::Secret(secret) => Some(secret),
            Released::Wrong => return Ok(wrong(tracked.failures)),
            Released::Busy => {
                // The chip didn't look at the PIN, so nothing was tried.
                tracked.failures -= 1;
                write_tracked(blob, device, &tracked)?;
                persist(blob)?;
                return Ok(Attempt::ChipBusy);
            }
            Released::Gone => return Err(damaged()),
        },
    };
    match unwrap_key(blob, device, pin, chip.as_deref(), kdf)? {
        Some(key) => {
            tracked.failures = 0;
            write_tracked(blob, device, &tracked)?;
            persist(blob)?;
            Ok(Attempt::Unlocked(key))
        }
        None => Ok(wrong(tracked.failures)),
    }
}

// --- The PC's security chip --------------------------------------------------

type ChipSecret = Zeroizing<[u8; crypto::KEY_LEN]>;

/// What the chip did with a PIN.
#[cfg_attr(not(windows), allow(dead_code))] // Only a real chip gives most answers.
pub(crate) enum Released {
    Secret(ChipSecret),
    /// The chip checked and refused: a wrong PIN, which it has now counted.
    Wrong,
    /// The chip wouldn't check (it is making guesses wait, or is unavailable).
    Busy,
    /// The key is gone from the chip, e.g. the chip was reset.
    Gone,
}

/// A security chip that keeps a secret behind the PIN and limits how fast
/// PINs can be tried, whoever is asking. `auth` is [`chip_auth`], not the PIN.
pub(crate) trait PinHardware {
    /// Makes a new secret that takes `auth` to get back. `None` when there is
    /// no usable chip: the PIN then rests on the device secret alone.
    fn enroll(&self, auth: &str) -> Option<(HardwareRef, ChipSecret)>;
    fn release(&self, stored: &HardwareRef, auth: &str) -> Released;
    /// Deletes the chip's key for a wrap that's being thrown away.
    fn forget(&self, stored: &HardwareRef);
}

/// No chip: Android (the Keystore key already lives in secure hardware).
#[cfg_attr(windows, allow(dead_code))]
pub(crate) struct NoChip;

impl PinHardware for NoChip {
    fn enroll(&self, _: &str) -> Option<(HardwareRef, ChipSecret)> {
        None
    }
    fn release(&self, _: &HardwareRef, _: &str) -> Released {
        Released::Gone
    }
    fn forget(&self, _: &HardwareRef) {}
}

#[cfg(windows)]
fn chip() -> Tpm {
    Tpm
}

#[cfg(not(windows))]
fn chip() -> NoChip {
    NoChip
}

/// The PC's TPM, through Windows' Platform Crypto Provider: an RSA key that
/// can't leave the chip and needs `auth` for every use. The chip secret is 32
/// random bytes encrypted to that key. The chip counts failed uses of any of
/// its keys (32 on a typical PC) and then allows about one more every two
/// hours, which is what stops a million PINs being tried.
#[cfg(windows)]
pub(crate) struct Tpm;

/// Keys this app made in the chip's store; nothing else is ever deleted.
#[cfg(windows)]
const TPM_KEY_PREFIX: &str = "HideOS PIN ";

#[cfg(windows)]
fn is_our_tpm_key(name: &str) -> bool {
    name.strip_prefix(TPM_KEY_PREFIX)
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

#[cfg(windows)]
impl PinHardware for Tpm {
    fn enroll(&self, auth: &str) -> Option<(HardwareRef, ChipSecret)> {
        let secret: ChipSecret = Zeroizing::new(crypto::random_array().ok()?);
        let id = crypto::random_array::<16>().ok()?;
        let key = format!("{TPM_KEY_PREFIX}{}", hex(&id));
        let sealed = tpm::create(&key, auth, &secret).ok()?;
        let stored = HardwareRef {
            key,
            sealed: hex(&sealed),
        };
        Some((stored, secret))
    }

    fn release(&self, stored: &HardwareRef, auth: &str) -> Released {
        if !is_our_tpm_key(&stored.key) {
            return Released::Gone;
        }
        let Ok(sealed) = unhex_vec(&stored.sealed) else {
            return Released::Gone;
        };
        tpm::open(&stored.key, auth, &sealed)
    }

    fn forget(&self, stored: &HardwareRef) {
        // The name comes from a file anyone running as the user can edit.
        if is_our_tpm_key(&stored.key) {
            tpm::delete(&stored.key);
        }
    }
}

#[cfg(windows)]
mod tpm {
    use windows::{
        Win32::{
            Foundation::{NTE_BAD_KEYSET, NTE_PERM, TPM_E_PCP_AUTHENTICATION_FAILED},
            Security::Cryptography::{
                BCRYPT_RSA_ALGORITHM, CERT_KEY_SPEC, MS_PLATFORM_CRYPTO_PROVIDER,
                NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_FLAGS, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
                NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_PKCS1_FLAG,
                NCRYPT_PIN_PROPERTY, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
                NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt,
                NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
                NCryptSetProperty,
            },
        },
        core::HSTRING,
    };
    use zeroize::Zeroizing;

    use super::{ChipSecret, Released};

    const KEY_BITS: u32 = 2048;

    /// Frees a provider or key handle when dropped.
    struct Owned(NCRYPT_HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle came from NCrypt and is freed exactly once.
            unsafe {
                let _ = NCryptFreeObject(self.0);
            }
        }
    }

    fn provider() -> windows::core::Result<(NCRYPT_PROV_HANDLE, Owned)> {
        let mut provider = NCRYPT_PROV_HANDLE::default();
        // SAFETY: plain FFI call writing one handle.
        unsafe { NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0)? };
        Ok((provider, Owned(NCRYPT_HANDLE(provider.0))))
    }

    /// The provider takes the PIN as a NUL-terminated UTF-16 string.
    fn wide(auth: &str) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            auth.encode_utf16()
                .chain(Some(0))
                .flat_map(u16::to_le_bytes)
                .collect(),
        )
    }

    /// Makes the key `name`, usable only with `auth`, and returns `secret`
    /// encrypted to it. Never shows Windows UI.
    pub(super) fn create(
        name: &str,
        auth: &str,
        secret: &[u8; 32],
    ) -> windows::core::Result<Vec<u8>> {
        let (provider, _provider) = provider()?;
        let mut key = NCRYPT_KEY_HANDLE::default();
        // SAFETY: FFI calls on handles that are live for the whole block;
        // every buffer passed in outlives its call.
        unsafe {
            NCryptCreatePersistedKey(
                provider,
                &mut key,
                BCRYPT_RSA_ALGORITHM,
                &HSTRING::from(name),
                CERT_KEY_SPEC(0),
                NCRYPT_FLAGS(0),
            )?;
            let handle = NCRYPT_HANDLE(key.0);
            let sealed = (|| {
                NCryptSetProperty(
                    handle,
                    NCRYPT_LENGTH_PROPERTY,
                    &KEY_BITS.to_le_bytes(),
                    NCRYPT_FLAGS(0),
                )?;
                NCryptSetProperty(
                    handle,
                    NCRYPT_KEY_USAGE_PROPERTY,
                    &NCRYPT_ALLOW_DECRYPT_FLAG.to_le_bytes(),
                    NCRYPT_FLAGS(0),
                )?;
                NCryptSetProperty(handle, NCRYPT_PIN_PROPERTY, &wide(auth), NCRYPT_SILENT_FLAG)?;
                NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG)?;
                let mut sealed = vec![0u8; (KEY_BITS / 8) as usize];
                let mut len = 0u32;
                NCryptEncrypt(
                    key,
                    Some(secret),
                    None,
                    Some(&mut sealed),
                    &mut len,
                    NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
                )?;
                sealed.truncate(len as usize);
                windows::core::Result::Ok(sealed)
            })();
            match sealed {
                Ok(sealed) => {
                    let _ = NCryptFreeObject(handle);
                    Ok(sealed)
                }
                Err(e) => {
                    // Don't leave a half-made key in the chip's store.
                    // Deleting frees the handle; free it ourselves if that fails.
                    if NCryptDeleteKey(key, 0).is_err() {
                        let _ = NCryptFreeObject(handle);
                    }
                    Err(e)
                }
            }
        }
    }

    /// Asks the chip to decrypt `sealed` with the key `name`, giving `auth`.
    pub(super) fn open(name: &str, auth: &str, sealed: &[u8]) -> Released {
        let Ok((provider, _provider)) = provider() else {
            return Released::Busy;
        };
        let mut key = NCRYPT_KEY_HANDLE::default();
        // SAFETY: as in `create`.
        unsafe {
            if let Err(e) = NCryptOpenKey(
                provider,
                &mut key,
                &HSTRING::from(name),
                CERT_KEY_SPEC(0),
                NCRYPT_SILENT_FLAG,
            ) {
                return if e.code() == NTE_BAD_KEYSET {
                    Released::Gone
                } else {
                    Released::Busy
                };
            }
            let _key = Owned(NCRYPT_HANDLE(key.0));
            if NCryptSetProperty(
                NCRYPT_HANDLE(key.0),
                NCRYPT_PIN_PROPERTY,
                &wide(auth),
                NCRYPT_SILENT_FLAG,
            )
            .is_err()
            {
                return Released::Busy;
            }
            let mut plain = Zeroizing::new(vec![0u8; (KEY_BITS / 8) as usize]);
            let mut len = 0u32;
            let result = NCryptDecrypt(
                key,
                Some(sealed),
                None,
                Some(&mut plain),
                &mut len,
                NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            );
            match result {
                Ok(()) => {
                    let mut secret: ChipSecret = Zeroizing::new([0u8; 32]);
                    if len as usize != secret.len() {
                        return Released::Gone;
                    }
                    secret.copy_from_slice(&plain[..len as usize]);
                    Released::Secret(secret)
                }
                // What the provider answers for a wrong PIN (seen on a
                // TPM 2.0: "access denied", and the chip's counter goes up).
                Err(e) if e.code() == NTE_PERM || e.code() == TPM_E_PCP_AUTHENTICATION_FAILED => {
                    Released::Wrong
                }
                // Anything else, including the chip refusing to check while it
                // makes guesses wait.
                Err(_) => Released::Busy,
            }
        }
    }

    pub(super) fn delete(name: &str) {
        let Ok((provider, _provider)) = provider() else {
            return;
        };
        let mut key = NCRYPT_KEY_HANDLE::default();
        // SAFETY: as in `create`. Deleting frees the handle.
        unsafe {
            if NCryptOpenKey(
                provider,
                &mut key,
                &HSTRING::from(name),
                CERT_KEY_SPEC(0),
                NCRYPT_SILENT_FLAG,
            )
            .is_ok()
                && NCryptDeleteKey(key, 0).is_err()
            {
                let _ = NCryptFreeObject(NCRYPT_HANDLE(key.0));
            }
        }
    }
}

// --- Keeping the device secret at rest -------------------------------------

/// How the OS protects the device secret: the only platform-specific part of
/// PIN unlock. `protect` returns what goes into `pin.json`.
pub(crate) trait SecretProtector {
    fn protect(&self, secret: &[u8; crypto::KEY_LEN]) -> CmdResult<String>;
    /// Fails on another PC, Windows account or phone.
    fn unprotect(&self, stored: &str) -> CmdResult<Zeroizing<Vec<u8>>>;
}

fn protect_device_secret(
    protector: &impl SecretProtector,
    device: &[u8; crypto::KEY_LEN],
) -> CmdResult<String> {
    protector.protect(device)
}

fn unprotect_device_secret(
    protector: &impl SecretProtector,
    blob: &Blob,
) -> CmdResult<DeviceSecret> {
    let plain = protector
        .unprotect(&blob.device_secret)
        .map_err(|_| damaged())?;
    let mut out = Zeroizing::new([0u8; crypto::KEY_LEN]);
    if plain.len() != out.len() {
        return Err(damaged());
    }
    out.copy_from_slice(&plain);
    Ok(out)
}

/// Windows DPAPI, this user on this PC. Stored as hex.
#[cfg(windows)]
pub(crate) struct Dpapi;

#[cfg(windows)]
impl SecretProtector for Dpapi {
    fn protect(&self, secret: &[u8; crypto::KEY_LEN]) -> CmdResult<String> {
        let protected = dpapi_with(secret, true, DEVICE_SECRET_CONTEXT, w!("HideOS PIN unlock"))?;
        Ok(hex(&protected))
    }

    fn unprotect(&self, stored: &str) -> CmdResult<Zeroizing<Vec<u8>>> {
        dpapi_with(
            &unhex_vec(stored)?,
            false,
            DEVICE_SECRET_CONTEXT,
            w!("HideOS PIN unlock"),
        )
    }
}

/// An AES-256-GCM key in the Android Keystore, without user authentication
/// (the PIN is the user's part). Stored as `hex(iv).hex(ciphertext)`.
#[cfg(target_os = "android")]
pub(crate) struct AndroidKeystore<'a>(
    pub(crate) &'a tauri_plugin_hideos_keystore::Keystore<tauri::Wry>,
);

#[cfg(target_os = "android")]
impl SecretProtector for AndroidKeystore<'_> {
    fn protect(&self, secret: &[u8; crypto::KEY_LEN]) -> CmdResult<String> {
        let sealed = self
            .0
            .wrap(
                tauri_plugin_hideos_keystore::Purpose::Pin,
                DEVICE_SECRET_CONTEXT,
                secret,
            )
            .map_err(|e| CommandError::Failed(format!("Android Keystore: {e}")))?;
        Ok(format!("{}.{}", hex(&sealed.iv), hex(&sealed.ciphertext)))
    }

    fn unprotect(&self, stored: &str) -> CmdResult<Zeroizing<Vec<u8>>> {
        let (iv, ciphertext) = stored.split_once('.').ok_or_else(damaged)?;
        let sealed = tauri_plugin_hideos_keystore::Sealed {
            iv: unhex_vec(iv)?,
            ciphertext: unhex_vec(ciphertext)?,
        };
        self.0
            .unwrap(
                tauri_plugin_hideos_keystore::Purpose::Pin,
                DEVICE_SECRET_CONTEXT,
                &sealed,
            )
            .map_err(|_| damaged())
    }
}

#[cfg(windows)]
fn protector(_app: &AppHandle) -> Dpapi {
    Dpapi
}

#[cfg(target_os = "android")]
fn protector(app: &AppHandle) -> AndroidKeystore<'_> {
    use tauri_plugin_hideos_keystore::KeystoreExt;
    AndroidKeystore(app.keystore())
}

/// Linux, macOS and iOS have no protector wired up: a bare 6-digit PIN can't
/// keep the vault key safe without an OS-held device secret, so PIN unlock is
/// reported as available nowhere and enabling it fails with a clear message.
#[cfg(not(any(windows, target_os = "android")))]
pub(crate) struct NoProtector;

#[cfg(not(any(windows, target_os = "android")))]
impl SecretProtector for NoProtector {
    fn protect(&self, _secret: &[u8; crypto::KEY_LEN]) -> CmdResult<String> {
        Err(pin_unsupported())
    }

    fn unprotect(&self, _stored: &str) -> CmdResult<Zeroizing<Vec<u8>>> {
        Err(pin_unsupported())
    }
}

#[cfg(not(any(windows, target_os = "android")))]
fn protector(_app: &AppHandle) -> NoProtector {
    NoProtector
}

#[cfg(not(any(windows, target_os = "android")))]
fn pin_unsupported() -> CommandError {
    CommandError::Invalid("PIN unlock is only available on Windows and Android.".into())
}

/// Windows DPAPI for this user on this PC. `entropy` ties a blob to its use,
/// so one feature's blob can't be unprotected as another's.
#[cfg(windows)]
pub(crate) fn dpapi_with(
    data: &[u8],
    protect: bool,
    entropy: &[u8],
    description: PCWSTR,
) -> CmdResult<Zeroizing<Vec<u8>>> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(data.len()).map_err(|_| damaged())?,
        pbData: data.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| damaged())?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input blobs point at live slices that DPAPI only reads; on
    // success `out` is a LocalAlloc'd buffer that we copy, wipe and free.
    let result = unsafe {
        if protect {
            CryptProtectData(
                &input,
                description,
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

/// When the master password last opened this vault, as far as this device
/// knows: the PIN's record of it, or a password unlock since the app started.
pub(crate) fn password_last_used(
    app: &AppHandle,
    vault_key: &[u8; crypto::KEY_LEN],
) -> Option<DateTime<Utc>> {
    let state = app.state::<AppState>();
    let _busy = state.pin.busy();
    let from_pin = read_blob_at(&blob_file(&state), &vault_path(&state)).and_then(|blob| {
        let device = unprotect_device_secret(&protector(app), &blob).ok()?;
        let tracked = read_tracked(&blob, &device).ok()?;
        matches_vault(&tracked, vault_key).then_some(tracked.password_verified_at)
    });
    from_pin.max(*state.pin.password_at())
}

/// The date a new Windows Hello or fingerprint wrap counts from: the last
/// master-password unlock, not the moment it's turned on. Otherwise turning
/// it off and on again while unlocked that way would put the password off for
/// good. `None` when that leaves no time on the clock (or the clock was moved
/// back): the master password has to come first.
pub(crate) fn quick_unlock_start(
    password_last_used: Option<DateTime<Utc>>,
    valid_for: TimeDelta,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    password_last_used.filter(|at| *at <= now + CLOCK_SLACK && *at + valid_for > now)
}

fn blob_file(shared: &Shared) -> PathBuf {
    shared.data_dir.join("pin.json")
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
    // The chip's key goes with the wrap it belonged to.
    let stored = fs::read_to_string(file)
        .ok()
        .and_then(|text| serde_json::from_str::<Blob>(&text).ok())
        .and_then(|blob| blob.hardware);
    if let Some(stored) = stored {
        chip().forget(&stored);
    }
    let _ = fs::remove_file(file);
}

fn vault_path(shared: &Shared) -> String {
    shared.path.display().to_string()
}

/// Call after every successful master-password unlock (and create / change).
/// Restarts the 3-day window and clears the wrong-PIN count, without the PIN.
/// A wrap made for a different vault key is removed.
pub fn password_verified(app: &AppHandle, vault_key: &[u8; crypto::KEY_LEN]) {
    password_verified_with(&app.state::<AppState>(), &protector(app), vault_key);
    // The USB key's 14 days restart with the password too.
    #[cfg(desktop)]
    crate::usbkey::password_verified(app, vault_key);
}

/// [`password_verified`] for callers without a Tauri handle (Android autofill).
pub(crate) fn password_verified_with(
    shared: &Shared,
    protector: &impl SecretProtector,
    vault_key: &[u8; crypto::KEY_LEN],
) {
    let now = Utc::now();
    *shared.pin.password_at() = Some(now);
    let _busy = shared.pin.busy();
    let file = blob_file(shared);
    let Some(mut blob) = read_blob_at(&file, &vault_path(shared)) else {
        return;
    };
    let refreshed = (|| -> CmdResult<()> {
        let device = unprotect_device_secret(protector, &blob)?;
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
    pub(crate) enrolled: bool,
    password_due_at: Option<DateTime<Utc>>,
    pub(crate) password_due: bool,
    pub(crate) attempts_left: u32,
    /// The PIN is also held by this PC's security chip.
    hardware: bool,
}

#[tauri::command]
pub async fn pin_status(app: AppHandle) -> CmdResult<PinStatus> {
    blocking(move || Ok(status_with(&app.state::<AppState>(), &protector(&app)))).await
}

/// Whether PIN unlock is set up, and how many tries are left.
pub(crate) fn status_with(shared: &Shared, protector: &impl SecretProtector) -> PinStatus {
    let _busy = shared.pin.busy();
    let file = blob_file(shared);
    let none = PinStatus {
        enrolled: false,
        password_due_at: None,
        password_due: false,
        attempts_left: 0,
        hardware: false,
    };
    let Some(blob) = read_blob_at(&file, &vault_path(shared)) else {
        return none;
    };
    let tracked = unprotect_device_secret(protector, &blob).and_then(|d| read_tracked(&blob, &d));
    match tracked {
        Ok(t) if t.failures < MAX_ATTEMPTS => PinStatus {
            enrolled: true,
            password_due_at: Some(due_at(&t)),
            password_due: password_due(&t, Utc::now()),
            attempts_left: MAX_ATTEMPTS - t.failures,
            hardware: blob.hardware.is_some(),
        },
        _ => {
            remove_blob_at(&file);
            none
        }
    }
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
        let file = blob_file(&state);
        let path = vault_path(&state);
        // Changing the PIN keeps the password date; it mustn't extend it.
        let previous = read_blob_at(&file, &path).and_then(|blob| {
            let device = unprotect_device_secret(&protector(&app), &blob).ok()?;
            let tracked = read_tracked(&blob, &device).ok()?;
            matches_vault(&tracked, &vault_key).then_some(tracked.password_verified_at)
        });
        // Unlocked some other way (Windows Hello, fingerprint) with no earlier date:
        // the PIN starts working after the next password unlock.
        let verified_at = previous
            .max(*state.pin.password_at())
            .unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
        let replaced = read_blob_at(&file, &path).and_then(|blob| blob.hardware);
        let device: DeviceSecret = Zeroizing::new(crypto::random_array()?);
        let hardware = chip();
        let enrolled = hardware.enroll(&chip_auth(&device, &pin));
        let written = new_blob(
            &device,
            &pin,
            &vault_key,
            &path,
            verified_at,
            Utc::now(),
            &pin_kdf(),
            enrolled.as_ref(),
        )
        .and_then(|mut blob| {
            blob.device_secret = protect_device_secret(&protector(&app), &device)?;
            write_blob_at(&file, &blob)
        });
        if let Err(e) = written {
            // The old PIN is still in place; drop the key just made for the new one.
            if let Some((stored, _)) = &enrolled {
                hardware.forget(stored);
            }
            return Err(e);
        }
        if let Some(stored) = &replaced {
            hardware.forget(stored);
        }
        // Only one quick-unlock method at a time.
        #[cfg(desktop)]
        crate::hello::turn_off(&app);
        #[cfg(desktop)]
        crate::usbkey::turn_off(&app);
        #[cfg(mobile)]
        crate::fingerprint::turn_off(&app);
        activity::record(&app, Event::new(Kind::PinOn));
        Ok(())
    })
    .await
}

/// Removes the PIN wrap, e.g. when Windows Hello or the fingerprint is turned on.
pub(crate) fn turn_off(app: &AppHandle) {
    let state = app.state::<AppState>();
    let _busy = state.pin.busy();
    remove_blob_at(&blob_file(&state));
}

#[tauri::command]
pub async fn pin_disable(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        turn_off(&app);
        activity::record(&app, Event::new(Kind::PinOff));
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn pin_unlock(app: AppHandle, pin: String) -> CmdResult<()> {
    let pin = Zeroizing::new(pin);
    blocking(move || {
        let vault = unlock_with(&app.state::<AppState>(), &protector(&app), &pin)?;
        crate::set_unlocked(&app, vault, Opened::Unlocked(Method::Pin));
        Ok(())
    })
    .await
}

/// Opens the vault with the PIN, counting wrong tries. The caller makes it
/// the open vault.
pub(crate) fn unlock_with(
    shared: &Shared,
    protector: &impl SecretProtector,
    pin: &str,
) -> CmdResult<Vault> {
    check_pin_format(pin).map_err(|_| CommandError::Invalid("Enter your 6-digit PIN.".into()))?;
    let _busy = shared.pin.busy();
    let file = blob_file(shared);
    let mut blob = read_blob_at(&file, &vault_path(shared))
        .ok_or_else(|| CommandError::Invalid("PIN unlock isn't set up.".into()))?;
    let hardware = chip();
    let device = unprotect_device_secret(protector, &blob);
    let outcome = match &device {
        Ok(device) => attempt(
            &mut blob,
            device,
            pin,
            Utc::now(),
            &pin_kdf(),
            &hardware,
            |b| write_blob_at(&file, b),
        ),
        Err(_) => Err(damaged()),
    };
    let key = match outcome {
        Ok(Attempt::Unlocked(key)) => key,
        Ok(Attempt::Wrong { left }) => {
            shared.activity.record(Event::new(Kind::WrongPin));
            return Err(CommandError::Invalid(if left == 1 {
                "Wrong PIN. 1 try left before your master password is required.".into()
            } else {
                format!("Wrong PIN. {left} tries left.")
            }));
        }
        Ok(Attempt::LockedOut) => {
            remove_blob_at(&file);
            shared.activity.record(Event::new(Kind::WrongPin));
            shared.activity.record(Event::new(Kind::PinOff));
            return Err(CommandError::Invalid(format!(
                "{MAX_ATTEMPTS} wrong PINs in a row, so PIN unlock was turned off. Use your master password, then set a new PIN in Settings."
            )));
        }
        Ok(Attempt::PasswordDue) => {
            return Err(CommandError::Invalid(
                "It's been 3 days. Enter your master password to keep using your PIN.".into(),
            ));
        }
        Ok(Attempt::ChipBusy) => {
            return Err(CommandError::Invalid(
                "This PC's security chip isn't checking PINs right now. That happens after too many wrong PINs, in HideOS or in Windows. Use your master password.".into(),
            ));
        }
        Err(e) => {
            remove_blob_at(&file);
            return Err(e);
        }
    };
    match Vault::open_with_key(&shared.path, &key) {
        Ok(v) => {
            if blob.hardware.is_none()
                && let Ok(device) = &device
            {
                move_to_chip(&file, &blob, device, protector, pin, &key, &hardware);
            }
            Ok(v)
        }
        Err(hide_core::Error::WrongPassword) => {
            // The vault file was replaced; this wrap can never work again.
            remove_blob_at(&file);
            Err(CommandError::Invalid(
                "This vault no longer matches your PIN. Use your master password.".into(),
            ))
        }
        Err(e) => Err(e.into()),
    }
}

/// A PIN set before the chip was used (or while it wasn't available) moves
/// onto it at the next unlock, the one moment the PIN is at hand. Best
/// effort: on any failure the wrap stays as it was.
fn move_to_chip(
    file: &Path,
    blob: &Blob,
    device: &[u8; crypto::KEY_LEN],
    protector: &impl SecretProtector,
    pin: &str,
    vault_key: &[u8; crypto::KEY_LEN],
    hardware: &dyn PinHardware,
) {
    let Ok(tracked) = read_tracked(blob, device) else {
        return;
    };
    let Ok(fresh) = crypto::random_array() else {
        return;
    };
    let fresh: DeviceSecret = Zeroizing::new(fresh);
    let Some(enrolled) = hardware.enroll(&chip_auth(&fresh, pin)) else {
        return;
    };
    let written = new_blob(
        &fresh,
        pin,
        vault_key,
        &blob.vault_path,
        tracked.password_verified_at,
        Utc::now(),
        &pin_kdf(),
        Some(&enrolled),
    )
    .and_then(|mut next| {
        next.device_secret = protect_device_secret(protector, &fresh)?;
        write_blob_at(file, &next)
    });
    if written.is_err() {
        hardware.forget(&enrolled.0);
    }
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

    #[test]
    fn quick_unlock_counts_from_the_last_password_unlock() {
        let now = Utc::now();
        let two_weeks = TimeDelta::days(14);
        let start = |at| quick_unlock_start(at, two_weeks, now);
        let recent = now - TimeDelta::days(13);
        assert_eq!(start(Some(recent)), Some(recent), "keeps the old date");
        assert_eq!(start(Some(now)), Some(now));
        // Never used the password on this device, or too long ago.
        assert_eq!(start(None), None);
        assert_eq!(start(Some(now - two_weeks)), None);
        assert_eq!(start(Some(DateTime::<Utc>::UNIX_EPOCH)), None);
        // A date in the future: the clock was moved back.
        assert_eq!(start(Some(now + TimeDelta::hours(1))), None);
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
            None,
        )
        .unwrap()
    }

    fn try_pin(b: &mut Blob, pin: &str, now: DateTime<Utc>) -> Attempt {
        attempt(b, &DEVICE, pin, now, &cheap(), &NoChip, |_| Ok(())).unwrap()
    }

    /// A chip in memory: keys by name, each with its auth and secret, and a
    /// count of refused tries after which it stops checking.
    #[derive(Default)]
    struct FakeChip {
        keys: std::cell::RefCell<std::collections::HashMap<String, (String, [u8; 32])>>,
        refused: std::cell::Cell<u32>,
        asked: std::cell::Cell<u32>,
        limit: u32,
    }

    impl FakeChip {
        fn with_limit(limit: u32) -> Self {
            Self {
                limit,
                ..Self::default()
            }
        }
    }

    impl PinHardware for FakeChip {
        fn enroll(&self, auth: &str) -> Option<(HardwareRef, ChipSecret)> {
            let secret = crypto::random_array::<32>().unwrap();
            let key = format!("fake {}", self.keys.borrow().len());
            self.keys
                .borrow_mut()
                .insert(key.clone(), (auth.to_owned(), secret));
            let stored = HardwareRef {
                key,
                sealed: "00".into(),
            };
            Some((stored, Zeroizing::new(secret)))
        }

        fn release(&self, stored: &HardwareRef, auth: &str) -> Released {
            self.asked.set(self.asked.get() + 1);
            let keys = self.keys.borrow();
            let Some((expected, secret)) = keys.get(&stored.key) else {
                return Released::Gone;
            };
            if self.refused.get() >= self.limit {
                return Released::Busy;
            }
            if auth != expected {
                self.refused.set(self.refused.get() + 1);
                return Released::Wrong;
            }
            Released::Secret(Zeroizing::new(*secret))
        }

        fn forget(&self, stored: &HardwareRef) {
            self.keys.borrow_mut().remove(&stored.key);
        }
    }

    fn chip_blob(chip: &FakeChip, now: DateTime<Utc>) -> Blob {
        let enrolled = chip.enroll(&chip_auth(&DEVICE, "246810"));
        new_blob(
            &DEVICE,
            "246810",
            &KEY,
            PATH,
            now,
            now,
            &cheap(),
            enrolled.as_ref(),
        )
        .unwrap()
    }

    #[test]
    fn with_a_chip_the_pin_needs_the_chips_secret() {
        let now = Utc::now();
        let chip = FakeChip::with_limit(32);
        let mut b = chip_blob(&chip, now);
        assert!(b.hardware.is_some());

        // The device secret and the right PIN aren't enough any more: this is
        // what a program that can unprotect the device secret would try.
        assert!(
            unwrap_key(&b, &DEVICE, "246810", None, &cheap())
                .unwrap()
                .is_none()
        );
        // Nor is taking the chip's part out of the file.
        let mut stripped = reparse(&b);
        stripped.hardware = None;
        assert!(matches!(
            attempt(
                &mut stripped,
                &DEVICE,
                "246810",
                now,
                &cheap(),
                &chip,
                |_| Ok(())
            )
            .unwrap(),
            Attempt::Wrong { left: 4 }
        ));

        // A wrong PIN is refused by the chip, and counted here too.
        let r = attempt(&mut b, &DEVICE, "246811", now, &cheap(), &chip, |_| Ok(())).unwrap();
        assert!(matches!(r, Attempt::Wrong { left: 4 }));
        assert_eq!(chip.refused.get(), 1);
        let r = attempt(&mut b, &DEVICE, "246810", now, &cheap(), &chip, |_| Ok(())).unwrap();
        assert!(matches!(r, Attempt::Unlocked(k) if *k == KEY));
        assert_eq!(read_tracked(&b, &DEVICE).unwrap().failures, 0);

        // The chip is never told the PIN itself.
        let auth = chip_auth(&DEVICE, "246810");
        assert_eq!(auth.len(), 64);
        assert!(!auth.contains("246810"));
        assert_ne!(*auth, *chip_auth(&[1u8; 32], "246810"));
        let json = serde_json::to_string(&b).unwrap();
        assert!(!json.contains(&*auth));
    }

    #[test]
    fn a_chip_that_wont_check_costs_no_tries() {
        let now = Utc::now();
        // Refuses to check after one wrong PIN.
        let chip = FakeChip::with_limit(1);
        let mut b = chip_blob(&chip, now);
        let mut try_pin =
            |pin: &str| attempt(&mut b, &DEVICE, pin, now, &cheap(), &chip, |_| Ok(())).unwrap();
        assert!(matches!(try_pin("111112"), Attempt::Wrong { left: 4 }));
        for _ in 0..10 {
            assert!(matches!(try_pin("111113"), Attempt::ChipBusy));
            assert!(matches!(try_pin("246810"), Attempt::ChipBusy));
        }
        assert_eq!(read_tracked(&b, &DEVICE).unwrap().failures, 1);
    }

    #[test]
    fn a_reset_chip_ends_pin_unlock() {
        let now = Utc::now();
        let chip = FakeChip::with_limit(32);
        let mut b = chip_blob(&chip, now);
        chip.forget(b.hardware.as_ref().unwrap());
        assert!(attempt(&mut b, &DEVICE, "246810", now, &cheap(), &chip, |_| Ok(())).is_err());
    }

    #[test]
    fn our_own_limit_still_applies_with_a_chip() {
        let now = Utc::now();
        let chip = FakeChip::with_limit(32);
        let mut b = chip_blob(&chip, now);
        let mut try_pin =
            |pin: &str| attempt(&mut b, &DEVICE, pin, now, &cheap(), &chip, |_| Ok(())).unwrap();
        for _ in 1..MAX_ATTEMPTS {
            assert!(matches!(try_pin("111112"), Attempt::Wrong { .. }));
        }
        assert!(matches!(try_pin("111112"), Attempt::LockedOut));
        let asked = chip.asked.get();
        // Locked out here: the chip isn't even asked again.
        assert!(matches!(try_pin("246810"), Attempt::LockedOut));
        assert_eq!(chip.asked.get(), asked);
    }

    /// The real chip. Makes a key, uses it, tries ONE wrong PIN (the chip
    /// counts it and forgives it after a couple of hours) and deletes the key.
    /// Run by hand: `cargo test -p hideos-desktop real_tpm -- --ignored`.
    #[cfg(windows)]
    #[test]
    #[ignore = "uses this PC's TPM and costs one failed try on its counter"]
    fn real_tpm_round_trip() {
        let auth = chip_auth(&DEVICE, "246810");
        let Some((stored, secret)) = Tpm.enroll(&auth) else {
            eprintln!("no usable TPM here");
            return;
        };
        assert!(is_our_tpm_key(&stored.key));
        assert!(matches!(Tpm.release(&stored, &auth), Released::Secret(s) if *s == *secret));
        let wrong = chip_auth(&DEVICE, "246811");
        assert!(matches!(Tpm.release(&stored, &wrong), Released::Wrong));
        assert!(matches!(Tpm.release(&stored, &auth), Released::Secret(_)));
        // A name that isn't ours is never opened or deleted.
        let foreign = HardwareRef {
            key: "Some other key".into(),
            sealed: stored.sealed.clone(),
        };
        assert!(matches!(Tpm.release(&foreign, &auth), Released::Gone));
        Tpm.forget(&stored);
        assert!(matches!(Tpm.release(&stored, &auth), Released::Gone));
    }

    fn reparse(b: &Blob) -> Blob {
        serde_json::from_str(&serde_json::to_string(b).unwrap()).unwrap()
    }

    #[test]
    fn round_trip_and_wrong_pin() {
        let b = blob(Utc::now());
        let key = unwrap_key(&b, &DEVICE, "246810", None, &cheap())
            .unwrap()
            .unwrap();
        assert_eq!(*key, KEY);
        assert!(
            unwrap_key(&b, &DEVICE, "246811", None, &cheap())
                .unwrap()
                .is_none()
        );
        // The right PIN is useless without the device secret.
        assert!(
            unwrap_key(&b, &[1u8; 32], "246810", None, &cheap())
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
            unwrap_key(&moved, &DEVICE, "246810", None, &cheap())
                .unwrap()
                .is_none()
        );
        assert!(read_tracked(&moved, &DEVICE).is_err());

        let mut redated = reparse(&b);
        redated.created += TimeDelta::days(1);
        assert!(
            unwrap_key(&redated, &DEVICE, "246810", None, &cheap())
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
        let result = attempt(&mut b, &DEVICE, "246810", now, &cheap(), &NoChip, |x| {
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

    /// Stands in for DPAPI or the Keystore: a sealed box under a per-device key.
    struct FakeProtector([u8; 32]);

    impl SecretProtector for FakeProtector {
        fn protect(&self, secret: &[u8; crypto::KEY_LEN]) -> CmdResult<String> {
            let key = crypto::key_from_material(b"fake-protector", &self.0);
            let nonce = crypto::random_array::<{ crypto::NONCE_LEN }>()?;
            let sealed = crypto::seal(&key, &nonce, DEVICE_SECRET_CONTEXT, secret)?;
            Ok(format!("{}.{}", hex(&nonce), hex(&sealed)))
        }

        fn unprotect(&self, stored: &str) -> CmdResult<Zeroizing<Vec<u8>>> {
            let (nonce, sealed) = stored.split_once('.').ok_or_else(damaged)?;
            let key = crypto::key_from_material(b"fake-protector", &self.0);
            let nonce: [u8; crypto::NONCE_LEN] = unhex(nonce)?;
            crypto::open(&key, &nonce, DEVICE_SECRET_CONTEXT, &unhex_vec(sealed)?)
                .map(|p| Zeroizing::new(p.to_vec()))
                .ok_or_else(damaged)
        }
    }

    /// Something that can't unprotect anything, e.g. another device.
    struct Elsewhere;

    impl SecretProtector for Elsewhere {
        fn protect(&self, _: &[u8; crypto::KEY_LEN]) -> CmdResult<String> {
            Err(damaged())
        }
        fn unprotect(&self, _: &str) -> CmdResult<Zeroizing<Vec<u8>>> {
            Err(damaged())
        }
    }

    fn check_protector(p: &impl SecretProtector, other: &impl SecretProtector) {
        let protected = protect_device_secret(p, &DEVICE).unwrap();
        assert!(!protected.contains(&hex(&DEVICE)));
        let mut b = blob(Utc::now());
        b.device_secret = protected;
        assert_eq!(*unprotect_device_secret(p, &reparse(&b)).unwrap(), DEVICE);
        assert!(unprotect_device_secret(other, &b).is_err());
        b.device_secret = hex(&[1, 2, 3, 4]);
        assert!(unprotect_device_secret(p, &b).is_err());
    }

    #[test]
    fn protector_round_trip() {
        check_protector(&FakeProtector([1; 32]), &FakeProtector([2; 32]));
        check_protector(&FakeProtector([1; 32]), &Elsewhere);
    }

    /// Enrol on one "phone", unlock there; a copy of the file elsewhere is useless.
    #[test]
    fn pin_unlock_through_a_protector() {
        let phone = FakeProtector([3; 32]);
        let now = Utc::now();
        let mut b = blob(now);
        b.device_secret = protect_device_secret(&phone, &DEVICE).unwrap();
        let mut b = reparse(&b);
        let device = unprotect_device_secret(&phone, &b).unwrap();
        let r = attempt(
            &mut b,
            &device,
            "246810",
            now,
            &cheap(),
            &NoChip,
            |_| Ok(()),
        )
        .unwrap();
        assert!(matches!(r, Attempt::Unlocked(k) if *k == KEY));
        assert!(unprotect_device_secret(&FakeProtector([4; 32]), &b).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_round_trip() {
        check_protector(&Dpapi, &Elsewhere);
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
