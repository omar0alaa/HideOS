//! Fingerprint unlock on Android: the phone's Windows Hello (`hello.rs`).
//!
//! Enrolling has the Keystore make a new AES-256-GCM key that needs a strong
//! biometric for every use and is invalidated when a fingerprint is added
//! (`plugins/keystore`). After the fingerprint prompt, that key encrypts the
//! vault key; only the IV and ciphertext are stored, in `fingerprint.json` in
//! the app's private data folder, never the vault key. Unlocking shows the
//! prompt again to decrypt it.
//!
//! As with Windows Hello, the wrap expires 14 days after it was made, then the
//! master password is needed once to turn it on again. The vault path and
//! both dates are the GCM associated data, so editing the file (to extend the
//! expiry, or point it at another vault) breaks decryption. A new fingerprint
//! invalidates the key for good: the user is told and falls back to the
//! master password.
//!
//! The wrap logic is shared with the tests through [`BiometricCipher`], so it
//! runs (and is tested) on every platform; only the commands are mobile-only.

#![cfg_attr(desktop, allow(dead_code))]

use std::{fs, path::PathBuf};

use chrono::{DateTime, TimeDelta, Utc};
use hide_core::{Vault, crypto};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    dto::{CmdResult, CommandError},
    shared::Shared,
};

const VERSION: u32 = 1;
const VALID_FOR: TimeDelta = TimeDelta::days(14);
/// AES-GCM IVs are 12 bytes; the tag adds 16 to the 32-byte key.
const IV_LEN: usize = 12;
const WRAPPED_LEN: usize = crypto::KEY_LEN + 16;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Blob {
    version: u32,
    vault_path: String,
    created: DateTime<Utc>,
    expires: DateTime<Utc>,
    /// Chosen by the Keystore.
    iv: String,
    /// The vault key, AES-GCM encrypted by the fingerprint key.
    wrapped_key: String,
}

impl Blob {
    /// Binds the path and dates into the ciphertext.
    fn aad(&self) -> Vec<u8> {
        aad(self.version, &self.vault_path, self.created, self.expires)
    }

    fn matches(&self, vault_path: &str) -> bool {
        self.version == VERSION && self.vault_path == vault_path
    }

    fn expired(&self, now: DateTime<Utc>) -> bool {
        // A creation date in the future means the clock was moved back.
        self.expires <= now || self.created > now + TimeDelta::minutes(5)
    }
}

fn aad(version: u32, vault_path: &str, created: DateTime<Utc>, expires: DateTime<Utc>) -> Vec<u8> {
    format!(
        "hideos-fingerprint|{version}|{vault_path}|{}|{}",
        created.to_rfc3339(),
        expires.to_rfc3339()
    )
    .into_bytes()
}

/// Why the Keystore side failed, in the terms the UI needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BioError {
    /// The user closed the prompt.
    Cancelled,
    /// A fingerprint was added (or all removed): the key is gone for good.
    Invalidated,
    /// The key doesn't exist (app data restored elsewhere, key deleted).
    Missing,
    /// Too many tries; the sensor is locked for a while (or until the device PIN).
    Lockout,
    /// No fingerprint hardware, or none enrolled.
    Unavailable(String),
    /// The ciphertext doesn't decrypt: edited or damaged.
    Tampered,
    Failed(String),
}

/// The Keystore half: AES-GCM under the fingerprint key, each call behind the prompt.
pub(crate) trait BiometricCipher {
    /// Makes a new key, then encrypts. Returns (iv, ciphertext).
    fn encrypt(&self, aad: &[u8], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), BioError>;
    fn decrypt(
        &self,
        aad: &[u8],
        iv: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, BioError>;
}

fn bio_error(e: BioError) -> CommandError {
    CommandError::Invalid(match e {
        BioError::Cancelled => "Fingerprint unlock was cancelled.".into(),
        BioError::Invalidated => INVALIDATED.into(),
        BioError::Missing => {
            "The fingerprint key is missing, so fingerprint unlock was turned off. Use your master password.".into()
        }
        BioError::Lockout => {
            "Too many tries. Wait a moment, or use your master password.".into()
        }
        BioError::Unavailable(m) => format!("Fingerprint unlock isn't available: {m}"),
        BioError::Tampered => DAMAGED.into(),
        BioError::Failed(m) => format!("Fingerprint unlock didn't work: {m}"),
    })
}

const INVALIDATED: &str = "A fingerprint was added or removed on this phone, so fingerprint unlock was turned off. Unlock with your master password, then turn it on again in Settings.";
const DAMAGED: &str =
    "The fingerprint unlock data is damaged, so it was turned off. Use your master password.";
const EXPIRED: &str =
    "Fingerprint unlock expired. Use your master password, then turn it on again in Settings.";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> CmdResult<Vec<u8>> {
    let bad = || CommandError::Invalid(DAMAGED.into());
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err(bad());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| bad()))
        .collect()
}

/// Enrolling: the prompt, then the new wrap.
fn wrap(
    cipher: &impl BiometricCipher,
    vault_key: &[u8; crypto::KEY_LEN],
    vault_path: &str,
    now: DateTime<Utc>,
) -> CmdResult<Blob> {
    let expires = now + VALID_FOR;
    let (iv, wrapped) = cipher
        .encrypt(&aad(VERSION, vault_path, now, expires), vault_key)
        .map_err(bio_error)?;
    if iv.len() != IV_LEN || wrapped.len() != WRAPPED_LEN {
        return Err(CommandError::Failed(
            "The Android Keystore returned something unexpected.".into(),
        ));
    }
    Ok(Blob {
        version: VERSION,
        vault_path: vault_path.to_owned(),
        created: now,
        expires,
        iv: hex(&iv),
        wrapped_key: hex(&wrapped),
    })
}

/// What happened to an unlock attempt, and whether the wrap must go.
#[derive(Debug)]
enum Unwrapped {
    Key(Zeroizing<[u8; crypto::KEY_LEN]>),
    /// The wrap can never work again: remove it, and say why.
    Dead(CommandError),
    /// E.g. cancelled: keep the wrap.
    Failed(CommandError),
}

fn unwrap(cipher: &impl BiometricCipher, blob: &Blob, now: DateTime<Utc>) -> Unwrapped {
    if blob.expired(now) {
        // No prompt for a wrap that's no good anyway.
        return Unwrapped::Dead(CommandError::Invalid(EXPIRED.into()));
    }
    let (Ok(iv), Ok(wrapped)) = (unhex(&blob.iv), unhex(&blob.wrapped_key)) else {
        return Unwrapped::Dead(CommandError::Invalid(DAMAGED.into()));
    };
    if iv.len() != IV_LEN || wrapped.len() != WRAPPED_LEN {
        return Unwrapped::Dead(CommandError::Invalid(DAMAGED.into()));
    }
    match cipher.decrypt(&blob.aad(), &iv, &wrapped) {
        Ok(plain) if plain.len() == crypto::KEY_LEN => {
            let mut key = Zeroizing::new([0u8; crypto::KEY_LEN]);
            key.copy_from_slice(&plain);
            Unwrapped::Key(key)
        }
        Ok(_) => Unwrapped::Dead(CommandError::Invalid(DAMAGED.into())),
        Err(e @ (BioError::Invalidated | BioError::Missing | BioError::Tampered)) => {
            Unwrapped::Dead(bio_error(e))
        }
        Err(e) => Unwrapped::Failed(bio_error(e)),
    }
}

// --- The wrap on disk, for the Tauri commands and Android autofill alike -------

fn blob_file(shared: &Shared) -> PathBuf {
    shared.data_dir.join("fingerprint.json")
}

fn vault_path(shared: &Shared) -> String {
    shared.path.display().to_string()
}

fn read_blob(shared: &Shared) -> Option<Blob> {
    let text = fs::read_to_string(blob_file(shared)).ok()?;
    let blob: Blob = serde_json::from_str(&text).ok()?;
    blob.matches(&vault_path(shared)).then_some(blob)
}

fn write_blob(shared: &Shared, blob: &Blob) -> CmdResult<()> {
    let fail = |e: std::io::Error| CommandError::Failed(format!("Couldn't save: {e}"));
    let file = blob_file(shared);
    if let Some(dir) = file.parent() {
        fs::create_dir_all(dir).map_err(fail)?;
    }
    let tmp = file.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(blob).unwrap_or_default()).map_err(fail)?;
    fs::rename(&tmp, &file).map_err(fail)
}

/// Removes the wrap (not the Keystore key: that's Kotlin's to delete).
pub(crate) fn remove_blob(shared: &Shared) {
    let _ = fs::remove_file(blob_file(shared));
}

/// Why a fingerprint unlock didn't work. `dead`: the wrap can never work
/// again, so it was removed and the Keystore key should go too.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) error: CommandError,
    pub(crate) dead: bool,
}

fn not_set_up() -> Failure {
    Failure {
        error: CommandError::Invalid("Fingerprint unlock isn't turned on.".into()),
        dead: false,
    }
}

fn dead(shared: &Shared, error: CommandError) -> Failure {
    remove_blob(shared);
    Failure { error, dead: true }
}

/// Whether a usable (present, unexpired) wrap exists.
pub(crate) fn is_set_up(shared: &Shared) -> bool {
    read_blob(shared).is_some_and(|b| !b.expired(Utc::now()))
}

/// The IV the Keystore cipher needs before the prompt, so the prompt is
/// only shown for a wrap that can work.
pub(crate) fn pending_iv(shared: &Shared) -> Result<Vec<u8>, Failure> {
    let blob = read_blob(shared).ok_or_else(not_set_up)?;
    if blob.expired(Utc::now()) {
        return Err(dead(shared, CommandError::Invalid(EXPIRED.into())));
    }
    match unhex(&blob.iv) {
        Ok(iv) if iv.len() == IV_LEN => Ok(iv),
        _ => Err(dead(shared, CommandError::Invalid(DAMAGED.into()))),
    }
}

/// Unwraps the vault key with `cipher` (behind the prompt) and opens the
/// vault. The caller makes it the open vault.
pub(crate) fn open_with(shared: &Shared, cipher: &impl BiometricCipher) -> Result<Vault, Failure> {
    let blob = read_blob(shared).ok_or_else(not_set_up)?;
    let key = match unwrap(cipher, &blob, Utc::now()) {
        Unwrapped::Key(key) => key,
        Unwrapped::Dead(e) => return Err(dead(shared, e)),
        Unwrapped::Failed(error) => return Err(Failure { error, dead: false }),
    };
    match Vault::open_with_key(&shared.path, &key) {
        Ok(v) => Ok(v),
        // The vault file was replaced; this wrap can never work again.
        Err(hide_core::Error::WrongPassword) => Err(dead(
            shared,
            CommandError::Invalid(
                "This vault no longer matches your fingerprint unlock. Use your master password."
                    .into(),
            ),
        )),
        Err(e) => Err(Failure {
            error: e.into(),
            dead: false,
        }),
    }
}

#[cfg(mobile)]
pub(crate) use mobile::*;

#[cfg(mobile)]
mod mobile {
    use chrono::{DateTime, Utc};
    use serde::Serialize;
    use tauri::{AppHandle, Manager, State};
    use tauri_plugin_hideos_keystore::{
        Availability, Error as KsError, KeyState, Keystore, KeystoreExt, Prompt, Sealed,
    };
    use zeroize::Zeroizing;

    use super::{
        BioError, BiometricCipher, INVALIDATED, VALID_FOR, open_with, read_blob, remove_blob,
        vault_path, wrap, write_blob,
    };
    use crate::{
        AppState,
        activity::{self, Event, Kind, Method, Opened},
        blocking,
        dto::{CmdResult, CommandError},
    };

    struct KeystoreCipher<'a> {
        keystore: &'a Keystore<tauri::Wry>,
        prompt: Prompt,
    }

    fn to_bio(e: KsError) -> BioError {
        match e.code() {
            "cancelled" => BioError::Cancelled,
            "invalidated" => BioError::Invalidated,
            "missing" => BioError::Missing,
            "tampered" => BioError::Tampered,
            "lockout" | "lockoutPermanent" => BioError::Lockout,
            "noneEnrolled" => {
                BioError::Unavailable("no fingerprint is set up on this phone.".into())
            }
            "unavailable" | "unsupported" => BioError::Unavailable(e.to_string()),
            _ => BioError::Failed(e.to_string()),
        }
    }

    impl BiometricCipher for KeystoreCipher<'_> {
        fn encrypt(&self, aad: &[u8], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), BioError> {
            let sealed = self
                .keystore
                .fingerprint_encrypt(aad, plain, &self.prompt)
                .map_err(to_bio)?;
            Ok((sealed.iv, sealed.ciphertext))
        }

        fn decrypt(
            &self,
            aad: &[u8],
            iv: &[u8],
            ciphertext: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, BioError> {
            let sealed = Sealed {
                iv: iv.to_vec(),
                ciphertext: ciphertext.to_vec(),
            };
            self.keystore
                .fingerprint_decrypt(aad, &sealed, &self.prompt)
                .map_err(to_bio)
        }
    }

    fn cipher<'a>(app: &'a AppHandle, title: &str, subtitle: &str) -> KeystoreCipher<'a> {
        KeystoreCipher {
            keystore: app.keystore(),
            prompt: Prompt {
                title: title.into(),
                subtitle: Some(subtitle.into()),
                cancel: "Use master password".into(),
            },
        }
    }

    /// Removes the wrap and the Keystore key. Blocks briefly; call off the main thread.
    pub(crate) fn turn_off(app: &AppHandle) {
        remove_blob(&app.state::<AppState>());
        let _ = app.keystore().fingerprint_delete();
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct FingerprintStatus {
        available: bool,
        enrolled: bool,
        expires_at: Option<DateTime<Utc>>,
        expired: bool,
        invalidated: bool,
        reason: Option<&'static str>,
    }

    #[tauri::command]
    pub async fn fingerprint_status(app: AppHandle) -> CmdResult<FingerprintStatus> {
        blocking(move || {
            let state = app.state::<AppState>();
            let probe = app.keystore().fingerprint_status().ok();
            let reason = match probe.map(|p| p.availability) {
                Some(Availability::Ok) => None,
                Some(Availability::NoneEnrolled) => Some("noneEnrolled"),
                Some(Availability::NoHardware) => Some("noHardware"),
                _ => Some("unavailable"),
            };
            let mut blob = read_blob(&state);
            let key = probe.map(|p| p.key);
            if blob.is_some() && key == Some(KeyState::Missing) {
                // The key is gone (e.g. app data restored): the wrap is useless.
                remove_blob(&state);
                blob = None;
            }
            let invalidated = blob.is_some() && key == Some(KeyState::Invalidated);
            let usable = blob.as_ref().filter(|_| !invalidated);
            Ok(FingerprintStatus {
                available: reason.is_none(),
                enrolled: usable.is_some(),
                expired: usable.is_some_and(|b| b.expired(Utc::now())),
                expires_at: usable.map(|b| b.expires),
                invalidated,
                reason,
            })
        })
        .await
    }

    /// Turns on fingerprint unlock for the open vault. Shows the prompt.
    #[tauri::command]
    pub async fn fingerprint_enable(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
        let vault_key = state.with_vault(|v| Ok(v.vault_key_bytes()))?;
        blocking(move || {
            let state = app.state::<AppState>();
            // The 14 days count from the last password unlock, not from now.
            let last_password = crate::pin::password_last_used(&app, &vault_key);
            let since = crate::pin::quick_unlock_start(last_password, VALID_FOR, Utc::now())
                .ok_or_else(|| {
                    CommandError::Invalid(
                        "Unlock with your master password once, then turn on fingerprint unlock."
                            .into(),
                    )
                })?;
            let blob = wrap(
                &cipher(
                    &app,
                    "Turn on fingerprint unlock",
                    "Touch the sensor to confirm",
                ),
                &vault_key,
                &vault_path(&state),
                since,
            )?;
            write_blob(&state, &blob)?;
            // Only one quick-unlock method at a time.
            crate::pin::turn_off(&app);
            activity::record(&app, Event::new(Kind::FingerprintOn));
            Ok(())
        })
        .await
    }

    #[tauri::command]
    pub async fn fingerprint_disable(app: AppHandle) -> CmdResult<()> {
        blocking(move || {
            turn_off(&app);
            activity::record(&app, Event::new(Kind::FingerprintOff));
            Ok(())
        })
        .await
    }

    /// Unlocks with the fingerprint. Shows the prompt.
    #[tauri::command]
    pub async fn fingerprint_unlock(app: AppHandle) -> CmdResult<()> {
        blocking(move || {
            let state = app.state::<AppState>();
            if read_blob(&state).is_none() {
                return Err(CommandError::Invalid(
                    "Fingerprint unlock isn't turned on.".into(),
                ));
            }
            if app
                .keystore()
                .fingerprint_status()
                .is_ok_and(|p| p.key == KeyState::Invalidated)
            {
                turn_off(&app);
                return Err(CommandError::Invalid(INVALIDATED.into()));
            }
            let cipher = cipher(&app, "Unlock HideOS", "Touch the sensor to open your vault");
            match open_with(&state, &cipher) {
                Ok(vault) => {
                    crate::set_unlocked(&app, vault, Opened::Unlocked(Method::Fingerprint));
                    Ok(())
                }
                Err(failure) => {
                    if failure.dead {
                        turn_off(&app);
                    }
                    Err(failure.error)
                }
            }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const KEY: [u8; 32] = [7; 32];
    const PATH: &str = "/data/user/0/com.hideos.app/vault.hide";

    /// Stands in for the Keystore: AES-GCM-like sizes over XChaCha20-Poly1305.
    struct FakeKeystore {
        key: [u8; 32],
        prompts: Cell<u32>,
        fail: Option<BioError>,
    }

    impl FakeKeystore {
        fn new(key: [u8; 32]) -> Self {
            Self {
                key,
                prompts: Cell::new(0),
                fail: None,
            }
        }

        fn sealing_key(&self, iv: &[u8]) -> (crypto::Key, [u8; crypto::NONCE_LEN]) {
            let mut nonce = [0u8; crypto::NONCE_LEN];
            nonce[..iv.len()].copy_from_slice(iv);
            (
                crypto::key_from_material(b"fake-keystore", &self.key),
                nonce,
            )
        }
    }

    impl BiometricCipher for FakeKeystore {
        fn encrypt(&self, aad: &[u8], plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), BioError> {
            self.prompts.set(self.prompts.get() + 1);
            if let Some(e) = &self.fail {
                return Err(e.clone());
            }
            let iv = crypto::random_array::<IV_LEN>().unwrap().to_vec();
            let (key, nonce) = self.sealing_key(&iv);
            Ok((iv, crypto::seal(&key, &nonce, aad, plain).unwrap()))
        }

        fn decrypt(
            &self,
            aad: &[u8],
            iv: &[u8],
            ciphertext: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, BioError> {
            self.prompts.set(self.prompts.get() + 1);
            if let Some(e) = &self.fail {
                return Err(e.clone());
            }
            let (key, nonce) = self.sealing_key(iv);
            crypto::open(&key, &nonce, aad, ciphertext)
                .map(|p| Zeroizing::new(p.to_vec()))
                .ok_or(BioError::Tampered)
        }
    }

    fn reparse(b: &Blob) -> Blob {
        serde_json::from_str(&serde_json::to_string(b).unwrap()).unwrap()
    }

    fn key_of(u: Unwrapped) -> [u8; 32] {
        match u {
            Unwrapped::Key(k) => *k,
            other => panic!("expected a key, got {other:?}"),
        }
    }

    #[test]
    fn round_trip_and_only_ciphertext_stored() {
        let ks = FakeKeystore::new([1; 32]);
        let now = Utc::now();
        let blob = wrap(&ks, &KEY, PATH, now).unwrap();
        assert_eq!(blob.expires, now + VALID_FOR);
        let json = serde_json::to_string(&blob).unwrap();
        assert!(!json.contains(&hex(&KEY)), "the raw key must not be stored");
        assert_eq!(key_of(unwrap(&ks, &reparse(&blob), now)), KEY);
        // Another phone's Keystore can't open it.
        assert!(matches!(
            unwrap(&FakeKeystore::new([2; 32]), &blob, now),
            Unwrapped::Dead(_)
        ));
    }

    #[test]
    fn editing_the_file_breaks_it() {
        let ks = FakeKeystore::new([1; 32]);
        let now = Utc::now();
        let blob = wrap(&ks, &KEY, PATH, now).unwrap();

        let mut extended = reparse(&blob);
        extended.expires += TimeDelta::days(365);
        assert!(matches!(unwrap(&ks, &extended, now), Unwrapped::Dead(_)));

        let mut moved = reparse(&blob);
        moved.vault_path = "/sdcard/other.hide".into();
        assert!(matches!(unwrap(&ks, &moved, now), Unwrapped::Dead(_)));
        assert!(!moved.matches(PATH));

        let mut flipped = reparse(&blob);
        let mut bytes = unhex(&flipped.wrapped_key).unwrap();
        bytes[0] ^= 1;
        flipped.wrapped_key = hex(&bytes);
        assert!(matches!(unwrap(&ks, &flipped, now), Unwrapped::Dead(_)));

        let mut short = reparse(&blob);
        short.iv = "00".into();
        assert!(matches!(unwrap(&ks, &short, now), Unwrapped::Dead(_)));
    }

    #[test]
    fn master_password_needed_after_14_days() {
        let ks = FakeKeystore::new([1; 32]);
        let then = Utc::now() - VALID_FOR - TimeDelta::minutes(1);
        let blob = wrap(&ks, &KEY, PATH, then).unwrap();
        let prompts = ks.prompts.get();
        assert!(matches!(unwrap(&ks, &blob, Utc::now()), Unwrapped::Dead(_)));
        assert_eq!(ks.prompts.get(), prompts, "no prompt for an expired wrap");

        let recent = wrap(&ks, &KEY, PATH, Utc::now() - TimeDelta::days(13)).unwrap();
        assert_eq!(key_of(unwrap(&ks, &recent, Utc::now())), KEY);

        // Made "in the future": the clock was moved back.
        let ahead = wrap(&ks, &KEY, PATH, Utc::now() + TimeDelta::days(1)).unwrap();
        assert!(matches!(
            unwrap(&ks, &ahead, Utc::now()),
            Unwrapped::Dead(_)
        ));
    }

    #[test]
    fn keystore_failures() {
        let mut ks = FakeKeystore::new([1; 32]);
        let now = Utc::now();
        let blob = wrap(&ks, &KEY, PATH, now).unwrap();

        // A new fingerprint: the wrap is dead and the message says why.
        ks.fail = Some(BioError::Invalidated);
        match unwrap(&ks, &blob, now) {
            Unwrapped::Dead(CommandError::Invalid(m)) => {
                assert!(m.contains("fingerprint was added"))
            }
            other => panic!("{other:?}"),
        }
        // Cancelling or a lockout keeps it.
        ks.fail = Some(BioError::Cancelled);
        assert!(matches!(unwrap(&ks, &blob, now), Unwrapped::Failed(_)));
        ks.fail = Some(BioError::Lockout);
        assert!(matches!(unwrap(&ks, &blob, now), Unwrapped::Failed(_)));
        ks.fail = Some(BioError::Missing);
        assert!(matches!(unwrap(&ks, &blob, now), Unwrapped::Dead(_)));
        // Enrolling fails cleanly.
        ks.fail = Some(BioError::Unavailable("no sensor".into()));
        assert!(wrap(&ks, &KEY, PATH, now).is_err());
    }
}
