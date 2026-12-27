//! Unlock with Windows Hello (PIN, fingerprint or face).
//!
//! Enrolling creates a TPM-backed key with `KeyCredentialManager` and has it
//! sign a random challenge. Those signatures are deterministic, so hashing one
//! gives a key that only this device and this user's Hello gesture can
//! reproduce. That key wraps the vault key in a small file in local app data.
//! Unlocking signs the same challenge again to unwrap it. The wrap expires
//! after 14 days, after which the master password is needed once to re-enroll.

use std::{fs, path::PathBuf};

use chrono::{DateTime, TimeDelta, Utc};
use hide_core::{Vault, crypto};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
#[cfg(windows)]
use windows::{
    Security::{
        Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus},
        Cryptography::CryptographicBuffer,
    },
    Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow},
    core::{Array, HSTRING, w},
};
use zeroize::Zeroizing;

use crate::{
    AppState,
    activity::{self, Event, Kind, Method, Opened},
    blocking,
    dto::{CmdResult, CommandError},
};

const CREDENTIAL_NAME: &str = "HideOS vault unlock";
const CONTEXT: &[u8] = b"hideos-hello-v1";
const VALID_FOR: TimeDelta = TimeDelta::days(14);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Blob {
    version: u32,
    vault_path: String,
    challenge: String,
    created: DateTime<Utc>,
    expires: DateTime<Utc>,
    nonce: String,
    wrapped_key: String,
}

impl Blob {
    fn expired(&self, now: DateTime<Utc>) -> bool {
        // A creation date in the future means the clock was moved back.
        self.expires <= now || self.created > now + TimeDelta::minutes(5)
    }

    /// Binds the path and dates into the ciphertext, so editing the file
    /// (e.g. to extend the expiry) breaks it.
    fn aad(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}",
            self.version,
            self.vault_path,
            self.created.to_rfc3339(),
            self.expires.to_rfc3339()
        )
        .into_bytes()
    }
}

fn wrap(
    signature: &[u8],
    vault_key: &[u8; crypto::KEY_LEN],
    vault_path: &str,
    challenge: &[u8],
    now: DateTime<Utc>,
) -> CmdResult<Blob> {
    let mut blob = Blob {
        version: 1,
        vault_path: vault_path.to_owned(),
        challenge: hex(challenge),
        created: now,
        expires: now + VALID_FOR,
        nonce: hex(&crypto::random_array::<{ crypto::NONCE_LEN }>()?),
        wrapped_key: String::new(),
    };
    let key = crypto::key_from_material(CONTEXT, signature);
    let nonce: [u8; crypto::NONCE_LEN] = unhex(&blob.nonce)?;
    blob.wrapped_key = hex(&crypto::seal(&key, &nonce, &blob.aad(), vault_key)?);
    Ok(blob)
}

fn unwrap(blob: &Blob, signature: &[u8]) -> CmdResult<Zeroizing<[u8; crypto::KEY_LEN]>> {
    let key = crypto::key_from_material(CONTEXT, signature);
    let nonce: [u8; crypto::NONCE_LEN] = unhex(&blob.nonce)?;
    let wrapped = unhex_vec(&blob.wrapped_key)?;
    let plain = crypto::open(&key, &nonce, &blob.aad(), &wrapped)
        .ok_or_else(|| CommandError::Invalid("Windows Hello couldn't unlock the vault.".into()))?;
    let mut out = Zeroizing::new([0u8; crypto::KEY_LEN]);
    if plain.len() != out.len() {
        return Err(CommandError::Invalid(
            "The Windows Hello data is damaged.".into(),
        ));
    }
    out.copy_from_slice(&plain);
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex_vec(s: &str) -> CmdResult<Vec<u8>> {
    let bad = || CommandError::Invalid("The Windows Hello data is damaged.".into());
    if !s.len().is_multiple_of(2) {
        return Err(bad());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| bad()))
        .collect()
}

fn unhex<const N: usize>(s: &str) -> CmdResult<[u8; N]> {
    unhex_vec(s)?
        .try_into()
        .map_err(|_| CommandError::Invalid("The Windows Hello data is damaged.".into()))
}

fn blob_path(app: &AppHandle) -> CmdResult<PathBuf> {
    crate::local_data_dir(app)
        .map(|d| d.join("hello.json"))
        .map_err(|e| CommandError::Failed(e.to_string()))
}

fn read_blob(app: &AppHandle) -> Option<Blob> {
    let text = fs::read_to_string(blob_path(app).ok()?).ok()?;
    serde_json::from_str(&text).ok()
}

fn remove_blob(app: &AppHandle) {
    if let Ok(path) = blob_path(app) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(windows)]
fn win_err(e: windows::core::Error) -> CommandError {
    CommandError::Failed(format!("Windows Hello: {}", e.message()))
}

#[cfg(windows)]
fn status_message(status: KeyCredentialStatus) -> CommandError {
    let message = match status {
        KeyCredentialStatus::UserCanceled => "Windows Hello was cancelled.",
        KeyCredentialStatus::NotFound => {
            "The Windows Hello key is missing. Unlock with your master password and turn Hello on again."
        }
        KeyCredentialStatus::SecurityDeviceLocked => {
            "The security chip is locked after too many attempts. Use your master password."
        }
        KeyCredentialStatus::UserPrefersPassword => "Use your master password instead.",
        _ => "Windows Hello didn't work. Use your master password.",
    };
    CommandError::Invalid(message.into())
}

/// The Hello prompt often opens behind our window; bring it forward.
#[cfg(windows)]
fn raise_prompt_soon() {
    use std::{thread, time::Duration};
    thread::spawn(|| {
        for _ in 0..50 {
            thread::sleep(Duration::from_millis(100));
            if let Ok(hwnd) = unsafe { FindWindowW(w!("Credential Dialog Xaml Host"), None) } {
                let _ = unsafe { SetForegroundWindow(hwnd) };
                return;
            }
        }
    });
}

#[cfg(windows)]
fn supported() -> bool {
    KeyCredentialManager::IsSupportedAsync()
        .and_then(|op| op.join())
        .unwrap_or(false)
}

/// Windows Hello is the only backend: it's a WinRT credential key.
#[cfg(not(windows))]
fn supported() -> bool {
    false
}

/// Shows the Hello prompt and returns the signature over `challenge`.
#[cfg(windows)]
fn sign(challenge: &[u8], create: bool) -> CmdResult<Vec<u8>> {
    let name = HSTRING::from(CREDENTIAL_NAME);
    raise_prompt_soon();
    let retrieval = if create {
        KeyCredentialManager::RequestCreateAsync(
            &name,
            KeyCredentialCreationOption::ReplaceExisting,
        )
    } else {
        KeyCredentialManager::OpenAsync(&name)
    }
    .and_then(|op| op.join())
    .map_err(win_err)?;
    let status = retrieval.Status().map_err(win_err)?;
    if status != KeyCredentialStatus::Success {
        return Err(status_message(status));
    }
    let credential = retrieval.Credential().map_err(win_err)?;
    if !create {
        raise_prompt_soon();
    }
    let data = CryptographicBuffer::CreateFromByteArray(challenge).map_err(win_err)?;
    let signed = credential
        .RequestSignAsync(&data)
        .and_then(|op| op.join())
        .map_err(win_err)?;
    let status = signed.Status().map_err(win_err)?;
    if status != KeyCredentialStatus::Success {
        return Err(status_message(status));
    }
    let mut bytes = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&signed.Result().map_err(win_err)?, &mut bytes)
        .map_err(win_err)?;
    let signature = bytes.to_vec();
    // The signature is what the wrap key is made from: don't leave a copy in
    // the WinRT array when it's freed.
    zeroize::Zeroize::zeroize(&mut bytes[..]);
    Ok(signature)
}

#[cfg(not(windows))]
fn sign(_challenge: &[u8], _create: bool) -> CmdResult<Vec<u8>> {
    Err(unsupported())
}

/// What to say when the platform has no biometric unlock.
fn unsupported() -> CommandError {
    CommandError::Invalid("Quick unlock with Windows Hello is only available on Windows.".into())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloStatus {
    available: bool,
    enrolled: bool,
    expires_at: Option<DateTime<Utc>>,
    expired: bool,
}

#[tauri::command]
pub async fn hello_status(app: AppHandle) -> CmdResult<HelloStatus> {
    blocking(move || {
        let path = app.state::<AppState>().path.display().to_string();
        let blob = read_blob(&app).filter(|b| b.vault_path.eq_ignore_ascii_case(&path));
        Ok(HelloStatus {
            available: supported(),
            enrolled: blob.is_some(),
            expired: blob.as_ref().is_some_and(|b| b.expired(Utc::now())),
            expires_at: blob.map(|b| b.expires),
        })
    })
    .await
}

/// Turns on Hello unlock for the open vault. Shows the Hello prompt.
#[tauri::command]
pub async fn hello_enable(app: AppHandle, state: State<'_, AppState>) -> CmdResult<()> {
    let vault_key = state.with_vault(|v| Ok(v.vault_key_bytes()))?;
    let path = state.path.display().to_string();
    blocking(move || {
        if !supported() {
            #[cfg(windows)]
            return Err(CommandError::Invalid(
                "Windows Hello isn't set up on this PC. Add a PIN in Windows Settings first."
                    .into(),
            ));
            #[cfg(not(windows))]
            return Err(unsupported());
        }
        // The 14 days count from the last password unlock, not from now.
        let last_password = crate::pin::password_last_used(&app, &vault_key);
        let since = crate::pin::quick_unlock_start(last_password, VALID_FOR, Utc::now())
            .ok_or_else(|| {
                CommandError::Invalid(
                    "Unlock with your master password once, then turn on Windows Hello.".into(),
                )
            })?;
        let challenge = crypto::random_array::<32>()?;
        let signature = Zeroizing::new(sign(&challenge, true)?);
        let blob = wrap(&signature, &vault_key, &path, &challenge, since)?;
        let file = blob_path(&app)?;
        if let Some(dir) = file.parent() {
            fs::create_dir_all(dir).map_err(|e| CommandError::Failed(e.to_string()))?;
        }
        fs::write(&file, serde_json::to_vec_pretty(&blob).unwrap_or_default())
            .map_err(|e| CommandError::Failed(format!("Couldn't save: {e}")))?;
        // Only one quick-unlock method at a time.
        crate::pin::turn_off(&app);
        crate::usbkey::turn_off(&app);
        activity::record(&app, Event::new(Kind::HelloOn));
        Ok(())
    })
    .await
}

/// Removes the Hello wrap and its key. Blocks briefly; call off the main thread.
pub(crate) fn turn_off(app: &AppHandle) {
    remove_blob(app);
    #[cfg(windows)]
    let _ =
        KeyCredentialManager::DeleteAsync(&HSTRING::from(CREDENTIAL_NAME)).and_then(|op| op.join());
}

#[tauri::command]
pub async fn hello_disable(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        turn_off(&app);
        activity::record(&app, Event::new(Kind::HelloOff));
        Ok(())
    })
    .await
}

/// Unlocks with Hello. Shows the Hello prompt.
#[tauri::command]
pub async fn hello_unlock(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        let state = app.state::<AppState>();
        let path = state.path.display().to_string();
        let blob = read_blob(&app)
            .filter(|b| b.vault_path.eq_ignore_ascii_case(&path))
            .ok_or_else(|| CommandError::Invalid("Windows Hello isn't turned on.".into()))?;
        if blob.expired(Utc::now()) {
            remove_blob(&app);
            return Err(CommandError::Invalid(
                "Windows Hello unlock expired. Use your master password, then turn it on again in Settings.".into(),
            ));
        }
        let challenge = unhex_vec(&blob.challenge)?;
        let signature = Zeroizing::new(sign(&challenge, false)?);
        let key = unwrap(&blob, &signature)?;
        let mut vault = match Vault::open_with_key(&state.path, &key) {
            Ok(v) => v,
            Err(hide_core::Error::WrongPassword) => {
                // The vault file was replaced; this wrap can never work again.
                remove_blob(&app);
                return Err(CommandError::Invalid(
                    "This vault no longer matches Windows Hello. Use your master password.".into(),
                ));
            }
            Err(e) => return Err(e.into()),
        };
        state.open_activity(&mut vault, Opened::Unlocked(Method::Hello));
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

    #[test]
    fn wrap_round_trip_and_tamper_checks() {
        let key = [7u8; 32];
        let sig = b"deterministic signature bytes";
        let blob = wrap(sig, &key, "C:\\v.hide", b"challenge", Utc::now()).unwrap();
        assert_eq!(*unwrap(&blob, sig).unwrap(), key);
        assert!(unwrap(&blob, b"another signature").is_err());

        // Extending the expiry by editing the file breaks the wrap.
        let json = serde_json::to_string(&blob).unwrap();
        let mut edited: Blob = serde_json::from_str(&json).unwrap();
        edited.expires += TimeDelta::days(365);
        assert!(unwrap(&edited, sig).is_err());

        let mut moved: Blob = serde_json::from_str(&json).unwrap();
        moved.vault_path = "D:\\other.hide".into();
        assert!(unwrap(&moved, sig).is_err());
        assert!(!json.contains(&hex(&key)), "the raw key must not be stored");
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(
            unhex_vec(&hex(&[0, 1, 254, 255])).unwrap(),
            vec![0, 1, 254, 255]
        );
        assert!(unhex_vec("abc").is_err());
        assert!(unhex_vec("zz").is_err());
    }

    /// Asks Windows whether Hello is set up. No prompt is shown.
    #[test]
    #[ignore]
    fn hello_support_probe() {
        println!("Windows Hello supported: {}", supported());
    }
}
