//! HideOS on Android: the bits that need Kotlin.
//!
//! - **Fingerprint**: an AES-256-GCM key in the Android Keystore that needs a
//!   strong biometric for every use (`setUserAuthenticationRequired(true)`,
//!   `AUTH_BIOMETRIC_STRONG`) and is invalidated when fingerprints are added
//!   (`setInvalidatedByBiometricEnrollment(true)`). `BiometricPrompt` with a
//!   `CryptoObject` unlocks it for one encrypt (enrolling) or decrypt
//!   (unlocking). StrongBox is used when the phone has it.
//! - **Wrapping**: AES-256-GCM Keystore keys without user authentication, per
//!   purpose (`pin`: the PIN's device secret; `sync`: the sync key).
//! - Android autofill: whether HideOS is the service, and Android's screen
//!   for choosing it. (The service itself lives in the app.)
//! - The clipboard (copies flagged sensitive), the device name, a Wi-Fi
//!   multicast lock for mDNS, and reading/writing `content://` documents from
//!   the system file picker.
//!
//! Every call blocks until Kotlin answers; run them off the main thread. All
//! byte payloads travel base64-encoded. Elsewhere (desktop builds) every call
//! returns [`Error::Unsupported`].

use std::{marker::PhantomData, path::Path};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use tauri::{
    Manager, Runtime,
    plugin::{Builder, TauriPlugin},
};
use zeroize::Zeroizing;

#[cfg(target_os = "android")]
const PLUGIN_IDENTIFIER: &str = "com.hideos.keystore";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not an Android build.
    Unsupported,
    /// Kotlin rejected the call. Codes: `cancelled`, `invalidated`, `missing`,
    /// `tampered`, `lockout`, `lockoutPermanent`, `noneEnrolled`,
    /// `unavailable`, `invalid`, `failed`.
    Rejected { code: String, message: String },
    /// The answer didn't make sense (bad base64, missing field).
    Malformed(String),
}

impl Error {
    pub fn code(&self) -> &str {
        match self {
            Error::Unsupported => "unsupported",
            Error::Rejected { code, .. } => code,
            Error::Malformed(_) => "malformed",
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unsupported => f.write_str("only available on Android"),
            Error::Rejected { message, .. } => f.write_str(message),
            Error::Malformed(m) => write!(f, "unexpected answer from Android: {m}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// AES-GCM output: the Keystore picks the IV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// What the fingerprint prompt says.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Prompt {
    pub title: String,
    pub subtitle: Option<String>,
    /// The button that closes the prompt.
    pub cancel: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Availability {
    Ok,
    NoneEnrolled,
    NoHardware,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyState {
    Missing,
    Valid,
    /// A fingerprint was added (or all were removed): the key can never be used again.
    Invalidated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct FingerprintStatus {
    pub availability: Availability,
    pub key: KeyState,
}

/// Which wrapping key: each purpose has its own Keystore alias.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Pin,
    Sync,
}

impl Purpose {
    fn as_str(self) -> &'static str {
        match self {
            Purpose::Pin => "pin",
            Purpose::Sync => "sync",
        }
    }
}

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(s: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(s)
        .map_err(|_| Error::Malformed("bad base64".into()))
}

#[derive(Deserialize)]
struct SealedResponse {
    iv: String,
    ciphertext: String,
}

impl SealedResponse {
    fn decode(self) -> Result<Sealed> {
        Ok(Sealed {
            iv: unb64(&self.iv)?,
            ciphertext: unb64(&self.ciphertext)?,
        })
    }
}

#[derive(Deserialize)]
struct DataResponse {
    data: Zeroizing<String>,
}

impl DataResponse {
    fn decode(self) -> Result<Zeroizing<Vec<u8>>> {
        unb64(&self.data).map(Zeroizing::new)
    }
}

#[derive(Deserialize)]
struct NameResponse {
    name: String,
}

#[derive(Deserialize)]
struct ClearedResponse {
    cleared: bool,
}

/// Android autofill on this phone.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AutofillStatus {
    /// The phone has the autofill framework (and it isn't turned off).
    pub supported: bool,
    /// HideOS is the phone's autofill service.
    pub enabled: bool,
}

#[derive(Deserialize)]
struct DeletedResponse {
    deleted: bool,
}

#[derive(Deserialize)]
struct Empty {}

/// Access with `app.keystore()`.
pub struct Keystore<R: Runtime> {
    #[cfg(target_os = "android")]
    handle: tauri::plugin::PluginHandle<R>,
    _runtime: PhantomData<fn() -> R>,
}

impl<R: Runtime> Keystore<R> {
    #[cfg(target_os = "android")]
    fn call<T: serde::de::DeserializeOwned>(
        &self,
        command: &str,
        payload: impl Serialize,
    ) -> Result<T> {
        use tauri::plugin::mobile::PluginInvokeError;
        self.handle
            .run_mobile_plugin(command, payload)
            .map_err(|e| match e {
                PluginInvokeError::InvokeRejected(r) => Error::Rejected {
                    code: r.code.unwrap_or_else(|| "failed".into()),
                    message: r.message.unwrap_or_else(|| "Android refused.".into()),
                },
                other => Error::Malformed(other.to_string()),
            })
    }

    #[cfg(not(target_os = "android"))]
    fn call<T: serde::de::DeserializeOwned>(
        &self,
        _command: &str,
        _payload: impl Serialize,
    ) -> Result<T> {
        Err(Error::Unsupported)
    }

    pub fn fingerprint_status(&self) -> Result<FingerprintStatus> {
        self.call("fingerprintStatus", ())
    }

    /// Replaces the fingerprint key with a new one, then (after the prompt)
    /// encrypts `data` with `aad` bound in.
    pub fn fingerprint_encrypt(&self, aad: &[u8], data: &[u8], prompt: &Prompt) -> Result<Sealed> {
        let data = Zeroizing::new(b64(data));
        self.call::<SealedResponse>(
            "fingerprintEncrypt",
            serde_json::json!({ "aad": b64(aad), "data": data.as_str(), "prompt": prompt }),
        )?
        .decode()
    }

    /// Shows the prompt, then decrypts. `invalidated` if fingerprints changed.
    pub fn fingerprint_decrypt(
        &self,
        aad: &[u8],
        sealed: &Sealed,
        prompt: &Prompt,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.call::<DataResponse>(
            "fingerprintDecrypt",
            serde_json::json!({
                "aad": b64(aad),
                "iv": b64(&sealed.iv),
                "ciphertext": b64(&sealed.ciphertext),
                "prompt": prompt,
            }),
        )?
        .decode()
    }

    pub fn fingerprint_delete(&self) -> Result<()> {
        self.call::<Empty>("fingerprintDelete", ()).map(drop)
    }

    pub fn wrap(&self, purpose: Purpose, aad: &[u8], data: &[u8]) -> Result<Sealed> {
        let data = Zeroizing::new(b64(data));
        self.call::<SealedResponse>(
            "wrap",
            serde_json::json!({ "purpose": purpose.as_str(), "aad": b64(aad), "data": data.as_str() }),
        )?
        .decode()
    }

    pub fn unwrap(
        &self,
        purpose: Purpose,
        aad: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.call::<DataResponse>(
            "unwrap",
            serde_json::json!({
                "purpose": purpose.as_str(),
                "aad": b64(aad),
                "iv": b64(&sealed.iv),
                "ciphertext": b64(&sealed.ciphertext),
            }),
        )?
        .decode()
    }

    pub fn delete_wrap_key(&self, purpose: Purpose) -> Result<()> {
        self.call::<Empty>(
            "deleteWrapKey",
            serde_json::json!({ "purpose": purpose.as_str() }),
        )
        .map(drop)
    }

    /// Copies `text`, flagged sensitive (hidden from Android 13+'s clipboard preview).
    pub fn copy_sensitive(&self, text: &str) -> Result<()> {
        self.call::<Empty>("copySensitive", serde_json::json!({ "text": text }))
            .map(drop)
    }

    /// Clears the clipboard if it still holds our last copy (or can't be read
    /// because the app is in the background). Returns whether it cleared.
    pub fn clear_clipboard(&self) -> Result<bool> {
        self.call::<ClearedResponse>("clearClipboard", ())
            .map(|r| r.cleared)
    }

    /// The name the user gave the phone, else its model.
    pub fn device_name(&self) -> Result<String> {
        self.call::<NameResponse>("deviceName", ()).map(|r| r.name)
    }

    pub fn multicast_lock(&self, acquire: bool) -> Result<()> {
        self.call::<Empty>("multicastLock", serde_json::json!({ "acquire": acquire }))
            .map(drop)
    }

    /// Copies a `content://` document into `path`; returns its display name.
    pub fn copy_uri_to_file(&self, uri: &str, path: &Path) -> Result<String> {
        self.call::<NameResponse>(
            "copyUriToFile",
            serde_json::json!({ "uri": uri, "path": path.to_string_lossy() }),
        )
        .map(|r| r.name)
    }

    /// Writes `path` into a `content://` document; returns its display name.
    pub fn copy_file_to_uri(&self, path: &Path, uri: &str) -> Result<String> {
        self.call::<NameResponse>(
            "copyFileToUri",
            serde_json::json!({ "uri": uri, "path": path.to_string_lossy() }),
        )
        .map(|r| r.name)
    }

    pub fn autofill_status(&self) -> Result<AutofillStatus> {
        self.call("autofillStatus", ())
    }

    /// Opens Android's screen for choosing HideOS as the autofill service.
    pub fn open_autofill_settings(&self) -> Result<()> {
        self.call::<Empty>("openAutofillSettings", ()).map(drop)
    }

    /// Stops HideOS being the autofill service.
    pub fn disable_autofill(&self) -> Result<()> {
        self.call::<Empty>("disableAutofill", ()).map(drop)
    }

    /// Overwrites a `content://` document with zeros and deletes it if allowed.
    pub fn shred_uri(&self, uri: &str) -> Result<bool> {
        self.call::<DeletedResponse>("shredUri", serde_json::json!({ "uri": uri }))
            .map(|r| r.deleted)
    }
}

pub trait KeystoreExt<R: Runtime> {
    fn keystore(&self) -> &Keystore<R>;
}

impl<R: Runtime, T: Manager<R>> KeystoreExt<R> for T {
    fn keystore(&self) -> &Keystore<R> {
        self.state::<Keystore<R>>().inner()
    }
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("hideos-keystore")
        .setup(|app, api| {
            #[cfg(target_os = "android")]
            let keystore = Keystore {
                handle: api.register_android_plugin(PLUGIN_IDENTIFIER, "KeystorePlugin")?,
                _runtime: PhantomData,
            };
            #[cfg(not(target_os = "android"))]
            let keystore = {
                let _ = api;
                Keystore::<R> {
                    _runtime: PhantomData,
                }
            };
            app.manage(keystore);
            Ok(())
        })
        .build()
}
