//! JNI entry points for the Kotlin autofill service
//! (`com.hideos.app.autofill.VaultBridge`). They work on the process-wide
//! session (`shared.rs`), so a vault unlocked in the app is unlocked here
//! and the other way round, and they need nothing from Tauri, which may
//! never have started in this process.
//!
//! What crosses: JSON requests and replies (`nativeCall`); passwords only in
//! fill and pick replies and in what the user typed for a save. The vault
//! key never does: a master password or PIN goes in and Rust opens the
//! vault; for the fingerprint Kotlin hands over the `Cipher` that
//! `BiometricPrompt` unlocked and Rust runs the decryption through it.

use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
    sync::{LazyLock, Once},
    thread,
    time::Duration,
};

use hide_core::{SecretString, Uuid, Vault};
use jni::{
    JNIEnv,
    errors::Error as JniError,
    objects::{JByteArray, JClass, JObject, JString, JValue},
    sys::jstring,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    PendingSaves, Request, SaveOutcome, Target, VAULT_FILE, adopt_pins, fill, needs_pins, pick,
    search,
};
use crate::{
    activity::{Event, Kind, Method, Opened},
    dto::{CmdResult, CommandError},
    fingerprint::{self, BioError, BiometricCipher},
    palette,
    pin::{self, SecretProtector},
    shared::{self, Shared},
};

const KEYSTORE_CLASS: &str = "com/hideos/keystore/KeystoreCrypto";

static SAVES: LazyLock<PendingSaves> = LazyLock::new(PendingSaves::default);
static WATCHDOG: Once = Once::new();

fn session() -> CmdResult<&'static Shared> {
    shared::get().ok_or_else(|| CommandError::Failed("Autofill isn't initialised.".into()))
}

/// What Kotlin asks for. Every request carries what it needs; nothing is
/// remembered between calls but the session and a pending save.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
enum Op {
    State {
        /// The screen being filled, for the label the prompts show.
        #[serde(default)]
        target: Option<Request>,
    },
    UnlockPassword {
        password: String,
    },
    UnlockPin {
        pin: String,
    },
    FingerprintIv,
    FingerprintOff,
    Fill {
        target: Request,
    },
    Search {
        target: Request,
        #[serde(default)]
        query: String,
    },
    Pick {
        target: Request,
        id: Uuid,
        #[serde(default)]
        link: bool,
    },
    StageSave {
        target: Request,
        #[serde(default)]
        username: String,
        password: String,
    },
    SaveInfo {
        token: String,
    },
    CommitSave {
        token: String,
        #[serde(default)]
        title: Option<String>,
    },
    DiscardSave {
        token: String,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StateReply {
    exists: bool,
    unlocked: bool,
    /// A fingerprint wrap exists and hasn't expired (Kotlin checks the key).
    fingerprint: bool,
    pin: bool,
    pin_attempts_left: u32,
    /// `github.com` or the app's name: what the prompts call the target.
    label: Option<String>,
}

/// `{"ok": …}` or `{"error": {"kind", "message"}, "dead": …}`.
fn reply(result: Result<Value, (CommandError, bool)>) -> String {
    match result {
        Ok(v) => json!({ "ok": v }).to_string(),
        Err((e, dead)) => json!({ "error": e, "dead": dead }).to_string(),
    }
}

fn plain<T: Serialize>(r: CmdResult<T>) -> Result<Value, (CommandError, bool)> {
    r.and_then(|v| serde_json::to_value(v).map_err(|e| CommandError::Failed(e.to_string())))
        .map_err(|e| (e, false))
}

fn run(env: &mut JNIEnv<'_>, request: &str) -> Result<Value, (CommandError, bool)> {
    let shared = session().map_err(|e| (e, false))?;
    // A phone woken after a long sleep must lock before anything counts.
    shared.lock_if_idle();
    let op: Op = serde_json::from_str(request)
        .map_err(|e| (CommandError::Invalid(format!("Bad request: {e}")), false))?;
    let target = |req: &Request| Target::resolve(req).map_err(|e| (e, false));
    match op {
        Op::State { target: req } => {
            let pin = pin::status_with(shared, &JniKeystore::new(env));
            plain(Ok(StateReply {
                exists: shared.path.exists(),
                unlocked: shared.is_unlocked(),
                fingerprint: fingerprint::is_set_up(shared),
                pin: pin.enrolled && !pin.password_due,
                pin_attempts_left: pin.attempts_left,
                label: req
                    .and_then(|r| Target::resolve(&r).ok())
                    .map(|t| t.label()),
            }))
        }
        Op::UnlockPassword { password } => {
            let password = Zeroizing::new(password);
            plain((|| {
                let vault = Vault::open(&shared.path, &password).inspect_err(|e| {
                    if matches!(e, hide_core::Error::WrongPassword) {
                        shared.activity.record(Event::new(Kind::WrongPassword));
                    }
                })?;
                // Restarts the PIN's 3-day window, as in the app.
                pin::password_verified_with(
                    shared,
                    &JniKeystore::new(env),
                    &vault.vault_key_bytes(),
                );
                shared.set_unlocked(vault, Opened::Unlocked(Method::Password));
                Ok(())
            })())
        }
        Op::UnlockPin { pin: code } => {
            let code = Zeroizing::new(code);
            plain(
                pin::unlock_with(shared, &JniKeystore::new(env), &code)
                    .map(|vault| shared.set_unlocked(vault, Opened::Unlocked(Method::Pin))),
            )
        }
        Op::FingerprintIv => fingerprint::pending_iv(shared)
            .map(|iv| json!({ "iv": hex(&iv) }))
            .map_err(|f| (f.error, f.dead)),
        Op::FingerprintOff => {
            fingerprint::remove_blob(shared);
            plain(Ok(()))
        }
        Op::Fill { target: req } => {
            let target = target(&req)?;
            // Showing suggestions isn't user activity; tapping one is. Links
            // made before certificates were pinned take this app's now.
            let filled = (|| {
                if shared.with_vault_quiet(|v| Ok(needs_pins(v, &target)))? {
                    shared.mutate_quiet(|v| {
                        adopt_pins(v, &target)?;
                        Ok(fill(v, &target))
                    })
                } else {
                    shared.with_vault_quiet(|v| Ok(fill(v, &target)))
                }
            })();
            // The suggestions carry their passwords to Android.
            if let Ok(f) = &filled
                && !f.logins.is_empty()
            {
                let event = activity(Kind::AutofillOffered, &target).count(f.logins.len());
                shared.activity.record(match f.logins.as_slice() {
                    [one] => event.what(&one.title),
                    _ => event,
                });
            }
            plain(filled)
        }
        Op::Search { target: req, query } => {
            let target = target(&req)?;
            plain(shared.with_vault(|v| {
                Ok(json!({
                    "label": target.label(),
                    "app": matches!(target, Target::App { .. }),
                    "logins": search(v, &target, &query),
                }))
            }))
        }
        Op::Pick {
            target: req,
            id,
            link,
        } => {
            let target = target(&req)?;
            let picked = shared.mutate(|v| pick(v, &target, id, link));
            if let Ok(login) = &picked {
                shared
                    .activity
                    .record(activity(Kind::AutofillFilled, &target).what(&login.title));
            }
            plain(picked)
        }
        Op::StageSave {
            target: req,
            username,
            password,
        } => {
            let target = target(&req)?;
            let password = SecretString::new(password);
            plain(
                SAVES
                    .stage(target, &username, password)
                    .map(|token| json!({ "token": token })),
            )
        }
        Op::SaveInfo { token } => plain(shared.with_vault(|v| SAVES.info(v, &token))),
        Op::CommitSave { token, title } => plain(
            shared
                .mutate(|v| {
                    let target = SAVES.info(v, &token)?.target;
                    let (id, outcome) = SAVES.commit(v, &token, title.as_deref())?;
                    let saved = v.get(id).map(|e| e.title.clone()).unwrap_or_default();
                    Ok((
                        id,
                        outcome,
                        Event::new(Kind::AutofillSaved).who(&target).what(&saved),
                    ))
                })
                .map(|(id, outcome, event)| {
                    if outcome != SaveOutcome::Unchanged {
                        shared.activity.record(event);
                    }
                    json!({ "id": id, "outcome": outcome })
                }),
        ),
        Op::DiscardSave { token } => {
            SAVES.discard(&token);
            plain(Ok(()))
        }
    }
}

/// An autofill event for `target`: a web page's host, or the app's name.
fn activity(kind: Kind, target: &Target) -> Event {
    match target {
        Target::Web(site) => Event::new(kind).site(&site.display_host()),
        Target::App { label, .. } => Event::new(kind).who(label),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn to_jstring(env: &mut JNIEnv<'_>, s: &str) -> jstring {
    env.new_string(s)
        .map(JString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// Runs `f`, never letting a panic or a Java exception escape to Kotlin.
fn guarded<'local>(
    env: &mut JNIEnv<'local>,
    f: impl FnOnce(&mut JNIEnv<'local>) -> String,
) -> jstring {
    let out = catch_unwind(AssertUnwindSafe(|| f(env))).unwrap_or_else(|_| {
        reply(Err((
            CommandError::Failed("HideOS hit an internal error.".into()),
            false,
        )))
    });
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    to_jstring(env, &out)
}

/// `VaultBridge.nativeInit(dataDir)`: the app's data folder
/// (`Context.getDataDir()`), the same folder Tauri resolves.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hideos_app_autofill_VaultBridge_nativeInit<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    data_dir: JString<'local>,
) -> jstring {
    guarded(&mut env, |env| {
        let dir: String = match env.get_string(&data_dir) {
            Ok(s) => s.into(),
            Err(_) => {
                return reply(Err((
                    CommandError::Invalid("No data folder.".into()),
                    false,
                )));
            }
        };
        let dir = PathBuf::from(dir);
        let first = shared::get().is_none();
        let shared = shared::init(dir.join(VAULT_FILE), dir.clone());
        if first {
            // Tauri didn't start in this process (yet): read the user's timeouts.
            shared
                .timing
                .load(&palette::load_settings_file(&dir.join("settings.json")));
        }
        // Auto-lock even when no window ever opens.
        WATCHDOG.call_once(|| {
            thread::spawn(|| {
                loop {
                    thread::sleep(Duration::from_secs(5));
                    if let Some(shared) = shared::get() {
                        shared.lock_if_idle();
                    }
                }
            });
        });
        reply(Ok(json!({ "unlocked": shared.is_unlocked() })))
    })
}

/// `VaultBridge.nativeCall(json)`: one request, one JSON reply.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hideos_app_autofill_VaultBridge_nativeCall<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    request: JString<'local>,
) -> jstring {
    guarded(&mut env, |env| {
        let request: Zeroizing<String> = match env.get_string(&request) {
            Ok(s) => Zeroizing::new(s.into()),
            Err(_) => return reply(Err((CommandError::Invalid("Bad request.".into()), false))),
        };
        reply(run(env, &request))
    })
}

/// `VaultBridge.nativeUnlockFingerprint(cipher)`: `cipher` is the
/// `javax.crypto.Cipher` that `BiometricPrompt` just unlocked, set up for
/// decryption with the IV from `fingerprintIv`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hideos_app_autofill_VaultBridge_nativeUnlockFingerprint<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    cipher: JObject<'local>,
) -> jstring {
    guarded(&mut env, |env| {
        let result = session().map_err(|e| (e, false)).and_then(|shared| {
            let opened = fingerprint::open_with(
                shared,
                &JniCipher {
                    env: RefCell::new(env),
                    cipher: &cipher,
                },
            );
            match opened {
                Ok(vault) => {
                    shared.set_unlocked(vault, Opened::Unlocked(Method::Fingerprint));
                    Ok(Value::Null)
                }
                Err(f) => Err((f.error, f.dead)),
            }
        });
        reply(result)
    })
}

/// Takes the pending Java exception (there is one after `JavaException`),
/// clearing it, and says whether it's an instance of `class`.
fn take_exception(env: &mut JNIEnv<'_>, classes: &[&str]) -> Option<usize> {
    let exception = env.exception_occurred().ok()?;
    let _ = env.exception_clear();
    if exception.is_null() {
        return None;
    }
    classes
        .iter()
        .position(|c| env.is_instance_of(&exception, *c).unwrap_or(false))
}

fn byte_array<'local>(
    env: &mut JNIEnv<'local>,
    bytes: &[u8],
) -> Result<JByteArray<'local>, JniError> {
    env.byte_array_from_slice(bytes)
}

/// Copies a Java `byte[]` out and overwrites it with zeros.
fn take_bytes(
    env: &mut JNIEnv<'_>,
    array: &JByteArray<'_>,
) -> Result<Zeroizing<Vec<u8>>, JniError> {
    let bytes = Zeroizing::new(env.convert_byte_array(array)?);
    let zeros = vec![0i8; bytes.len()];
    env.set_byte_array_region(array, 0, &zeros)?;
    Ok(bytes)
}

/// The PIN's device secret through `KeystoreCrypto.unwrap` (the same
/// Keystore key the Tauri plugin uses), for when Tauri isn't there.
struct JniKeystore<'a, 'local> {
    env: RefCell<&'a mut JNIEnv<'local>>,
}

impl<'a, 'local> JniKeystore<'a, 'local> {
    fn new(env: &'a mut JNIEnv<'local>) -> Self {
        Self {
            env: RefCell::new(env),
        }
    }
}

impl SecretProtector for JniKeystore<'_, '_> {
    fn protect(&self, _secret: &[u8; hide_core::crypto::KEY_LEN]) -> CmdResult<String> {
        Err(CommandError::Failed(
            "Set up a PIN in the HideOS app.".into(),
        ))
    }

    fn unprotect(&self, stored: &str) -> CmdResult<Zeroizing<Vec<u8>>> {
        let (iv, ciphertext) = stored.split_once('.').ok_or_else(pin::damaged)?;
        let (iv, ciphertext) = (pin::unhex_vec(iv)?, pin::unhex_vec(ciphertext)?);
        let mut guard = self.env.borrow_mut();
        let env: &mut JNIEnv<'_> = &mut guard;
        let failed = |_| CommandError::Failed("Android Keystore didn't answer.".into());
        let result = (|| -> Result<Zeroizing<Vec<u8>>, JniError> {
            let purpose = env.new_string("pin")?;
            let aad = byte_array(env, pin::DEVICE_SECRET_CONTEXT)?;
            let iv = byte_array(env, &iv)?;
            let ciphertext = byte_array(env, &ciphertext)?;
            let out = env
                .call_static_method(
                    KEYSTORE_CLASS,
                    "unwrap",
                    "(Ljava/lang/String;[B[B[B)[B",
                    &[
                        JValue::Object(&purpose),
                        JValue::Object(&aad),
                        JValue::Object(&iv),
                        JValue::Object(&ciphertext),
                    ],
                )?
                .l()?;
            take_bytes(env, &JByteArray::from(out))
        })();
        match result {
            Ok(bytes) => Ok(bytes),
            Err(JniError::JavaException) => {
                take_exception(env, &[]);
                Err(pin::damaged())
            }
            Err(e) => Err(failed(e)),
        }
    }
}

/// Decrypts through the `Cipher` that `BiometricPrompt` unlocked.
struct JniCipher<'a, 'b, 'local> {
    env: RefCell<&'a mut JNIEnv<'local>>,
    cipher: &'b JObject<'local>,
}

impl BiometricCipher for JniCipher<'_, '_, '_> {
    fn encrypt(&self, _aad: &[u8], _plain: &[u8]) -> Result<(Vec<u8>, Vec<u8>), BioError> {
        Err(BioError::Failed(
            "turn fingerprint unlock on in the HideOS app".into(),
        ))
    }

    fn decrypt(
        &self,
        aad: &[u8],
        iv: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, BioError> {
        let mut guard = self.env.borrow_mut();
        let env: &mut JNIEnv<'_> = &mut guard;
        let cipher = self.cipher;
        let result = (|| -> Result<Option<Zeroizing<Vec<u8>>>, JniError> {
            // The cipher must have been set up for this wrap's IV.
            let set_up = env.call_method(cipher, "getIV", "()[B", &[])?.l()?;
            if set_up.is_null() || env.convert_byte_array(JByteArray::from(set_up))? != iv {
                return Ok(None);
            }
            let aad = byte_array(env, aad)?;
            env.call_method(cipher, "updateAAD", "([B)V", &[JValue::Object(&aad)])?;
            let ciphertext = byte_array(env, ciphertext)?;
            let out = env
                .call_method(cipher, "doFinal", "([B)[B", &[JValue::Object(&ciphertext)])?
                .l()?;
            take_bytes(env, &JByteArray::from(out)).map(Some)
        })();
        match result {
            Ok(Some(plain)) => Ok(plain),
            Ok(None) => Err(BioError::Failed(
                "the fingerprint prompt was for another key".into(),
            )),
            Err(JniError::JavaException) => Err(
                match take_exception(
                    env,
                    &[
                        "javax/crypto/AEADBadTagException",
                        "android/security/keystore/KeyPermanentlyInvalidatedException",
                    ],
                ) {
                    Some(0) => BioError::Tampered,
                    Some(1) => BioError::Invalidated,
                    _ => BioError::Failed("the Keystore refused".into()),
                },
            ),
            Err(e) => Err(BioError::Failed(e.to_string())),
        }
    }
}
