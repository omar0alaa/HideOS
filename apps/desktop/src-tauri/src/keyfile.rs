//! A key file the vault needs besides the master password. Only where it was
//! last found is remembered (in the settings file); the file itself is read
//! when needed and never reaches the webview.
//!
//! PIN, Windows Hello and fingerprint unlock hold the vault key, so they
//! don't need the key file. A vault opened that way can't check its master
//! password without it, though, so every check of the master password while
//! unlocked goes through [`with_key_file`], which fetches the file from where
//! it was last found when the vault asks for it.

use std::path::{Component, Path, PathBuf};

use hide_core::{KeyFile, Vault};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::{
    AppState,
    activity::{self, Event, Kind, Method, Opened},
    blocking,
    dto::{CmdResult, CommandError},
    palette, pin,
};

pub(crate) const DEFAULT_NAME: &str = "HideOS vault.hidekey";
/// Tells the UI to offer "Choose your key file".
const NEEDED_EVENT: &str = "key-file-needed";
const NEEDED: &str = "Connect or choose your key file, then try again.";

/// Why a check that needs the key file didn't happen.
#[derive(Debug)]
pub(crate) enum Failure {
    /// The vault uses a key file, doesn't hold it, and it isn't where it was
    /// last found.
    KeyFileNeeded,
    Core(hide_core::Error),
}

/// Runs `f` on `vault`. If the vault asks for its key file, hands it the one
/// at `remembered` and runs `f` again. `f` must check the master password
/// before it changes anything: a missing key file stops it right there.
///
/// A vault unlocked with the password already holds its key file, so the
/// remembered one is only read when needed and never replaces it.
pub(crate) fn run<T>(
    vault: &mut Vault,
    remembered: Option<&Path>,
    mut f: impl FnMut(&mut Vault) -> hide_core::Result<T>,
) -> Result<T, Failure> {
    match f(vault) {
        Err(hide_core::Error::KeyFileRequired) => {}
        other => return other.map_err(Failure::Core),
    }
    let key_file = remembered
        .and_then(|path| KeyFile::load(path).ok())
        .ok_or(Failure::KeyFileNeeded)?;
    vault.provide_key_file(&key_file);
    match f(vault) {
        // Can't happen once it was given one, but never loop on it.
        Err(hide_core::Error::KeyFileRequired) => Err(Failure::KeyFileNeeded),
        other => other.map_err(Failure::Core),
    }
}

/// [`run`] on the open vault, with the key file from where it was last found.
/// Use it for everything that checks the master password while unlocked.
pub(crate) fn with_key_file<T>(
    app: &AppHandle,
    f: impl FnMut(&mut Vault) -> hide_core::Result<T>,
) -> CmdResult<T> {
    let remembered = remembered(app);
    let outcome = app
        .state::<AppState>()
        .with_vault(|v| Ok(run(v, remembered.as_deref(), f)))?;
    match outcome {
        Ok(out) => Ok(out),
        Err(Failure::KeyFileNeeded) => {
            let _ = app.emit(NEEDED_EVENT, ());
            Err(CommandError::Invalid(NEEDED.into()))
        }
        Err(Failure::Core(e)) => Err(e.into()),
    }
}

/// Checks the master password of the open vault, e.g. before an export.
pub(crate) fn verify_password(app: &AppHandle, password: &str) -> CmdResult<()> {
    with_key_file(app, |v| v.verify_password(password))
}

/// After the vault got a new key (new password, key file added or removed):
/// every quick unlock that stored the old key is turned off.
pub(crate) fn quick_unlock_off(app: &AppHandle, vault_key: &[u8; hide_core::crypto::KEY_LEN]) {
    pin::password_verified(app, vault_key);
    #[cfg(desktop)]
    crate::hello::turn_off(app);
    #[cfg(desktop)]
    crate::usbkey::turn_off(app);
    #[cfg(mobile)]
    crate::fingerprint::turn_off(app);
}

fn remembered(app: &AppHandle) -> Option<PathBuf> {
    palette::load_settings(app).key_file.map(PathBuf::from)
}

/// Remembers where the key file is, or (`None`) forgets it.
pub(crate) fn remember(app: &AppHandle, path: Option<&Path>) {
    let mut settings = palette::load_settings(app);
    settings.key_file = path.map(|p| p.display().to_string());
    if let Err(e) = palette::save_settings(app, &settings) {
        eprintln!("HideOS: couldn't remember the key file's place: {e}");
    }
}

/// Whether `a` and `b` are on the same drive, as far as their paths tell
/// (`C:` and `c:`, or the same network share). `false` if they don't say.
pub(crate) fn same_drive(a: &Path, b: &Path) -> bool {
    let drive = |p: &Path| match p.components().next() {
        Some(Component::Prefix(prefix)) => {
            Some(prefix.as_os_str().to_string_lossy().to_lowercase())
        }
        _ => None,
    };
    matches!((drive(a), drive(b)), (Some(x), Some(y)) if x == y)
}

fn load(path: &Path) -> CmdResult<KeyFile> {
    KeyFile::load(path).map_err(|e| match e {
        hide_core::Error::Io(e) if e.kind() == std::io::ErrorKind::NotFound => {
            CommandError::Invalid(
                "That key file isn't there. Connect the drive it's on, or choose it again.".into(),
            )
        }
        hide_core::Error::BadKeyFile => {
            CommandError::Invalid("That isn't a HideOS key file.".into())
        }
        e => CommandError::Failed(format!("Couldn't read the key file: {e}")),
    })
}

/// How the unlock screen should look: whether the vault has a recovery code
/// and whether it needs a key file (with its remembered place, if the file
/// is still there). Reads the files' headers only.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlockOptions {
    recovery: bool,
    key_file: bool,
    key_file_path: Option<String>,
}

#[tauri::command]
pub fn unlock_options(app: AppHandle, state: State<'_, AppState>) -> UnlockOptions {
    let key_file = Vault::needs_key_file(&state.path).unwrap_or(false);
    UnlockOptions {
        recovery: Vault::has_recovery(&state.path),
        key_file,
        key_file_path: remembered(&app)
            .filter(|p| key_file && p.is_file())
            .map(|p| p.display().to_string()),
    }
}

/// Asks for the key file. Returns its path, or `None` if cancelled.
#[tauri::command]
pub async fn keyfile_pick(app: AppHandle) -> CmdResult<Option<String>> {
    blocking(move || {
        let mut dialog = app
            .dialog()
            .file()
            .set_title("Choose your key file")
            .add_filter("HideOS key file", &["hidekey"])
            .add_filter("All files", &["*"]);
        if let Some(dir) = remembered(&app).and_then(|p| p.parent().map(Path::to_path_buf))
            && dir.is_dir()
        {
            dialog = dialog.set_directory(dir);
        }
        let Some(picked) = dialog.blocking_pick_file() else {
            return Ok(None);
        };
        let path = picked
            .into_path()
            .map_err(|e| CommandError::Failed(format!("Couldn't open that file: {e}")))?;
        Ok(Some(path.display().to_string()))
    })
    .await
}

/// Unlocks a vault that needs a key file: the password and the file at `key_file`.
#[tauri::command]
pub async fn unlock_with_key_file(
    app: AppHandle,
    password: String,
    key_file: String,
) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let state = app.state::<AppState>();
        let path = PathBuf::from(&key_file);
        let key = load(&path)?;
        let vault = Vault::open_with_key_file(&state.path, &password, &key).inspect_err(|e| {
            if matches!(e, hide_core::Error::WrongPassword) {
                state
                    .activity
                    .record(Event::new(activity::Kind::WrongPassword));
            }
        })?;
        remember(&app, Some(&path));
        // Restarts the PIN's 3-day window.
        pin::password_verified(&app, &vault.vault_key_bytes());
        crate::set_unlocked(&app, vault, Opened::Unlocked(Method::Password));
        Ok(())
    })
    .await
}

/// Hands the open vault the key file at `key_file`, for a vault unlocked
/// without it, and remembers where it is. It's checked with the next
/// master password.
#[tauri::command]
pub async fn keyfile_use(app: AppHandle, key_file: String) -> CmdResult<()> {
    blocking(move || {
        let path = PathBuf::from(&key_file);
        let key = load(&path)?;
        app.state::<AppState>().with_vault(|v| {
            if !v.uses_key_file() {
                return Err(CommandError::Invalid(
                    "This vault doesn't use a key file.".into(),
                ));
            }
            v.provide_key_file(&key);
            Ok(())
        })?;
        remember(&app, Some(&path));
        Ok(())
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyFileStatus {
    on: bool,
    /// Where it was last found.
    path: Option<String>,
    /// Whether it's there now.
    found: bool,
}

#[tauri::command]
pub fn keyfile_status(app: AppHandle, state: State<'_, AppState>) -> CmdResult<KeyFileStatus> {
    let on = state.with_vault(|v| Ok(v.uses_key_file()))?;
    let path = remembered(&app).filter(|_| on);
    Ok(KeyFileStatus {
        on,
        found: path.as_deref().is_some_and(Path::is_file),
        path: path.map(|p| p.display().to_string()),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AddedKeyFile {
    path: String,
    /// On the vault's drive: losing that drive loses both.
    same_drive: bool,
}

/// Checks the master password, asks where to save a new key file, writes it
/// and makes the vault need it. `None` if the user cancelled.
#[tauri::command]
pub async fn keyfile_add(app: AppHandle, password: String) -> CmdResult<Option<AddedKeyFile>> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let state = app.state::<AppState>();
        verify_password(&app, &password)?;
        if state.with_vault(|v| Ok(v.uses_key_file()))? {
            return Err(CommandError::Invalid(
                "This vault already has a key file.".into(),
            ));
        }
        let Some(picked) = app
            .dialog()
            .file()
            .set_title("Save your key file")
            .set_file_name(DEFAULT_NAME)
            .add_filter("HideOS key file", &["hidekey"])
            .blocking_save_file()
        else {
            return Ok(None);
        };
        let path = picked
            .into_path()
            .map_err(|e| CommandError::Failed(format!("Couldn't save there: {e}")))?;
        if path.exists() {
            return Err(CommandError::Invalid(
                "There's already a file with that name. HideOS doesn't replace it; choose another name."
                    .into(),
            ));
        }
        let key = KeyFile::generate()?;
        key.save(&path)
            .map_err(|e| CommandError::Failed(format!("Couldn't save the key file: {e}")))?;
        let vault_key = with_key_file(&app, |v| {
            v.set_key_file(&password, Some(&key))?;
            Ok(v.vault_key_bytes())
        })
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&path);
        })?;
        remember(&app, Some(&path));
        quick_unlock_off(&app, &vault_key);
        activity::record(&app, Event::new(Kind::KeyFileOn));
        Ok(Some(AddedKeyFile {
            same_drive: same_drive(&path, &state.path),
            path: path.display().to_string(),
        }))
    })
    .await
}

/// Checks the master password (and the key file) and stops needing the key file.
#[tauri::command]
pub async fn keyfile_remove(app: AppHandle, password: String) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let vault_key = with_key_file(&app, |v| {
            if !v.uses_key_file() {
                return Err(hide_core::Error::Field(
                    "This vault doesn't use a key file.".into(),
                ));
            }
            v.set_key_file(&password, None)?;
            Ok(v.vault_key_bytes())
        })?;
        remember(&app, None);
        quick_unlock_off(&app, &vault_key);
        activity::record(&app, Event::new(Kind::KeyFileOff));
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hide_core::KdfParams;

    fn fast() -> KdfParams {
        KdfParams::new(1024, 1, 1).unwrap()
    }

    /// A vault that uses a key file, its key file's path, and the vault as
    /// PIN or Windows Hello open it: with the vault key, without the file.
    fn key_file_vault(dir: &Path) -> (PathBuf, PathBuf, Vault) {
        let path = dir.join("vault.hide");
        let key_path = dir.join(DEFAULT_NAME);
        let mut vault = Vault::create(&path, "master-pw-1234", fast()).unwrap();
        let key = KeyFile::generate().unwrap();
        key.save(&key_path).unwrap();
        vault.set_key_file("master-pw-1234", Some(&key)).unwrap();
        let by_pin = Vault::open_with_key(&path, &vault.vault_key_bytes()).unwrap();
        (path, key_path, by_pin)
    }

    fn verify(vault: &mut Vault, remembered: Option<&Path>, pw: &str) -> Result<(), Failure> {
        run(vault, remembered, |v| v.verify_password(pw))
    }

    #[test]
    fn a_vault_without_a_key_file_never_reads_one() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(dir.path().join("v.hide"), "master-pw-1234", fast()).unwrap();
        let nowhere = dir.path().join("missing.hidekey");
        assert!(verify(&mut vault, Some(&nowhere), "master-pw-1234").is_ok());
        assert!(matches!(
            verify(&mut vault, None, "wrong-pw"),
            Err(Failure::Core(hide_core::Error::WrongPassword))
        ));
    }

    #[test]
    fn opened_without_it_the_remembered_file_is_fetched() {
        let dir = tempfile::tempdir().unwrap();
        let (_, key_path, mut by_pin) = key_file_vault(dir.path());
        assert!(verify(&mut by_pin, Some(&key_path), "master-pw-1234").is_ok());
        // It holds the file now, so it works after the drive is gone too.
        std::fs::remove_file(&key_path).unwrap();
        assert!(verify(&mut by_pin, Some(&key_path), "master-pw-1234").is_ok());
        assert!(matches!(
            verify(&mut by_pin, None, "wrong-pw"),
            Err(Failure::Core(hide_core::Error::WrongPassword))
        ));
    }

    #[test]
    fn a_missing_or_wrong_file_asks_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, mut by_pin) = key_file_vault(dir.path());
        let elsewhere = dir.path().join("elsewhere.hidekey");
        assert!(matches!(
            verify(&mut by_pin, None, "master-pw-1234"),
            Err(Failure::KeyFileNeeded)
        ));
        assert!(matches!(
            verify(&mut by_pin, Some(&elsewhere), "master-pw-1234"),
            Err(Failure::KeyFileNeeded)
        ));
        // Something that isn't a key file at the remembered place.
        std::fs::write(&elsewhere, "hello").unwrap();
        assert!(matches!(
            verify(&mut by_pin, Some(&elsewhere), "master-pw-1234"),
            Err(Failure::KeyFileNeeded)
        ));
        // Another vault's key file fails like a wrong password.
        let other = dir.path().join("other.hidekey");
        KeyFile::generate().unwrap().save(&other).unwrap();
        assert!(matches!(
            verify(&mut by_pin, Some(&other), "master-pw-1234"),
            Err(Failure::Core(hide_core::Error::WrongPassword))
        ));
    }

    #[test]
    fn a_held_key_file_is_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key_path, _) = key_file_vault(dir.path());
        let key = KeyFile::load(&key_path).unwrap();
        let mut vault = Vault::open_with_key_file(&path, "master-pw-1234", &key).unwrap();
        let other = dir.path().join("other.hidekey");
        KeyFile::generate().unwrap().save(&other).unwrap();
        assert!(verify(&mut vault, Some(&other), "master-pw-1234").is_ok());
    }

    #[test]
    fn changing_the_password_fetches_it_too() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key_path, mut by_pin) = key_file_vault(dir.path());
        run(&mut by_pin, Some(&key_path), |v| {
            v.change_password("master-pw-1234", "new-master-pw", None)
        })
        .unwrap();
        let key = KeyFile::load(&key_path).unwrap();
        assert!(Vault::open_with_key_file(&path, "new-master-pw", &key).is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn drives_compare_by_their_letter_or_share() {
        let p = |s: &str| PathBuf::from(s);
        assert!(same_drive(
            &p(r"C:\Users\me\vault.hide"),
            &p(r"c:\keys\a.hidekey")
        ));
        assert!(!same_drive(&p(r"C:\vault.hide"), &p(r"E:\a.hidekey")));
        assert!(same_drive(
            &p(r"\\nas\home\vault.hide"),
            &p(r"\\NAS\home\keys\a.hidekey")
        ));
        assert!(!same_drive(&p(r"keys\a.hidekey"), &p(r"keys\b.hidekey")));
    }
}
