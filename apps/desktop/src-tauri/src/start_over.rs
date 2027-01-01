//! "Forgot your master password? Start over": sets the vault aside and lets
//! the app make a new, empty one.
//!
//! Nothing here opens the old vault. It can't: without the master password,
//! a recovery code or a quick unlock that still works, nobody can, and that
//! is the point of encrypting it. The old vault is only moved into a folder
//! beside where it was and kept for [`KEEP_DAYS`] days, still encrypted, so
//! a password remembered in time brings everything back
//! ([`start_over_undo`]).
//!
//! Everything this device kept for the old vault goes at once: PIN, Windows
//! Hello, fingerprint and USB key unlock, the remembered key file, and the
//! paired browsers, phones and PC. A new vault has a new key, so none of
//! them could work with it, and it must not take over their files.

use std::{
    ffi::{OsStr, OsString},
    fs, io,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tauri::{AppHandle, Manager};

use crate::{
    AppState, blocking,
    dto::{CmdResult, CommandError},
    keyfile, pin,
};

/// How long a vault that was set aside is kept.
const KEEP_DAYS: u64 = 30;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
/// `vault.hide` → `vault.hide.forgotten`, the folder the old vault waits in.
const FOLDER_SUFFIX: &str = ".forgotten";
/// Holds when the vault was set aside, in seconds since 1970.
const SINCE_FILE: &str = "set-aside";

fn folder(vault: &Path) -> PathBuf {
    let mut name = vault.as_os_str().to_owned();
    name.push(FOLDER_SUFFIX);
    PathBuf::from(name)
}

/// The vault file and what the vault keeps beside it (its recovery code and
/// backups): every name in its folder that starts with the vault's.
fn vault_files(vault: &Path) -> io::Result<Vec<OsString>> {
    let (Some(dir), Some(name)) = (vault.parent(), vault.file_name()) else {
        return Err(io::Error::other("the vault has no folder"));
    };
    let aside = folder(vault);
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let file = entry.file_name();
        if file.as_encoded_bytes().starts_with(name.as_encoded_bytes())
            && Some(file.as_os_str()) != aside.file_name()
        {
            names.push(file);
        }
    }
    Ok(names)
}

/// Moves each of `names` from `from` to `to`. If one can't be moved, those
/// already moved go back and the error is returned.
fn move_all(names: &[OsString], from: &Path, to: &Path) -> io::Result<()> {
    for (done, name) in names.iter().enumerate() {
        if let Err(e) = fs::rename(from.join(name), to.join(name)) {
            for name in &names[..done] {
                let _ = fs::rename(to.join(name), from.join(name));
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Sets the vault at `vault` aside, replacing one set aside earlier.
fn set_aside(vault: &Path, now: SystemTime) -> io::Result<()> {
    let dir = vault
        .parent()
        .ok_or_else(|| io::Error::other("the vault has no folder"))?;
    let names = vault_files(vault)?;
    let aside = folder(vault);
    if aside.exists() {
        fs::remove_dir_all(&aside)?;
    }
    fs::create_dir(&aside)?;
    if let Err(e) = move_all(&names, dir, &aside) {
        let _ = fs::remove_dir(&aside);
        return Err(e);
    }
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    // Without it the folder's own date is used.
    let _ = fs::write(aside.join(SINCE_FILE), since.to_string());
    Ok(())
}

/// Puts a vault that was set aside back where it was. Refuses if a vault is
/// there now.
fn put_back(vault: &Path) -> io::Result<()> {
    let dir = vault
        .parent()
        .ok_or_else(|| io::Error::other("the vault has no folder"))?;
    let aside = folder(vault);
    if vault.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "there is a vault already",
        ));
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&aside)? {
        let name = entry?.file_name();
        if name != OsStr::new(SINCE_FILE) {
            names.push(name);
        }
    }
    move_all(&names, &aside, dir)?;
    fs::remove_dir_all(&aside)
}

fn set_aside_at(aside: &Path) -> Option<SystemTime> {
    fs::read_to_string(aside.join(SINCE_FILE))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .map(|secs| UNIX_EPOCH + Duration::from_secs(secs))
        .or_else(|| fs::metadata(aside).and_then(|m| m.modified()).ok())
}

/// Whole days a vault set aside is still kept (at least 1), `None` if there
/// is none or its time is up.
fn days_left_at(vault: &Path, now: SystemTime) -> Option<u32> {
    let aside = folder(vault);
    if !aside.is_dir() {
        return None;
    }
    // A clock set back doesn't make it last longer than a full term.
    let kept = now
        .duration_since(set_aside_at(&aside)?)
        .unwrap_or_default();
    let left = (DAY * KEEP_DAYS as u32).checked_sub(kept)?;
    (!left.is_zero()).then(|| left.as_secs().div_ceil(DAY.as_secs()) as u32)
}

pub(crate) fn days_left(vault: &Path) -> Option<u32> {
    days_left_at(vault, SystemTime::now())
}

fn purge_if_old_at(vault: &Path, now: SystemTime) {
    let aside = folder(vault);
    if aside.is_dir() && days_left_at(vault, now).is_none() {
        let _ = fs::remove_dir_all(aside);
    }
}

/// Deletes a vault that was set aside more than [`KEEP_DAYS`] days ago.
/// Called when the app starts.
pub(crate) fn purge_if_old(vault: &Path) {
    purge_if_old_at(vault, SystemTime::now());
}

/// Drops what this device kept for the vault that is going or coming back:
/// none of it fits another vault key, and pairings are never taken over.
fn forget_device_state(app: &AppHandle) {
    pin::turn_off(app);
    #[cfg(desktop)]
    crate::hello::turn_off(app);
    #[cfg(desktop)]
    crate::usbkey::turn_off(app);
    #[cfg(mobile)]
    crate::fingerprint::turn_off(app);
    keyfile::remember(app, None);
    #[cfg(desktop)]
    crate::browser::forget(app);
    #[cfg(desktop)]
    crate::sync::forget(app);
    #[cfg(mobile)]
    crate::phone_sync::forget_pairing(app);
}

fn failed(what: &str, e: io::Error) -> CommandError {
    CommandError::Failed(format!("{what}: {e}"))
}

/// Sets the vault aside, so the app offers to create a new one. Asks for
/// nothing: whoever can run this could delete the vault file just as well,
/// and it reveals nothing.
#[tauri::command]
pub async fn start_over(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        let state = app.state::<AppState>();
        if !state.path.exists() {
            return Err(CommandError::Invalid(
                "There is no vault to replace.".into(),
            ));
        }
        state.lock_all();
        set_aside(&state.path, SystemTime::now())
            .map_err(|e| failed("Couldn't set the vault aside", e))?;
        forget_device_state(&app);
        Ok(())
    })
    .await
}

/// Brings back the vault that [`start_over`] set aside, while no new vault
/// has been created. It is locked as it was: its master password, or its
/// recovery code, opens it.
#[tauri::command]
pub async fn start_over_undo(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        let state = app.state::<AppState>();
        if days_left(&state.path).is_none() {
            return Err(CommandError::Invalid(
                "There is no earlier vault to bring back.".into(),
            ));
        }
        if state.path.exists() {
            return Err(CommandError::Invalid(
                "You already created a new vault.".into(),
            ));
        }
        put_back(&state.path).map_err(|e| failed("Couldn't bring the vault back", e))?;
        Ok(())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn world() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault.hide");
        fs::write(&vault, b"sealed").unwrap();
        fs::write(dir.path().join("vault.hide.recovery"), b"code").unwrap();
        fs::create_dir(dir.path().join("vault.hide.backups")).unwrap();
        fs::write(dir.path().join("vault.hide.backups/rev1.hide"), b"older").unwrap();
        fs::write(dir.path().join("settings.json"), b"{}").unwrap();
        (dir, vault)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn sets_the_vault_and_its_sidecars_aside() {
        let (dir, vault) = world();
        set_aside(&vault, SystemTime::now()).unwrap();
        assert_eq!(names(dir.path()), ["settings.json", "vault.hide.forgotten"]);
        assert_eq!(
            names(&folder(&vault)),
            [
                "set-aside",
                "vault.hide",
                "vault.hide.backups",
                "vault.hide.recovery"
            ]
        );
        assert_eq!(days_left(&vault), Some(30));
    }

    #[test]
    fn puts_everything_back() {
        let (dir, vault) = world();
        let before = names(dir.path());
        set_aside(&vault, SystemTime::now()).unwrap();
        put_back(&vault).unwrap();
        assert_eq!(names(dir.path()), before);
        assert_eq!(fs::read(&vault).unwrap(), b"sealed");
        assert_eq!(
            fs::read(dir.path().join("vault.hide.backups/rev1.hide")).unwrap(),
            b"older"
        );
        assert_eq!(days_left(&vault), None);
    }

    #[test]
    fn wont_put_back_over_a_new_vault() {
        let (_dir, vault) = world();
        set_aside(&vault, SystemTime::now()).unwrap();
        fs::write(&vault, b"new").unwrap();
        assert!(put_back(&vault).is_err());
        assert_eq!(fs::read(&vault).unwrap(), b"new");
        assert_eq!(
            fs::read(folder(&vault).join("vault.hide")).unwrap(),
            b"sealed"
        );
    }

    #[test]
    fn starting_over_again_replaces_the_one_set_aside() {
        let (_dir, vault) = world();
        set_aside(&vault, SystemTime::now()).unwrap();
        fs::write(&vault, b"second").unwrap();
        set_aside(&vault, SystemTime::now()).unwrap();
        assert_eq!(names(&folder(&vault)), ["set-aside", "vault.hide"]);
        assert_eq!(
            fs::read(folder(&vault).join("vault.hide")).unwrap(),
            b"second"
        );
    }

    #[test]
    fn kept_for_thirty_days_then_deleted() {
        let (_dir, vault) = world();
        let start = SystemTime::now();
        set_aside(&vault, start).unwrap();
        assert_eq!(days_left_at(&vault, start + DAY / 2), Some(30));
        assert_eq!(days_left_at(&vault, start + DAY * 29 + DAY / 2), Some(1));
        purge_if_old_at(&vault, start + DAY * 29 + DAY / 2);
        assert!(folder(&vault).is_dir());
        assert_eq!(days_left_at(&vault, start + DAY * 30), None);
        purge_if_old_at(&vault, start + DAY * 30);
        assert!(!folder(&vault).exists());
        // A clock set back can't stretch it past a full term.
        set_aside_again(&vault, start);
        assert_eq!(days_left_at(&vault, start - DAY * 90), Some(30));
    }

    fn set_aside_again(vault: &Path, at: SystemTime) {
        fs::write(vault, b"again").unwrap();
        set_aside(vault, at).unwrap();
    }

    #[test]
    fn nothing_set_aside_means_nothing_to_keep_or_purge() {
        let (dir, vault) = world();
        assert_eq!(days_left(&vault), None);
        purge_if_old(&vault);
        assert!(put_back(&vault).is_err());
        assert_eq!(names(dir.path()).len(), 4);
    }
}
