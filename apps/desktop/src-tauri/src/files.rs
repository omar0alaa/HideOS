//! Encrypting a file or folder into one file that gives nothing away, and
//! opening it again ([`hide_core::filecrypt`]). Rust does the file work on a
//! blocking thread and reports `file-progress` events; the webview sees
//! paths, names and sizes. The only secret it handles is a password typed
//! for a file: a key kept in the vault never leaves Rust.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use hide_core::{
    Entry, EntryKind, SecretString, Uuid, Vault,
    crypto::KEY_LEN,
    filecrypt::{self, Lock},
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;
use zeroize::Zeroizing;

use crate::{
    AppState,
    activity::{self, Event, Kind},
    blocking,
    dto::{CmdResult, CommandError},
};

const PROGRESS_EVENT: &str = "file-progress";
const MIN_FILE_PASSWORD_LEN: usize = 8;

/// The one encrypt or decrypt that runs at a time, and its Cancel switch.
pub(crate) struct Jobs {
    running: Mutex<Option<Arc<AtomicBool>>>,
}

static JOBS: Jobs = Jobs::new();
static HANDED: Mutex<Handed> = Mutex::new(Handed::new());

/// What a path is used as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// A file or folder to encrypt.
    Source,
    /// An encrypted file to open.
    Encrypted,
    /// Where an encrypted file is written.
    Target,
    /// Where an opened file is put.
    Folder,
    /// What an encrypt or decrypt wrote, for "Show in folder".
    Result,
}

/// The paths this session handed out: picked in a dialog, made from one
/// that was, or written by a job. The file commands act on these only, so
/// the webview can't point them anywhere else. Paths are compared exactly as
/// they were handed out: no normalising that could let `..` through.
pub(crate) struct Handed {
    paths: Vec<(Role, String)>,
}

impl Handed {
    pub(crate) const fn new() -> Self {
        Self { paths: Vec::new() }
    }

    pub(crate) fn add(&mut self, role: Role, path: &str) {
        if !self.allows(role, path) {
            self.paths.push((role, path.to_owned()));
        }
    }

    pub(crate) fn allows(&self, role: Role, path: &str) -> bool {
        self.paths.iter().any(|(r, p)| *r == role && p == path)
    }

    pub(crate) fn clear(&mut self) {
        self.paths.clear();
    }
}

fn handed() -> std::sync::MutexGuard<'static, Handed> {
    HANDED.lock().unwrap_or_else(|p| p.into_inner())
}

fn hand_out(role: Role, path: &str) {
    handed().add(role, path);
}

/// `path` as the UI gets it, handed out as `role`.
fn handed_string(role: Role, path: &Path) -> String {
    let path = path.display().to_string();
    hand_out(role, &path);
    path
}

/// Refuses a path the user didn't pick (or this session didn't produce).
fn check(role: Role, path: &str) -> CmdResult<()> {
    if handed().allows(role, path) {
        return Ok(());
    }
    Err(CommandError::Invalid(
        match role {
            Role::Folder => "Pick the folder again.",
            _ => "Pick the file again.",
        }
        .into(),
    ))
}

/// Forgets every handed-out path; called when the vault locks.
pub(crate) fn on_lock() {
    handed().clear();
}

impl Jobs {
    const fn new() -> Self {
        Self {
            running: Mutex::new(None),
        }
    }

    fn running(&self) -> std::sync::MutexGuard<'_, Option<Arc<AtomicBool>>> {
        self.running.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Starts a job; it ends when the returned guard is dropped.
    pub(crate) fn start(&self) -> CmdResult<Job<'_>> {
        let mut running = self.running();
        if running.is_some() {
            return Err(CommandError::Invalid(
                "Another file is being encrypted or decrypted. Wait for it to finish.".into(),
            ));
        }
        let cancel = Arc::new(AtomicBool::new(false));
        *running = Some(cancel.clone());
        Ok(Job { jobs: self, cancel })
    }

    pub(crate) fn cancel(&self) {
        if let Some(cancel) = self.running().as_ref() {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}

pub(crate) struct Job<'a> {
    jobs: &'a Jobs,
    cancel: Arc<AtomicBool>,
}

impl Drop for Job<'_> {
    fn drop(&mut self) {
        *self.jobs.running() = None;
    }
}

/// Turns the core's byte counts into at most one report per percent, and
/// answers each with whether to go on (`false` once Cancel was pressed).
pub(crate) struct Meter<F: FnMut(u64, u64)> {
    total: u64,
    cancel: Arc<AtomicBool>,
    shown: Option<u64>,
    report: F,
}

impl<F: FnMut(u64, u64)> Meter<F> {
    pub(crate) fn new(total: u64, cancel: Arc<AtomicBool>, report: F) -> Self {
        Self {
            total,
            cancel,
            shown: None,
            report,
        }
    }

    pub(crate) fn tick(&mut self, done: u64) -> bool {
        if self.cancel.load(Ordering::Relaxed) {
            return false;
        }
        // A folder's total is a guess: never past 100%.
        let done = done.min(self.total);
        let percent = match self.total {
            0 => 100,
            total => (u128::from(done) * 100 / u128::from(total)) as u64,
        };
        if self.shown != Some(percent) {
            self.shown = Some(percent);
            (self.report)(done, self.total);
        }
        true
    }
}

#[derive(Clone, Serialize)]
struct Progress {
    done: u64,
    total: u64,
}

/// A meter that tells the UI and keeps the vault from locking while the
/// user waits.
fn meter(app: &AppHandle, total: u64, cancel: Arc<AtomicBool>) -> Meter<impl FnMut(u64, u64)> {
    let app = app.clone();
    Meter::new(total, cancel, move |done, total| {
        app.state::<AppState>().touch();
        let _ = app.emit(PROGRESS_EVENT, Progress { done, total });
    })
}

fn file_error(e: hide_core::Error, with_password: bool) -> CommandError {
    use hide_core::Error;
    let invalid = |m: &str| CommandError::Invalid(m.into());
    match e {
        Error::WrongFileKey if with_password => invalid("That password doesn't open this file."),
        Error::WrongFileKey => invalid("This key doesn't open that file."),
        Error::FileDamaged => invalid("This file is damaged or incomplete, so it can't be opened."),
        Error::NewerFile => {
            invalid("This file was made by a newer version of HideOS. Update HideOS to open it.")
        }
        Error::FileTooLarge => invalid("That's too large to encrypt."),
        Error::BadFileName => invalid("That name is too long to keep inside the encrypted file."),
        Error::Io(e) => CommandError::Failed(format!("Couldn't read or write the file: {e}")),
        e => e.into(),
    }
}

/// A picked file or folder.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Picked {
    path: String,
    name: String,
    size: u64,
    folder: bool,
    /// The folder it's in: where an opened file goes unless the user picks another.
    parent: Option<String>,
}

impl Picked {
    /// Describes a picked path and hands it out as `role`; an encrypted
    /// file's folder is handed out too, as the default place to open it.
    fn of(path: &Path, role: Role) -> Self {
        let picked = Self {
            path: path.display().to_string(),
            name: display_name(path),
            size: filecrypt::source_size(path),
            folder: path.is_dir(),
            parent: path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.display().to_string()),
        };
        let mut handed = handed();
        handed.add(role, &picked.path);
        if role == Role::Encrypted
            && let Some(parent) = &picked.parent
        {
            handed.add(Role::Folder, parent);
        }
        picked
    }
}

fn display_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

fn into_path(picked: tauri_plugin_dialog::FilePath) -> CmdResult<PathBuf> {
    picked
        .into_path()
        .map_err(|e| CommandError::Failed(format!("Couldn't use that location: {e}")))
}

/// Asks for a file, or with `folder` a folder, to encrypt.
#[tauri::command]
pub async fn file_pick_source(app: AppHandle, folder: bool) -> CmdResult<Option<Picked>> {
    blocking(move || {
        let dialog = app.dialog().file();
        let picked = if folder {
            dialog
                .set_title("Choose a folder to encrypt")
                .blocking_pick_folder()
        } else {
            dialog
                .set_title("Choose a file to encrypt")
                .blocking_pick_file()
        };
        picked
            .map(into_path)
            .transpose()
            .map(|p| p.as_deref().map(|p| Picked::of(p, Role::Source)))
    })
    .await
}

/// Asks for an encrypted file to open.
#[tauri::command]
pub async fn file_pick_encrypted(app: AppHandle) -> CmdResult<Option<Picked>> {
    blocking(move || {
        app.dialog()
            .file()
            .set_title("Choose an encrypted file")
            .blocking_pick_file()
            .map(into_path)
            .transpose()
            .map(|p| p.as_deref().map(|p| Picked::of(p, Role::Encrypted)))
    })
    .await
}

/// `encrypted-1a2b3c4d.bin`: says nothing about what's inside.
fn neutral_name() -> CmdResult<String> {
    let id = hide_core::crypto::random_array::<4>()?;
    Ok(format!(
        "encrypted-{}.bin",
        id.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}

/// Where an encrypted copy of `source` goes unless the user picks another
/// place: beside it, under a name that gives nothing away.
#[tauri::command]
pub fn file_default_target(source: String) -> CmdResult<String> {
    check(Role::Source, &source)?;
    let source = PathBuf::from(source);
    let dir = source.parent().unwrap_or(Path::new("."));
    for _ in 0..16 {
        let path = dir.join(neutral_name()?);
        if !path.exists() {
            return Ok(handed_string(Role::Target, &path));
        }
    }
    Err(CommandError::Failed("Couldn't find a free name.".into()))
}

/// Asks where to save the encrypted file, starting from `suggested`.
#[tauri::command]
pub async fn file_pick_target(app: AppHandle, suggested: String) -> CmdResult<Option<String>> {
    blocking(move || {
        let suggested = PathBuf::from(suggested);
        let mut dialog = app
            .dialog()
            .file()
            .set_title("Save the encrypted file")
            .set_file_name(display_name(&suggested));
        if let Some(dir) = suggested.parent().filter(|d| d.is_dir()) {
            dialog = dialog.set_directory(dir);
        }
        dialog
            .blocking_save_file()
            .map(into_path)
            .transpose()
            .map(|p| p.map(|p| handed_string(Role::Target, &p)))
    })
    .await
}

/// Asks for a folder to put an opened file in, starting at `start`.
#[tauri::command]
pub async fn file_pick_folder(app: AppHandle, start: Option<String>) -> CmdResult<Option<String>> {
    blocking(move || {
        let mut dialog = app.dialog().file().set_title("Choose where to put it");
        if let Some(dir) = start.map(PathBuf::from).filter(|d| d.is_dir()) {
            dialog = dialog.set_directory(dir);
        }
        dialog
            .blocking_pick_folder()
            .map(into_path)
            .transpose()
            .map(|p| p.map(|p| handed_string(Role::Folder, &p)))
    })
    .await
}

fn key_hex(key: &[u8; KEY_LEN]) -> Zeroizing<String> {
    let mut hex = Zeroizing::new(String::with_capacity(KEY_LEN * 2));
    for byte in key {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

fn key_bytes(hex: &str) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    let hex = hex.trim();
    if hex.len() != KEY_LEN * 2 || !hex.is_ascii() {
        return None;
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(key)
}

/// A file key in the vault.
pub(crate) struct VaultKey {
    id: Uuid,
    title: String,
    key: Zeroizing<[u8; KEY_LEN]>,
}

fn vault_keys(vault: &Vault) -> Vec<VaultKey> {
    vault
        .entries()
        .iter()
        .filter_map(|e| match &e.kind {
            EntryKind::FileKey { key, .. } => key_bytes(key.expose()).map(|key| VaultKey {
                id: e.id,
                title: e.title.clone(),
                key,
            }),
            _ => None,
        })
        .collect()
}

/// Which of `keys` opens `source`: `prefer` first, then the rest in order.
/// `None` means none does, and it's time to ask for a password. Each try is
/// quick: a key needs no Argon2 run.
pub(crate) fn find_key(
    source: &Path,
    keys: &[VaultKey],
    prefer: Option<Uuid>,
) -> hide_core::Result<Option<usize>> {
    let mut order: Vec<usize> = (0..keys.len()).collect();
    order.sort_by_key(|&i| Some(keys[i].id) != prefer);
    for i in order {
        if filecrypt::opens(source, &Lock::Key(&keys[i].key))? {
            return Ok(Some(i));
        }
    }
    Ok(None)
}

/// A title for a new file key: the original's name, made unique.
fn free_title(vault: &Vault, name: &str) -> String {
    if vault.find_by_title(name).is_none() {
        return name.to_owned();
    }
    (2..)
        .map(|n| format!("{name} ({n})"))
        .find(|t| vault.find_by_title(t).is_none())
        .expect("some number is free")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Encrypted {
    path: String,
    file_bytes: u64,
    /// The new file key, for "My HideOS vault".
    entry_id: Option<Uuid>,
    entry_title: Option<String>,
}

/// Encrypts `source` (a file or folder) into the new file `dest`, with
/// `password`, or without one under a new key kept in the vault. `None` if
/// cancelled; nothing is left behind then.
#[tauri::command]
pub async fn file_encrypt(
    app: AppHandle,
    source: String,
    dest: String,
    password: Option<String>,
) -> CmdResult<Option<Encrypted>> {
    let password = password.map(Zeroizing::new);
    if let Some(p) = &password
        && p.chars().count() < MIN_FILE_PASSWORD_LEN
    {
        return Err(CommandError::Invalid(format!(
            "Use at least {MIN_FILE_PASSWORD_LEN} characters."
        )));
    }
    check(Role::Source, &source)?;
    check(Role::Target, &dest)?;
    blocking(move || {
        let state = app.state::<AppState>();
        let (source, dest) = (PathBuf::from(source), PathBuf::from(dest));
        if !source.exists() {
            return Err(CommandError::Invalid("That file or folder isn't there any more.".into()));
        }
        if dest.exists() {
            return Err(CommandError::Invalid(
                "There's already a file with that name. Choose another.".into(),
            ));
        }
        if source.is_dir() && dest.starts_with(&source) {
            return Err(CommandError::Invalid(
                "Save it outside the folder you're encrypting.".into(),
            ));
        }
        if password.is_none() {
            // The key has to be kept: fail now rather than after the work.
            state.with_vault(|_| Ok(()))?;
        }
        let job = JOBS.start()?;
        let name = display_name(&source);
        let total = filecrypt::source_size(&source);
        let key = filecrypt::new_key()?;
        let lock = match &password {
            Some(p) => Lock::Password(p),
            None => Lock::Key(&key),
        };
        let mut meter = meter(&app, total, job.cancel.clone());
        let sealed = match filecrypt::encrypt(&source, &dest, &lock, &mut |done| meter.tick(done))
        {
            Err(hide_core::Error::Cancelled) => return Ok(None),
            result => result.map_err(|e| file_error(e, password.is_some()))?,
        };
        let mut entry = None;
        if password.is_none() {
            let kept = state.mutate(|v| {
                let title = free_title(v, &name);
                let mut new = Entry::new(&title, EntryKind::file_key(&key_hex(&key), &name, total)?);
                new.notes = SecretString::new(format!("Encrypted file: {}", display_name(&dest)));
                Ok((v.add(new)?, title))
            });
            match kept {
                Ok(kept) => entry = Some(kept),
                Err(e) => {
                    // Without its key the file opens for nobody.
                    let _ = std::fs::remove_file(&dest);
                    return Err(match e {
                        CommandError::Locked => CommandError::Invalid(
                            "HideOS locked before the key was saved, so nothing was kept. Unlock and try again."
                                .into(),
                        ),
                        e => e,
                    });
                }
            }
        }
        activity::record(&app, Event::new(Kind::FileEncrypted).what(&name));
        Ok(Some(Encrypted {
            path: handed_string(Role::Result, &dest),
            file_bytes: sealed.file_bytes,
            entry_title: entry.as_ref().map(|(_, t)| t.clone()),
            entry_id: entry.map(|(id, _)| id),
        }))
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyMatch {
    id: Uuid,
    title: String,
}

/// Which file key in the vault opens `source` (trying `prefer` first), so no
/// password is needed. `None` if none does.
#[tauri::command]
pub async fn file_match_key(
    app: AppHandle,
    source: String,
    prefer: Option<Uuid>,
) -> CmdResult<Option<KeyMatch>> {
    check(Role::Encrypted, &source)?;
    blocking(move || {
        let keys = app.state::<AppState>().with_vault(|v| Ok(vault_keys(v)))?;
        let found =
            find_key(Path::new(&source), &keys, prefer).map_err(|e| file_error(e, false))?;
        Ok(found.map(|i| KeyMatch {
            id: keys[i].id,
            title: keys[i].title.clone(),
        }))
    })
    .await
}

/// Whether `password` opens `source`, before asking where to put it.
#[tauri::command]
pub async fn file_check_password(source: String, password: String) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    check(Role::Encrypted, &source)?;
    blocking(
        move || match filecrypt::opens(Path::new(&source), &Lock::Password(&password)) {
            Ok(true) => Ok(()),
            Ok(false) => Err(file_error(hide_core::Error::WrongFileKey, true)),
            Err(e) => Err(file_error(e, true)),
        },
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Decrypted {
    path: String,
    name: String,
    folder: bool,
}

/// Opens `source` into the folder `dest_dir`, with the vault's file key
/// `key` or with `password`. `None` if cancelled.
#[tauri::command]
pub async fn file_decrypt(
    app: AppHandle,
    source: String,
    dest_dir: String,
    key: Option<Uuid>,
    password: Option<String>,
) -> CmdResult<Option<Decrypted>> {
    let password = password.map(Zeroizing::new);
    check(Role::Encrypted, &source)?;
    check(Role::Folder, &dest_dir)?;
    blocking(move || {
        let source = PathBuf::from(source);
        let key = match key {
            Some(id) => Some(app.state::<AppState>().with_vault(|v| {
                match &crate::find(v, id)?.kind {
                    EntryKind::FileKey { key, .. } => key_bytes(key.expose()),
                    _ => None,
                }
                .ok_or_else(|| CommandError::Invalid("That entry isn't a file key.".into()))
            })?),
            None => None,
        };
        let lock = match (&key, &password) {
            (Some(key), _) => Lock::Key(key),
            (None, Some(password)) => Lock::Password(password),
            (None, None) => {
                return Err(CommandError::Invalid("Enter the file's password.".into()));
            }
        };
        let job = JOBS.start()?;
        let total = std::fs::metadata(&source).map(|m| m.len()).unwrap_or(0);
        let mut meter = meter(&app, total, job.cancel.clone());
        let opened = match filecrypt::decrypt(&source, Path::new(&dest_dir), &lock, &mut |done| {
            meter.tick(done)
        }) {
            Err(hide_core::Error::Cancelled) => return Ok(None),
            result => result.map_err(|e| file_error(e, key.is_none()))?,
        };
        let name = display_name(&opened.path);
        activity::record(&app, Event::new(Kind::FileDecrypted).what(&name));
        Ok(Some(Decrypted {
            path: handed_string(Role::Result, &opened.path),
            name,
            folder: opened.folder,
        }))
    })
    .await
}

/// Stops the running encrypt or decrypt.
#[tauri::command]
pub fn file_cancel() {
    JOBS.cancel();
}

/// Shows `path`, something this session encrypted or decrypted, in Explorer.
#[tauri::command]
pub fn file_reveal(app: AppHandle, path: String) -> CmdResult<()> {
    check(Role::Result, &path)?;
    app.opener()
        .reveal_item_in_dir(path)
        .map_err(|e| CommandError::Failed(format!("Couldn't open the folder: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(n: usize) -> Vec<VaultKey> {
        (0..n)
            .map(|i| VaultKey {
                id: Uuid::new_v4(),
                title: format!("key {i}"),
                key: filecrypt::new_key().unwrap(),
            })
            .collect()
    }

    fn sealed(dir: &Path, lock: &Lock) -> PathBuf {
        let plain = dir.join("taxes.txt");
        std::fs::write(&plain, b"the numbers").unwrap();
        let out = dir.join(neutral_name().unwrap());
        filecrypt::encrypt(&plain, &out, lock, &mut |_| true).unwrap();
        out
    }

    #[test]
    fn the_vault_key_that_fits_is_found() {
        let dir = tempfile::tempdir().unwrap();
        let keys = keys(3);
        let file = sealed(dir.path(), &Lock::Key(&keys[1].key));
        assert_eq!(find_key(&file, &keys, None).unwrap(), Some(1));
        assert_eq!(find_key(&file, &keys, Some(keys[2].id)).unwrap(), Some(1));
        assert_eq!(find_key(&file, &keys, Some(keys[1].id)).unwrap(), Some(1));
        // The right key opens it.
        let out = dir.path().join("out");
        let opened =
            filecrypt::decrypt(&file, &out, &Lock::Key(&keys[1].key), &mut |_| true).unwrap();
        assert_eq!(std::fs::read(opened.path).unwrap(), b"the numbers");
    }

    #[test]
    fn no_fitting_key_means_asking_for_a_password() {
        let dir = tempfile::tempdir().unwrap();
        let file = sealed(dir.path(), &Lock::Password("file-password"));
        assert_eq!(find_key(&file, &keys(2), None).unwrap(), None);
        assert_eq!(find_key(&file, &[], None).unwrap(), None);
        // Something HideOS never made, even a tiny one, is just "no key".
        let other = dir.path().join("photo.jpg");
        std::fs::write(&other, b"\xff\xd8\xff").unwrap();
        assert_eq!(find_key(&other, &keys(1), None).unwrap(), None);
        assert!(find_key(&dir.path().join("missing"), &keys(1), None).is_err());
    }

    #[test]
    fn the_meter_reports_each_percent_once_and_cancels() {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut seen = Vec::new();
        let mut meter = Meter::new(1000, cancel.clone(), |done, total| seen.push((done, total)));
        for done in [0, 1, 5, 10, 11, 500, 2000] {
            assert!(meter.tick(done));
        }
        cancel.store(true, Ordering::Relaxed);
        assert!(!meter.tick(600));
        drop(meter);
        // 1 and 5 round down to 0%; a folder's guess is capped at its total.
        assert_eq!(seen, [(0, 1000), (10, 1000), (500, 1000), (1000, 1000)]);
    }

    #[test]
    fn cancelling_stops_the_work_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("big.bin");
        std::fs::write(&plain, vec![7u8; 1 << 20]).unwrap();
        let out = dir.path().join("out.bin");
        let cancel = Arc::new(AtomicBool::new(false));
        let mut reports = 0;
        let mut meter = Meter::new(1 << 20, cancel.clone(), |done, _| {
            reports += 1;
            // Cancel pressed halfway.
            if done >= 1 << 19 {
                cancel.store(true, Ordering::Relaxed);
            }
        });
        let key = filecrypt::new_key().unwrap();
        let result = filecrypt::encrypt(&plain, &out, &Lock::Key(&key), &mut |d| meter.tick(d));
        assert!(matches!(result, Err(hide_core::Error::Cancelled)));
        drop(meter);
        assert!(reports > 1);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "only the original"
        );
    }

    #[test]
    fn only_handed_out_paths_are_allowed() {
        let mut handed = Handed::new();
        let file = r"C:\Users\me\Documents\taxes.pdf";
        assert!(!handed.allows(Role::Source, file));
        handed.add(Role::Source, file);
        assert!(handed.allows(Role::Source, file));
        // Picked as one thing, not usable as another.
        assert!(!handed.allows(Role::Target, file));
        assert!(!handed.allows(Role::Result, file));
        handed.add(Role::Folder, r"C:\Users\me\Documents");
        // Exactly as handed out: no case folding, separators or `..` tricks.
        for made_up in [
            r"c:\users\me\documents",
            r"C:\Users\me\Documents\",
            "C:/Users/me/Documents",
            r"C:\Users\me\Documents\..\..\Windows",
            r"C:\Users\me\Documents\sub",
            r"C:\Users\me\Desktop\..\Documents",
        ] {
            assert!(!handed.allows(Role::Folder, made_up), "{made_up}");
        }
        assert!(handed.allows(Role::Folder, r"C:\Users\me\Documents"));
        handed.add(Role::Source, file);
        assert_eq!(handed.paths.len(), 2, "no duplicates");
        handed.clear();
        assert!(!handed.allows(Role::Source, file));
    }

    #[test]
    fn one_job_at_a_time() {
        let jobs = Jobs::new();
        let job = jobs.start().unwrap();
        assert!(jobs.start().is_err());
        jobs.cancel();
        assert!(job.cancel.load(Ordering::Relaxed));
        drop(job);
        let again = jobs.start().unwrap();
        assert!(!again.cancel.load(Ordering::Relaxed));
    }

    #[test]
    fn keys_round_trip_as_hex_and_titles_stay_unique() {
        let key = filecrypt::new_key().unwrap();
        let hex = key_hex(&key);
        assert_eq!(hex.len(), 64);
        assert_eq!(*key_bytes(&hex).unwrap(), *key);
        assert!(key_bytes("abc").is_none());
        assert!(key_bytes(&"zz".repeat(32)).is_none());

        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(
            dir.path().join("v.hide"),
            "master-pw-1234",
            hide_core::KdfParams::new(1024, 1, 1).unwrap(),
        )
        .unwrap();
        assert_eq!(free_title(&vault, "taxes.pdf"), "taxes.pdf");
        let kind = EntryKind::file_key(&hex, "taxes.pdf", 1).unwrap();
        vault.add(Entry::new("taxes.pdf", kind.clone())).unwrap();
        assert_eq!(free_title(&vault, "taxes.pdf"), "taxes.pdf (2)");
        assert_eq!(vault_keys(&vault).len(), 1);
        assert_eq!(*vault_keys(&vault)[0].key, *key);
    }
}
