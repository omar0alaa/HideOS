//! Import, encrypted backup, and Google/Apple password CSV export. The parsed
//! import is kept here between preview and apply, so the secrets never pass
//! through the webview; exported CSVs are written straight to the chosen file.

use std::{
    fs,
    io::Read,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use chrono::Local;
use hide_core::{
    KdfParams,
    import::{
        self, ImportFormat, ImportOptions, ImportPlan, ImportPreview, ImportSummary, PasswordCsv,
        PasswordCsvStats,
    },
};
use serde::Serialize;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::{DialogExt, FilePath};
use zeroize::Zeroizing;

use crate::{
    AppState,
    activity::{Event, Kind},
    blocking,
    dto::{CmdResult, CommandError},
};

#[derive(Default)]
pub struct ImportState {
    next: AtomicU64,
    pending: Mutex<Option<(u64, PathBuf, ImportPlan)>>,
    /// The last file imported from: the only file `shred_import_source` may delete.
    last_source: Mutex<Option<PathBuf>>,
    /// The last Google/Apple CSV exported: the only file `shred_password_csv` may delete.
    last_export: Mutex<Option<PathBuf>>,
    /// The file `pick_import_file` last returned: the only one `import_preview` reads.
    picked: Mutex<Option<PathBuf>>,
    /// Android: the picked documents (`content://`) behind the private copies
    /// that were imported, and the document the last CSV went to.
    #[cfg(mobile)]
    documents: Mutex<std::collections::HashMap<PathBuf, String>>,
    #[cfg(mobile)]
    last_export_uri: Mutex<Option<String>>,
    /// Android: the app's cache folder, swept on lock.
    #[cfg(mobile)]
    cache_dir: std::sync::OnceLock<PathBuf>,
}

fn file_name(path: &std::path::Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// A picked file as a path Rust can read, and its name. On Android the
/// picker returns a `content://` document, which is copied into the app's
/// private cache first.
fn readable(app: &AppHandle, picked: FilePath) -> CmdResult<(PathBuf, String)> {
    #[cfg(mobile)]
    if let FilePath::Url(url) = &picked {
        return android::copy_in(app, url.as_str());
    }
    let _ = app;
    let path = picked
        .into_path()
        .map_err(|e| CommandError::Failed(e.to_string()))?;
    let name = file_name(&path);
    Ok((path, name))
}

/// Where to write a file the user chose to save. On Android that's a private
/// temporary file that [`Target::finish`] copies into the chosen document.
enum Target {
    Path(PathBuf),
    #[cfg(mobile)]
    Document {
        uri: String,
        temp: PathBuf,
    },
}

impl Target {
    fn new(app: &AppHandle, picked: FilePath) -> CmdResult<Self> {
        #[cfg(mobile)]
        if let FilePath::Url(url) = &picked {
            return Ok(Target::Document {
                uri: url.to_string(),
                temp: android::temp_file(app)?,
            });
        }
        let _ = app;
        picked
            .into_path()
            .map(Target::Path)
            .map_err(|e| CommandError::Failed(e.to_string()))
    }

    fn write_path(&self) -> &std::path::Path {
        match self {
            Target::Path(p) => p,
            #[cfg(mobile)]
            Target::Document { temp, .. } => temp,
        }
    }

    /// Drops the private temporary copy after a failed write.
    fn discard(&self) {
        match self {
            Target::Path(_) => {}
            #[cfg(mobile)]
            Target::Document { temp, .. } => {
                let _ = import::shred(temp);
            }
        }
    }

    /// Returns what to show as "saved to" and the file's name.
    fn finish(&self, app: &AppHandle) -> CmdResult<(String, String)> {
        let _ = app;
        match self {
            Target::Path(p) => Ok((p.display().to_string(), file_name(p))),
            #[cfg(mobile)]
            Target::Document { uri, temp } => {
                use tauri_plugin_hideos_keystore::KeystoreExt;
                let copied = app.keystore().copy_file_to_uri(temp, uri);
                // The temporary copy may hold plaintext (a CSV): overwrite it.
                let _ = import::shred(temp);
                let name = copied
                    .map_err(|e| CommandError::Failed(format!("Couldn't save the file: {e}")))?;
                Ok((name.clone(), name))
            }
        }
    }
}

impl ImportState {
    /// Called on lock: a parsed import holds secrets.
    pub fn reset(&self) {
        lock(&self.pending).take();
        lock(&self.picked).take();
        #[cfg(mobile)]
        if let Some(dir) = self.cache_dir.get() {
            android::sweep(dir);
            lock(&self.documents).clear();
        }
    }
}

/// Android: removes plaintext copies left in the cache by an interrupted
/// import or export.
#[cfg(mobile)]
pub fn sweep_cache(app: &AppHandle) {
    if let Ok(dir) = app.path().app_cache_dir() {
        android::sweep(&dir);
        let _ = app.state::<AppState>().import.cache_dir.set(dir);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickedFile {
    path: String,
    name: String,
    format: Option<ImportFormat>,
}

#[tauri::command]
pub async fn pick_import_file(app: AppHandle) -> CmdResult<Option<PickedFile>> {
    blocking(move || {
        let dialog = app.dialog().file().set_title("Import into HideOS");
        // Android filters by MIME type, which .hide and .env files don't have.
        #[cfg(desktop)]
        let dialog = dialog
            .add_filter(
                "Exports and backups",
                &["csv", "json", "xml", "env", "hide", "txt"],
            )
            .add_filter("All files", &["*"]);
        let Some(picked) = dialog.blocking_pick_file() else {
            return Ok(None);
        };
        let (path, name) = readable(&app, picked)?;
        *lock(&app.state::<AppState>().import.picked) = Some(path.clone());
        let mut head = Vec::new();
        fs::File::open(&path)
            .and_then(|f| f.take(64 * 1024).read_to_end(&mut head))
            .map_err(|e| CommandError::Failed(format!("Couldn't read the file: {e}")))?;
        let format = import::detect(&name, &head);
        Ok(Some(PickedFile {
            path: path.display().to_string(),
            name,
            format,
        }))
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewResponse {
    token: u64,
    preview: ImportPreview,
}

#[tauri::command]
pub async fn import_preview(
    app: AppHandle,
    path: String,
    format: Option<ImportFormat>,
    password: Option<String>,
    profile: Option<String>,
) -> CmdResult<PreviewResponse> {
    blocking(move || {
        let state = app.state::<AppState>();
        let options = ImportOptions {
            hide_password: password.map(Zeroizing::new),
            profile_name: profile
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty()),
        };
        let path = PathBuf::from(path);
        if lock(&state.import.picked).as_ref() != Some(&path) {
            return Err(CommandError::Invalid("Pick the file again.".into()));
        }
        let plan = import::load(&path, format, &options)?;
        let preview = state.with_vault(|v| Ok(plan.preview(v)))?;
        let token = state.import.next.fetch_add(1, Ordering::SeqCst) + 1;
        *lock(&state.import.pending) = Some((token, path, plan));
        Ok(PreviewResponse { token, preview })
    })
    .await
}

#[tauri::command]
pub fn import_apply(app: AppHandle, token: u64) -> CmdResult<ImportSummary> {
    let state = app.state::<AppState>();
    let (path, plan) = match lock(&state.import.pending).take() {
        Some((t, path, plan)) if t == token => (path, plan),
        _ => {
            return Err(CommandError::Invalid(
                "That import expired; pick the file again.".into(),
            ));
        }
    };
    let summary = state.mutate(|v| Ok(v.import(plan)?))?;
    // The private copy of a picked document has done its job.
    #[cfg(mobile)]
    let _ = import::shred(&path);
    *lock(&state.import.last_source) = Some(path);
    Ok(summary)
}

#[tauri::command]
pub fn import_cancel(app: AppHandle) {
    lock(&app.state::<AppState>().import.pending).take();
    #[cfg(mobile)]
    android::clear_copies(&app);
}

/// Overwrites and deletes the file that was just imported.
#[tauri::command]
pub async fn shred_import_source(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        let path = lock(&app.state::<AppState>().import.last_source)
            .take()
            .ok_or_else(|| CommandError::Invalid("Nothing to delete.".into()))?;
        #[cfg(mobile)]
        if let Some(uri) = lock(&app.state::<AppState>().import.documents).remove(&path) {
            return android::shred_document(&app, &uri);
        }
        import::shred(&path).map_err(|e| CommandError::Failed(format!("Couldn't delete it: {e}")))
    })
    .await
}

/// Asks where to save, then writes an encrypted backup under `password`.
/// Returns the path, or `None` if the user cancelled.
#[tauri::command]
pub async fn export_backup(
    app: AppHandle,
    password: String,
    master: String,
) -> CmdResult<Option<String>> {
    let master = Zeroizing::new(master);
    let password = Zeroizing::new(password);
    if password.chars().count() < 8 {
        return Err(CommandError::Invalid("Use at least 8 characters.".into()));
    }
    blocking(move || {
        // Someone at an unlocked PC could otherwise save the whole vault under a password of their choice.
        app.state::<AppState>()
            .with_vault(|v| Ok(v.verify_password(&master)?))?;
        let Some(picked) = app
            .dialog()
            .file()
            .set_title("Save encrypted backup")
            .set_file_name(format!(
                "HideOS backup {}.hide",
                Local::now().format("%Y-%m-%d")
            ))
            .add_filter("HideOS backup", &["hide"])
            .blocking_save_file()
        else {
            return Ok(None);
        };
        let target = Target::new(&app, picked)?;
        let path = target.write_path();
        if path.exists() {
            // The dialog already confirmed replacing it.
            fs::remove_file(path).map_err(|e| CommandError::Failed(e.to_string()))?;
        }
        let state = app.state::<AppState>();
        let exported = state.with_vault(|v| {
            v.export_encrypted(path, &password, KdfParams::default())?;
            Ok(v.entries().len())
        });
        let count = match exported {
            Ok(count) => count,
            Err(e) => {
                target.discard();
                return Err(e);
            }
        };
        let saved = target.finish(&app)?.0;
        state
            .activity
            .record(Event::new(Kind::ExportBackup).count(count));
        Ok(Some(saved))
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasswordCsvExport {
    path: String,
    name: String,
    stats: PasswordCsvStats,
}

/// Asks where to save, then writes the vault's logins as a plaintext CSV that
/// Google Password Manager or Apple Passwords can import. Returns `None` if
/// the user cancelled.
#[tauri::command]
pub async fn export_password_csv(
    app: AppHandle,
    format: PasswordCsv,
    password: String,
) -> CmdResult<Option<PasswordCsvExport>> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let state = app.state::<AppState>();
        // Every password in plain text is worth a second look at who's asking:
        // the master password is checked before the dialog opens.
        state.with_vault(|v| Ok(v.verify_password(&password)?))?;
        let Some(picked) = app
            .dialog()
            .file()
            .set_title(format!("Save logins for {}", format.label()))
            .set_file_name(format.file_name())
            .add_filter("CSV", &["csv"])
            .blocking_save_file()
        else {
            return Ok(None);
        };
        let target = Target::new(&app, picked)?;
        let (text, stats) = state.with_vault(|v| Ok(v.export_password_csv(format)))?;
        // The dialog already confirmed replacing an existing file.
        if let Err(e) = fs::write(target.write_path(), text.as_bytes()) {
            target.discard();
            return Err(CommandError::Failed(format!("Couldn't save the file: {e}")));
        }
        let (path, name) = target.finish(&app)?;
        state.activity.record(
            Event::new(Kind::ExportPlain)
                .what(&format!("{} CSV", format.label()))
                .count(stats.logins),
        );
        match target {
            Target::Path(p) => *lock(&state.import.last_export) = Some(p),
            #[cfg(mobile)]
            Target::Document { uri, .. } => *lock(&state.import.last_export_uri) = Some(uri),
        }
        Ok(Some(PasswordCsvExport { path, name, stats }))
    })
    .await
}

/// Overwrites and deletes the Google/Apple CSV that was just exported.
#[tauri::command]
pub async fn shred_password_csv(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        #[cfg(mobile)]
        if let Some(uri) = lock(&app.state::<AppState>().import.last_export_uri).take() {
            return android::shred_document(&app, &uri);
        }
        let path = lock(&app.state::<AppState>().import.last_export)
            .take()
            .ok_or_else(|| CommandError::Invalid("Nothing to delete.".into()))?;
        if !path.exists() {
            return Err(CommandError::Invalid(
                "The file is already gone (moved or deleted).".into(),
            ));
        }
        import::shred(&path).map_err(|e| CommandError::Failed(format!("Couldn't delete it: {e}")))
    })
    .await
}

/// The name and bytes of a file the user picked, refused if over `max` bytes.
/// On Android the document is copied into the cache, read, and the copy
/// overwritten.
pub(crate) fn read_picked(
    app: &AppHandle,
    picked: FilePath,
    max: u64,
    too_large: &str,
) -> CmdResult<(String, Zeroizing<Vec<u8>>)> {
    let failed = |e: std::io::Error| CommandError::Failed(format!("Couldn't read the file: {e}"));
    #[cfg(mobile)]
    if let FilePath::Url(url) = &picked {
        let (path, name) = android::copy_document(app, url.as_str())?;
        let read = || -> std::io::Result<Option<Zeroizing<Vec<u8>>>> {
            if fs::metadata(&path)?.len() > max {
                return Ok(None);
            }
            Ok(Some(Zeroizing::new(fs::read(&path)?)))
        };
        let read = read();
        let _ = import::shred(&path);
        return match read.map_err(failed)? {
            Some(bytes) => Ok((name, bytes)),
            None => Err(CommandError::Invalid(too_large.into())),
        };
    }
    let _ = app;
    let path = picked
        .into_path()
        .map_err(|e| CommandError::Failed(e.to_string()))?;
    if fs::metadata(&path).map_err(failed)?.len() > max {
        return Err(CommandError::Invalid(too_large.into()));
    }
    let bytes = Zeroizing::new(fs::read(&path).map_err(failed)?);
    Ok((file_name(&path), bytes))
}

/// Writes `bytes` where the user chose to save; returns the file's name.
pub(crate) fn write_picked(app: &AppHandle, picked: FilePath, bytes: &[u8]) -> CmdResult<String> {
    let target = Target::new(app, picked)?;
    // The dialog already confirmed replacing an existing file.
    if let Err(e) = fs::write(target.write_path(), bytes) {
        target.discard();
        return Err(CommandError::Failed(format!("Couldn't save the file: {e}")));
    }
    Ok(target.finish(app)?.1)
}

/// Android's system picker hands out `content://` documents; Rust reads and
/// writes private copies in the app's cache folder instead.
#[cfg(mobile)]
mod android {
    use std::{fs, path::PathBuf};

    use hide_core::import;
    use tauri::{AppHandle, Manager};
    use tauri_plugin_hideos_keystore::KeystoreExt;

    use super::lock;
    use crate::{
        AppState,
        dto::{CmdResult, CommandError},
    };

    fn dir(app: &AppHandle, name: &str) -> CmdResult<PathBuf> {
        let dir = app
            .path()
            .app_cache_dir()
            .map_err(|e| CommandError::Failed(e.to_string()))?
            .join(name);
        fs::create_dir_all(&dir).map_err(|e| CommandError::Failed(e.to_string()))?;
        Ok(dir)
    }

    fn random_name() -> CmdResult<String> {
        let bytes = hide_core::crypto::random_array::<8>()?;
        Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
    }

    /// Plaintext copies from an interrupted import, export or attachment.
    pub(super) fn sweep(cache: &std::path::Path) {
        for name in ["import", "export", "attach"] {
            if let Ok(entries) = fs::read_dir(cache.join(name)) {
                for entry in entries.flatten() {
                    let _ = import::shred(&entry.path());
                }
            }
        }
    }

    /// Overwrites and removes every earlier copy: only one import at a time.
    pub(super) fn clear_copies(app: &AppHandle) {
        if let Ok(dir) = dir(app, "import")
            && let Ok(entries) = fs::read_dir(&dir)
        {
            for entry in entries.flatten() {
                let _ = import::shred(&entry.path());
            }
        }
        lock(&app.state::<AppState>().import.documents).clear();
    }

    pub(super) fn copy_in(app: &AppHandle, uri: &str) -> CmdResult<(PathBuf, String)> {
        clear_copies(app);
        let path = dir(app, "import")?.join(random_name()?);
        let name = app
            .keystore()
            .copy_uri_to_file(uri, &path)
            .map_err(|e| CommandError::Failed(format!("Couldn't read the file: {e}")))?;
        lock(&app.state::<AppState>().import.documents).insert(path.clone(), uri.to_owned());
        Ok((path, name))
    }

    /// A private copy of a picked document, for the caller to read and shred.
    pub(super) fn copy_document(app: &AppHandle, uri: &str) -> CmdResult<(PathBuf, String)> {
        let path = dir(app, "attach")?.join(random_name()?);
        let name = app
            .keystore()
            .copy_uri_to_file(uri, &path)
            .map_err(|e| CommandError::Failed(format!("Couldn't read the file: {e}")))?;
        Ok((path, name))
    }

    pub(super) fn temp_file(app: &AppHandle) -> CmdResult<PathBuf> {
        Ok(dir(app, "export")?.join(random_name()?))
    }

    pub(super) fn shred_document(app: &AppHandle, uri: &str) -> CmdResult<()> {
        match app.keystore().shred_uri(uri) {
            Ok(true) => Ok(()),
            Ok(false) => Err(CommandError::Invalid(
                "It was overwritten, but the app that holds it didn't let HideOS delete it. Delete it in your Files app."
                    .into(),
            )),
            Err(e) => Err(CommandError::Failed(format!("Couldn't delete it: {e}"))),
        }
    }
}
