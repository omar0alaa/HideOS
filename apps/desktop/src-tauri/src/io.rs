//! Import and encrypted backup. The parsed import is kept here between
//! preview and apply, so the secrets never pass through the webview.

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
    import::{self, ImportFormat, ImportOptions, ImportPlan, ImportPreview, ImportSummary},
};
use serde::Serialize;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::{
    AppState, blocking,
    dto::{CmdResult, CommandError},
};

#[derive(Default)]
pub struct ImportState {
    next: AtomicU64,
    pending: Mutex<Option<(u64, PathBuf, ImportPlan)>>,
    /// The last file imported from: the only file `shred_import_source` may delete.
    last_source: Mutex<Option<PathBuf>>,
}

impl ImportState {
    /// Called on lock: a parsed import holds secrets.
    pub fn reset(&self) {
        lock(&self.pending).take();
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
        let Some(picked) = app
            .dialog()
            .file()
            .set_title("Import into HideOS")
            .add_filter(
                "Exports and backups",
                &["csv", "json", "xml", "env", "hide", "txt"],
            )
            .add_filter("All files", &["*"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let path = picked
            .into_path()
            .map_err(|e| CommandError::Failed(e.to_string()))?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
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
    *lock(&state.import.last_source) = Some(path);
    Ok(summary)
}

#[tauri::command]
pub fn import_cancel(app: AppHandle) {
    lock(&app.state::<AppState>().import.pending).take();
}

/// Overwrites and deletes the file that was just imported.
#[tauri::command]
pub async fn shred_import_source(app: AppHandle) -> CmdResult<()> {
    blocking(move || {
        let path = lock(&app.state::<AppState>().import.last_source)
            .take()
            .ok_or_else(|| CommandError::Invalid("Nothing to delete.".into()))?;
        import::shred(&path).map_err(|e| CommandError::Failed(format!("Couldn't delete it: {e}")))
    })
    .await
}

/// Asks where to save, then writes an encrypted backup under `password`.
/// Returns the path, or `None` if the user cancelled.
#[tauri::command]
pub async fn export_backup(app: AppHandle, password: String) -> CmdResult<Option<String>> {
    let password = Zeroizing::new(password);
    if password.chars().count() < 8 {
        return Err(CommandError::Invalid("Use at least 8 characters.".into()));
    }
    blocking(move || {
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
        let path = picked
            .into_path()
            .map_err(|e| CommandError::Failed(e.to_string()))?;
        if path.exists() {
            // The dialog already confirmed replacing it.
            fs::remove_file(&path).map_err(|e| CommandError::Failed(e.to_string()))?;
        }
        app.state::<AppState>()
            .with_vault(|v| Ok(v.export_encrypted(&path, &password, KdfParams::default())?))?;
        Ok(Some(path.display().to_string()))
    })
    .await
}
