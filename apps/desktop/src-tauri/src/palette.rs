//! The quick-search palette: a small always-on-top window toggled by a global
//! hotkey, for copying a secret without switching to the main window.

use std::{fs, io, path::PathBuf, sync::Mutex};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_global_shortcut::GlobalShortcutExt;

use crate::dto::{CmdResult, CommandError};

pub const LABEL: &str = "palette";
pub const DEFAULT_HOTKEY: &str = "ctrl+shift+space";

/// App preferences that aren't secret, so they live outside the vault.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub hotkey: String,
    /// Closing the main window hides it to the tray instead of quitting.
    pub close_to_tray: bool,
    /// Lock after this many seconds without activity.
    pub auto_lock_secs: u64,
    /// Clear a copied secret from the clipboard after this many seconds.
    pub clipboard_clear_secs: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            hotkey: DEFAULT_HOTKEY.into(),
            close_to_tray: true,
            auto_lock_secs: crate::DEFAULT_AUTO_LOCK.as_secs(),
            clipboard_clear_secs: crate::DEFAULT_CLIPBOARD_CLEAR.as_secs(),
        }
    }
}

fn settings_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|d| d.join("settings.json"))
}

pub fn load_settings(app: &AppHandle) -> Settings {
    settings_path(app)
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub(crate) fn save_settings(app: &AppHandle, settings: &Settings) -> io::Result<()> {
    let path = settings_path(app).ok_or_else(|| io::Error::other("no config directory"))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, serde_json::to_vec_pretty(settings)?)
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HotkeyStatus {
    hotkey: String,
    /// Why registration failed, e.g. another app already uses the combination.
    error: Option<String>,
}

#[derive(Default)]
pub struct PaletteState {
    hotkey: Mutex<HotkeyStatus>,
}

fn register(app: &AppHandle, hotkey: &str) -> Result<(), String> {
    let shortcuts = app.global_shortcut();
    let _ = shortcuts.unregister_all();
    shortcuts.register(hotkey).map_err(|e| e.to_string())
}

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    // Hiding when focus leaves is done by the page's `blur` handler: tao's
    // Focused(false) also fires when focus moves into the webview itself, which
    // would hide the palette the moment it opens.
    WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("index.html".into()))
        .title("HideOS Quick Search")
        .inner_size(640.0, 440.0)
        .decorations(false)
        .resizable(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible(false)
        .center()
        .build()?;

    let hotkey = load_settings(app).hotkey;
    let error = register(app, &hotkey).err();
    *app.state::<crate::AppState>()
        .palette
        .hotkey
        .lock()
        .unwrap() = HotkeyStatus { hotkey, error };
    Ok(())
}

pub fn toggle(app: &AppHandle) {
    let Some(window) = app.get_webview_window(LABEL) else {
        return;
    };
    if window.is_visible().unwrap_or(false) {
        let _ = window.hide();
    } else {
        let _ = window.center();
        let _ = window.show();
        let _ = window.set_focus();
        let _ = app.emit_to(LABEL, "palette-shown", ());
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(palette) = app.get_webview_window(LABEL) {
        let _ = palette.hide();
    }
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.unminimize();
        let _ = main.show();
        let _ = main.set_focus();
    }
}

#[tauri::command]
pub fn palette_hide(app: AppHandle) {
    if let Some(window) = app.get_webview_window(LABEL) {
        let _ = window.hide();
    }
}

#[tauri::command]
pub fn show_main(app: AppHandle) {
    show_main_window(&app);
}

#[tauri::command]
pub fn get_hotkey(state: State<'_, crate::AppState>) -> HotkeyStatus {
    state.palette.hotkey.lock().unwrap().clone()
}

/// Switches the global hotkey, keeping the old one if the new one can't be
/// registered.
#[tauri::command]
pub fn set_hotkey(
    app: AppHandle,
    state: State<'_, crate::AppState>,
    hotkey: String,
) -> CmdResult<HotkeyStatus> {
    let hotkey = hotkey.trim().to_lowercase();
    let previous = state.palette.hotkey.lock().unwrap().hotkey.clone();
    if let Err(e) = register(&app, &hotkey) {
        let _ = register(&app, &previous);
        return Err(CommandError::Invalid(format!(
            "Couldn't use {hotkey}: {e}. Another app may already use it."
        )));
    }
    let mut settings = load_settings(&app);
    settings.hotkey = hotkey.clone();
    save_settings(&app, &settings)
        .map_err(|e| CommandError::Failed(format!("Couldn't save settings: {e}")))?;
    let status = HotkeyStatus {
        hotkey,
        error: None,
    };
    *state.palette.hotkey.lock().unwrap() = status.clone();
    Ok(status)
}
