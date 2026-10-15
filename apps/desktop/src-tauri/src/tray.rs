//! The system tray icon, and closing the main window to the tray.

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::{
    AppHandle, Emitter, Manager, State,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tauri_plugin_notification::NotificationExt;

use crate::{
    AppState,
    dto::{CmdResult, CommandError},
    palette,
};

pub struct TrayState {
    close_to_tray: AtomicBool,
    /// Whether this run already said it's still running in the tray.
    notified: AtomicBool,
}

impl Default for TrayState {
    fn default() -> Self {
        Self {
            close_to_tray: AtomicBool::new(true),
            notified: AtomicBool::new(false),
        }
    }
}

impl TrayState {
    pub fn close_to_tray(&self) -> bool {
        self.close_to_tray.load(Ordering::SeqCst)
    }
}

pub fn setup(app: &AppHandle) -> tauri::Result<()> {
    app.state::<AppState>()
        .tray
        .close_to_tray
        .store(palette::load_settings(app).close_to_tray, Ordering::SeqCst);

    let open = MenuItem::with_id(app, "open", "Open HideOS", true, None::<&str>)?;
    let search = MenuItem::with_id(app, "search", "Quick search", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Quit HideOS", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &search, &lock, &separator, &quit])?;

    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("HideOS")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => palette::show_main_window(app),
            "search" => palette::toggle(app),
            "lock" => {
                app.state::<AppState>().lock_all();
                let _ = app.emit("vault-locked", "manual");
            }
            "quit" => {
                app.state::<AppState>().lock_all();
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn toggle_main(app: &AppHandle) {
    let Some(main) = app.get_webview_window("main") else {
        return;
    };
    let showing = main.is_visible().unwrap_or(false) && !main.is_minimized().unwrap_or(false);
    if showing {
        hide_main(app);
    } else {
        palette::show_main_window(app);
    }
}

/// Hides the main window to the tray. The first time in a run, says so.
pub fn hide_main(app: &AppHandle) {
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.hide();
    }
    let state = app.state::<AppState>();
    if !state.tray.notified.swap(true, Ordering::SeqCst) {
        let _ = app
            .notification()
            .builder()
            .title("HideOS")
            .body("HideOS is still running in the system tray.")
            .show();
    }
}

#[tauri::command]
pub fn get_close_to_tray(state: State<'_, AppState>) -> bool {
    state.tray.close_to_tray()
}

#[tauri::command]
pub fn set_close_to_tray(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> CmdResult<bool> {
    let mut settings = palette::load_settings(&app);
    settings.close_to_tray = enabled;
    palette::save_settings(&app, &settings)
        .map_err(|e| CommandError::Failed(format!("Couldn't save settings: {e}")))?;
    state.tray.close_to_tray.store(enabled, Ordering::SeqCst);
    Ok(enabled)
}
