//! Copying secrets, and clearing them again: `hide-clipboard` on the desktop,
//! the Keystore plugin on Android (which flags copies as sensitive, so
//! Android 13+ doesn't show them in its clipboard preview).

use std::time::Duration;

/// How long a copied secret stays, unless the user picked otherwise.
pub(crate) const DEFAULT_CLEAR_AFTER: Duration = Duration::from_secs(30);

#[cfg(desktop)]
mod imp {
    pub(crate) fn setup(_app: &tauri::AppHandle) {}

    pub(crate) fn copy_secret(secret: &str) -> Result<(), String> {
        hide_clipboard::copy_secret(secret).map_err(|e| e.to_string())
    }

    /// Clears the clipboard if it still holds `secret`.
    pub(crate) fn clear_if_unchanged(secret: &str) {
        let _ = hide_clipboard::clear_if_unchanged(secret);
    }
}

#[cfg(mobile)]
mod imp {
    use std::sync::OnceLock;

    use tauri::AppHandle;
    use tauri_plugin_hideos_keystore::KeystoreExt;

    /// Locking clears the clipboard from places that have no `AppHandle`.
    static APP: OnceLock<AppHandle> = OnceLock::new();

    pub(crate) fn setup(app: &AppHandle) {
        let _ = APP.set(app.clone());
    }

    pub(crate) fn copy_secret(secret: &str) -> Result<(), String> {
        let app = APP.get().ok_or("the app isn't ready")?;
        app.keystore()
            .copy_sensitive(secret)
            .map_err(|e| e.to_string())
    }

    /// Android doesn't let a background app read the clipboard, so this
    /// clears our last copy unless something else was copied since (see
    /// `KeystorePlugin.clearClipboard`).
    pub(crate) fn clear_if_unchanged(_secret: &str) {
        if let Some(app) = APP.get() {
            let _ = app.keystore().clear_clipboard();
        }
    }
}

pub(crate) use imp::*;
