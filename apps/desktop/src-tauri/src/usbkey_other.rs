//! USB-key unlock is Windows-only: it binds a stick to this PC with DPAPI and
//! the volume's serial number. On other desktops the feature reports itself as
//! off and every command that would turn it on fails with a clear message, so
//! the settings page can still ask for its status.

use chrono::{DateTime, Utc};
use hide_core::crypto;
use serde::Serialize;
use tauri::{AppHandle, State};

use crate::{
    AppState,
    dto::{CmdResult, CommandError},
};

#[derive(Default)]
pub struct UsbKeyState;

impl UsbKeyState {
    pub(crate) fn on_lock(&self) {}
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsbKeyStatus {
    /// A key is set up for this vault.
    enrolled: bool,
    /// It is plugged in right now.
    present: bool,
    /// The stick's name when it was set up.
    label: Option<String>,
    /// When the master password is needed again.
    password_due_at: Option<DateTime<Utc>>,
    password_due: bool,
    lock_on_remove: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriveInfo {
    /// `E:\`, to pass back to `usbkey_enable`.
    path: String,
    label: String,
    removable: bool,
}

fn unsupported() -> CommandError {
    CommandError::Invalid("USB key unlock is only available on Windows.".into())
}

/// Nothing to restore on unlock; the Windows build watches the stick.
pub(crate) fn setup(_app: &AppHandle) {}

/// Nothing to remove on another platform.
pub(crate) fn turn_off(_app: &AppHandle) {}

/// The password was just used; on Windows this restarts the 14-day window.
pub(crate) fn password_verified(_app: &AppHandle, _vault_key: &[u8; crypto::KEY_LEN]) {}

#[tauri::command]
pub async fn usbkey_status(_app: AppHandle) -> CmdResult<UsbKeyStatus> {
    Ok(UsbKeyStatus {
        enrolled: false,
        present: false,
        label: None,
        password_due_at: None,
        password_due: false,
        lock_on_remove: false,
    })
}

/// The drives a key can be put on.
#[tauri::command]
pub async fn usbkey_drives() -> CmdResult<Vec<DriveInfo>> {
    Ok(Vec::new())
}

/// Makes the drive at `drive` (one of [`usbkey_drives`]) this vault's key.
#[tauri::command]
pub async fn usbkey_enable(
    _app: AppHandle,
    _state: State<'_, AppState>,
    _drive: String,
) -> CmdResult<()> {
    Err(unsupported())
}

#[tauri::command]
pub async fn usbkey_disable(_app: AppHandle) -> CmdResult<()> {
    Err(unsupported())
}

#[tauri::command]
pub async fn usbkey_set_lock_on_remove(_app: AppHandle, _enabled: bool) -> CmdResult<bool> {
    Err(unsupported())
}

/// Unlocks with the stick that's plugged in.
#[tauri::command]
pub async fn usbkey_unlock(_app: AppHandle) -> CmdResult<()> {
    Err(unsupported())
}
