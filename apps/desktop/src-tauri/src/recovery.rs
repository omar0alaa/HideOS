//! The recovery code: 30 characters that can replace a forgotten master
//! password. Setting it up, showing it again or turning it off asks for the
//! master password; using it happens on the unlock screen.

use hide_core::Vault;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::{
    AppState,
    activity::{self, Event, Kind, Method, Opened},
    blocking, check_new_password,
    dto::{CmdResult, CommandError},
    keyfile::{self, with_key_file},
};

fn code_error(e: hide_core::Error) -> CommandError {
    match e {
        hide_core::Error::WrongRecoveryCode => CommandError::Invalid(
            "That isn't this vault's recovery code. Check it and try again.".into(),
        ),
        hide_core::Error::NoRecovery => {
            CommandError::Invalid("No recovery code was set up for this vault.".into())
        }
        e => e.into(),
    }
}

/// Whether the open vault has a recovery code.
#[tauri::command]
pub fn recovery_status(state: State<'_, AppState>) -> CmdResult<bool> {
    state.with_vault(|v| Ok(v.recovery_code().is_some()))
}

/// Checks the master password and makes a new recovery code, replacing any
/// earlier one. Returns it, to show once.
#[tauri::command]
pub async fn recovery_enable(app: AppHandle, password: String) -> CmdResult<String> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let code = with_key_file(&app, |v| {
            v.verify_password(&password)?;
            v.enable_recovery()
        })?;
        activity::record(&app, Event::new(Kind::RecoveryOn));
        Ok(code)
    })
    .await
}

/// Checks the master password and returns the recovery code.
#[tauri::command]
pub async fn recovery_show(app: AppHandle, password: String) -> CmdResult<String> {
    let password = Zeroizing::new(password);
    blocking(move || {
        with_key_file(&app, |v| {
            v.verify_password(&password)?;
            v.recovery_code()
                .map(str::to_owned)
                .ok_or_else(|| hide_core::Error::Field("No recovery code is set up.".into()))
        })
    })
    .await
}

/// Checks the master password and removes the recovery code.
#[tauri::command]
pub async fn recovery_disable(app: AppHandle, password: String) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    blocking(move || {
        with_key_file(&app, |v| {
            v.verify_password(&password)?;
            v.disable_recovery()
        })?;
        activity::record(&app, Event::new(Kind::RecoveryOff));
        Ok(())
    })
    .await
}

/// Whether `code` opens the vault, before asking for a new password.
/// Changes nothing.
#[tauri::command]
pub async fn recovery_check(app: AppHandle, code: String) -> CmdResult<()> {
    let code = Zeroizing::new(code);
    blocking(move || {
        Vault::open_with_recovery(&app.state::<AppState>().path, &code)
            .map(drop)
            .map_err(code_error)
    })
    .await
}

/// Opens the vault with the recovery code, sets `password` as the new master
/// password and unlocks. The vault gets a new key, so PIN, Windows Hello,
/// fingerprint unlock and any key file are turned off.
#[tauri::command]
pub async fn recovery_unlock(app: AppHandle, code: String, password: String) -> CmdResult<()> {
    let (code, password) = (Zeroizing::new(code), Zeroizing::new(password));
    check_new_password(&password)?;
    blocking(move || {
        let state = app.state::<AppState>();
        let mut vault = Vault::open_with_recovery(&state.path, &code).map_err(code_error)?;
        vault.set_password_after_recovery(&password)?;
        keyfile::quick_unlock_off(&app, &vault.vault_key_bytes());
        keyfile::remember(&app, None);
        crate::set_unlocked(&app, vault, Opened::Unlocked(Method::RecoveryCode));
        activity::record(&app, Event::new(Kind::PasswordChanged));
        Ok(())
    })
    .await
}
