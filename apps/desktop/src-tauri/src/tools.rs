//! 2FA codes, key templates and QR import.

use hide_core::{KeyTemplate, TotpCode, TotpConfig, Uuid, templates};
use serde::Serialize;
use tauri::{AppHandle, State};
use tauri_plugin_opener::OpenerExt;

#[cfg(desktop)]
use crate::blocking;
use crate::{
    AppState,
    dto::{CmdResult, CommandError},
    find,
};

/// The current code. Polled by the UI, so it doesn't count as activity.
#[tauri::command]
pub fn totp_code(state: State<'_, AppState>, id: Uuid) -> CmdResult<TotpCode> {
    state.with_vault_quiet(|v| {
        let totp = find(v, id)?
            .totp()
            .ok_or_else(|| CommandError::Invalid("This entry has no 2FA secret.".into()))?;
        Ok(totp.now()?)
    })
}

#[tauri::command]
pub fn key_templates() -> Vec<KeyTemplate> {
    templates::TEMPLATES.to_vec()
}

/// Opens a provider's key management page. Only catalog URLs can be opened,
/// so the webview can't use this to launch arbitrary links.
#[tauri::command]
pub fn open_manage_page(app: AppHandle, provider: String) -> CmdResult<()> {
    let template = templates::for_provider(&provider)
        .ok_or_else(|| CommandError::Invalid(format!("No known page for {provider}.")))?;
    app.opener()
        .open_url(template.manage_url, None::<&str>)
        .map_err(|e| CommandError::Failed(format!("Couldn't open the browser: {e}")))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScannedTotp {
    uri: String,
    issuer: String,
    account: String,
}

fn scanned_totp(content: &str) -> CmdResult<ScannedTotp> {
    let config = TotpConfig::parse_uri(content)?;
    Ok(ScannedTotp {
        uri: content.to_owned(),
        issuer: config.issuer.clone(),
        account: config.account.clone(),
    })
}

/// A QR code the phone's camera read, checked like a clipboard scan.
#[tauri::command]
pub fn parse_totp_qr(content: String) -> CmdResult<ScannedTotp> {
    let content = content.trim();
    if !content.starts_with("otpauth://") {
        return Err(CommandError::Invalid(
            "That QR code isn't a 2FA setup code.".into(),
        ));
    }
    scanned_totp(content)
}

/// Reads a 2FA QR code from a screenshot on the clipboard (e.g. Win+Shift+S).
#[cfg(desktop)]
#[tauri::command]
pub async fn scan_qr_from_clipboard() -> CmdResult<ScannedTotp> {
    blocking(|| {
        let (width, height, luma) = hide_clipboard::image_luma()
            .map_err(|e| CommandError::Failed(format!("Couldn't read the clipboard: {e}")))?
            .ok_or_else(|| {
                CommandError::Invalid(
                    "Copy a screenshot of the QR code first (Win+Shift+S), then try again.".into(),
                )
            })?;
        let mut image =
            rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| luma[y * width + x]);
        for grid in image.detect_grids() {
            let Ok((_, content)) = grid.decode() else {
                continue;
            };
            if content.starts_with("otpauth://") {
                return scanned_totp(&content);
            }
        }
        Err(CommandError::Invalid(
            "No 2FA QR code found in the clipboard image.".into(),
        ))
    })
    .await
}
