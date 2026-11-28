//! The Trash and restoring from the vault's own backups. Both stay on this
//! device; what they bring back reaches the other devices on the next sync.

use chrono::{DateTime, Utc};
use hide_core::{BackupInfo, RestoreMode, RestoreSummary, TrashReason, Uuid};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

use crate::{
    AppState, blocking,
    dto::{CmdResult, EntrySummary},
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrashItem {
    id: Uuid,
    title: String,
    kind: &'static str,
    subtitle: String,
    trashed_at: DateTime<Utc>,
    reason: TrashReason,
}

/// What's in the Trash, newest first.
#[tauri::command]
pub fn trash_list(state: State<'_, AppState>) -> CmdResult<Vec<TrashItem>> {
    state.with_vault(|v| {
        let mut items: Vec<TrashItem> = v
            .trash()
            .iter()
            .map(|t| {
                let summary = EntrySummary::from(&t.entry);
                TrashItem {
                    id: summary.id,
                    title: summary.title,
                    kind: summary.kind,
                    subtitle: summary.subtitle,
                    trashed_at: t.trashed_at,
                    reason: t.reason,
                }
            })
            .collect();
        items.reverse();
        Ok(items)
    })
}

/// Brings an entry back; returns its title, which changes if another entry took it.
#[tauri::command]
pub fn trash_restore(state: State<'_, AppState>, id: Uuid) -> CmdResult<String> {
    state.mutate(|v| Ok(v.restore_from_trash(id)?))
}

#[tauri::command]
pub fn trash_delete(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.mutate(|v| Ok(v.delete_from_trash(id)?))
}

#[tauri::command]
pub fn trash_empty(state: State<'_, AppState>) -> CmdResult<usize> {
    state.mutate(|v| Ok(v.empty_trash()))
}

/// The copies kept next to the vault, newest first.
#[tauri::command]
pub async fn backups_list(app: AppHandle) -> CmdResult<Vec<BackupInfo>> {
    blocking(move || app.state::<AppState>().with_vault(|v| Ok(v.backups()?))).await
}

/// Restores from one of those copies: with `replace`, the vault goes back to
/// it; without, only what's missing comes back. The save keeps the current
/// file as a backup first.
#[tauri::command]
pub async fn backups_restore(
    app: AppHandle,
    file_name: String,
    replace: bool,
    password: String,
) -> CmdResult<RestoreSummary> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let state = app.state::<AppState>();
        // This can take entries out of the vault on every device: someone at
        // an unlocked PC has to know the master password too.
        state.with_vault(|v| Ok(v.verify_password(&password)?))?;
        let mode = if replace {
            RestoreMode::Replace
        } else {
            RestoreMode::Missing
        };
        state.mutate(|v| Ok(v.restore_backup(&file_name, mode)?))
    })
    .await
}
