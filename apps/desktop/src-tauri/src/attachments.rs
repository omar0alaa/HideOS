//! Files attached to entries. The webview only sees names and sizes: Rust
//! reads the picked file and writes the saved copy, the way `io` handles
//! import and export.

use hide_core::{Uuid, attachment::MAX_ATTACHMENT_SIZE};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::DialogExt;

use crate::{
    AppState, blocking,
    dto::{AttachmentDto, CmdResult, CommandError},
    find, io,
};

/// Asks for a file and attaches it to entry `id`. `None` if the user cancelled.
#[tauri::command]
pub async fn attachment_add(app: AppHandle, id: Uuid) -> CmdResult<Option<AttachmentDto>> {
    blocking(move || {
        let state = app.state::<AppState>();
        // Fail before the dialog if the entry is gone.
        state.with_vault(|v| find(v, id).map(drop))?;
        let Some(picked) = app
            .dialog()
            .file()
            .set_title("Attach a file")
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let (name, bytes) = io::read_picked(
            &app,
            picked,
            MAX_ATTACHMENT_SIZE,
            "That file is over 1 MB, the most an attachment can be.",
        )?;
        state.mutate(|v| {
            let added = v.add_attachment(id, &name, &bytes)?;
            Ok(find(v, id)?.attachment(added).map(AttachmentDto::from))
        })
    })
    .await
}

/// Asks where to save, then writes a copy of the attachment there. Returns
/// the saved file's name, or `None` if the user cancelled.
#[tauri::command]
pub async fn attachment_save(
    app: AppHandle,
    id: Uuid,
    attachment: Uuid,
) -> CmdResult<Option<String>> {
    blocking(move || {
        let state = app.state::<AppState>();
        let name = state.with_vault(|v| {
            find(v, id)?
                .attachment(attachment)
                .map(|a| a.name.clone())
                .ok_or_else(gone)
        })?;
        let Some(picked) = app
            .dialog()
            .file()
            .set_title("Save a copy")
            .set_file_name(&name)
            .blocking_save_file()
        else {
            return Ok(None);
        };
        let (_, bytes) = state.with_vault(|v| Ok(v.read_attachment(id, attachment)?))?;
        io::write_picked(&app, picked, &bytes).map(Some)
    })
    .await
}

#[tauri::command]
pub fn attachment_remove(state: State<'_, AppState>, id: Uuid, attachment: Uuid) -> CmdResult<()> {
    state.mutate(|v| {
        find(v, id)?;
        v.remove_attachment(id, attachment)
            .map(drop)
            .map_err(Into::into)
    })
}

fn gone() -> CommandError {
    CommandError::Invalid("That attachment no longer exists.".into())
}
