//! The SSH agent signs over Windows named pipes; Unix sockets aren't wired up
//! yet. Elsewhere the feature reports itself unsupported, so Settings hides it
//! and `SSH_AUTH_SOCK` stays whatever the user already had.

use serde::Serialize;
use tauri::{AppHandle, State};

use crate::{AppState, dto::CmdResult};

#[derive(Default)]
pub struct SshAgentState;

pub(crate) fn setup(_app: &AppHandle) {}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshAgentStatus {
    supported: bool,
    enabled: bool,
    /// The pipes being served.
    pipes: Vec<String>,
    /// HideOS's own pipe, for `SSH_AUTH_SOCK` or `IdentityAgent`.
    pipe: &'static str,
    openssh_pipe: &'static str,
    openssh_taken: bool,
    error: Option<String>,
    /// Keys on offer; `None` while locked.
    keys: Option<usize>,
}

fn status() -> SshAgentStatus {
    SshAgentStatus {
        supported: false,
        enabled: false,
        pipes: Vec::new(),
        pipe: "",
        openssh_pipe: "",
        openssh_taken: false,
        error: None,
        keys: None,
    }
}

#[tauri::command]
pub(crate) fn ssh_agent_status(_app: AppHandle) -> SshAgentStatus {
    status()
}

#[tauri::command]
pub(crate) async fn ssh_agent_set_enabled(
    _app: AppHandle,
    _state: State<'_, AppState>,
    _enabled: bool,
) -> CmdResult<SshAgentStatus> {
    Ok(status())
}
