//! The CLI agent serves `hide` over a Windows named pipe; there is no Unix
//! socket transport yet. On other desktops it reports itself stopped and the
//! CLI falls back to asking for the master password.

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State};

use crate::AppState;

#[derive(Default)]
pub struct AgentState;

impl AgentState {
    pub fn reset(&self) {}
}

pub fn start(_app: AppHandle) {}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Decision {
    Deny,
    Once,
    Session,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    running: bool,
    pipe: String,
    error: Option<String>,
}

#[tauri::command]
pub fn agent_requests(_state: State<'_, AppState>) -> Vec<serde_json::Value> {
    Vec::new()
}

#[tauri::command]
pub fn answer_agent_request(_state: State<'_, AppState>, _id: u64, _decision: Decision) {}

#[tauri::command]
pub fn agent_status(_state: State<'_, AppState>) -> AgentStatus {
    AgentStatus {
        running: false,
        pipe: String::new(),
        error: None,
    }
}
