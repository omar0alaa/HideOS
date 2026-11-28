//! Serves the `hide` CLI over a named pipe. Anything that returns a secret
//! waits for the user to approve it in the window.

use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    time::Duration,
};

use hide_agent::{
    Context, EnvSource, EnvVar, ErrorCode, Request, Response,
    server::{self, ClientInfo},
};
use hide_core::{FieldRef, Project, SecretString, Uuid, Vault};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State, UserAttentionType};

use crate::{
    AppState,
    activity::{Approval, Event, Kind},
    dto::{CmdResult, CommandError},
};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Approvals for the CLI and the SSH agent share one queue and one dialog.
#[derive(Default)]
pub struct AgentState {
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, Pending>>,
    /// `client exe | scope` pairs the user allowed until the vault locks
    /// (`ssh|client exe|entry id` for the SSH agent).
    remembered: Mutex<HashSet<String>>,
    pipe: Mutex<Option<String>>,
    error: Mutex<Option<String>>,
}

struct Pending {
    tx: mpsc::Sender<Decision>,
    request: ApprovalRequest,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalRequest {
    id: u64,
    /// From Windows, not from the client, so it can be relied on.
    client_exe: Option<String>,
    client_pid: Option<u32>,
    /// Reported by the client; shown as-is.
    cwd: Option<String>,
    command: Option<String>,
    source: String,
    items: Vec<ApprovalItem>,
    /// Set instead of the CLI's details for an SSH agent signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh: Option<SshApproval>,
}

impl ApprovalRequest {
    /// A program asking the SSH agent to sign with a key.
    pub(crate) fn ssh(client: &ClientInfo, key: &str, fingerprint: &str) -> Self {
        Self {
            id: 0,
            client_exe: client.exe.clone(),
            client_pid: client.pid,
            cwd: None,
            command: None,
            source: "SSH agent".to_owned(),
            items: Vec::new(),
            ssh: Some(SshApproval {
                key: key.to_owned(),
                fingerprint: fingerprint.to_owned(),
            }),
        }
    }
}

#[derive(Clone, Serialize)]
pub struct SshApproval {
    /// The key entry's title.
    key: String,
    fingerprint: String,
}

#[derive(Clone, Serialize)]
pub struct ApprovalItem {
    name: String,
    entry: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Decision {
    Deny,
    Once,
    /// Until the vault locks, for the same program and the same request.
    Session,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    running: bool,
    pipe: String,
    error: Option<String>,
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl AgentState {
    /// Called on lock: drops pending approvals (their callers get "locked")
    /// and forgets "until locked" approvals.
    pub fn reset(&self) {
        guard(&self.pending).clear();
        guard(&self.remembered).clear();
    }

    /// Whether the user allowed `key` until the vault locks.
    pub(crate) fn remembers(&self, key: &str) -> bool {
        guard(&self.remembered).contains(key)
    }

    pub(crate) fn remember(&self, key: String) {
        guard(&self.remembered).insert(key);
    }
}

pub fn start(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let name = hide_agent::pipe_name();
        let listener = match server::bind(&name) {
            Ok(listener) => listener,
            Err(e) => {
                *guard(&state.agent.error) = Some(format!(
                    "Couldn't start the CLI agent at {name}: {e}. Is another copy of HideOS running?"
                ));
                return;
            }
        };
        *guard(&state.agent.pipe) = Some(name);
        let handler_app = app.clone();
        let handler: server::Handler =
            Arc::new(move |client, request| handle(&handler_app, client, request));
        if let Err(e) = listener.serve(handler).await {
            *guard(&state.agent.pipe) = None;
            *guard(&state.agent.error) = Some(format!("The CLI agent stopped: {e}"));
        }
    });
}

struct Prepared<T> {
    scope: String,
    source: String,
    /// For the activity log: the entry, profile or project file asked for.
    what: String,
    items: Vec<ApprovalItem>,
    entry_ids: Vec<Uuid>,
    payload: T,
}

fn handle(app: &AppHandle, client: ClientInfo, request: Request) -> Response {
    let state = app.state::<AppState>();
    match request {
        Request::Status => Response::Status {
            unlocked: state.session().vault.is_some(),
            vault_path: state.path.display().to_string(),
            app_version: app.package_info().version.to_string(),
        },
        Request::Env { source, context } => {
            let prepared = match state.with_vault_quiet(|v| prepare_env(v, &source)) {
                Ok(p) => p,
                Err(e) => return error_response(e),
            };
            if let Err(denied) = approve(app, &state, &client, &context, &prepared) {
                return denied;
            }
            record_use(&state, &prepared.entry_ids);
            Response::Env {
                vars: prepared.payload,
            }
        }
        Request::Get {
            entry,
            field,
            context,
        } => {
            let prepared = match state.with_vault_quiet(|v| prepare_get(v, &entry, &field)) {
                Ok(p) => p,
                Err(e) => return error_response(e),
            };
            if let Err(denied) = approve(app, &state, &client, &context, &prepared) {
                return denied;
            }
            record_use(&state, &prepared.entry_ids);
            let (title, value) = prepared.payload;
            Response::Secret { title, value }
        }
        Request::Browser { browser, token, op } => {
            crate::browser::handle(app, &client, &browser, token.as_ref(), op)
        }
    }
}

fn prepare_env(vault: &Vault, source: &EnvSource) -> CmdResult<Prepared<Vec<EnvVar>>> {
    let (spec, scope, label) = match source {
        EnvSource::Spec(spec) => {
            let label = match (&spec.profile, spec.vars.is_empty()) {
                (Some(p), true) => format!("Profile \u{201c}{p}\u{201d}"),
                (Some(p), false) => format!("Profile \u{201c}{p}\u{201d} plus entries"),
                (None, _) => "Entries named on the command line".to_owned(),
            };
            let scope = format!("spec:{}", serde_json::to_string(spec).unwrap_or_default());
            (spec.clone(), scope, label)
        }
        EnvSource::Project { path } => {
            // Read the file ourselves rather than trusting the client's copy.
            let project = Project::load(Path::new(path))?;
            let scope = format!("project:{}:{}", project.path.display(), project.hash);
            let label = format!("Project file {}", project.path.display());
            (project.file.spec(), scope, label)
        }
    };
    let resolved = vault.resolve_env(&spec)?;
    if resolved.is_empty() {
        return Err(CommandError::Invalid(
            "That resolves to no variables.".into(),
        ));
    }
    let what = match source {
        EnvSource::Spec(spec) => match &spec.profile {
            Some(p) => format!("profile \u{201c}{p}\u{201d}"),
            None => {
                let mut titles: Vec<&str> = Vec::new();
                for r in &resolved {
                    if !titles.contains(&r.entry_title.as_str()) {
                        titles.push(&r.entry_title);
                    }
                }
                titles.join(", ")
            }
        },
        EnvSource::Project { .. } => label.to_lowercase(),
    };
    Ok(Prepared {
        scope,
        what,
        source: label,
        items: resolved
            .iter()
            .map(|r| ApprovalItem {
                name: r.env_var.clone(),
                entry: r.entry_title.clone(),
            })
            .collect(),
        entry_ids: resolved.iter().map(|r| r.entry_id).collect(),
        payload: resolved
            .into_iter()
            .map(|r| EnvVar {
                name: r.env_var,
                value: r.value,
            })
            .collect(),
    })
}

fn prepare_get(
    vault: &Vault,
    name: &str,
    field: &FieldRef,
) -> CmdResult<Prepared<(String, SecretString)>> {
    let e = vault.lookup(name)?;
    let value = e.field_ref(field).ok_or_else(|| {
        CommandError::Invalid(format!(
            "\u{201c}{}\u{201d} has no {}.",
            e.title,
            field.label()
        ))
    })?;
    Ok(Prepared {
        scope: format!("get:{}:{field:?}", e.id),
        source: "A single value".to_owned(),
        what: e.title.clone(),
        items: vec![ApprovalItem {
            name: field.label().into_owned(),
            entry: e.title.clone(),
        }],
        entry_ids: vec![e.id],
        payload: (e.title.clone(), SecretString::new(value)),
    })
}

fn approve<T>(
    app: &AppHandle,
    state: &AppState,
    client: &ClientInfo,
    context: &Context,
    prepared: &Prepared<T>,
) -> Result<(), Response> {
    let key = format!(
        "{}|{}",
        client.exe.as_deref().unwrap_or("?").to_lowercase(),
        prepared.scope
    );
    let log = |kind: Kind, approval: Option<Approval>| {
        let n = prepared.items.len();
        state
            .activity
            .record(Event::cli(kind, client.exe.as_deref(), &prepared.what, n).approval(approval));
    };
    if state.agent.remembers(&key) {
        log(Kind::CliRead, Some(Approval::Remembered));
        return Ok(());
    }

    let request = ApprovalRequest {
        id: 0,
        client_exe: client.exe.clone(),
        client_pid: client.pid,
        cwd: context.cwd.clone(),
        command: context.command.clone(),
        source: prepared.source.clone(),
        items: prepared.items.clone(),
        ssh: None,
    };
    match ask(app, state, request) {
        Ok(Decision::Once) => {
            log(Kind::CliRead, Some(Approval::Once));
            Ok(())
        }
        Ok(Decision::Session) => {
            state.agent.remember(key);
            log(Kind::CliRead, Some(Approval::Session));
            Ok(())
        }
        Ok(Decision::Deny) => {
            log(Kind::CliDenied, None);
            Err(Response::error(ErrorCode::Denied, "Denied in HideOS."))
        }
        Err(RecvTimeoutError::Timeout) => {
            log(Kind::CliTimedOut, None);
            Err(Response::error(
                ErrorCode::Timeout,
                "Nobody approved the request in time.",
            ))
        }
        Err(RecvTimeoutError::Disconnected) => {
            Err(Response::error(ErrorCode::Locked, "HideOS locked."))
        }
    }
}

/// Shows `request` in the window (it gets its `id` here) and waits for the
/// answer: `Timeout` if nobody answered in time, `Disconnected` if the vault
/// locked meanwhile.
pub(crate) fn ask(
    app: &AppHandle,
    state: &AppState,
    mut request: ApprovalRequest,
) -> Result<Decision, RecvTimeoutError> {
    let id = state.agent.next_id.fetch_add(1, Ordering::SeqCst) + 1;
    request.id = id;
    let (tx, rx) = mpsc::channel();
    guard(&state.agent.pending).insert(
        id,
        Pending {
            tx,
            request: request.clone(),
        },
    );
    let _ = app.emit("agent-request", &request);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        let _ = window.request_user_attention(Some(UserAttentionType::Critical));
    }

    let decision = rx.recv_timeout(APPROVAL_TIMEOUT);
    guard(&state.agent.pending).remove(&id);
    let _ = app.emit("agent-request-done", id);
    decision
}

pub(crate) fn record_use(state: &AppState, ids: &[Uuid]) {
    let _ = state.mutate_quiet(|v| {
        for id in ids {
            let _ = v.mark_used(*id);
        }
        Ok(())
    });
}

fn error_response(e: CommandError) -> Response {
    match e {
        CommandError::Locked => Response::error(ErrorCode::Locked, "HideOS is locked."),
        CommandError::Invalid(m) => Response::error(ErrorCode::Invalid, m),
        CommandError::WrongPassword => {
            Response::error(ErrorCode::Internal, "Unexpected password error.")
        }
        CommandError::Failed(m) => Response::error(ErrorCode::Internal, m),
    }
}

/// Requests waiting for a decision, for a UI that (re)loads mid-request.
#[tauri::command]
pub fn agent_requests(state: State<'_, AppState>) -> Vec<ApprovalRequest> {
    let mut list: Vec<ApprovalRequest> = guard(&state.agent.pending)
        .values()
        .map(|p| p.request.clone())
        .collect();
    list.sort_by_key(|r| r.id);
    list
}

#[tauri::command]
pub fn answer_agent_request(state: State<'_, AppState>, id: u64, decision: Decision) {
    state.touch();
    if let Some(pending) = guard(&state.agent.pending).get(&id) {
        let _ = pending.tx.send(decision);
    }
}

#[tauri::command]
pub fn agent_status(state: State<'_, AppState>) -> AgentStatus {
    let pipe = guard(&state.agent.pipe).clone();
    AgentStatus {
        running: pipe.is_some(),
        pipe: pipe.unwrap_or_else(hide_agent::pipe_name),
        error: guard(&state.agent.error).clone(),
    }
}
