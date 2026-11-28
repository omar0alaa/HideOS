//! The SSH agent: `ssh` and `git` sign with the vault's SSH keys over a named
//! pipe, and the private key never leaves this process. Off until turned on
//! in Settings › Developer. Listing the keys needs no approval; a program's
//! first signature with a key does, in the same dialog as the CLI's requests.

use std::{
    sync::{Arc, Mutex, MutexGuard, mpsc::RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

use hide_agent::{
    server::ClientInfo,
    ssh::{self, Identity, SignRequest},
    ssh_server::{self, SshAgent},
};
use hide_core::{
    EntryKind, Uuid, Vault,
    ssh::{AGENT_KEY_TYPES, PublicKey, SigningKey},
};
use serde::Serialize;
use tauri::{AppHandle, Manager, State, async_runtime::JoinHandle};

use crate::{
    AppState,
    activity::{Approval, Event, Kind},
    agent::{self, ApprovalRequest, Decision},
    blocking,
    dto::{CmdResult, CommandError},
    palette,
};

/// After turning the agent off and on, the old pipes may take a moment to
/// close; until then binding a name is retried.
const REBIND_WINDOW: Duration = Duration::from_secs(2);

#[derive(Default)]
pub struct SshAgentState(Mutex<Running>);

#[derive(Default)]
struct Running {
    /// One task per pipe served.
    tasks: Vec<JoinHandle<()>>,
    pipes: Vec<String>,
    /// Another program (Windows' own agent) has the OpenSSH pipe.
    openssh_taken: bool,
    error: Option<String>,
    stopped_at: Option<Instant>,
}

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

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Serves the pipes at startup if Settings say so.
pub fn setup(app: &AppHandle) {
    if palette::load_settings(app).ssh_agent {
        let app = app.clone();
        tauri::async_runtime::spawn_blocking(move || start(&app));
    }
}

/// Binds the pipes and serves them. Blocking (it may retry); runs on the
/// async runtime's blocking pool, which the pipes need.
fn start(app: &AppHandle) {
    let state = app.state::<AppState>();
    let mut running = guard(&state.ssh.0);
    if !running.tasks.is_empty() {
        return;
    }
    let retry_until = running.stopped_at.map(|at| at + REBIND_WINDOW);
    *running = Running::default();
    let agent: Arc<dyn SshAgent> = Arc::new(VaultAgent(app.clone()));
    for name in [ssh::PIPE_NAME, ssh::OPENSSH_PIPE_NAME] {
        let listener = loop {
            match ssh_server::bind(name) {
                Err(_) if retry_until.is_some_and(|until| Instant::now() < until) => {
                    thread::sleep(Duration::from_millis(50));
                }
                result => break result,
            }
        };
        match listener {
            Ok(listener) => {
                let (agent, app) = (agent.clone(), app.clone());
                running.tasks.push(tauri::async_runtime::spawn(async move {
                    if let Err(e) = listener.serve(agent).await {
                        let state = app.state::<AppState>();
                        let mut running = guard(&state.ssh.0);
                        running.pipes.retain(|p| p != name);
                        running.error = Some(format!("The SSH agent stopped on {name}: {e}"));
                    }
                }));
                running.pipes.push(name.to_owned());
            }
            // Windows' own agent is running: not an error, Settings explain.
            Err(_) if name == ssh::OPENSSH_PIPE_NAME => running.openssh_taken = true,
            Err(e) => {
                running.error = Some(format!(
                    "Couldn't start the SSH agent at {name}: {e}. Is another copy of HideOS running?"
                ));
            }
        }
    }
}

/// Closes the pipes and every connection on them.
fn stop(state: &AppState) {
    let mut running = guard(&state.ssh.0);
    for task in running.tasks.drain(..) {
        task.abort();
    }
    *running = Running {
        stopped_at: Some(Instant::now()),
        ..Running::default()
    };
}

/// A key the agent offers: an SSH key entry of a type it signs with, in
/// OpenSSH format. The first of two entries with the same key wins.
struct Offered {
    id: Uuid,
    title: String,
    fingerprint: String,
    blob: Vec<u8>,
}

fn offered(vault: &Vault) -> Vec<Offered> {
    let mut keys: Vec<Offered> = Vec::new();
    for e in vault.entries() {
        let EntryKind::SshKey {
            private_key,
            public_key,
            fingerprint,
            key_type,
        } = &e.kind
        else {
            continue;
        };
        if !AGENT_KEY_TYPES.contains(&key_type.as_str())
            || !private_key.expose().contains("BEGIN OPENSSH PRIVATE KEY")
        {
            continue;
        }
        let Ok(public) = PublicKey::parse(public_key) else {
            continue;
        };
        if keys.iter().all(|k| k.blob != public.blob) {
            keys.push(Offered {
                id: e.id,
                title: e.title.clone(),
                fingerprint: fingerprint.clone(),
                blob: public.blob,
            });
        }
    }
    keys
}

/// The open vault, seen by the pipes.
struct VaultAgent(AppHandle);

impl SshAgent for VaultAgent {
    fn identities(&self) -> Vec<Identity> {
        let state = self.0.state::<AppState>();
        let keys = state
            .with_vault_quiet(|v| Ok(offered(v)))
            .unwrap_or_default();
        keys.into_iter()
            .map(|k| Identity {
                key: k.blob,
                comment: k.title,
            })
            .collect()
    }

    fn sign(&self, client: &ClientInfo, request: &SignRequest) -> Option<Vec<u8>> {
        let state = self.0.state::<AppState>();
        let keys = state.with_vault_quiet(|v| Ok(offered(v))).ok()?;
        let key = keys.into_iter().find(|k| k.blob == request.key)?;
        let log = |kind: Kind, approval: Option<Approval>| {
            state
                .activity
                .record(Event::ssh(kind, client.exe.as_deref(), &key.title).approval(approval));
        };

        let remembered = format!(
            "ssh|{}|{}",
            client.exe.as_deref().unwrap_or("?").to_lowercase(),
            key.id
        );
        let approval = if state.agent.remembers(&remembered) {
            Approval::Remembered
        } else {
            let ask = ApprovalRequest::ssh(client, &key.title, &key.fingerprint);
            match agent::ask(&self.0, &state, ask) {
                Ok(Decision::Once) => Approval::Once,
                Ok(Decision::Session) => {
                    state.agent.remember(remembered);
                    Approval::Session
                }
                Ok(Decision::Deny) => {
                    log(Kind::SshDenied, None);
                    return None;
                }
                Err(RecvTimeoutError::Timeout) => {
                    log(Kind::SshTimedOut, None);
                    return None;
                }
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        };

        // Read the key again: the vault may have locked or the entry changed
        // while the user decided. It's parsed, used and wiped right here.
        let signature = state
            .with_vault_quiet(|v| {
                let changed = || CommandError::Invalid("The key changed.".into());
                let e = v.get(key.id).ok_or_else(changed)?;
                let EntryKind::SshKey { private_key, .. } = &e.kind else {
                    return Err(changed());
                };
                let signing = SigningKey::from_private(private_key.expose())?;
                if signing.public_blob() != request.key {
                    return Err(changed());
                }
                Ok(signing.sign(&request.data, request.rsa_hash())?)
            })
            .ok()?;
        log(Kind::SshSigned, Some(approval));
        agent::record_use(&state, &[key.id]);
        Some(signature)
    }
}

fn status(app: &AppHandle) -> SshAgentStatus {
    let state = app.state::<AppState>();
    let running = guard(&state.ssh.0);
    SshAgentStatus {
        supported: cfg!(windows),
        enabled: palette::load_settings(app).ssh_agent,
        pipes: running.pipes.clone(),
        pipe: ssh::PIPE_NAME,
        openssh_pipe: ssh::OPENSSH_PIPE_NAME,
        openssh_taken: running.openssh_taken,
        error: running.error.clone(),
        keys: state.with_vault_quiet(|v| Ok(offered(v).len())).ok(),
    }
}

#[tauri::command]
pub(crate) fn ssh_agent_status(app: AppHandle) -> SshAgentStatus {
    status(&app)
}

#[tauri::command]
pub(crate) async fn ssh_agent_set_enabled(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> CmdResult<SshAgentStatus> {
    state.touch();
    let mut settings = palette::load_settings(&app);
    settings.ssh_agent = enabled;
    palette::save_settings(&app, &settings)
        .map_err(|e| CommandError::Failed(format!("Couldn't save settings: {e}")))?;
    let handle = app.clone();
    blocking(move || {
        match enabled {
            true => start(&handle),
            false => stop(&handle.state::<AppState>()),
        }
        Ok(())
    })
    .await?;
    Ok(status(&app))
}

#[cfg(test)]
mod tests {
    use hide_core::{Entry, KdfParams};

    use super::*;

    const ED25519: &str = include_str!("../../../../crates/hide-core/testdata/ssh/ed25519");
    const ECDSA: &str = include_str!("../../../../crates/hide-core/testdata/ssh/ecdsa");

    #[test]
    fn offers_openssh_keys_of_types_it_signs_with() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = Vault::create(
            dir.path().join("v.hide"),
            "correct horse",
            KdfParams::new(1024, 1, 1).unwrap(),
        )
        .unwrap();
        let ed = Entry::ssh_key("Laptop", ED25519, "").unwrap();
        let ed_id = vault.add(ed).unwrap();
        vault
            .add(Entry::ssh_key("Server", ECDSA, "").unwrap())
            .unwrap();
        // The same key twice is offered once.
        vault
            .add(Entry::ssh_key("Laptop copy", ED25519, "").unwrap())
            .unwrap();
        // A PKCS#1 key, which HideOS stores but can't sign with.
        let pkcs1 =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        let public = include_str!("../../../../crates/hide-core/testdata/ssh/rsa.pub");
        vault
            .add(Entry::ssh_key("Old", pkcs1, public).unwrap())
            .unwrap();
        let keys = offered(&vault);
        let titles: Vec<&str> = keys.iter().map(|k| k.title.as_str()).collect();
        assert_eq!(titles, ["Laptop", "Server"]);
        assert_eq!(keys[0].id, ed_id);
        let signing = SigningKey::from_private(ED25519).unwrap();
        assert_eq!(keys[0].blob, signing.public_blob());
        assert!(keys[0].fingerprint.starts_with("SHA256:"));
    }
}
