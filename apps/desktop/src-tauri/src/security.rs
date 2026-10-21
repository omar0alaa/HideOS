//! Vault health, online checks, and expiry reminders.

use std::{collections::HashSet, sync::Mutex, thread, time::Duration};

use chrono::{DateTime, Utc};
use hide_core::{EntryKind, Uuid, health};
use hide_net::validate::{self, Credential, KeyStatus};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use tauri_plugin_notification::NotificationExt;
use zeroize::Zeroizing;

use crate::{
    AppState, blocking,
    dto::{CmdResult, CommandError},
};

#[tauri::command]
pub fn health_report(state: State<'_, AppState>) -> CmdResult<health::HealthReport> {
    state.with_vault(|v| Ok(health::report(v, Utc::now())))
}

/// Other API keys and tokens already holding `secret`, so the form can warn
/// before the same key is saved twice. Returns titles and ids, never secrets.
#[tauri::command]
pub fn find_duplicate_key(
    state: State<'_, AppState>,
    secret: String,
    exclude: Option<Uuid>,
) -> CmdResult<Vec<health::EntryRef>> {
    let secret = Zeroizing::new(secret);
    state.with_vault_quiet(|v| Ok(health::entries_with_key(v, &secret, exclude)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Breached {
    entry_id: Uuid,
    title: String,
    count: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BreachResult {
    checked: usize,
    breached: Vec<Breached>,
}

/// Checks every login's password with Have I Been Pwned (k-anonymity).
#[tauri::command]
pub async fn breach_check(app: AppHandle) -> CmdResult<BreachResult> {
    blocking(move || {
        let logins: Vec<(Uuid, String, Zeroizing<String>)> =
            app.state::<AppState>().with_vault(|v| {
                Ok(v.entries()
                    .iter()
                    .filter_map(|e| match &e.kind {
                        EntryKind::Password { password, .. } if !password.is_empty() => Some((
                            e.id,
                            e.title.clone(),
                            Zeroizing::new(password.expose().to_owned()),
                        )),
                        _ => None,
                    })
                    .collect())
            })?;
        let counts = hide_net::hibp::breach_counts(logins.iter().map(|(_, _, p)| p.as_str()))
            .map_err(|e| CommandError::Failed(format!("Couldn't reach Have I Been Pwned: {e}")))?;
        Ok(BreachResult {
            checked: logins.len(),
            breached: logins
                .iter()
                .zip(counts)
                .filter(|(_, count)| *count > 0)
                .map(|((id, title, _), count)| Breached {
                    entry_id: *id,
                    title: title.clone(),
                    count,
                })
                .collect(),
        })
    })
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyCheck {
    #[serde(flatten)]
    status: KeyStatus,
    /// The provider reported an expiry or scopes that were saved to the entry.
    updated: bool,
}

/// Whether an entry's provider supports a validity check (no network).
#[tauri::command]
pub fn key_check_supported(provider: String) -> bool {
    validate::supported(&provider).is_some()
}

/// Asks the key's own provider whether it still works.
#[tauri::command]
pub async fn check_key(app: AppHandle, id: Uuid) -> CmdResult<KeyCheck> {
    blocking(move || {
        let state = app.state::<AppState>();
        // The credential carries the entry's custom fields too, for providers
        // that need a companion value (Client ID, Account SID, AWS secret key).
        let (provider, credential) = state.with_vault(|v| {
            let e = crate::find(v, id)?;
            match (&e.kind, Credential::from_entry(e)) {
                (
                    EntryKind::ApiKey { provider, .. } | EntryKind::Token { provider, .. },
                    Some(credential),
                ) => Ok((provider.clone(), credential)),
                _ => Err(CommandError::Invalid(
                    "Only API keys and tokens can be checked.".into(),
                )),
            }
        })?;
        let status = validate::check(&provider, &credential);
        drop(credential);

        let mut updated = false;
        if let KeyStatus::Valid {
            expires_at, scopes, ..
        } = &status
        {
            updated = apply_reported(&state, id, *expires_at, scopes.clone())?;
        }
        Ok(KeyCheck { status, updated })
    })
    .await
}

fn apply_reported(
    state: &AppState,
    id: Uuid,
    expires_at: Option<DateTime<Utc>>,
    scopes: Option<Vec<String>>,
) -> CmdResult<bool> {
    state.mutate(|v| {
        let e = crate::find(v, id)?;
        let current = match &e.kind {
            EntryKind::ApiKey { scopes, .. } | EntryKind::Token { scopes, .. } => scopes.clone(),
            _ => Vec::new(),
        };
        let new_expiry = expires_at.filter(|at| e.expires_at != Some(*at));
        let new_scopes = scopes.filter(|s| !s.is_empty() && *s != current);
        if new_expiry.is_none() && new_scopes.is_none() {
            return Ok(false);
        }
        v.update(id, |e| {
            if let Some(at) = new_expiry {
                e.expires_at = Some(at);
            }
            if let (Some(s), EntryKind::ApiKey { scopes, .. } | EntryKind::Token { scopes, .. }) =
                (new_scopes, &mut e.kind)
            {
                *scopes = s;
            }
        })?;
        Ok(true)
    })
}

/// Day thresholds that trigger a reminder; each fires once per entry per run.
const REMINDER_DAYS: [i64; 4] = [14, 7, 1, 0];

#[derive(Default)]
pub struct Reminders {
    sent: Mutex<HashSet<(Uuid, i64)>>,
}

/// Notifies about secrets that just crossed a reminder threshold.
pub fn remind(app: &AppHandle) {
    let state = app.state::<AppState>();
    let Ok(report) = state.with_vault_quiet(|v| Ok(health::report(v, Utc::now()))) else {
        return;
    };
    let mut due = Vec::new();
    {
        let mut sent = state
            .reminders
            .sent
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        for item in report.expired.iter().chain(&report.expiring) {
            let bucket = REMINDER_DAYS
                .iter()
                .copied()
                .filter(|d| item.days_left <= *d)
                .min()
                .unwrap_or(0);
            if sent.insert((item.entry.id, bucket)) {
                due.push(item.clone());
            }
        }
    }
    let (title, body) = match due.as_slice() {
        [] => return,
        [one] if one.days_left < 0 => (
            format!("{} has expired", one.entry.title),
            "Rotate it and update the entry in HideOS.".to_owned(),
        ),
        [one] => (
            format!(
                "{} expires {}",
                one.entry.title,
                match one.days_left {
                    0 => "today".to_owned(),
                    1 => "tomorrow".to_owned(),
                    n => format!("in {n} days"),
                }
            ),
            "Create a replacement before it stops working.".to_owned(),
        ),
        many => (
            format!("{} secrets need attention", many.len()),
            many.iter()
                .map(|x| x.entry.title.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ),
    };
    let _ = app.notification().builder().title(title).body(body).show();
}

/// Re-checks reminders every 30 minutes while the vault is unlocked.
pub fn spawn_reminders(app: AppHandle) {
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(30 * 60));
            if app.state::<AppState>().session().vault.is_some() {
                remind(&app);
            }
        }
    });
}
