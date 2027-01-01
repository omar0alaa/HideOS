// Desktop only: the CLI agent and browser native host (named pipes), Windows
// Hello, the PC's sync hub, the tray and the quick-search window. The Android
// build has fingerprint unlock and the phone's sync client instead.
mod activity;
#[cfg(windows)]
mod agent;
#[cfg(all(desktop, not(windows)))]
#[path = "agent_other.rs"]
mod agent;
mod attachments;
mod autofill;
#[cfg(desktop)]
mod autotype;
#[cfg(desktop)]
mod browser;
mod clipboard;
#[cfg(desktop)]
mod cloud;
mod dto;
#[cfg(desktop)]
mod files;
mod fingerprint;
#[cfg(desktop)]
mod hello;
mod io;
mod keyfile;
mod kinds;
mod logins;
mod palette;
mod phone_sync;
mod pin;
mod profiles;
mod recovery;
mod security;
mod shared;
mod site;
#[cfg(windows)]
mod ssh_agent;
#[cfg(all(desktop, not(windows)))]
#[path = "ssh_agent_other.rs"]
mod ssh_agent;
mod start_over;
#[cfg(desktop)]
mod sync;
mod tools;
mod trash;
#[cfg(desktop)]
mod tray;
#[cfg(windows)]
mod usbkey;
#[cfg(all(desktop, not(windows)))]
#[path = "usbkey_other.rs"]
mod usbkey;

use std::{
    ops::{Deref, RangeInclusive},
    path::PathBuf,
    thread,
    time::{Duration, Instant, SystemTime},
};

use crate::activity::{Event, Method};
use crate::dto::CustomFieldInput;
use hide_core::{
    CustomField, Entry, EntryKind, KdfParams, PassphraseOptions, PasswordOptions, SecretString,
    TotpConfig, Uuid, Vault, generator,
};
#[cfg(desktop)]
use tauri::WindowEvent;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};
#[cfg(desktop)]
use tauri_plugin_global_shortcut::ShortcutState;
use zeroize::Zeroizing;

use crate::dto::{
    CmdResult, CommandError, EntryDetail, EntryInput, EntrySummary, Generated, SecretField, Status,
};

pub(crate) const DEFAULT_AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
pub(crate) const DEFAULT_CLIPBOARD_CLEAR: Duration = clipboard::DEFAULT_CLEAR_AFTER;
/// Choices offered in Settings; anything else is refused.
pub(crate) const AUTO_LOCK_RANGE: RangeInclusive<u64> = 60..=60 * 60;
pub(crate) const CLIPBOARD_CLEAR_RANGE: RangeInclusive<u64> = 10..=5 * 60;
const MIN_MASTER_PASSWORD_LEN: usize = 8;

/// The Tauri side's state. The vault session itself is process-wide
/// ([`shared::Shared`], reached through `Deref`), so the Android autofill
/// service works on the same unlocked vault.
pub(crate) struct AppState {
    shared: &'static shared::Shared,
    #[cfg(desktop)]
    pub(crate) agent: agent::AgentState,
    #[cfg(desktop)]
    pub(crate) browser: browser::BrowserState,
    #[cfg(desktop)]
    pub(crate) palette: palette::PaletteState,
    pub(crate) reminders: security::Reminders,
    pub(crate) import: io::ImportState,
    #[cfg(desktop)]
    pub(crate) sync: sync::SyncState,
    #[cfg(desktop)]
    pub(crate) cloud: cloud::CloudState,
    #[cfg(desktop)]
    pub(crate) ssh: ssh_agent::SshAgentState,
    #[cfg(desktop)]
    pub(crate) usbkey: usbkey::UsbKeyState,
    #[cfg(mobile)]
    pub(crate) phone: phone_sync::PhoneSync,
    #[cfg(desktop)]
    pub(crate) tray: tray::TrayState,
}

impl Deref for AppState {
    type Target = shared::Shared;

    fn deref(&self) -> &shared::Shared {
        self.shared
    }
}

impl AppState {
    /// Locks the vault and drops any pending or remembered CLI approvals.
    fn lock_all(&self) {
        self.lock_session();
        #[cfg(desktop)]
        self.agent.reset();
        self.import.reset();
        #[cfg(desktop)]
        self.sync.on_lock();
        #[cfg(desktop)]
        self.cloud.on_lock();
        #[cfg(desktop)]
        files::on_lock();
        #[cfg(desktop)]
        self.usbkey.on_lock();
    }
}

/// What the app does after any unlock, lock or change of the shared session,
/// including those the Android autofill service makes without the UI.
struct TauriHooks(AppHandle);

impl shared::Hooks for TauriHooks {
    fn unlocked(&self) {
        // The keys that check paired browsers and phones come from the open
        // vault. Each adopts its file from 0.9.0 once ([`Vault::first_time`]).
        #[cfg(desktop)]
        browser::unlocked(&self.0);
        #[cfg(desktop)]
        sync::unlocked(&self.0);
        #[cfg(mobile)]
        phone_sync::unlocked(&self.0);
        // Unlocking syncs with the cloud folder, if one is set up.
        #[cfg(desktop)]
        cloud::unlocked(&self.0);
        security::remind(&self.0);
        // Opening the app on the phone syncs with the PC.
        #[cfg(mobile)]
        self.0.state::<AppState>().phone.soon(Duration::ZERO);
        let _ = self.0.emit("vault-unlocked", ());
    }

    fn locked(&self, reason: &str) {
        self.0.state::<AppState>().lock_all();
        let _ = self.0.emit("vault-locked", reason);
    }

    fn changed(&self) {
        // The phone sends its changes to the PC a few seconds later.
        #[cfg(mobile)]
        self.0.state::<AppState>().phone.local_change();
        // The PC writes its changes to the cloud folder a few seconds later.
        #[cfg(desktop)]
        cloud::local_change(&self.0);
    }
}

/// Makes `vault` the open vault after any kind of unlock.
pub(crate) fn set_unlocked(app: &AppHandle, vault: Vault, how: activity::Opened) {
    app.state::<AppState>().set_unlocked(vault, how);
}

/// Runs blocking work (Argon2 takes a few hundred ms) off the main thread.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> CmdResult<T> + Send + 'static,
) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| CommandError::Failed(e.to_string()))?
}

pub(crate) fn check_new_password(password: &str) -> CmdResult<()> {
    if password.chars().count() < MIN_MASTER_PASSWORD_LEN {
        return Err(CommandError::Invalid(format!(
            "Use at least {MIN_MASTER_PASSWORD_LEN} characters."
        )));
    }
    Ok(())
}

#[tauri::command]
fn status(state: State<'_, AppState>) -> Status {
    Status {
        path: state.path.display().to_string(),
        exists: state.path.exists(),
        unlocked: state.session().vault.is_some(),
        auto_lock_secs: state.timing.auto_lock().as_secs(),
        clipboard_clear_secs: state.timing.clipboard_clear().as_secs(),
        old_vault_days: start_over::days_left(&state.path),
    }
}

/// Changes the auto-lock and clipboard timeouts and saves them.
#[tauri::command]
fn set_timing(
    app: AppHandle,
    state: State<'_, AppState>,
    auto_lock_secs: u64,
    clipboard_clear_secs: u64,
) -> CmdResult<()> {
    if !AUTO_LOCK_RANGE.contains(&auto_lock_secs) {
        return Err(CommandError::Invalid(
            "Auto-lock must be between 1 minute and 1 hour.".into(),
        ));
    }
    if !CLIPBOARD_CLEAR_RANGE.contains(&clipboard_clear_secs) {
        return Err(CommandError::Invalid(
            "Clipboard clearing must be between 10 seconds and 5 minutes.".into(),
        ));
    }
    let mut settings = palette::load_settings(&app);
    settings.auto_lock_secs = auto_lock_secs;
    settings.clipboard_clear_secs = clipboard_clear_secs;
    palette::save_settings(&app, &settings)
        .map_err(|e| CommandError::Failed(format!("Couldn't save settings: {e}")))?;
    state.timing.load(&settings);
    // Counts as activity, so shortening the timeout doesn't lock straight away.
    state.touch();
    Ok(())
}

#[tauri::command]
async fn create_vault(app: AppHandle, password: String) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    check_new_password(&password)?;
    blocking(move || {
        let state = app.state::<AppState>();
        let mut vault = Vault::create(&state.path, &password, KdfParams::default())?;
        // A new vault has a new key, so an old PIN wrap at this path is dropped.
        pin::password_verified(&app, &vault.vault_key_bytes());
        // A pairing made for an earlier vault can't sync this one.
        #[cfg(mobile)]
        phone_sync::forget_pairing(&app);
        state.open_activity(&mut vault, activity::Opened::Created);
        let mut session = state.session();
        session.vault = Some(vault);
        session.last_activity = Instant::now();
        Ok(())
    })
    .await
}

#[tauri::command]
async fn unlock(app: AppHandle, password: String) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let state = app.state::<AppState>();
        let vault = Vault::open(&state.path, &password).inspect_err(|e| {
            if matches!(e, hide_core::Error::WrongPassword) {
                state
                    .activity
                    .record(Event::new(activity::Kind::WrongPassword));
            }
        })?;
        // Restarts the PIN's 3-day window.
        pin::password_verified(&app, &vault.vault_key_bytes());
        set_unlocked(&app, vault, activity::Opened::Unlocked(Method::Password));
        Ok(())
    })
    .await
}

#[tauri::command]
fn lock(state: State<'_, AppState>) {
    state.lock_all();
}

/// Records user activity for auto-lock; returns whether the vault is still unlocked.
#[tauri::command]
fn touch(app: AppHandle, state: State<'_, AppState>) -> bool {
    // A phone woken after a long sleep must lock before the tap counts.
    lock_if_idle(&app);
    let mut session = state.session();
    session.last_activity = Instant::now();
    session.vault.is_some()
}

#[tauri::command]
async fn change_master_password(app: AppHandle, current: String, new: String) -> CmdResult<()> {
    let (current, new) = (Zeroizing::new(current), Zeroizing::new(new));
    check_new_password(&new)?;
    blocking(move || {
        // A vault opened by PIN or Hello needs its key file for this.
        let vault_key = keyfile::with_key_file(&app, |v| {
            v.change_password(&current, &new, None)?;
            Ok(v.vault_key_bytes())
        })?;
        // The vault has a new key, so every quick unlock that stored the old
        // one is turned off (this drops a PIN wrap made for another key).
        pin::password_verified(&app, &vault_key);
        #[cfg(desktop)]
        hello::turn_off(&app);
        #[cfg(desktop)]
        usbkey::turn_off(&app);
        #[cfg(mobile)]
        fingerprint::turn_off(&app);
        activity::record(&app, Event::new(activity::Kind::PasswordChanged));
        Ok(())
    })
    .await
}

#[tauri::command]
fn list_entries(state: State<'_, AppState>) -> CmdResult<Vec<EntrySummary>> {
    state.with_vault(|v| Ok(v.entries().iter().map(EntrySummary::from).collect()))
}

#[tauri::command]
fn get_entry(state: State<'_, AppState>, id: Uuid) -> CmdResult<EntryDetail> {
    state.with_vault(|v| find(v, id).map(EntryDetail::from))
}

#[tauri::command]
fn reveal_secret(state: State<'_, AppState>, id: Uuid, field: SecretField) -> CmdResult<String> {
    state.with_vault(|v| field_value(find(v, id)?, field).map(|s| s.to_string()))
}

#[tauri::command]
fn copy_secret(state: State<'_, AppState>, id: Uuid, field: SecretField) -> CmdResult<()> {
    let value = state.with_vault(|v| field_value(find(v, id)?, field))?;
    copy_and_schedule_clear(&state, value)?;
    // Recording last use is best effort; the copy already succeeded.
    let _ = state.mutate(|v| Ok(v.mark_used(id)?));
    Ok(())
}

/// Copies a value that isn't stored in an entry, e.g. a generated password.
#[tauri::command]
fn copy_text(state: State<'_, AppState>, value: String) -> CmdResult<()> {
    let value = Zeroizing::new(value);
    if value.is_empty() {
        return Err(CommandError::Invalid("Nothing to copy.".into()));
    }
    state.session().last_activity = Instant::now();
    copy_and_schedule_clear(&state, value)
}

pub(crate) fn copy_and_schedule_clear(state: &AppState, value: Zeroizing<String>) -> CmdResult<()> {
    clipboard::copy_secret(&value)
        .map_err(|e| CommandError::Failed(format!("Couldn't copy: {e}")))?;
    let to_clear = value.clone();
    let after = state.timing.clipboard_clear();
    thread::spawn(move || {
        // On the wall clock too: a sleeping phone doesn't advance `sleep`.
        let deadline = SystemTime::now() + after;
        let started = Instant::now();
        while started.elapsed() < after && SystemTime::now() < deadline {
            thread::sleep(Duration::from_millis(500));
        }
        clipboard::clear_if_unchanged(&to_clear);
    });
    state.session().copied = Some(value);
    Ok(())
}

#[tauri::command]
fn save_entry(state: State<'_, AppState>, input: EntryInput) -> CmdResult<Uuid> {
    state.mutate(|v| match input.id {
        None => add_entry(v, input),
        Some(id) => update_entry(v, id, input),
    })
}

#[tauri::command]
fn delete_entry(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.mutate(|v| v.remove(id).map(drop).map_err(Into::into))
}

#[tauri::command]
fn generate_password(state: State<'_, AppState>, options: PasswordOptions) -> CmdResult<Generated> {
    state.session().last_activity = Instant::now();
    generator::password(&options)
        .map(to_generated)
        .map_err(Into::into)
}

#[tauri::command]
fn generate_passphrase(
    state: State<'_, AppState>,
    options: PassphraseOptions,
) -> CmdResult<Generated> {
    state.session().last_activity = Instant::now();
    generator::passphrase(&options)
        .map(to_generated)
        .map_err(Into::into)
}

fn to_generated(g: generator::Generated) -> Generated {
    Generated {
        value: g.value.expose().to_owned(),
        entropy_bits: g.entropy_bits,
    }
}

pub(crate) fn find(vault: &Vault, id: Uuid) -> CmdResult<&Entry> {
    vault
        .get(id)
        .ok_or_else(|| CommandError::Invalid("That entry no longer exists.".into()))
}

fn field_value(e: &Entry, field: SecretField) -> CmdResult<Zeroizing<String>> {
    if let SecretField::Code = field {
        let totp = e
            .totp()
            .ok_or_else(|| CommandError::Invalid("This entry has no 2FA secret.".into()))?;
        return Ok(Zeroizing::new(totp.now()?.code));
    }
    let value = match (field, &e.kind) {
        // A passkey's or file key's key is only for HideOS to use.
        (SecretField::Primary, EntryKind::Passkey { .. } | EntryKind::FileKey { .. }) => "",
        (SecretField::Primary, _) => e.primary_secret().expose(),
        (SecretField::Notes, _) => e.notes.expose(),
        (SecretField::Username, EntryKind::Password { username, .. }) => username.as_str(),
        (SecretField::Url, EntryKind::Password { urls, .. }) => {
            urls.first().map_or("", String::as_str)
        }
        (SecretField::Totp, EntryKind::Password { totp: Some(t), .. })
        | (SecretField::Totp, EntryKind::Totp(t)) => t.secret.expose(),
        (SecretField::Cvv, EntryKind::Card { cvv, .. }) => cvv.expose(),
        (SecretField::Pin, EntryKind::Card { pin, .. }) => pin.expose(),
        (SecretField::Custom(name), _) => {
            let found = e.custom(name.as_str()).ok_or_else(|| {
                CommandError::Invalid(format!("“{name}” isn't a field on this entry."))
            })?;
            found.value.expose()
        }
        _ => "",
    };
    if value.is_empty() {
        return Err(CommandError::Invalid("Nothing to copy.".into()));
    }
    Ok(Zeroizing::new(value.to_owned()))
}

fn clean_title(vault: &Vault, title: &str, id: Option<Uuid>) -> CmdResult<String> {
    let title = title.trim();
    if title.is_empty() {
        return Err(CommandError::Invalid("Give it a title.".into()));
    }
    if vault
        .find_by_title(title)
        .is_some_and(|other| Some(other.id) != id)
    {
        return Err(CommandError::Invalid(format!(
            "An entry called \u{201c}{title}\u{201d} already exists."
        )));
    }
    Ok(title.to_owned())
}

fn clean_list(items: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        let item = item.trim();
        if !item.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(item)) {
            out.push(item.to_owned());
        }
    }
    out
}

fn optional(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

/// A login's optional 2FA: blank means none.
fn login_totp(input: Option<&str>, title: &str, username: &str) -> CmdResult<Option<TotpConfig>> {
    match input.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) => Ok(Some(TotpConfig::from_input(value, title, username)?)),
    }
}

/// Validates the submitted fields against a scratch copy, so a bad one can't
/// half-apply. A `None` value means "keep what's stored", which needs `current`.
fn resolve_fields(current: &Entry, input: &[CustomFieldInput]) -> CmdResult<Vec<CustomField>> {
    let mut scratch = current.clone();
    scratch.fields.clear();
    for f in input {
        let name = f.name.trim();
        let value = match &f.value {
            Some(v) => SecretString::new(v.as_str()),
            None => current
                .custom(name)
                .map(|c| c.value.clone())
                .ok_or_else(|| CommandError::Invalid(format!("“{name}” has no value.")))?,
        };
        if value.is_empty() {
            return Err(CommandError::Invalid(format!("“{name}” has no value.")));
        }
        scratch.set_custom(name, value, f.secret)?;
    }
    Ok(scratch.fields)
}

fn add_entry(vault: &mut Vault, input: EntryInput) -> CmdResult<Uuid> {
    let title = clean_title(vault, &input.title, None)?;
    let secret =
        SecretString::new(Zeroizing::new(input.secret.clone().unwrap_or_default()).as_str());
    // The newer types check their own parts (an identity has no secret).
    if secret.is_empty() && !kinds::handles(&input.kind) {
        return Err(CommandError::Invalid("The secret can't be empty.".into()));
    }
    let kind = match input.kind.as_str() {
        "password" => {
            let username = input.username.unwrap_or_default().trim().to_owned();
            let totp = login_totp(input.totp.as_deref(), &title, &username)?;
            EntryKind::Password {
                username,
                password: secret,
                urls: clean_list(input.urls),
                totp,
            }
        }
        "api_key" => EntryKind::ApiKey {
            provider: input.provider.unwrap_or_default().trim().to_owned(),
            key: secret,
            env_var: optional(input.env_var),
            scopes: clean_list(input.scopes),
        },
        "token" => EntryKind::Token {
            provider: input.provider.unwrap_or_default().trim().to_owned(),
            token: secret,
            env_var: optional(input.env_var),
            scopes: clean_list(input.scopes),
        },
        "totp" => EntryKind::Totp(TotpConfig::from_input(
            secret.expose(),
            &optional(input.issuer).unwrap_or_else(|| title.clone()),
            input.account.unwrap_or_default().trim(),
        )?),
        "note" => EntryKind::Note { body: secret },
        other if kinds::handles(other) => kinds::new_kind(&input, secret.expose())?,
        other => {
            return Err(CommandError::Invalid(format!(
                "Unknown entry type {other}."
            )));
        }
    };
    let mut entry = Entry::new(title, kind).with_tags(clean_list(input.tags));
    entry.fields = resolve_fields(&entry, &input.fields)?;
    entry.favorite = input.favorite;
    entry.expires_at = input.expires_at;
    if let Some(notes) = input.notes {
        entry.notes = SecretString::new(Zeroizing::new(notes).as_str());
    }
    Ok(vault.add(entry)?)
}

fn update_entry(vault: &mut Vault, id: Uuid, input: EntryInput) -> CmdResult<Uuid> {
    let existing = find(vault, id)?;
    if existing.kind.type_name() != input.kind {
        return Err(CommandError::Invalid(
            "An entry's type can't be changed.".into(),
        ));
    }
    let title = clean_title(vault, &input.title, Some(id))?;
    // The newer types take their new secret (a card number, a private key)
    // through their own checks.
    let kind_edit = match kinds::handles(&input.kind) {
        true => Some(kinds::prepare(
            existing,
            &input,
            input.secret.as_deref().filter(|s| !s.is_empty()),
        )?),
        false => None,
    };
    let secret =
        (input.secret.map(Zeroizing::new)).filter(|s| !s.is_empty() && kind_edit.is_none());
    let notes = input.notes.map(Zeroizing::new);
    let fields = resolve_fields(existing, &input.fields)?;
    // Parse 2FA input up front so a bad secret rejects the whole save.
    let new_totp_entry = match (&existing.kind, &secret) {
        (EntryKind::Totp(t), Some(s)) => Some(TotpConfig::from_input(
            s,
            &optional(input.issuer.clone()).unwrap_or_else(|| t.issuer.clone()),
            input.account.as_deref().unwrap_or(&t.account).trim(),
        )?),
        _ => None,
    };
    let username = input.username.clone().unwrap_or_default().trim().to_owned();
    let new_login_totp = match &input.totp {
        Some(value) => Some(login_totp(Some(value), &title, &username)?),
        None => None,
    };

    vault.update(id, |e| {
        e.title = title;
        e.fields = fields;
        e.tags = clean_list(input.tags);
        e.favorite = input.favorite;
        e.expires_at = input.expires_at;
        if let Some(notes) = &notes {
            e.notes = SecretString::new(notes.as_str());
        }
        match &mut e.kind {
            EntryKind::Password {
                username: name,
                urls,
                totp,
                ..
            } => {
                *name = username;
                *urls = clean_list(input.urls);
                if let Some(new) = new_login_totp {
                    *totp = new;
                }
            }
            EntryKind::ApiKey {
                provider,
                env_var,
                scopes,
                ..
            }
            | EntryKind::Token {
                provider,
                env_var,
                scopes,
                ..
            } => {
                *provider = input.provider.unwrap_or_default().trim().to_owned();
                *env_var = optional(input.env_var);
                *scopes = clean_list(input.scopes);
            }
            EntryKind::Totp(t) => {
                if let Some(issuer) = optional(input.issuer) {
                    t.issuer = issuer;
                }
                t.account = input.account.unwrap_or_default().trim().to_owned();
            }
            _ => {}
        }
        if let Some(edit) = kind_edit {
            kinds::apply(e, edit);
        }
        if let Some(config) = new_totp_entry {
            e.set_primary_secret(config.secret.clone());
            if let EntryKind::Totp(t) = &mut e.kind {
                *t = config;
            }
        } else if let Some(secret) = &secret {
            e.set_primary_secret(secret.as_str());
        }
    })?;
    Ok(id)
}

/// Locks the vault if it's been idle past the timeout, and tells the UI.
fn lock_if_idle(app: &AppHandle) -> bool {
    let state = app.state::<AppState>();
    if !state.is_idle() {
        return false;
    }
    state
        .activity
        .record(Event::new(activity::Kind::AutoLocked));
    state.lock_all();
    let _ = app.emit("vault-locked", "idle");
    true
}

/// Locks the vault after the auto-lock timeout without activity and tells the UI.
fn spawn_auto_lock(app: AppHandle) {
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(5));
            lock_if_idle(&app);
        }
    });
}

#[derive(serde::Serialize)]
struct PlatformInfo {
    os: &'static str,
    mobile: bool,
}

/// Which build this is, so the UI can hide what this platform doesn't have.
#[tauri::command]
fn platform_info() -> PlatformInfo {
    PlatformInfo {
        os: std::env::consts::OS,
        mobile: cfg!(mobile),
    }
}

/// Where the vault lives: `%APPDATA%\HideOS` (or `$HIDE_VAULT`) on the PC,
/// the app's private data folder on Android.
fn vault_path(app: &AppHandle) -> Result<PathBuf, Box<dyn std::error::Error>> {
    #[cfg(desktop)]
    let path = {
        let _ = app;
        hide_core::default_vault_path().ok_or("couldn't determine the data directory")?
    };
    #[cfg(mobile)]
    let path = app.path().app_data_dir()?.join(autofill::VAULT_FILE);
    Ok(path)
}

/// Moves everything the app keeps outside the vault file into one folder of
/// your choosing: settings, the PIN and Windows Hello wraps, the lists of
/// paired browsers and phones, the sync key. With `$HIDE_VAULT` this gives a
/// test run a world of its own. Those files are tied to the vault they were
/// made for, so a run on another vault must never be let loose on the real
/// ones.
pub(crate) const DATA_DIR_ENV: &str = "HIDE_DATA_DIR";

fn data_dir_override() -> Option<PathBuf> {
    std::env::var_os(DATA_DIR_ENV)
        .filter(|dir| !dir.is_empty())
        .map(PathBuf::from)
}

/// Where settings and the pairing lists live: `%APPDATA%\com.hideos.desktop`.
pub(crate) fn config_dir(app: &AppHandle) -> tauri::Result<PathBuf> {
    match data_dir_override() {
        Some(dir) => Ok(dir.join("config")),
        None => app.path().app_config_dir(),
    }
}

/// Where files bound to this device live (PIN and Hello wraps, the sync
/// key): `%LOCALAPPDATA%\com.hideos.desktop`.
pub(crate) fn local_data_dir(app: &AppHandle) -> tauri::Result<PathBuf> {
    match data_dir_override() {
        Some(dir) => Ok(dir.join("local")),
        None => app.path().app_local_data_dir(),
    }
}

/// The process-wide session. On Android both folders are the app's data
/// folder (`Context.getDataDir()`), which is what the autofill service passes
/// when it gets there first.
fn shared_session(app: &AppHandle) -> Result<&'static shared::Shared, Box<dyn std::error::Error>> {
    let data_dir = local_data_dir(app)?;
    Ok(shared::init(vault_path(app)?, data_dir))
}

fn app_state(shared: &'static shared::Shared) -> AppState {
    AppState {
        shared,
        #[cfg(desktop)]
        agent: agent::AgentState::default(),
        #[cfg(desktop)]
        browser: browser::BrowserState::default(),
        #[cfg(desktop)]
        palette: palette::PaletteState::default(),
        reminders: security::Reminders::default(),
        import: io::ImportState::default(),
        #[cfg(desktop)]
        sync: sync::SyncState::default(),
        #[cfg(desktop)]
        cloud: cloud::CloudState::default(),
        #[cfg(desktop)]
        ssh: ssh_agent::SshAgentState::default(),
        #[cfg(desktop)]
        usbkey: usbkey::UsbKeyState::default(),
        #[cfg(mobile)]
        phone: phone_sync::PhoneSync::default(),
        #[cfg(desktop)]
        tray: tray::TrayState::default(),
    }
}

#[cfg(desktop)]
fn setup_desktop(app: &tauri::App) -> tauri::Result<()> {
    agent::start(app.handle().clone());
    browser::setup(app.handle());
    sync::setup(app.handle());
    cloud::setup(app.handle());
    ssh_agent::setup(app.handle());
    usbkey::setup(app.handle());
    palette::setup(app.handle())?;
    tray::setup(app.handle())?;
    if let Some(main) = app.get_webview_window("main") {
        let handle = app.handle().clone();
        main.on_window_event(move |event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if handle.state::<AppState>().tray.close_to_tray() {
                    api.prevent_close();
                    tray::hide_main(&handle);
                } else {
                    // The hidden palette window would otherwise keep the app running.
                    handle.exit(0);
                }
            }
        });
    }
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init());
    #[cfg(desktop)]
    let builder = builder.plugin(
        tauri_plugin_global_shortcut::Builder::new()
            .with_handler(|app, _shortcut, event| {
                if event.state == ShortcutState::Pressed {
                    palette::toggle(app);
                }
            })
            .build(),
    );
    #[cfg(mobile)]
    let builder = builder
        .plugin(tauri_plugin_hideos_keystore::init())
        .plugin(tauri_plugin_barcode_scanner::init());
    builder
        .setup(|app| {
            let shared = shared_session(app.handle())?;
            app.manage(app_state(shared));
            #[cfg(mobile)]
            io::sweep_cache(app.handle());
            start_over::purge_if_old(&shared.path);
            shared.timing.load(&palette::load_settings(app.handle()));
            shared.set_hooks(Box::new(TauriHooks(app.handle().clone())));
            clipboard::setup(app.handle());
            spawn_auto_lock(app.handle().clone());
            security::spawn_reminders(app.handle().clone());
            #[cfg(desktop)]
            setup_desktop(app)?;
            #[cfg(mobile)]
            phone_sync::setup(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            set_timing,
            create_vault,
            unlock,
            lock,
            touch,
            change_master_password,
            list_entries,
            get_entry,
            reveal_secret,
            copy_secret,
            copy_text,
            save_entry,
            delete_entry,
            generate_password,
            generate_passphrase,
            platform_info,
            activity::activity_list,
            activity::activity_clear,
            attachments::attachment_add,
            attachments::attachment_save,
            attachments::attachment_remove,
            #[cfg(desktop)]
            agent::agent_requests,
            #[cfg(desktop)]
            agent::answer_agent_request,
            #[cfg(desktop)]
            agent::agent_status,
            #[cfg(desktop)]
            ssh_agent::ssh_agent_status,
            #[cfg(desktop)]
            ssh_agent::ssh_agent_set_enabled,
            #[cfg(desktop)]
            browser::browser_status,
            #[cfg(desktop)]
            browser::browser_repair,
            #[cfg(desktop)]
            browser::browser_paired,
            #[cfg(desktop)]
            browser::browser_revoke,
            #[cfg(desktop)]
            browser::browser_set_enabled,
            #[cfg(desktop)]
            browser::browser_pair_pending,
            #[cfg(desktop)]
            browser::browser_pair_decision,
            #[cfg(desktop)]
            browser::browser_fill_pending,
            #[cfg(desktop)]
            browser::browser_fill_decision,
            #[cfg(desktop)]
            browser::browser_forget_sites,
            #[cfg(desktop)]
            browser::browser_set_copy_totp,
            profiles::list_profiles,
            profiles::save_profile,
            profiles::delete_profile,
            profiles::list_trusted_projects,
            profiles::untrust_project,
            tools::totp_code,
            tools::key_templates,
            tools::open_manage_page,
            tools::parse_totp_qr,
            #[cfg(desktop)]
            tools::scan_qr_from_clipboard,
            #[cfg(desktop)]
            palette::palette_hide,
            #[cfg(desktop)]
            palette::show_main,
            #[cfg(desktop)]
            palette::get_hotkey,
            #[cfg(desktop)]
            palette::set_hotkey,
            #[cfg(desktop)]
            autotype::autotype_status,
            #[cfg(desktop)]
            autotype::autotype_set_enabled,
            #[cfg(desktop)]
            autotype::autotype_target,
            #[cfg(desktop)]
            autotype::autotype_type,
            #[cfg(desktop)]
            hello::hello_status,
            #[cfg(desktop)]
            hello::hello_enable,
            #[cfg(desktop)]
            hello::hello_disable,
            #[cfg(desktop)]
            hello::hello_unlock,
            #[cfg(desktop)]
            usbkey::usbkey_status,
            #[cfg(desktop)]
            usbkey::usbkey_drives,
            #[cfg(desktop)]
            usbkey::usbkey_enable,
            #[cfg(desktop)]
            usbkey::usbkey_disable,
            #[cfg(desktop)]
            usbkey::usbkey_set_lock_on_remove,
            #[cfg(desktop)]
            usbkey::usbkey_unlock,
            #[cfg(mobile)]
            autofill::autofill_status,
            #[cfg(mobile)]
            autofill::autofill_enable,
            #[cfg(mobile)]
            autofill::autofill_disable,
            #[cfg(mobile)]
            fingerprint::fingerprint_status,
            #[cfg(mobile)]
            fingerprint::fingerprint_enable,
            #[cfg(mobile)]
            fingerprint::fingerprint_disable,
            #[cfg(mobile)]
            fingerprint::fingerprint_unlock,
            pin::pin_status,
            pin::pin_enable,
            pin::pin_disable,
            pin::pin_unlock,
            #[cfg(desktop)]
            tray::get_close_to_tray,
            #[cfg(desktop)]
            tray::set_close_to_tray,
            security::health_report,
            security::find_duplicate_key,
            security::breach_check,
            security::key_check_supported,
            security::check_key,
            io::pick_import_file,
            io::import_preview,
            io::import_apply,
            io::import_cancel,
            io::shred_import_source,
            io::export_backup,
            io::export_password_csv,
            io::shred_password_csv,
            trash::trash_list,
            trash::trash_restore,
            trash::trash_delete,
            trash::trash_empty,
            trash::backups_list,
            trash::backups_restore,
            recovery::recovery_status,
            recovery::recovery_enable,
            recovery::recovery_show,
            recovery::recovery_disable,
            recovery::recovery_check,
            recovery::recovery_unlock,
            start_over::start_over,
            start_over::start_over_undo,
            keyfile::unlock_options,
            keyfile::unlock_with_key_file,
            keyfile::keyfile_pick,
            keyfile::keyfile_use,
            keyfile::keyfile_status,
            keyfile::keyfile_add,
            keyfile::keyfile_remove,
            #[cfg(desktop)]
            files::file_pick_source,
            #[cfg(desktop)]
            files::file_pick_encrypted,
            #[cfg(desktop)]
            files::file_default_target,
            #[cfg(desktop)]
            files::file_pick_target,
            #[cfg(desktop)]
            files::file_pick_folder,
            #[cfg(desktop)]
            files::file_encrypt,
            #[cfg(desktop)]
            files::file_match_key,
            #[cfg(desktop)]
            files::file_check_password,
            #[cfg(desktop)]
            files::file_decrypt,
            #[cfg(desktop)]
            files::file_cancel,
            #[cfg(desktop)]
            files::file_reveal,
            #[cfg(desktop)]
            sync::sync_status,
            #[cfg(desktop)]
            sync::sync_set_enabled,
            #[cfg(desktop)]
            sync::sync_set_port,
            #[cfg(desktop)]
            sync::sync_pair_start,
            #[cfg(desktop)]
            sync::sync_pair_cancel,
            #[cfg(desktop)]
            sync::sync_pair_pending,
            #[cfg(desktop)]
            sync::sync_pair_decision,
            #[cfg(desktop)]
            sync::sync_devices,
            #[cfg(desktop)]
            sync::sync_device_rename,
            #[cfg(desktop)]
            sync::sync_device_revoke,
            #[cfg(desktop)]
            cloud::cloud_status,
            #[cfg(desktop)]
            cloud::cloud_pick_folder,
            #[cfg(desktop)]
            cloud::cloud_generate_passphrase,
            #[cfg(desktop)]
            cloud::cloud_setup,
            #[cfg(desktop)]
            cloud::cloud_join,
            #[cfg(desktop)]
            cloud::cloud_set_passphrase,
            #[cfg(desktop)]
            cloud::cloud_recreate,
            #[cfg(desktop)]
            cloud::cloud_sync_now,
            #[cfg(desktop)]
            cloud::cloud_show_passphrase,
            #[cfg(desktop)]
            cloud::cloud_stop,
            #[cfg(mobile)]
            phone_sync::phone_sync_status,
            #[cfg(mobile)]
            phone_sync::phone_pair_preview,
            #[cfg(mobile)]
            phone_sync::phone_pair,
            #[cfg(mobile)]
            phone_sync::phone_pair_finish,
            #[cfg(mobile)]
            phone_sync::phone_pair_abandon,
            #[cfg(mobile)]
            phone_sync::phone_sync_now,
            #[cfg(mobile)]
            phone_sync::phone_unpair,
            #[cfg(mobile)]
            phone_sync::phone_set_address,
        ])
        .build(tauri::generate_context!())
        .expect("error while building HideOS")
        .run(|app, event| match event {
            RunEvent::Exit => {
                app.state::<AppState>().lock_all();
                #[cfg(desktop)]
                sync::shutdown(&app.state::<AppState>());
            }
            // Back from the background: lock if it sat idle (the phone may
            // have slept), else sync with the PC.
            RunEvent::Resumed if app.try_state::<AppState>().is_some() => {
                let locked = lock_if_idle(app);
                #[cfg(mobile)]
                if !locked {
                    app.state::<AppState>().phone.resumed();
                }
                #[cfg(desktop)]
                let _ = locked;
            }
            _ => {}
        });
}
