mod agent;
mod dto;
mod hello;
mod io;
mod palette;
mod pin;
mod profiles;
mod security;
mod tools;
mod tray;

use std::{
    ops::RangeInclusive,
    path::PathBuf,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use crate::dto::CustomFieldInput;
use hide_core::{
    CustomField, Entry, EntryKind, KdfParams, PassphraseOptions, PasswordOptions, SecretString,
    TotpConfig, Uuid, Vault, generator,
};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tauri_plugin_global_shortcut::ShortcutState;
use zeroize::Zeroizing;

use crate::dto::{
    CmdResult, CommandError, EntryDetail, EntryInput, EntrySummary, Generated, SecretField, Status,
};

pub(crate) const DEFAULT_AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
pub(crate) const DEFAULT_CLIPBOARD_CLEAR: Duration = hide_clipboard::DEFAULT_CLEAR_AFTER;
/// Choices offered in Settings; anything else is refused.
const AUTO_LOCK_RANGE: RangeInclusive<u64> = 60..=60 * 60;
const CLIPBOARD_CLEAR_RANGE: RangeInclusive<u64> = 10..=5 * 60;
const MIN_MASTER_PASSWORD_LEN: usize = 8;

pub(crate) struct AppState {
    pub(crate) path: PathBuf,
    session: Mutex<Session>,
    pub(crate) agent: agent::AgentState,
    pub(crate) palette: palette::PaletteState,
    pub(crate) reminders: security::Reminders,
    pub(crate) import: io::ImportState,
    pub(crate) pin: pin::PinState,
    pub(crate) tray: tray::TrayState,
    pub(crate) timing: Timing,
}

/// The user's auto-lock and clipboard timeouts, read on every tick and copy.
pub(crate) struct Timing {
    auto_lock_secs: AtomicU64,
    clipboard_clear_secs: AtomicU64,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            auto_lock_secs: AtomicU64::new(DEFAULT_AUTO_LOCK.as_secs()),
            clipboard_clear_secs: AtomicU64::new(DEFAULT_CLIPBOARD_CLEAR.as_secs()),
        }
    }
}

impl Timing {
    fn auto_lock(&self) -> Duration {
        Duration::from_secs(self.auto_lock_secs.load(Ordering::Relaxed))
    }

    fn clipboard_clear(&self) -> Duration {
        Duration::from_secs(self.clipboard_clear_secs.load(Ordering::Relaxed))
    }

    /// Takes saved values, falling back to the defaults for anything out of range.
    fn load(&self, settings: &palette::Settings) {
        let pick = |v: u64, range: &RangeInclusive<u64>, default: Duration| {
            if range.contains(&v) {
                v
            } else {
                default.as_secs()
            }
        };
        self.auto_lock_secs.store(
            pick(settings.auto_lock_secs, &AUTO_LOCK_RANGE, DEFAULT_AUTO_LOCK),
            Ordering::Relaxed,
        );
        self.clipboard_clear_secs.store(
            pick(
                settings.clipboard_clear_secs,
                &CLIPBOARD_CLEAR_RANGE,
                DEFAULT_CLIPBOARD_CLEAR,
            ),
            Ordering::Relaxed,
        );
    }
}

pub(crate) struct Session {
    pub(crate) vault: Option<Vault>,
    last_activity: Instant,
    /// Last secret we copied, so locking or quitting can clear it.
    copied: Option<Zeroizing<String>>,
}

impl Session {
    fn lock(&mut self) {
        self.vault = None;
        if let Some(secret) = self.copied.take() {
            let _ = hide_clipboard::clear_if_unchanged(&secret);
        }
    }
}

impl AppState {
    pub(crate) fn session(&self) -> MutexGuard<'_, Session> {
        self.session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(crate) fn touch(&self) {
        self.session().last_activity = Instant::now();
    }

    /// Locks the vault and drops any pending or remembered CLI approvals.
    fn lock_all(&self) {
        self.session().lock();
        self.agent.reset();
        self.import.reset();
    }

    fn vault_op<T>(&self, touch: bool, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        let mut session = self.session();
        if touch {
            session.last_activity = Instant::now();
        }
        let vault = session.vault.as_mut().ok_or(CommandError::Locked)?;
        vault.refresh()?;
        f(vault)
    }

    fn mutate_op<T>(
        &self,
        touch: bool,
        f: impl FnOnce(&mut Vault) -> CmdResult<T>,
    ) -> CmdResult<T> {
        self.vault_op(touch, |vault| {
            let result = f(vault).and_then(|out| {
                vault.save()?;
                Ok(out)
            });
            if result.is_err() && vault.is_dirty() {
                let _ = vault.revert();
            }
            result
        })
    }

    /// Runs `f` on the unlocked vault after picking up changes made elsewhere
    /// (e.g. by the CLI). Counts as user activity.
    pub(crate) fn with_vault<T>(&self, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        self.vault_op(true, f)
    }

    /// Like `with_vault`, then saves. On failure the in-memory vault is reverted
    /// to what's on disk, so the UI never shows changes that weren't saved.
    pub(crate) fn mutate<T>(&self, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        self.mutate_op(true, f)
    }

    /// For CLI requests, which mustn't keep an idle vault unlocked.
    pub(crate) fn with_vault_quiet<T>(
        &self,
        f: impl FnOnce(&mut Vault) -> CmdResult<T>,
    ) -> CmdResult<T> {
        self.vault_op(false, f)
    }

    pub(crate) fn mutate_quiet<T>(
        &self,
        f: impl FnOnce(&mut Vault) -> CmdResult<T>,
    ) -> CmdResult<T> {
        self.mutate_op(false, f)
    }
}

/// Runs blocking work (Argon2 takes a few hundred ms) off the main thread.
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> CmdResult<T> + Send + 'static,
) -> CmdResult<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| CommandError::Failed(e.to_string()))?
}

fn check_new_password(password: &str) -> CmdResult<()> {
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
        let vault = Vault::create(&state.path, &password, KdfParams::default())?;
        // A new vault has a new key, so an old PIN wrap at this path is dropped.
        pin::password_verified(&app, &vault.vault_key_bytes());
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
        let vault = Vault::open(&state.path, &password)?;
        // Restarts the PIN's 3-day window.
        pin::password_verified(&app, &vault.vault_key_bytes());
        {
            let mut session = state.session();
            session.vault = Some(vault);
            session.last_activity = Instant::now();
        }
        security::remind(&app);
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
fn touch(state: State<'_, AppState>) -> bool {
    let mut session = state.session();
    session.last_activity = Instant::now();
    session.vault.is_some()
}

#[tauri::command]
async fn change_master_password(app: AppHandle, current: String, new: String) -> CmdResult<()> {
    let (current, new) = (Zeroizing::new(current), Zeroizing::new(new));
    check_new_password(&new)?;
    blocking(move || {
        // The vault key stays the same, so a PIN wrap stays valid.
        let vault_key = app.state::<AppState>().with_vault(|v| {
            v.change_password(&current, &new, None)?;
            Ok(v.vault_key_bytes())
        })?;
        pin::password_verified(&app, &vault_key);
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

fn copy_and_schedule_clear(state: &AppState, value: Zeroizing<String>) -> CmdResult<()> {
    hide_clipboard::copy_secret(&value)
        .map_err(|e| CommandError::Failed(format!("Couldn't copy: {e}")))?;
    let to_clear = value.clone();
    let after = state.timing.clipboard_clear();
    thread::spawn(move || {
        thread::sleep(after);
        let _ = hide_clipboard::clear_if_unchanged(&to_clear);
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
        (SecretField::Primary, _) => e.primary_secret().expose(),
        (SecretField::Notes, _) => e.notes.expose(),
        (SecretField::Username, EntryKind::Password { username, .. }) => username.as_str(),
        (SecretField::Url, EntryKind::Password { urls, .. }) => {
            urls.first().map_or("", String::as_str)
        }
        (SecretField::Totp, EntryKind::Password { totp: Some(t), .. })
        | (SecretField::Totp, EntryKind::Totp(t)) => t.secret.expose(),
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
            Some(v) => SecretString::new(Zeroizing::new(v.clone()).as_str()),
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
    let secret = SecretString::new(Zeroizing::new(input.secret.unwrap_or_default()).as_str());
    if secret.is_empty() {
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
    let secret = input.secret.map(Zeroizing::new).filter(|s| !s.is_empty());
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
            EntryKind::Note { .. } => {}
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

/// Locks the vault after the auto-lock timeout without activity and tells the UI.
fn spawn_auto_lock(app: AppHandle) {
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(5));
            let state = app.state::<AppState>();
            let idle = {
                let session = state.session();
                session.vault.is_some()
                    && session.last_activity.elapsed() >= state.timing.auto_lock()
            };
            if idle {
                state.lock_all();
                let _ = app.emit("vault-locked", "idle");
            }
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let path = hide_core::default_vault_path().expect("couldn't determine the data directory");
    tauri::Builder::default()
        .manage(AppState {
            path,
            session: Mutex::new(Session {
                vault: None,
                last_activity: Instant::now(),
                copied: None,
            }),
            agent: agent::AgentState::default(),
            palette: palette::PaletteState::default(),
            reminders: security::Reminders::default(),
            import: io::ImportState::default(),
            pin: pin::PinState::default(),
            tray: tray::TrayState::default(),
            timing: Timing::default(),
        })
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(
            tauri_plugin_global_shortcut::Builder::new()
                .with_handler(|app, _shortcut, event| {
                    if event.state == ShortcutState::Pressed {
                        palette::toggle(app);
                    }
                })
                .build(),
        )
        .setup(|app| {
            app.state::<AppState>()
                .timing
                .load(&palette::load_settings(app.handle()));
            spawn_auto_lock(app.handle().clone());
            agent::start(app.handle().clone());
            security::spawn_reminders(app.handle().clone());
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
            agent::agent_requests,
            agent::answer_agent_request,
            agent::agent_status,
            profiles::list_profiles,
            profiles::save_profile,
            profiles::delete_profile,
            profiles::list_trusted_projects,
            profiles::untrust_project,
            tools::totp_code,
            tools::key_templates,
            tools::open_manage_page,
            tools::scan_qr_from_clipboard,
            palette::palette_hide,
            palette::show_main,
            palette::get_hotkey,
            palette::set_hotkey,
            hello::hello_status,
            hello::hello_enable,
            hello::hello_disable,
            hello::hello_unlock,
            pin::pin_status,
            pin::pin_enable,
            pin::pin_disable,
            pin::pin_unlock,
            tray::get_close_to_tray,
            tray::set_close_to_tray,
            security::health_report,
            security::breach_check,
            security::key_check_supported,
            security::check_key,
            io::pick_import_file,
            io::import_preview,
            io::import_apply,
            io::import_cancel,
            io::shred_import_source,
            io::export_backup,
        ])
        .build(tauri::generate_context!())
        .expect("error while building HideOS")
        .run(|app, event| {
            if let RunEvent::Exit = event {
                app.state::<AppState>().lock_all();
            }
        });
}
