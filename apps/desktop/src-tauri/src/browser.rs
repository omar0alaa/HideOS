//! The browser extension's side of the app: requests relayed by
//! `hideos-native-host`, pairing, and registering the native host with the
//! browsers. The contract is `docs/browser-extension.md`.

mod ops;
mod pairings;
mod register;
pub(crate) use crate::site;

use std::{
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    time::Duration,
};

use hide_agent::{
    BrowserOp, BrowserResult, ErrorCode, Response,
    browser::{
        DEFAULT_GENERATED_LEN, GenerateResult, HelloInfo, ListResult, NATIVE_HOST_EXE, PairResult,
        SaveResult,
    },
    server::ClientInfo,
};
use hide_core::{PasswordOptions, SecretString, Uuid, Vault, generator};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State, UserAttentionType};

use crate::{
    AppState,
    dto::{CmdResult, CommandError},
    palette,
};
pub(crate) use pairings::{PairedBrowser, Pairings};
use register::BrowserRegistration;

const PAIR_TIMEOUT: Duration = Duration::from_secs(120);
const GENERATE_LEN: std::ops::RangeInclusive<usize> = 8..=128;
/// Set to skip registering the native host at startup, e.g. when running a
/// test build that shouldn't repoint the browsers at itself.
const SKIP_REGISTRATION_ENV: &str = "HIDE_SKIP_BROWSER_REGISTRATION";

/// An error for the extension, with one of the doc's error codes.
#[derive(Debug)]
pub(crate) struct BrowserError {
    code: ErrorCode,
    message: String,
}

impl BrowserError {
    pub(crate) fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn internal(e: impl std::fmt::Display) -> Self {
        Self::new(ErrorCode::Internal, e.to_string())
    }
}

impl From<CommandError> for BrowserError {
    fn from(e: CommandError) -> Self {
        match e {
            CommandError::Locked => Self::new(ErrorCode::Locked, "HideOS is locked."),
            CommandError::Invalid(m) => Self::new(ErrorCode::Invalid, m),
            CommandError::WrongPassword => Self::internal("Unexpected password error."),
            CommandError::Failed(m) => Self::new(ErrorCode::Internal, m),
        }
    }
}

impl From<hide_core::Error> for BrowserError {
    fn from(e: hide_core::Error) -> Self {
        CommandError::from(e).into()
    }
}

type BrowserResultOf<T> = Result<T, BrowserError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PairAnswer {
    Approved,
    Denied,
    Timeout,
    /// Another pairing is already waiting for the user.
    Busy,
}

/// What dispatching needs from the app; the Tauri app in production, a temp
/// vault in tests.
pub(crate) trait Backend {
    fn enabled(&self) -> bool;
    fn app_version(&self) -> String;
    fn unlocked(&self) -> bool;
    fn pairings(&self) -> BrowserResultOf<&Pairings>;
    /// Reads the vault without counting as activity.
    fn read<T>(&self, f: impl FnOnce(&Vault) -> BrowserResultOf<T>) -> BrowserResultOf<T>;
    /// Changes and saves the vault, reverting on error; counts as activity.
    fn write<T>(&self, f: impl FnOnce(&mut Vault) -> BrowserResultOf<T>) -> BrowserResultOf<T>;
    /// Blocks until the user pairs or denies, or the timeout.
    fn ask_pair(&self, browser_name: &str, code: &str, origin: &str) -> PairAnswer;
    /// Withdraws a waiting pairing with this code from this caller, if any.
    fn cancel_pair(&self, code: &str, origin: &str);
    fn show_main(&self);
}

/// Answers one browser op. The caller has already checked who sent it.
pub(crate) fn dispatch(
    b: &impl Backend,
    origin: &str,
    token: Option<&SecretString>,
    op: BrowserOp,
) -> Response {
    match run(b, origin, token, op) {
        Ok(result) => Response::Browser { result },
        Err(e) => Response::error(e.code, e.message),
    }
}

fn run(
    b: &impl Backend,
    origin: &str,
    token: Option<&SecretString>,
    op: BrowserOp,
) -> BrowserResultOf<BrowserResult> {
    if let BrowserOp::Hello = op {
        return Ok(BrowserResult::Hello(HelloInfo {
            paired: paired_browser(b, token)?.is_some(),
            unlocked: b.unlocked(),
            enabled: b.enabled(),
            app_version: b.app_version(),
        }));
    }
    if !b.enabled() {
        return Err(BrowserError::new(
            ErrorCode::Disabled,
            "The browser extension is turned off in HideOS settings.",
        ));
    }
    match op {
        BrowserOp::Pair { browser_name, code } => {
            if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) {
                return Err(BrowserError::new(
                    ErrorCode::Invalid,
                    "The pairing code must be 6 digits.",
                ));
            }
            let name = pairings::clean_name(&browser_name);
            match b.ask_pair(&name, &code, origin) {
                PairAnswer::Approved => {
                    let token = b
                        .pairings()?
                        .add(&name, origin)
                        .map_err(BrowserError::internal)?;
                    return Ok(BrowserResult::Pair(PairResult { token }));
                }
                PairAnswer::Denied => {
                    return Err(BrowserError::new(
                        ErrorCode::Denied,
                        "Pairing was denied in HideOS.",
                    ));
                }
                PairAnswer::Timeout => {
                    return Err(BrowserError::new(
                        ErrorCode::Timeout,
                        "Nobody answered the pairing request in HideOS in time.",
                    ));
                }
                PairAnswer::Busy => {
                    return Err(BrowserError::new(
                        ErrorCode::Denied,
                        "Another browser is waiting to be paired. Answer that one in HideOS first.",
                    ));
                }
            }
        }
        BrowserOp::PairCancel { code } => {
            b.cancel_pair(&code, origin);
            return Ok(BrowserResult::Done);
        }
        BrowserOp::OpenApp => {
            b.show_main();
            return Ok(BrowserResult::Done);
        }
        _ => {}
    }

    let Some(browser_id) = paired_browser(b, token)? else {
        return Err(BrowserError::new(
            ErrorCode::Unpaired,
            "This browser isn't paired with HideOS.",
        ));
    };
    if let BrowserOp::Generate { length } = op {
        let length = length.unwrap_or(DEFAULT_GENERATED_LEN);
        if !GENERATE_LEN.contains(&length) {
            return Err(BrowserError::new(
                ErrorCode::Invalid,
                format!(
                    "The length must be between {} and {}.",
                    GENERATE_LEN.start(),
                    GENERATE_LEN.end()
                ),
            ));
        }
        let generated = generator::password(&PasswordOptions {
            length,
            ..PasswordOptions::default()
        })?;
        return Ok(BrowserResult::Generate(GenerateResult {
            password: generated.value,
        }));
    }
    if let BrowserOp::Unpair = op {
        b.pairings()?
            .remove(browser_id)
            .map_err(BrowserError::internal)?;
        return Ok(BrowserResult::Done);
    }
    if !b.unlocked() {
        return Err(BrowserError::new(ErrorCode::Locked, "HideOS is locked."));
    }
    match op {
        BrowserOp::List { url } => {
            // Non-web pages simply have no logins.
            let Some(page) = site::Site::page(&url) else {
                return Ok(BrowserResult::List(ListResult { logins: Vec::new() }));
            };
            let logins = b.read(|v| Ok(ops::list(v, &page)))?;
            Ok(BrowserResult::List(ListResult { logins }))
        }
        BrowserOp::Fill { url, id } => {
            let page = ops::page(&url)?;
            b.write(|v| ops::fill(v, &page, id))
                .map(BrowserResult::Fill)
        }
        BrowserOp::CheckSave {
            url,
            username,
            password,
        } => {
            let page = ops::page(&url)?;
            b.read(|v| Ok(ops::check_save(v, &page, &username, &password)))
                .map(BrowserResult::CheckSave)
        }
        BrowserOp::Save {
            url,
            username,
            password,
            id,
            title,
        } => {
            let page = ops::page(&url)?;
            let (id, outcome) =
                b.write(|v| ops::save(v, &page, &username, &password, id, title.as_deref()))?;
            Ok(BrowserResult::Save(SaveResult { id, outcome }))
        }
        // Answered above.
        BrowserOp::Hello
        | BrowserOp::Pair { .. }
        | BrowserOp::PairCancel { .. }
        | BrowserOp::OpenApp
        | BrowserOp::Unpair
        | BrowserOp::Generate { .. } => Err(BrowserError::internal("Unexpected request.")),
    }
}

/// The paired browser a token belongs to.
fn paired_browser(b: &impl Backend, token: Option<&SecretString>) -> BrowserResultOf<Option<Uuid>> {
    match token.filter(|t| !t.is_empty()) {
        Some(t) => b
            .pairings()?
            .verify(t.expose())
            .map_err(BrowserError::internal),
        None => Ok(None),
    }
}

/// Whether the pipe client is the `hideos-native-host.exe` next to this app.
pub(crate) fn is_native_host(client_exe: Option<&str>, app_exe: &Path) -> bool {
    let Some(exe) = client_exe.map(Path::new) else {
        return false;
    };
    let named_right = exe
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(NATIVE_HOST_EXE));
    match (exe.parent(), app_exe.parent()) {
        (Some(a), Some(b)) if named_right => register::same_path(a, b),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// The Tauri app
// ---------------------------------------------------------------------------

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PairRequest {
    request_id: u64,
    /// The name the extension gave, e.g. "Chrome".
    browser: String,
    /// The 6 digits the extension shows.
    code: String,
    /// Reported by the native host, e.g. `chrome-extension://…/`.
    origin: String,
}

struct PendingPair {
    request: PairRequest,
    tx: mpsc::Sender<bool>,
}

pub(crate) struct BrowserState {
    enabled: AtomicBool,
    pairings: OnceLock<Pairings>,
    pending: Mutex<Option<PendingPair>>,
    next_id: AtomicU64,
    registration_error: Mutex<Option<String>>,
}

impl Default for BrowserState {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            pairings: OnceLock::new(),
            pending: Mutex::new(None),
            next_id: AtomicU64::new(0),
            registration_error: Mutex::new(None),
        }
    }
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Loads the setting and pairings, and registers the native host in the
/// background. Never fails startup.
pub(crate) fn setup(app: &AppHandle) {
    let state = &app.state::<AppState>().browser;
    state.enabled.store(
        palette::load_settings(app).browser_extension,
        Ordering::Relaxed,
    );
    if let Ok(dir) = app.path().app_config_dir() {
        let _ = state.pairings.set(Pairings::new(dir.join("browsers.json")));
    }
    if std::env::var_os(SKIP_REGISTRATION_ENV).is_some_and(|v| !v.is_empty()) {
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || {
        let result = register_host();
        *guard(&app.state::<AppState>().browser.registration_error) = result.err();
    });
}

fn register_host() -> Result<(), String> {
    let dir = register::manifest_dir().map_err(|e| e.to_string())?;
    let host = register::host_path().map_err(|e| e.to_string())?;
    register::register(&dir, &host).map_err(|e| e.to_string())
}

struct TauriBackend<'a> {
    /// The native host's pipe connection; a pairing is dropped if it hangs up.
    client: &'a ClientInfo,
    app: &'a AppHandle,
    state: &'a AppState,
}

impl Backend for TauriBackend<'_> {
    fn enabled(&self) -> bool {
        self.state.browser.enabled.load(Ordering::Relaxed)
    }

    fn app_version(&self) -> String {
        self.app.package_info().version.to_string()
    }

    fn unlocked(&self) -> bool {
        self.state.session().vault.is_some()
    }

    fn pairings(&self) -> BrowserResultOf<&Pairings> {
        self.state
            .browser
            .pairings
            .get()
            .ok_or_else(|| BrowserError::internal("HideOS has no config folder."))
    }

    fn read<T>(&self, f: impl FnOnce(&Vault) -> BrowserResultOf<T>) -> BrowserResultOf<T> {
        self.state.with_vault_quiet(|v| Ok(f(v)))?
    }

    fn write<T>(&self, f: impl FnOnce(&mut Vault) -> BrowserResultOf<T>) -> BrowserResultOf<T> {
        // `mutate` reverts on error, which needs a CommandError; carry the
        // real error past it.
        let mut failure = None;
        let out = self.state.mutate(|v| match f(v) {
            Ok(t) => Ok(Some(t)),
            Err(e) => {
                failure = Some(e);
                Err(CommandError::Invalid(String::new()))
            }
        });
        if let Some(e) = failure {
            return Err(e);
        }
        out?.ok_or_else(|| BrowserError::internal("No result."))
    }

    fn ask_pair(&self, browser_name: &str, code: &str, origin: &str) -> PairAnswer {
        let browser = &self.state.browser;
        let id = browser.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let request = PairRequest {
            request_id: id,
            browser: browser_name.to_owned(),
            code: code.to_owned(),
            origin: origin.to_owned(),
        };
        let (tx, rx) = mpsc::channel();
        {
            let mut pending = guard(&browser.pending);
            if pending.is_some() {
                return PairAnswer::Busy;
            }
            *pending = Some(PendingPair {
                request: request.clone(),
                tx,
            });
        }
        let _ = self.app.emit("browser-pair-request", &request);
        palette::show_main_window(self.app);
        if let Some(main) = self.app.get_webview_window("main") {
            let _ = main.request_user_attention(Some(UserAttentionType::Critical));
        }

        // Wait in short steps so a host that went away (the popup closed and
        // the browser stopped it) takes its dialog with it.
        let deadline = std::time::Instant::now() + PAIR_TIMEOUT;
        let answer = loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break Err(RecvTimeoutError::Timeout);
            }
            match rx.recv_timeout(left.min(Duration::from_millis(250))) {
                Err(RecvTimeoutError::Timeout) if self.client.hung_up.is_set() => {
                    break Ok(false);
                }
                Err(RecvTimeoutError::Timeout) => {}
                other => break other,
            }
        };
        {
            let mut pending = guard(&browser.pending);
            if pending.as_ref().is_some_and(|p| p.request.request_id == id) {
                *pending = None;
            }
        }
        let _ = self.app.emit("browser-pair-done", id);
        match answer {
            Ok(true) => PairAnswer::Approved,
            Ok(false) | Err(RecvTimeoutError::Disconnected) => PairAnswer::Denied,
            Err(RecvTimeoutError::Timeout) => PairAnswer::Timeout,
        }
    }

    fn cancel_pair(&self, code: &str, origin: &str) {
        if let Some(p) = guard(&self.state.browser.pending)
            .as_ref()
            .filter(|p| p.request.code == code && p.request.origin == origin)
        {
            let _ = p.tx.send(false);
        }
    }

    fn show_main(&self) {
        palette::show_main_window(self.app);
    }
}

/// `Request::Browser` from the agent pipe.
pub(crate) fn handle(
    app: &AppHandle,
    client: &ClientInfo,
    origin: &str,
    token: Option<&SecretString>,
    op: BrowserOp,
) -> Response {
    let trusted = std::env::current_exe()
        .map(|app_exe| is_native_host(client.exe.as_deref(), &app_exe))
        .unwrap_or(false);
    if !trusted {
        return Response::error(
            ErrorCode::Denied,
            "Only the HideOS native host next to the app can make browser requests.",
        );
    }
    let state = app.state::<AppState>();
    dispatch(
        &TauriBackend {
            client,
            app,
            state: &state,
        },
        origin,
        token,
        op,
    )
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserStatus {
    enabled: bool,
    /// Where the native host should be, next to the app.
    host_path: String,
    host_found: bool,
    manifest_dir: String,
    browsers: Vec<BrowserRegistration>,
    /// The bundled unpacked extension for Chrome, Opera and Edge, if present.
    extension_dir: Option<String>,
    /// Why the last registration failed.
    error: Option<String>,
}

/// Drops Windows' `\\?\` prefix for display.
fn display_path(p: &Path) -> String {
    let s = p.display().to_string();
    s.strip_prefix(r"\\?\").map(str::to_owned).unwrap_or(s)
}

fn extension_dir(app: &AppHandle) -> Option<String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = app.path().resource_dir() {
        candidates.push(dir.join("extension"));
    }
    // A dev build runs from target\debug; use the extension's own build.
    if cfg!(debug_assertions) {
        candidates.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension/dist/chrome"));
    }
    candidates
        .into_iter()
        .find(|d| d.join("manifest.json").is_file())
        .map(|d| display_path(&std::fs::canonicalize(&d).unwrap_or(d)))
}

fn status(app: &AppHandle, state: &AppState) -> BrowserStatus {
    let host = register::host_path().ok();
    let dir = register::manifest_dir().ok();
    let browsers = match (&dir, &host) {
        (Some(dir), Some(host)) => register::status(dir, host),
        _ => Vec::new(),
    };
    BrowserStatus {
        enabled: state.browser.enabled.load(Ordering::Relaxed),
        host_path: host.as_deref().map(display_path).unwrap_or_default(),
        host_found: host.as_deref().is_some_and(Path::is_file),
        manifest_dir: dir.as_deref().map(display_path).unwrap_or_default(),
        browsers,
        extension_dir: extension_dir(app),
        error: guard(&state.browser.registration_error).clone(),
    }
}

#[tauri::command]
pub fn browser_status(app: AppHandle, state: State<'_, AppState>) -> BrowserStatus {
    status(&app, &state)
}

/// Rewrites the manifests and registry keys.
#[tauri::command]
pub fn browser_repair(app: AppHandle, state: State<'_, AppState>) -> CmdResult<BrowserStatus> {
    let result = register_host();
    *guard(&state.browser.registration_error) = result.clone().err();
    result
        .map_err(|e| CommandError::Failed(format!("Couldn't register with the browsers: {e}")))?;
    Ok(status(&app, &state))
}

fn pairings_of(state: &AppState) -> CmdResult<&Pairings> {
    state
        .browser
        .pairings
        .get()
        .ok_or_else(|| CommandError::Failed("HideOS has no config folder.".into()))
}

#[tauri::command]
pub fn browser_paired(state: State<'_, AppState>) -> CmdResult<Vec<PairedBrowser>> {
    pairings_of(&state)?
        .list()
        .map_err(|e| CommandError::Failed(format!("Couldn't read paired browsers: {e}")))
}

#[tauri::command]
pub fn browser_revoke(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.touch();
    pairings_of(&state)?
        .remove(id)
        .map(drop)
        .map_err(|e| CommandError::Failed(format!("Couldn't revoke the browser: {e}")))
}

#[tauri::command]
pub fn browser_set_enabled(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> CmdResult<bool> {
    state.touch();
    let mut settings = palette::load_settings(&app);
    settings.browser_extension = enabled;
    palette::save_settings(&app, &settings)
        .map_err(|e| CommandError::Failed(format!("Couldn't save settings: {e}")))?;
    state.browser.enabled.store(enabled, Ordering::Relaxed);
    if !enabled {
        // A pairing waiting for an answer is refused.
        if let Some(p) = guard(&state.browser.pending).as_ref() {
            let _ = p.tx.send(false);
        }
    }
    Ok(enabled)
}

/// The pairing request waiting for an answer, for a UI that (re)loads.
#[tauri::command]
pub fn browser_pair_pending(state: State<'_, AppState>) -> Option<PairRequest> {
    guard(&state.browser.pending)
        .as_ref()
        .map(|p| p.request.clone())
}

#[tauri::command]
pub fn browser_pair_decision(state: State<'_, AppState>, request_id: u64, approve: bool) {
    state.touch();
    let enabled = state.browser.enabled.load(Ordering::Relaxed);
    if let Some(p) = guard(&state.browser.pending)
        .as_ref()
        .filter(|p| p.request.request_id == request_id)
    {
        let _ = p.tx.send(approve && enabled);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use hide_agent::browser::{CheckSaveResult, SaveOutcome, SaveStatus};
    use hide_core::{Entry, EntryKind, KdfParams, TotpConfig};

    use super::*;

    /// A temp vault and pairings file standing in for the app.
    struct TestApp {
        _dir: tempfile::TempDir,
        vault: RefCell<Option<Vault>>,
        pairings: Pairings,
        enabled: Cell<bool>,
        answer: Cell<PairAnswer>,
        asked: RefCell<Vec<(String, String, String)>>,
        writes: Cell<usize>,
        shown: Cell<bool>,
        cancelled: RefCell<Vec<(String, String)>>,
    }

    impl TestApp {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let vault = Vault::create(
                dir.path().join("v.hide"),
                "correct horse battery",
                KdfParams::new(1024, 1, 1).unwrap(),
            )
            .unwrap();
            Self {
                pairings: Pairings::new(dir.path().join("browsers.json")),
                _dir: dir,
                vault: RefCell::new(Some(vault)),
                enabled: Cell::new(true),
                answer: Cell::new(PairAnswer::Approved),
                asked: RefCell::new(Vec::new()),
                writes: Cell::new(0),
                shown: Cell::new(false),
                cancelled: RefCell::new(Vec::new()),
            }
        }

        fn add(&self, entry: Entry) -> Uuid {
            let mut v = self.vault.borrow_mut();
            let v = v.as_mut().unwrap();
            let id = v.add(entry).unwrap();
            v.save().unwrap();
            id
        }

        fn entry(&self, id: Uuid) -> Entry {
            self.vault
                .borrow()
                .as_ref()
                .unwrap()
                .get(id)
                .unwrap()
                .clone()
        }

        fn lock(&self) {
            *self.vault.borrow_mut() = None;
        }

        fn call(&self, token: Option<&str>, op: BrowserOp) -> Response {
            let token = token.map(SecretString::from);
            dispatch(self, "chrome-extension://test/", token.as_ref(), op)
        }

        fn ok(&self, token: Option<&str>, op: BrowserOp) -> BrowserResult {
            match self.call(token, op) {
                Response::Browser { result } => result,
                other => panic!("expected a result, got {other:?}"),
            }
        }

        fn err(&self, token: Option<&str>, op: BrowserOp) -> ErrorCode {
            match self.call(token, op) {
                Response::Error { code, .. } => code,
                other => panic!("expected an error, got {other:?}"),
            }
        }

        fn pair(&self) -> String {
            match self.ok(
                None,
                BrowserOp::Pair {
                    browser_name: "Chrome".into(),
                    code: "482913".into(),
                },
            ) {
                BrowserResult::Pair(p) => p.token.expose().to_owned(),
                other => panic!("{other:?}"),
            }
        }
    }

    impl Backend for TestApp {
        fn enabled(&self) -> bool {
            self.enabled.get()
        }
        fn app_version(&self) -> String {
            "0.0.0-test".into()
        }
        fn unlocked(&self) -> bool {
            self.vault.borrow().is_some()
        }
        fn pairings(&self) -> BrowserResultOf<&Pairings> {
            Ok(&self.pairings)
        }
        fn read<T>(&self, f: impl FnOnce(&Vault) -> BrowserResultOf<T>) -> BrowserResultOf<T> {
            let v = self.vault.borrow();
            f(v.as_ref()
                .ok_or(BrowserError::new(ErrorCode::Locked, "locked"))?)
        }
        fn write<T>(&self, f: impl FnOnce(&mut Vault) -> BrowserResultOf<T>) -> BrowserResultOf<T> {
            let mut v = self.vault.borrow_mut();
            let v = v
                .as_mut()
                .ok_or(BrowserError::new(ErrorCode::Locked, "locked"))?;
            match f(v) {
                Ok(t) => {
                    v.save()?;
                    self.writes.set(self.writes.get() + 1);
                    Ok(t)
                }
                Err(e) => {
                    if v.is_dirty() {
                        v.revert()?;
                    }
                    Err(e)
                }
            }
        }
        fn ask_pair(&self, name: &str, code: &str, origin: &str) -> PairAnswer {
            self.asked
                .borrow_mut()
                .push((name.into(), code.into(), origin.into()));
            self.answer.get()
        }
        fn cancel_pair(&self, code: &str, origin: &str) {
            self.cancelled
                .borrow_mut()
                .push((code.into(), origin.into()));
        }
        fn show_main(&self) {
            self.shown.set(true);
        }
    }

    fn login(title: &str, user: &str, pw: &str, url: &str) -> Entry {
        let mut e = Entry::password(title, user, pw);
        if let EntryKind::Password { urls, .. } = &mut e.kind {
            urls.push(url.into());
        }
        e
    }

    fn hello(app: &TestApp, token: Option<&str>) -> HelloInfo {
        match app.ok(token, BrowserOp::Hello) {
            BrowserResult::Hello(h) => h,
            other => panic!("{other:?}"),
        }
    }

    fn list(app: &TestApp, token: &str, url: &str) -> Vec<hide_agent::browser::BrowserLogin> {
        match app.ok(Some(token), BrowserOp::List { url: url.into() }) {
            BrowserResult::List(l) => l.logins,
            other => panic!("{other:?}"),
        }
    }

    fn check(app: &TestApp, token: &str, url: &str, user: &str, pw: &str) -> CheckSaveResult {
        match app.ok(
            Some(token),
            BrowserOp::CheckSave {
                url: url.into(),
                username: user.into(),
                password: pw.into(),
            },
        ) {
            BrowserResult::CheckSave(c) => c,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn full_flow_pair_list_fill_check_save() {
        let app = TestApp::new();
        let mut gh = login("GitHub", "omar", "gh-pw", "https://github.com/login");
        if let EntryKind::Password { totp, .. } = &mut gh.kind {
            *totp = Some(TotpConfig::new("GitHub", "omar", "JBSWY3DPEHPK3PXP"));
        }
        let gh = app.add(gh);
        let gist = app.add(login(
            "Gist only",
            "gisty",
            "gist-pw",
            "https://gist.github.com",
        ));
        app.add(login("Evil", "x", "x", "https://github.com.evil.io"));
        app.add(Entry::api_key("GitHub key", "github", "ghp_x", None));

        // Not paired yet.
        let h = hello(&app, None);
        assert!(!h.paired && h.unlocked && h.enabled);
        assert_eq!(h.app_version, "0.0.0-test");
        assert_eq!(
            app.err(
                None,
                BrowserOp::List {
                    url: "https://github.com/".into()
                }
            ),
            ErrorCode::Unpaired
        );
        assert_eq!(
            app.err(
                Some("made-up"),
                BrowserOp::List {
                    url: "https://github.com/".into()
                }
            ),
            ErrorCode::Unpaired
        );

        // Pair: the user is asked with the extension's name and code.
        let token = app.pair();
        assert_eq!(
            app.asked.borrow().as_slice(),
            [(
                "Chrome".to_string(),
                "482913".to_string(),
                "chrome-extension://test/".to_string()
            )]
        );
        assert!(hello(&app, Some(&token)).paired);
        assert_eq!(app.pairings.list().unwrap().len(), 1);

        // List: matches only, never passwords.
        let logins = list(&app, &token, "https://github.com/settings");
        assert_eq!(logins.len(), 1);
        assert_eq!(logins[0].id, gh);
        assert_eq!(logins[0].username, "omar");
        assert!(logins[0].has_totp);
        let on_gist = list(&app, &token, "https://gist.github.com/");
        assert_eq!(on_gist.iter().map(|l| l.id).collect::<Vec<_>>(), [gist, gh]);
        assert!(
            list(&app, &token, "https://github.com.evil.io/")
                .iter()
                .all(|l| l.id != gh)
        );
        assert!(list(&app, &token, "chrome://settings").is_empty());
        assert_eq!(app.writes.get(), 0, "listing doesn't write");

        // Fill: username, password, 2FA code, and the use is recorded.
        let BrowserResult::Fill(fill) = app.ok(
            Some(&token),
            BrowserOp::Fill {
                url: "https://github.com/login".into(),
                id: gh,
            },
        ) else {
            panic!()
        };
        assert_eq!(fill.username, "omar");
        assert_eq!(fill.password.expose(), "gh-pw");
        let code = fill.totp.expect("2FA code");
        assert_eq!(code.len(), 6);
        assert!(app.entry(gh).last_used.is_some());
        // A forged id for another site, or an unknown one.
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::Fill {
                    url: "https://github.com/".into(),
                    id: gist
                }
            ),
            ErrorCode::Mismatch
        );
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::Fill {
                    url: "https://evil.io/".into(),
                    id: gh
                }
            ),
            ErrorCode::Mismatch
        );
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::Fill {
                    url: "http://github.com/".into(),
                    id: gh
                }
            ),
            ErrorCode::Mismatch
        );
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::Fill {
                    url: "https://github.com/".into(),
                    id: Uuid::new_v4()
                }
            ),
            ErrorCode::NotFound
        );
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::Fill {
                    url: "file:///x".into(),
                    id: gh
                }
            ),
            ErrorCode::Invalid
        );

        // check_save compares inside the app.
        let same = check(&app, &token, "https://github.com/", "omar", "gh-pw");
        assert_eq!((same.status, same.id), (SaveStatus::Same, Some(gh)));
        let changed = check(&app, &token, "https://github.com/", "OMAR ", "new-pw");
        assert_eq!(
            (changed.status, changed.id),
            (SaveStatus::Changed, Some(gh))
        );
        let new = check(&app, &token, "https://github.com/", "someone-else", "pw");
        assert_eq!((new.status, new.id), (SaveStatus::New, None));

        // Save with id updates the password; the old one goes to history.
        let BrowserResult::Save(saved) = app.ok(
            Some(&token),
            BrowserOp::Save {
                url: "https://github.com/".into(),
                username: "omar".into(),
                password: "new-pw".into(),
                id: Some(gh),
                title: None,
            },
        ) else {
            panic!()
        };
        assert_eq!((saved.id, saved.outcome), (gh, SaveOutcome::Updated));
        let e = app.entry(gh);
        assert_eq!(e.primary_secret().expose(), "new-pw");
        assert_eq!(e.history.len(), 1);
        assert_eq!(e.history[0].value.expose(), "gh-pw");
        assert_eq!(
            check(&app, &token, "https://github.com/", "omar", "new-pw").status,
            SaveStatus::Same
        );
        // ...but not for an entry of another site.
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::Save {
                    url: "https://example.com/".into(),
                    username: "omar".into(),
                    password: "x".into(),
                    id: Some(gh),
                    title: None,
                },
            ),
            ErrorCode::Mismatch
        );
        assert_eq!(app.entry(gh).primary_secret().expose(), "new-pw");

        // Save without id creates a login titled after the site, URL = origin.
        let BrowserResult::Save(created) = app.ok(
            Some(&token),
            BrowserOp::Save {
                url: "https://www.Example.com/signin?next=/".into(),
                username: " me@example.com ".into(),
                password: "ex-pw".into(),
                id: None,
                title: None,
            },
        ) else {
            panic!()
        };
        assert_eq!(created.outcome, SaveOutcome::Created);
        let e = app.entry(created.id);
        assert_eq!(e.title, "example.com");
        let EntryKind::Password { username, urls, .. } = &e.kind else {
            panic!()
        };
        assert_eq!(username, "me@example.com");
        assert_eq!(urls, &["https://www.example.com".to_string()]);
        assert_eq!(list(&app, &token, "https://example.com/").len(), 1);
        // A second login on the same site gets a distinct title.
        let BrowserResult::Save(second) = app.ok(
            Some(&token),
            BrowserOp::Save {
                url: "https://example.com/".into(),
                username: "other".into(),
                password: "pw2".into(),
                id: None,
                title: None,
            },
        ) else {
            panic!()
        };
        assert_eq!(app.entry(second.id).title, "example.com (other)");
        // A given title is used.
        let BrowserResult::Save(titled) = app.ok(
            Some(&token),
            BrowserOp::Save {
                url: "https://example.com/".into(),
                username: "third".into(),
                password: "pw3".into(),
                id: None,
                title: Some("Work wiki".into()),
            },
        ) else {
            panic!()
        };
        assert_eq!(app.entry(titled.id).title, "Work wiki");
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::Save {
                    url: "https://example.com/".into(),
                    username: "x".into(),
                    password: "".into(),
                    id: None,
                    title: None,
                },
            ),
            ErrorCode::Invalid
        );

        // Generate needs a token but not an unlocked vault.
        app.lock();
        let BrowserResult::Generate(g) = app.ok(Some(&token), BrowserOp::Generate { length: None })
        else {
            panic!()
        };
        assert_eq!(g.password.len(), DEFAULT_GENERATED_LEN);
        assert_eq!(
            app.err(Some(&token), BrowserOp::Generate { length: Some(3) }),
            ErrorCode::Invalid
        );
        assert_eq!(
            app.err(None, BrowserOp::Generate { length: None }),
            ErrorCode::Unpaired
        );

        // Locked: everything else that needs the vault says so.
        let h = hello(&app, Some(&token));
        assert!(h.paired && !h.unlocked);
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::List {
                    url: "https://github.com/".into()
                }
            ),
            ErrorCode::Locked
        );
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::Fill {
                    url: "https://github.com/".into(),
                    id: gh
                }
            ),
            ErrorCode::Locked
        );
        assert!(matches!(
            app.ok(Some(&token), BrowserOp::Unpair),
            BrowserResult::Done
        ));
        assert!(!hello(&app, Some(&token)).paired);
        assert!(matches!(
            app.ok(None, BrowserOp::OpenApp),
            BrowserResult::Done
        ));
        assert!(app.shown.get());
    }

    #[test]
    fn unpair_and_revoke() {
        let app = TestApp::new();
        let token = app.pair();
        assert!(matches!(
            app.ok(Some(&token), BrowserOp::Unpair),
            BrowserResult::Done
        ));
        assert!(!hello(&app, Some(&token)).paired);
        assert_eq!(
            app.err(Some(&token), BrowserOp::Unpair),
            ErrorCode::Unpaired
        );

        let token = app.pair();
        let id = app.pairings.list().unwrap()[0].id;
        app.pairings.remove(id).unwrap();
        assert_eq!(
            app.err(
                Some(&token),
                BrowserOp::List {
                    url: "https://a.com/".into()
                }
            ),
            ErrorCode::Unpaired
        );
    }

    #[test]
    fn pairing_answers() {
        let app = TestApp::new();
        let pair = |code: &str| BrowserOp::Pair {
            browser_name: "Firefox".into(),
            code: code.into(),
        };
        app.answer.set(PairAnswer::Denied);
        assert_eq!(app.err(None, pair("123456")), ErrorCode::Denied);
        app.answer.set(PairAnswer::Timeout);
        assert_eq!(app.err(None, pair("123456")), ErrorCode::Timeout);
        app.answer.set(PairAnswer::Busy);
        assert_eq!(app.err(None, pair("123456")), ErrorCode::Denied);
        assert!(app.pairings.list().unwrap().is_empty());
        // Bad codes are refused before asking anyone.
        let asked = app.asked.borrow().len();
        assert_eq!(app.err(None, pair("12345")), ErrorCode::Invalid);
        assert_eq!(app.err(None, pair("12345a")), ErrorCode::Invalid);
        assert_eq!(app.asked.borrow().len(), asked);
        // Pairing works while locked.
        app.lock();
        app.answer.set(PairAnswer::Approved);
        assert!(matches!(
            app.ok(None, pair("654321")),
            BrowserResult::Pair(_)
        ));
    }

    #[test]
    fn pair_cancel_needs_no_token_and_reaches_the_app() {
        let app = TestApp::new();
        app.lock();
        assert!(matches!(
            app.ok(
                None,
                BrowserOp::PairCancel {
                    code: "482913".into()
                }
            ),
            BrowserResult::Done
        ));
        assert_eq!(
            app.cancelled.borrow().as_slice(),
            [("482913".to_string(), "chrome-extension://test/".to_string())]
        );
    }

    #[test]
    fn disabled_turns_everything_off() {
        let app = TestApp::new();
        let token = app.pair();
        app.enabled.set(false);
        let h = hello(&app, Some(&token));
        assert!(!h.enabled && h.paired);
        for op in [
            BrowserOp::Pair {
                browser_name: "x".into(),
                code: "123456".into(),
            },
            BrowserOp::OpenApp,
            BrowserOp::Unpair,
            BrowserOp::Generate { length: None },
            BrowserOp::List {
                url: "https://a.com/".into(),
            },
        ] {
            assert_eq!(app.err(Some(&token), op), ErrorCode::Disabled);
        }
        app.enabled.set(true);
        assert!(hello(&app, Some(&token)).paired);
    }

    #[test]
    fn only_the_host_next_to_the_app_is_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let app_exe = dir.path().join("hideos-desktop.exe");
        let host = dir.path().join("hideos-native-host.exe");
        let host = host.to_str().unwrap();
        assert!(is_native_host(Some(host), &app_exe));
        assert!(is_native_host(Some(&host.to_uppercase()), &app_exe));
        let elsewhere = dir.path().join("sub").join("hideos-native-host.exe");
        assert!(!is_native_host(elsewhere.to_str(), &app_exe));
        let other = dir.path().join("hide.exe");
        assert!(!is_native_host(other.to_str(), &app_exe));
        assert!(!is_native_host(
            Some(r"C:\Temp\hideos-native-host.exe"),
            &app_exe
        ));
        assert!(!is_native_host(None, &app_exe));
    }
}
