//! The browser extension's side of the app: requests relayed by
//! `hideos-native-host`, pairing, and registering the native host with the
//! browsers. The contract is `docs/browser-extension.md`.

mod caller;
mod ops;
mod pairings;
mod register;
pub(crate) use crate::site;

use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
    },
    time::{Duration, Instant},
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
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State, UserAttentionType};

use crate::{
    AppState,
    activity::{Event, Kind},
    dto::{CmdResult, CommandError},
    palette,
};
use caller::{BrowserProgram, Proc};
use pairings::{Lookup, Paired};
pub(crate) use pairings::{PairedBrowser, Pairings};
use register::BrowserRegistration;

/// How long a pairing or fill request waits for the user.
const ASK_TIMEOUT: Duration = Duration::from_secs(120);
const GENERATE_LEN: std::ops::RangeInclusive<usize> = 8..=128;
/// Fill requests waiting for the user at once; more are refused.
const MAX_WAITING_FILLS: usize = 4;
/// Set to skip registering the native host at startup, e.g. when running a
/// test build that shouldn't repoint the browsers at itself.
const SKIP_REGISTRATION_ENV: &str = "HIDE_SKIP_BROWSER_REGISTRATION";
const NOT_PAIRED: &str = "This browser isn't paired with HideOS.";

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

/// The user's answer to a browser's first fill on a site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FillAnswer {
    Once,
    /// Fill, and let this browser fill on this site from now on.
    Always,
    Denied,
    Timeout,
    /// Too many fill requests are already waiting.
    Busy,
}

/// What the fill approval dialog shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FillAsk {
    /// The paired browser's name, e.g. "Chrome".
    pub(crate) browser: String,
    /// The site the login is for, e.g. `github.com`.
    pub(crate) site: String,
    /// The page asking, e.g. `gist.github.com`.
    pub(crate) page: String,
    pub(crate) title: String,
    pub(crate) username: String,
}

/// At most `max` requests per `window`.
pub(crate) struct RateLimit {
    max: usize,
    window: Duration,
    hits: Mutex<VecDeque<Instant>>,
}

impl RateLimit {
    pub(crate) fn new(max: usize, window: Duration) -> Self {
        Self {
            max,
            window,
            hits: Mutex::new(VecDeque::new()),
        }
    }

    /// Counts a request at `now`; false if it's one too many.
    pub(crate) fn allow(&self, now: Instant) -> bool {
        let mut hits = guard(&self.hits);
        while hits
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= self.window)
        {
            hits.pop_front();
        }
        if hits.len() >= self.max {
            return false;
        }
        hits.push_back(now);
        true
    }
}

/// Limits for the ops anyone who can start the native host may send.
pub(crate) struct RateLimits {
    pair: RateLimit,
    open_app: RateLimit,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            pair: RateLimit::new(5, Duration::from_secs(60)),
            open_app: RateLimit::new(10, Duration::from_secs(60)),
        }
    }
}

/// What dispatching needs from the app; the Tauri app in production, a temp
/// vault in tests.
pub(crate) trait Backend {
    fn enabled(&self) -> bool;
    fn app_version(&self) -> String;
    fn unlocked(&self) -> bool;
    fn pairings(&self) -> BrowserResultOf<&Pairings>;
    /// The native host and its ancestors, as Windows reports them.
    fn caller(&self) -> Vec<Proc>;
    fn limits(&self) -> &RateLimits;
    /// Reads the vault without counting as activity.
    fn read<T>(&self, f: impl FnOnce(&Vault) -> BrowserResultOf<T>) -> BrowserResultOf<T>;
    /// Changes and saves the vault, reverting on error; counts as activity.
    fn write<T>(&self, f: impl FnOnce(&mut Vault) -> BrowserResultOf<T>) -> BrowserResultOf<T>;
    /// Blocks until the user pairs or denies, or the timeout.
    fn ask_pair(
        &self,
        browser_name: &str,
        code: &str,
        origin: &str,
        program: &BrowserProgram,
    ) -> PairAnswer;
    /// Withdraws a waiting pairing with this code from this caller, if any.
    fn cancel_pair(&self, code: &str, origin: &str);
    /// Blocks until the user answers a first fill on a site, or the timeout.
    fn ask_fill(&self, ask: &FillAsk) -> FillAnswer;
    fn show_main(&self);
    /// Adds to the activity log.
    fn record(&self, event: Event);
}

/// Answers one browser op. The caller has already checked that the pipe
/// client is our native host.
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
        return hello(b, token).map(BrowserResult::Hello);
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
            return pair(b, origin, &browser_name, &code).map(BrowserResult::Pair);
        }
        BrowserOp::PairCancel { code } => {
            b.cancel_pair(&code, origin);
            return Ok(BrowserResult::Done);
        }
        BrowserOp::OpenApp => {
            if !b.limits().open_app.allow(Instant::now()) {
                return Err(BrowserError::new(
                    ErrorCode::RateLimited,
                    "HideOS was asked to open too often. Wait a minute and try again.",
                ));
            }
            b.show_main();
            return Ok(BrowserResult::Done);
        }
        BrowserOp::Unpair => {
            // Forgetting a pairing lets nothing in, so it only needs the token.
            let removed = match token.filter(|t| !t.is_empty()) {
                Some(t) => b
                    .pairings()?
                    .remove_token(t.expose())
                    .map_err(BrowserError::internal)?,
                None => false,
            };
            return if removed {
                b.record(Event::new(Kind::BrowserRemoved));
                Ok(BrowserResult::Done)
            } else {
                Err(BrowserError::new(ErrorCode::Unpaired, NOT_PAIRED))
            };
        }
        _ => {}
    }

    let paired = authorize(b, token)?;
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
    if !b.unlocked() {
        // Asking for a login, not just looking.
        if matches!(op, BrowserOp::Fill { .. } | BrowserOp::Save { .. }) {
            b.record(Event::new(Kind::BrowserLocked).who(&paired.name));
        }
        return Err(BrowserError::new(ErrorCode::Locked, "HideOS is locked."));
    }
    match op {
        BrowserOp::List { url } => {
            // Non-web pages simply have no logins.
            let Some(page) = site::Site::page(&url) else {
                return Ok(BrowserResult::List(ListResult { logins: Vec::new() }));
            };
            let approved = approved_sites(b, &paired)?;
            let logins =
                b.read(|v| Ok(ops::list(v, &page, |s| approved.iter().any(|a| a == s))))?;
            Ok(BrowserResult::List(ListResult { logins }))
        }
        BrowserOp::Fill { url, id } => {
            let page = ops::page(&url)?;
            let target = b.read(|v| ops::fill_target(v, &page, id))?;
            let filled = Event::new(Kind::BrowserFilled)
                .who(&paired.name)
                .what(&target.title)
                .site(&page.display_host());
            if !approved_sites(b, &paired)?.contains(&target.site) {
                approve_fill(b, &paired, &page, target)?;
            }
            let result = b.write(|v| ops::fill(v, &page, id))?;
            b.record(filled);
            Ok(BrowserResult::Fill(result))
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
            let (id, outcome, title) = b.write(|v| {
                let (id, outcome) =
                    ops::save(v, &page, &username, &password, id, title.as_deref())?;
                let title = v.get(id).map(|e| e.title.clone()).unwrap_or_default();
                Ok((id, outcome, title))
            })?;
            b.record(
                Event::new(Kind::BrowserSaved)
                    .who(&paired.name)
                    .what(&title)
                    .site(&page.display_host()),
            );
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

fn hello(b: &impl Backend, token: Option<&SecretString>) -> BrowserResultOf<HelloInfo> {
    let (paired, problem) = if token.is_some_and(|t| !t.is_empty()) {
        match authorize(b, token) {
            Ok(_) => (true, None),
            // Known but not checkable before the first unlock: the popup says
            // "locked", and the check happens once it's unlocked.
            Err(e) if e.code == ErrorCode::Locked => (true, None),
            Err(e) if e.code == ErrorCode::Unpaired && e.message != NOT_PAIRED => {
                (false, Some(e.message))
            }
            Err(e) if e.code == ErrorCode::Unpaired => (false, None),
            Err(e) => return Err(e),
        }
    } else {
        (false, None)
    };
    Ok(HelloInfo {
        paired,
        unlocked: b.unlocked(),
        enabled: b.enabled(),
        app_version: b.app_version(),
        problem,
    })
}

fn pair(
    b: &impl Backend,
    origin: &str,
    browser_name: &str,
    code: &str,
) -> BrowserResultOf<PairResult> {
    if !b.limits().pair.allow(Instant::now()) {
        return Err(BrowserError::new(
            ErrorCode::RateLimited,
            "Too many pairing requests. Wait a minute and try again.",
        ));
    }
    // New pairings are signed with a key only the unlocked vault gives.
    if !b.pairings()?.has_key() {
        return Err(BrowserError::new(
            ErrorCode::Locked,
            "Unlock HideOS, then pair again.",
        ));
    }
    let Some(program) = caller::browser_of(&b.caller()) else {
        return Err(BrowserError::new(
            ErrorCode::Denied,
            "HideOS couldn't tell which browser is asking, so it can't pair it.",
        ));
    };
    let name = pairings::clean_name(browser_name);
    match b.ask_pair(&name, code, origin, &program) {
        PairAnswer::Approved => {
            let token = b
                .pairings()?
                .add(&name, origin, program)
                .map_err(BrowserError::internal)?;
            b.record(Event::new(Kind::BrowserPaired).who(&name));
            Ok(PairResult { token })
        }
        PairAnswer::Denied => Err(BrowserError::new(
            ErrorCode::Denied,
            "Pairing was denied in HideOS.",
        )),
        PairAnswer::Timeout => Err(BrowserError::new(
            ErrorCode::Timeout,
            "Nobody answered the pairing request in HideOS in time.",
        )),
        PairAnswer::Busy => Err(BrowserError::new(
            ErrorCode::Denied,
            "Another browser is waiting to be paired. Answer that one in HideOS first.",
        )),
    }
}

/// The verified pairing a token belongs to, started by the browser it was
/// paired with.
fn authorize(b: &impl Backend, token: Option<&SecretString>) -> BrowserResultOf<Paired> {
    let Some(token) = token.filter(|t| !t.is_empty()) else {
        return Err(BrowserError::new(ErrorCode::Unpaired, NOT_PAIRED));
    };
    let paired = match b
        .pairings()?
        .lookup(token.expose())
        .map_err(BrowserError::internal)?
    {
        Lookup::Paired(p) => p,
        Lookup::Unknown => return Err(BrowserError::new(ErrorCode::Unpaired, NOT_PAIRED)),
        Lookup::Tampered => {
            return Err(BrowserError::new(
                ErrorCode::Unpaired,
                "HideOS can't verify this browser's pairing. Pair this browser again.",
            ));
        }
        Lookup::Unverified => {
            return Err(BrowserError::new(
                ErrorCode::Locked,
                "Unlock HideOS so it can check this browser's pairing.",
            ));
        }
    };
    let chain = b.caller();
    match &paired.program {
        Some(program) if caller::check(&chain, program) => {}
        Some(program) => {
            return Err(BrowserError::new(
                ErrorCode::Unpaired,
                format!(
                    "This pairing belongs to {}, which didn't send this request. Pair this browser again.",
                    program.exe
                ),
            ));
        }
        // Paired by 0.9.0, which didn't record the browser: record it now.
        None => {
            let Some(program) = caller::browser_of(&chain) else {
                return Err(BrowserError::new(
                    ErrorCode::Unpaired,
                    "HideOS couldn't tell which browser is asking. Pair this browser again.",
                ));
            };
            b.pairings()?
                .set_program(paired.id, program)
                .map_err(BrowserError::internal)?;
        }
    }
    Ok(paired)
}

fn approved_sites(b: &impl Backend, paired: &Paired) -> BrowserResultOf<Vec<String>> {
    b.pairings()?
        .sites(paired.id)
        .map_err(BrowserError::internal)
}

/// Asks the user before a browser's first fill on a site.
fn approve_fill(
    b: &impl Backend,
    paired: &Paired,
    page: &site::Site,
    target: ops::FillTarget,
) -> BrowserResultOf<()> {
    let ask = FillAsk {
        browser: paired.name.clone(),
        site: target.site,
        page: page.display_host(),
        title: target.title,
        username: target.username,
    };
    let refused = |kind: Kind| {
        b.record(
            Event::new(kind)
                .who(&ask.browser)
                .what(&ask.title)
                .site(&ask.page),
        );
    };
    match b.ask_fill(&ask) {
        FillAnswer::Once => Ok(()),
        FillAnswer::Always => {
            b.pairings()?
                .allow_site(paired.id, &ask.site)
                .map_err(BrowserError::internal)?;
            Ok(())
        }
        FillAnswer::Denied => {
            refused(Kind::BrowserDenied);
            Err(BrowserError::new(
                ErrorCode::Denied,
                "Filling was denied in HideOS.",
            ))
        }
        FillAnswer::Timeout => {
            refused(Kind::BrowserTimedOut);
            Err(BrowserError::new(
                ErrorCode::Timeout,
                "Nobody answered in HideOS in time.",
            ))
        }
        FillAnswer::Busy => Err(BrowserError::new(
            ErrorCode::Denied,
            "Too many fill requests are waiting in HideOS. Answer those first.",
        )),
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
    /// The name the extension gave, e.g. "Chrome". Claimed, not verified.
    browser: String,
    /// The 6 digits the extension shows.
    code: String,
    /// Reported by the native host, e.g. `chrome-extension://…/`. Claimed,
    /// not verified.
    origin: String,
    /// The program that started the native host, as Windows reports it, e.g.
    /// `chrome.exe in C:\…`. Recorded with the pairing.
    program: String,
}

struct PendingPair {
    request: PairRequest,
    tx: mpsc::Sender<bool>,
}

/// A paired browser's first fill on a site, waiting for the user.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FillRequest {
    request_id: u64,
    browser: String,
    site: String,
    page: String,
    title: String,
    username: String,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FillDecision {
    Deny,
    Once,
    Always,
}

struct PendingFill {
    request: FillRequest,
    tx: mpsc::Sender<FillDecision>,
}

pub(crate) struct BrowserState {
    enabled: AtomicBool,
    pairings: OnceLock<Pairings>,
    pending: Mutex<Option<PendingPair>>,
    fills: Mutex<Vec<PendingFill>>,
    next_id: AtomicU64,
    limits: RateLimits,
    registration_error: Mutex<Option<String>>,
}

impl Default for BrowserState {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(true),
            pairings: OnceLock::new(),
            pending: Mutex::new(None),
            fills: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(0),
            limits: RateLimits::default(),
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
    if let Ok(dir) = crate::config_dir(app) {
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

/// After any unlock: hands the pairings their key from the vault (making the
/// vault's local secret if it has none yet), which also adopts a 0.9.0 file.
pub(crate) fn unlocked(app: &AppHandle) {
    let state = app.state::<AppState>();
    let Some(pairings) = state.browser.pairings.get() else {
        return;
    };
    // Saves only when something is new: the local secret, or the note that
    // a 0.9.0 file has had its one chance to be adopted.
    let key = state.mutate_quiet(|v| {
        let adopt = v.first_time(pairings::ADOPT_STEP);
        Ok((v.ensure_local_key(pairings::KEY_CONTEXT)?, adopt))
    });
    match key.map(|(k, adopt)| pairings.set_key(k, adopt)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => eprintln!("HideOS: couldn't check paired browsers: {e}"),
        Err(e) => eprintln!("HideOS: no key for paired browsers: {e:?}"),
    }
}

fn register_host() -> Result<(), String> {
    let dir = register::manifest_dir().map_err(|e| e.to_string())?;
    let host = register::host_path().map_err(|e| e.to_string())?;
    register::register(&dir, &host).map_err(|e| e.to_string())
}

/// Shows the main window and flashes it in the taskbar.
fn bring_forward(app: &AppHandle) {
    palette::show_main_window(app);
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.request_user_attention(Some(UserAttentionType::Critical));
    }
}

enum Waited<T> {
    Answer(T),
    /// The host hung up, or `give_up` said so.
    Gone,
    Timeout,
}

/// Waits for the user's answer in short steps, so a host that went away (the
/// popup closed and the browser stopped it) takes its dialog with it.
fn wait_for<T>(
    rx: &mpsc::Receiver<T>,
    client: &ClientInfo,
    give_up: impl Fn() -> bool,
) -> Waited<T> {
    let deadline = Instant::now() + ASK_TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Waited::Timeout;
        }
        match rx.recv_timeout(left.min(Duration::from_millis(250))) {
            Ok(answer) => return Waited::Answer(answer),
            Err(RecvTimeoutError::Disconnected) => return Waited::Gone,
            Err(RecvTimeoutError::Timeout) if client.hung_up.is_set() || give_up() => {
                return Waited::Gone;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

struct TauriBackend<'a> {
    /// The native host's pipe connection; a dialog is dropped if it hangs up.
    client: &'a ClientInfo,
    app: &'a AppHandle,
    state: &'a AppState,
    /// The host's process chain, read once on first use.
    chain: OnceLock<Vec<Proc>>,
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

    fn caller(&self) -> Vec<Proc> {
        self.chain
            .get_or_init(|| self.client.pid.map(caller::chain_of).unwrap_or_default())
            .clone()
    }

    fn limits(&self) -> &RateLimits {
        &self.state.browser.limits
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

    fn ask_pair(
        &self,
        browser_name: &str,
        code: &str,
        origin: &str,
        program: &BrowserProgram,
    ) -> PairAnswer {
        let browser = &self.state.browser;
        let id = browser.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let request = PairRequest {
            request_id: id,
            browser: browser_name.to_owned(),
            code: code.to_owned(),
            origin: origin.to_owned(),
            program: program.describe(),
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
        bring_forward(self.app);

        let answer = wait_for(&rx, self.client, || false);
        {
            let mut pending = guard(&browser.pending);
            if pending.as_ref().is_some_and(|p| p.request.request_id == id) {
                *pending = None;
            }
        }
        let _ = self.app.emit("browser-pair-done", id);
        match answer {
            Waited::Answer(true) => PairAnswer::Approved,
            Waited::Answer(false) | Waited::Gone => PairAnswer::Denied,
            Waited::Timeout => PairAnswer::Timeout,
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

    fn ask_fill(&self, ask: &FillAsk) -> FillAnswer {
        let browser = &self.state.browser;
        let id = browser.next_id.fetch_add(1, Ordering::SeqCst) + 1;
        let request = FillRequest {
            request_id: id,
            browser: ask.browser.clone(),
            site: ask.site.clone(),
            page: ask.page.clone(),
            title: ask.title.clone(),
            username: ask.username.clone(),
        };
        let (tx, rx) = mpsc::channel();
        {
            let mut fills = guard(&browser.fills);
            if fills.len() >= MAX_WAITING_FILLS {
                return FillAnswer::Busy;
            }
            fills.push(PendingFill {
                request: request.clone(),
                tx,
            });
        }
        let _ = self.app.emit("browser-fill-request", &request);
        bring_forward(self.app);

        // Locking, or turning the extension off, refuses it.
        let answer = wait_for(&rx, self.client, || !self.unlocked() || !self.enabled());
        guard(&browser.fills).retain(|p| p.request.request_id != id);
        let _ = self.app.emit("browser-fill-done", id);
        match answer {
            Waited::Answer(FillDecision::Once) => FillAnswer::Once,
            Waited::Answer(FillDecision::Always) => FillAnswer::Always,
            Waited::Answer(FillDecision::Deny) | Waited::Gone => FillAnswer::Denied,
            Waited::Timeout => FillAnswer::Timeout,
        }
    }

    fn show_main(&self) {
        palette::show_main_window(self.app);
    }

    fn record(&self, event: Event) {
        self.state.activity.record(event);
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
            chain: OnceLock::new(),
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

/// Forgets a pairing, and with it the sites it may fill on.
#[tauri::command]
pub fn browser_revoke(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.touch();
    let pairings = pairings_of(&state)?;
    let name = pairings
        .list()
        .ok()
        .and_then(|list| list.into_iter().find(|b| b.id == id))
        .map(|b| b.name);
    let removed = pairings
        .remove(id)
        .map_err(|e| CommandError::Failed(format!("Couldn't revoke the browser: {e}")))?;
    if removed {
        state
            .activity
            .record(Event::new(Kind::BrowserRemoved).who(name.as_deref().unwrap_or_default()));
    }
    Ok(())
}

/// Makes a paired browser ask again before filling on any site.
#[tauri::command]
pub fn browser_forget_sites(state: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    state.touch();
    if state.session().vault.is_none() {
        return Err(CommandError::Locked);
    }
    pairings_of(&state)?
        .forget_sites(id)
        .map(drop)
        .map_err(|e| CommandError::Failed(format!("Couldn't forget the approved sites: {e}")))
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
        // Anything waiting for an answer is refused.
        if let Some(p) = guard(&state.browser.pending).as_ref() {
            let _ = p.tx.send(false);
        }
        for p in guard(&state.browser.fills).iter() {
            let _ = p.tx.send(FillDecision::Deny);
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

/// Fill requests waiting for an answer, oldest first, for a UI that (re)loads.
#[tauri::command]
pub fn browser_fill_pending(state: State<'_, AppState>) -> Vec<FillRequest> {
    guard(&state.browser.fills)
        .iter()
        .map(|p| p.request.clone())
        .collect()
}

#[tauri::command]
pub fn browser_fill_decision(state: State<'_, AppState>, request_id: u64, decision: FillDecision) {
    state.touch();
    let enabled = state.browser.enabled.load(Ordering::Relaxed);
    if let Some(p) = guard(&state.browser.fills)
        .iter()
        .find(|p| p.request.request_id == request_id)
    {
        let _ = p.tx.send(if enabled {
            decision
        } else {
            FillDecision::Deny
        });
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use hide_agent::browser::{CheckSaveResult, SaveOutcome, SaveStatus};
    use hide_core::{Entry, EntryKind, KdfParams, TotpConfig};

    use super::*;

    const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    const HOST: &str = r"C:\Program Files\HideOS\hideos-native-host.exe";
    const CMD: &str = r"C:\Windows\System32\cmd.exe";

    /// How Chrome starts the host: through cmd.exe.
    fn chain(browser: &str) -> Vec<Proc> {
        vec![
            Proc {
                exe: HOST.into(),
                started: 30,
            },
            Proc {
                exe: CMD.into(),
                started: 20,
            },
            Proc {
                exe: browser.into(),
                started: 10,
            },
        ]
    }

    /// A temp vault and pairings file standing in for the app.
    struct TestApp {
        dir: tempfile::TempDir,
        vault: RefCell<Option<Vault>>,
        pairings: Pairings,
        enabled: Cell<bool>,
        answer: Cell<PairAnswer>,
        asked: RefCell<Vec<(String, String, String, String)>>,
        fill_answer: Cell<FillAnswer>,
        fills_asked: RefCell<Vec<FillAsk>>,
        chain: RefCell<Vec<Proc>>,
        limits: RateLimits,
        writes: Cell<usize>,
        shown: Cell<bool>,
        cancelled: RefCell<Vec<(String, String)>>,
        events: RefCell<Vec<Event>>,
    }

    impl TestApp {
        fn new() -> Self {
            let app = Self::without_key();
            app.unlock_key();
            app
        }

        /// As right after HideOS starts, before the first unlock.
        fn without_key() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let vault = Vault::create(
                dir.path().join("v.hide"),
                "correct horse battery",
                KdfParams::new(1024, 1, 1).unwrap(),
            )
            .unwrap();
            Self {
                pairings: Pairings::new(dir.path().join("browsers.json")),
                dir,
                vault: RefCell::new(Some(vault)),
                enabled: Cell::new(true),
                answer: Cell::new(PairAnswer::Approved),
                asked: RefCell::new(Vec::new()),
                fill_answer: Cell::new(FillAnswer::Once),
                fills_asked: RefCell::new(Vec::new()),
                chain: RefCell::new(chain(CHROME)),
                limits: RateLimits::default(),
                writes: Cell::new(0),
                shown: Cell::new(false),
                cancelled: RefCell::new(Vec::new()),
                events: RefCell::new(Vec::new()),
            }
        }

        /// What `browser::unlocked` does.
        fn unlock_key(&self) {
            let key = self
                .vault
                .borrow_mut()
                .as_mut()
                .unwrap()
                .ensure_local_key(pairings::KEY_CONTEXT)
                .unwrap();
            self.pairings.set_key(key, true).unwrap();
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
            self.err_message(token, op).0
        }

        fn err_message(&self, token: Option<&str>, op: BrowserOp) -> (ErrorCode, String) {
            match self.call(token, op) {
                Response::Error { code, message } => (code, message),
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
        fn caller(&self) -> Vec<Proc> {
            self.chain.borrow().clone()
        }
        fn limits(&self) -> &RateLimits {
            &self.limits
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
        fn ask_pair(
            &self,
            name: &str,
            code: &str,
            origin: &str,
            program: &BrowserProgram,
        ) -> PairAnswer {
            self.asked.borrow_mut().push((
                name.into(),
                code.into(),
                origin.into(),
                program.describe(),
            ));
            self.answer.get()
        }
        fn cancel_pair(&self, code: &str, origin: &str) {
            self.cancelled
                .borrow_mut()
                .push((code.into(), origin.into()));
        }
        fn ask_fill(&self, ask: &FillAsk) -> FillAnswer {
            self.fills_asked.borrow_mut().push(ask.clone());
            self.fill_answer.get()
        }
        fn show_main(&self) {
            self.shown.set(true);
        }

        fn record(&self, event: Event) {
            self.events.borrow_mut().push(event);
        }
    }

    impl TestApp {
        /// The kinds recorded so far, and forgets them.
        fn recorded(&self) -> Vec<Kind> {
            self.events.take().iter().map(|e| e.kind).collect()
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

    fn fill_op(url: &str, id: Uuid) -> BrowserOp {
        BrowserOp::Fill {
            url: url.into(),
            id,
        }
    }

    fn fill(app: &TestApp, token: &str, url: &str, id: Uuid) -> hide_agent::browser::FillResult {
        match app.ok(Some(token), fill_op(url, id)) {
            BrowserResult::Fill(f) => f,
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

        // Pair: the user is asked with the extension's name and code, and the
        // program that really started the host.
        let token = app.pair();
        assert_eq!(
            app.asked.borrow().as_slice(),
            [(
                "Chrome".to_string(),
                "482913".to_string(),
                "chrome-extension://test/".to_string(),
                r"chrome.exe in C:\Program Files\Google\Chrome\Application".to_string(),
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
        assert!(logins[0].needs_approval);
        // A full URL stays on its host.
        let on_gist = list(&app, &token, "https://gist.github.com/");
        assert_eq!(on_gist.iter().map(|l| l.id).collect::<Vec<_>>(), [gist]);
        assert!(
            list(&app, &token, "https://github.com.evil.io/")
                .iter()
                .all(|l| l.id != gh)
        );
        assert!(list(&app, &token, "chrome://settings").is_empty());
        assert_eq!(app.writes.get(), 0, "listing doesn't write");

        // Fill: username, password, 2FA code, and the use is recorded.
        let fill = fill(&app, &token, "https://github.com/login", gh);
        assert_eq!(fill.username, "omar");
        assert_eq!(fill.password.expose(), "gh-pw");
        let code = fill.totp.expect("2FA code");
        assert_eq!(code.len(), 6);
        assert!(app.entry(gh).last_used.is_some());
        // A forged id for another site, or an unknown one.
        for (url, id, code) in [
            ("https://github.com/", gist, ErrorCode::Mismatch),
            ("https://evil.io/", gh, ErrorCode::Mismatch),
            ("http://github.com/", gh, ErrorCode::Mismatch),
            ("https://github.com/", Uuid::new_v4(), ErrorCode::NotFound),
            ("file:///x", gh, ErrorCode::Invalid),
        ] {
            assert_eq!(app.err(Some(&token), fill_op(url, id)), code, "{url}");
        }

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
        // Same host with or without www, but not other subdomains or ports.
        assert_eq!(list(&app, &token, "https://example.com/").len(), 1);
        assert!(list(&app, &token, "https://login.example.com/").is_empty());
        assert!(list(&app, &token, "https://www.example.com:8443/").is_empty());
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
        // Saved with a port: exactly that host and port.
        let BrowserResult::Save(local) = app.ok(
            Some(&token),
            BrowserOp::Save {
                url: "http://localhost:3000/login".into(),
                username: "dev".into(),
                password: "pw".into(),
                id: None,
                title: None,
            },
        ) else {
            panic!()
        };
        assert_eq!(app.entry(local.id).title, "localhost:3000");
        assert_eq!(list(&app, &token, "http://localhost:3000/").len(), 1);
        assert!(list(&app, &token, "http://localhost:5173/").is_empty());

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
            app.err(Some(&token), fill_op("https://github.com/", gh)),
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
    fn first_fill_on_a_site_needs_approval() {
        let app = TestApp::new();
        let gh = app.add(login("GitHub", "omar", "gh-pw", "github.com"));
        let bank = app.add(login("Bank", "me", "bank-pw", "https://bank.com"));
        let token = app.pair();

        // Denied: nothing is handed out or recorded.
        app.fill_answer.set(FillAnswer::Denied);
        assert_eq!(
            app.err(Some(&token), fill_op("https://gist.github.com/", gh)),
            ErrorCode::Denied
        );
        assert!(app.entry(gh).last_used.is_none());
        assert_eq!(
            app.fills_asked.borrow().as_slice(),
            [FillAsk {
                browser: "Chrome".into(),
                site: "github.com".into(),
                page: "gist.github.com".into(),
                title: "GitHub".into(),
                username: "omar".into(),
            }]
        );
        app.fill_answer.set(FillAnswer::Timeout);
        assert_eq!(
            app.err(Some(&token), fill_op("https://github.com/", gh)),
            ErrorCode::Timeout
        );
        app.fill_answer.set(FillAnswer::Busy);
        assert_eq!(
            app.err(Some(&token), fill_op("https://github.com/", gh)),
            ErrorCode::Denied
        );
        assert_eq!(
            app.recorded(),
            [
                Kind::BrowserPaired,
                Kind::BrowserDenied,
                Kind::BrowserTimedOut
            ]
        );

        // Once: filled, and asked again next time.
        app.fill_answer.set(FillAnswer::Once);
        fill(&app, &token, "https://github.com/", gh);
        assert_eq!(app.recorded(), [Kind::BrowserFilled]);
        let asked = app.fills_asked.borrow().len();
        fill(&app, &token, "https://github.com/", gh);
        assert_eq!(app.fills_asked.borrow().len(), asked + 1);

        // Always: remembered for this pairing and site, subdomains included
        // because the login is for the whole of github.com.
        app.fill_answer.set(FillAnswer::Always);
        fill(&app, &token, "https://github.com/", gh);
        app.fill_answer.set(FillAnswer::Denied);
        let asked = app.fills_asked.borrow().len();
        fill(&app, &token, "https://github.com/", gh);
        fill(&app, &token, "https://gist.github.com/", gh);
        assert_eq!(app.fills_asked.borrow().len(), asked);
        assert!(!list(&app, &token, "https://github.com/")[0].needs_approval);
        // Another site still asks.
        assert!(list(&app, &token, "https://bank.com/")[0].needs_approval);
        assert_eq!(
            app.err(Some(&token), fill_op("https://bank.com/", bank)),
            ErrorCode::Denied
        );
        // So does another pairing on the same site.
        let other = app.pair();
        assert!(list(&app, &other, "https://github.com/")[0].needs_approval);
        assert_eq!(
            app.err(Some(&other), fill_op("https://github.com/", gh)),
            ErrorCode::Denied
        );
        let id = app
            .pairings
            .list()
            .unwrap()
            .into_iter()
            .find(|b| b.approved_sites == 1)
            .unwrap()
            .id;
        // Forgetting the sites asks again.
        assert!(app.pairings.forget_sites(id).unwrap());
        assert!(list(&app, &token, "https://github.com/")[0].needs_approval);
        assert_eq!(
            app.err(Some(&token), fill_op("https://github.com/", gh)),
            ErrorCode::Denied
        );
    }

    #[test]
    fn requests_must_come_from_the_paired_browser() {
        let app = TestApp::new();
        let token = app.pair();
        let list_op = || BrowserOp::List {
            url: "https://a.com/".into(),
        };
        list(&app, &token, "https://a.com/");

        // Another program started the native host and feeds it the token.
        *app.chain.borrow_mut() = chain(r"C:\Users\me\evil.exe");
        let (code, message) = app.err_message(Some(&token), list_op());
        assert_eq!(code, ErrorCode::Unpaired);
        assert!(message.contains("Pair this browser again"), "{message}");
        assert!(message.contains("chrome.exe"), "{message}");
        let h = hello(&app, Some(&token));
        assert!(!h.paired);
        assert_eq!(h.problem.as_deref(), Some(message.as_str()));
        assert_eq!(
            app.err(Some(&token), BrowserOp::Generate { length: None }),
            ErrorCode::Unpaired
        );
        // Started from a copy of the browser elsewhere, or a reused PID.
        *app.chain.borrow_mut() = chain(r"C:\Temp\chrome.exe");
        assert_eq!(app.err(Some(&token), list_op()), ErrorCode::Unpaired);
        let mut reused = chain(CHROME);
        reused[2].started = 99;
        *app.chain.borrow_mut() = reused;
        assert_eq!(app.err(Some(&token), list_op()), ErrorCode::Unpaired);
        // Nothing known about the caller.
        app.chain.borrow_mut().clear();
        assert_eq!(app.err(Some(&token), list_op()), ErrorCode::Unpaired);

        // The paired browser itself is still fine.
        *app.chain.borrow_mut() = chain(CHROME);
        list(&app, &token, "https://a.com/");

        // Pairing needs a browser to record.
        app.chain.borrow_mut().truncate(2);
        let asked = app.asked.borrow().len();
        assert_eq!(
            app.err(
                None,
                BrowserOp::Pair {
                    browser_name: "Chrome".into(),
                    code: "123456".into()
                }
            ),
            ErrorCode::Denied
        );
        assert_eq!(app.asked.borrow().len(), asked);
    }

    #[test]
    fn browser_updates_keep_the_pairing() {
        let app = TestApp::new();
        let opera = |v: &str| format!(r"C:\Users\me\AppData\Local\Programs\Opera\{v}\opera.exe");
        *app.chain.borrow_mut() = chain(&opera("115.0.5322.68"));
        let token = app.pair();
        *app.chain.borrow_mut() = chain(&opera("116.0.5366.21"));
        list(&app, &token, "https://a.com/");
        *app.chain.borrow_mut() =
            chain(r"C:\Users\me\AppData\Local\Programs\Other\116.0\opera.exe");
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
    fn a_090_pairing_records_its_browser_on_first_use() {
        let app = TestApp::without_key();
        let token = "b".repeat(64);
        let hash: String = {
            use sha2::{Digest, Sha256};
            Sha256::digest(token.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        };
        std::fs::write(
            app.dir.path().join("browsers.json"),
            serde_json::to_vec(&serde_json::json!({"browsers": [{
                "id": Uuid::new_v4(), "name": "Chrome", "origin": "chrome-extension://x/",
                "tokenSha256": hash, "pairedAt": "2026-10-01T10:00:00Z"
            }]}))
            .unwrap(),
        )
        .unwrap();
        // Before the first unlock the token is known but can't be checked.
        let h = hello(&app, Some(&token));
        assert!(h.paired && h.problem.is_none());
        assert_eq!(
            app.err(Some(&token), BrowserOp::Generate { length: None }),
            ErrorCode::Locked
        );
        assert_eq!(
            app.err(
                None,
                BrowserOp::Pair {
                    browser_name: "Chrome".into(),
                    code: "123456".into()
                }
            ),
            ErrorCode::Locked
        );
        app.unlock_key();
        // First use records the browser; then only that browser is accepted.
        list(&app, &token, "https://a.com/");
        assert!(app.pairings.list().unwrap()[0].program.is_some());
        *app.chain.borrow_mut() = chain(r"C:\Users\me\evil.exe");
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
    fn a_forged_pairing_gets_a_clear_error() {
        let app = TestApp::new();
        let token = app.pair();
        let path = app.pairings.path().to_owned();
        let mut v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        v["browsers"][0]["sites"] = serde_json::json!(["bank.com"]);
        std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
        let (code, message) = app.err_message(
            Some(&token),
            BrowserOp::List {
                url: "https://a.com/".into(),
            },
        );
        assert_eq!(code, ErrorCode::Unpaired);
        assert!(message.contains("Pair this browser again"));
        let h = hello(&app, Some(&token));
        assert!(!h.paired && h.problem.is_some());
        assert!(app.pairings.list().unwrap()[0].needs_repair);
        // An unknown token isn't a "problem", just unpaired.
        assert_eq!(hello(&app, Some("unknown")).problem, None);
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
        assert_eq!(app.err(None, BrowserOp::Unpair), ErrorCode::Unpaired);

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
        // Pairing works while locked, once HideOS has the key.
        app.lock();
        app.answer.set(PairAnswer::Approved);
        assert!(matches!(
            app.ok(None, pair("654321")),
            BrowserResult::Pair(_)
        ));
    }

    #[test]
    fn pair_and_open_app_are_rate_limited() {
        let app = TestApp::new();
        app.answer.set(PairAnswer::Denied);
        let pair = || BrowserOp::Pair {
            browser_name: "Chrome".into(),
            code: "123456".into(),
        };
        for _ in 0..5 {
            assert_eq!(app.err(None, pair()), ErrorCode::Denied);
        }
        let asked = app.asked.borrow().len();
        assert_eq!(app.err(None, pair()), ErrorCode::RateLimited);
        assert_eq!(app.asked.borrow().len(), asked, "no dialog");
        for _ in 0..10 {
            assert!(matches!(
                app.ok(None, BrowserOp::OpenApp),
                BrowserResult::Done
            ));
        }
        app.shown.set(false);
        assert_eq!(app.err(None, BrowserOp::OpenApp), ErrorCode::RateLimited);
        assert!(!app.shown.get());
    }

    #[test]
    fn rate_limit_window() {
        let limit = RateLimit::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(limit.allow(t0));
        assert!(limit.allow(t0 + Duration::from_secs(10)));
        assert!(!limit.allow(t0 + Duration::from_secs(20)));
        // The first request leaves the window; a refused one doesn't count.
        assert!(limit.allow(t0 + Duration::from_secs(60)));
        assert!(!limit.allow(t0 + Duration::from_secs(65)));
        assert!(limit.allow(t0 + Duration::from_secs(71)));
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
