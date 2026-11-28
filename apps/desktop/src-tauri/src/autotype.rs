//! Auto-type: types a login into the window that had the focus before quick
//! search opened, for programs no browser extension reaches.
//!
//! The webview only ever names an entry and the window it was offered; the
//! values are looked up here and go to the window as Unicode key events
//! (`KEYEVENTF_UNICODE`), so the keyboard layout doesn't matter and nothing
//! touches the clipboard.
//!
//! The decisions are pure functions over plain data: [`parse`] reads an entry's
//! sequence, [`check_target`] decides whether a window may be typed into, and
//! [`type_plan`] types through a [`Keyboard`] and stops the moment the focus
//! moves. The Windows side ([`win`]) gathers the facts and sends the keys.

use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use hide_core::{Entry, EntryKind, Uuid};
use serde::Serialize;
use tauri::{AppHandle, Manager, State};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    AppState,
    dto::{CmdResult, CommandError},
    palette,
};

#[cfg(windows)]
mod win;

/// The custom field that overrides an entry's sequence.
pub(crate) const FIELD_NAME: &str = "autotype";
pub(crate) const DEFAULT_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
/// All `{DELAY}`s in a sequence together.
const MAX_TOTAL_DELAY_MS: u64 = 5_000;
/// How long the window has to come to the front.
const FOCUS_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a held Ctrl, Alt, Shift or Win key is waited for.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(20);
/// Between keystrokes, so slow programs keep up.
const KEY_GAP: Duration = Duration::from_millis(8);
const TITLE_MAX: usize = 32;

// ------------------------------------------------------------- sequence

/// One part of a sequence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Text(String),
    Username,
    Password,
    Totp,
    Tab,
    Enter,
    /// Milliseconds.
    Delay(u64),
}

/// Reads a sequence such as `{USERNAME}{TAB}{PASSWORD}{ENTER}`. Placeholders
/// ignore case; `{{}` and `{}}` are literal braces. Anything it doesn't know
/// is an error, never typed as text.
pub(crate) fn parse(sequence: &str) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    let mut text = String::new();
    let mut total_delay = 0u64;
    let mut rest = sequence;
    while let Some(c) = rest.chars().next() {
        match c {
            '{' => {
                // `{}}` is a literal `}`; otherwise the token ends at the next `}`.
                let (token, after) = if let Some(after) = rest.strip_prefix("{}}") {
                    ("}", after)
                } else {
                    let end = rest[1..]
                        .find('}')
                        .ok_or("The autotype field has a { that isn't closed.")?;
                    (&rest[1..=end], &rest[end + 2..])
                };
                rest = after;
                let step = match token {
                    "{" | "}" => {
                        text.push_str(token);
                        continue;
                    }
                    _ => placeholder(token)?,
                };
                if let Step::Delay(ms) = step {
                    total_delay += ms;
                    if total_delay > MAX_TOTAL_DELAY_MS {
                        return Err(
                            "The delays in the autotype field add up to more than 5 seconds."
                                .into(),
                        );
                    }
                }
                if !text.is_empty() {
                    steps.push(Step::Text(std::mem::take(&mut text)));
                }
                steps.push(step);
            }
            '}' => {
                return Err(
                    "The autotype field has a } without its {. Write {}} to type a brace.".into(),
                );
            }
            c => {
                text.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
    }
    if !text.is_empty() {
        steps.push(Step::Text(text));
    }
    if steps.is_empty() {
        return Err("The autotype field is empty.".into());
    }
    Ok(steps)
}

fn placeholder(token: &str) -> Result<Step, String> {
    let name = token.trim().to_ascii_uppercase();
    Ok(match name.as_str() {
        "USERNAME" => Step::Username,
        "PASSWORD" => Step::Password,
        "TOTP" => Step::Totp,
        "TAB" => Step::Tab,
        "ENTER" => Step::Enter,
        _ => match name.strip_prefix("DELAY ") {
            Some(ms) => Step::Delay(ms.trim().parse().map_err(|_| {
                format!(
                    "{{{}}} needs a number of milliseconds, like {{DELAY 500}}.",
                    token.trim()
                )
            })?),
            None => {
                return Err(format!(
                    "Unknown placeholder {{{}}} in the autotype field.",
                    token.trim()
                ));
            }
        },
    })
}

/// What gets typed, in order. Text holds the secrets, so it's wiped on drop.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Text(Zeroizing<String>),
    Key(Key),
    Delay(Duration),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Tab,
    Enter,
}

/// Fills in the placeholders. `totp` is the current code, if the login has 2FA.
pub(crate) fn plan(
    steps: &[Step],
    username: &str,
    password: &str,
    totp: Option<&str>,
) -> Result<Vec<Action>, String> {
    steps
        .iter()
        .map(|step| {
            Ok(match step {
                Step::Text(t) => Action::Text(Zeroizing::new(t.clone())),
                Step::Username => Action::Text(Zeroizing::new(username.to_owned())),
                Step::Password => Action::Text(Zeroizing::new(password.to_owned())),
                Step::Totp => Action::Text(Zeroizing::new(
                    totp.ok_or("This login has no 2FA secret for {TOTP}.")?
                        .to_owned(),
                )),
                Step::Tab => Action::Key(Key::Tab),
                Step::Enter => Action::Key(Key::Enter),
                Step::Delay(ms) => Action::Delay(Duration::from_millis(*ms)),
            })
        })
        .collect()
}

/// The entry's plan: its `autotype` field or the default sequence.
fn plan_for(entry: &Entry) -> CmdResult<Vec<Action>> {
    let EntryKind::Password {
        username, password, ..
    } = &entry.kind
    else {
        return Err(CommandError::Invalid(
            "Only logins can be typed into a window.".into(),
        ));
    };
    let sequence = entry
        .custom(FIELD_NAME)
        .map_or(DEFAULT_SEQUENCE, |f| f.value.expose());
    let steps = parse(sequence).map_err(CommandError::Invalid)?;
    let code = match (steps.contains(&Step::Totp), entry.totp()) {
        (true, Some(t)) => Some(Zeroizing::new(t.now()?.code)),
        _ => None,
    };
    plan(
        &steps,
        username,
        password.expose(),
        code.as_deref().map(String::as_str),
    )
    .map_err(CommandError::Invalid)
}

// ------------------------------------------------------------- key events

/// One key going down or up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum KeyEvent {
    /// Of no use, only fills [`Strokes`].
    #[default]
    None,
    /// A UTF-16 unit as a `KEYEVENTF_UNICODE` event.
    Unicode { unit: u16, up: bool },
    /// A real key, for Tab and Enter, which programs handle as keys.
    Virtual { vk: u16, scan: u16, up: bool },
}

/// The events for one character or key: a press and a release for each
/// UTF-16 unit. Kept on the stack, so secrets don't linger in freed memory.
#[derive(Default)]
pub(crate) struct Strokes {
    events: [KeyEvent; 4],
    len: usize,
}

impl Strokes {
    pub(crate) fn as_slice(&self) -> &[KeyEvent] {
        &self.events[..self.len]
    }

    fn push(&mut self, e: KeyEvent) {
        self.events[self.len] = e;
        self.len += 1;
    }
}

impl Drop for Strokes {
    fn drop(&mut self) {
        self.events = [KeyEvent::None; 4];
    }
}

const VK_TAB: u16 = 0x09;
const VK_RETURN: u16 = 0x0D;

pub(crate) fn key_strokes(key: Key) -> Strokes {
    // The scan codes are the same on every layout.
    let (vk, scan) = match key {
        Key::Tab => (VK_TAB, 0x0F),
        Key::Enter => (VK_RETURN, 0x1C),
    };
    let mut s = Strokes::default();
    s.push(KeyEvent::Virtual {
        vk,
        scan,
        up: false,
    });
    s.push(KeyEvent::Virtual { vk, scan, up: true });
    s
}

/// A tab or newline in text becomes the real key; a lone `\r` and other
/// control characters are dropped.
pub(crate) fn char_strokes(c: char) -> Strokes {
    match c {
        '\t' => return key_strokes(Key::Tab),
        '\n' => return key_strokes(Key::Enter),
        c if c.is_control() => return Strokes::default(),
        _ => {}
    }
    let mut s = Strokes::default();
    let mut units = [0u16; 2];
    for &unit in c.encode_utf16(&mut units).iter() {
        s.push(KeyEvent::Unicode { unit, up: false });
        s.push(KeyEvent::Unicode { unit, up: true });
    }
    units.zeroize();
    s
}

// ------------------------------------------------------------- typing

/// What typing needs from the system, so the loop can be tested without
/// sending a single key.
pub(crate) trait Keyboard {
    /// The window with the focus now.
    fn foreground(&self) -> isize;
    /// Sends the events; false if Windows dropped any.
    fn send(&self, events: &[KeyEvent]) -> bool;
    fn pause(&self, d: Duration);
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Stopped {
    /// Another window took the focus.
    FocusLost {
        typed: bool,
    },
    /// Windows dropped the keys.
    Blocked,
    Locked,
}

/// Types the plan into `target`, checking before every keystroke that it
/// still has the focus.
pub(crate) fn type_plan(
    kb: &impl Keyboard,
    target: isize,
    actions: &[Action],
    unlocked: impl Fn() -> bool,
) -> Result<(), Stopped> {
    let mut typed = false;
    let mut press = |strokes: Strokes| -> Result<(), Stopped> {
        if strokes.as_slice().is_empty() {
            return Ok(());
        }
        if kb.foreground() != target {
            return Err(Stopped::FocusLost { typed });
        }
        if !kb.send(strokes.as_slice()) {
            return Err(Stopped::Blocked);
        }
        typed = true;
        kb.pause(KEY_GAP);
        Ok(())
    };
    for action in actions {
        if !unlocked() {
            return Err(Stopped::Locked);
        }
        match action {
            Action::Text(text) => {
                for c in text.chars() {
                    press(char_strokes(c))?;
                }
            }
            Action::Key(key) => press(key_strokes(*key))?,
            Action::Delay(d) => kb.pause(*d),
        }
    }
    Ok(())
}

/// Polls `ready` until it's true or `timeout` passes.
pub(crate) fn wait_until(
    timeout: Duration,
    poll: Duration,
    mut ready: impl FnMut() -> bool,
) -> bool {
    let started = Instant::now();
    loop {
        if ready() {
            return true;
        }
        if started.elapsed() >= timeout {
            return false;
        }
        thread::sleep(poll);
    }
}

// ------------------------------------------------------------- safety

/// What's known about the window to type into.
#[derive(Clone, Debug)]
pub(crate) struct WindowFacts {
    pub(crate) exists: bool,
    pub(crate) pid: u32,
    pub(crate) own_pid: u32,
    /// The desktop that gets keyboard input: `Default` normally, `Winlogon`
    /// for the lock screen and UAC prompts; `None` if it can't be opened,
    /// which also means a secure desktop.
    pub(crate) input_desktop: Option<String>,
    /// The taskbar or the desktop itself.
    pub(crate) shell: bool,
    /// `None` if it couldn't be checked, which happens for elevated and
    /// protected processes.
    pub(crate) elevated: Option<bool>,
    pub(crate) self_elevated: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Gone,
    OwnWindow,
    Shell,
    SecureDesktop,
    Elevated,
}

impl Refusal {
    pub(crate) fn message(&self, title: &str) -> String {
        match self {
            Refusal::Gone => format!("{title} was closed. Nothing was typed."),
            Refusal::OwnWindow => "HideOS doesn't type into its own windows.".into(),
            Refusal::Shell => "Click into the program you want to sign in to first.".into(),
            Refusal::SecureDesktop => {
                "Windows is showing the lock screen or a security prompt. Nothing was typed.".into()
            }
            Refusal::Elevated => format!(
                "{title} runs as administrator, and Windows doesn't let HideOS type into it. Copy the password instead."
            ),
        }
    }
}

pub(crate) fn check_target(f: &WindowFacts) -> Result<(), Refusal> {
    if !f.exists {
        return Err(Refusal::Gone);
    }
    if f.pid == f.own_pid {
        return Err(Refusal::OwnWindow);
    }
    if !f
        .input_desktop
        .as_deref()
        .is_some_and(|d| d.eq_ignore_ascii_case("Default"))
    {
        return Err(Refusal::SecureDesktop);
    }
    if f.shell {
        return Err(Refusal::Shell);
    }
    // Windows silently drops input sent to a higher integrity level.
    if !f.self_elevated && f.elevated != Some(false) {
        return Err(Refusal::Elevated);
    }
    Ok(())
}

/// "Untitled - Notepad", cut to fit on a button.
pub(crate) fn short_title(title: &str) -> String {
    let title = title.trim();
    if title.chars().count() <= TITLE_MAX {
        return title.to_owned();
    }
    let cut: String = title.chars().take(TITLE_MAX - 1).collect();
    format!("{}…", cut.trim_end())
}

// ------------------------------------------------------------- state and commands

/// The window that had the focus when quick search opened.
#[derive(Clone, Debug)]
pub(crate) struct Captured {
    hwnd: isize,
    pid: u32,
    title: String,
}

#[derive(Default)]
pub(crate) struct AutoTypeState {
    target: Mutex<Option<Captured>>,
    typing: AtomicBool,
}

/// Remembers the foreground window; called as quick search opens.
pub(crate) fn remember_foreground(state: &AppState) {
    #[cfg(windows)]
    let captured = win::foreground();
    #[cfg(not(windows))]
    let captured = None;
    *state.palette.autotype.target.lock().unwrap() = captured;
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AutoTypeStatus {
    /// This build can type into other windows (Windows only).
    supported: bool,
    enabled: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AutoTypeTarget {
    handle: i64,
    /// Shortened for the button.
    title: String,
}

#[tauri::command]
pub(crate) fn autotype_status(app: AppHandle) -> AutoTypeStatus {
    AutoTypeStatus {
        supported: cfg!(windows),
        enabled: palette::load_settings(&app).auto_type,
    }
}

#[tauri::command]
pub(crate) fn autotype_set_enabled(app: AppHandle, enabled: bool) -> CmdResult<bool> {
    let mut settings = palette::load_settings(&app);
    settings.auto_type = enabled;
    palette::save_settings(&app, &settings)
        .map_err(|e| CommandError::Failed(format!("Couldn't save settings: {e}")))?;
    Ok(enabled)
}

/// The window quick search can type into, or `None` (turned off, not
/// Windows, or HideOS itself, the desktop or the taskbar had the focus). An
/// elevated window is still offered, so trying it explains why it can't be.
#[tauri::command]
pub(crate) fn autotype_target(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Option<AutoTypeTarget> {
    if !cfg!(windows) || !palette::load_settings(&app).auto_type || !state.is_unlocked() {
        return None;
    }
    let target = state.palette.autotype.target.lock().unwrap().clone()?;
    #[cfg(windows)]
    if matches!(
        check_target(&win::facts(target.hwnd)),
        Err(Refusal::Gone | Refusal::OwnWindow | Refusal::Shell)
    ) {
        return None;
    }
    Some(AutoTypeTarget {
        handle: target.hwnd as i64,
        title: short_title(&target.title),
    })
}

/// Types entry `id` into the window quick search offered as `handle`. Fails
/// here, with the palette still open, for anything known up front; once the
/// palette is hidden, problems are reported as a notification.
#[tauri::command]
pub(crate) async fn autotype_type(app: AppHandle, id: Uuid, handle: i64) -> CmdResult<()> {
    crate::blocking(move || start(&app, id, handle)).await
}

#[cfg(not(windows))]
fn start(_app: &AppHandle, _id: Uuid, _handle: i64) -> CmdResult<()> {
    Err(CommandError::Invalid(
        "Auto-type works on Windows only.".into(),
    ))
}

#[cfg(windows)]
fn start(app: &AppHandle, id: Uuid, handle: i64) -> CmdResult<()> {
    let state = app.state::<AppState>();
    if !palette::load_settings(app).auto_type {
        return Err(CommandError::Invalid(
            "Auto-type is turned off in Settings.".into(),
        ));
    }
    // Only the window captured when the palette opened, never one the
    // webview makes up.
    let target = state
        .palette
        .autotype
        .target
        .lock()
        .unwrap()
        .clone()
        .filter(|t| t.hwnd as i64 == handle)
        .ok_or_else(|| {
            CommandError::Invalid("That window is gone. Open quick search again.".into())
        })?;
    let facts = win::facts(target.hwnd);
    if facts.pid != target.pid && facts.exists {
        return Err(CommandError::Invalid(Refusal::Gone.message(&target.title)));
    }
    check_target(&facts).map_err(|r| CommandError::Invalid(r.message(&target.title)))?;
    let actions = state.with_vault(|v| plan_for(crate::find(v, id)?))?;
    if state.palette.autotype.typing.swap(true, Ordering::SeqCst) {
        return Err(CommandError::Invalid("HideOS is already typing.".into()));
    }
    let _ = state.mutate(|v| Ok(v.mark_used(id)?));

    // Bring the window forward while the palette still has the focus, which
    // is what lets Windows hand it over; then get out of the way.
    win::bring_to_front(target.hwnd);
    palette::hide(app);
    let app = app.clone();
    thread::spawn(move || {
        let outcome = {
            let _done = Typing(&app);
            finish(&app, &target, &actions)
        };
        if let Err(message) = outcome {
            notify(&app, &message);
        }
    });
    Ok(())
}

/// Clears the "already typing" flag however typing ends.
#[cfg(windows)]
struct Typing<'a>(&'a AppHandle);

#[cfg(windows)]
impl Drop for Typing<'_> {
    fn drop(&mut self) {
        self.0
            .state::<AppState>()
            .palette
            .autotype
            .typing
            .store(false, Ordering::SeqCst);
    }
}

/// Waits for the window and the keys, then types.
#[cfg(windows)]
fn finish(app: &AppHandle, target: &Captured, actions: &[Action]) -> Result<(), String> {
    let title = &target.title;
    let mut attempts = 0u32;
    let in_front = wait_until(FOCUS_TIMEOUT, POLL, || {
        attempts += 1;
        // Ask again now and then: the first request can lose a race with
        // the palette hiding.
        if attempts.is_multiple_of(10) {
            win::bring_to_front(target.hwnd);
        }
        win::foreground_window() == target.hwnd
    });
    if !in_front {
        return Err(format!("Couldn't switch to {title}, so nothing was typed."));
    }
    // The desktop may have changed (a UAC prompt, the lock screen) meanwhile.
    check_target(&win::facts(target.hwnd)).map_err(|r| r.message(title))?;
    if !wait_until(RELEASE_TIMEOUT, POLL, || !win::keys_held()) {
        return Err(
            "A Ctrl, Alt, Shift, Win or Enter key was held down, so nothing was typed.".into(),
        );
    }
    let state = app.state::<AppState>();
    type_plan(&win::SendKeys, target.hwnd, actions, || state.is_unlocked()).map_err(|stopped| {
        match stopped {
            Stopped::FocusLost { typed: false } => {
                format!("{title} lost the focus, so nothing was typed.")
            }
            Stopped::FocusLost { typed: true } => {
                "Typing stopped because another window took the focus.".into()
            }
            Stopped::Blocked => {
                "Windows blocked the typing. The program may run as administrator.".into()
            }
            Stopped::Locked => "HideOS locked, so typing stopped.".into(),
        }
    })
}

#[cfg(windows)]
fn notify(app: &AppHandle, message: &str) {
    use tauri_plugin_notification::NotificationExt;
    let _ = app
        .notification()
        .builder()
        .title("Auto-type")
        .body(message)
        .show();
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    #[test]
    fn default_sequence() {
        assert_eq!(
            parse(DEFAULT_SEQUENCE).unwrap(),
            vec![Step::Username, Step::Tab, Step::Password, Step::Enter]
        );
    }

    #[test]
    fn literal_text_and_delays() {
        assert_eq!(
            parse("{username}{DELAY 500}x{ Tab }{PASSWORD}!{enter}").unwrap(),
            vec![
                Step::Username,
                Step::Delay(500),
                Step::Text("x".into()),
                Step::Tab,
                Step::Password,
                Step::Text("!".into()),
                Step::Enter,
            ]
        );
        assert_eq!(
            parse("login: {USERNAME}").unwrap(),
            vec![Step::Text("login: ".into()), Step::Username]
        );
        assert_eq!(parse("{TOTP}").unwrap(), vec![Step::Totp]);
    }

    #[test]
    fn literal_braces() {
        assert_eq!(
            parse("a{{}b{}}c").unwrap(),
            vec![Step::Text("a{b}c".into())]
        );
    }

    #[test]
    fn unknown_placeholders_are_errors() {
        let e = parse("{USERNAME}{TAB}{PASWORD}").unwrap_err();
        assert!(e.contains("{PASWORD}"), "{e}");
        assert!(parse("{CLEARFIELD}").is_err());
        assert!(parse("{DELAY}").is_err());
        assert!(parse("{DELAY=100}").is_err());
        assert!(parse("{DELAY abc}").unwrap_err().contains("milliseconds"));
        assert!(parse("{DELAY -5}").is_err());
        assert!(parse("{}").is_err());
    }

    #[test]
    fn unbalanced_braces_are_errors() {
        assert!(parse("{USERNAME").unwrap_err().contains("isn't closed"));
        assert!(parse("abc}").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn delays_are_capped_at_five_seconds_in_total() {
        assert!(parse("{DELAY 5000}").is_ok());
        assert!(parse("{DELAY 2500}{TAB}{DELAY 2500}").is_ok());
        assert!(
            parse("{DELAY 3000}{DELAY 2001}")
                .unwrap_err()
                .contains("5 seconds")
        );
        assert!(parse("{DELAY 99999999999999999999}").is_err());
    }

    #[test]
    fn plan_fills_in_values() {
        let steps = parse("{USERNAME}{TAB}{PASSWORD}{TAB}{TOTP}{DELAY 10}{ENTER}").unwrap();
        let actions = plan(&steps, "omar", "pa{ss}", Some("123456")).unwrap();
        assert_eq!(
            actions,
            vec![
                Action::Text(Zeroizing::new("omar".into())),
                Action::Key(Key::Tab),
                Action::Text(Zeroizing::new("pa{ss}".into())),
                Action::Key(Key::Tab),
                Action::Text(Zeroizing::new("123456".into())),
                Action::Delay(Duration::from_millis(10)),
                Action::Key(Key::Enter),
            ]
        );
        assert!(
            plan(&steps, "omar", "pw", None)
                .unwrap_err()
                .contains("2FA")
        );
    }

    #[test]
    fn plan_for_uses_the_autotype_field() {
        let mut entry = Entry::new(
            "Router",
            EntryKind::Password {
                username: "admin".into(),
                password: "hunter2".into(),
                urls: vec![],
                totp: None,
            },
        );
        assert_eq!(plan_for(&entry).unwrap().len(), 4);
        entry
            .set_custom("AutoType", "{PASSWORD}{ENTER}", false)
            .unwrap();
        assert_eq!(
            plan_for(&entry).unwrap(),
            vec![
                Action::Text(Zeroizing::new("hunter2".into())),
                Action::Key(Key::Enter)
            ]
        );
        entry
            .set_custom("autotype", "{PASSWORD}{SPACE}", false)
            .unwrap();
        assert!(matches!(plan_for(&entry), Err(CommandError::Invalid(m)) if m.contains("{SPACE}")));
        let note = Entry::new("Note", EntryKind::Note { body: "x".into() });
        assert!(plan_for(&note).is_err());
    }

    #[test]
    fn characters_become_unicode_events() {
        let s = char_strokes('é');
        assert_eq!(
            s.as_slice(),
            [
                KeyEvent::Unicode {
                    unit: 0xE9,
                    up: false
                },
                KeyEvent::Unicode {
                    unit: 0xE9,
                    up: true
                },
            ]
        );
        // Outside the BMP: both surrogates, each pressed and released.
        let s = char_strokes('😀');
        assert_eq!(
            s.as_slice(),
            [
                KeyEvent::Unicode {
                    unit: 0xD83D,
                    up: false
                },
                KeyEvent::Unicode {
                    unit: 0xD83D,
                    up: true
                },
                KeyEvent::Unicode {
                    unit: 0xDE00,
                    up: false
                },
                KeyEvent::Unicode {
                    unit: 0xDE00,
                    up: true
                },
            ]
        );
    }

    #[test]
    fn tab_and_newline_are_real_keys() {
        assert_eq!(
            char_strokes('\t').as_slice(),
            [
                KeyEvent::Virtual {
                    vk: VK_TAB,
                    scan: 0x0F,
                    up: false
                },
                KeyEvent::Virtual {
                    vk: VK_TAB,
                    scan: 0x0F,
                    up: true
                },
            ]
        );
        assert_eq!(
            char_strokes('\n').as_slice(),
            key_strokes(Key::Enter).as_slice()
        );
        assert!(char_strokes('\r').as_slice().is_empty());
        assert!(char_strokes('\u{7}').as_slice().is_empty());
    }

    /// Records what would have been sent; the focus can move after a number
    /// of keystrokes.
    struct Fake {
        foreground: Cell<isize>,
        move_focus_after: Option<usize>,
        drop_keys: bool,
        sent: RefCell<Vec<KeyEvent>>,
        presses: Cell<usize>,
        paused: Cell<Duration>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                foreground: Cell::new(7),
                move_focus_after: None,
                drop_keys: false,
                sent: RefCell::new(Vec::new()),
                presses: Cell::new(0),
                paused: Cell::new(Duration::ZERO),
            }
        }

        fn typed(&self) -> String {
            let units: Vec<u16> = self
                .sent
                .borrow()
                .iter()
                .filter_map(|e| match e {
                    KeyEvent::Unicode { unit, up: false } => Some(*unit),
                    KeyEvent::Virtual {
                        vk: VK_TAB,
                        up: false,
                        ..
                    } => Some(u16::from(b'\t')),
                    KeyEvent::Virtual {
                        vk: VK_RETURN,
                        up: false,
                        ..
                    } => Some(u16::from(b'\n')),
                    _ => None,
                })
                .collect();
            String::from_utf16(&units).unwrap()
        }
    }

    impl Keyboard for Fake {
        fn foreground(&self) -> isize {
            self.foreground.get()
        }

        fn send(&self, events: &[KeyEvent]) -> bool {
            if self.drop_keys {
                return false;
            }
            self.sent.borrow_mut().extend_from_slice(events);
            self.presses.set(self.presses.get() + 1);
            if self.move_focus_after == Some(self.presses.get()) {
                self.foreground.set(99);
            }
            true
        }

        fn pause(&self, d: Duration) {
            self.paused.set(self.paused.get() + d);
        }
    }

    fn default_plan() -> Vec<Action> {
        plan(&parse(DEFAULT_SEQUENCE).unwrap(), "omar", "pw1", None).unwrap()
    }

    #[test]
    fn types_the_plan_into_the_target() {
        let kb = Fake::new();
        type_plan(&kb, 7, &default_plan(), || true).unwrap();
        assert_eq!(kb.typed(), "omar\tpw1\n");
        // Every press is followed by its release.
        assert_eq!(kb.sent.borrow().len(), 2 * 9);
    }

    #[test]
    fn delays_pause() {
        let kb = Fake::new();
        let actions = plan(&parse("{DELAY 300}a").unwrap(), "", "", None).unwrap();
        type_plan(&kb, 7, &actions, || true).unwrap();
        assert!(kb.paused.get() >= Duration::from_millis(300));
        assert_eq!(kb.typed(), "a");
    }

    #[test]
    fn stops_when_the_focus_moves() {
        let mut kb = Fake::new();
        kb.move_focus_after = Some(3);
        assert_eq!(
            type_plan(&kb, 7, &default_plan(), || true),
            Err(Stopped::FocusLost { typed: true })
        );
        assert_eq!(kb.typed(), "oma");
    }

    #[test]
    fn types_nothing_into_another_window() {
        let kb = Fake::new();
        assert_eq!(
            type_plan(&kb, 8, &default_plan(), || true),
            Err(Stopped::FocusLost { typed: false })
        );
        assert!(kb.sent.borrow().is_empty());
    }

    #[test]
    fn stops_when_keys_are_dropped_or_the_vault_locks() {
        let mut kb = Fake::new();
        kb.drop_keys = true;
        assert_eq!(
            type_plan(&kb, 7, &default_plan(), || true),
            Err(Stopped::Blocked)
        );
        let kb = Fake::new();
        assert_eq!(
            type_plan(&kb, 7, &default_plan(), || false),
            Err(Stopped::Locked)
        );
        assert!(kb.sent.borrow().is_empty());
    }

    #[test]
    fn wait_until_gives_up() {
        let mut calls = 0;
        assert!(wait_until(
            Duration::from_secs(1),
            Duration::from_millis(1),
            || {
                calls += 1;
                calls == 3
            }
        ));
        assert_eq!(calls, 3);
        let started = Instant::now();
        assert!(!wait_until(
            Duration::from_millis(30),
            Duration::from_millis(5),
            || false
        ));
        assert!(started.elapsed() >= Duration::from_millis(30));
    }

    fn facts() -> WindowFacts {
        WindowFacts {
            exists: true,
            pid: 100,
            own_pid: 200,
            input_desktop: Some("Default".into()),
            shell: false,
            elevated: Some(false),
            self_elevated: false,
        }
    }

    #[test]
    fn an_ordinary_window_is_fine() {
        assert_eq!(check_target(&facts()), Ok(()));
    }

    #[test]
    fn refuses_unsafe_targets() {
        let gone = WindowFacts {
            exists: false,
            ..facts()
        };
        assert_eq!(check_target(&gone), Err(Refusal::Gone));
        let own = WindowFacts {
            pid: 200,
            ..facts()
        };
        assert_eq!(check_target(&own), Err(Refusal::OwnWindow));
        let shell = WindowFacts {
            shell: true,
            ..facts()
        };
        assert_eq!(check_target(&shell), Err(Refusal::Shell));
        for desktop in [Some("Winlogon".to_owned()), None] {
            let locked = WindowFacts {
                input_desktop: desktop,
                ..facts()
            };
            assert_eq!(check_target(&locked), Err(Refusal::SecureDesktop));
        }
    }

    #[test]
    fn elevation() {
        let admin = WindowFacts {
            elevated: Some(true),
            ..facts()
        };
        assert_eq!(check_target(&admin), Err(Refusal::Elevated));
        // Couldn't look: assume the worst.
        let unknown = WindowFacts {
            elevated: None,
            ..facts()
        };
        assert_eq!(check_target(&unknown), Err(Refusal::Elevated));
        // An elevated HideOS can type anywhere on the desktop.
        for elevated in [Some(true), None] {
            let both = WindowFacts {
                elevated,
                self_elevated: true,
                ..facts()
            };
            assert_eq!(check_target(&both), Ok(()));
        }
        assert!(
            Refusal::Elevated
                .message("Regedit")
                .contains("administrator")
        );
    }

    #[test]
    fn titles_are_shortened() {
        assert_eq!(short_title("  Untitled - Notepad "), "Untitled - Notepad");
        let long = "A very long document title that goes on - Some Editor";
        let short = short_title(long);
        assert!(short.ends_with('…'));
        assert_eq!(short.chars().count(), TITLE_MAX);
        assert_eq!(short_title(&"é".repeat(40)).chars().count(), TITLE_MAX);
    }
}
