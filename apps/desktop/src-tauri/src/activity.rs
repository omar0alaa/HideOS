//! The activity log: a record, kept on this device only, of every time a
//! secret left the vault for something other than the user's own screen (a
//! browser, a program, Android's autofill, a synced device, an export), of
//! unlocks and failed tries, and of changes to how the vault is protected.
//!
//! It is one file in the app's local data folder, sealed with
//! XChaCha20-Poly1305 under a key only the open vault gives
//! ([`hide_core::Vault::local_key`]), so it can only be read or forged with
//! the vault open. It isn't synced or exported. What happens while the vault
//! is locked (a wrong PIN, a browser asking) can't be sealed yet: it is kept
//! in memory and in a small plain file holding only the time and the kind,
//! and goes into the sealed log at the next unlock.
//!
//! Recording never fails or slows down what it records: events go to a
//! thread of their own, which writes the files, and errors there are only
//! printed.

mod event;

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        OnceLock,
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};

use chrono::TimeDelta;
use hide_core::{
    Vault,
    crypto::{self, Key, NONCE_LEN},
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, State};
use zeroize::Zeroizing;

#[cfg(desktop)]
pub(crate) use event::Approval;
pub(crate) use event::{Event, Kind, Method};

use crate::{
    AppState, blocking,
    dto::{CmdResult, CommandError},
};

/// What the log's key is derived for ([`Vault::local_key`]).
const KEY_CONTEXT: &[u8] = b"hideos activity log";
const LOG_FILE: &str = "activity.log";
const PENDING_FILE: &str = "activity-pending.json";
/// A sealed log that didn't open is kept beside the new one under this name.
const UNREADABLE_FILE: &str = "activity.log.unreadable";
const MAGIC: &[u8; 8] = b"HIDEACT1";
/// The newest events kept.
pub(crate) const MAX_EVENTS: usize = 2_000;
/// Events kept while locked; a flood of wrong PINs can't grow the file.
const MAX_PENDING: usize = 500;
/// The same event again within this long counts as a repeat, e.g. "3 wrong PINs".
const REPEAT_WINDOW: TimeDelta = TimeDelta::minutes(10);
/// How long a command waits for the log's thread.
const REPLY_TIMEOUT: Duration = Duration::from_secs(5);

/// How the vault came to be open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Opened {
    Unlocked(Method),
    /// A new vault: it starts a new log.
    Created,
}

/// The log's key from a vault that was just opened, making the vault's local
/// secret first if it has none (and saving it, or the next unlock would make
/// another and the log wouldn't open). `None` if that can't be saved.
pub(crate) fn key_of(vault: &mut Vault) -> Option<Key> {
    if let Some(key) = vault.local_key(KEY_CONTEXT) {
        return Some(key);
    }
    let key = vault.ensure_local_key(KEY_CONTEXT).ok()?;
    if let Err(e) = vault.save() {
        eprintln!("HideOS: no key for the activity log: {e}");
        let _ = vault.revert();
        return None;
    }
    Some(key)
}

/// What to list: some kinds (all if empty), and text in who, what or site.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Filter {
    #[serde(default)]
    kinds: Vec<Kind>,
    #[serde(default)]
    text: Option<String>,
}

impl Filter {
    fn keeps(&self, e: &Event, needle: &str) -> bool {
        (self.kinds.is_empty() || self.kinds.contains(&e.kind))
            && (needle.is_empty() || e.mentions(needle))
    }
}

/// The sealed file's contents.
#[derive(Serialize, Deserialize)]
struct Sealed {
    v: u32,
    events: Vec<serde_json::Value>,
}

/// The log itself; [`Activity`] runs it on its own thread.
pub(crate) struct Log {
    dir: PathBuf,
    /// The open vault's key; `None` while locked.
    key: Option<Key>,
    /// The sealed log, oldest first. Only in memory while unlocked.
    events: Vec<Event>,
    /// Events since the vault locked, oldest first, time and kind only.
    pending: Vec<Event>,
    sealed_dirty: bool,
    pending_dirty: bool,
}

/// Events from JSON, skipping any this version doesn't know.
fn parse_events(values: Vec<serde_json::Value>) -> Vec<Event> {
    values
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect()
}

/// Writes through a temporary file so a crash can't leave half a file.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

pub(crate) fn seal(key: &Key, events: &[Event]) -> Result<Vec<u8>, String> {
    let plain = Zeroizing::new(
        serde_json::to_vec(&serde_json::json!({ "v": 1, "events": events }))
            .map_err(|e| e.to_string())?,
    );
    let nonce: [u8; NONCE_LEN] = crypto::random_array().map_err(|e| e.to_string())?;
    let sealed = crypto::seal(key, &nonce, MAGIC, &plain).map_err(|e| e.to_string())?;
    Ok([MAGIC.as_slice(), &nonce, &sealed].concat())
}

/// `None` if the bytes weren't sealed under `key` or were changed since.
pub(crate) fn open(key: &Key, bytes: &[u8]) -> Option<Vec<Event>> {
    let rest = bytes.strip_prefix(MAGIC.as_slice())?;
    let (nonce, sealed) = rest.split_first_chunk::<NONCE_LEN>()?;
    let plain = crypto::open(key, nonce, MAGIC, sealed)?;
    let file: Sealed = serde_json::from_slice(&plain).ok()?;
    Some(parse_events(file.events))
}

impl Log {
    /// Picks up events from before a restart that were kept while locked.
    pub(crate) fn new(dir: PathBuf) -> Self {
        let pending = fs::read(dir.join(PENDING_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Vec<serde_json::Value>>(&bytes).ok())
            .map(parse_events)
            .unwrap_or_default()
            .iter()
            // The plain file is anyone's to edit: only time and kind count.
            .map(Event::bare)
            .collect();
        Self {
            dir,
            key: None,
            events: Vec::new(),
            pending,
            sealed_dirty: false,
            pending_dirty: false,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub(crate) fn is_open(&self) -> bool {
        self.key.is_some()
    }

    /// Adds `event`, or counts it as a repeat of the last one.
    fn push(list: &mut Vec<Event>, event: Event, max: usize) {
        if let Some(last) = list.last_mut()
            && last.repeated_by(&event)
            && event.at.signed_duration_since(last.at) <= REPEAT_WINDOW
        {
            last.repeats = last.repeats.saturating_add(event.repeats);
            last.at = last.at.max(event.at);
            return;
        }
        list.push(event);
        if list.len() > max {
            list.drain(..list.len() - max);
        }
    }

    pub(crate) fn record(&mut self, event: Event) {
        if self.is_open() {
            Self::push(&mut self.events, event, MAX_EVENTS);
            self.sealed_dirty = true;
        } else {
            Self::push(&mut self.pending, event.bare(), MAX_PENDING);
            self.pending_dirty = true;
        }
    }

    /// The vault was opened: reads the sealed log and folds in what happened
    /// while it was locked. A log that doesn't open under `key` is set aside
    /// and a new one started, which says so.
    pub(crate) fn open(&mut self, key: Key, fresh: bool) {
        self.flush();
        let file = self.path(LOG_FILE);
        let mut events = Vec::new();
        if fresh {
            let _ = fs::remove_file(&file);
        } else if let Ok(bytes) = fs::read(&file) {
            match open(&key, &bytes) {
                Some(found) => events = found,
                None => {
                    let _ = fs::rename(&file, self.path(UNREADABLE_FILE));
                    events.push(Event::new(Kind::LogUnreadable));
                }
            }
        }
        if events.len() > MAX_EVENTS {
            events.drain(..events.len() - MAX_EVENTS);
        }
        let mut pending = std::mem::take(&mut self.pending);
        pending.sort_by_key(|e| e.at);
        for e in pending {
            Self::push(&mut events, e, MAX_EVENTS);
        }
        self.events = events;
        self.key = Some(key);
        self.sealed_dirty = true;
        self.pending_dirty = true;
        self.flush();
    }

    /// The vault locked: writes what's left and forgets the key and events.
    pub(crate) fn close(&mut self) {
        self.flush();
        self.key = None;
        self.events = Vec::new();
    }

    /// Newest first; `None` while locked.
    pub(crate) fn list(&self, filter: &Filter) -> Option<Vec<Event>> {
        self.is_open().then_some(())?;
        let needle = filter
            .text
            .as_deref()
            .map(|t| t.trim().to_lowercase())
            .unwrap_or_default();
        Some(
            self.events
                .iter()
                .rev()
                .filter(|e| filter.keeps(e, &needle))
                .cloned()
                .collect(),
        )
    }

    /// Starts a new log, whose first event says so. False while locked.
    pub(crate) fn clear(&mut self) -> bool {
        if !self.is_open() {
            return false;
        }
        self.events = vec![Event::new(Kind::LogCleared)];
        self.sealed_dirty = true;
        true
    }

    /// Writes whatever changed. Errors are printed, never returned.
    pub(crate) fn flush(&mut self) {
        if self.sealed_dirty
            && let Some(key) = &self.key
        {
            let written = seal(key, &self.events).and_then(|bytes| {
                write_atomic(&self.path(LOG_FILE), &bytes).map_err(|e| e.to_string())
            });
            if let Err(e) = written {
                eprintln!("HideOS: couldn't write the activity log: {e}");
            }
            self.sealed_dirty = false;
        }
        if self.pending_dirty {
            let file = self.path(PENDING_FILE);
            let written = if self.pending.is_empty() {
                match fs::remove_file(&file) {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                    _ => Ok(()),
                }
            } else {
                serde_json::to_vec(&self.pending)
                    .map_err(std::io::Error::other)
                    .and_then(|bytes| write_atomic(&file, &bytes))
            };
            if let Err(e) = written {
                eprintln!("HideOS: couldn't note activity while locked: {e}");
            }
            self.pending_dirty = false;
        }
    }
}

enum Msg {
    Record(Event),
    Open { key: Key, fresh: bool },
    Close,
    List(Filter, Sender<Option<Vec<Event>>>),
    Clear(Sender<bool>),
}

fn run(mut log: Log, rx: Receiver<Msg>) {
    let handle = |log: &mut Log, msg: Msg| match msg {
        Msg::Record(e) => log.record(e),
        Msg::Open { key, fresh } => log.open(key, fresh),
        Msg::Close => log.close(),
        Msg::List(filter, reply) => {
            let _ = reply.send(log.list(&filter));
        }
        Msg::Clear(reply) => {
            let _ = reply.send(log.clear());
        }
    };
    while let Ok(msg) = rx.recv() {
        handle(&mut log, msg);
        // A burst (a sync, a CLI profile) is written once.
        while let Ok(msg) = rx.try_recv() {
            handle(&mut log, msg);
        }
        log.flush();
    }
}

/// The process's activity log. Every call returns at once; the log's own
/// thread starts on first use.
pub(crate) struct Activity {
    dir: PathBuf,
    tx: OnceLock<Option<Sender<Msg>>>,
}

impl Activity {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            tx: OnceLock::new(),
        }
    }

    fn send(&self, msg: Msg) {
        let tx = self.tx.get_or_init(|| {
            let (tx, rx) = mpsc::channel();
            let dir = self.dir.clone();
            thread::Builder::new()
                .name("activity log".into())
                .spawn(move || run(Log::new(dir), rx))
                .ok()
                .map(|_| tx)
        });
        if let Some(tx) = tx {
            let _ = tx.send(msg);
        }
    }

    pub(crate) fn record(&self, event: Event) {
        self.send(Msg::Record(event));
    }

    /// The vault was opened with `key`; a new vault (`fresh`) starts a new log.
    pub(crate) fn open(&self, key: Key, fresh: bool) {
        self.send(Msg::Open { key, fresh });
    }

    pub(crate) fn close(&self) {
        self.send(Msg::Close);
    }

    fn ask<T>(&self, msg: impl FnOnce(Sender<T>) -> Msg) -> Option<T> {
        let (tx, rx) = mpsc::channel();
        self.send(msg(tx));
        rx.recv_timeout(REPLY_TIMEOUT).ok()
    }

    pub(crate) fn list(&self, filter: Filter) -> Option<Vec<Event>> {
        self.ask(|tx| Msg::List(filter, tx)).flatten()
    }

    pub(crate) fn clear(&self) -> bool {
        self.ask(Msg::Clear).unwrap_or(false)
    }
}

/// Records `event` for an app that has a Tauri handle.
pub(crate) fn record(app: &AppHandle, event: Event) {
    app.state::<AppState>().activity.record(event);
}

#[tauri::command]
pub fn activity_list(state: State<'_, AppState>, filter: Option<Filter>) -> CmdResult<Vec<Event>> {
    if state.session().vault.is_none() {
        return Err(CommandError::Locked);
    }
    state
        .activity
        .list(filter.unwrap_or_default())
        .ok_or_else(|| CommandError::Failed("The activity log can't be read right now.".into()))
}

/// Clears the log after checking the master password.
#[tauri::command]
pub async fn activity_clear(app: AppHandle, password: String) -> CmdResult<()> {
    let password = Zeroizing::new(password);
    blocking(move || {
        let state = app.state::<AppState>();
        state.with_vault(|v| Ok(v.verify_password(&password)?))?;
        if state.activity.clear() {
            Ok(())
        } else {
            Err(CommandError::Failed(
                "The activity log can't be cleared right now.".into(),
            ))
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use hide_core::{Entry, KdfParams, MergeReport, SecretString};

    use super::*;

    fn key() -> Key {
        Key::generate().unwrap()
    }

    fn all(log: &Log) -> Vec<Event> {
        log.list(&Filter::default()).unwrap()
    }

    fn reopen(dir: &Path, key: Key) -> Log {
        let mut log = Log::new(dir.to_owned());
        log.open(key, false);
        log
    }

    #[test]
    fn the_log_is_sealed_and_tampering_shows() {
        let dir = tempfile::tempdir().unwrap();
        let k = crypto::key_from_material(b"test", b"vault one");
        let mut log = Log::new(dir.path().to_owned());
        log.open(crypto::key_from_material(b"test", b"vault one"), false);
        log.record(
            Event::new(Kind::BrowserFilled)
                .who("Chrome")
                .what("GitHub login"),
        );
        log.close();

        let bytes = fs::read(dir.path().join(LOG_FILE)).unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes).contains("GitHub"),
            "sealed, not plain"
        );
        assert_eq!(open(&k, &bytes).unwrap()[0].kind, Kind::BrowserFilled);
        // Another vault's key can't read it.
        assert!(open(&crypto::key_from_material(b"test", b"vault two"), &bytes).is_none());

        // One flipped byte: the log is set aside and a new one says why.
        let mut changed = bytes.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        fs::write(dir.path().join(LOG_FILE), &changed).unwrap();
        let log = reopen(dir.path(), crypto::key_from_material(b"test", b"vault one"));
        let events = all(&log);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, Kind::LogUnreadable);
        assert_eq!(fs::read(dir.path().join(UNREADABLE_FILE)).unwrap(), changed);

        // A forged file under someone else's key reads the same way.
        let forged = seal(&key(), &[Event::new(Kind::Unlocked)]).unwrap();
        fs::write(dir.path().join(LOG_FILE), forged).unwrap();
        let log = reopen(dir.path(), k);
        assert_eq!(all(&log)[0].kind, Kind::LogUnreadable);
    }

    #[test]
    fn keeps_the_newest_2000() {
        let dir = tempfile::tempdir().unwrap();
        let k = crypto::key_from_material(b"test", b"cap");
        let mut log = Log::new(dir.path().to_owned());
        log.open(crypto::key_from_material(b"test", b"cap"), false);
        for i in 0..MAX_EVENTS + 25 {
            log.record(Event::new(Kind::CliRead).what(&format!("entry {i}")));
        }
        log.close();
        let log = reopen(dir.path(), k);
        let events = all(&log);
        assert_eq!(events.len(), MAX_EVENTS);
        let title = |e: &Event| serde_json::to_value(e).unwrap()["what"].clone();
        assert_eq!(title(&events[0]), format!("entry {}", MAX_EVENTS + 24));
        assert_eq!(title(&events[MAX_EVENTS - 1]), "entry 25");
    }

    #[test]
    fn events_while_locked_fold_in_at_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::new(dir.path().to_owned());
        log.open(crypto::key_from_material(b"test", b"fold"), false);
        log.record(Event::unlocked(Method::Password));
        log.close();

        // Locked: three wrong PINs and a browser asking. Kept in plain, with
        // only the time and the kind.
        for _ in 0..3 {
            log.record(Event::new(Kind::WrongPin));
        }
        log.record(
            Event::new(Kind::BrowserLocked)
                .who("Chrome")
                .site("https://github.com/x?y=1"),
        );
        log.flush();
        let plain = fs::read_to_string(dir.path().join(PENDING_FILE)).unwrap();
        assert!(
            plain.contains("wrong_pin") && !plain.contains("Chrome") && !plain.contains("github")
        );

        // A restart keeps them; the next unlock seals them and drops the file.
        let mut log = Log::new(dir.path().to_owned());
        log.open(crypto::key_from_material(b"test", b"fold"), false);
        log.record(Event::unlocked(Method::Pin));
        let kinds: Vec<(Kind, u32)> = all(&log).iter().map(|e| (e.kind, e.repeats)).collect();
        assert_eq!(
            kinds,
            [
                (Kind::Unlocked, 1),
                (Kind::BrowserLocked, 1),
                (Kind::WrongPin, 3),
                (Kind::Unlocked, 1),
            ]
        );
        assert!(!dir.path().join(PENDING_FILE).exists());

        // Text added to the plain file by someone else is dropped.
        log.close();
        fs::write(
            dir.path().join(PENDING_FILE),
            r#"[{"at":"2026-01-01T00:00:00Z","kind":"cli_read","who":"evil.exe","what":"fake"},{"kind":"nonsense"}]"#,
        )
        .unwrap();
        let log = reopen(dir.path(), crypto::key_from_material(b"test", b"fold"));
        let events = all(&log);
        assert_eq!(events[0].kind, Kind::CliRead);
        assert!(!events[0].mentions("evil") && !events[0].mentions("fake"));
    }

    #[test]
    fn clearing_starts_with_a_note_and_needs_the_vault_open() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::new(dir.path().to_owned());
        assert!(!log.clear());
        assert!(log.list(&Filter::default()).is_none());
        log.open(key(), false);
        log.record(Event::new(Kind::ExportBackup).count(12));
        assert!(log.clear());
        let events = all(&log);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, Kind::LogCleared);
    }

    #[test]
    fn a_new_vault_starts_a_new_log() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::new(dir.path().to_owned());
        log.open(key(), false);
        log.record(Event::new(Kind::ExportBackup));
        log.close();
        log.open(key(), true);
        assert!(all(&log).is_empty());
    }

    #[test]
    fn filters_by_kind_and_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::new(dir.path().to_owned());
        log.open(key(), false);
        log.record(
            Event::new(Kind::BrowserFilled)
                .who("Chrome")
                .what("GitHub")
                .site("github.com"),
        );
        log.record(Event::cli(
            Kind::CliRead,
            Some(r"C:\bin\hide.exe"),
            "OpenAI API key",
            1,
        ));
        log.record(Event::new(Kind::WrongPin));
        let pick = |kinds: Vec<Kind>, text: &str| {
            log.list(&Filter {
                kinds,
                text: Some(text.into()),
            })
            .unwrap()
            .iter()
            .map(|e| e.kind)
            .collect::<Vec<_>>()
        };
        assert_eq!(pick(vec![], "  GITHUB "), [Kind::BrowserFilled]);
        assert_eq!(pick(vec![], "hide.exe"), [Kind::CliRead]);
        assert_eq!(
            pick(vec![Kind::WrongPin, Kind::Unlocked], ""),
            [Kind::WrongPin]
        );
        assert_eq!(pick(vec![], "").len(), 3);
    }

    #[test]
    fn repeats_only_count_within_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = Log::new(dir.path().to_owned());
        log.open(key(), false);
        let mut late = Event::new(Kind::WrongPassword);
        log.record(Event::new(Kind::WrongPassword));
        log.record(Event::new(Kind::WrongPassword));
        late.at += REPEAT_WINDOW + TimeDelta::seconds(1);
        log.record(late);
        let repeats: Vec<u32> = all(&log).iter().map(|e| e.repeats).collect();
        assert_eq!(repeats, [1, 2]);
    }

    /// No secret value can reach an event: the constructors take titles,
    /// names and hosts, and what is written holds nothing else. Every event
    /// the app makes is made here from an entry full of secrets.
    #[test]
    fn no_secret_reaches_the_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.hide");
        let mut vault =
            Vault::create(&path, "master-pw-1234", KdfParams::new(1024, 1, 1).unwrap()).unwrap();
        let mut login = Entry::password(
            "GitHub login",
            "omar-user",
            SecretString::new("pw-SECRET-1"),
        );
        login.notes = SecretString::new("notes-SECRET-2");
        let id = vault.add(login).unwrap();
        let entry = vault.get(id).unwrap();
        let url = "https://github.com/login?token=query-SECRET-3";

        let events = [
            Event::new(Kind::BrowserFilled)
                .who("Chrome")
                .what(&entry.title)
                .site(url),
            Event::new(Kind::BrowserSaved)
                .who("Edge")
                .what(&entry.title)
                .site(url),
            Event::new(Kind::BrowserDenied)
                .who("Chrome")
                .what(&entry.title)
                .site(url),
            Event::cli(Kind::CliRead, Some(r"C:\bin\hide.exe"), &entry.title, 1)
                .approval(Some(Approval::Session)),
            Event::new(Kind::AutofillFilled)
                .who("Instagram")
                .what(&entry.title)
                .site(url),
            Event::synced(
                "Pixel 9",
                &MergeReport {
                    received: 3,
                    ..Default::default()
                },
            )
            .unwrap(),
            Event::new(Kind::ExportPlain)
                .what("Google Password Manager")
                .count(4),
            Event::unlocked(Method::Pin),
            Event::new(Kind::WrongPin),
        ];
        let mut log = Log::new(dir.path().join("local"));
        let k = crypto::key_from_material(b"test", b"secrets");
        log.open(crypto::key_from_material(b"test", b"secrets"), false);
        for e in events {
            log.record(e);
        }
        log.close();
        log.record(Event::new(Kind::BrowserLocked).who("Chrome").site(url));
        log.flush();

        let bytes = fs::read(dir.path().join("local").join(LOG_FILE)).unwrap();
        let written = serde_json::to_string(&open(&k, &bytes).unwrap()).unwrap()
            + &fs::read_to_string(dir.path().join("local").join(PENDING_FILE)).unwrap();
        for secret in ["SECRET", "master-pw", "omar-user", "token=", "/login"] {
            assert!(
                !written.contains(secret),
                "{secret} reached the log: {written}"
            );
        }
        assert!(written.contains("GitHub login") && written.contains("github.com"));
    }

    /// The thread: calls return at once, and a list sees what came before it.
    #[test]
    fn records_through_the_thread() {
        let dir = tempfile::tempdir().unwrap();
        let activity = Activity::new(dir.path().to_owned());
        activity.record(Event::new(Kind::WrongPassword));
        assert_eq!(activity.list(Filter::default()), None, "locked");
        activity.open(key(), false);
        activity.record(Event::unlocked(Method::Password));
        let kinds: Vec<Kind> = activity
            .list(Filter::default())
            .unwrap()
            .iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(kinds, [Kind::Unlocked, Kind::WrongPassword]);
        assert!(activity.clear());
        activity.close();
        assert_eq!(activity.list(Filter::default()), None);
        assert!(dir.path().join(LOG_FILE).exists());
    }

    #[test]
    fn the_key_comes_from_the_vault_and_survives_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.hide");
        let mut vault =
            Vault::create(&path, "master-pw-1234", KdfParams::new(1024, 1, 1).unwrap()).unwrap();
        let sealed = seal(&key_of(&mut vault).unwrap(), &[Event::new(Kind::PinOn)]).unwrap();
        assert!(!vault.is_dirty(), "the new local secret is saved");
        let mut again = Vault::open(&path, "master-pw-1234").unwrap();
        assert_eq!(
            open(&key_of(&mut again).unwrap(), &sealed).unwrap()[0].kind,
            Kind::PinOn
        );
    }
}
