//! Sync through a cloud folder (`docs/sync.md`, "Sync through a cloud
//! folder"): two PCs, or one at home and one at work, stay in step through a
//! folder the user's own cloud client syncs (OneDrive, Google Drive, Dropbox,
//! Syncthing). HideOS keeps one file there, `HideOS sync.hide`, a vault file
//! under its own passphrase; the run itself is in [`engine`].
//!
//! This PC remembers the folder and the passphrase in its own vault
//! ([`hide_core::Vault::local_value`]: encrypted with it, never synced or
//! exported). While the vault is unlocked a background thread syncs on
//! unlock, a few seconds after a change here, when the file changes (checked
//! every 30 seconds) and on "Sync now". The cloud file's key is derived once
//! per unlock and dropped on lock.

mod engine;

use std::{
    path::PathBuf,
    sync::{
        Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use engine::{Cache, CloudError, FILE_NAME, Link, Outcome, Stamp};

use crate::{
    AppState, blocking,
    dto::{CmdResult, CommandError},
    phone_sync::{notify_sync, sync_notice},
};

/// Names of this PC's [`hide_core::Vault::local_value`]s.
const FOLDER_VALUE: &str = "cloud sync folder";
const PASSPHRASE_VALUE: &str = "cloud sync passphrase";
/// How often the file is checked for changes while unlocked.
const POLL: Duration = Duration::from_secs(30);
/// Changes are batched: a sync starts this long after the last one.
const CHANGE_DELAY: Duration = Duration::from_secs(3);
/// For notices: "Sync with your cloud folder removed 2 entries."
const NOTICE_NAME: &str = "your cloud folder";

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    /// Not set up.
    #[default]
    Off,
    /// Set up; no sync since this unlock yet.
    Waiting,
    Ok,
    FolderMissing,
    FileMissing,
    WrongPassphrase,
    DifferentVault,
    Unreadable,
    Refused,
    Busy,
    Error,
    Locked,
}

/// What Settings shows.
#[derive(Clone, Default)]
struct Shown {
    phase: Phase,
    message: Option<String>,
    last_synced_at: Option<DateTime<Utc>>,
    /// The last run that changed something, in words, and when.
    last_change: Option<(String, DateTime<Utc>)>,
    /// The last run failed in a way worth retrying on the next check.
    retry: bool,
}

/// The cloud file kept open between runs, and its stamp after the last one.
#[derive(Default)]
struct Runner {
    cache: Cache,
    seen: Option<Stamp>,
}

#[derive(Default)]
pub(crate) struct CloudState {
    /// One run (or setup, or join) at a time.
    runner: Mutex<Runner>,
    shown: Mutex<Shown>,
    /// When the next run is due regardless of the file.
    due: Mutex<Option<Instant>>,
    wake: Condvar,
    unlocked: AtomicBool,
    syncing: AtomicBool,
    /// `content_hash` of what this PC's vault held after the last run: it
    /// differs once something changed here.
    synced: Mutex<Option<[u8; 32]>>,
}

impl CloudState {
    fn soon(&self, delay: Duration) {
        *guard(&self.due) = Some(Instant::now() + delay);
        self.wake.notify_all();
    }

    /// Waits until a run is due (true) or `POLL` passed (false).
    fn wait(&self) -> bool {
        let deadline = Instant::now() + POLL;
        let mut due = guard(&self.due);
        loop {
            let now = Instant::now();
            if due.is_some_and(|at| at <= now) {
                *due = None;
                return true;
            }
            if now >= deadline {
                return false;
            }
            let until = due.map_or(deadline, |at| at.min(deadline));
            due = self
                .wake
                .wait_timeout(due, until - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }

    /// Locking drops the cloud file's key. A run in progress drops it when
    /// it ends.
    pub(crate) fn on_lock(&self) {
        self.unlocked.store(false, Ordering::SeqCst);
        *guard(&self.synced) = None;
        if let Ok(mut runner) = self.runner.try_lock() {
            *runner = Runner::default();
        }
    }

    fn set_shown(&self, edit: impl FnOnce(&mut Shown)) {
        edit(&mut guard(&self.shown));
    }
}

// --- This PC's vault -----------------------------------------------------------

/// The folder and passphrase this PC keeps; `None` if not set up. Fails if
/// the vault is locked.
fn link(state: &AppState) -> CmdResult<Option<Link>> {
    state.with_vault_quiet(|v| {
        Ok(
            match (v.local_value(FOLDER_VALUE), v.local_value(PASSPHRASE_VALUE)) {
                (Some(folder), Some(passphrase)) => Some(Link {
                    folder: PathBuf::from(folder),
                    passphrase: Zeroizing::new(passphrase.to_owned()),
                }),
                _ => None,
            },
        )
    })
}

fn remember(state: &AppState, link: Option<&Link>) -> CmdResult<()> {
    let folder = match link {
        Some(l) => Some(l.folder.to_str().ok_or_else(|| {
            CommandError::Invalid("HideOS can't use a folder with that name.".into())
        })?),
        None => None,
    };
    state.mutate(|v| {
        v.set_local_value(FOLDER_VALUE, folder);
        v.set_local_value(PASSPHRASE_VALUE, link.map(|l| l.passphrase.as_str()));
        Ok(())
    })
}

/// What this PC's vault syncs, hashed.
fn local_hash(state: &AppState) -> Option<[u8; 32]> {
    state
        .with_vault_quiet(|v| Ok(v.replica().content_hash()))
        .ok()
}

/// This PC's vault through the session lock, like every other change. A run
/// doesn't count as user activity.
struct SessionVault<'a>(&'a AppState);

impl engine::LocalVault for SessionVault<'_> {
    fn update(
        &mut self,
        f: &mut dyn FnMut(&mut hide_core::Vault) -> Result<engine::Applied, CloudError>,
    ) -> Result<engine::Applied, CloudError> {
        let mut failure = None;
        let out = self.0.mutate_quiet(|v| {
            f(v).map_err(|e| {
                failure = Some(e);
                CommandError::Failed(String::new())
            })
        });
        if let Some(e) = failure {
            return Err(e);
        }
        out.map_err(|e| match e {
            CommandError::Locked => CloudError::Locked,
            CommandError::WrongPassword => CloudError::Local("wrong password".into()),
            CommandError::Invalid(m) | CommandError::Failed(m) => CloudError::Local(m),
        })
    }
}

// --- Words ------------------------------------------------------------------

fn phase_of(e: &CloudError) -> (Phase, String) {
    let (phase, text) = match e {
        CloudError::FolderMissing => (
            Phase::FolderMissing,
            "Can't find the folder. Plug in the drive or start your cloud app; HideOS keeps trying.",
        ),
        CloudError::FileMissing => (
            Phase::FileMissing,
            "The sync file isn't in the folder. Your cloud app may still be bringing it back, or it was deleted. Make it again from this PC to carry on.",
        ),
        CloudError::AlreadyThere => (
            Phase::Error,
            "This folder already has a HideOS sync file. Join it with its passphrase instead.",
        ),
        CloudError::WrongPassphrase => (
            Phase::WrongPassphrase,
            "The passphrase no longer opens the sync file. If it was changed on another PC, enter the new one.",
        ),
        CloudError::DifferentVault => (
            Phase::DifferentVault,
            "The sync file in this folder belongs to a different vault, so nothing was synced. Stop using this folder, or pick another one.",
        ),
        CloudError::Unreadable(_) => (
            Phase::Unreadable,
            "Couldn't read the sync file. Your cloud app may still be downloading it; HideOS tries again shortly.",
        ),
        CloudError::Unwritable(m) => {
            return (
                Phase::Error,
                format!("Couldn't write to the folder ({m}). HideOS tries again shortly."),
            );
        }
        CloudError::Refused(m) => {
            return (
                Phase::Refused,
                format!("The sync file was refused ({m}). Nothing was changed."),
            );
        }
        CloudError::Busy => (
            Phase::Busy,
            "Another PC kept writing the sync file. HideOS tries again shortly.",
        ),
        CloudError::Locked => (Phase::Locked, "Unlock HideOS to sync."),
        CloudError::Local(m) => {
            return (
                Phase::Error,
                format!("Couldn't save this PC's vault ({m})."),
            );
        }
    };
    (phase, text.to_owned())
}

/// For setting up and joining, where the user is right there.
fn command_error(e: CloudError, joining: bool) -> CommandError {
    let text = match &e {
        CloudError::Locked => return CommandError::Locked,
        CloudError::WrongPassphrase => "That passphrase doesn't open the sync file in this folder.",
        CloudError::FileMissing if joining => {
            "There's no HideOS sync file in this folder yet. Set it up on your other PC first, or pick the folder your cloud app syncs."
        }
        CloudError::FolderMissing => "Can't find that folder.",
        _ => return CommandError::Invalid(phase_of(&e).1),
    };
    CommandError::Invalid(text.into())
}

fn count(n: usize, one: &str, many: &str) -> String {
    match n {
        1 => format!("1 {one}"),
        n => format!("{n} {many}"),
    }
}

/// What a run changed, in words; `None` if nothing.
fn summary(o: &Outcome) -> Option<String> {
    let mut parts = Vec::new();
    if o.adopted {
        parts.push("joined the vault in the cloud folder".to_owned());
    }
    let r = &o.report;
    if r.received > 0 {
        parts.push(format!("got {}", count(r.received, "change", "changes")));
    }
    if r.entries_removed > 0 {
        parts.push(format!(
            "removed {} (see the Trash)",
            count(r.entries_removed, "entry", "entries")
        ));
    }
    if o.wrote_cloud {
        parts.push("sent this PC's changes".into());
    }
    if o.merged_copies > 0 {
        parts.push(format!(
            "merged {} your cloud app made",
            count(o.merged_copies, "conflict copy", "conflict copies")
        ));
    }
    let text = parts.join(", ");
    let mut chars = text.chars();
    let first = chars.next()?;
    Some(format!("{}{}.", first.to_uppercase(), chars.as_str()))
}

// --- Status --------------------------------------------------------------------

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudStatus {
    configured: bool,
    folder: Option<String>,
    file_name: &'static str,
    state: Phase,
    message: Option<String>,
    last_synced_at: Option<DateTime<Utc>>,
    /// The last run that changed something: what, and when.
    last_change: Option<String>,
    last_change_at: Option<DateTime<Utc>>,
    syncing: bool,
    min_passphrase_chars: usize,
}

fn status(app: &AppHandle) -> CloudStatus {
    let state = app.state::<AppState>();
    let cloud = &state.cloud;
    let folder = state
        .with_vault_quiet(|v| Ok(v.local_value(FOLDER_VALUE).map(str::to_owned)))
        .ok()
        .flatten();
    let shown = guard(&cloud.shown).clone();
    let configured = folder.is_some();
    let phase = match (configured, shown.phase) {
        (false, _) => Phase::Off,
        (true, Phase::Off) => Phase::Waiting,
        (true, p) => p,
    };
    CloudStatus {
        configured,
        folder,
        file_name: FILE_NAME,
        state: phase,
        message: shown.message.filter(|_| configured),
        last_synced_at: shown.last_synced_at.filter(|_| configured),
        last_change: (shown.last_change.as_ref())
            .filter(|_| configured)
            .map(|c| c.0.clone()),
        last_change_at: shown.last_change.filter(|_| configured).map(|c| c.1),
        syncing: cloud.syncing.load(Ordering::SeqCst),
        min_passphrase_chars: engine::MIN_PASSPHRASE_CHARS,
    }
}

fn announce(app: &AppHandle) {
    let _ = app.emit("cloud-sync-status", status(app));
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultSynced {
    device: String,
    changed: bool,
    received: usize,
    deleted: usize,
    removed: usize,
    replaced: usize,
    notice: Option<String>,
}

/// After setting up, joining or a run: what Settings shows, the toast and
/// notification when entries were removed or replaced, and `vault-synced`
/// so the open UI reloads.
fn finished(app: &AppHandle, result: &Result<Outcome, CloudError>) {
    let state = app.state::<AppState>();
    let cloud = &state.cloud;
    let now = Utc::now();
    match result {
        Ok(o) => {
            *guard(&cloud.synced) = Some(o.local_hash);
            let change = summary(o);
            cloud.set_shown(|s| {
                s.phase = Phase::Ok;
                s.message = None;
                s.retry = false;
                s.last_synced_at = Some(now);
                if let Some(text) = change {
                    s.last_change = Some((text, now));
                }
            });
            if o.changed_local {
                let (removed, replaced) = (o.report.entries_removed, o.report.entries_replaced);
                let notice = sync_notice(NOTICE_NAME, removed, replaced);
                if let Some(text) = &notice {
                    notify_sync(app, text);
                }
                let _ = app.emit(
                    "vault-synced",
                    VaultSynced {
                        device: "Cloud folder".into(),
                        changed: true,
                        received: o.report.received,
                        deleted: o.report.deleted,
                        removed,
                        replaced,
                        notice,
                    },
                );
            }
        }
        Err(e) => {
            if let CloudError::Unreadable(detail) | CloudError::Refused(detail) = e {
                eprintln!("[cloud] {detail}");
            }
            let (phase, message) = phase_of(e);
            cloud.set_shown(|s| {
                s.phase = phase;
                s.message = Some(message);
                s.retry = e.is_transient();
            });
        }
    }
    announce(app);
}

/// One run with the stored `link`.
fn sync_with(app: &AppHandle, link: &Link) -> Result<Outcome, CloudError> {
    let state = app.state::<AppState>();
    let cloud = &state.cloud;
    let result = {
        let mut runner = guard(&cloud.runner);
        if !cloud.unlocked.load(Ordering::SeqCst) {
            return Err(CloudError::Locked);
        }
        cloud.syncing.store(true, Ordering::SeqCst);
        announce(app);
        let result = engine::run(
            &mut SessionVault(&state),
            link,
            &mut runner.cache,
            Utc::now(),
            false,
        );
        runner.seen = engine::stamp(&link.file());
        if !cloud.unlocked.load(Ordering::SeqCst) {
            *runner = Runner::default();
        }
        result
    };
    cloud.syncing.store(false, Ordering::SeqCst);
    finished(app, &result);
    // An edit made here during the run: send it shortly.
    if result.is_ok() && local_hash(&state) != *guard(&cloud.synced) {
        cloud.soon(CHANGE_DELAY);
    }
    result
}

/// The background thread's check: syncs if a run is due, something changed
/// here or in the folder, or the last run failed in a way worth retrying.
fn check(app: &AppHandle, due: bool) {
    let state = app.state::<AppState>();
    let cloud = &state.cloud;
    let Ok(Some(link)) = link(&state) else {
        return;
    };
    let retry = {
        let shown = guard(&cloud.shown);
        shown.retry || shown.phase == Phase::Off
    };
    let changed_here = local_hash(&state) != *guard(&cloud.synced);
    let changed_there = engine::stamp(&link.file()) != guard(&cloud.runner).seen;
    if due || retry || changed_here || changed_there {
        let _ = sync_with(app, &link);
    }
}

pub(crate) fn setup(app: &AppHandle) {
    let app = app.clone();
    thread::spawn(move || {
        loop {
            let due = app.state::<AppState>().cloud.wait();
            if app
                .state::<AppState>()
                .cloud
                .unlocked
                .load(Ordering::SeqCst)
            {
                check(&app, due);
            }
        }
    });
}

/// After any unlock: sync now.
pub(crate) fn unlocked(app: &AppHandle) {
    let cloud = &app.state::<AppState>().cloud;
    cloud.unlocked.store(true, Ordering::SeqCst);
    cloud.soon(Duration::ZERO);
}

/// This PC's vault was saved: sync shortly if what syncs changed. A run's
/// own save is left out (the run ends in step).
pub(crate) fn local_change(app: &AppHandle) {
    let state = app.state::<AppState>();
    let cloud = &state.cloud;
    if !cloud.unlocked.load(Ordering::SeqCst) || cloud.syncing.load(Ordering::SeqCst) {
        return;
    }
    let linked = state
        .with_vault_quiet(|v| Ok(v.local_value(FOLDER_VALUE).is_some()))
        .unwrap_or(false);
    if linked && local_hash(&state) != *guard(&cloud.synced) {
        cloud.soon(CHANGE_DELAY);
    }
}

// --- Commands ------------------------------------------------------------------

fn not_set_up() -> CommandError {
    CommandError::Invalid("Cloud folder sync isn't set up.".into())
}

fn folder_path(folder: &str) -> CmdResult<PathBuf> {
    let path = PathBuf::from(folder.trim());
    if !path.is_absolute() {
        return Err(CommandError::Invalid("Pick a folder.".into()));
    }
    Ok(path)
}

/// Keeps what a setup, join or new passphrase opened, and remembers the link.
fn adopt_link(
    app: &AppHandle,
    link: &Link,
    cache: Cache,
    result: Result<Outcome, CloudError>,
) -> CmdResult<CloudStatus> {
    let state = app.state::<AppState>();
    // Before remembering, so that save isn't taken for a change to send.
    if let Ok(o) = &result {
        *guard(&state.cloud.synced) = Some(o.local_hash);
    }
    remember(&state, Some(link))?;
    {
        let mut runner = guard(&state.cloud.runner);
        runner.cache = cache;
        runner.seen = engine::stamp(&link.file());
    }
    finished(app, &result);
    Ok(status(app))
}

#[tauri::command]
pub async fn cloud_status(app: AppHandle) -> CmdResult<CloudStatus> {
    blocking(move || Ok(status(&app))).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PickedFolder {
    path: String,
    /// It already has a sync file: join it rather than set one up.
    has_file: bool,
}

#[tauri::command]
pub async fn cloud_pick_folder(app: AppHandle) -> CmdResult<Option<PickedFolder>> {
    blocking(move || {
        app.state::<AppState>().touch();
        let Some(picked) = app
            .dialog()
            .file()
            .set_title("Pick the folder your cloud app syncs")
            .blocking_pick_folder()
        else {
            return Ok(None);
        };
        let path = picked
            .into_path()
            .map_err(|e| CommandError::Failed(e.to_string()))?;
        Ok(Some(PickedFolder {
            has_file: path.join(FILE_NAME).is_file(),
            path: path.display().to_string(),
        }))
    })
    .await
}

#[tauri::command]
pub fn cloud_generate_passphrase(app: AppHandle) -> CmdResult<String> {
    app.state::<AppState>().touch();
    Ok(engine::generate_passphrase()?.to_string())
}

/// Makes the sync file in `folder` from this PC's vault.
#[tauri::command]
pub async fn cloud_setup(
    app: AppHandle,
    folder: String,
    passphrase: String,
) -> CmdResult<CloudStatus> {
    let passphrase = Zeroizing::new(passphrase.trim().to_owned());
    engine::check_passphrase(&passphrase).map_err(CommandError::Invalid)?;
    blocking(move || {
        let state = app.state::<AppState>();
        state.touch();
        let link = Link {
            folder: folder_path(&folder)?,
            passphrase,
        };
        let mut cache = Cache::default();
        let made = {
            let _one = guard(&state.cloud.runner);
            engine::create(&mut SessionVault(&state), &link, &mut cache, engine::kdf())
                .map_err(|e| command_error(e, false))?
        };
        adopt_link(&app, &link, cache, Ok(made))
    })
    .await
}

/// Joins the sync file another PC made in `folder`. A vault with another id
/// takes the file's, as a phone does when pairing; both sides' entries stay.
#[tauri::command]
pub async fn cloud_join(
    app: AppHandle,
    folder: String,
    passphrase: String,
) -> CmdResult<CloudStatus> {
    let passphrase = Zeroizing::new(passphrase.trim().to_owned());
    blocking(move || {
        let state = app.state::<AppState>();
        state.touch();
        let link = Link {
            folder: folder_path(&folder)?,
            passphrase,
        };
        let mut cache = Cache::default();
        let outcome = {
            let _one = guard(&state.cloud.runner);
            engine::run(
                &mut SessionVault(&state),
                &link,
                &mut cache,
                Utc::now(),
                true,
            )
            .map_err(|e| command_error(e, true))?
        };
        adopt_link(&app, &link, cache, Ok(outcome))
    })
    .await
}

/// The passphrase was changed on another PC: try the new one.
#[tauri::command]
pub async fn cloud_set_passphrase(app: AppHandle, passphrase: String) -> CmdResult<CloudStatus> {
    let passphrase = Zeroizing::new(passphrase.trim().to_owned());
    blocking(move || {
        let state = app.state::<AppState>();
        state.touch();
        let folder = link(&state)?.ok_or_else(not_set_up)?.folder;
        let link = Link { folder, passphrase };
        let mut cache = Cache::default();
        let outcome = {
            let _one = guard(&state.cloud.runner);
            engine::run(
                &mut SessionVault(&state),
                &link,
                &mut cache,
                Utc::now(),
                false,
            )
            .map_err(|e| command_error(e, false))?
        };
        adopt_link(&app, &link, cache, Ok(outcome))
    })
    .await
}

/// The sync file is gone from the folder: make it again from this PC.
#[tauri::command]
pub async fn cloud_recreate(app: AppHandle) -> CmdResult<CloudStatus> {
    blocking(move || {
        let state = app.state::<AppState>();
        state.touch();
        let link = link(&state)?.ok_or_else(not_set_up)?;
        let mut cache = Cache::default();
        let made = {
            let _one = guard(&state.cloud.runner);
            engine::create(&mut SessionVault(&state), &link, &mut cache, engine::kdf())
        };
        match made {
            Ok(made) => adopt_link(&app, &link, cache, Ok(made)),
            // It came back meanwhile: just sync.
            Err(CloudError::AlreadyThere) => {
                let _ = sync_with(&app, &link);
                Ok(status(&app))
            }
            Err(e) => Err(command_error(e, false)),
        }
    })
    .await
}

#[tauri::command]
pub async fn cloud_sync_now(app: AppHandle) -> CmdResult<CloudStatus> {
    blocking(move || {
        let state = app.state::<AppState>();
        state.touch();
        let link = link(&state)?.ok_or_else(not_set_up)?;
        match sync_with(&app, &link) {
            Err(CloudError::Locked) => Err(CommandError::Locked),
            // Anything else is in the status.
            _ => Ok(status(&app)),
        }
    })
    .await
}

/// The passphrase, to add another PC. Asks for the master password.
#[tauri::command]
pub async fn cloud_show_passphrase(app: AppHandle, password: String) -> CmdResult<String> {
    let password = Zeroizing::new(password);
    blocking(move || {
        // A vault opened by PIN or Hello needs its key file for this check.
        crate::keyfile::verify_password(&app, &password)?;
        app.state::<AppState>().with_vault(|v| {
            v.local_value(PASSPHRASE_VALUE)
                .map(str::to_owned)
                .ok_or_else(not_set_up)
        })
    })
    .await
}

/// Forgets the folder and passphrase on this PC. The file stays in the
/// folder for the other PCs.
#[tauri::command]
pub async fn cloud_stop(app: AppHandle) -> CmdResult<CloudStatus> {
    blocking(move || {
        let state = app.state::<AppState>();
        state.touch();
        remember(&state, None)?;
        *guard(&state.cloud.runner) = Runner::default();
        *guard(&state.cloud.synced) = None;
        state.cloud.set_shown(|s| *s = Shown::default());
        announce(&app);
        Ok(status(&app))
    })
    .await
}

#[cfg(test)]
mod tests {
    use hide_core::MergeReport;

    use super::*;

    #[test]
    fn summaries_say_what_changed() {
        assert_eq!(summary(&Outcome::default()), None);
        let o = Outcome {
            report: MergeReport {
                received: 3,
                entries_removed: 1,
                ..MergeReport::default()
            },
            wrote_cloud: true,
            merged_copies: 1,
            ..Outcome::default()
        };
        assert_eq!(
            summary(&o).unwrap(),
            "Got 3 changes, removed 1 entry (see the Trash), sent this PC's changes, merged 1 conflict copy your cloud app made."
        );
        let joined = Outcome {
            adopted: true,
            ..Outcome::default()
        };
        assert_eq!(
            summary(&joined).unwrap(),
            "Joined the vault in the cloud folder."
        );
    }

    #[test]
    fn every_error_reads_well() {
        for e in [
            CloudError::FolderMissing,
            CloudError::FileMissing,
            CloudError::AlreadyThere,
            CloudError::WrongPassphrase,
            CloudError::DifferentVault,
            CloudError::Unreadable("x".into()),
            CloudError::Unwritable("access denied".into()),
            CloudError::Refused("invalid data: revision number".into()),
            CloudError::Busy,
            CloudError::Locked,
            CloudError::Local("disk full".into()),
        ] {
            let (_, text) = phase_of(&e);
            assert!(text.ends_with('.') && !text.contains("  "), "{text}");
        }
        assert!(matches!(
            command_error(CloudError::Locked, true),
            CommandError::Locked
        ));
        let CommandError::Invalid(m) = command_error(CloudError::FileMissing, true) else {
            panic!()
        };
        assert!(m.starts_with("There's no HideOS sync file"));
    }

    #[test]
    fn folders_must_be_absolute() {
        assert!(folder_path("relative\\dir").is_err());
        assert!(folder_path("").is_err());
        #[cfg(windows)]
        assert!(folder_path("C:\\Users\\me\\OneDrive\\HideOS").is_ok());
        #[cfg(not(windows))]
        assert!(folder_path("/home/me/Dropbox/HideOS").is_ok());
    }
}
