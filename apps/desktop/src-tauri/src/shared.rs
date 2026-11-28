//! The open vault, once per process. The Tauri commands reach it through
//! `AppState`; on Android the autofill service reaches the same session
//! through JNI (`autofill::android`), even when no window was ever opened and
//! Tauri never started. There is one vault session, one auto-lock clock and
//! one set of rules, whoever asks.

use std::{
    ops::RangeInclusive,
    path::PathBuf,
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use hide_core::Vault;
use zeroize::Zeroizing;

use crate::{
    AUTO_LOCK_RANGE, CLIPBOARD_CLEAR_RANGE, DEFAULT_AUTO_LOCK, DEFAULT_CLIPBOARD_CLEAR,
    activity::{self, Activity, Event, Kind, Opened},
    clipboard,
    dto::{CmdResult, CommandError},
    palette, pin,
};

/// Idle time for auto-lock. `Instant` doesn't advance while the device
/// sleeps (`CLOCK_MONOTONIC` on Android, which sleeps whenever the screen is
/// off), so a phone left alone for an hour would still count a few seconds.
/// This also follows the wall clock from when an activity was first seen and
/// takes the longer of the two. A wall clock moved forward locks early, never
/// late.
#[derive(Default)]
struct IdleClock {
    seen: Mutex<Option<(Instant, SystemTime)>>,
}

impl IdleClock {
    fn idle_for(&self, last_activity: Instant) -> Duration {
        let monotonic = last_activity.elapsed();
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        let started = match *seen {
            Some((at, wall)) if at == last_activity => wall,
            _ => {
                let wall = SystemTime::now()
                    .checked_sub(monotonic)
                    .unwrap_or_else(SystemTime::now);
                *seen = Some((last_activity, wall));
                wall
            }
        };
        let wall = SystemTime::now()
            .duration_since(started)
            .unwrap_or_default();
        monotonic.max(wall)
    }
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
    pub(crate) fn auto_lock(&self) -> Duration {
        Duration::from_secs(self.auto_lock_secs.load(Ordering::Relaxed))
    }

    pub(crate) fn clipboard_clear(&self) -> Duration {
        Duration::from_secs(self.clipboard_clear_secs.load(Ordering::Relaxed))
    }

    /// Takes saved values, falling back to the defaults for anything out of range.
    pub(crate) fn load(&self, settings: &palette::Settings) {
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
    pub(crate) last_activity: Instant,
    /// Last secret we copied, so locking or quitting can clear it.
    pub(crate) copied: Option<Zeroizing<String>>,
}

/// What the app does when the session changes behind its back (the autofill
/// service unlocked, locked or saved). Set by the Tauri app once it runs.
pub(crate) trait Hooks: Send + Sync {
    fn unlocked(&self);
    fn locked(&self, reason: &str);
    fn changed(&self);
}

pub(crate) struct Shared {
    /// The vault file.
    pub(crate) path: PathBuf,
    /// The app's private folder: `pin.json`, `fingerprint.json`, settings.
    pub(crate) data_dir: PathBuf,
    session: Mutex<Session>,
    pub(crate) pin: pin::PinState,
    pub(crate) timing: Timing,
    /// What left the vault, and unlocks; kept in `data_dir`.
    pub(crate) activity: Activity,
    idle: IdleClock,
    hooks: OnceLock<Box<dyn Hooks>>,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

/// The process's session, made on first use. Tauri and the autofill service
/// both compute the same paths (the app's data folder on Android); whoever
/// comes first wins.
pub(crate) fn init(path: PathBuf, data_dir: PathBuf) -> &'static Shared {
    let shared = SHARED.get_or_init(|| Shared::new(path.clone(), data_dir));
    if shared.path != path {
        eprintln!(
            "HideOS: vault path {} differs from the session's {}",
            path.display(),
            shared.path.display()
        );
    }
    shared
}

/// The session, if anything made it yet.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub(crate) fn get() -> Option<&'static Shared> {
    SHARED.get()
}

impl Shared {
    pub(crate) fn new(path: PathBuf, data_dir: PathBuf) -> Self {
        Self {
            path,
            activity: Activity::new(data_dir.clone()),
            data_dir,
            session: Mutex::new(Session {
                vault: None,
                last_activity: Instant::now(),
                copied: None,
            }),
            pin: pin::PinState::default(),
            timing: Timing::default(),
            idle: IdleClock::default(),
            hooks: OnceLock::new(),
        }
    }

    pub(crate) fn set_hooks(&self, hooks: Box<dyn Hooks>) {
        let _ = self.hooks.set(hooks);
    }

    fn hooks(&self) -> Option<&dyn Hooks> {
        self.hooks.get().map(|h| h.as_ref())
    }

    pub(crate) fn session(&self) -> MutexGuard<'_, Session> {
        self.session
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Closes the vault and clears a secret we copied. The clipboard is
    /// cleared after letting go of the session: on Android that waits for the
    /// main thread, which may itself be waiting for the session (autofill).
    pub(crate) fn lock_session(&self) {
        let copied = {
            let mut session = self.session();
            session.vault = None;
            session.copied.take()
        };
        self.activity.close();
        if let Some(secret) = copied {
            clipboard::clear_if_unchanged(&secret);
        }
    }

    pub(crate) fn touch(&self) {
        self.session().last_activity = Instant::now();
    }

    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(crate) fn is_unlocked(&self) -> bool {
        self.session().vault.is_some()
    }

    /// Whether the open vault has been idle past the auto-lock timeout.
    pub(crate) fn is_idle(&self) -> bool {
        let session = self.session();
        session.vault.is_some()
            && self.idle.idle_for(session.last_activity) >= self.timing.auto_lock()
    }

    /// Opens the activity log with the key `vault` gives, and records how
    /// the vault was opened.
    pub(crate) fn open_activity(&self, vault: &mut Vault, how: Opened) {
        if let Some(key) = activity::key_of(vault) {
            self.activity.open(key, how == Opened::Created);
        }
        if let Opened::Unlocked(method) = how {
            self.activity.record(Event::unlocked(method));
        }
    }

    /// Makes `vault` the open vault after any kind of unlock.
    pub(crate) fn set_unlocked(&self, mut vault: Vault, how: Opened) {
        self.open_activity(&mut vault, how);
        {
            let mut session = self.session();
            session.vault = Some(vault);
            session.last_activity = Instant::now();
        }
        if let Some(hooks) = self.hooks() {
            hooks.unlocked();
        }
    }

    /// Locks if idle, then (on another thread, as it may wait for Android's
    /// main thread, which may be the caller) clears the clipboard and tells
    /// the app. For callers without a Tauri handle.
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    pub(crate) fn lock_if_idle(&'static self) -> bool {
        let copied = {
            let mut session = self.session();
            if session.vault.is_none()
                || self.idle.idle_for(session.last_activity) < self.timing.auto_lock()
            {
                return false;
            }
            session.vault = None;
            session.copied.take()
        };
        self.activity.record(Event::new(Kind::AutoLocked));
        self.activity.close();
        thread::spawn(move || {
            if let Some(secret) = copied {
                clipboard::clear_if_unchanged(&secret);
            }
            if let Some(hooks) = self.hooks() {
                hooks.locked("idle");
            }
        });
        true
    }

    fn vault_op<T>(&self, touch: bool, f: impl FnOnce(&mut Vault) -> CmdResult<T>) -> CmdResult<T> {
        let mut session = self.session();
        if touch {
            session.last_activity = Instant::now();
        }
        let vault = session.vault.as_mut().ok_or(CommandError::Locked)?;
        match vault.refresh() {
            Ok(_) => {}
            // Another program (the CLI) changed the master password, which
            // gave the vault a new key: back to the unlock screen.
            Err(hide_core::Error::Rekeyed) => {
                session.vault = None;
                self.activity.close();
                return Err(CommandError::Locked);
            }
            Err(e) => return Err(e.into()),
        }
        f(vault)
    }

    fn mutate_op<T>(
        &self,
        touch: bool,
        f: impl FnOnce(&mut Vault) -> CmdResult<T>,
    ) -> CmdResult<T> {
        let result = self.vault_op(touch, |vault| {
            let result = f(vault).and_then(|out| {
                vault.save()?;
                Ok(out)
            });
            if result.is_err() && vault.is_dirty() {
                let _ = vault.revert();
            }
            result
        });
        // E.g. the phone sends its changes to the PC a few seconds later.
        if result.is_ok()
            && let Some(hooks) = self.hooks()
        {
            hooks.changed();
        }
        result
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

    // For the CLI agent and the PC's sync hub.
    #[cfg_attr(mobile, allow(dead_code))]
    pub(crate) fn mutate_quiet<T>(
        &self,
        f: impl FnOnce(&mut Vault) -> CmdResult<T>,
    ) -> CmdResult<T> {
        self.mutate_op(false, f)
    }
}
