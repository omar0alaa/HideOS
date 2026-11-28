//! One line of the activity log. What an event can say is fixed by its
//! fields: who asked (a browser, a program, an app, a device), the title of
//! the entry or profile, a site's host, a few counts. None of them is filled
//! from a secret: the constructors take a title, never an entry's values, and
//! a site goes through [`host_only`], so no path or query string is kept.

use chrono::{DateTime, Utc};
use hide_core::MergeReport;
use serde::{Deserialize, Serialize};

/// Longest kept text; a title or path longer than this is cut.
const MAX_TEXT: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    /// The extension filled a login (`who` the browser, `what` the entry).
    BrowserFilled,
    /// The extension saved a new login or a changed password.
    BrowserSaved,
    /// The extension filled a login's 2FA code into a page.
    BrowserCodeFilled,
    /// HideOS copied a login's 2FA code after the extension filled it.
    BrowserCodeCopied,
    /// The extension filled a card (`what` the entry, `site` the page).
    BrowserCardFilled,
    /// The extension filled an identity.
    BrowserIdentityFilled,
    /// The user said no to a browser's first fill on a site.
    BrowserDenied,
    /// Nobody answered a browser's first fill on a site.
    BrowserTimedOut,
    /// A browser asked for a login while the vault was locked.
    BrowserLocked,
    /// The extension saved a new passkey (`what` the entry, `site` its site).
    PasskeyCreated,
    /// The extension signed in with a passkey.
    PasskeyUsed,
    /// A program got an entry or profile through the CLI (`who` its path).
    CliRead,
    CliDenied,
    CliTimedOut,
    /// A program signed in with an SSH key through the SSH agent (`who` its
    /// path, `what` the key's title).
    SshSigned,
    SshDenied,
    SshTimedOut,
    /// Android's autofill was handed suggestions, with their passwords.
    AutofillOffered,
    /// The user picked a login in autofill's search.
    AutofillFilled,
    AutofillSaved,
    /// A sync with a paired PC or phone (`who` its name).
    Synced,
    /// An encrypted backup (`count` entries).
    ExportBackup,
    /// A plain-text export (`what` the format, `count` logins).
    ExportPlain,
    Unlocked,
    WrongPassword,
    WrongPin,
    /// Locked after the auto-lock timeout.
    AutoLocked,
    PasswordChanged,
    PinOn,
    PinOff,
    HelloOn,
    HelloOff,
    FingerprintOn,
    FingerprintOff,
    BrowserPaired,
    BrowserRemoved,
    DevicePaired,
    DeviceRemoved,
    /// The log was cleared; the first event of the new one.
    LogCleared,
    /// The sealed file didn't open under the vault's key (changed outside
    /// HideOS, or damaged), so a new log was started.
    LogUnreadable,
    RecoveryOn,
    RecoveryOff,
    KeyFileOn,
    KeyFileOff,
    UsbKeyOn,
    UsbKeyOff,
    /// Locked because the USB key it was opened with was pulled out.
    UsbKeyRemoved,
    /// A file or folder was encrypted (`what` its name, never its contents).
    FileEncrypted,
    /// An encrypted file was opened (`what` the name it came back under).
    FileDecrypted,
}

/// How the vault was unlocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Method {
    Password,
    Pin,
    Hello,
    Fingerprint,
    /// The recovery code, followed by a new master password.
    RecoveryCode,
    UsbKey,
}

/// How a CLI request was allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Approval {
    Once,
    /// Allowed now, and until the vault locks.
    Session,
    /// Allowed by an earlier "until locked" answer.
    Remembered,
}

/// Entries that came in, went out, and were removed here by a sync.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SyncCounts {
    pub(crate) received: u32,
    pub(crate) sent: u32,
    pub(crate) removed: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Event {
    pub(crate) at: DateTime<Utc>,
    pub(crate) kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    who: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    what: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sync: Option<SyncCounts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    method: Option<Method>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    approval: Option<Approval>,
    /// The same thing this many times in a row (e.g. 3 wrong PINs); `at` is
    /// the last one.
    #[serde(default = "one")]
    pub(crate) repeats: u32,
}

fn one() -> u32 {
    1
}

fn text(s: &str) -> Option<String> {
    let s: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .collect();
    (!s.is_empty()).then_some(s)
}

/// `github.com` from `github.com`, `https://user@github.com/login?next=…`
/// or `localhost:3000/x`: the host and port, nothing else.
pub(crate) fn host_only(site: &str) -> Option<String> {
    let s = site.trim();
    let s = s.split_once("://").map_or(s, |(_, rest)| rest);
    let s = s.split(['/', '?', '#', '\\']).next().unwrap_or("");
    let s = s.rsplit_once('@').map_or(s, |(_, host)| host);
    text(&s.to_ascii_lowercase())
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl Event {
    pub(crate) fn new(kind: Kind) -> Self {
        Self {
            at: Utc::now(),
            kind,
            who: None,
            what: None,
            site: None,
            count: None,
            sync: None,
            method: None,
            approval: None,
            repeats: 1,
        }
    }

    pub(crate) fn who(mut self, who: &str) -> Self {
        self.who = text(who);
        self
    }

    /// The title of an entry or profile, or an export's format.
    pub(crate) fn what(mut self, title: &str) -> Self {
        self.what = text(title);
        self
    }

    pub(crate) fn site(mut self, site: &str) -> Self {
        self.site = host_only(site);
        self
    }

    pub(crate) fn count(mut self, n: usize) -> Self {
        self.count = Some(count(n));
        self
    }

    pub(crate) fn unlocked(method: Method) -> Self {
        Self {
            method: Some(method),
            ..Self::new(Kind::Unlocked)
        }
    }

    /// For the CLI agent, which the phone doesn't have.
    #[cfg_attr(mobile, allow(dead_code))]
    pub(crate) fn cli(kind: Kind, program: Option<&str>, what: &str, values: usize) -> Self {
        Self::new(kind)
            .who(program.unwrap_or("An unknown program"))
            .what(what)
            .count(values)
    }

    /// For the SSH agent, which the phone doesn't have either.
    #[cfg_attr(mobile, allow(dead_code))]
    pub(crate) fn ssh(kind: Kind, program: Option<&str>, key_title: &str) -> Self {
        Self::new(kind)
            .who(program.unwrap_or("An unknown program"))
            .what(key_title)
    }

    #[cfg_attr(mobile, allow(dead_code))]
    pub(crate) fn approval(mut self, approval: Option<Approval>) -> Self {
        self.approval = approval;
        self
    }

    /// A sync with `device`; `None` if nothing came in, went out or was
    /// removed (the phone syncs on every unlock).
    pub(crate) fn synced(device: &str, merge: &MergeReport) -> Option<Self> {
        let counts = SyncCounts {
            received: count(merge.received),
            sent: count(merge.sent),
            removed: count(merge.entries_removed),
        };
        (counts != SyncCounts::default()).then(|| Self {
            sync: Some(counts),
            ..Self::new(Kind::Synced).who(device)
        })
    }

    /// What may be kept in plain text while the vault is locked: the time
    /// and the kind.
    pub(crate) fn bare(&self) -> Self {
        Self {
            at: self.at,
            repeats: self.repeats.max(1),
            ..Self::new(self.kind)
        }
    }

    /// Whether `next` repeats this event: everything but the time is the same.
    pub(crate) fn repeated_by(&self, next: &Event) -> bool {
        Self {
            at: next.at,
            repeats: next.repeats,
            ..self.clone()
        } == *next
    }

    /// Whether `needle` (lower-case) is in who, what or site.
    pub(crate) fn mentions(&self, needle: &str) -> bool {
        [&self.who, &self.what, &self.site]
            .into_iter()
            .flatten()
            .any(|s| s.to_lowercase().contains(needle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_keep_only_the_host() {
        for (input, host) in [
            ("github.com", "github.com"),
            (
                "https://github.com/login?next=/settings&token=abc",
                "github.com",
            ),
            ("http://user:pw@Example.COM:8080/a#frag", "example.com:8080"),
            ("localhost:3000/x", "localhost:3000"),
            ("androidapp://com.example.app#pin=ab", "com.example.app"),
        ] {
            assert_eq!(host_only(input).as_deref(), Some(host), "{input}");
        }
        assert_eq!(host_only("   "), None);
    }

    #[test]
    fn text_is_trimmed_and_capped() {
        let e = Event::new(Kind::CliRead).what(&format!("  a\u{7}b{}  ", "c".repeat(500)));
        let what = e.what.unwrap();
        assert!(what.starts_with("ab"));
        assert_eq!(what.chars().count(), MAX_TEXT);
        assert_eq!(Event::new(Kind::CliRead).who("   ").who, None);
    }

    #[test]
    fn bare_keeps_time_and_kind() {
        let e = Event::new(Kind::BrowserLocked)
            .who("Chrome")
            .what("GitHub")
            .site("github.com")
            .count(3);
        let bare = e.bare();
        assert_eq!(bare.at, e.at);
        assert_eq!(bare.kind, Kind::BrowserLocked);
        assert_eq!(
            serde_json::to_value(&bare)
                .unwrap()
                .as_object()
                .unwrap()
                .len(),
            3,
            "at, kind and repeats only: {bare:?}"
        );
    }

    #[test]
    fn syncs_that_moved_nothing_are_left_out() {
        let mut merge = MergeReport::default();
        assert_eq!(Event::synced("Pixel 9", &merge), None);
        merge.sent = 2;
        merge.deleted = 1;
        merge.entries_removed = 1;
        let e = Event::synced("Pixel 9", &merge).unwrap();
        assert_eq!(
            e.sync,
            Some(SyncCounts {
                received: 0,
                sent: 2,
                removed: 1
            })
        );
    }

    #[test]
    fn repeats_ignore_the_time() {
        let a = Event::new(Kind::WrongPin);
        let mut b = Event::new(Kind::WrongPin);
        b.at += chrono::TimeDelta::seconds(30);
        assert!(a.repeated_by(&b));
        assert!(!a.repeated_by(&Event::new(Kind::WrongPassword)));
        assert!(
            !Event::new(Kind::BrowserFilled)
                .who("Chrome")
                .repeated_by(&Event::new(Kind::BrowserFilled).who("Edge"))
        );
    }
}
