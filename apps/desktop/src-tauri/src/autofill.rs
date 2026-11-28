//! Android Autofill: which logins a fill request gets, and saving what the
//! user typed. The Kotlin service only parses the screen and draws the
//! suggestions; every decision is made here, on the process-wide vault
//! session (`shared.rs`) that the app's own commands use. The JNI entry
//! points are in `autofill/android.rs`.
//!
//! Which logins match (the browser extension's rules, `site.rs`):
//!
//! - **Web pages**, only in a known browser ([`BROWSERS`]) that is part of the
//!   system or came from a known store ([`STORES`]): the page is the
//!   `webDomain` and `webScheme` the browser reported (no scheme counts as
//!   `http:`, so an `https:` login never fills on it). Exact host, or a
//!   subdomain of a stored registrable domain; no `https:` login on an `http:`
//!   page; ports must agree; lookalike hosts (`github.com.evil.io`, IDN
//!   homographs, which reach us as punycode) never match.
//! - **Apps**: only a login carrying `androidapp://<package>` for exactly that
//!   package, and signed with the certificate pinned there
//!   (`androidapp://<package>#sha256=<hex>`). A link made before pins existed
//!   takes the app's certificate the first time the app asks. A web domain
//!   claimed by a non-browser app is ignored (any app can claim one), and no
//!   domain is ever guessed from a package name.
//! - Never into HideOS itself.
//!
//! The pin lives in the URL so it syncs with the login. The PC shows it as
//! part of the URL, and `site.rs` ignores `androidapp://` URLs.

#![cfg_attr(not(target_os = "android"), allow(dead_code))]

#[cfg(target_os = "android")]
mod android;

#[cfg(mobile)]
pub(crate) use commands::*;

/// Settings → Security → Autofill.
#[cfg(mobile)]
mod commands {
    use tauri::AppHandle;
    use tauri_plugin_hideos_keystore::{AutofillStatus, KeystoreExt};

    use crate::{
        blocking,
        dto::{CmdResult, CommandError},
    };

    fn failed(e: tauri_plugin_hideos_keystore::Error) -> CommandError {
        CommandError::Failed(format!("Android: {e}"))
    }

    #[tauri::command]
    pub async fn autofill_status(app: AppHandle) -> CmdResult<AutofillStatus> {
        blocking(move || app.keystore().autofill_status().map_err(failed)).await
    }

    /// Opens Android's "use HideOS for autofill?" screen.
    #[tauri::command]
    pub async fn autofill_enable(app: AppHandle) -> CmdResult<()> {
        blocking(move || app.keystore().open_autofill_settings().map_err(failed)).await
    }

    #[tauri::command]
    pub async fn autofill_disable(app: AppHandle) -> CmdResult<()> {
        blocking(move || app.keystore().disable_autofill().map_err(failed)).await
    }
}

use std::{
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant},
};

use hide_core::{Entry, EntryKind, SecretString, Uuid, Vault, crypto};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::{
    dto::{CmdResult, CommandError},
    logins::{MAX_PASSWORD_LEN, MAX_USERNAME_LEN, free_title, same_secret, same_username},
    site::{Match, Site, best_match},
};

/// The vault file in the app's data folder on Android.
pub(crate) const VAULT_FILE: &str = "vault.hide";
/// How a login names an Android app: `androidapp://com.example.app`.
pub(crate) const APP_SCHEME: &str = "androidapp://";
/// What follows the package when the app's certificate is pinned:
/// `androidapp://com.example.app#sha256=<64 hex digits>`.
const PIN_PREFIX: &str = "#sha256=";
/// HideOS itself: never a fill target.
const OWN_PACKAGE: &str = "com.hideos.app";
/// The most logins one suggestion list shows.
const MAX_SUGGESTIONS: usize = 10;
/// The most search results the picker shows.
const MAX_RESULTS: usize = 50;
/// A save the user hasn't confirmed is forgotten after this.
const SAVE_EXPIRES: Duration = Duration::from_secs(10 * 60);

/// Browsers whose `webDomain` is believed, when the package is part of the
/// system or was installed from one of [`STORES`]: with the real browser
/// missing, a sideloaded app could take its package name. Any other app can
/// put any domain in its view structure, so for them the domain is ignored
/// and only `androidapp://` logins match.
pub(crate) const BROWSERS: &[&str] = &[
    "com.android.chrome",
    "com.chrome.beta",
    "com.chrome.dev",
    "com.chrome.canary",
    "org.chromium.chrome",
    "com.google.android.apps.chrome",
    "org.mozilla.firefox",
    "org.mozilla.firefox_beta",
    "org.mozilla.fenix",
    "org.mozilla.focus",
    "org.mozilla.klar",
    "com.brave.browser",
    "com.brave.browser_beta",
    "com.brave.browser_nightly",
    "com.microsoft.emmx",
    "com.microsoft.emmx.beta",
    "com.microsoft.emmx.dev",
    "com.sec.android.app.sbrowser",
    "com.sec.android.app.sbrowser.beta",
    "com.vivaldi.browser",
    "com.vivaldi.browser.snapshot",
    "com.opera.browser",
    "com.opera.browser.beta",
    "com.opera.mini.native",
    "com.opera.gx",
    "com.duckduckgo.mobile.android",
    "com.kiwibrowser.browser",
    "com.ecosia.android",
    "us.spotco.fennec_dos",
    "org.cromite.cromite",
    "app.vanadium.browser",
    "com.yandex.browser",
    "com.mi.globalbrowser",
];

/// App stores (the installer Android records) whose browsers are believed:
/// Google Play, Samsung Galaxy Store, Huawei AppGallery, Xiaomi GetApps,
/// Amazon Appstore and F-Droid.
pub(crate) const STORES: &[&str] = &[
    "com.android.vending",
    "com.sec.android.app.samsungapps",
    "com.huawei.appmarket",
    "com.xiaomi.market",
    "com.amazon.venezia",
    "org.fdroid.fdroid",
];

/// What a fill or save request came from, as the Kotlin service read it from
/// the `AssistStructure`: the package of the activity being filled (set by
/// Android, not by the app) and what the web view reported, if anything.
/// The rest comes from the package manager about that package, not from the
/// app; it's empty when Android doesn't tell.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Request {
    pub(crate) package: String,
    #[serde(default)]
    pub(crate) web_domain: Option<String>,
    #[serde(default)]
    pub(crate) web_scheme: Option<String>,
    /// The app's name from the launcher, for titles and prompts only.
    #[serde(default)]
    pub(crate) app_label: Option<String>,
    /// Part of the system image (or an update to it).
    #[serde(default)]
    pub(crate) system_app: bool,
    /// The package Android records as its installer.
    #[serde(default)]
    pub(crate) installer: Option<String>,
    /// SHA-256 of the certificates it's signed with, in hex.
    #[serde(default)]
    pub(crate) signers: Vec<String>,
    /// SHA-256 of older certificates it proved it rotated away from.
    #[serde(default)]
    pub(crate) past_signers: Vec<String>,
}

/// SHA-256 of an app's signing certificate.
pub(crate) type Digest = [u8; 32];

/// The certificates an app is signed with, as Android verified them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Signers {
    now: Vec<Digest>,
    past: Vec<Digest>,
}

impl Signers {
    fn from_hex(now: &[String], past: &[String]) -> Signers {
        let parse = |list: &[String]| list.iter().filter_map(|h| parse_digest(h)).collect();
        Signers {
            now: parse(now),
            past: parse(past),
        }
    }

    /// What a new link pins: the certificate it's signed with now (the
    /// lowest, should there be several; each one is required to install).
    fn pin(&self) -> Option<Digest> {
        self.now.iter().min().copied()
    }

    /// Whether `pin` signs the app now, or did before a rotation that the
    /// newer certificate's holder proved to Android.
    fn has(&self, pin: &Digest) -> bool {
        self.now.contains(pin) || self.past.contains(pin)
    }
}

/// 64 hex digits; colons between bytes (as `keytool` shows them) are fine.
fn parse_digest(s: &str) -> Option<Digest> {
    let hex: Vec<u8> = s.trim().bytes().filter(|&b| b != b':').collect();
    if hex.len() != 64 || !hex.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(hex.chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Where logins would be filled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Web(Site),
    App {
        package: String,
        label: String,
        signers: Signers,
    },
}

/// How a login stands with an app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AppLink {
    /// Not linked to it (or Android didn't tell us who signed the app).
    None,
    /// Linked, and the app is signed with the pinned certificate.
    Pinned,
    /// Linked before certificates were pinned: matches, and takes the app's
    /// certificate ([`adopt_pins`]).
    Unpinned,
    /// Linked, but the app isn't signed with the pinned certificate: it may
    /// be another app installed under the same package name.
    Changed,
}

fn app_link(urls: &[String], package: &str, signers: &Signers) -> AppLink {
    if signers.now.is_empty() {
        return AppLink::None;
    }
    let (mut unpinned, mut other) = (false, false);
    for (linked, pin) in urls.iter().filter_map(|u| stored_app(u)) {
        match pin {
            _ if linked != package => {}
            Some(pin) if signers.has(&pin) => return AppLink::Pinned,
            Some(_) => other = true,
            None => unpinned = true,
        }
    }
    // A pin for another certificate wins over an unpinned copy of the link.
    match (other, unpinned) {
        (true, _) => AppLink::Changed,
        (false, true) => AppLink::Unpinned,
        (false, false) => AppLink::None,
    }
}

/// `com.example.app`: dot-separated parts of letters, digits and `_`, each
/// starting with a letter, at least two parts.
pub(crate) fn is_package_name(s: &str) -> bool {
    s.len() <= 255
        && s.split('.').count() >= 2
        && s.split('.').all(|part| {
            part.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
}

/// The package a stored `androidapp://` URL names, if it is one, and the
/// certificate pinned on it. A pin that doesn't parse makes it no link.
fn stored_app(url: &str) -> Option<(&str, Option<Digest>)> {
    let url = url.trim();
    let scheme = url.get(..APP_SCHEME.len())?;
    if !scheme.eq_ignore_ascii_case(APP_SCHEME) {
        return None;
    }
    let rest = &url[APP_SCHEME.len()..];
    let (package, pin) = match rest.find('#') {
        Some(at) => {
            let pin = rest[at..]
                .get(..PIN_PREFIX.len())
                .filter(|p| p.eq_ignore_ascii_case(PIN_PREFIX))
                .and_then(|_| parse_digest(&rest[at + PIN_PREFIX.len()..]))?;
            (&rest[..at], Some(pin))
        }
        None => (rest, None),
    };
    let package = package.trim_end_matches('/');
    is_package_name(package).then_some((package, pin))
}

pub(crate) fn app_url(package: &str, pin: &Digest) -> String {
    format!("{APP_SCHEME}{package}{PIN_PREFIX}{}", hex(pin))
}

/// A web domain is believed only from a known browser that is part of the
/// system or came from a known store.
fn trusted_browser(req: &Request, package: &str) -> bool {
    BROWSERS.contains(&package)
        && (req.system_app
            || req
                .installer
                .as_deref()
                .is_some_and(|i| STORES.contains(&i.trim())))
}

fn no_signature() -> CommandError {
    CommandError::Invalid(
        "HideOS can't check who signed this app, so it won't link logins to it.".into(),
    )
}

impl Target {
    pub(crate) fn resolve(req: &Request) -> CmdResult<Target> {
        let package = req.package.trim();
        if !is_package_name(package) {
            return Err(CommandError::Invalid("No app to fill.".into()));
        }
        if package == OWN_PACKAGE {
            return Err(CommandError::Invalid("HideOS doesn't fill itself.".into()));
        }
        let domain = req
            .web_domain
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty());
        if let Some(domain) = domain
            && trusted_browser(req, package)
        {
            // Without a scheme the page might be http: assume it is.
            let scheme = match req.web_scheme.as_deref().map(str::trim) {
                Some(s) if s.eq_ignore_ascii_case("https") => "https",
                Some(s) if s.is_empty() || s.eq_ignore_ascii_case("http") => "http",
                None => "http",
                Some(_) => {
                    return Err(CommandError::Invalid(
                        "Only http and https pages have logins.".into(),
                    ));
                }
            };
            // The domain is a host, maybe with a port; nothing else.
            if domain.contains(['/', '?', '#', '@', '\\']) || domain.contains(char::is_whitespace) {
                return Err(CommandError::Invalid(
                    "That page has no usable address.".into(),
                ));
            }
            let site = Site::page(&format!("{scheme}://{domain}/"))
                .ok_or_else(|| CommandError::Invalid("That page has no usable address.".into()))?;
            return Ok(Target::Web(site));
        }
        let label = req
            .app_label
            .as_deref()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .unwrap_or(package);
        Ok(Target::App {
            package: package.to_owned(),
            label: label.chars().take(80).collect(),
            signers: Signers::from_hex(&req.signers, &req.past_signers),
        })
    }

    /// `github.com` or the app's name, for prompts.
    pub(crate) fn label(&self) -> String {
        match self {
            Target::Web(site) => site.display_host(),
            Target::App { label, .. } => label.clone(),
        }
    }

    /// What a login saved for this target stores. For an app, with its
    /// certificate pinned; without one there's nothing safe to store.
    fn url(&self) -> CmdResult<String> {
        match self {
            Target::Web(site) => Ok(site.origin().to_owned()),
            Target::App {
                package, signers, ..
            } => signers
                .pin()
                .map(|pin| app_url(package, &pin))
                .ok_or_else(no_signature),
        }
    }

    fn link(&self, entry: &Entry) -> AppLink {
        match (self, &entry.kind) {
            (
                Target::App {
                    package, signers, ..
                },
                EntryKind::Password { urls, .. },
            ) => app_link(urls, package, signers),
            _ => AppLink::None,
        }
    }

    fn matches(&self, entry: &Entry) -> Option<Match> {
        let EntryKind::Password { urls, .. } = &entry.kind else {
            return None;
        };
        match self {
            Target::Web(site) => best_match(urls, site),
            Target::App { .. } => match self.link(entry) {
                AppLink::Pinned | AppLink::Unpinned => Some(Match::Exact),
                AppLink::None | AppLink::Changed => None,
            },
        }
    }

    fn signature_changed(&self) -> CommandError {
        CommandError::Invalid(format!(
            "{}'s signature changed, so HideOS won't fill this login there.",
            self.label()
        ))
    }
}

/// Whether some login linked to the app awaits its certificate.
pub(crate) fn needs_pins(vault: &Vault, target: &Target) -> bool {
    vault
        .entries()
        .iter()
        .any(|e| target.link(e) == AppLink::Unpinned)
}

/// Pins the app's current certificate on its links that have none (logins
/// linked before pins existed), so a different app under the same package
/// name is refused from now on.
pub(crate) fn adopt_pins(vault: &mut Vault, target: &Target) -> CmdResult<()> {
    let Target::App {
        package, signers, ..
    } = target
    else {
        return Ok(());
    };
    let Some(pin) = signers.pin() else {
        return Ok(());
    };
    let pinned = app_url(package, &pin);
    let ids: Vec<Uuid> = vault
        .entries()
        .iter()
        .filter(|e| target.link(e) == AppLink::Unpinned)
        .map(|e| e.id)
        .collect();
    for id in ids {
        let pinned = pinned.clone();
        vault.update(id, move |e| {
            if let EntryKind::Password { urls, .. } = &mut e.kind {
                let mut out: Vec<String> = Vec::with_capacity(urls.len());
                for url in urls.drain(..) {
                    let url = match stored_app(&url) {
                        Some((p, None)) if p == package => pinned.clone(),
                        _ => url,
                    };
                    if !out.contains(&url) {
                        out.push(url);
                    }
                }
                *urls = out;
            }
        })?;
    }
    Ok(())
}

fn username(entry: &Entry) -> &str {
    match &entry.kind {
        EntryKind::Password { username, .. } => username,
        _ => "",
    }
}

/// Logins for the target: exact matches first, then most recently used.
fn matching<'a>(vault: &'a Vault, target: &Target) -> Vec<&'a Entry> {
    let mut found: Vec<(&Entry, Match)> = vault
        .entries()
        .iter()
        .filter_map(|e| Some((e, target.matches(e)?)))
        .collect();
    found.sort_by(|(a, ma), (b, mb)| {
        ma.cmp(mb)
            .then_with(|| b.last_used.cmp(&a.last_used))
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    found.into_iter().map(|(e, _)| e).collect()
}

/// A suggestion. The password is only there in fill replies, which Android
/// keeps until the user taps one (or the suggestions go away).
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Login {
    pub(crate) id: Uuid,
    pub(crate) title: String,
    pub(crate) username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) password: Option<String>,
    /// For search results: whether it already matches the target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) matches: Option<bool>,
    /// For search results: linked to the app, but the app's signature changed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) signature_changed: bool,
}

/// What a fill request gets.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Filled {
    pub(crate) label: String,
    /// The suggestions, with their passwords.
    pub(crate) logins: Vec<Login>,
    /// A login linked to the app was left out: the app's signature changed.
    pub(crate) signature_changed: bool,
}

pub(crate) fn fill(vault: &Vault, target: &Target) -> Filled {
    let logins = matching(vault, target)
        .into_iter()
        .take(MAX_SUGGESTIONS)
        .map(|e| Login {
            id: e.id,
            title: e.title.clone(),
            username: username(e).to_owned(),
            password: Some(e.primary_secret().expose().to_owned()),
            matches: None,
            signature_changed: false,
        })
        .collect();
    Filled {
        label: target.label(),
        logins,
        signature_changed: vault
            .entries()
            .iter()
            .any(|e| target.link(e) == AppLink::Changed),
    }
}

/// A URL as search sees it: an app link without its pin, so a query doesn't
/// match hex digits.
fn searchable(url: &str) -> &str {
    match stored_app(url) {
        Some(_) => url.split('#').next().unwrap_or(url),
        None => url,
    }
}

/// Logins whose title, username or URLs contain `query`, matching ones first.
/// No passwords.
pub(crate) fn search(vault: &Vault, target: &Target, query: &str) -> Vec<Login> {
    let query = query.trim().to_lowercase();
    let mut found: Vec<(&Entry, bool)> = vault
        .entries()
        .iter()
        .filter(|e| {
            let EntryKind::Password { username, urls, .. } = &e.kind else {
                return false;
            };
            query.is_empty()
                || e.title.to_lowercase().contains(&query)
                || username.to_lowercase().contains(&query)
                || urls
                    .iter()
                    .any(|u| searchable(u).to_lowercase().contains(&query))
        })
        .map(|e| (e, target.matches(e).is_some()))
        .collect();
    found.sort_by(|(a, ma), (b, mb)| {
        mb.cmp(ma)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    found
        .into_iter()
        .take(MAX_RESULTS)
        .map(|(e, matches)| Login {
            id: e.id,
            title: e.title.clone(),
            username: username(e).to_owned(),
            password: None,
            matches: Some(matches),
            signature_changed: target.link(e) == AppLink::Changed,
        })
        .collect()
}

/// A login the user picked in the search. For an app, `link` adds its
/// `androidapp://` URL, with the app's certificate pinned, so it matches next
/// time; a login whose pin the app no longer has is never filled. For a web
/// page a login that doesn't match is only filled once the user agreed to
/// add the page's origin to it (`link`): the extension's rule that only
/// matching logins fill.
pub(crate) fn pick(vault: &mut Vault, target: &Target, id: Uuid, link: bool) -> CmdResult<Login> {
    let entry = vault
        .get(id)
        .ok_or_else(|| CommandError::Invalid("That login no longer exists.".into()))?;
    if !matches!(entry.kind, EntryKind::Password { .. }) {
        return Err(CommandError::Invalid("Only logins can be filled.".into()));
    }
    if target.link(entry) == AppLink::Changed {
        return Err(target.signature_changed());
    }
    let matched = target.matches(entry).is_some();
    if !matched && !link && matches!(target, Target::Web(_)) {
        return Err(CommandError::Invalid(format!(
            "That login isn't saved for {}.",
            target.label()
        )));
    }
    if !matched && link {
        let url = target.url()?;
        vault.update(id, move |e| {
            if let EntryKind::Password { urls, .. } = &mut e.kind {
                urls.push(url);
            }
        })?;
    }
    adopt_pins(vault, target)?;
    vault.mark_used(id)?;
    let entry = vault
        .get(id)
        .ok_or_else(|| CommandError::Invalid("That login no longer exists.".into()))?;
    Ok(Login {
        id,
        title: entry.title.clone(),
        username: username(entry).to_owned(),
        password: Some(entry.primary_secret().expose().to_owned()),
        matches: Some(true),
        signature_changed: false,
    })
}

// --- Saving -------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum SaveStatus {
    /// No login for this target and username.
    New,
    /// One exists with a different password.
    Changed,
    /// Already saved exactly so.
    Same,
}

/// Compares in here, so the stored password never goes to Kotlin.
pub(crate) fn check_save(
    vault: &Vault,
    target: &Target,
    user: &str,
    password: &SecretString,
) -> (SaveStatus, Option<Uuid>) {
    let same_user: Vec<&Entry> = matching(vault, target)
        .into_iter()
        .filter(|e| same_username(username(e), user))
        .collect();
    if let Some(e) = same_user
        .iter()
        .find(|e| same_secret(e.primary_secret(), password))
    {
        return (SaveStatus::Same, Some(e.id));
    }
    match same_user.first() {
        Some(e) => (SaveStatus::Changed, Some(e.id)),
        None => (SaveStatus::New, None),
    }
}

fn check_inputs(user: &str, password: &SecretString) -> CmdResult<()> {
    if password.is_empty() {
        return Err(CommandError::Invalid("The password is empty.".into()));
    }
    if password.len() > MAX_PASSWORD_LEN || user.len() > MAX_USERNAME_LEN {
        return Err(CommandError::Invalid(
            "That login is too long to save.".into(),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum SaveOutcome {
    Created,
    Updated,
    Unchanged,
}

/// Saves what [`check_save`] says, decided again now: a new login (titled
/// `title` or after the target), or the changed password (the old one goes
/// to the login's history). A login linked to an app whose signature changed
/// is never updated; a new one is made instead.
pub(crate) fn save(
    vault: &mut Vault,
    target: &Target,
    user: &str,
    password: &SecretString,
    title: Option<&str>,
) -> CmdResult<(Uuid, SaveOutcome)> {
    check_inputs(user, password)?;
    let url = target.url()?;
    adopt_pins(vault, target)?;
    match check_save(vault, target, user, password) {
        (SaveStatus::Same, Some(id)) => Ok((id, SaveOutcome::Unchanged)),
        (SaveStatus::Changed, Some(id)) => {
            let password = password.clone();
            vault.update(id, move |e| e.set_primary_secret(password))?;
            Ok((id, SaveOutcome::Updated))
        }
        _ => {
            let base = title
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| target.label());
            let title = free_title(vault, &base, user);
            let mut entry = Entry::password(title, user.trim(), password.clone());
            if let EntryKind::Password { urls, .. } = &mut entry.kind {
                urls.push(url);
            }
            let id = vault.add(entry)?;
            Ok((id, SaveOutcome::Created))
        }
    }
}

/// A save Android handed over, waiting for the user (and maybe an unlock).
/// Only a random token goes into the intent, never the password.
struct PendingSave {
    token: String,
    target: Target,
    username: String,
    password: SecretString,
    at: Instant,
}

/// One pending save per process; a new one replaces it.
#[derive(Default)]
pub(crate) struct PendingSaves {
    slot: Mutex<Option<PendingSave>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SaveInfo {
    pub(crate) status: SaveStatus,
    /// The login that would be updated (or already has it).
    pub(crate) title: Option<String>,
    pub(crate) username: String,
    pub(crate) target: String,
    /// What a new login would be called.
    pub(crate) suggested_title: String,
}

impl PendingSaves {
    fn slot(&self) -> MutexGuard<'_, Option<PendingSave>> {
        self.slot.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub(crate) fn stage(
        &self,
        target: Target,
        username: &str,
        password: SecretString,
    ) -> CmdResult<String> {
        check_inputs(username, &password)?;
        // Refused now, not after the user confirmed.
        target.url()?;
        let token: [u8; 16] = crypto::random_array()?;
        let token: String = token.iter().map(|b| format!("{b:02x}")).collect();
        *self.slot() = Some(PendingSave {
            token: token.clone(),
            target,
            username: username.trim().to_owned(),
            password,
            at: Instant::now(),
        });
        Ok(token)
    }

    fn with<T>(&self, token: &str, f: impl FnOnce(&PendingSave) -> CmdResult<T>) -> CmdResult<T> {
        let mut slot = self.slot();
        if slot.as_ref().is_some_and(|p| p.at.elapsed() > SAVE_EXPIRES) {
            *slot = None;
        }
        match slot.as_ref() {
            Some(p) if bool::from(p.token.as_bytes().ct_eq(token.as_bytes())) => f(p),
            _ => Err(CommandError::Invalid(
                "That save has expired. Sign in again to save it.".into(),
            )),
        }
    }

    /// What saving would do, for the confirmation.
    pub(crate) fn info(&self, vault: &Vault, token: &str) -> CmdResult<SaveInfo> {
        self.with(token, |p| {
            let (status, id) = check_save(vault, &p.target, &p.username, &p.password);
            let label = p.target.label();
            Ok(SaveInfo {
                status,
                title: id.and_then(|id| vault.get(id)).map(|e| e.title.clone()),
                username: p.username.clone(),
                suggested_title: free_title(vault, &label, &p.username),
                target: label,
            })
        })
    }

    /// Saves it and forgets it.
    pub(crate) fn commit(
        &self,
        vault: &mut Vault,
        token: &str,
        title: Option<&str>,
    ) -> CmdResult<(Uuid, SaveOutcome)> {
        let saved = self.with(token, |p| {
            save(vault, &p.target, &p.username, &p.password, title)
        })?;
        self.discard(token);
        Ok(saved)
    }

    pub(crate) fn discard(&self, token: &str) {
        let mut slot = self.slot();
        if slot.as_ref().is_some_and(|p| p.token == token) {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use hide_core::KdfParams;

    use super::*;

    fn vault() -> (tempfile::TempDir, Vault) {
        let dir = tempfile::tempdir().unwrap();
        let vault = Vault::create(
            dir.path().join("v.hide"),
            "correct horse battery",
            KdfParams::new(1024, 1, 1).unwrap(),
        )
        .unwrap();
        (dir, vault)
    }

    fn login(vault: &mut Vault, title: &str, user: &str, password: &str, urls: &[&str]) -> Uuid {
        let mut e = Entry::password(title, user, SecretString::new(password.to_owned()));
        if let EntryKind::Password { urls: u, .. } = &mut e.kind {
            u.extend(urls.iter().map(|s| (*s).to_owned()));
        }
        vault.add(e).unwrap()
    }

    /// A certificate digest, in hex as Kotlin sends it.
    fn cert(b: u8) -> String {
        hex(&[b; 32])
    }

    fn pinned(package: &str, b: u8) -> String {
        app_url(package, &[b; 32])
    }

    /// A page in a browser that came with the system.
    fn web(package: &str, domain: &str, scheme: Option<&str>) -> CmdResult<Target> {
        Target::resolve(&Request {
            package: package.into(),
            web_domain: Some(domain.into()),
            web_scheme: scheme.map(Into::into),
            system_app: true,
            ..Request::default()
        })
    }

    fn chrome(domain: &str) -> Target {
        web("com.android.chrome", domain, Some("https")).unwrap()
    }

    /// An app signed with `now`, rotated away from `past`.
    fn signed(package: &str, now: &[u8], past: &[u8]) -> Target {
        Target::resolve(&Request {
            package: package.into(),
            app_label: Some("Example".into()),
            signers: now.iter().map(|&b| cert(b)).collect(),
            past_signers: past.iter().map(|&b| cert(b)).collect(),
            ..Request::default()
        })
        .unwrap()
    }

    /// An app signed with certificate 1.
    fn app(package: &str) -> Target {
        signed(package, &[1], &[])
    }

    fn urls(v: &Vault, id: Uuid) -> Vec<String> {
        let EntryKind::Password { urls, .. } = &v.get(id).unwrap().kind else {
            unreachable!()
        };
        urls.clone()
    }

    fn titles(logins: &[Login]) -> Vec<&str> {
        logins.iter().map(|l| l.title.as_str()).collect()
    }

    #[test]
    fn package_names() {
        assert!(is_package_name("com.example.app"));
        assert!(is_package_name("org.mozilla.firefox_beta"));
        assert!(!is_package_name("example"));
        assert!(!is_package_name("com..example"));
        assert!(!is_package_name("com.1example"));
        assert!(!is_package_name("com.example/evil"));
        assert!(!is_package_name(""));
        assert_eq!(
            stored_app("androidapp://com.example.app"),
            Some(("com.example.app", None))
        );
        assert_eq!(
            stored_app(" AndroidApp://com.example.app/ "),
            Some(("com.example.app", None))
        );
        assert_eq!(stored_app("https://com.example.app"), None);
        assert_eq!(stored_app("com.example.app"), None);
        assert_eq!(stored_app("androidapp://not a package"), None);
    }

    #[test]
    fn web_pages_follow_the_browser_rules() {
        let (_d, mut v) = vault();
        login(
            &mut v,
            "GitHub",
            "omar",
            "pw1",
            &["https://github.com/login"],
        );
        login(&mut v, "Gist", "omar", "pw2", &["https://gist.github.com"]);
        login(&mut v, "Old", "omar", "pw3", &["http://legacy.example.com"]);
        login(&mut v, "A", "omar", "pw4", &["https://a.example.com"]);

        assert_eq!(titles(&fill(&v, &chrome("github.com")).logins), ["GitHub"]);
        // A login saved for one host isn't offered on another host of the
        // same site (site.rs): GitHub's is for github.com only.
        assert_eq!(
            titles(&fill(&v, &chrome("gist.github.com")).logins),
            ["Gist"]
        );
        assert_eq!(
            titles(&fill(&v, &chrome("www.github.com")).logins),
            ["GitHub"]
        );
        // Lookalikes and siblings never match.
        assert!(fill(&v, &chrome("github.com.evil.io")).logins.is_empty());
        assert!(fill(&v, &chrome("githuh.com")).logins.is_empty());
        assert!(fill(&v, &chrome("xn--gthub-n4a.com")).logins.is_empty());
        assert!(fill(&v, &chrome("gіthub.com")).logins.is_empty()); // Cyrillic і
        assert!(fill(&v, &chrome("b.example.com")).logins.is_empty());
        // No https login on an http page, or on a page without a scheme.
        let http = web("com.android.chrome", "github.com", Some("http")).unwrap();
        assert!(fill(&v, &http).logins.is_empty());
        let unknown = web("com.android.chrome", "github.com", None).unwrap();
        assert!(fill(&v, &unknown).logins.is_empty());
        // An http login does fill on http (and on https).
        let http_legacy = web("com.android.chrome", "legacy.example.com", Some("http")).unwrap();
        assert_eq!(titles(&fill(&v, &http_legacy).logins), ["Old"]);
        // Ports.
        login(&mut v, "Dev", "omar", "pw5", &["https://dev.test:8443"]);
        assert_eq!(titles(&fill(&v, &chrome("dev.test:8443")).logins), ["Dev"]);
        assert!(fill(&v, &chrome("dev.test")).logins.is_empty());
        // Passwords come with the suggestions.
        assert_eq!(
            fill(&v, &chrome("github.com")).logins[0]
                .password
                .as_deref(),
            Some("pw1")
        );
    }

    #[test]
    fn odd_web_requests() {
        assert!(web("com.android.chrome", "github.com", Some("ftp")).is_err());
        assert!(web("com.android.chrome", "github.com/evil", Some("https")).is_err());
        assert!(web("com.android.chrome", "user@github.com", Some("https")).is_err());
        assert!(web("com.hideos.app", "github.com", Some("https")).is_err());
        assert!(web("not a package", "github.com", Some("https")).is_err());
    }

    #[test]
    fn apps_match_only_their_androidapp_url() {
        let (_d, mut v) = vault();
        login(
            &mut v,
            "Bank",
            "omar",
            "pw1",
            &["androidapp://com.bank.app"],
        );
        login(&mut v, "Bank web", "omar", "pw2", &["https://bank.com"]);
        // Never a domain guessed from a package name.
        login(
            &mut v,
            "Guess",
            "omar",
            "pw3",
            &["https://app.bank.com", "bank.com"],
        );

        assert_eq!(titles(&fill(&v, &app("com.bank.app")).logins), ["Bank"]);
        assert!(fill(&v, &app("com.bank.app.evil")).logins.is_empty());
        assert!(fill(&v, &app("com.bank")).logins.is_empty());
        assert!(fill(&v, &app("com.bank.App")).logins.is_empty());
        // An androidapp:// login never fills a web page.
        assert!(fill(&v, &chrome("com.bank.app")).logins.is_empty());
    }

    #[test]
    fn web_domains_from_non_browsers_are_ignored() {
        let (_d, mut v) = vault();
        login(&mut v, "GitHub", "omar", "pw1", &["https://github.com"]);
        let fake = Target::resolve(&Request {
            package: "com.evil.app".into(),
            web_domain: Some("github.com".into()),
            web_scheme: Some("https".into()),
            signers: vec![cert(1)],
            ..Request::default()
        })
        .unwrap();
        assert!(matches!(fake, Target::App { ref package, .. } if package == "com.evil.app"));
        assert!(fill(&v, &fake).logins.is_empty());
        // Unless the user linked that very app.
        login(
            &mut v,
            "Linked",
            "omar",
            "pw2",
            &["androidapp://com.evil.app"],
        );
        assert_eq!(titles(&fill(&v, &fake).logins), ["Linked"]);
    }

    #[test]
    fn browsers_need_the_system_or_a_store() {
        let page = |package: &str, system_app: bool, installer: Option<&str>| {
            Target::resolve(&Request {
                package: package.into(),
                web_domain: Some("github.com".into()),
                web_scheme: Some("https".into()),
                system_app,
                installer: installer.map(Into::into),
                ..Request::default()
            })
            .unwrap()
        };
        let is_web = |t: &Target| matches!(t, Target::Web(_));
        assert!(is_web(&page("com.android.chrome", true, None)));
        assert!(is_web(&page(
            "org.mozilla.firefox",
            false,
            Some("com.android.vending")
        )));
        for store in STORES {
            assert!(is_web(&page("com.brave.browser", false, Some(store))));
        }
        // Sideloaded, or Android didn't say: the domain is ignored.
        assert!(!is_web(&page("com.android.chrome", false, None)));
        assert!(!is_web(&page(
            "com.android.chrome",
            false,
            Some("com.google.android.packageinstaller")
        )));
        assert!(!is_web(&page("com.android.chrome", false, Some(""))));
        // A store doesn't make an unknown app a browser.
        assert!(!is_web(&page(
            "com.evil.app",
            true,
            Some("com.android.vending")
        )));

        let (_d, mut v) = vault();
        login(&mut v, "GitHub", "omar", "pw1", &["https://github.com"]);
        let fake = page("com.android.chrome", false, None);
        assert!(fill(&v, &fake).logins.is_empty());
        assert_eq!(fake.label(), "com.android.chrome");
    }

    #[test]
    fn pins_in_app_urls() {
        let hex = cert(0xab);
        let upper = hex.to_uppercase();
        let colons: String = hex
            .as_bytes()
            .chunks(2)
            .map(|p| std::str::from_utf8(p).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        let pin = Some([0xab; 32]);
        for url in [
            format!("androidapp://com.bank.app#sha256={hex}"),
            format!("androidapp://com.bank.app/#SHA256={upper}"),
            format!(" androidapp://com.bank.app#sha256={colons} "),
        ] {
            assert_eq!(stored_app(&url), Some(("com.bank.app", pin)), "{url}");
        }
        assert_eq!(
            pinned("com.bank.app", 0xab),
            format!("androidapp://com.bank.app#sha256={hex}")
        );
        // A pin that doesn't parse makes it no link at all.
        for url in [
            format!("androidapp://com.bank.app#sha1={hex}"),
            format!("androidapp://com.bank.app#sha256={}", &hex[2..]),
            format!("androidapp://com.bank.app#sha256={hex}00"),
            format!("androidapp://com.bank.app#sha256=zz{}", &hex[2..]),
            "androidapp://com.bank.app#".to_owned(),
            "androidapp://com.bank.app#sha256=".to_owned(),
        ] {
            assert_eq!(stored_app(&url), None, "{url}");
        }
        // Signers: several now, the lowest is pinned; past ones still count.
        let s = Signers::from_hex(&[cert(3), cert(2), "junk".into()], &[cert(1)]);
        assert_eq!(s.pin(), Some([2; 32]));
        assert!(s.has(&[3; 32]) && s.has(&[2; 32]) && s.has(&[1; 32]));
        assert!(!s.has(&[4; 32]));
        assert_eq!(Signers::default().pin(), None);
    }

    #[test]
    fn pinned_links_need_the_same_certificate() {
        let (_d, mut v) = vault();
        let bank = login(
            &mut v,
            "Bank",
            "omar",
            "pw1",
            &[pinned("com.bank.app", 1).as_str()],
        );
        let mail = login(&mut v, "Mail", "omar", "pw2", &["https://mail.example"]);

        let filled = fill(&v, &app("com.bank.app"));
        assert_eq!(titles(&filled.logins), ["Bank"]);
        assert!(!filled.signature_changed);
        assert_eq!(filled.label, "Example");
        // Rotated to a new key, with the old one in its proven history.
        assert_eq!(
            titles(&fill(&v, &signed("com.bank.app", &[2], &[1])).logins),
            ["Bank"]
        );
        assert_eq!(
            titles(&fill(&v, &signed("com.bank.app", &[2, 1], &[])).logins),
            ["Bank"]
        );

        // Another app under the same name.
        let other = signed("com.bank.app", &[9], &[]);
        let filled = fill(&v, &other);
        assert!(filled.logins.is_empty());
        assert!(filled.signature_changed);
        let found = search(&v, &other, "bank");
        assert_eq!(titles(&found), ["Bank"]);
        assert_eq!(found[0].matches, Some(false));
        assert!(found[0].signature_changed);
        assert!(!search(&v, &app("com.bank.app"), "bank")[0].signature_changed);
        // Not even when the user picks it, linked or not.
        for link in [false, true] {
            let err = pick(&mut v, &other, bank, link).unwrap_err();
            assert!(
                matches!(err, CommandError::Invalid(ref m) if m.contains("signature changed")),
                "{err:?}"
            );
        }
        assert_eq!(urls(&v, bank), [pinned("com.bank.app", 1)]);
        // Saving there makes a new login instead of updating the old one.
        let pw = SecretString::new("new".to_owned());
        assert_eq!(check_save(&v, &other, "omar", &pw), (SaveStatus::New, None));
        let (id, outcome) = save(&mut v, &other, "omar", &pw, None).unwrap();
        assert_eq!(outcome, SaveOutcome::Created);
        assert_ne!(id, bank);
        assert_eq!(v.get(bank).unwrap().primary_secret().expose(), "pw1");
        assert_eq!(urls(&v, id), [pinned("com.bank.app", 9)]);
        // Other logins still link to it once, then match.
        pick(&mut v, &other, mail, true).unwrap();
        assert_eq!(
            urls(&v, mail),
            ["https://mail.example".to_owned(), pinned("com.bank.app", 9)]
        );
        // A search doesn't match the pin's hex digits.
        assert!(search(&v, &other, &cert(1)[..8]).is_empty());
    }

    #[test]
    fn apps_android_wont_describe_get_nothing() {
        let (_d, mut v) = vault();
        let bank = login(
            &mut v,
            "Bank",
            "omar",
            "pw1",
            &[pinned("com.bank.app", 1).as_str()],
        );
        login(&mut v, "Old", "omar", "pw2", &["androidapp://com.bank.app"]);
        let unknown = signed("com.bank.app", &[], &[]);
        let filled = fill(&v, &unknown);
        assert!(filled.logins.is_empty());
        assert!(!filled.signature_changed);
        assert!(!needs_pins(&v, &unknown));
        // Just this once still works; linking can't.
        assert!(pick(&mut v, &unknown, bank, false).is_ok());
        assert!(pick(&mut v, &unknown, bank, true).is_err());
        let pw = SecretString::new("x".to_owned());
        assert!(save(&mut v, &unknown, "omar", &pw, None).is_err());
        let saves = PendingSaves::default();
        assert!(saves.stage(unknown, "omar", pw).is_err());
    }

    #[test]
    fn old_links_take_the_first_certificate_seen() {
        let (_d, mut v) = vault();
        let old = login(
            &mut v,
            "Old",
            "omar",
            "pw1",
            &[
                "https://bank.com",
                "androidapp://com.bank.app",
                "AndroidApp://com.bank.app/",
                "androidapp://com.other.app",
            ],
        );
        // Pinned to something else, with an unpinned copy: still refused.
        let mixed = login(
            &mut v,
            "Mixed",
            "omar",
            "pw2",
            &[
                pinned("com.bank.app", 7).as_str(),
                "androidapp://com.bank.app",
            ],
        );
        let bank = app("com.bank.app");
        assert!(needs_pins(&v, &bank));
        assert!(!needs_pins(&v, &chrome("bank.com")));
        let filled = fill(&v, &bank);
        assert_eq!(titles(&filled.logins), ["Old"]);
        assert!(filled.signature_changed);

        adopt_pins(&mut v, &bank).unwrap();
        assert!(!needs_pins(&v, &bank));
        assert_eq!(
            urls(&v, old),
            [
                "https://bank.com".to_owned(),
                pinned("com.bank.app", 1),
                "androidapp://com.other.app".to_owned(),
            ]
        );
        assert_eq!(
            urls(&v, mixed),
            [
                pinned("com.bank.app", 7),
                "androidapp://com.bank.app".to_owned()
            ]
        );
        assert_eq!(titles(&fill(&v, &bank).logins), ["Old"]);
        // From now on another certificate is refused.
        let filled = fill(&v, &signed("com.bank.app", &[2], &[]));
        assert!(filled.logins.is_empty());
        assert!(filled.signature_changed);
        // Picking and saving pin as well.
        let picked = login(&mut v, "P", "omar", "pw3", &["androidapp://com.pick.app"]);
        pick(&mut v, &app("com.pick.app"), picked, false).unwrap();
        assert_eq!(urls(&v, picked), [pinned("com.pick.app", 1)]);
        let saved = login(&mut v, "S", "omar", "pw4", &["androidapp://com.save.app"]);
        let pw = SecretString::new("pw5".to_owned());
        assert_eq!(
            save(&mut v, &app("com.save.app"), "omar", &pw, None).unwrap(),
            (saved, SaveOutcome::Updated)
        );
        assert_eq!(urls(&v, saved), [pinned("com.save.app", 1)]);
    }

    #[test]
    fn search_and_pick() {
        let (_d, mut v) = vault();
        let bank = login(&mut v, "Bank", "omar", "pw1", &["https://bank.com"]);
        let other = login(
            &mut v,
            "Mail",
            "me@bank.com",
            "pw2",
            &["https://mail.example"],
        );
        let target = app("com.bank.app");

        let found = search(&v, &target, "bank");
        assert_eq!(titles(&found), ["Bank", "Mail"]);
        assert!(found.iter().all(|l| l.password.is_none()));
        assert_eq!(search(&v, &target, "").len(), 2);

        // Picking without linking fills once.
        let picked = pick(&mut v, &target, bank, false).unwrap();
        assert_eq!(picked.password.as_deref(), Some("pw1"));
        assert!(fill(&v, &target).logins.is_empty());
        // Linking adds the androidapp:// URL, so it matches next time.
        pick(&mut v, &target, bank, true).unwrap();
        assert_eq!(titles(&fill(&v, &target).logins), ["Bank"]);
        assert_eq!(
            urls(&v, bank),
            ["https://bank.com".to_owned(), pinned("com.bank.app", 1)]
        );
        // Linking again doesn't add it twice.
        pick(&mut v, &target, bank, true).unwrap();
        assert_eq!(urls(&v, bank).len(), 2);

        // A web page only gets a non-matching login once its origin is added.
        let page = chrome("webmail.example.org");
        assert!(pick(&mut v, &page, other, false).is_err());
        assert_eq!(
            pick(&mut v, &page, other, true).unwrap().username,
            "me@bank.com"
        );
        assert_eq!(titles(&fill(&v, &page).logins), ["Mail"]);
        assert!(pick(&mut v, &page, Uuid::new_v4(), true).is_err());
    }

    #[test]
    fn save_new_changed_and_same() {
        let (_d, mut v) = vault();
        let target = chrome("github.com");
        let pw = |s: &str| SecretString::new(s.to_owned());

        assert_eq!(
            check_save(&v, &target, "omar", &pw("one")),
            (SaveStatus::New, None)
        );
        let (id, outcome) = save(&mut v, &target, "omar", &pw("one"), None).unwrap();
        assert_eq!(outcome, SaveOutcome::Created);
        assert_eq!(v.get(id).unwrap().title, "github.com");
        assert_eq!(urls(&v, id), ["https://github.com"]);

        assert_eq!(
            check_save(&v, &target, " Omar ", &pw("one")),
            (SaveStatus::Same, Some(id))
        );
        assert_eq!(
            check_save(&v, &target, "omar", &pw("two")),
            (SaveStatus::Changed, Some(id))
        );
        assert_eq!(
            save(&mut v, &target, "omar", &pw("two"), None).unwrap(),
            (id, SaveOutcome::Updated)
        );
        assert_eq!(v.get(id).unwrap().primary_secret().expose(), "two");
        // Another user on the same site is a new login with a distinct title.
        let (id2, _) = save(&mut v, &target, "work", &pw("three"), None).unwrap();
        assert_eq!(v.get(id2).unwrap().title, "github.com (work)");
        assert!(save(&mut v, &target, "x", &pw(""), None).is_err());

        // Apps save under their androidapp:// URL and name.
        let target = app("com.bank.app");
        let (id, _) = save(&mut v, &target, "omar", &pw("pin"), None).unwrap();
        assert_eq!(v.get(id).unwrap().title, "Example");
        assert_eq!(urls(&v, id), [pinned("com.bank.app", 1)]);
    }

    #[test]
    fn pending_saves() {
        let (_d, mut v) = vault();
        let saves = PendingSaves::default();
        let target = chrome("github.com");
        let token = saves
            .stage(target.clone(), "omar", SecretString::new("one"))
            .unwrap();
        assert!(saves.info(&v, "wrong").is_err());
        let info = saves.info(&v, &token).unwrap();
        assert_eq!(info.status, SaveStatus::New);
        assert_eq!(info.target, "github.com");
        assert_eq!(info.suggested_title, "github.com");
        let (id, outcome) = saves.commit(&mut v, &token, Some("My GitHub")).unwrap();
        assert_eq!(outcome, SaveOutcome::Created);
        assert_eq!(v.get(id).unwrap().title, "My GitHub");
        // Used up.
        assert!(saves.info(&v, &token).is_err());

        let token = saves
            .stage(target.clone(), "omar", SecretString::new("two"))
            .unwrap();
        let info = saves.info(&v, &token).unwrap();
        assert_eq!(info.status, SaveStatus::Changed);
        assert_eq!(info.title.as_deref(), Some("My GitHub"));
        saves.discard(&token);
        assert!(saves.commit(&mut v, &token, None).is_err());
        assert!(
            saves
                .stage(target, "omar", SecretString::new(String::new()))
                .is_err()
        );
    }
}
