//! Android Autofill: which logins a fill request gets, and saving what the
//! user typed. The Kotlin service only parses the screen and draws the
//! suggestions; every decision is made here, on the process-wide vault
//! session (`shared.rs`) that the app's own commands use. The JNI entry
//! points are in `autofill/android.rs`.
//!
//! Which logins match (the browser extension's rules, `site.rs`):
//!
//! - **Web pages**, only in a known browser ([`BROWSERS`]): the page is the
//!   `webDomain` and `webScheme` the browser reported (no scheme counts as
//!   `http:`, so an `https:` login never fills on it). Exact host, or a
//!   subdomain of a stored registrable domain; no `https:` login on an `http:`
//!   page; ports must agree; lookalike hosts (`github.com.evil.io`, IDN
//!   homographs, which reach us as punycode) never match.
//! - **Apps**: only a login carrying `androidapp://<package>` for exactly that
//!   package. A web domain claimed by a non-browser app is ignored (any app
//!   can claim one), and no domain is ever guessed from a package name.
//! - Never into HideOS itself.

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
/// HideOS itself: never a fill target.
const OWN_PACKAGE: &str = "com.hideos.app";
/// The most logins one suggestion list shows.
const MAX_SUGGESTIONS: usize = 10;
/// The most search results the picker shows.
const MAX_RESULTS: usize = 50;
/// A save the user hasn't confirmed is forgotten after this.
const SAVE_EXPIRES: Duration = Duration::from_secs(10 * 60);

/// Browsers whose `webDomain` is believed. Any other app can put any domain
/// in its view structure, so for them the domain is ignored and only
/// `androidapp://` logins match.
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

/// What a fill or save request came from, as the Kotlin service read it from
/// the `AssistStructure`: the package of the activity being filled (set by
/// Android, not by the app) and what the web view reported, if anything.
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
}

/// Where logins would be filled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Web(Site),
    App { package: String, label: String },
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

/// The package a stored `androidapp://` URL names, if it is one.
fn stored_app(url: &str) -> Option<&str> {
    let url = url.trim();
    let scheme = url.get(..APP_SCHEME.len())?;
    if !scheme.eq_ignore_ascii_case(APP_SCHEME) {
        return None;
    }
    let package = url[APP_SCHEME.len()..].trim_end_matches('/');
    is_package_name(package).then_some(package)
}

pub(crate) fn app_url(package: &str) -> String {
    format!("{APP_SCHEME}{package}")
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
            && BROWSERS.contains(&package)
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
        })
    }

    /// `github.com` or the app's name, for prompts.
    pub(crate) fn label(&self) -> String {
        match self {
            Target::Web(site) => site.display_host(),
            Target::App { label, .. } => label.clone(),
        }
    }

    /// What a login saved for this target stores.
    fn url(&self) -> String {
        match self {
            Target::Web(site) => site.origin().to_owned(),
            Target::App { package, .. } => app_url(package),
        }
    }

    fn matches(&self, entry: &Entry) -> Option<Match> {
        let EntryKind::Password { urls, .. } = &entry.kind else {
            return None;
        };
        match self {
            Target::Web(site) => best_match(urls, site),
            Target::App { package, .. } => urls
                .iter()
                .any(|u| stored_app(u) == Some(package.as_str()))
                .then_some(Match::Exact),
        }
    }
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
}

/// The suggestions for a fill request, with their passwords.
pub(crate) fn fill(vault: &Vault, target: &Target) -> Vec<Login> {
    matching(vault, target)
        .into_iter()
        .take(MAX_SUGGESTIONS)
        .map(|e| Login {
            id: e.id,
            title: e.title.clone(),
            username: username(e).to_owned(),
            password: Some(e.primary_secret().expose().to_owned()),
            matches: None,
        })
        .collect()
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
                || urls.iter().any(|u| u.to_lowercase().contains(&query))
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
        })
        .collect()
}

/// A login the user picked in the search. For an app, `link` adds its
/// `androidapp://` URL so it matches next time. For a web page a login that
/// doesn't match is only filled once the user agreed to add the page's
/// origin to it (`link`): the extension's rule that only matching logins fill.
pub(crate) fn pick(vault: &mut Vault, target: &Target, id: Uuid, link: bool) -> CmdResult<Login> {
    let entry = vault
        .get(id)
        .ok_or_else(|| CommandError::Invalid("That login no longer exists.".into()))?;
    if !matches!(entry.kind, EntryKind::Password { .. }) {
        return Err(CommandError::Invalid("Only logins can be filled.".into()));
    }
    let matched = target.matches(entry).is_some();
    if !matched && !link && matches!(target, Target::Web(_)) {
        return Err(CommandError::Invalid(format!(
            "That login isn't saved for {}.",
            target.label()
        )));
    }
    if !matched && link {
        let url = target.url();
        vault.update(id, move |e| {
            if let EntryKind::Password { urls, .. } = &mut e.kind {
                urls.push(url);
            }
        })?;
    }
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
/// to the login's history).
pub(crate) fn save(
    vault: &mut Vault,
    target: &Target,
    user: &str,
    password: &SecretString,
    title: Option<&str>,
) -> CmdResult<(Uuid, SaveOutcome)> {
    check_inputs(user, password)?;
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
                urls.push(target.url());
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

    fn web(package: &str, domain: &str, scheme: Option<&str>) -> CmdResult<Target> {
        Target::resolve(&Request {
            package: package.into(),
            web_domain: Some(domain.into()),
            web_scheme: scheme.map(Into::into),
            app_label: None,
        })
    }

    fn chrome(domain: &str) -> Target {
        web("com.android.chrome", domain, Some("https")).unwrap()
    }

    fn app(package: &str) -> Target {
        Target::resolve(&Request {
            package: package.into(),
            app_label: Some("Example".into()),
            ..Request::default()
        })
        .unwrap()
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
            Some("com.example.app")
        );
        assert_eq!(
            stored_app(" AndroidApp://com.example.app/ "),
            Some("com.example.app")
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

        assert_eq!(titles(&fill(&v, &chrome("github.com"))), ["GitHub"]);
        // Exact matches first, then the registrable domain's subdomain match.
        assert_eq!(
            titles(&fill(&v, &chrome("gist.github.com"))),
            ["Gist", "GitHub"]
        );
        assert_eq!(titles(&fill(&v, &chrome("www.github.com"))), ["GitHub"]);
        // Lookalikes and siblings never match.
        assert!(fill(&v, &chrome("github.com.evil.io")).is_empty());
        assert!(fill(&v, &chrome("githuh.com")).is_empty());
        assert!(fill(&v, &chrome("xn--gthub-n4a.com")).is_empty());
        assert!(fill(&v, &chrome("gіthub.com")).is_empty()); // Cyrillic і
        assert!(fill(&v, &chrome("b.example.com")).is_empty());
        // No https login on an http page, or on a page without a scheme.
        let http = web("com.android.chrome", "github.com", Some("http")).unwrap();
        assert!(fill(&v, &http).is_empty());
        let unknown = web("com.android.chrome", "github.com", None).unwrap();
        assert!(fill(&v, &unknown).is_empty());
        // An http login does fill on http (and on https).
        let http_legacy = web("com.android.chrome", "legacy.example.com", Some("http")).unwrap();
        assert_eq!(titles(&fill(&v, &http_legacy)), ["Old"]);
        // Ports.
        login(&mut v, "Dev", "omar", "pw5", &["https://dev.test:8443"]);
        assert_eq!(titles(&fill(&v, &chrome("dev.test:8443"))), ["Dev"]);
        assert!(fill(&v, &chrome("dev.test")).is_empty());
        // Passwords come with the suggestions.
        assert_eq!(
            fill(&v, &chrome("github.com"))[0].password.as_deref(),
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

        assert_eq!(titles(&fill(&v, &app("com.bank.app"))), ["Bank"]);
        assert!(fill(&v, &app("com.bank.app.evil")).is_empty());
        assert!(fill(&v, &app("com.bank")).is_empty());
        assert!(fill(&v, &app("com.bank.App")).is_empty());
        // An androidapp:// login never fills a web page.
        assert!(fill(&v, &chrome("com.bank.app")).is_empty());
    }

    #[test]
    fn web_domains_from_non_browsers_are_ignored() {
        let (_d, mut v) = vault();
        login(&mut v, "GitHub", "omar", "pw1", &["https://github.com"]);
        let fake = web("com.evil.app", "github.com", Some("https")).unwrap();
        assert!(matches!(fake, Target::App { ref package, .. } if package == "com.evil.app"));
        assert!(fill(&v, &fake).is_empty());
        // Unless the user linked that very app.
        login(
            &mut v,
            "Linked",
            "omar",
            "pw2",
            &["androidapp://com.evil.app"],
        );
        assert_eq!(titles(&fill(&v, &fake)), ["Linked"]);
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
        assert!(fill(&v, &target).is_empty());
        // Linking adds the androidapp:// URL, so it matches next time.
        pick(&mut v, &target, bank, true).unwrap();
        assert_eq!(titles(&fill(&v, &target)), ["Bank"]);
        let EntryKind::Password { urls, .. } = &v.get(bank).unwrap().kind else {
            unreachable!()
        };
        assert_eq!(urls, &["https://bank.com", "androidapp://com.bank.app"]);
        // Linking again doesn't add it twice.
        pick(&mut v, &target, bank, true).unwrap();
        let EntryKind::Password { urls, .. } = &v.get(bank).unwrap().kind else {
            unreachable!()
        };
        assert_eq!(urls.len(), 2);

        // A web page only gets a non-matching login once its origin is added.
        let page = chrome("webmail.example.org");
        assert!(pick(&mut v, &page, other, false).is_err());
        assert_eq!(
            pick(&mut v, &page, other, true).unwrap().username,
            "me@bank.com"
        );
        assert_eq!(titles(&fill(&v, &page)), ["Mail"]);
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
        let e = v.get(id).unwrap();
        assert_eq!(e.title, "github.com");
        let EntryKind::Password { urls, .. } = &e.kind else {
            unreachable!()
        };
        assert_eq!(urls, &["https://github.com"]);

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
        let e = v.get(id).unwrap();
        assert_eq!(e.title, "Example");
        let EntryKind::Password { urls, .. } = &e.kind else {
            unreachable!()
        };
        assert_eq!(urls, &["androidapp://com.bank.app"]);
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
