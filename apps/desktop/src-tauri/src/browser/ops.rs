//! What the extension may do with the vault, given a page. Every function
//! re-checks that the login belongs to the page; passwords are compared here
//! and only leave in a `fill` reply.

use hide_agent::{
    ErrorCode,
    browser::{BrowserLogin, CheckSaveResult, FillResult, SaveOutcome, SaveStatus},
};
use hide_core::{Entry, EntryKind, SecretString, Uuid, Vault};

use crate::logins::{MAX_PASSWORD_LEN, MAX_USERNAME_LEN, free_title, same_secret, same_username};

use super::{
    BrowserError,
    site::{Match, Site, best_match},
};

/// Parses the page URL from a request.
pub(crate) fn page(url: &str) -> Result<Site, BrowserError> {
    Site::page(url).ok_or_else(|| {
        BrowserError::new(ErrorCode::Invalid, "Only http and https pages have logins.")
    })
}

fn login_match(entry: &Entry, page: &Site) -> Option<Match> {
    match &entry.kind {
        EntryKind::Password { urls, .. } => best_match(urls, page),
        _ => None,
    }
}

/// Logins for this page: exact host matches first, then most recently used.
fn matching<'a>(vault: &'a Vault, page: &Site) -> Vec<(&'a Entry, Match)> {
    let mut found: Vec<(&Entry, Match)> = vault
        .entries()
        .iter()
        .filter_map(|e| Some((e, login_match(e, page)?)))
        .collect();
    found.sort_by(|(a, ma), (b, mb)| {
        ma.cmp(mb)
            .then_with(|| b.last_used.cmp(&a.last_used))
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    found
}

fn username(entry: &Entry) -> &str {
    match &entry.kind {
        EntryKind::Password { username, .. } => username,
        _ => "",
    }
}

pub(crate) fn list(vault: &Vault, page: &Site) -> Vec<BrowserLogin> {
    matching(vault, page)
        .into_iter()
        .map(|(e, _)| BrowserLogin {
            id: e.id,
            title: e.title.clone(),
            username: username(e).to_owned(),
            has_totp: e.totp().is_some(),
        })
        .collect()
}

/// The login `id`, if it exists and belongs to the page.
fn checked<'a>(vault: &'a Vault, page: &Site, id: Uuid) -> Result<&'a Entry, BrowserError> {
    let entry = vault
        .get(id)
        .ok_or_else(|| BrowserError::new(ErrorCode::NotFound, "That login no longer exists."))?;
    login_match(entry, page)
        .ok_or_else(|| BrowserError::new(ErrorCode::Mismatch, "That login isn't for this site."))?;
    Ok(entry)
}

/// Username, password and current 2FA code; records the use.
pub(crate) fn fill(vault: &mut Vault, page: &Site, id: Uuid) -> Result<FillResult, BrowserError> {
    let entry = checked(vault, page, id)?;
    let result = FillResult {
        username: username(entry).to_owned(),
        password: entry.primary_secret().clone(),
        totp: entry
            .totp()
            .and_then(|t| t.now().ok())
            .map(|c| SecretString::new(c.code)),
    };
    vault.mark_used(id)?;
    Ok(result)
}

/// Whether a submitted login is new here, a changed password, or already saved.
pub(crate) fn check_save(
    vault: &Vault,
    page: &Site,
    user: &str,
    password: &SecretString,
) -> CheckSaveResult {
    let same_user: Vec<&Entry> = matching(vault, page)
        .into_iter()
        .map(|(e, _)| e)
        .filter(|e| same_username(username(e), user))
        .collect();
    if let Some(e) = same_user
        .iter()
        .find(|e| same_secret(e.primary_secret(), password))
    {
        return CheckSaveResult {
            status: SaveStatus::Same,
            id: Some(e.id),
        };
    }
    match same_user.first() {
        Some(e) => CheckSaveResult {
            status: SaveStatus::Changed,
            id: Some(e.id),
        },
        None => CheckSaveResult {
            status: SaveStatus::New,
            id: None,
        },
    }
}

fn check_inputs(user: &str, password: &SecretString) -> Result<(), BrowserError> {
    if password.is_empty() {
        return Err(BrowserError::new(
            ErrorCode::Invalid,
            "The password is empty.",
        ));
    }
    if password.len() > MAX_PASSWORD_LEN || user.len() > MAX_USERNAME_LEN {
        return Err(BrowserError::new(
            ErrorCode::Invalid,
            "That login is too long to save.",
        ));
    }
    Ok(())
}

/// Saves a new login for the page, or with `id` updates that login's
/// password (the old one goes to its history).
pub(crate) fn save(
    vault: &mut Vault,
    page: &Site,
    user: &str,
    password: &SecretString,
    id: Option<Uuid>,
    title: Option<&str>,
) -> Result<(Uuid, SaveOutcome), BrowserError> {
    check_inputs(user, password)?;
    if let Some(id) = id {
        checked(vault, page, id)?;
        let password = password.clone();
        vault.update(id, move |e| e.set_primary_secret(password))?;
        return Ok((id, SaveOutcome::Updated));
    }
    let base = title
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| page.display_host());
    let title = free_title(vault, &base, user);
    let mut entry = Entry::password(title, user.trim(), password.clone());
    if let EntryKind::Password { urls, .. } = &mut entry.kind {
        urls.push(page.origin().to_owned());
    }
    let id = vault.add(entry)?;
    Ok((id, SaveOutcome::Created))
}
