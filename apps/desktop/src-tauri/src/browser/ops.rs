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
    site::{Match, Site, best_site},
};

/// Parses the page URL from a request.
pub(crate) fn page(url: &str) -> Result<Site, BrowserError> {
    Site::page(url).ok_or_else(|| {
        BrowserError::new(ErrorCode::Invalid, "Only http and https pages have logins.")
    })
}

/// How a login matches the page, and the site it matched for (its stored
/// URL's host, e.g. `github.com`): what a browser gets approved for.
fn login_match(entry: &Entry, page: &Site) -> Option<(Match, String)> {
    match &entry.kind {
        EntryKind::Password { urls, .. } => {
            best_site(urls, page).map(|(m, site)| (m, site.display_host()))
        }
        _ => None,
    }
}

type Matched<'a> = (&'a Entry, (Match, String));

/// Logins for this page: exact host matches first, then most recently used.
fn matching<'a>(vault: &'a Vault, page: &Site) -> Vec<Matched<'a>> {
    let mut found: Vec<Matched<'a>> = vault
        .entries()
        .iter()
        .filter_map(|e| Some((e, login_match(e, page)?)))
        .collect();
    found.sort_by(|(a, (ma, _)), (b, (mb, _))| {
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

/// Matching logins; `approved` says whether the browser may fill on a site
/// without asking.
pub(crate) fn list(
    vault: &Vault,
    page: &Site,
    approved: impl Fn(&str) -> bool,
) -> Vec<BrowserLogin> {
    matching(vault, page)
        .into_iter()
        .map(|(e, (_, site))| BrowserLogin {
            id: e.id,
            title: e.title.clone(),
            username: username(e).to_owned(),
            has_totp: e.totp().is_some(),
            needs_approval: !approved(&site),
        })
        .collect()
}

/// The login `id`, if it exists and belongs to the page, with its site.
fn checked<'a>(
    vault: &'a Vault,
    page: &Site,
    id: Uuid,
) -> Result<(&'a Entry, String), BrowserError> {
    let entry = vault
        .get(id)
        .ok_or_else(|| BrowserError::new(ErrorCode::NotFound, "That login no longer exists."))?;
    let (_, site) = login_match(entry, page)
        .ok_or_else(|| BrowserError::new(ErrorCode::Mismatch, "That login isn't for this site."))?;
    Ok((entry, site))
}

/// What a `fill` would hand out, for the approval dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FillTarget {
    /// The site the login matched for, e.g. `github.com`.
    pub(crate) site: String,
    pub(crate) title: String,
    pub(crate) username: String,
}

/// Checks a `fill` without doing it.
pub(crate) fn fill_target(
    vault: &Vault,
    page: &Site,
    id: Uuid,
) -> Result<FillTarget, BrowserError> {
    let (entry, site) = checked(vault, page, id)?;
    Ok(FillTarget {
        site,
        title: entry.title.clone(),
        username: username(entry).to_owned(),
    })
}

/// Username, password and current 2FA code; records the use.
pub(crate) fn fill(vault: &mut Vault, page: &Site, id: Uuid) -> Result<FillResult, BrowserError> {
    let (entry, _) = checked(vault, page, id)?;
    let result = FillResult {
        username: username(entry).to_owned(),
        password: entry.primary_secret().clone(),
        totp: entry
            .totp()
            .and_then(|t| t.now().ok())
            .map(|c| SecretString::new(c.code)),
        totp_copied: false,
    };
    vault.mark_used(id)?;
    Ok(result)
}

/// Checks a `totp` without doing it: the login belongs to the page and has
/// a 2FA secret.
pub(crate) fn totp_target(
    vault: &Vault,
    page: &Site,
    id: Uuid,
) -> Result<FillTarget, BrowserError> {
    let (entry, _) = checked(vault, page, id)?;
    if entry.totp().is_none() {
        return Err(BrowserError::new(
            ErrorCode::NotFound,
            "That login has no 2FA code.",
        ));
    }
    fill_target(vault, page, id)
}

/// The login's current 2FA code; records the use.
pub(crate) fn totp(vault: &mut Vault, page: &Site, id: Uuid) -> Result<SecretString, BrowserError> {
    let (entry, _) = checked(vault, page, id)?;
    let code = entry
        .totp()
        .ok_or_else(|| BrowserError::new(ErrorCode::NotFound, "That login has no 2FA code."))?
        .now()
        .map_err(BrowserError::from)?;
    vault.mark_used(id)?;
    Ok(SecretString::new(code.code))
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
