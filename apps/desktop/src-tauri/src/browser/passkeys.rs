//! Passkeys for the extension: which ones a page may use, making one, and
//! signing in with one. The page's origin comes from the extension, which
//! takes it from the browser, never from the page; everything else is the
//! page's own request and is checked here. Private keys never leave: only the
//! finished registration or assertion goes back. The byte structures are
//! `hide_core::passkey`'s.

use hide_agent::{
    ErrorCode,
    browser::{BrowserPasskey, PasskeyCreateResult, PasskeyGetResult},
};
use hide_core::{
    Entry, EntryKind, SecretString, Uuid, Vault,
    passkey::{self, Page},
};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::logins::free_title;

use super::BrowserError;

/// Longest challenge accepted, in bytes. Sites send 16 to 64.
pub(crate) const MAX_CHALLENGE: usize = 1024;
/// WebAuthn caps the user handle at 64 bytes.
pub(crate) const MAX_USER_ID: usize = 64;
/// Longest credential id in `excludeCredentials` / `allowCredentials`.
pub(crate) const MAX_CREDENTIAL_ID: usize = 1023;
/// Most ids in one of those lists.
pub(crate) const MAX_CREDENTIALS: usize = 256;
/// Names (site, user, display name) are cut to this many characters.
pub(crate) const MAX_NAME: usize = 256;
/// The longest DNS name.
const MAX_RP_ID: usize = 253;
/// The custom field that shows where a passkey was made.
pub(crate) const URL_FIELD: &str = "URL";

fn invalid(message: impl Into<String>) -> BrowserError {
    BrowserError::new(ErrorCode::Invalid, message)
}

/// The page asking, as the browser reported it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
    /// `https://login.example.com`, or with a port.
    pub(crate) origin: String,
    /// `login.example.com`: lower-case, no trailing dot.
    pub(crate) host: String,
}

/// Checks the page's origin: https on a domain name, or http on `localhost`
/// (browsers only offer WebAuthn to such pages). Frames from another origin
/// are left to the browser.
pub(crate) fn origin(origin: &str, cross_origin: bool) -> Result<Origin, BrowserError> {
    if cross_origin {
        return Err(invalid(
            "HideOS doesn't use passkeys in frames from another site.",
        ));
    }
    let url = Url::parse(origin.trim()).map_err(|_| invalid("That isn't a page's origin."))?;
    let host = match url.host() {
        Some(Host::Domain(d)) => d.trim_end_matches('.').to_ascii_lowercase(),
        // Browsers don't allow an IP address as a passkey's site.
        _ => return Err(invalid("Passkeys need a page with a domain name.")),
    };
    let secure = match url.scheme() {
        "https" => true,
        "http" => host == "localhost",
        _ => false,
    };
    if !secure || host.is_empty() {
        return Err(invalid("Passkeys only work on https pages."));
    }
    Ok(Origin {
        origin: url.origin().ascii_serialization(),
        host,
    })
}

/// Whether `name` is on the public suffix list (`com`, `co.uk`, `github.io`).
pub(crate) fn is_public_suffix(name: &str) -> bool {
    psl::suffix_str(name) == Some(name)
}

/// The site a request is for: `rp_id` if the page may use it, else the
/// page's own host.
pub(crate) fn rp_id(page: &Origin, requested: Option<&str>) -> Result<String, BrowserError> {
    let Some(rp_id) = requested.map(str::trim).filter(|r| !r.is_empty()) else {
        return Ok(page.host.clone());
    };
    if rp_id.len() > MAX_RP_ID {
        return Err(invalid("That site name is too long."));
    }
    let rp_id = rp_id.to_ascii_lowercase();
    if !passkey::rp_id_allowed(&page.host, &rp_id, is_public_suffix) {
        return Err(BrowserError::new(
            ErrorCode::Mismatch,
            format!("This page can't use passkeys for {rp_id}."),
        ));
    }
    Ok(rp_id)
}

fn decode(what: &str, text: &str, max: usize) -> Result<Vec<u8>, BrowserError> {
    match passkey::b64url_decode(text) {
        Some(bytes) if !bytes.is_empty() && bytes.len() <= max => Ok(bytes),
        Some(bytes) if bytes.len() > max => Err(invalid(format!("The {what} is too long."))),
        _ => Err(invalid(format!("The {what} isn't valid."))),
    }
}

/// The ids of an `excludeCredentials` or `allowCredentials` list.
pub(crate) fn credential_ids(list: &[String]) -> Result<Vec<Vec<u8>>, BrowserError> {
    if list.len() > MAX_CREDENTIALS {
        return Err(invalid("The page listed too many passkeys."));
    }
    list.iter()
        .map(|id| decode("passkey id", id, MAX_CREDENTIAL_ID))
        .collect()
}

fn name(text: &str) -> String {
    text.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect()
}

/// A passkey in the vault, its ids decoded.
struct Stored<'a> {
    entry: &'a Entry,
    user_name: &'a str,
    user_display_name: &'a str,
    user_handle: &'a str,
    credential_id: Vec<u8>,
    private_key: &'a SecretString,
}

fn stored<'a>(entry: &'a Entry, site: &str) -> Option<Stored<'a>> {
    match &entry.kind {
        EntryKind::Passkey {
            rp_id,
            user_name,
            user_display_name,
            user_handle,
            credential_id,
            private_key,
            ..
        } if rp_id.eq_ignore_ascii_case(site) => Some(Stored {
            entry,
            user_name,
            user_display_name,
            user_handle,
            credential_id: passkey::b64url_decode(credential_id)?,
            private_key,
        }),
        _ => None,
    }
}

/// The vault's passkeys for `site`, most recently used first.
fn for_site<'a>(vault: &'a Vault, site: &str) -> Vec<Stored<'a>> {
    let mut found: Vec<Stored<'a>> = vault
        .entries()
        .iter()
        .filter_map(|e| stored(e, site))
        .collect();
    found.sort_by(|a, b| {
        b.entry
            .last_used
            .cmp(&a.entry.last_used)
            .then_with(|| a.user_name.to_lowercase().cmp(&b.user_name.to_lowercase()))
    });
    found
}

/// Whether `allow` (the page's `allowCredentials`) lets this passkey in;
/// an empty list lets any in.
fn allowed(allow: &[Vec<u8>], credential_id: &[u8]) -> bool {
    allow.is_empty() || allow.iter().any(|id| id == credential_id)
}

/// The passkeys the page may sign in with, without secrets.
pub(crate) fn list(vault: &Vault, site: &str, allow: &[Vec<u8>]) -> Vec<BrowserPasskey> {
    for_site(vault, site)
        .into_iter()
        .filter(|p| allowed(allow, &p.credential_id))
        .map(|p| BrowserPasskey {
            id: p.entry.id,
            user_name: p.user_name.to_owned(),
            user_display_name: p.user_display_name.to_owned(),
        })
        .collect()
}

/// What `navigator.credentials.create()` asked for, after the checks above.
pub(crate) struct CreateRequest<'a> {
    pub(crate) rp_id: String,
    pub(crate) rp_name: &'a str,
    pub(crate) user_id: &'a str,
    pub(crate) user_name: &'a str,
    pub(crate) user_display_name: &'a str,
    pub(crate) challenge: &'a str,
    pub(crate) exclude: &'a [String],
}

/// What a create did: the entry's title, and the registration for the page.
pub(crate) struct Created {
    pub(crate) title: String,
    pub(crate) result: PasskeyCreateResult,
}

/// Makes a passkey and keeps it. A passkey for the same site and user handle
/// is replaced, as authenticators do: the site has just made a new one for
/// that account.
pub(crate) fn create(
    vault: &mut Vault,
    page: &Origin,
    req: &CreateRequest,
) -> Result<Created, BrowserError> {
    let challenge = decode("challenge", req.challenge, MAX_CHALLENGE)?;
    let user_id = decode("user id", req.user_id, MAX_USER_ID)?;
    let exclude = credential_ids(req.exclude)?;
    let user_handle = passkey::b64url_encode(&user_id);
    let existing = for_site(vault, &req.rp_id);
    if existing.iter().any(|p| exclude.contains(&p.credential_id)) {
        return Err(BrowserError::new(
            ErrorCode::Exists,
            "A passkey for this account is already in HideOS.",
        ));
    }
    let replaces = existing
        .iter()
        .find(|p| p.user_handle == user_handle)
        .map(|p| p.entry.id);

    let (new, reg) = passkey::register(
        &req.rp_id,
        Page {
            origin: &page.origin,
            cross_origin: false,
        },
        &challenge,
    )?;
    let rp_name = name(req.rp_name);
    let user_name = name(req.user_name);
    let kind = EntryKind::Passkey {
        rp_id: req.rp_id.clone(),
        rp_name: rp_name.clone(),
        user_name: user_name.clone(),
        user_display_name: name(req.user_display_name),
        user_handle,
        credential_id: passkey::b64url_encode(&new.credential_id),
        private_key: SecretString::new(passkey::b64url_encode(&new.private_key)),
        sign_count: 0,
    };
    let title = match replaces {
        Some(id) => {
            vault.update(id, |e| e.kind = kind)?;
            vault.get(id).map(|e| e.title.clone()).unwrap_or_default()
        }
        None => {
            let base = if rp_name.is_empty() {
                req.rp_id.as_str()
            } else {
                rp_name.as_str()
            };
            let title = free_title(vault, base, &user_name);
            let mut entry = Entry::new(title.clone(), kind);
            entry.set_custom(URL_FIELD, page.origin.as_str(), false)?;
            vault.add(entry)?;
            title
        }
    };
    let b64 = passkey::b64url_encode;
    Ok(Created {
        title,
        result: PasskeyCreateResult {
            credential_id: b64(&reg.credential_id),
            client_data_json: b64(&reg.client_data_json),
            attestation_object: b64(&reg.attestation_object),
            authenticator_data: b64(&reg.authenticator_data),
            public_key: b64(&reg.public_key),
            public_key_algorithm: passkey::ES256,
        },
    })
}

/// Signs in with the passkey `id` for `site`; records the use.
pub(crate) fn get(
    vault: &mut Vault,
    page: &Origin,
    site: &str,
    id: Uuid,
    challenge: &str,
    allow: &[String],
) -> Result<(String, PasskeyGetResult), BrowserError> {
    let challenge = decode("challenge", challenge, MAX_CHALLENGE)?;
    let allow = credential_ids(allow)?;
    let entry = vault
        .get(id)
        .ok_or_else(|| BrowserError::new(ErrorCode::NotFound, "That passkey no longer exists."))?;
    let key = stored(entry, site)
        .filter(|p| allowed(&allow, &p.credential_id))
        .ok_or_else(|| {
            BrowserError::new(ErrorCode::Mismatch, "That passkey isn't for this site.")
        })?;
    let private_key = Zeroizing::new(
        passkey::b64url_decode(key.private_key.expose())
            .ok_or_else(|| BrowserError::internal("The stored passkey is damaged."))?,
    );
    let user_handle = passkey::b64url_decode(key.user_handle).unwrap_or_default();
    let assertion = passkey::assert(
        &private_key,
        &key.credential_id,
        &user_handle,
        site,
        Page {
            origin: &page.origin,
            cross_origin: false,
        },
        &challenge,
    )?;
    let title = entry.title.clone();
    vault.mark_used(id)?;
    let b64 = passkey::b64url_encode;
    Ok((
        title,
        PasskeyGetResult {
            credential_id: b64(&assertion.credential_id),
            client_data_json: b64(&assertion.client_data_json),
            authenticator_data: b64(&assertion.authenticator_data),
            signature: b64(&assertion.signature),
            user_handle: b64(&assertion.user_handle),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_must_be_secure_web_pages() {
        let ok = |o: &str| origin(o, false).map(|o| (o.origin, o.host));
        assert_eq!(
            ok("https://Login.Example.com").unwrap(),
            (
                "https://login.example.com".into(),
                "login.example.com".into()
            )
        );
        assert_eq!(
            ok("https://example.com:8443").unwrap().0,
            "https://example.com:8443"
        );
        assert_eq!(
            ok("http://localhost:3000").unwrap(),
            ("http://localhost:3000".into(), "localhost".into())
        );
        for bad in [
            "http://example.com",
            "http://127.0.0.1",
            "https://127.0.0.1",
            "https://[::1]",
            "file:///C:/x",
            "chrome-extension://abc",
            "not an origin",
            "",
        ] {
            assert_eq!(
                origin(bad, false).unwrap_err().code,
                ErrorCode::Invalid,
                "{bad}"
            );
        }
        assert!(origin("https://example.com", true).is_err());
    }

    #[test]
    fn rp_ids_follow_the_real_public_suffix_list() {
        let page = |host: &str| origin(&format!("https://{host}"), false).unwrap();
        let code = |host: &str, rp: &str| rp_id(&page(host), Some(rp)).map_err(|e| e.code);
        assert_eq!(
            rp_id(&page("login.example.com"), None).unwrap(),
            "login.example.com"
        );
        assert_eq!(
            rp_id(&page("example.com"), Some("  ")).unwrap(),
            "example.com"
        );
        assert_eq!(
            code("login.example.com", "Example.COM").unwrap(),
            "example.com"
        );
        assert_eq!(
            code("a.b.example.co.uk", "example.co.uk").unwrap(),
            "example.co.uk"
        );
        assert_eq!(
            code("alice.github.io", "alice.github.io").unwrap(),
            "alice.github.io"
        );
        for (host, rp) in [
            ("example.com", "com"),
            ("shop.example.co.uk", "co.uk"),
            ("alice.github.io", "github.io"),
            ("evil.com", "example.com"),
            ("example.com.evil.io", "example.com"),
            ("example.com", "login.example.com"),
            ("foo.internal", "internal"),
        ] {
            assert_eq!(
                code(host, rp),
                Err(ErrorCode::Mismatch),
                "{host} using {rp}"
            );
        }
        assert_eq!(
            code("example.com", &"a".repeat(300)),
            Err(ErrorCode::Invalid)
        );
    }

    #[test]
    fn values_are_length_limited() {
        let ok = passkey::b64url_encode(&[1u8; 64]);
        assert_eq!(decode("user id", &ok, MAX_USER_ID).unwrap().len(), 64);
        let long = passkey::b64url_encode(&[1u8; 65]);
        assert!(decode("user id", &long, MAX_USER_ID).is_err());
        assert!(decode("challenge", "", MAX_CHALLENGE).is_err());
        assert!(decode("challenge", "not base64!", MAX_CHALLENGE).is_err());
        let many = vec!["YQ".to_string(); MAX_CREDENTIALS + 1];
        assert!(credential_ids(&many).is_err());
        assert!(credential_ids(&many[..MAX_CREDENTIALS]).is_ok());
        let huge = passkey::b64url_encode(&[0u8; MAX_CREDENTIAL_ID + 1]);
        assert!(credential_ids(&[huge]).is_err());
        assert_eq!(
            name(&format!(" a\u{7}b{} ", "c".repeat(400))).len(),
            MAX_NAME
        );
    }
}
