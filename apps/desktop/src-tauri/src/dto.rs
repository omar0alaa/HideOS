//! Shapes exchanged with the webview. Summaries and details never contain
//! secret values; those only cross over through `reveal_secret`.

use chrono::{DateTime, Utc};
use hide_core::{CustomField, Entry, EntryKind, Uuid};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub path: String,
    pub exists: bool,
    pub unlocked: bool,
    pub auto_lock_secs: u64,
    pub clipboard_clear_secs: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntrySummary {
    pub id: Uuid,
    pub title: String,
    pub kind: &'static str,
    pub subtitle: String,
    pub env_var: Option<String>,
    pub provider: Option<String>,
    pub has_totp: bool,
    /// A login's website host, e.g. `github.com`, for grouping by site.
    pub site: Option<String>,
    /// Names only. A summary never carries a field's value.
    pub field_names: Vec<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub updated: DateTime<Utc>,
}

impl From<&Entry> for EntrySummary {
    fn from(e: &Entry) -> Self {
        let subtitle = match &e.kind {
            EntryKind::Password { username, .. } => username.clone(),
            EntryKind::ApiKey {
                provider, env_var, ..
            }
            | EntryKind::Token {
                provider, env_var, ..
            } => match (provider.is_empty(), env_var) {
                (false, Some(v)) => format!("{provider} · {v}"),
                (true, Some(v)) => v.clone(),
                _ => provider.clone(),
            },
            EntryKind::Totp(t) => format!("{} · {}", t.issuer, t.account),
            EntryKind::Note { .. } => String::new(),
        };
        Self {
            id: e.id,
            title: e.title.clone(),
            kind: e.kind.type_name(),
            subtitle,
            env_var: e.env_var().map(str::to_owned),
            provider: match &e.kind {
                EntryKind::ApiKey { provider, .. } | EntryKind::Token { provider, .. }
                    if !provider.is_empty() =>
                {
                    Some(provider.clone())
                }
                _ => None,
            },
            has_totp: e.totp().is_some(),
            site: match &e.kind {
                EntryKind::Password { urls, .. } => urls.iter().find_map(|u| site_of(u)),
                _ => None,
            },
            field_names: e.fields.iter().map(|f| f.name.clone()).collect(),
            tags: e.tags.clone(),
            favorite: e.favorite,
            expires_at: e.expires_at,
            updated: e.updated,
        }
    }
}

/// The host part of a URL, lower-cased and without a leading `www.`:
/// `https://www.GitHub.com:443/login` -> `github.com`. Tolerates a missing scheme.
fn site_of(url: &str) -> Option<String> {
    let rest = url.trim();
    let rest = rest.split_once("://").map_or(rest, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = match host.strip_prefix('[') {
        // IPv6 literal: keep the brackets' contents whole.
        Some(v6) => v6.split(']').next()?,
        None => host.split(':').next()?,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    (!host.is_empty()).then(|| host.to_owned())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryDetail {
    pub id: Uuid,
    pub title: String,
    pub kind: &'static str,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub has_notes: bool,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    pub last_used: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub history_count: usize,
    pub username: Option<String>,
    pub urls: Vec<String>,
    pub has_totp: bool,
    pub fields: Vec<CustomFieldDto>,
    pub provider: Option<String>,
    pub env_var: Option<String>,
    pub scopes: Vec<String>,
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub digits: Option<u8>,
    pub period: Option<u32>,
}

impl From<&Entry> for EntryDetail {
    fn from(e: &Entry) -> Self {
        let mut d = Self {
            id: e.id,
            title: e.title.clone(),
            kind: e.kind.type_name(),
            tags: e.tags.clone(),
            favorite: e.favorite,
            has_notes: !e.notes.is_empty(),
            created: e.created,
            updated: e.updated,
            last_used: e.last_used,
            expires_at: e.expires_at,
            history_count: e.history.len(),
            username: None,
            urls: Vec::new(),
            has_totp: false,
            fields: e.fields.iter().map(CustomFieldDto::from).collect(),
            provider: None,
            env_var: None,
            scopes: Vec::new(),
            issuer: None,
            account: None,
            digits: None,
            period: None,
        };
        match &e.kind {
            EntryKind::Password {
                username,
                urls,
                totp,
                ..
            } => {
                d.username = Some(username.clone());
                d.urls = urls.clone();
                d.has_totp = totp.is_some();
            }
            EntryKind::ApiKey {
                provider,
                env_var,
                scopes,
                ..
            }
            | EntryKind::Token {
                provider,
                env_var,
                scopes,
                ..
            } => {
                d.provider = Some(provider.clone());
                d.env_var = env_var.clone();
                d.scopes = scopes.clone();
            }
            EntryKind::Totp(t) => {
                d.issuer = Some(t.issuer.clone());
                d.account = Some(t.account.clone());
                d.digits = Some(t.digits);
                d.period = Some(t.period);
            }
            EntryKind::Note { .. } => {}
        }
        d
    }
}

/// An extra named value. `value` is carried only when it isn't secret.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldDto {
    pub name: String,
    pub secret: bool,
    pub value: Option<String>,
}

impl From<&CustomField> for CustomFieldDto {
    fn from(f: &CustomField) -> Self {
        Self {
            name: f.name.clone(),
            secret: f.secret,
            value: (!f.secret).then(|| f.value.expose().to_owned()),
        }
    }
}

/// One submitted field. A `None` value keeps whatever is already stored.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldInput {
    pub name: String,
    pub secret: bool,
    pub value: Option<String>,
}

/// Add (no `id`) or update an entry. For `secret` and `notes`, `None` keeps
/// the stored value on update.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryInput {
    pub id: Option<Uuid>,
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub secret: Option<String>,
    pub notes: Option<String>,
    pub username: Option<String>,
    #[serde(default)]
    pub urls: Vec<String>,
    pub provider: Option<String>,
    pub env_var: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub issuer: Option<String>,
    pub account: Option<String>,
    /// A login's 2FA secret or otpauth:// URI. `None` keeps it, `""` removes it.
    #[serde(default)]
    pub totp: Option<String>,
    /// The complete list; anything left out is dropped from the entry.
    #[serde(default)]
    pub fields: Vec<CustomFieldInput>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecretField {
    Primary,
    Notes,
    Username,
    Url,
    /// The 2FA secret itself.
    Totp,
    /// The current 2FA code.
    Code,
    /// An extra named field, by name.
    Custom(String),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Generated {
    pub value: String,
    pub entropy_bits: f64,
}

/// Errors as the UI sees them; `Locked` sends it back to the unlock screen.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "message", rename_all = "camelCase")]
pub enum CommandError {
    Locked,
    WrongPassword,
    Invalid(String),
    Failed(String),
}

impl From<hide_core::Error> for CommandError {
    fn from(e: hide_core::Error) -> Self {
        match e {
            hide_core::Error::WrongPassword => CommandError::WrongPassword,
            hide_core::Error::Field(m)
            | hide_core::Error::Generator(m)
            | hide_core::Error::Profile(m)
            | hide_core::Error::Project(m)
            | hide_core::Error::Lookup(m) => CommandError::Invalid(m),
            e @ (hide_core::Error::Env(_)
            | hide_core::Error::EntryNotFound(_)
            | hide_core::Error::ProfileNotFound(_)) => CommandError::Invalid(e.to_string()),
            e => CommandError::Failed(e.to_string()),
        }
    }
}

pub type CmdResult<T> = Result<T, CommandError>;

#[cfg(test)]
mod site_tests {
    use super::site_of;

    #[test]
    fn hosts_from_urls() {
        assert_eq!(
            site_of("https://www.GitHub.com:443/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            site_of("mail.example.com/inbox").as_deref(),
            Some("mail.example.com")
        );
        assert_eq!(
            site_of("https://user:pw@bank.example.com?x=1").as_deref(),
            Some("bank.example.com")
        );
        assert_eq!(site_of("http://[::1]:8080/").as_deref(), Some("::1"));
        assert_eq!(site_of("   ").as_deref(), None);
        assert_eq!(site_of("https://").as_deref(), None);
    }
}
