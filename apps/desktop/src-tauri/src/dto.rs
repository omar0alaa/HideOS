//! Shapes exchanged with the webview. Summaries and details never contain
//! secret values; those only cross over through `reveal_secret`.

use chrono::{DateTime, Utc};
use hide_core::{Attachment, CustomField, Entry, EntryKind, Uuid, card};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub path: String,
    pub exists: bool,
    pub unlocked: bool,
    pub auto_lock_secs: u64,
    pub clipboard_clear_secs: u64,
    /// Days a vault set aside by "start over" is still kept, if there is one.
    pub old_vault_days: Option<u32>,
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
    /// The entry's expiry date, or a card's expiry month if that comes first.
    pub expires_at: Option<DateTime<Utc>>,
    pub updated: DateTime<Utc>,
    /// A card's network, e.g. `visa`.
    pub brand: Option<String>,
    pub attachment_count: usize,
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
            EntryKind::Card { number, holder, .. } => {
                let last4 = format!("•••• {}", card::last_four(number.expose()));
                if holder.is_empty() {
                    last4
                } else {
                    format!("{holder} · {last4}")
                }
            }
            EntryKind::Identity {
                full_name, email, ..
            } => [full_name.as_str(), email.as_str()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" · "),
            EntryKind::SshKey { public_key, .. } => {
                hide_core::ssh::comment(public_key).unwrap_or("").to_owned()
            }
            EntryKind::Passkey {
                user_name, rp_id, ..
            } => format!("{user_name} · {rp_id}"),
            EntryKind::FileKey { file_name, .. } => file_name.clone(),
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
            expires_at: e.expiry(),
            updated: e.updated,
            brand: match &e.kind {
                EntryKind::Card { brand, .. } if !brand.is_empty() => Some(brand.clone()),
                _ => None,
            },
            attachment_count: e.attachments.len(),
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
    /// What the expiry badge shows: `expires_at`, or a card's expiry month
    /// if that comes first. `expires_at` alone is what the form edits.
    pub valid_until: Option<DateTime<Utc>>,
    pub card: Option<CardDto>,
    pub identity: Option<IdentityDto>,
    pub ssh_key: Option<SshKeyDto>,
    pub passkey: Option<PasskeyDto>,
    pub file_key: Option<FileKeyDto>,
    pub attachments: Vec<AttachmentDto>,
    /// Things worth a second look, e.g. a card number that fails its checksum.
    pub warnings: Vec<String>,
}

/// A card without its secrets: the number, CVV and PIN need `reveal_secret`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CardDto {
    pub holder: String,
    pub expiry: String,
    pub brand: String,
    pub last4: String,
    pub has_cvv: bool,
    pub has_pin: bool,
}

/// Nothing in an identity is secret.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct IdentityDto {
    pub full_name: String,
    pub email: String,
    pub phone: String,
    pub company: String,
    pub address1: String,
    pub address2: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshKeyDto {
    pub public_key: String,
    pub fingerprint: String,
    pub key_type: String,
}

/// What a passkey shows; its keys never leave Rust.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyDto {
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub sign_count: u32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileKeyDto {
    pub file_name: String,
    pub file_size: u64,
}

/// An attachment's name and size; its bytes stay in Rust.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentDto {
    pub id: Uuid,
    pub name: String,
    pub size: u64,
    pub added: DateTime<Utc>,
}

impl From<&Attachment> for AttachmentDto {
    fn from(a: &Attachment) -> Self {
        Self {
            id: a.id,
            name: a.name.clone(),
            size: a.size,
            added: a.added,
        }
    }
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
            valid_until: e.expiry(),
            card: None,
            identity: None,
            ssh_key: None,
            passkey: None,
            file_key: None,
            attachments: e.attachments.iter().map(AttachmentDto::from).collect(),
            warnings: e.kind.warnings(),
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
            EntryKind::Card {
                holder,
                number,
                expiry,
                cvv,
                pin,
                brand,
            } => {
                d.card = Some(CardDto {
                    holder: holder.clone(),
                    expiry: expiry.clone(),
                    brand: brand.clone(),
                    last4: card::last_four(number.expose()).to_owned(),
                    has_cvv: !cvv.is_empty(),
                    has_pin: !pin.is_empty(),
                });
            }
            EntryKind::Identity {
                full_name,
                email,
                phone,
                company,
                address1,
                address2,
                city,
                region,
                postal_code,
                country,
            } => {
                d.identity = Some(IdentityDto {
                    full_name: full_name.clone(),
                    email: email.clone(),
                    phone: phone.clone(),
                    company: company.clone(),
                    address1: address1.clone(),
                    address2: address2.clone(),
                    city: city.clone(),
                    region: region.clone(),
                    postal_code: postal_code.clone(),
                    country: country.clone(),
                });
            }
            EntryKind::SshKey {
                public_key,
                fingerprint,
                key_type,
                ..
            } => {
                d.ssh_key = Some(SshKeyDto {
                    public_key: public_key.clone(),
                    fingerprint: fingerprint.clone(),
                    key_type: key_type.clone(),
                });
            }
            EntryKind::Passkey {
                rp_id,
                rp_name,
                user_name,
                user_display_name,
                sign_count,
                ..
            } => {
                d.passkey = Some(PasskeyDto {
                    rp_id: rp_id.clone(),
                    rp_name: rp_name.clone(),
                    user_name: user_name.clone(),
                    user_display_name: user_display_name.clone(),
                    sign_count: *sign_count,
                });
            }
            EntryKind::FileKey {
                file_name,
                file_size,
                ..
            } => {
                d.file_key = Some(FileKeyDto {
                    file_name: file_name.clone(),
                    file_size: *file_size,
                });
            }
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
    /// A card's other parts; its number is `secret`.
    #[serde(default)]
    pub card: Option<CardInput>,
    #[serde(default)]
    pub identity: Option<IdentityDto>,
    /// An SSH key's public key; its private key is `secret`. Empty derives
    /// it from an OpenSSH private key.
    #[serde(default)]
    pub public_key: Option<String>,
    /// A new SSH key: HideOS makes an Ed25519 key with this comment instead
    /// of taking `secret`, so the private key never passes through the UI.
    #[serde(default)]
    pub ssh_generate: Option<String>,
}

/// For `cvv` and `pin`, `None` keeps the stored value on update and `""`
/// clears it.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CardInput {
    pub holder: String,
    pub expiry: String,
    pub cvv: Option<String>,
    pub pin: Option<String>,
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
    /// A card's security code.
    Cvv,
    /// A card's PIN.
    Pin,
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
            | hide_core::Error::Attachment(m)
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
