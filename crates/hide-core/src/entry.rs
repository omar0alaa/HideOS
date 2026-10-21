use std::{borrow::Cow, fmt};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{Error, Result},
    secret::SecretString,
};

/// How many previous values of an entry's main secret are kept.
pub const MAX_HISTORY: usize = 20;

/// How many extra named values one entry can hold.
pub const MAX_CUSTOM_FIELDS: usize = 32;

/// How long a custom field's name may be, in characters.
pub const MAX_CUSTOM_NAME_LEN: usize = 64;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    pub title: String,
    pub kind: EntryKind,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub notes: SecretString,
    /// Extra named values beside the main secret; see [`Entry::set_custom`].
    #[serde(default)]
    pub fields: Vec<CustomField>,
    pub created: DateTime<Utc>,
    /// When the entry last changed, by the clock of the device that changed it.
    pub updated: DateTime<Utc>,
    /// Bumped on every change ([`crate::Vault::update`]). Sync compares this
    /// before `updated`, so a device with a wrong clock can't win by it.
    #[serde(default)]
    pub rev: u64,
    /// Local usage stat: changing it doesn't bump `rev`; sync keeps the later one.
    #[serde(default)]
    pub last_used: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub history: Vec<HistoryItem>,
}

/// An extra named value on an entry, e.g. an OAuth client ID next to its secret.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CustomField {
    pub name: String,
    pub value: SecretString,
    /// Masked in the UI and in `hide show`. Client IDs and account SIDs are usually `false`.
    #[serde(default = "crate::entry::default_true")]
    pub secret: bool,
}

pub(crate) fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EntryKind {
    Password {
        username: String,
        password: SecretString,
        #[serde(default)]
        urls: Vec<String>,
        #[serde(default)]
        totp: Option<TotpConfig>,
    },
    ApiKey {
        provider: String,
        key: SecretString,
        /// Name used when injecting into a process, e.g. `ANTHROPIC_API_KEY`.
        #[serde(default)]
        env_var: Option<String>,
        #[serde(default)]
        scopes: Vec<String>,
    },
    Token {
        provider: String,
        token: SecretString,
        #[serde(default)]
        env_var: Option<String>,
        #[serde(default)]
        scopes: Vec<String>,
    },
    Totp(TotpConfig),
    Note {
        body: SecretString,
    },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TotpConfig {
    pub issuer: String,
    pub account: String,
    pub secret: SecretString,
    #[serde(default = "TotpConfig::default_digits")]
    pub digits: u8,
    #[serde(default = "TotpConfig::default_period")]
    pub period: u32,
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
}

impl TotpConfig {
    pub fn new(
        issuer: impl Into<String>,
        account: impl Into<String>,
        secret: impl Into<SecretString>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            account: account.into(),
            secret: secret.into(),
            digits: Self::default_digits(),
            period: Self::default_period(),
            algorithm: TotpAlgorithm::default(),
        }
    }

    fn default_digits() -> u8 {
        6
    }

    fn default_period() -> u32 {
        30
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

/// A copyable piece of an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// Password, key, token, TOTP seed or note body.
    Secret,
    Username,
    Notes,
    /// The first website.
    Url,
    /// The env var name, e.g. `ANTHROPIC_API_KEY`.
    Env,
    /// The current 2FA code.
    Totp,
}

impl Field {
    pub fn label(self) -> &'static str {
        match self {
            Field::Secret => "secret",
            Field::Username => "username",
            Field::Notes => "notes",
            Field::Url => "URL",
            Field::Env => "env var name",
            Field::Totp => "2FA code",
        }
    }
}

/// A built-in field or one of an entry's custom fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRef {
    Builtin(Field),
    Custom(String),
}

impl FieldRef {
    /// Known spellings name a built-in field; anything else is a custom one.
    pub fn parse(s: &str) -> Self {
        let name = s.trim();
        match name.to_ascii_lowercase().as_str() {
            "secret" | "password" | "key" | "token" => FieldRef::Builtin(Field::Secret),
            "username" => FieldRef::Builtin(Field::Username),
            "notes" => FieldRef::Builtin(Field::Notes),
            "url" => FieldRef::Builtin(Field::Url),
            "env" => FieldRef::Builtin(Field::Env),
            "totp" | "code" => FieldRef::Builtin(Field::Totp),
            _ => FieldRef::Custom(name.to_owned()),
        }
    }

    /// How to name this field to a person, e.g. `2FA code` or `Client ID`.
    pub fn label(&self) -> Cow<'_, str> {
        match self {
            FieldRef::Builtin(f) => f.label().into(),
            FieldRef::Custom(name) => name.as_str().into(),
        }
    }
}

/// The spelling [`FieldRef::parse`] accepts back.
impl fmt::Display for FieldRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FieldRef::Builtin(Field::Secret) => "secret",
            FieldRef::Builtin(Field::Username) => "username",
            FieldRef::Builtin(Field::Notes) => "notes",
            FieldRef::Builtin(Field::Url) => "url",
            FieldRef::Builtin(Field::Env) => "env",
            FieldRef::Builtin(Field::Totp) => "totp",
            FieldRef::Custom(name) => name,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryItem {
    pub value: SecretString,
    pub replaced_at: DateTime<Utc>,
}

impl EntryKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            EntryKind::Password { .. } => "password",
            EntryKind::ApiKey { .. } => "api_key",
            EntryKind::Token { .. } => "token",
            EntryKind::Totp(_) => "totp",
            EntryKind::Note { .. } => "note",
        }
    }

    fn primary_secret_mut(&mut self) -> &mut SecretString {
        match self {
            EntryKind::Password { password, .. } => password,
            EntryKind::ApiKey { key, .. } => key,
            EntryKind::Token { token, .. } => token,
            EntryKind::Totp(totp) => &mut totp.secret,
            EntryKind::Note { body } => body,
        }
    }
}

impl Entry {
    pub fn new(title: impl Into<String>, kind: EntryKind) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            title: title.into(),
            kind,
            tags: Vec::new(),
            favorite: false,
            notes: SecretString::default(),
            fields: Vec::new(),
            created: now,
            updated: now,
            rev: 0,
            last_used: None,
            expires_at: None,
            history: Vec::new(),
        }
    }

    pub fn password(
        title: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<SecretString>,
    ) -> Self {
        Self::new(
            title,
            EntryKind::Password {
                username: username.into(),
                password: password.into(),
                urls: Vec::new(),
                totp: None,
            },
        )
    }

    pub fn api_key(
        title: impl Into<String>,
        provider: impl Into<String>,
        key: impl Into<SecretString>,
        env_var: Option<&str>,
    ) -> Self {
        Self::new(
            title,
            EntryKind::ApiKey {
                provider: provider.into(),
                key: key.into(),
                env_var: env_var.map(str::to_owned),
                scopes: Vec::new(),
            },
        )
    }

    pub fn token(
        title: impl Into<String>,
        provider: impl Into<String>,
        token: impl Into<SecretString>,
        env_var: Option<&str>,
    ) -> Self {
        Self::new(
            title,
            EntryKind::Token {
                provider: provider.into(),
                token: token.into(),
                env_var: env_var.map(str::to_owned),
                scopes: Vec::new(),
            },
        )
    }

    pub fn note(title: impl Into<String>, body: impl Into<SecretString>) -> Self {
        Self::new(title, EntryKind::Note { body: body.into() })
    }

    pub fn with_tags<I, S>(mut self, tags: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tags = tags.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_expiry(mut self, expires_at: DateTime<Utc>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    /// The password, key, token, TOTP seed or note body.
    pub fn primary_secret(&self) -> &SecretString {
        match &self.kind {
            EntryKind::Password { password, .. } => password,
            EntryKind::ApiKey { key, .. } => key,
            EntryKind::Token { token, .. } => token,
            EntryKind::Totp(totp) => &totp.secret,
            EntryKind::Note { body } => body,
        }
    }

    /// Replaces the main secret, keeping the old value in `history`.
    pub fn set_primary_secret(&mut self, value: impl Into<SecretString>) {
        let value = value.into();
        let slot = self.kind.primary_secret_mut();
        if *slot == value {
            return;
        }
        let old = std::mem::replace(slot, value);
        let now = Utc::now();
        if !old.is_empty() {
            self.history.push(HistoryItem {
                value: old,
                replaced_at: now,
            });
            if self.history.len() > MAX_HISTORY {
                let excess = self.history.len() - MAX_HISTORY;
                self.history.drain(..excess);
            }
        }
        self.updated = now;
    }

    /// The field's value, or `None` if this entry doesn't have it (or its
    /// 2FA secret is invalid).
    pub fn field(&self, field: Field) -> Option<Cow<'_, str>> {
        let value: Cow<'_, str> = match (field, &self.kind) {
            (Field::Secret, _) => self.primary_secret().expose().into(),
            (Field::Username, EntryKind::Password { username, .. }) => username.as_str().into(),
            (Field::Notes, _) => self.notes.expose().into(),
            (Field::Url, EntryKind::Password { urls, .. }) => urls.first()?.as_str().into(),
            (Field::Env, _) => self.env_var()?.into(),
            (Field::Totp, _) => self.totp()?.now().ok()?.code.into(),
            _ => return None,
        };
        (!value.is_empty()).then_some(value)
    }

    /// A custom field by name, matched case-insensitively.
    pub fn custom(&self, name: &str) -> Option<&CustomField> {
        let name = name.trim();
        self.fields
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
    }

    /// Adds a custom field, or replaces the value and `secret` flag of the one
    /// with that name. Unlike the main secret, custom values aren't kept in
    /// `history`.
    pub fn set_custom(
        &mut self,
        name: &str,
        value: impl Into<SecretString>,
        secret: bool,
    ) -> Result<()> {
        let name = check_custom_name(name)?;
        let value = value.into();
        match self
            .fields
            .iter()
            .position(|f| f.name.eq_ignore_ascii_case(name))
        {
            Some(i) => {
                self.fields[i].value = value;
                self.fields[i].secret = secret;
            }
            None if self.fields.len() >= MAX_CUSTOM_FIELDS => {
                return Err(Error::Field(format!(
                    "an entry can hold at most {MAX_CUSTOM_FIELDS} extra fields"
                )));
            }
            None => self.fields.push(CustomField {
                name: name.to_owned(),
                value,
                secret,
            }),
        }
        self.updated = Utc::now();
        Ok(())
    }

    /// Returns whether there was a field with that name.
    pub fn remove_custom(&mut self, name: &str) -> bool {
        let name = name.trim();
        let before = self.fields.len();
        self.fields.retain(|f| !f.name.eq_ignore_ascii_case(name));
        let removed = self.fields.len() != before;
        if removed {
            self.updated = Utc::now();
        }
        removed
    }

    pub fn custom_names(&self) -> impl Iterator<Item = &str> {
        self.fields.iter().map(|f| f.name.as_str())
    }

    /// The value of a built-in or custom field, or `None` if this entry
    /// doesn't have it.
    pub fn field_ref(&self, field: &FieldRef) -> Option<Cow<'_, str>> {
        match field {
            FieldRef::Builtin(f) => self.field(*f),
            FieldRef::Custom(name) => {
                let value = self.custom(name)?.value.expose();
                (!value.is_empty()).then(|| value.into())
            }
        }
    }

    /// The 2FA settings of a TOTP entry or of a login that has 2FA.
    pub fn totp(&self) -> Option<&TotpConfig> {
        match &self.kind {
            EntryKind::Totp(t) | EntryKind::Password { totp: Some(t), .. } => Some(t),
            _ => None,
        }
    }

    pub fn env_var(&self) -> Option<&str> {
        match &self.kind {
            EntryKind::ApiKey { env_var, .. } | EntryKind::Token { env_var, .. } => {
                env_var.as_deref()
            }
            _ => None,
        }
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|at| at <= now)
    }

    /// Case-insensitive match on non-secret fields only. Custom fields match
    /// by name; their values are never searched.
    pub fn matches(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return true;
        }
        let hit = |s: &str| s.to_lowercase().contains(&query);
        if hit(&self.title) || self.tags.iter().any(|t| hit(t)) || self.custom_names().any(hit) {
            return true;
        }
        match &self.kind {
            EntryKind::Password {
                username,
                urls,
                totp,
                ..
            } => {
                hit(username)
                    || urls.iter().any(|u| hit(u))
                    || totp.as_ref().is_some_and(|t| hit(&t.issuer))
            }
            EntryKind::ApiKey {
                provider, env_var, ..
            }
            | EntryKind::Token {
                provider, env_var, ..
            } => hit(provider) || env_var.as_deref().is_some_and(hit),
            EntryKind::Totp(totp) => hit(&totp.issuer) || hit(&totp.account),
            EntryKind::Note { .. } => false,
        }
    }
}

/// Trimmed, non-empty, at most [`MAX_CUSTOM_NAME_LEN`] characters and free of
/// control characters, so names stay printable in tables and prompts.
fn check_custom_name(name: &str) -> Result<&str> {
    let name = name.trim();
    if name.is_empty() {
        return Err(Error::Field("a field name can't be empty".into()));
    }
    if name.chars().count() > MAX_CUSTOM_NAME_LEN {
        return Err(Error::Field(format!(
            "field names are at most {MAX_CUSTOM_NAME_LEN} characters"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(Error::Field(
            "field names can't contain control characters".into(),
        ));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_primary_secret_records_history() {
        let mut e = Entry::token("GitHub", "github", "ghp_old", Some("GITHUB_TOKEN"));
        e.set_primary_secret("ghp_new");
        e.set_primary_secret("ghp_new"); // no-op
        assert_eq!(e.primary_secret().expose(), "ghp_new");
        assert_eq!(e.history.len(), 1);
        assert_eq!(e.history[0].value.expose(), "ghp_old");
    }

    #[test]
    fn history_is_capped() {
        let mut e = Entry::password("Site", "me", "p0");
        for i in 1..=MAX_HISTORY + 5 {
            e.set_primary_secret(format!("p{i}"));
        }
        assert_eq!(e.history.len(), MAX_HISTORY);
        assert_eq!(e.history[0].value.expose(), "p5");
    }

    #[test]
    fn matches_ignores_secrets() {
        let mut e = Entry::api_key(
            "Claude",
            "anthropic",
            "sk-ant-xyz",
            Some("ANTHROPIC_API_KEY"),
        )
        .with_tags(["work"]);
        e.set_custom("Client ID", "123-abc.apps.example", false)
            .unwrap();
        assert!(e.matches("CLAUDE"));
        assert!(e.matches("anthropic"));
        assert!(e.matches("api_key"));
        assert!(e.matches("work"));
        assert!(e.matches("client id"), "field names are searchable");
        assert!(!e.matches("sk-ant"));
        assert!(!e.matches("123-abc"), "field values are not");
    }

    #[test]
    fn json_shape_is_tagged_and_secret_free_in_debug() {
        let mut e = Entry::note("Recovery codes", "1234-5678");
        e.set_custom("Backup code", "9999-0000", true).unwrap();
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["kind"]["type"], "note");
        assert_eq!(json["fields"][0]["name"], "Backup code");
        assert_eq!(json["fields"][0]["secret"], true);
        let debug = format!("{e:?}");
        assert!(!debug.contains("1234-5678"));
        assert!(!debug.contains("9999-0000"));
    }

    #[test]
    fn custom_fields_are_validated_and_capped() {
        let mut e = Entry::note("N", "body");
        assert!(e.set_custom("  ", "x", true).is_err());
        assert!(e.set_custom("a\nb", "x", true).is_err());
        assert!(
            e.set_custom(&"n".repeat(MAX_CUSTOM_NAME_LEN + 1), "x", true)
                .is_err()
        );
        e.set_custom(&"n".repeat(MAX_CUSTOM_NAME_LEN), "x", true)
            .unwrap();

        for i in 1..MAX_CUSTOM_FIELDS {
            e.set_custom(&format!("f{i}"), "v", true).unwrap();
        }
        assert_eq!(e.fields.len(), MAX_CUSTOM_FIELDS);
        assert!(matches!(
            e.set_custom("one too many", "v", true),
            Err(Error::Field(_))
        ));
        // Replacing an existing one still works at the cap.
        e.set_custom("F1", "v2", false).unwrap();
        assert_eq!(e.fields.len(), MAX_CUSTOM_FIELDS);
    }

    #[test]
    fn custom_lookup_is_case_insensitive_and_replaces() {
        let mut e = Entry::api_key("Drive", "google_oauth", "secret", None);
        e.set_custom("  Client ID  ", "abc", false).unwrap();
        assert_eq!(e.custom("client id").unwrap().name, "Client ID");
        assert!(!e.custom("CLIENT ID").unwrap().secret);

        e.set_custom("client id", "def", true).unwrap();
        assert_eq!(e.fields.len(), 1, "replaced, not added");
        assert_eq!(e.custom("Client ID").unwrap().name, "Client ID");
        assert_eq!(e.custom("Client ID").unwrap().value.expose(), "def");
        assert!(e.custom("Client ID").unwrap().secret);

        assert!(e.remove_custom("CLIENT id"));
        assert!(!e.remove_custom("Client ID"));
        assert!(e.custom("Client ID").is_none());
    }

    #[test]
    fn custom_values_bypass_history_but_touch_updated() {
        let mut e = Entry::password("Site", "me", "p0");
        let before = e.updated;
        e.set_custom("Recovery", "r1", true).unwrap();
        e.set_custom("Recovery", "r2", true).unwrap();
        assert!(e.history.is_empty());
        assert!(e.updated >= before);
    }

    #[test]
    fn field_ref_parses_every_spelling_and_round_trips() {
        for (text, expected) in [
            ("secret", Field::Secret),
            ("Password", Field::Secret),
            ("KEY", Field::Secret),
            ("token", Field::Secret),
            ("username", Field::Username),
            ("notes", Field::Notes),
            ("url", Field::Url),
            ("env", Field::Env),
            ("totp", Field::Totp),
            ("code", Field::Totp),
        ] {
            let parsed = FieldRef::parse(text);
            assert_eq!(parsed, FieldRef::Builtin(expected), "{text}");
            assert_eq!(FieldRef::parse(&parsed.to_string()), parsed);
        }
        let custom = FieldRef::parse("  Client secret ");
        assert_eq!(custom, FieldRef::Custom("Client secret".into()));
        assert_eq!(custom.to_string(), "Client secret");
        assert_eq!(FieldRef::parse(&custom.to_string()), custom);
        assert_eq!(custom.label(), "Client secret");
        assert_eq!(FieldRef::Builtin(Field::Totp).label(), "2FA code");
    }

    #[test]
    fn field_ref_json_shape() {
        let builtin = serde_json::to_value(FieldRef::Builtin(Field::Secret)).unwrap();
        assert_eq!(builtin, serde_json::json!({ "builtin": "secret" }));
        let custom = serde_json::to_value(FieldRef::Custom("Client ID".into())).unwrap();
        assert_eq!(custom, serde_json::json!({ "custom": "Client ID" }));
        let back: FieldRef = serde_json::from_value(custom).unwrap();
        assert_eq!(back, FieldRef::Custom("Client ID".into()));
    }

    #[test]
    fn field_ref_reads_custom_and_builtin_values() {
        let mut e = Entry::api_key("Drive", "google_oauth", "sk-secret", None);
        e.set_custom("Client ID", "123.apps", false).unwrap();
        e.set_custom("Blank", "", false).unwrap();
        let value = |s: &str| e.field_ref(&FieldRef::parse(s)).map(|v| v.into_owned());
        assert_eq!(value("secret").as_deref(), Some("sk-secret"));
        assert_eq!(value("client id").as_deref(), Some("123.apps"));
        assert_eq!(value("Blank"), None, "empty values read as missing");
        assert_eq!(value("Nope"), None);
    }

    #[test]
    fn older_entries_without_fields_still_load() {
        let json = serde_json::json!({
            "id": Uuid::new_v4(),
            "title": "Old",
            "kind": { "type": "note", "body": "x" },
            "created": Utc::now(),
            "updated": Utc::now(),
        });
        let e: Entry = serde_json::from_value(json).unwrap();
        assert!(e.fields.is_empty());

        // A field saved before `secret` existed is treated as a secret.
        let field: CustomField =
            serde_json::from_value(serde_json::json!({ "name": "PIN", "value": "1234" })).unwrap();
        assert!(field.secret);
    }
}
