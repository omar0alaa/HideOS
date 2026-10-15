use std::borrow::Cow;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::secret::SecretString;

/// How many previous values of an entry's main secret are kept.
pub const MAX_HISTORY: usize = 20;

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
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    #[serde(default)]
    pub last_used: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub history: Vec<HistoryItem>,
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
            created: now,
            updated: now,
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

    /// Case-insensitive match on non-secret fields only.
    pub fn matches(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return true;
        }
        let hit = |s: &str| s.to_lowercase().contains(&query);
        if hit(&self.title) || self.tags.iter().any(|t| hit(t)) {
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
        let e = Entry::api_key(
            "Claude",
            "anthropic",
            "sk-ant-xyz",
            Some("ANTHROPIC_API_KEY"),
        )
        .with_tags(["work"]);
        assert!(e.matches("CLAUDE"));
        assert!(e.matches("anthropic"));
        assert!(e.matches("api_key"));
        assert!(e.matches("work"));
        assert!(!e.matches("sk-ant"));
    }

    #[test]
    fn json_shape_is_tagged_and_secret_free_in_debug() {
        let e = Entry::note("Recovery codes", "1234-5678");
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["kind"]["type"], "note");
        assert!(!format!("{e:?}").contains("1234-5678"));
    }
}
