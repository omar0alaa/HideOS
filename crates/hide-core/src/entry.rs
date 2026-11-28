use std::{borrow::Cow, fmt};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    attachment::Attachment,
    card,
    error::{Error, Result},
    secret::SecretString,
    ssh,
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
    /// Small files kept with the entry; see [`Entry::add_attachment`]. Left
    /// out of the JSON when empty, so entries without any read and hash
    /// exactly as before attachments existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<Attachment>,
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
    /// A payment card. Build one with [`EntryKind::card`], which checks the
    /// number and expiry and fills in `brand`.
    Card {
        #[serde(default)]
        holder: String,
        /// Digits only.
        number: SecretString,
        /// `MM/YY`, or empty.
        #[serde(default)]
        expiry: String,
        #[serde(default)]
        cvv: SecretString,
        #[serde(default)]
        pin: SecretString,
        /// `visa`, `mastercard`, `amex`, …, derived from the number; empty if unknown.
        #[serde(default)]
        brand: String,
    },
    Identity {
        #[serde(default)]
        full_name: String,
        #[serde(default)]
        email: String,
        #[serde(default)]
        phone: String,
        #[serde(default)]
        company: String,
        #[serde(default)]
        address1: String,
        #[serde(default)]
        address2: String,
        #[serde(default)]
        city: String,
        #[serde(default)]
        region: String,
        #[serde(default)]
        postal_code: String,
        #[serde(default)]
        country: String,
    },
    /// An SSH key pair. Build one with [`EntryKind::ssh_key`], which fills in
    /// what it can derive and checks that the two halves belong together.
    SshKey {
        /// OpenSSH private key text, unencrypted.
        private_key: SecretString,
        /// `ssh-ed25519 AAAA… comment`.
        #[serde(default)]
        public_key: String,
        /// `SHA256:…`, as `ssh-keygen -l` prints it.
        #[serde(default)]
        fingerprint: String,
        /// The algorithm, e.g. `ssh-ed25519` or `ssh-rsa`.
        #[serde(default)]
        key_type: String,
    },
    /// A WebAuthn credential. Made by the features that sign in with it,
    /// never typed in by hand.
    Passkey {
        rp_id: String,
        #[serde(default)]
        rp_name: String,
        #[serde(default)]
        user_name: String,
        #[serde(default)]
        user_display_name: String,
        /// base64url.
        #[serde(default)]
        user_handle: String,
        /// base64url.
        credential_id: String,
        /// PKCS#8 DER, base64url.
        private_key: SecretString,
        #[serde(default)]
        sign_count: u32,
    },
    /// The key of a file encrypted with [`crate::filecrypt`].
    FileKey {
        /// 64 hex characters.
        key: SecretString,
        #[serde(default)]
        file_name: String,
        #[serde(default)]
        file_size: u64,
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
    /// Password, key, token, TOTP seed, note body, card number or private key.
    Secret,
    /// A login's username, a card's holder or a passkey's user name.
    Username,
    Notes,
    /// The first website, or a passkey's site.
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
            EntryKind::Card { .. } => "card",
            EntryKind::Identity { .. } => "identity",
            EntryKind::SshKey { .. } => "ssh_key",
            EntryKind::Passkey { .. } => "passkey",
            EntryKind::FileKey { .. } => "file_key",
        }
    }

    /// `None` for an identity, which has no main secret.
    fn primary_secret_mut(&mut self) -> Option<&mut SecretString> {
        Some(match self {
            EntryKind::Password { password, .. } => password,
            EntryKind::ApiKey { key, .. } => key,
            EntryKind::Token { token, .. } => token,
            EntryKind::Totp(totp) => &mut totp.secret,
            EntryKind::Note { body } => body,
            EntryKind::Card { number, .. } => number,
            EntryKind::SshKey { private_key, .. } | EntryKind::Passkey { private_key, .. } => {
                private_key
            }
            EntryKind::FileKey { key, .. } => key,
            EntryKind::Identity { .. } => return None,
        })
    }

    /// A card with its number reduced to digits, its expiry written `MM/YY`
    /// and its brand derived from the number. Fails on a number that isn't
    /// 12 to 19 digits or an expiry that isn't a month and year; a number
    /// that fails its checksum is only a warning (see [`EntryKind::warnings`]).
    pub fn card(holder: &str, number: &str, expiry: &str, cvv: &str, pin: &str) -> Result<Self> {
        let number = card::normalize_number(number)?;
        Ok(EntryKind::Card {
            holder: holder.trim().to_owned(),
            brand: card::brand(&number).to_owned(),
            number: number.into(),
            expiry: card::normalize_expiry(expiry)?,
            cvv: card::check_cvv(cvv)?.into(),
            pin: card::check_pin(pin)?.into(),
        })
    }

    /// An SSH key from its private key and, optionally, its public key. The
    /// public key, fingerprint and type are derived from an OpenSSH private
    /// key; for other formats the public key must be given.
    pub fn ssh_key(private_key: &str, public_key: &str) -> Result<Self> {
        let pair = ssh::KeyPair::parse(private_key, public_key)?;
        Ok(EntryKind::SshKey {
            private_key: pair.private_key,
            public_key: pair.public_key,
            fingerprint: pair.fingerprint,
            key_type: pair.key_type,
        })
    }

    /// A passkey as a WebAuthn registration creates it.
    pub fn passkey(
        rp_id: impl Into<String>,
        user_name: impl Into<String>,
        user_handle: impl Into<String>,
        credential_id: impl Into<String>,
        private_key: impl Into<SecretString>,
    ) -> Self {
        EntryKind::Passkey {
            rp_id: rp_id.into(),
            rp_name: String::new(),
            user_name: user_name.into(),
            user_display_name: String::new(),
            user_handle: user_handle.into(),
            credential_id: credential_id.into(),
            private_key: private_key.into(),
            sign_count: 0,
        }
    }

    /// The key of a file encrypted with [`crate::filecrypt`], as 64 hex characters.
    pub fn file_key(key: &str, file_name: impl Into<String>, file_size: u64) -> Result<Self> {
        let key = key.trim();
        if key.len() != 64 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Field("a file key is 64 hex characters".into()));
        }
        Ok(EntryKind::FileKey {
            key: key.to_ascii_lowercase().into(),
            file_name: file_name.into(),
            file_size,
        })
    }

    /// Things worth a second look that don't stop the entry being saved, as
    /// sentences for the user.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let EntryKind::Card { number, .. } = self
            && !number.is_empty()
            && !card::luhn_valid(number.expose())
        {
            out.push("This card number doesn't pass the card checksum. Check it for typos.".into());
        }
        out
    }

    /// A value of this kind by name, secret or not, for lookups like
    /// `hide get visa --field cvv`. Spaces and dashes count as underscores.
    pub fn part(&self, name: &str) -> Option<&str> {
        let name = name.trim().to_ascii_lowercase().replace([' ', '-'], "_");
        let value = match (self, name.as_str()) {
            (EntryKind::Card { holder, .. }, "holder" | "name") => holder.as_str(),
            (EntryKind::Card { number, .. }, "number") => number.expose(),
            (EntryKind::Card { expiry, .. }, "expiry" | "expires") => expiry,
            (EntryKind::Card { cvv, .. }, "cvv" | "cvc" | "security_code") => cvv.expose(),
            (EntryKind::Card { pin, .. }, "pin") => pin.expose(),
            (EntryKind::Card { brand, .. }, "brand") => brand,
            (EntryKind::Identity { full_name, .. }, "full_name" | "name") => full_name,
            (EntryKind::Identity { email, .. }, "email") => email,
            (EntryKind::Identity { phone, .. }, "phone") => phone,
            (EntryKind::Identity { company, .. }, "company") => company,
            (EntryKind::Identity { address1, .. }, "address1" | "address") => address1,
            (EntryKind::Identity { address2, .. }, "address2") => address2,
            (EntryKind::Identity { city, .. }, "city") => city,
            (EntryKind::Identity { region, .. }, "region" | "state") => region,
            (EntryKind::Identity { postal_code, .. }, "postal_code" | "zip") => postal_code,
            (EntryKind::Identity { country, .. }, "country") => country,
            (EntryKind::SshKey { public_key, .. }, "public_key") => public_key,
            (EntryKind::SshKey { fingerprint, .. }, "fingerprint") => fingerprint,
            (EntryKind::Passkey { rp_id, .. }, "rp_id" | "site") => rp_id,
            (EntryKind::Passkey { user_name, .. }, "user_name") => user_name,
            (EntryKind::FileKey { file_name, .. }, "file_name") => file_name,
            _ => return None,
        };
        Some(value)
    }
}

/// What [`Entry::primary_secret`] returns for an identity.
static NO_SECRET: SecretString = SecretString::empty();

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
            attachments: Vec::new(),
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

    /// A card without a PIN; see [`EntryKind::card`] for what's checked.
    pub fn card(
        title: impl Into<String>,
        holder: &str,
        number: &str,
        expiry: &str,
        cvv: &str,
    ) -> Result<Self> {
        Ok(Self::new(
            title,
            EntryKind::card(holder, number, expiry, cvv, "")?,
        ))
    }

    /// An identity with a name and email; the other fields start empty.
    pub fn identity(
        title: impl Into<String>,
        full_name: impl Into<String>,
        email: impl Into<String>,
    ) -> Self {
        Self::new(
            title,
            EntryKind::Identity {
                full_name: full_name.into(),
                email: email.into(),
                phone: String::new(),
                company: String::new(),
                address1: String::new(),
                address2: String::new(),
                city: String::new(),
                region: String::new(),
                postal_code: String::new(),
                country: String::new(),
            },
        )
    }

    /// An SSH key; see [`EntryKind::ssh_key`].
    pub fn ssh_key(title: impl Into<String>, private_key: &str, public_key: &str) -> Result<Self> {
        Ok(Self::new(
            title,
            EntryKind::ssh_key(private_key, public_key)?,
        ))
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

    /// The password, key, token, TOTP seed, note body, card number, or the
    /// private key of an SSH key or passkey. Empty for an identity.
    pub fn primary_secret(&self) -> &SecretString {
        match &self.kind {
            EntryKind::Password { password, .. } => password,
            EntryKind::ApiKey { key, .. } => key,
            EntryKind::Token { token, .. } => token,
            EntryKind::Totp(totp) => &totp.secret,
            EntryKind::Note { body } => body,
            EntryKind::Card { number, .. } => number,
            EntryKind::SshKey { private_key, .. } | EntryKind::Passkey { private_key, .. } => {
                private_key
            }
            EntryKind::FileKey { key, .. } => key,
            EntryKind::Identity { .. } => &NO_SECRET,
        }
    }

    /// Replaces the main secret, keeping the old value in `history`. Does
    /// nothing for an identity.
    pub fn set_primary_secret(&mut self, value: impl Into<SecretString>) {
        let value = value.into();
        let Some(slot) = self.kind.primary_secret_mut() else {
            return;
        };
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
            (Field::Username, EntryKind::Password { username, .. })
            | (
                Field::Username,
                EntryKind::Passkey {
                    user_name: username,
                    ..
                },
            )
            | (
                Field::Username,
                EntryKind::Card {
                    holder: username, ..
                },
            ) => username.as_str().into(),
            (Field::Notes, _) => self.notes.expose().into(),
            (Field::Url, EntryKind::Password { urls, .. }) => urls.first()?.as_str().into(),
            (Field::Url, EntryKind::Passkey { rp_id, .. }) => rp_id.as_str().into(),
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
    /// doesn't have it. A name that isn't a custom field can name a part of
    /// the entry's kind, e.g. a card's `cvv` ([`EntryKind::part`]).
    pub fn field_ref(&self, field: &FieldRef) -> Option<Cow<'_, str>> {
        match field {
            FieldRef::Builtin(f) => self.field(*f),
            FieldRef::Custom(name) => {
                let value = match self.custom(name) {
                    Some(f) => f.value.expose(),
                    None => self.kind.part(name)?,
                };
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

    /// When the entry stops being valid: its expiry date, or for a card the
    /// end of its expiry month, whichever comes first.
    pub fn expiry(&self) -> Option<DateTime<Utc>> {
        let card = match &self.kind {
            EntryKind::Card { expiry, .. } => card::expiry_end(expiry),
            _ => None,
        };
        match (self.expires_at, card) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expiry().is_some_and(|at| at <= now)
    }

    /// Case-insensitive match on non-secret fields only. Custom fields match
    /// by name; their values are never searched. Attachments match by name.
    pub fn matches(&self, query: &str) -> bool {
        let query = query.trim().to_lowercase();
        if query.is_empty() {
            return true;
        }
        let hit = |s: &str| s.to_lowercase().contains(&query);
        if hit(&self.title)
            || self.tags.iter().any(|t| hit(t))
            || self.custom_names().any(hit)
            || self.attachments.iter().any(|a| hit(&a.name))
        {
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
            EntryKind::Card { holder, brand, .. } => hit(holder) || hit(brand),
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
            } => [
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
            ]
            .into_iter()
            .any(|s| hit(s)),
            EntryKind::SshKey {
                public_key,
                fingerprint,
                key_type,
                ..
            } => hit(key_type) || hit(fingerprint) || ssh::comment(public_key).is_some_and(hit),
            EntryKind::Passkey {
                rp_id,
                rp_name,
                user_name,
                user_display_name,
                ..
            } => hit(rp_id) || hit(rp_name) || hit(user_name) || hit(user_display_name),
            EntryKind::FileKey { file_name, .. } => hit(file_name),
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

    /// A vault payload as 0.9.x wrote it, every kind of entry it had.
    fn payload_0_9() -> serde_json::Value {
        let at = "2025-06-01T10:00:00Z";
        let entry = |title: &str, kind: serde_json::Value| {
            serde_json::json!({
                "id": Uuid::new_v4(), "title": title, "kind": kind, "tags": ["work"],
                "favorite": true, "notes": "n", "fields": [{ "name": "Client ID", "value": "abc", "secret": false }],
                "created": at, "updated": at, "rev": 3, "last_used": null, "expires_at": at,
                "history": [{ "value": "old", "replaced_at": at }],
            })
        };
        let totp = serde_json::json!({
            "issuer": "GitHub", "account": "me", "secret": "JBSWY3DPEHPK3PXP",
            "digits": 6, "period": 30, "algorithm": "sha1",
        });
        let mut totp_kind = totp.clone();
        totp_kind["type"] = "totp".into();
        serde_json::json!({
            "vault_id": Uuid::new_v4(),
            "entries": [
                entry("Login", serde_json::json!({ "type": "password", "username": "me", "password": "pw", "urls": ["https://github.com"], "totp": totp })),
                entry("Key", serde_json::json!({ "type": "api_key", "provider": "openai", "key": "sk-1", "env_var": "OPENAI_API_KEY", "scopes": ["all"] })),
                entry("Token", serde_json::json!({ "type": "token", "provider": "github", "token": "ghp_1", "env_var": null, "scopes": [] })),
                entry("2FA", totp_kind),
                entry("Note", serde_json::json!({ "type": "note", "body": "hello" })),
            ],
            "profiles": [],
            "trusted_projects": [],
            "deleted": [],
            "deleted_profiles": [],
        })
    }

    #[test]
    fn a_0_9_payload_parses_and_writes_back_unchanged() {
        let old = payload_0_9();
        let data: crate::vault::VaultData = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(data.entries.len(), 5);
        assert!(data.entries.iter().all(|e| e.attachments.is_empty()));
        let types: Vec<&str> = data.entries.iter().map(|e| e.kind.type_name()).collect();
        assert_eq!(types, ["password", "api_key", "token", "totp", "note"]);
        // Written back, every entry is the same JSON, so its sync hash is too.
        let again = serde_json::to_value(&data).unwrap();
        assert_eq!(again["entries"], old["entries"]);
    }

    #[test]
    fn new_kinds_round_trip_with_their_type_names() {
        let mut card = Entry::card("Visa", "Ada", "4242 4242 4242 4242", "8/2030", "123").unwrap();
        card.add_attachment("receipt.pdf", b"%PDF").unwrap();
        let entries = [
            card,
            Entry::identity("Me", "Ada Lovelace", "ada@example.com"),
            Entry::ssh_key(
                "Laptop",
                crate::ssh::tests::ED25519_PRIVATE,
                crate::ssh::tests::ED25519_PUBLIC,
            )
            .unwrap(),
            Entry::new(
                "Example",
                EntryKind::passkey("example.com", "ada", "dXNlcg", "Y3JlZA", "a2V5"),
            ),
            Entry::new(
                "Taxes.pdf",
                EntryKind::file_key(&"Ab".repeat(32), "Taxes.pdf", 1234).unwrap(),
            ),
        ];
        let names = ["card", "identity", "ssh_key", "passkey", "file_key"];
        for (e, name) in entries.iter().zip(names) {
            assert_eq!(e.kind.type_name(), name);
            let json = serde_json::to_value(e).unwrap();
            assert_eq!(json["kind"]["type"], name);
            let back: Entry = serde_json::from_value(json).unwrap();
            assert_eq!(&back, e);
        }
        let EntryKind::Card {
            number,
            expiry,
            brand,
            ..
        } = &entries[0].kind
        else {
            unreachable!()
        };
        assert_eq!(number.expose(), "4242424242424242");
        assert_eq!((expiry.as_str(), brand.as_str()), ("08/30", "visa"));
        assert_eq!(entries[4].primary_secret().expose(), "ab".repeat(32));
        assert!(EntryKind::file_key("abc", "x", 1).is_err());
        let json = serde_json::to_value(&entries[0]).unwrap();
        assert_eq!(json["attachments"][0]["name"], "receipt.pdf");
        assert!(
            serde_json::to_value(&entries[1])
                .unwrap()
                .get("attachments")
                .is_none()
        );
    }

    #[test]
    fn identities_have_no_main_secret() {
        let mut e = Entry::identity("Me", "Ada", "ada@example.com");
        assert!(e.primary_secret().is_empty());
        e.set_primary_secret("ignored");
        assert!(e.primary_secret().is_empty());
        assert!(e.history.is_empty());
        assert_eq!(
            e.field_ref(&FieldRef::parse("email")).as_deref(),
            Some("ada@example.com")
        );
    }

    #[test]
    fn main_secrets_and_history_of_the_new_kinds() {
        let mut card = Entry::card("Visa", "Ada", "4242424242424242", "", "").unwrap();
        card.set_primary_secret("5555555555554444");
        assert_eq!(card.history[0].value.expose(), "4242424242424242");
        let pk = Entry::new("Site", EntryKind::passkey("a.com", "u", "h", "c", "pk"));
        assert_eq!(pk.primary_secret().expose(), "pk");
        let ssh = Entry::ssh_key("K", crate::ssh::tests::ED25519_PRIVATE, "").unwrap();
        assert!(
            ssh.primary_secret()
                .expose()
                .contains("OPENSSH PRIVATE KEY")
        );
    }

    #[test]
    fn card_checks_and_warnings() {
        assert!(EntryKind::card("", "1234", "", "", "").is_err());
        assert!(EntryKind::card("", "4242424242424242", "13/30", "", "").is_err());
        assert!(EntryKind::card("", "4242424242424242", "", "12", "").is_err());
        let ok = EntryKind::card("", "4242424242424242", "", "", "").unwrap();
        assert!(ok.warnings().is_empty());
        let typo = EntryKind::card("", "4242424242424241", "", "", "").unwrap();
        assert_eq!(typo.warnings().len(), 1, "a checksum miss only warns");
    }

    #[test]
    fn a_card_expires_at_the_end_of_its_month() {
        let e = Entry::card("Old", "", "4242424242424242", "01/20", "").unwrap();
        assert!(e.is_expired(Utc::now()));
        assert_eq!(
            e.expiry().unwrap().to_rfc3339(),
            "2020-02-01T00:00:00+00:00"
        );
        let mut later = Entry::card("New", "", "4242424242424242", "01/99", "").unwrap();
        assert!(!later.is_expired(Utc::now()));
        // An earlier expiry date set on the entry wins.
        let soon = Utc::now() - chrono::TimeDelta::days(1);
        later.expires_at = Some(soon);
        assert_eq!(later.expiry(), Some(soon));
    }

    #[test]
    fn search_covers_the_new_kinds_but_not_their_secrets() {
        let mut card =
            Entry::card("Travel", "Ada Lovelace", "4242424242424242", "", "999").unwrap();
        card.add_attachment("statement.pdf", b"x").unwrap();
        assert!(card.matches("lovelace") && card.matches("visa") && card.matches("statement"));
        assert!(!card.matches("4242") && !card.matches("999"));
        let mut id = Entry::identity("Home", "Ada", "ada@example.com");
        if let EntryKind::Identity { city, .. } = &mut id.kind {
            *city = "London".into();
        }
        assert!(id.matches("london") && id.matches("example.com"));
        let ssh = Entry::ssh_key("K", crate::ssh::tests::ED25519_PRIVATE, "").unwrap();
        assert!(ssh.matches("ed25519") && ssh.matches("test@hideos"));
        assert!(!ssh.matches("AAAAC3"), "not the key material");
        let pk = Entry::new("P", EntryKind::passkey("github.com", "octo", "h", "c", "k"));
        assert!(pk.matches("github.com") && pk.matches("octo"));
        let fk = Entry::new(
            "F",
            EntryKind::file_key(&"0".repeat(64), "taxes.pdf", 1).unwrap(),
        );
        assert!(fk.matches("taxes"));
    }
}
