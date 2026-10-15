//! Asks a key's provider whether it still works, using a cheap read-only
//! endpoint. URLs are fixed per provider, so a key never goes anywhere else.
//!
//! Some credentials come in parts (Twilio's Account SID and auth token, an
//! AWS key pair, a Google OAuth client ID and secret). A [`Credential`]
//! carries the entry's custom fields so a check can use the companion value;
//! when it's missing the check says so and sends nothing.

mod sigv4;

use std::fmt;

use base64::Engine;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use hide_core::{Entry, EntryKind, secret::SecretString};
use serde::Serialize;

use crate::{NetError, agent, read_body};

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum KeyStatus {
    Valid {
        /// e.g. the account name the key belongs to.
        detail: Option<String>,
        /// Reported by the provider (GitHub, GitLab, Cloudflare).
        expires_at: Option<DateTime<Utc>>,
        scopes: Option<Vec<String>>,
    },
    /// The provider rejected the key.
    Invalid {
        #[serde(rename = "httpStatus")]
        http_status: u16,
    },
    /// Couldn't tell: offline, rate limited, or an unexpected answer.
    Unknown { reason: String },
}

impl KeyStatus {
    fn valid(detail: Option<String>) -> Self {
        KeyStatus::Valid {
            detail,
            expires_at: None,
            scopes: None,
        }
    }

    fn invalid(http_status: u16) -> Self {
        KeyStatus::Invalid { http_status }
    }

    fn unknown(reason: impl Into<String>) -> Self {
        KeyStatus::Unknown {
            reason: reason.into(),
        }
    }
}

/// A key to check: the entry's main secret plus its custom fields, looked up
/// by name (case-insensitively) when a provider needs a companion value.
/// Values are wiped on drop.
#[derive(Clone, Default)]
pub struct Credential {
    secret: SecretString,
    fields: Vec<(String, SecretString)>,
}

impl Credential {
    pub fn new(secret: impl Into<SecretString>) -> Self {
        Self {
            secret: secret.into(),
            fields: Vec::new(),
        }
    }

    pub fn with_field(mut self, name: impl Into<String>, value: impl Into<SecretString>) -> Self {
        self.fields.push((name.into(), value.into()));
        self
    }

    /// The main secret and custom fields of an API key or token entry;
    /// `None` for other kinds of entry.
    pub fn from_entry(entry: &Entry) -> Option<Self> {
        let secret = match &entry.kind {
            EntryKind::ApiKey { key, .. } => key,
            EntryKind::Token { token, .. } => token,
            _ => return None,
        };
        Some(Self {
            secret: secret.clone(),
            fields: entry
                .fields
                .iter()
                .map(|f| (f.name.clone(), f.value.clone()))
                .collect(),
        })
    }

    pub fn secret(&self) -> &str {
        self.secret.expose().trim()
    }

    /// A companion value by name; blank values count as missing.
    pub fn field(&self, name: &str) -> Option<&str> {
        let name = name.trim();
        self.fields
            .iter()
            .find(|(n, _)| n.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.expose().trim())
            .filter(|v| !v.is_empty())
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential")
            .field("secret", &"***")
            .field(
                "fields",
                &self.fields.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Method {
    Get,
    Post,
}

#[derive(Clone, Copy)]
enum Auth {
    /// `Authorization: Bearer <secret>`.
    Bearer,
    /// `Authorization: <scheme><secret>`, e.g. `Bot ` for Discord, or nothing
    /// for Linear's personal keys.
    Scheme(&'static str),
    /// `<header>: <secret>`.
    Header(&'static str),
    /// HTTP Basic with a fixed user name and the secret as password.
    BasicUser(&'static str),
    /// HTTP Basic with the companion field as user and the secret as password.
    BasicField,
    /// The secret travels in the URL (`{secret}`) or the body, not a header.
    None,
    /// AWS Signature Version 4 with the companion field as the secret key.
    SigV4 {
        region: &'static str,
        service: &'static str,
    },
}

/// A part of a form body.
#[derive(Clone, Copy)]
enum Part {
    Text(&'static str),
    Secret,
    Field,
}

#[derive(Clone, Copy)]
enum Body {
    Empty,
    Json(&'static str),
    Form(&'static [(&'static str, Part)]),
}

/// A shape check run before anything is sent.
#[derive(Clone, Copy)]
struct Format {
    ok: fn(&str) -> bool,
    /// Completes "doesn't look like …".
    expected: &'static str,
}

/// A custom field the check needs beside the main secret.
#[derive(Clone, Copy)]
struct Companion {
    field: &'static str,
    format: Option<Format>,
}

struct Check {
    provider: &'static str,
    method: Method,
    /// Fixed scheme and host. The path may hold `{secret}` or `{field}`, which
    /// are only filled in after passing `secret_format` or the companion's
    /// format, so nothing else can end up in the URL.
    url: &'static str,
    auth: Auth,
    headers: &'static [(&'static str, &'static str)],
    body: Body,
    companion: Option<Companion>,
    secret_format: Option<Format>,
    /// JSON pointer to a human-readable detail such as the account name.
    detail: &'static str,
}

impl Check {
    const fn get(provider: &'static str, url: &'static str, auth: Auth) -> Self {
        Check {
            provider,
            method: Method::Get,
            url,
            auth,
            headers: &[],
            body: Body::Empty,
            companion: None,
            secret_format: None,
            detail: "",
        }
    }

    const fn post(provider: &'static str, url: &'static str, auth: Auth, body: Body) -> Self {
        let mut c = Self::get(provider, url, auth);
        c.method = Method::Post;
        c.body = body;
        c
    }

    const fn headers(mut self, headers: &'static [(&'static str, &'static str)]) -> Self {
        self.headers = headers;
        self
    }

    const fn detail(mut self, pointer: &'static str) -> Self {
        self.detail = pointer;
        self
    }

    const fn needs(mut self, field: &'static str, format: Option<Format>) -> Self {
        self.companion = Some(Companion { field, format });
        self
    }

    const fn secret_format(mut self, format: Format) -> Self {
        self.secret_format = Some(format);
        self
    }
}

use Auth::{Bearer, Header};

const CHECKS: &[Check] = &[
    Check::get(
        "anthropic",
        "https://api.anthropic.com/v1/models",
        Header("x-api-key"),
    )
    .headers(&[("anthropic-version", "2023-06-01")]),
    Check::get("openai", "https://api.openai.com/v1/models", Bearer),
    Check::get("openrouter", "https://openrouter.ai/api/v1/key", Bearer).detail("/data/label"),
    Check::get("groq", "https://api.groq.com/openai/v1/models", Bearer),
    Check::get("mistral", "https://api.mistral.ai/v1/models", Bearer),
    Check::get("xai", "https://api.x.ai/v1/models", Bearer),
    Check::get("github", "https://api.github.com/user", Bearer).headers(&[
        ("Accept", "application/vnd.github+json"),
        ("X-GitHub-Api-Version", "2022-11-28"),
    ]),
    Check::get(
        "gitlab",
        "https://gitlab.com/api/v4/personal_access_tokens/self",
        Header("PRIVATE-TOKEN"),
    ),
    Check::get(
        "huggingface",
        "https://huggingface.co/api/whoami-v2",
        Bearer,
    )
    .detail("/name"),
    Check::get("stripe", "https://api.stripe.com/v1/balance", Bearer),
    Check::get("slack", "https://slack.com/api/auth.test", Bearer),
    Check::get("npm", "https://registry.npmjs.org/-/whoami", Bearer).detail("/username"),
    Check::get(
        "digitalocean",
        "https://api.digitalocean.com/v2/account",
        Bearer,
    )
    .detail("/account/email"),
    Check::get("vercel", "https://api.vercel.com/v2/user", Bearer).detail("/user/username"),
    Check::get(
        "cloudflare",
        "https://api.cloudflare.com/client/v4/user/tokens/verify",
        Bearer,
    ),
    Check::get("notion", "https://api.notion.com/v1/users/me", Bearer)
        .headers(&[("Notion-Version", "2022-06-28")])
        .detail("/name"),
    Check::get("sendgrid", "https://api.sendgrid.com/v3/scopes", Bearer),
    // Personal API keys go in Authorization without a scheme.
    Check::post(
        "linear",
        "https://api.linear.app/graphql",
        Auth::Scheme(""),
        Body::Json(r#"{"query":"{ viewer { name } }"}"#),
    )
    .detail("/data/viewer/name"),
    Check::get("deepseek", "https://api.deepseek.com/user/balance", Bearer),
    Check::get("together", "https://api.together.ai/v1/models", Bearer),
    Check::get("fireworks", "https://api.fireworks.ai/v1/accounts", Bearer)
        .detail("/accounts/0/displayName"),
    Check::get("replicate", "https://api.replicate.com/v1/account", Bearer).detail("/username"),
    Check::get(
        "elevenlabs",
        "https://api.elevenlabs.io/v1/user",
        Header("xi-api-key"),
    ),
    // Answers 200 with `"valid": false` for a bad key.
    Check::post(
        "cohere",
        "https://api.cohere.com/v1/check-api-key",
        Bearer,
        Body::Json("{}"),
    ),
    Check::get("netlify", "https://api.netlify.com/api/v1/user", Bearer).detail("/email"),
    Check::get("render", "https://api.render.com/v1/owners?limit=1", Bearer)
        .detail("/0/owner/name"),
    Check::get("heroku", "https://api.heroku.com/account", Bearer)
        .headers(&[("Accept", "application/vnd.heroku+json; version=3")])
        .detail("/email"),
    Check::get("sentry", "https://sentry.io/api/0/organizations/", Bearer).detail("/0/name"),
    Check::get(
        "circleci",
        "https://circleci.com/api/v2/me",
        Header("Circle-Token"),
    )
    .detail("/login"),
    Check::get("supabase", "https://api.supabase.com/v1/projects", Bearer),
    Check::get(
        "discord",
        "https://discord.com/api/v10/users/@me",
        Auth::Scheme("Bot "),
    )
    // Discord asks bots to identify themselves this way.
    .headers(&[(
        "User-Agent",
        concat!("DiscordBot (HideOS, ", env!("CARGO_PKG_VERSION"), ")"),
    )])
    .detail("/username"),
    // Telegram only takes the token in the path. It's still only sent to
    // api.telegram.org: the host is fixed above, and the token must match
    // `digits:[A-Za-z0-9_-]{30,}` first, so it can't add a `/`, `?`, `#`, `@`
    // or `..` that would change where the request goes.
    Check::get(
        "telegram",
        "https://api.telegram.org/bot{secret}/getMe",
        Auth::None,
    )
    .secret_format(TELEGRAM_TOKEN),
    // No body and no Content-Type, as in Dropbox's own example.
    Check::post(
        "dropbox",
        "https://api.dropboxapi.com/2/users/get_current_account",
        Bearer,
        Body::Empty,
    )
    .detail("/name/display_name"),
    Check::get(
        "mailgun",
        "https://api.mailgun.net/v4/domains?limit=1",
        Auth::BasicUser("api"),
    ),
    Check::get("resend", "https://api.resend.com/domains", Bearer).detail("/data/0/name"),
    Check::get(
        "postmark",
        "https://api.postmarkapp.com/server",
        Header("X-Postmark-Server-Token"),
    )
    .headers(&[("Accept", "application/json")])
    .detail("/Name"),
    // Credentials with a companion field.
    //
    // A bogus refresh token makes Google authenticate the client first:
    // `invalid_client` means the ID or secret is wrong, `invalid_grant` means
    // they're fine and only the (made-up) token was refused. Nothing is created.
    Check::post(
        "google_oauth",
        "https://oauth2.googleapis.com/token",
        Auth::None,
        Body::Form(&[
            ("client_id", Part::Field),
            ("client_secret", Part::Secret),
            ("grant_type", Part::Text("refresh_token")),
            ("refresh_token", Part::Text("hideos-validity-check")),
        ]),
    )
    .needs("Client ID", Some(GOOGLE_CLIENT_ID)),
    Check::get(
        "google",
        "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1",
        Header("x-goog-api-key"),
    ),
    Check::get(
        "twilio",
        "https://api.twilio.com/2010-04-01/Accounts/{field}.json",
        Auth::BasicField,
    )
    .needs("Account SID", Some(TWILIO_SID))
    .detail("/friendly_name"),
    Check::post(
        "aws",
        "https://sts.amazonaws.com/",
        Auth::SigV4 {
            region: "us-east-1",
            service: "sts",
        },
        Body::Form(&[
            ("Action", Part::Text("GetCallerIdentity")),
            ("Version", Part::Text("2011-06-15")),
        ]),
    )
    .needs("Secret access key", None)
    .secret_format(AWS_ACCESS_KEY_ID),
];

const GOOGLE_CLIENT_ID: Format = Format {
    ok: |v| {
        v.strip_suffix(".apps.googleusercontent.com")
            .is_some_and(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    },
    expected: "a Google client ID (…apps.googleusercontent.com)",
};

const TWILIO_SID: Format = Format {
    ok: is_twilio_sid,
    expected: "a Twilio Account SID (AC followed by 32 hex characters)",
};

const AWS_ACCESS_KEY_ID: Format = Format {
    ok: |v| {
        v.len() == 20
            && (v.starts_with("AKIA") || v.starts_with("ASIA"))
            && v.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    },
    expected: "an AWS access key ID (AKIA… or ASIA…, 20 characters)",
};

const TELEGRAM_TOKEN: Format = Format {
    ok: is_telegram_token,
    expected: "a Telegram bot token (digits, a colon, then 30 or more letters, digits, - or _)",
};

fn is_twilio_sid(v: &str) -> bool {
    v.len() == 34 && v.starts_with("AC") && v[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// `^\d+:[A-Za-z0-9_-]{30,}$`
fn is_telegram_token(v: &str) -> bool {
    let Some((id, rest)) = v.split_once(':') else {
        return false;
    };
    !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_digit())
        && rest.len() >= 30
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The optional field holding an AWS session token for temporary keys.
const AWS_SESSION_TOKEN: &str = "Session token";

fn find(provider: &str) -> Option<&'static Check> {
    let id = hide_core::templates::for_provider(provider)?.id;
    CHECKS.iter().find(|c| c.provider == id)
}

/// The catalog id for `provider` (by id or display name) if it can be checked.
pub fn supported(provider: &str) -> Option<&'static str> {
    find(provider).map(|c| c.provider)
}

/// Asks the provider about `credential`. Sends nothing when the provider
/// isn't supported or a companion value it needs is missing.
pub fn check(provider: &str, credential: &Credential) -> KeyStatus {
    let Some(check) = find(provider) else {
        return KeyStatus::unknown(format!("HideOS can't check {provider} keys"));
    };
    let request = match prepare(check, credential, Utc::now()) {
        Ok(request) => request,
        Err(reason) => return KeyStatus::Unknown { reason },
    };
    match send(&request) {
        Ok((status, headers, body)) => classify(check.provider, status, &headers, &body),
        Err(e) => KeyStatus::Unknown { reason: e.0 },
    }
}

/// A request ready to send. No `Debug`: it holds the secret.
struct Request {
    method: Method,
    url: String,
    headers: Vec<(&'static str, String)>,
    body: Option<String>,
}

/// Builds the request, or says why it can't be sent.
fn prepare(check: &Check, credential: &Credential, now: DateTime<Utc>) -> Result<Request, String> {
    let secret = credential.secret();
    if secret.is_empty() {
        return Err("the entry has no key to check".into());
    }
    if let Some(format) = check.secret_format
        && !(format.ok)(secret)
    {
        return Err(format!("this doesn't look like {}", format.expected));
    }
    let field = match check.companion {
        None => "",
        Some(companion) => {
            let Some(value) = credential.field(companion.field) else {
                return Err(format!(
                    "Add the entry's {} field to check it",
                    companion.field
                ));
            };
            if let Some(format) = companion.format
                && !(format.ok)(value)
            {
                return Err(format!(
                    "the {} field doesn't look like {}",
                    companion.field, format.expected
                ));
            }
            value
        }
    };

    let url = check
        .url
        .replace("{secret}", secret)
        .replace("{field}", field);
    let mut headers: Vec<(&'static str, String)> = check
        .headers
        .iter()
        .map(|(k, v)| (*k, (*v).to_owned()))
        .collect();
    let body = match check.body {
        Body::Empty => None,
        Body::Json(json) => {
            headers.push(("Content-Type", "application/json".into()));
            Some(json.to_owned())
        }
        Body::Form(parts) => {
            let content_type = match check.auth {
                // Signed, so it must be exactly what's sent.
                Auth::SigV4 { .. } => "application/x-www-form-urlencoded; charset=utf-8",
                _ => "application/x-www-form-urlencoded",
            };
            headers.push(("Content-Type", content_type.into()));
            Some(
                parts
                    .iter()
                    .map(|(name, part)| {
                        let value = match part {
                            Part::Text(t) => t,
                            Part::Secret => secret,
                            Part::Field => field,
                        };
                        format!("{}={}", form_encode(name), form_encode(value))
                    })
                    .collect::<Vec<_>>()
                    .join("&"),
            )
        }
    };

    match check.auth {
        Auth::Bearer => headers.push(("Authorization", format!("Bearer {secret}"))),
        Auth::Scheme(scheme) => headers.push(("Authorization", format!("{scheme}{secret}"))),
        Auth::Header(name) => headers.push((name, secret.to_owned())),
        Auth::BasicUser(user) => headers.push(("Authorization", basic(user, secret))),
        Auth::BasicField => headers.push(("Authorization", basic(field, secret))),
        Auth::None => {}
        Auth::SigV4 { region, service } => {
            let session_token = credential.field(AWS_SESSION_TOKEN);
            if secret.starts_with("ASIA") && session_token.is_none() {
                return Err(format!(
                    "Temporary (ASIA…) keys also need a {AWS_SESSION_TOKEN} field to be checked"
                ));
            }
            let host = url
                .strip_prefix("https://")
                .and_then(|rest| rest.split('/').next())
                .unwrap_or_default()
                .to_owned();
            let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
            headers.push(("X-Amz-Date", amz_date.clone()));
            if let Some(token) = session_token {
                headers.push(("X-Amz-Security-Token", token.to_owned()));
            }
            let mut signed: Vec<(&str, &str)> = vec![("Host", host.as_str())];
            signed.extend(headers.iter().map(|(k, v)| (*k, v.as_str())));
            let signer = sigv4::Signer {
                access_key: secret,
                secret_key: field,
                region,
                service,
                amz_date: &amz_date,
            };
            let authorization = signer.authorization(&sigv4::Request {
                method: if check.method == Method::Post {
                    "POST"
                } else {
                    "GET"
                },
                path: "/",
                query: "",
                headers: &signed,
                payload: body.as_deref().unwrap_or_default().as_bytes(),
            });
            headers.push(("Authorization", authorization));
        }
    }

    Ok(Request {
        method: check.method,
        url,
        headers,
        body,
    })
}

fn basic(user: &str, password: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {encoded}")
}

/// `application/x-www-form-urlencoded` value encoding (RFC 3986 unreserved
/// characters pass through, which also suits SigV4).
fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

type Headers = Vec<(String, String)>;

fn send(request: &Request) -> Result<(u16, Headers, String), NetError> {
    let agent = agent();
    let mut response = match request.method {
        Method::Get => {
            let mut builder = agent.get(&request.url);
            for (name, value) in &request.headers {
                builder = builder.header(*name, value.as_str());
            }
            builder.call()?
        }
        Method::Post => {
            let mut builder = agent.post(&request.url);
            for (name, value) in &request.headers {
                builder = builder.header(*name, value.as_str());
            }
            match &request.body {
                Some(body) => builder.send(body.as_str())?,
                None => builder.send_empty()?,
            }
        }
    };
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_ascii_lowercase(), v.to_str().ok()?.to_owned())))
        .collect();
    let body = read_body(&mut response).unwrap_or_default();
    Ok((status, headers, body))
}

fn header<'a>(headers: &'a Headers, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// A string or number at a JSON pointer, as text.
fn text_at(json: &serde_json::Value, pointer: &str) -> Option<String> {
    if pointer.is_empty() {
        return None;
    }
    match json.pointer(pointer)? {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The `reason` codes in a Google API error's `details`.
fn google_reasons(json: &serde_json::Value) -> Vec<&str> {
    let mut reasons: Vec<&str> = json["error"]["details"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| d["reason"].as_str())
        .collect();
    if let Some(status) = json["error"]["status"].as_str() {
        reasons.push(status);
    }
    reasons
}

/// An AWS error code or result field from an XML answer.
fn xml_text(body: &str, tag: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(body).ok()?;
    doc.descendants()
        .find(|n| n.has_tag_name(tag))
        .and_then(|n| n.text())
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
}

/// Turns a provider's answer into a status. Pure, so it's unit-testable.
fn classify(provider: &str, status: u16, headers: &Headers, body: &str) -> KeyStatus {
    let json: serde_json::Value = serde_json::from_str(body).unwrap_or_default();

    // Providers whose failures don't follow "401/403 means rejected".
    match provider {
        "google_oauth" => {
            return match json["error"].as_str() {
                // The client authenticated; only the made-up refresh token
                // (or, for `unauthorized_client`, the grant type) was refused.
                Some("invalid_grant" | "unauthorized_client") => {
                    KeyStatus::valid(Some("client ID and secret accepted".into()))
                }
                Some("invalid_client" | "deleted_client" | "disabled_client") => {
                    KeyStatus::invalid(status)
                }
                Some(other) => KeyStatus::unknown(format!("Google answered {other}")),
                None if status == 429 => KeyStatus::unknown("rate limited; try again later"),
                None => KeyStatus::unknown(format!("Google answered HTTP {status}")),
            };
        }
        "google" if !(200..=299).contains(&status) => {
            let reasons = google_reasons(&json);
            let has = |r: &str| reasons.contains(&r);
            let leaked = json["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("reported as leaked"));
            if has("API_KEY_INVALID") || leaked || status == 401 {
                return KeyStatus::invalid(status);
            }
            // Google matched the key to a project (otherwise it says
            // API_KEY_INVALID), so the key exists; it just can't call Gemini,
            // which is fine for a key meant for Maps, Firebase and so on.
            if has("SERVICE_DISABLED") || has("API_KEY_SERVICE_BLOCKED") {
                return KeyStatus::valid(Some(
                    "the key exists, but the Generative Language API isn't enabled for it".into(),
                ));
            }
            if reasons.iter().any(|r| r.ends_with("_BLOCKED")) {
                return KeyStatus::valid(Some(
                    "the key exists, but its restrictions block use from this computer".into(),
                ));
            }
            if status == 429 {
                return KeyStatus::unknown("rate limited; try again later");
            }
            // e.g. BILLING_DISABLED or CONSUMER_SUSPENDED: about the project,
            // not the key.
            return KeyStatus::unknown(match reasons.first() {
                Some(reason) => format!("Google answered {reason}"),
                None => format!("Google answered HTTP {status}"),
            });
        }
        "aws" if !(200..=299).contains(&status) => {
            return match xml_text(body, "Code").as_deref() {
                Some(
                    "InvalidClientTokenId"
                    | "SignatureDoesNotMatch"
                    | "ExpiredToken"
                    | "ExpiredTokenException"
                    | "UnrecognizedClientException",
                ) => KeyStatus::invalid(status),
                Some("Throttling") => KeyStatus::unknown("rate limited; try again later"),
                Some("RequestExpired" | "SignatureExpired") => {
                    KeyStatus::unknown("AWS says the request was too old; is the clock right?")
                }
                Some(code) => KeyStatus::unknown(format!("AWS answered {code}")),
                None if status == 403 => KeyStatus::invalid(status),
                None => KeyStatus::unknown(format!("AWS answered HTTP {status}")),
            };
        }
        // Resend sending-only keys can't list domains, but they work.
        "resend" if status == 401 && json["name"] == "restricted_api_key" => {
            return KeyStatus::valid(Some("restricted to sending emails".into()));
        }
        "resend" if status == 400 && json["name"] == "validation_error" => {
            return KeyStatus::invalid(status);
        }
        // Both document 403 as "authenticated, but missing a permission".
        "sentry" if status == 403 => {
            return KeyStatus::valid(Some("the token can't list organizations (org:read)".into()));
        }
        "supabase" if status == 403 => {
            return KeyStatus::valid(Some("the token can't list projects".into()));
        }
        // Mailgun's 401 also covers keys used from outside an IP allowlist and
        // domain sending keys, which can only send, so it doesn't prove much.
        "mailgun" if status == 401 => {
            return KeyStatus::unknown(
                "Mailgun refused it: the key is wrong or revoked, IP-restricted, or a domain sending key",
            );
        }
        "mailgun" if status == 403 => {
            return KeyStatus::valid(Some("the key can't list domains".into()));
        }
        // A malformed or unknown bot token can get 404 rather than 401.
        "telegram" if status == 404 => return KeyStatus::invalid(status),
        // Linear signals rate limiting with 400 rather than 429.
        "linear" if status == 400 => {
            let limited = json["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|e| e["extensions"]["code"] == "RATELIMITED");
            return KeyStatus::unknown(if limited {
                "rate limited; try again later"
            } else {
                "Linear answered HTTP 400"
            });
        }
        _ => {}
    }

    match status {
        401 | 403 => return KeyStatus::invalid(status),
        429 => return KeyStatus::unknown("rate limited; try again later"),
        200..=299 => {}
        other => return KeyStatus::unknown(format!("the provider answered HTTP {other}")),
    }

    match provider {
        // Slack and Cloudflare answer 200 even for bad tokens.
        "slack" if json["ok"] != true => KeyStatus::invalid(status),
        "slack" => KeyStatus::valid(json["user"].as_str().map(str::to_owned)),
        "cloudflare" if json["success"] != true || json["result"]["status"] != "active" => {
            KeyStatus::invalid(status)
        }
        "cloudflare" => KeyStatus::Valid {
            detail: None,
            expires_at: json["result"]["expires_on"].as_str().and_then(parse_time),
            scopes: None,
        },
        "github" => KeyStatus::Valid {
            detail: json["login"].as_str().map(|l| format!("@{l}")),
            // e.g. "2026-11-01 00:00:00 UTC"; absent for tokens without expiry.
            expires_at: header(headers, "github-authentication-token-expiration")
                .and_then(parse_time),
            // Only classic tokens report scopes.
            scopes: header(headers, "x-oauth-scopes").map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_owned())
                    .filter(|x| !x.is_empty())
                    .collect()
            }),
        },
        "gitlab" => KeyStatus::Valid {
            detail: json["name"].as_str().map(str::to_owned),
            expires_at: json["expires_at"].as_str().and_then(parse_time),
            scopes: json["scopes"].as_array().map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect()
            }),
        },
        "twilio" => {
            let name = text_at(&json, "/friendly_name");
            match json["status"].as_str() {
                Some("active") | None => KeyStatus::valid(name),
                Some(other) => KeyStatus::valid(Some(match name {
                    Some(name) => format!("{name} ({other})"),
                    None => format!("account {other}"),
                })),
            }
        }
        "aws" => KeyStatus::valid(xml_text(body, "Arn")),
        // GraphQL can answer 200 with only errors.
        "linear" if json["data"]["viewer"].is_null() => {
            let codes: Vec<&str> = json["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|e| e["extensions"]["code"].as_str())
                .collect();
            if codes.contains(&"AUTHENTICATION_ERROR") {
                KeyStatus::invalid(status)
            } else {
                KeyStatus::unknown("Linear didn't say who the key belongs to")
            }
        }
        "cohere" if json["valid"] != true => KeyStatus::invalid(status),
        "telegram" if json["ok"] != true => KeyStatus::invalid(status),
        "telegram" => KeyStatus::valid(
            text_at(&json, "/result/username")
                .map(|u| format!("@{u}"))
                .or_else(|| text_at(&json, "/result/first_name")),
        ),
        "mailgun" => KeyStatus::valid(json["total_count"].as_u64().map(|n| plural(n, "domain"))),
        "supabase" => KeyStatus::valid(
            json.as_array()
                .map(|projects| plural(projects.len() as u64, "project")),
        ),
        "deepseek" => KeyStatus::valid(match json["balance_infos"].get(0) {
            Some(b) => match (b["total_balance"].as_str(), b["currency"].as_str()) {
                (Some(amount), Some(currency)) => Some(format!("balance {amount} {currency}")),
                _ => None,
            },
            None if json["is_available"] == false => Some("no balance left".into()),
            None => None,
        }),
        "elevenlabs" => {
            KeyStatus::valid(text_at(&json, "/first_name").or_else(|| {
                text_at(&json, "/subscription/tier").map(|tier| format!("{tier} plan"))
            }))
        }
        _ => {
            let pointer = CHECKS
                .iter()
                .find(|c| c.provider == provider)
                .map_or("", |c| c.detail);
            KeyStatus::valid(text_at(&json, pointer))
        }
    }
}

fn plural(n: u64, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// Accepts RFC 3339, `YYYY-MM-DD HH:MM:SS UTC` (GitHub) and `YYYY-MM-DD` (GitLab).
fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    if let Ok(t) = NaiveDateTime::parse_from_str(s.trim_end_matches(" UTC"), "%Y-%m-%d %H:%M:%S") {
        return Some(t.and_utc());
    }
    if let Ok(t) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S %z") {
        return Some(t.with_timezone(&Utc));
    }
    NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(23, 59, 59))
        .map(|t| t.and_utc())
}

#[cfg(test)]
mod tests;
