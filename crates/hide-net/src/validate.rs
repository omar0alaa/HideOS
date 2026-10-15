//! Asks a key's provider whether it still works, using a cheap read-only
//! endpoint. URLs are fixed per provider, so a key never goes anywhere else.

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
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
}

#[derive(Clone, Copy)]
enum Auth {
    Bearer,
    Header(&'static str),
}

struct Check {
    provider: &'static str,
    url: &'static str,
    auth: Auth,
    extra: &'static [(&'static str, &'static str)],
}

const fn c(
    provider: &'static str,
    url: &'static str,
    auth: Auth,
    extra: &'static [(&'static str, &'static str)],
) -> Check {
    Check {
        provider,
        url,
        auth,
        extra,
    }
}

const CHECKS: &[Check] = &[
    c(
        "anthropic",
        "https://api.anthropic.com/v1/models",
        Auth::Header("x-api-key"),
        &[("anthropic-version", "2023-06-01")],
    ),
    c(
        "openai",
        "https://api.openai.com/v1/models",
        Auth::Bearer,
        &[],
    ),
    c(
        "openrouter",
        "https://openrouter.ai/api/v1/key",
        Auth::Bearer,
        &[],
    ),
    c(
        "groq",
        "https://api.groq.com/openai/v1/models",
        Auth::Bearer,
        &[],
    ),
    c(
        "mistral",
        "https://api.mistral.ai/v1/models",
        Auth::Bearer,
        &[],
    ),
    c("xai", "https://api.x.ai/v1/models", Auth::Bearer, &[]),
    c(
        "github",
        "https://api.github.com/user",
        Auth::Bearer,
        &[
            ("Accept", "application/vnd.github+json"),
            ("X-GitHub-Api-Version", "2022-11-28"),
        ],
    ),
    c(
        "gitlab",
        "https://gitlab.com/api/v4/personal_access_tokens/self",
        Auth::Header("PRIVATE-TOKEN"),
        &[],
    ),
    c(
        "huggingface",
        "https://huggingface.co/api/whoami-v2",
        Auth::Bearer,
        &[],
    ),
    c(
        "stripe",
        "https://api.stripe.com/v1/balance",
        Auth::Bearer,
        &[],
    ),
    c(
        "slack",
        "https://slack.com/api/auth.test",
        Auth::Bearer,
        &[],
    ),
    c(
        "npm",
        "https://registry.npmjs.org/-/whoami",
        Auth::Bearer,
        &[],
    ),
    c(
        "digitalocean",
        "https://api.digitalocean.com/v2/account",
        Auth::Bearer,
        &[],
    ),
    c(
        "vercel",
        "https://api.vercel.com/v2/user",
        Auth::Bearer,
        &[],
    ),
    c(
        "cloudflare",
        "https://api.cloudflare.com/client/v4/user/tokens/verify",
        Auth::Bearer,
        &[],
    ),
    c(
        "notion",
        "https://api.notion.com/v1/users/me",
        Auth::Bearer,
        &[("Notion-Version", "2022-06-28")],
    ),
    c(
        "sendgrid",
        "https://api.sendgrid.com/v3/scopes",
        Auth::Bearer,
        &[],
    ),
];

/// The catalog id for `provider` (by id or display name) if it can be checked.
pub fn supported(provider: &str) -> Option<&'static str> {
    let id = hide_core::templates::for_provider(provider)?.id;
    CHECKS.iter().find(|c| c.provider == id).map(|c| c.provider)
}

pub fn check(provider: &str, secret: &str) -> KeyStatus {
    let Some(check) = supported(provider).and_then(|id| CHECKS.iter().find(|c| c.provider == id))
    else {
        return KeyStatus::Unknown {
            reason: format!("HideOS can't check {provider} keys"),
        };
    };
    match send(check, secret.trim()) {
        Ok((status, headers, body)) => classify(check.provider, status, &headers, &body),
        Err(e) => KeyStatus::Unknown { reason: e.0 },
    }
}

type Headers = Vec<(String, String)>;

fn send(check: &Check, secret: &str) -> Result<(u16, Headers, String), NetError> {
    let mut request = agent().get(check.url);
    request = match check.auth {
        Auth::Bearer => request.header("Authorization", format!("Bearer {secret}")),
        Auth::Header(name) => request.header(name, secret),
    };
    for (name, value) in check.extra {
        request = request.header(*name, *value);
    }
    let mut response = request.call()?;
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

/// Turns a provider's answer into a status. Pure, so it's unit-testable.
fn classify(provider: &str, status: u16, headers: &Headers, body: &str) -> KeyStatus {
    let json: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    match status {
        401 | 403 => {
            return KeyStatus::Invalid {
                http_status: status,
            };
        }
        429 => {
            return KeyStatus::Unknown {
                reason: "rate limited; try again later".into(),
            };
        }
        200..=299 => {}
        other => {
            return KeyStatus::Unknown {
                reason: format!("the provider answered HTTP {other}"),
            };
        }
    }

    match provider {
        // Slack and Cloudflare answer 200 even for bad tokens.
        "slack" if json["ok"] != true => KeyStatus::Invalid {
            http_status: status,
        },
        "slack" => KeyStatus::valid(json["user"].as_str().map(str::to_owned)),
        "cloudflare" if json["success"] != true || json["result"]["status"] != "active" => {
            KeyStatus::Invalid {
                http_status: status,
            }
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
        "huggingface" | "notion" => KeyStatus::valid(json["name"].as_str().map(str::to_owned)),
        "npm" => KeyStatus::valid(json["username"].as_str().map(str::to_owned)),
        "openrouter" => KeyStatus::valid(json["data"]["label"].as_str().map(str::to_owned)),
        _ => KeyStatus::valid(None),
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
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Headers {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn every_checked_provider_is_in_the_catalog_and_uses_https() {
        for c in CHECKS {
            assert!(
                hide_core::templates::for_provider(c.provider).is_some(),
                "{}",
                c.provider
            );
            assert!(c.url.starts_with("https://"), "{}", c.provider);
        }
        assert_eq!(supported("GitHub"), Some("github"));
        assert_eq!(supported("aws"), None);
        assert_eq!(supported("made-up"), None);
    }

    #[test]
    fn status_codes() {
        assert_eq!(
            classify("openai", 401, &h(&[]), ""),
            KeyStatus::Invalid { http_status: 401 }
        );
        assert_eq!(
            classify("openai", 200, &h(&[]), "{}"),
            KeyStatus::valid(None)
        );
        assert!(matches!(
            classify("openai", 429, &h(&[]), ""),
            KeyStatus::Unknown { .. }
        ));
        assert!(matches!(
            classify("openai", 500, &h(&[]), ""),
            KeyStatus::Unknown { .. }
        ));
    }

    #[test]
    fn github_reads_expiry_and_scopes_from_headers() {
        let status = classify(
            "github",
            200,
            &h(&[
                (
                    "github-authentication-token-expiration",
                    "2026-11-01 00:00:00 UTC",
                ),
                ("x-oauth-scopes", "repo, workflow"),
            ]),
            r#"{"login":"octocat"}"#,
        );
        match status {
            KeyStatus::Valid {
                detail,
                expires_at,
                scopes,
            } => {
                assert_eq!(detail.as_deref(), Some("@octocat"));
                assert_eq!(
                    expires_at.unwrap().to_rfc3339(),
                    "2026-11-01T00:00:00+00:00"
                );
                assert_eq!(scopes.unwrap(), ["repo", "workflow"]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn body_checked_providers() {
        assert_eq!(
            classify(
                "slack",
                200,
                &h(&[]),
                r#"{"ok":false,"error":"invalid_auth"}"#
            ),
            KeyStatus::Invalid { http_status: 200 }
        );
        assert!(matches!(
            classify("slack", 200, &h(&[]), r#"{"ok":true,"user":"me"}"#),
            KeyStatus::Valid { .. }
        ));
        assert_eq!(
            classify(
                "cloudflare",
                200,
                &h(&[]),
                r#"{"success":true,"result":{"status":"disabled"}}"#
            ),
            KeyStatus::Invalid { http_status: 200 }
        );
        match classify(
            "gitlab",
            200,
            &h(&[]),
            r#"{"name":"ci","expires_at":"2026-12-31","scopes":["api"]}"#,
        ) {
            KeyStatus::Valid {
                expires_at, scopes, ..
            } => {
                assert_eq!(expires_at.unwrap().date_naive().to_string(), "2026-12-31");
                assert_eq!(scopes.unwrap(), ["api"]);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unsupported_providers_are_unknown_without_a_request() {
        assert!(matches!(check("aws", "AKIA..."), KeyStatus::Unknown { .. }));
    }
}
