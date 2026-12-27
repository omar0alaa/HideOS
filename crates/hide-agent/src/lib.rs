//! The HideOS agent protocol.
//!
//! While the desktop app is unlocked it serves a named pipe that only the
//! current Windows user can open. The `hide` CLI sends one JSON request per
//! connection and gets one JSON response back. Anything that returns a secret
//! needs the user's approval in the app.
//!
//! The browser extension's requests ride the same pipe, relayed by
//! `hideos-native-host`; see [`browser`].
//!
//! The app can also be an SSH agent, on pipes of its own; see [`ssh`].

pub mod browser;
pub mod client;
#[cfg(all(windows, feature = "server"))]
pub mod server;
pub mod ssh;
#[cfg(all(windows, feature = "server"))]
pub mod ssh_server;
#[cfg(windows)]
mod win;

mod client_info;
pub use client_info::{ClientInfo, HangUp};

pub use browser::{BrowserOp, BrowserResult};
use hide_core::{EnvSpec, SecretString};
pub use hide_core::{Field, FieldRef};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u32 = 2;
/// Caps a single message so a misbehaving peer can't make us buffer forever.
pub const MAX_MESSAGE_LEN: u64 = 1 << 20;
/// Overrides the pipe name, e.g. for tests or a second vault.
pub const PIPE_ENV: &str = "HIDE_AGENT_PIPE";

/// `\\.\pipe\hideos-agent-<username>`, or `$HIDE_AGENT_PIPE`.
pub fn pipe_name() -> String {
    if let Some(name) = std::env::var(PIPE_ENV).ok().filter(|s| !s.is_empty()) {
        return name;
    }
    let user: String = std::env::var("USERNAME")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    format!(r"\\.\pipe\hideos-agent-{user}")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub v: u32,
    pub request: Request,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Whether the app is unlocked and which vault it has open.
    Status,
    /// Variables for `hide run` / `hide env`.
    Env {
        source: EnvSource,
        #[serde(default)]
        context: Context,
    },
    /// One field of one entry, for `hide get`.
    Get {
        entry: String,
        field: FieldRef,
        #[serde(default)]
        context: Context,
    },
    /// From the browser extension, via the native host.
    Browser {
        /// What the native host knows about its caller: Chrome's calling
        /// origin, or Firefox's add-on ID. Reported, so informational only.
        browser: String,
        /// The pairing token, for every op but `hello`, `pair` and `open_app`.
        #[serde(default)]
        token: Option<SecretString>,
        op: BrowserOp,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvSource {
    Spec(EnvSpec),
    /// The app reads and parses this `.hideos` file itself rather than
    /// trusting a client's copy.
    Project {
        path: String,
    },
}

/// Shown in the approval dialog. Reported by the client, so informational only.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Context {
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status {
        unlocked: bool,
        vault_path: String,
        app_version: String,
    },
    Env {
        vars: Vec<EnvVar>,
    },
    Secret {
        title: String,
        value: SecretString,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
    /// The answer to a [`Request::Browser`].
    Browser {
        result: BrowserResult,
    },
}

impl Response {
    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Response::Error {
            code,
            message: message.into(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub value: SecretString,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Locked,
    Denied,
    NotFound,
    Invalid,
    Timeout,
    Unsupported,
    Internal,
    /// Set by the native host when no agent is listening.
    AppNotRunning,
    /// The browser extension is turned off in Settings.
    Disabled,
    /// Missing or unknown pairing token.
    Unpaired,
    /// The entry doesn't belong to the page's site.
    Mismatch,
    /// Too many requests that need no token (`pair`, `open_app`) in a short
    /// time. Added in 0.9.1.
    RateLimited,
    /// What was asked for is already there, e.g. a passkey the page listed in
    /// `excludeCredentials`. Added in 0.10.
    Exists,
}

#[cfg(test)]
mod tests {
    use super::*;
    use hide_core::VarRef;

    #[test]
    fn request_json_shape() {
        let req = RequestEnvelope {
            v: PROTOCOL_VERSION,
            request: Request::Env {
                source: EnvSource::Spec(EnvSpec {
                    profile: Some("dev".into()),
                    vars: vec![VarRef::parse("GH=GitHub")],
                }),
                context: Context::default(),
            },
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json["request"]["type"], "env");
        assert_eq!(json["request"]["source"]["kind"], "spec");
        assert_eq!(json["request"]["source"]["profile"], "dev");
        let back: RequestEnvelope = serde_json::from_value(json).unwrap();
        assert_eq!(back.request, req.request);
    }

    #[test]
    fn custom_field_requests_round_trip() {
        let req = RequestEnvelope {
            v: PROTOCOL_VERSION,
            request: Request::Get {
                entry: "Google Drive".into(),
                field: FieldRef::parse("Client ID"),
                context: Context::default(),
            },
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(
            json["request"]["field"],
            serde_json::json!({ "custom": "Client ID" })
        );
        let back: RequestEnvelope = serde_json::from_value(json).unwrap();
        assert_eq!(back.request, req.request);
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        let r = Response::Secret {
            title: "x".into(),
            value: "sk-ant-secret".into(),
        };
        assert!(!format!("{r:?}").contains("sk-ant"));
    }
}
