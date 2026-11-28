//! The browser extension's requests, relayed by `hideos-native-host`.
//! See `docs/browser-extension.md` for the full contract.
//!
//! On the wire inside the agent protocol:
//!
//! ```json
//! {"v":2,"request":{"type":"browser","browser":"chrome-extension://…/","token":null,
//!   "op":{"type":"list","url":"https://github.com/login"}}}
//! {"type":"browser","result":{"op":"list","data":{"logins":[…]}}}
//! ```
//!
//! The native host forwards only `data` (see [`BrowserResult::content`]) to the
//! extension, so the extension sees exactly the result shapes in the doc.

use hide_core::{SecretString, Uuid};
use serde::{Deserialize, Serialize, Serializer};

/// Name the native host registers under, and that the extension connects to.
pub const NATIVE_HOST_NAME: &str = "com.hideos.native";
/// File name of the native host executable, installed next to the app.
pub const NATIVE_HOST_EXE: &str = "hideos-native-host.exe";
/// The Chrome / Opera / Edge extension ID, fixed by the key in `apps/extension/chrome-key.json`.
pub const CHROME_EXTENSION_ID: &str = "meiillcoaphofhdnfondgggbngckghog";
/// The Firefox add-on ID.
pub const FIREFOX_EXTENSION_ID: &str = "hideos@omar0alaa.github.io";
/// Password length for `generate` when the extension doesn't ask for one.
pub const DEFAULT_GENERATED_LEN: usize = 20;

/// One operation from the extension. `type` names it; fields are camelCase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum BrowserOp {
    /// Whether the token is known, the vault unlocked and the extension allowed.
    Hello,
    /// Asks the user to pair this browser; waits up to 2 minutes.
    Pair { browser_name: String, code: String },
    /// Withdraws a waiting `pair` with this code, e.g. because the popup
    /// closed: the dialog goes away and that `pair` gets `denied`.
    PairCancel { code: String },
    /// Forgets this browser's token. Works while the vault is locked.
    Unpair,
    /// Logins matching the page, without passwords.
    List { url: String },
    /// One matching login's username, password and current 2FA code.
    Fill { url: String, id: Uuid },
    /// Whether a submitted login is new, changed or already saved.
    CheckSave {
        url: String,
        username: String,
        password: SecretString,
    },
    /// Creates a login, or with `id` updates that login's password.
    Save {
        url: String,
        username: String,
        password: SecretString,
        #[serde(default)]
        id: Option<Uuid>,
        #[serde(default)]
        title: Option<String>,
    },
    /// A new random password.
    Generate {
        #[serde(default)]
        length: Option<usize>,
    },
    /// Shows and focuses the main window, e.g. so the user can unlock.
    OpenApp,
}

impl BrowserOp {
    /// Ops that work without a paired token.
    pub fn needs_token(&self) -> bool {
        !matches!(
            self,
            BrowserOp::Hello
                | BrowserOp::Pair { .. }
                | BrowserOp::PairCancel { .. }
                | BrowserOp::OpenApp
        )
    }

    /// Ops that need the vault unlocked.
    pub fn needs_unlocked(&self) -> bool {
        self.needs_token() && !matches!(self, BrowserOp::Generate { .. } | BrowserOp::Unpair)
    }
}

/// What a browser op returns. Tagged by `op` so it can be read back, but the
/// extension only ever sees the `data` part.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", content = "data", rename_all = "snake_case")]
pub enum BrowserResult {
    Hello(HelloInfo),
    Pair(PairResult),
    List(ListResult),
    Fill(FillResult),
    CheckSave(CheckSaveResult),
    Save(SaveResult),
    Generate(GenerateResult),
    /// `unpair` and `open_app`: an empty object.
    Done,
}

impl BrowserResult {
    /// The result object as the extension sees it, e.g. `{"logins":[…]}`.
    pub fn content(&self) -> impl Serialize + '_ {
        Content(self)
    }
}

struct Content<'a>(&'a BrowserResult);

impl Serialize for Content<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            BrowserResult::Hello(r) => r.serialize(s),
            BrowserResult::Pair(r) => r.serialize(s),
            BrowserResult::List(r) => r.serialize(s),
            BrowserResult::Fill(r) => r.serialize(s),
            BrowserResult::CheckSave(r) => r.serialize(s),
            BrowserResult::Save(r) => r.serialize(s),
            BrowserResult::Generate(r) => r.serialize(s),
            BrowserResult::Done => Empty {}.serialize(s),
        }
    }
}

#[derive(Serialize)]
struct Empty {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelloInfo {
    /// The token is known to the app.
    pub paired: bool,
    pub unlocked: bool,
    /// "Allow the browser extension" is on.
    pub enabled: bool,
    pub app_version: String,
    /// Why a token the app has seen isn't accepted (`paired` is false), e.g.
    /// the pairing failed its check: pair again. Added in 0.9.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PairResult {
    pub token: SecretString,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListResult {
    pub logins: Vec<BrowserLogin>,
}

/// A matching login as listed to the extension: never the password.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserLogin {
    pub id: Uuid,
    pub title: String,
    pub username: String,
    pub has_totp: bool,
    /// Filling it asks the user in the app first: this browser hasn't been
    /// allowed to fill on the login's site yet. Added in 0.9.1.
    #[serde(default)]
    pub needs_approval: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FillResult {
    pub username: String,
    pub password: SecretString,
    /// The current 2FA code, if the login has a 2FA secret.
    pub totp: Option<SecretString>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveStatus {
    /// No saved login for this site and username.
    New,
    /// Saved with a different password.
    Changed,
    /// Already saved with this password.
    Same,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSaveResult {
    pub status: SaveStatus,
    /// The saved login, for `changed` and `same`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaveOutcome {
    Created,
    Updated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaveResult {
    pub id: Uuid,
    pub outcome: SaveOutcome,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GenerateResult {
    pub password: SecretString,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::{ErrorCode, PROTOCOL_VERSION, Request, RequestEnvelope, Response};

    fn op(value: serde_json::Value) -> BrowserOp {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn request_shape_matches_the_doc() {
        let req = RequestEnvelope {
            v: PROTOCOL_VERSION,
            request: Request::Browser {
                browser: "chrome-extension://abc/".into(),
                token: None,
                op: BrowserOp::Hello,
            },
        };
        assert_eq!(
            serde_json::to_value(&req).unwrap(),
            json!({"v": 2, "request": {"type": "browser", "browser": "chrome-extension://abc/",
                "token": null, "op": {"type": "hello"}}})
        );
        // A missing token reads as none.
        let back: RequestEnvelope = serde_json::from_value(json!({"v": 2, "request":
            {"type": "browser", "browser": "x", "op": {"type": "open_app"}}}))
        .unwrap();
        assert_eq!(
            back.request,
            Request::Browser {
                browser: "x".into(),
                token: None,
                op: BrowserOp::OpenApp
            }
        );
    }

    #[test]
    fn ops_parse_from_extension_json() {
        let id = Uuid::new_v4();
        assert_eq!(
            op(json!({"type": "pair", "browserName": "Chrome", "code": "482913"})),
            BrowserOp::Pair {
                browser_name: "Chrome".into(),
                code: "482913".into()
            }
        );
        assert_eq!(
            op(json!({"type": "list", "url": "https://github.com/"})),
            BrowserOp::List {
                url: "https://github.com/".into()
            }
        );
        assert_eq!(
            op(json!({"type": "fill", "url": "https://github.com/", "id": id})),
            BrowserOp::Fill {
                url: "https://github.com/".into(),
                id
            }
        );
        assert_eq!(
            op(json!({"type": "check_save", "url": "u", "username": "me", "password": "pw"})),
            BrowserOp::CheckSave {
                url: "u".into(),
                username: "me".into(),
                password: "pw".into()
            }
        );
        assert_eq!(
            op(json!({"type": "save", "url": "u", "username": "me", "password": "pw"})),
            BrowserOp::Save {
                url: "u".into(),
                username: "me".into(),
                password: "pw".into(),
                id: None,
                title: None
            }
        );
        assert_eq!(
            op(
                json!({"type": "save", "url": "u", "username": "me", "password": "pw", "id": id, "title": "T"})
            ),
            BrowserOp::Save {
                url: "u".into(),
                username: "me".into(),
                password: "pw".into(),
                id: Some(id),
                title: Some("T".into())
            }
        );
        assert_eq!(
            op(json!({"type": "generate"})),
            BrowserOp::Generate { length: None }
        );
        assert_eq!(
            op(json!({"type": "generate", "length": 32})),
            BrowserOp::Generate { length: Some(32) }
        );
        assert_eq!(op(json!({"type": "unpair"})), BrowserOp::Unpair);
        assert_eq!(
            op(json!({"type": "pair_cancel", "code": "482913"})),
            BrowserOp::PairCancel {
                code: "482913".into()
            }
        );
        assert_eq!(op(json!({"type": "hello"})), BrowserOp::Hello);
        assert!(serde_json::from_value::<BrowserOp>(json!({"type": "steal"})).is_err());
        assert!(serde_json::from_value::<BrowserOp>(json!({"type": "fill", "url": "u"})).is_err());
    }

    #[test]
    fn token_and_unlock_rules() {
        let needs = |o: BrowserOp| (o.needs_token(), o.needs_unlocked());
        assert_eq!(needs(BrowserOp::Hello), (false, false));
        assert_eq!(
            needs(BrowserOp::Pair {
                browser_name: String::new(),
                code: String::new()
            }),
            (false, false)
        );
        assert_eq!(needs(BrowserOp::OpenApp), (false, false));
        assert_eq!(
            needs(BrowserOp::PairCancel {
                code: String::new()
            }),
            (false, false)
        );
        assert_eq!(needs(BrowserOp::Generate { length: None }), (true, false));
        assert_eq!(needs(BrowserOp::Unpair), (true, false));
        assert_eq!(needs(BrowserOp::List { url: String::new() }), (true, true));
    }

    fn content(r: &BrowserResult) -> serde_json::Value {
        serde_json::to_value(r.content()).unwrap()
    }

    #[test]
    fn result_content_matches_the_doc() {
        let id = Uuid::new_v4();
        assert_eq!(
            content(&BrowserResult::Hello(HelloInfo {
                paired: true,
                unlocked: false,
                enabled: true,
                app_version: "0.8.0".into(),
                problem: None,
            })),
            json!({"paired": true, "unlocked": false, "enabled": true, "appVersion": "0.8.0"})
        );
        assert_eq!(
            content(&BrowserResult::Hello(HelloInfo {
                paired: false,
                unlocked: true,
                enabled: true,
                app_version: "0.9.1".into(),
                problem: Some("Pair again.".into()),
            })),
            json!({"paired": false, "unlocked": true, "enabled": true, "appVersion": "0.9.1",
                "problem": "Pair again."})
        );
        assert_eq!(
            content(&BrowserResult::Pair(PairResult {
                token: "tok".into()
            })),
            json!({"token": "tok"})
        );
        assert_eq!(
            content(&BrowserResult::List(ListResult {
                logins: vec![BrowserLogin {
                    id,
                    title: "GitHub".into(),
                    username: "me".into(),
                    has_totp: true,
                    needs_approval: true,
                }]
            })),
            json!({"logins": [{"id": id, "title": "GitHub", "username": "me", "hasTotp": true,
                "needsApproval": true}]})
        );
        // An app from before 0.9.1 doesn't send the new fields.
        let old: ListResult = serde_json::from_value(
            json!({"logins": [{"id": id, "title": "T", "username": "u", "hasTotp": false}]}),
        )
        .unwrap();
        assert!(!old.logins[0].needs_approval);
        let old: HelloInfo = serde_json::from_value(
            json!({"paired": true, "unlocked": true, "enabled": true, "appVersion": "0.9.0"}),
        )
        .unwrap();
        assert_eq!(old.problem, None);
        assert_eq!(
            content(&BrowserResult::Fill(FillResult {
                username: "me".into(),
                password: "pw".into(),
                totp: None
            })),
            json!({"username": "me", "password": "pw", "totp": null})
        );
        assert_eq!(
            content(&BrowserResult::CheckSave(CheckSaveResult {
                status: SaveStatus::New,
                id: None
            })),
            json!({"status": "new"})
        );
        assert_eq!(
            content(&BrowserResult::CheckSave(CheckSaveResult {
                status: SaveStatus::Changed,
                id: Some(id)
            })),
            json!({"status": "changed", "id": id})
        );
        assert_eq!(
            content(&BrowserResult::Save(SaveResult {
                id,
                outcome: SaveOutcome::Created
            })),
            json!({"id": id, "outcome": "created"})
        );
        assert_eq!(
            content(&BrowserResult::Generate(GenerateResult {
                password: "x".into()
            })),
            json!({"password": "x"})
        );
        assert_eq!(content(&BrowserResult::Done), json!({}));
    }

    #[test]
    fn responses_round_trip_through_the_pipe_format() {
        let r = Response::Browser {
            result: BrowserResult::Fill(FillResult {
                username: "me".into(),
                password: "hunter2".into(),
                totp: Some("123456".into()),
            }),
        };
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["type"], "browser");
        assert_eq!(json["result"]["op"], "fill");
        assert_eq!(json["result"]["data"]["password"], "hunter2");
        let back: Response = serde_json::from_value(json).unwrap();
        let Response::Browser {
            result: BrowserResult::Fill(fill),
        } = back
        else {
            panic!("wrong variant");
        };
        assert_eq!(fill.password.expose(), "hunter2");

        let done: Response = serde_json::from_str(
            &serde_json::to_string(&Response::Browser {
                result: BrowserResult::Done,
            })
            .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            done,
            Response::Browser {
                result: BrowserResult::Done
            }
        ));
    }

    #[test]
    fn new_error_codes_and_old_ones_keep_their_names() {
        let names = [
            (ErrorCode::Locked, "locked"),
            (ErrorCode::Denied, "denied"),
            (ErrorCode::NotFound, "not_found"),
            (ErrorCode::Invalid, "invalid"),
            (ErrorCode::Timeout, "timeout"),
            (ErrorCode::Unsupported, "unsupported"),
            (ErrorCode::Internal, "internal"),
            (ErrorCode::AppNotRunning, "app_not_running"),
            (ErrorCode::Disabled, "disabled"),
            (ErrorCode::Unpaired, "unpaired"),
            (ErrorCode::Mismatch, "mismatch"),
            (ErrorCode::RateLimited, "rate_limited"),
        ];
        for (code, name) in names {
            assert_eq!(serde_json::to_value(code).unwrap(), json!(name));
        }
    }

    #[test]
    fn secrets_stay_out_of_debug_output() {
        let fill = BrowserResult::Fill(FillResult {
            username: "me".into(),
            password: "hunter2-secret".into(),
            totp: Some("654321".into()),
        });
        let req = Request::Browser {
            browser: "b".into(),
            token: Some("tok-secret".into()),
            op: BrowserOp::Save {
                url: "u".into(),
                username: "me".into(),
                password: "save-secret".into(),
                id: None,
                title: None,
            },
        };
        let text = format!("{fill:?} {req:?}");
        for secret in ["hunter2-secret", "654321", "tok-secret", "save-secret"] {
            assert!(!text.contains(secret), "{secret} leaked into {text}");
        }
    }
}
