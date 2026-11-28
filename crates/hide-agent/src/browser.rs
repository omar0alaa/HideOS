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
    /// One matching login's username, password and current 2FA code. With
    /// `copy_totp` (0.10 and later) the app copies the code to the clipboard
    /// instead, if the user lets it, and never sends it back.
    Fill {
        url: String,
        id: Uuid,
        #[serde(default)]
        copy_totp: bool,
    },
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
    /// The passkeys a page may sign in with, without secrets. `origin` is the
    /// page's, as the browser reports it. Added in 0.10.
    PasskeyList {
        origin: String,
        /// The relying party; the origin's host when left out.
        #[serde(default)]
        rp_id: Option<String>,
        /// The page's `allowCredentials` (base64url ids); none or empty means any.
        #[serde(default)]
        allow_credentials: Option<Vec<String>>,
    },
    /// Makes a passkey for the page and keeps it in the vault; returns only
    /// the registration. Binary values are base64url. Added in 0.10.
    PasskeyCreate {
        origin: String,
        #[serde(default)]
        cross_origin: bool,
        #[serde(default)]
        rp_id: Option<String>,
        #[serde(default)]
        rp_name: String,
        user_id: String,
        #[serde(default)]
        user_name: String,
        #[serde(default)]
        user_display_name: String,
        challenge: String,
        #[serde(default)]
        exclude_credentials: Vec<String>,
    },
    /// Signs in with the passkey `id` (an entry); returns only the assertion.
    /// Added in 0.10.
    PasskeyGet {
        origin: String,
        #[serde(default)]
        cross_origin: bool,
        #[serde(default)]
        rp_id: Option<String>,
        id: Uuid,
        challenge: String,
        #[serde(default)]
        allow_credentials: Option<Vec<String>>,
    },
    /// The current 2FA code of a matching login, for a one-time-code field
    /// the user clicked. Added in 0.10.
    Totp { url: String, id: Uuid },
    /// The vault's cards as a page may list them: brand, last 4 digits and
    /// holder, never the number. Only for `https:` pages. Added in 0.10.
    CardList { url: String },
    /// One card's values for a payment form; never its PIN. Added in 0.10.
    CardFill { url: String, id: Uuid },
    /// The vault's identities by a short label. Added in 0.10.
    IdentityList { url: String },
    /// One identity's name, contact and address fields. Added in 0.10.
    IdentityFill { url: String, id: Uuid },
}

impl BrowserOp {
    /// Every op's `type`, so the native host can tell an op it doesn't know
    /// (from a newer extension) from a malformed one.
    pub const TYPES: &'static [&'static str] = &[
        "hello",
        "pair",
        "pair_cancel",
        "unpair",
        "list",
        "fill",
        "check_save",
        "save",
        "generate",
        "open_app",
        "passkey_list",
        "passkey_create",
        "passkey_get",
        "totp",
        "card_list",
        "card_fill",
        "identity_list",
        "identity_fill",
    ];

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
    PasskeyList(PasskeyListResult),
    // Boxed: they would make every `Response` twice the size.
    PasskeyCreate(Box<PasskeyCreateResult>),
    PasskeyGet(Box<PasskeyGetResult>),
    Totp(TotpResult),
    CardList(CardListResult),
    CardFill(Box<CardFillResult>),
    IdentityList(IdentityListResult),
    IdentityFill(Box<IdentityFillResult>),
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
            BrowserResult::PasskeyList(r) => r.serialize(s),
            BrowserResult::PasskeyCreate(r) => r.serialize(s),
            BrowserResult::PasskeyGet(r) => r.serialize(s),
            BrowserResult::Totp(r) => r.serialize(s),
            BrowserResult::CardList(r) => r.serialize(s),
            BrowserResult::CardFill(r) => r.serialize(s),
            BrowserResult::IdentityList(r) => r.serialize(s),
            BrowserResult::IdentityFill(r) => r.serialize(s),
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
    /// The app takes the passkey ops. Added in 0.10; an older app leaves it
    /// out, and the extension then leaves passkeys to the browser.
    #[serde(default)]
    pub passkeys: bool,
    /// The app takes `totp`, and `copyTotp` on `fill`. Added in 0.10, like
    /// `cards` and `identities`; an older app leaves them out, and the
    /// extension then offers none of it.
    #[serde(default)]
    pub totp: bool,
    /// The app takes `card_list` and `card_fill`.
    #[serde(default)]
    pub cards: bool,
    /// The app takes `identity_list` and `identity_fill`.
    #[serde(default)]
    pub identities: bool,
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
    /// The current 2FA code, if the login has a 2FA secret. Always null for
    /// a `fill` with `copyTotp`.
    pub totp: Option<SecretString>,
    /// The app copied the code to the clipboard (`copyTotp`). Added in 0.10.
    #[serde(default, rename = "totpCopied")]
    pub totp_copied: bool,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyListResult {
    pub passkeys: Vec<BrowserPasskey>,
}

/// A passkey as listed to the extension: who it signs in, never its key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserPasskey {
    pub id: Uuid,
    pub user_name: String,
    pub user_display_name: String,
}

/// A finished registration, as `navigator.credentials.create()` returns it.
/// Binary values are base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyCreateResult {
    pub credential_id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub attestation_object: String,
    pub authenticator_data: String,
    /// SubjectPublicKeyInfo DER.
    pub public_key: String,
    /// The COSE algorithm: always -7 (ES256).
    pub public_key_algorithm: i32,
}

/// A finished sign-in, as `navigator.credentials.get()` returns it. Binary
/// values are base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyGetResult {
    pub credential_id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    pub user_handle: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TotpResult {
    pub code: SecretString,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardListResult {
    pub cards: Vec<BrowserCard>,
}

/// A card as listed to the extension: enough to pick it, never the number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserCard {
    pub id: Uuid,
    /// `visa`, `mastercard`, …, or empty.
    pub brand: String,
    /// The last 4 digits of the number.
    pub last4: String,
    pub holder: String,
    /// Filling it asks the user in the app first: this browser hasn't been
    /// allowed to fill cards on this site yet.
    pub needs_approval: bool,
}

/// What a payment form gets. The PIN is never part of it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CardFillResult {
    pub holder: String,
    /// Digits only.
    pub number: SecretString,
    /// `MM/YY`, or empty.
    pub expiry: String,
    pub cvv: SecretString,
    pub brand: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityListResult {
    pub identities: Vec<BrowserIdentity>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserIdentity {
    pub id: Uuid,
    /// The entry's title, or the name in it.
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityFillResult {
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
                id,
                copy_totp: false
            }
        );
        assert_eq!(
            op(json!({"type": "fill", "url": "u", "id": id, "copyTotp": true})),
            BrowserOp::Fill {
                url: "u".into(),
                id,
                copy_totp: true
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
    fn passkey_ops_parse_from_extension_json() {
        let id = Uuid::new_v4();
        assert_eq!(
            op(json!({"type": "passkey_list", "origin": "https://github.com"})),
            BrowserOp::PasskeyList {
                origin: "https://github.com".into(),
                rp_id: None,
                allow_credentials: None
            }
        );
        assert_eq!(
            op(
                json!({"type": "passkey_create", "origin": "https://github.com", "rpId": "github.com",
                "rpName": "GitHub", "userId": "dXNlcg", "userName": "omar", "userDisplayName": "Omar",
                "challenge": "Y2g", "excludeCredentials": ["YQ"]})
            ),
            BrowserOp::PasskeyCreate {
                origin: "https://github.com".into(),
                cross_origin: false,
                rp_id: Some("github.com".into()),
                rp_name: "GitHub".into(),
                user_id: "dXNlcg".into(),
                user_name: "omar".into(),
                user_display_name: "Omar".into(),
                challenge: "Y2g".into(),
                exclude_credentials: vec!["YQ".into()],
            }
        );
        assert_eq!(
            op(
                json!({"type": "passkey_get", "origin": "https://github.com", "crossOrigin": true,
                "id": id, "challenge": "Y2g", "allowCredentials": []})
            ),
            BrowserOp::PasskeyGet {
                origin: "https://github.com".into(),
                cross_origin: true,
                rp_id: None,
                id,
                challenge: "Y2g".into(),
                allow_credentials: Some(Vec::new()),
            }
        );
        // The user id and challenge are required.
        assert!(
            serde_json::from_value::<BrowserOp>(
                json!({"type": "passkey_create", "origin": "o", "challenge": "Y2g"})
            )
            .is_err()
        );
    }

    #[test]
    fn form_ops_parse_from_extension_json() {
        let id = Uuid::new_v4();
        assert_eq!(
            op(json!({"type": "totp", "url": "https://github.com/", "id": id})),
            BrowserOp::Totp {
                url: "https://github.com/".into(),
                id
            }
        );
        assert_eq!(
            op(json!({"type": "card_list", "url": "https://shop.example/"})),
            BrowserOp::CardList {
                url: "https://shop.example/".into()
            }
        );
        assert_eq!(
            op(json!({"type": "card_fill", "url": "https://shop.example/", "id": id})),
            BrowserOp::CardFill {
                url: "https://shop.example/".into(),
                id
            }
        );
        assert_eq!(
            op(json!({"type": "identity_list", "url": "u"})),
            BrowserOp::IdentityList { url: "u".into() }
        );
        assert_eq!(
            op(json!({"type": "identity_fill", "url": "u", "id": id})),
            BrowserOp::IdentityFill {
                url: "u".into(),
                id
            }
        );
        for (o, rules) in [
            (
                BrowserOp::Totp {
                    url: "u".into(),
                    id,
                },
                (true, true),
            ),
            (BrowserOp::CardList { url: "u".into() }, (true, true)),
            (
                BrowserOp::CardFill {
                    url: "u".into(),
                    id,
                },
                (true, true),
            ),
            (BrowserOp::IdentityList { url: "u".into() }, (true, true)),
            (
                BrowserOp::IdentityFill {
                    url: "u".into(),
                    id,
                },
                (true, true),
            ),
        ] {
            assert_eq!((o.needs_token(), o.needs_unlocked()), rules, "{o:?}");
        }
        // The entry is required.
        assert!(
            serde_json::from_value::<BrowserOp>(json!({"type": "card_fill", "url": "u"})).is_err()
        );
    }

    #[test]
    fn types_lists_every_op() {
        let id = Uuid::new_v4();
        let all = [
            json!({"type": "hello"}),
            json!({"type": "pair", "browserName": "b", "code": "c"}),
            json!({"type": "pair_cancel", "code": "c"}),
            json!({"type": "unpair"}),
            json!({"type": "list", "url": "u"}),
            json!({"type": "fill", "url": "u", "id": id}),
            json!({"type": "check_save", "url": "u", "username": "u", "password": "p"}),
            json!({"type": "save", "url": "u", "username": "u", "password": "p"}),
            json!({"type": "generate"}),
            json!({"type": "open_app"}),
            json!({"type": "passkey_list", "origin": "o"}),
            json!({"type": "passkey_create", "origin": "o", "userId": "u", "challenge": "c"}),
            json!({"type": "passkey_get", "origin": "o", "id": id, "challenge": "c"}),
            json!({"type": "totp", "url": "u", "id": id}),
            json!({"type": "card_list", "url": "u"}),
            json!({"type": "card_fill", "url": "u", "id": id}),
            json!({"type": "identity_list", "url": "u"}),
            json!({"type": "identity_fill", "url": "u", "id": id}),
        ];
        assert_eq!(all.len(), BrowserOp::TYPES.len());
        for (value, name) in all.into_iter().zip(BrowserOp::TYPES) {
            let parsed = op(value);
            assert_eq!(serde_json::to_value(&parsed).unwrap()["type"], *name);
        }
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
        assert_eq!(
            needs(BrowserOp::PasskeyList {
                origin: String::new(),
                rp_id: None,
                allow_credentials: None
            }),
            (true, true)
        );
        assert_eq!(
            needs(BrowserOp::PasskeyGet {
                origin: String::new(),
                cross_origin: false,
                rp_id: None,
                id: Uuid::nil(),
                challenge: String::new(),
                allow_credentials: None
            }),
            (true, true)
        );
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
                passkeys: true,
                totp: true,
                cards: true,
                identities: false,
            })),
            json!({"paired": true, "unlocked": false, "enabled": true, "appVersion": "0.8.0",
                "passkeys": true, "totp": true, "cards": true, "identities": false})
        );
        assert_eq!(
            content(&BrowserResult::Hello(HelloInfo {
                paired: false,
                unlocked: true,
                enabled: true,
                app_version: "0.9.1".into(),
                problem: Some("Pair again.".into()),
                passkeys: false,
                totp: false,
                cards: false,
                identities: false,
            })),
            json!({"paired": false, "unlocked": true, "enabled": true, "appVersion": "0.9.1",
                "problem": "Pair again.", "passkeys": false, "totp": false, "cards": false,
                "identities": false})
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
        assert!(!old.passkeys, "an app before 0.10 takes no passkey ops");
        assert!(!old.totp && !old.cards && !old.identities);
        assert_eq!(
            content(&BrowserResult::Fill(FillResult {
                username: "me".into(),
                password: "pw".into(),
                totp: None,
                totp_copied: true,
            })),
            json!({"username": "me", "password": "pw", "totp": null, "totpCopied": true})
        );
        // From an app before 0.10.
        let old: FillResult =
            serde_json::from_value(json!({"username": "u", "password": "p", "totp": "123456"}))
                .unwrap();
        assert!(!old.totp_copied);
        assert_eq!(
            content(&BrowserResult::Totp(TotpResult {
                code: "123456".into()
            })),
            json!({"code": "123456"})
        );
        assert_eq!(
            content(&BrowserResult::CardList(CardListResult {
                cards: vec![BrowserCard {
                    id,
                    brand: "visa".into(),
                    last4: "4242".into(),
                    holder: "Omar".into(),
                    needs_approval: true,
                }]
            })),
            json!({"cards": [{"id": id, "brand": "visa", "last4": "4242", "holder": "Omar",
                "needsApproval": true}]})
        );
        assert_eq!(
            content(&BrowserResult::CardFill(Box::new(CardFillResult {
                holder: "Omar".into(),
                number: "4242424242424242".into(),
                expiry: "04/29".into(),
                cvv: "123".into(),
                brand: "visa".into(),
            }))),
            json!({"holder": "Omar", "number": "4242424242424242", "expiry": "04/29",
                "cvv": "123", "brand": "visa"})
        );
        assert_eq!(
            content(&BrowserResult::IdentityList(IdentityListResult {
                identities: vec![BrowserIdentity {
                    id,
                    label: "Home".into()
                }]
            })),
            json!({"identities": [{"id": id, "label": "Home"}]})
        );
        assert_eq!(
            content(&BrowserResult::IdentityFill(Box::new(IdentityFillResult {
                full_name: "Omar Khater".into(),
                postal_code: "12345".into(),
                ..IdentityFillResult::default()
            }))),
            json!({"fullName": "Omar Khater", "email": "", "phone": "", "company": "",
                "address1": "", "address2": "", "city": "", "region": "", "postalCode": "12345",
                "country": ""})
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
        assert_eq!(
            content(&BrowserResult::PasskeyList(PasskeyListResult {
                passkeys: vec![BrowserPasskey {
                    id,
                    user_name: "omar".into(),
                    user_display_name: "Omar".into(),
                }]
            })),
            json!({"passkeys": [{"id": id, "userName": "omar", "userDisplayName": "Omar"}]})
        );
        assert_eq!(
            content(&BrowserResult::PasskeyCreate(Box::new(
                PasskeyCreateResult {
                    credential_id: "aWQ".into(),
                    client_data_json: "Y2Q".into(),
                    attestation_object: "YW8".into(),
                    authenticator_data: "YWQ".into(),
                    public_key: "cGs".into(),
                    public_key_algorithm: -7,
                }
            ))),
            json!({"credentialId": "aWQ", "clientDataJSON": "Y2Q", "attestationObject": "YW8",
                "authenticatorData": "YWQ", "publicKey": "cGs", "publicKeyAlgorithm": -7})
        );
        assert_eq!(
            content(&BrowserResult::PasskeyGet(Box::new(PasskeyGetResult {
                credential_id: "aWQ".into(),
                client_data_json: "Y2Q".into(),
                authenticator_data: "YWQ".into(),
                signature: "c2ln".into(),
                user_handle: "dXNlcg".into(),
            }))),
            json!({"credentialId": "aWQ", "clientDataJSON": "Y2Q", "authenticatorData": "YWQ",
                "signature": "c2ln", "userHandle": "dXNlcg"})
        );
    }

    #[test]
    fn responses_round_trip_through_the_pipe_format() {
        let r = Response::Browser {
            result: BrowserResult::Fill(FillResult {
                username: "me".into(),
                password: "hunter2".into(),
                totp: Some("123456".into()),
                totp_copied: false,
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
            (ErrorCode::Exists, "exists"),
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
            totp_copied: false,
        });
        let card = BrowserResult::CardFill(Box::new(CardFillResult {
            holder: "h".into(),
            number: "4111111111111111".into(),
            expiry: "01/30".into(),
            cvv: "987".into(),
            brand: "visa".into(),
        }));
        let code = BrowserResult::Totp(TotpResult {
            code: "246810".into(),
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
        let text = format!("{fill:?} {req:?} {card:?} {code:?}");
        for secret in [
            "hunter2-secret",
            "654321",
            "tok-secret",
            "save-secret",
            "4111111111111111",
            "987",
            "246810",
        ] {
            assert!(!text.contains(secret), "{secret} leaked into {text}");
        }
    }
}
