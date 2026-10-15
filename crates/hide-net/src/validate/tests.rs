//! Fixtures here are made-up credentials. hide:allow

use super::*;

fn h(pairs: &[(&str, &str)]) -> Headers {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// The detail of a `Valid` status; panics otherwise.
fn detail(status: KeyStatus) -> Option<String> {
    match status {
        KeyStatus::Valid { detail, .. } => detail,
        other => panic!("expected valid, got {other:?}"),
    }
}

fn is_unknown(status: &KeyStatus) -> bool {
    matches!(status, KeyStatus::Unknown { .. })
}

const SID: &str = "AC0123456789abcdef0123456789abcdef";
const TELEGRAM: &str = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11";
const AWS_ID: &str = "AKIAIOSFODNN7EXAMPLE"; // hide:allow (AWS's documented example key)
const AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"; // hide:allow (AWS's documented example key)
const GOOGLE_ID: &str = "1234-abc.apps.googleusercontent.com";

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn request_for(provider: &str, credential: &Credential) -> Result<Request, String> {
    prepare(
        find(provider).unwrap(),
        credential,
        at("2015-08-30T12:36:00Z"),
    )
}

fn header_value<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[test]
fn every_checked_provider_is_in_the_catalog_and_uses_https() {
    for (i, c) in CHECKS.iter().enumerate() {
        assert!(
            hide_core::templates::for_provider(c.provider).is_some(),
            "{}",
            c.provider
        );
        assert!(
            !CHECKS[..i].iter().any(|o| o.provider == c.provider),
            "{} is listed twice",
            c.provider
        );
        // The scheme and host are fixed; placeholders may only appear in the
        // path, and only behind a format check.
        let rest = c.url.strip_prefix("https://").expect(c.provider);
        let host = &rest[..rest.find('/').expect(c.provider)];
        assert!(!host.contains('{'), "{}", c.provider);
        if c.url.contains("{secret}") {
            assert!(c.secret_format.is_some(), "{}", c.provider);
        }
        if c.url.contains("{field}") {
            assert!(
                c.companion.is_some_and(|f| f.format.is_some()),
                "{}",
                c.provider
            );
        }
        if let Some(companion) = c.companion {
            let template = hide_core::templates::for_provider(c.provider).unwrap();
            assert!(
                template
                    .extra_fields
                    .iter()
                    .any(|f| f.name.eq_ignore_ascii_case(companion.field)),
                "{} should suggest its {} field",
                c.provider,
                companion.field
            );
        }
    }
    assert_eq!(supported("GitHub"), Some("github"));
    assert_eq!(supported("aws"), Some("aws"));
    assert_eq!(supported("Telegram bot"), Some("telegram"));
    assert_eq!(supported("pypi"), None);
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
    assert!(is_unknown(&classify("openai", 429, &h(&[]), "")));
    assert!(is_unknown(&classify("openai", 500, &h(&[]), "")));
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
    // Moved to JSON pointers; same answers as before.
    for (provider, body, expected) in [
        ("huggingface", r#"{"name":"omar"}"#, "omar"),
        ("notion", r#"{"name":"bot"}"#, "bot"),
        ("npm", r#"{"username":"omar"}"#, "omar"),
        (
            "openrouter",
            r#"{"data":{"label":"sk-or-v1-abc"}}"#,
            "sk-or-v1-abc",
        ),
    ] {
        assert_eq!(
            detail(classify(provider, 200, &h(&[]), body)).as_deref(),
            Some(expected),
            "{provider}"
        );
    }
}

#[test]
fn unsupported_providers_are_unknown_without_a_request() {
    assert!(is_unknown(&check("made-up", &Credential::new("abc"))));
    assert!(is_unknown(&check("pypi", &Credential::new("pypi-abc"))));
}

#[test]
fn credentials_look_up_fields_case_insensitively() {
    let c = Credential::new("  token \n")
        .with_field("Account SID", SID)
        .with_field("Empty", "   ");
    assert_eq!(c.secret(), "token");
    assert_eq!(c.field("account sid"), Some(SID));
    assert_eq!(c.field(" ACCOUNT SID "), Some(SID));
    assert_eq!(c.field("Empty"), None, "blank counts as missing");
    assert_eq!(c.field("Other"), None);
    assert!(!format!("{c:?}").contains(SID), "Debug hides values");

    let mut e = Entry::token("Twilio", "twilio", "secret-token", None);
    e.set_custom("account SID", SID, false).unwrap();
    let c = Credential::from_entry(&e).unwrap();
    assert_eq!(c.secret(), "secret-token");
    assert_eq!(c.field("Account SID"), Some(SID));
    assert!(Credential::from_entry(&Entry::note("n", "body")).is_none());
}

#[test]
fn a_missing_companion_field_sends_nothing() {
    for (provider, secret, field) in [
        ("twilio", "token", "Account SID"),
        ("google_oauth", "GOCSPX-abc", "Client ID"),
        ("aws", AWS_ID, "Secret access key"),
    ] {
        let reason = format!("Add the entry's {field} field to check it");
        // `check` returns before any network code runs.
        assert_eq!(
            check(provider, &Credential::new(secret)),
            KeyStatus::Unknown {
                reason: reason.clone()
            },
            "{provider}"
        );
        assert_eq!(
            request_for(provider, &Credential::new(secret)).err(),
            Some(reason)
        );
    }
    assert!(is_unknown(&check("openai", &Credential::new("  "))));
}

#[test]
fn twilio_sids_are_checked_before_they_reach_the_url() {
    assert!(is_twilio_sid(SID));
    assert!(is_twilio_sid("AC0123456789ABCDEF0123456789ABCDEF"));
    for bad in [
        "",
        "AC0123",
        "ac0123456789abcdef0123456789abcdef",
        "AC0123456789abcdef0123456789abcdeg",
        "AC0123456789abcdef0123456789abcdef0",
        "AC/../../../../evil.example/abcdefg",
        "AC0123456789abcdef0123456789abcd?x",
    ] {
        assert!(!is_twilio_sid(bad), "{bad}");
        let c = Credential::new("token").with_field("Account SID", bad);
        assert!(
            request_for("twilio", &c).is_err(),
            "{bad} should be refused"
        );
    }

    let c = Credential::new("token").with_field("account sid", SID);
    let r = request_for("twilio", &c).unwrap();
    assert_eq!(
        r.url,
        format!("https://api.twilio.com/2010-04-01/Accounts/{SID}.json")
    );
    let expected = base64::engine::general_purpose::STANDARD.encode(format!("{SID}:token"));
    assert_eq!(
        header_value(&r, "Authorization"),
        Some(format!("Basic {expected}").as_str())
    );
}

#[test]
fn telegram_tokens_are_checked_before_they_reach_the_url() {
    assert!(is_telegram_token(TELEGRAM));
    assert!(is_telegram_token(
        "110201543:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
    ));
    for bad in [
        "",
        "123456",
        ":ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
        "12a456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
        "123456:short",
        "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11/../../evil",
        "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11@evil.example",
        "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11?x=1",
        "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11#",
        "123456:ABC-DEF1234ghIkl zyx57W2v1u123ew11",
        "123:456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
    ] {
        assert!(!is_telegram_token(bad), "{bad}");
        if !bad.is_empty() {
            assert!(
                request_for("telegram", &Credential::new(bad)).is_err(),
                "{bad}"
            );
        }
    }
    let r = request_for("telegram", &Credential::new(TELEGRAM)).unwrap();
    assert_eq!(
        r.url,
        format!("https://api.telegram.org/bot{TELEGRAM}/getMe")
    );
    assert!(header_value(&r, "Authorization").is_none());
}

#[test]
fn request_shapes() {
    let r = request_for("linear", &Credential::new("lin_api_abc")).unwrap();
    assert!(r.method == Method::Post);
    assert_eq!(header_value(&r, "Authorization"), Some("lin_api_abc"));
    assert_eq!(header_value(&r, "Content-Type"), Some("application/json"));
    assert!(r.body.unwrap().contains("viewer"));

    let r = request_for("discord", &Credential::new("abc.def.ghi")).unwrap();
    assert_eq!(header_value(&r, "Authorization"), Some("Bot abc.def.ghi"));
    assert!(
        header_value(&r, "User-Agent")
            .unwrap()
            .starts_with("DiscordBot (")
    );

    let r = request_for("mailgun", &Credential::new("key-abc")).unwrap();
    let expected = base64::engine::general_purpose::STANDARD.encode("api:key-abc");
    assert_eq!(
        header_value(&r, "Authorization"),
        Some(format!("Basic {expected}").as_str())
    );

    let r = request_for("dropbox", &Credential::new("sl.abc")).unwrap();
    assert!(r.method == Method::Post && r.body.is_none());
    assert!(header_value(&r, "Content-Type").is_none());

    // The key goes in a header, never the URL.
    let r = request_for("google", &Credential::new("AIzaSyExample")).unwrap();
    assert!(!r.url.contains("AIza"));
    assert_eq!(header_value(&r, "x-goog-api-key"), Some("AIzaSyExample"));
}

#[test]
fn google_oauth_sends_the_pair_in_a_form() {
    let c = Credential::new("GOCSPX-a+b/c").with_field("Client ID", GOOGLE_ID);
    let r = request_for("google_oauth", &c).unwrap();
    assert_eq!(r.url, "https://oauth2.googleapis.com/token");
    assert!(header_value(&r, "Authorization").is_none());
    assert_eq!(
        header_value(&r, "Content-Type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(
        r.body.unwrap(),
        format!(
            "client_id={GOOGLE_ID}&client_secret=GOCSPX-a%2Bb%2Fc\
             &grant_type=refresh_token&refresh_token=hideos-validity-check"
        )
    );
    let c = Credential::new("GOCSPX-abc").with_field("Client ID", "not a client id");
    assert!(
        request_for("google_oauth", &c)
            .err()
            .unwrap()
            .contains("Client ID")
    );
}

#[test]
fn aws_requests_are_signed() {
    let c = Credential::new(AWS_ID).with_field("secret access key", AWS_SECRET);
    let r = request_for("aws", &c).unwrap();
    assert_eq!(r.url, "https://sts.amazonaws.com/");
    let body = r.body.as_deref().unwrap();
    assert_eq!(body, "Action=GetCallerIdentity&Version=2011-06-15");
    assert_eq!(header_value(&r, "X-Amz-Date"), Some("20150830T123600Z"));
    let authorization = header_value(&r, "Authorization").unwrap();
    let example_key = "AKIAIOSFODNN7EXAMPLE"; // hide:allow (AWS's documented example key)
    assert!(authorization.starts_with(&format!(
        "AWS4-HMAC-SHA256 Credential={example_key}/20150830/us-east-1/sts/aws4_request, \
         SignedHeaders=content-type;host;x-amz-date, Signature="
    )));
    // Recompute independently from what was sent.
    let signer = sigv4::Signer {
        access_key: AWS_ID,
        secret_key: AWS_SECRET,
        region: "us-east-1",
        service: "sts",
        amz_date: "20150830T123600Z",
    };
    let expected = signer.signature(&sigv4::Request {
        method: "POST",
        path: "/",
        query: "",
        headers: &[
            ("host", "sts.amazonaws.com"),
            (
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            ("x-amz-date", "20150830T123600Z"),
        ],
        payload: body.as_bytes(),
    });
    assert!(authorization.ends_with(&format!("Signature={expected}")));
    assert!(!authorization.contains(AWS_SECRET));

    // Temporary keys need their session token, which is then signed too.
    let temp = "ASIAIOSFODNN7EXAMPLE"; // hide:allow (made-up)
    let c = Credential::new(temp).with_field("Secret access key", AWS_SECRET);
    assert!(
        request_for("aws", &c)
            .err()
            .unwrap()
            .contains("Session token")
    );
    let c = c.with_field("Session token", "FwoGZXIvYXdzEXAMPLE");
    let r = request_for("aws", &c).unwrap();
    assert_eq!(
        header_value(&r, "X-Amz-Security-Token"),
        Some("FwoGZXIvYXdzEXAMPLE")
    );
    assert!(
        header_value(&r, "Authorization")
            .unwrap()
            .contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token")
    );

    let c = Credential::new("not-an-access-key").with_field("Secret access key", AWS_SECRET);
    assert!(request_for("aws", &c).is_err());
}

#[test]
fn google_oauth_answers() {
    assert_eq!(
        classify(
            "google_oauth",
            401,
            &h(&[]),
            r#"{"error":"invalid_client","error_description":"Unauthorized"}"#
        ),
        KeyStatus::Invalid { http_status: 401 }
    );
    assert_eq!(
        detail(classify(
            "google_oauth",
            400,
            &h(&[]),
            r#"{"error":"invalid_grant","error_description":"Bad Request"}"#
        ))
        .as_deref(),
        Some("client ID and secret accepted")
    );
    assert!(is_unknown(&classify(
        "google_oauth",
        400,
        &h(&[]),
        r#"{"error":"invalid_request"}"#
    )));
    assert!(is_unknown(&classify("google_oauth", 503, &h(&[]), "")));
}

#[test]
fn google_api_key_answers() {
    let invalid = r#"{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"API_KEY_INVALID","domain":"googleapis.com"}]}}"#;
    assert_eq!(
        classify("google", 400, &h(&[]), invalid),
        KeyStatus::Invalid { http_status: 400 }
    );
    let disabled = r#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.Help"},{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED","metadata":{"consumer":"projects/1"}}]}}"#;
    assert!(
        detail(classify("google", 403, &h(&[]), disabled))
            .unwrap()
            .contains("Generative Language API isn't enabled")
    );
    let referrer = r#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"API_KEY_HTTP_REFERRER_BLOCKED"}]}}"#;
    assert!(
        detail(classify("google", 403, &h(&[]), referrer))
            .unwrap()
            .contains("restrictions")
    );
    let leaked = r#"{"error":{"code":403,"message":"Your API key was reported as leaked. Please use another API key.","status":"PERMISSION_DENIED"}}"#;
    assert_eq!(
        classify("google", 403, &h(&[]), leaked),
        KeyStatus::Invalid { http_status: 403 }
    );
    let billing = r#"{"error":{"code":403,"status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"BILLING_DISABLED"}]}}"#;
    assert!(is_unknown(&classify("google", 403, &h(&[]), billing)));
    assert!(matches!(
        classify("google", 200, &h(&[]), r#"{"models":[]}"#),
        KeyStatus::Valid { .. }
    ));
}

#[test]
fn twilio_answers() {
    assert_eq!(
        detail(classify(
            "twilio",
            200,
            &h(&[]),
            r#"{"friendly_name":"My account","status":"active","auth_token":"x"}"#
        ))
        .as_deref(),
        Some("My account")
    );
    assert_eq!(
        detail(classify(
            "twilio",
            200,
            &h(&[]),
            r#"{"friendly_name":"My account","status":"suspended"}"#
        ))
        .as_deref(),
        Some("My account (suspended)")
    );
    assert_eq!(
        classify(
            "twilio",
            401,
            &h(&[]),
            r#"{"code":20003,"message":"Authenticate","status":401}"#
        ),
        KeyStatus::Invalid { http_status: 401 }
    );
}

#[test]
fn aws_answers() {
    let ok = r#"<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::123456789012:user/Alice</Arn>
    <UserId>AIDAEXAMPLE</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>1</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>"#;
    assert_eq!(
        detail(classify("aws", 200, &h(&[]), ok)).as_deref(),
        Some("arn:aws:iam::123456789012:user/Alice")
    );
    let error = |code: &str| {
        format!(
            r#"<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>{code}</Code><Message>m</Message></Error><RequestId>1</RequestId></ErrorResponse>"#
        )
    };
    for code in [
        "InvalidClientTokenId",
        "SignatureDoesNotMatch",
        "ExpiredToken",
    ] {
        assert_eq!(
            classify("aws", 403, &h(&[]), &error(code)),
            KeyStatus::Invalid { http_status: 403 },
            "{code}"
        );
    }
    assert!(is_unknown(&classify(
        "aws",
        400,
        &h(&[]),
        &error("RequestExpired")
    )));
    assert!(is_unknown(&classify(
        "aws",
        400,
        &h(&[]),
        &error("Throttling")
    )));
}

#[test]
fn linear_answers() {
    assert_eq!(
        detail(classify(
            "linear",
            200,
            &h(&[]),
            r#"{"data":{"viewer":{"name":"Omar"}}}"#
        ))
        .as_deref(),
        Some("Omar")
    );
    let unauthenticated = r#"{"errors":[{"message":"Authentication required, not authenticated","extensions":{"code":"AUTHENTICATION_ERROR"}}]}"#;
    assert_eq!(
        classify("linear", 401, &h(&[]), unauthenticated),
        KeyStatus::Invalid { http_status: 401 }
    );
    assert_eq!(
        classify("linear", 200, &h(&[]), unauthenticated),
        KeyStatus::Invalid { http_status: 200 }
    );
    assert_eq!(
        classify(
            "linear",
            400,
            &h(&[]),
            r#"{"errors":[{"extensions":{"code":"RATELIMITED"}}]}"#
        ),
        KeyStatus::unknown("rate limited; try again later")
    );
}

#[test]
fn single_value_provider_answers() {
    for (provider, body, expected) in [
        (
            "deepseek",
            r#"{"is_available":true,"balance_infos":[{"currency":"USD","total_balance":"110.00"}]}"#,
            Some("balance 110.00 USD"),
        ),
        (
            "deepseek",
            r#"{"is_available":false,"balance_infos":[]}"#,
            Some("no balance left"),
        ),
        ("together", r#"[{"id":"m"}]"#, None),
        (
            "fireworks",
            r#"{"accounts":[{"name":"accounts/me","displayName":"Me"}]}"#,
            Some("Me"),
        ),
        (
            "replicate",
            r#"{"type":"user","username":"omar","name":"Omar"}"#,
            Some("omar"),
        ),
        (
            "elevenlabs",
            r#"{"first_name":"Omar","subscription":{"tier":"free"}}"#,
            Some("Omar"),
        ),
        (
            "elevenlabs",
            r#"{"first_name":null,"subscription":{"tier":"creator"}}"#,
            Some("creator plan"),
        ),
        ("cohere", r#"{"valid":true,"organization_id":"o"}"#, None),
        (
            "netlify",
            r#"{"email":"me@example.com","full_name":"Me"}"#,
            Some("me@example.com"),
        ),
        (
            "render",
            r#"[{"owner":{"name":"Me","email":"me@example.com"},"cursor":"c"}]"#,
            Some("Me"),
        ),
        (
            "heroku",
            r#"{"email":"me@example.com"}"#,
            Some("me@example.com"),
        ),
        ("sentry", r#"[{"name":"Acme","slug":"acme"}]"#, Some("Acme")),
        (
            "circleci",
            r#"{"login":"omar","name":"Omar"}"#,
            Some("omar"),
        ),
        (
            "supabase",
            r#"[{"name":"a"},{"name":"b"}]"#,
            Some("2 projects"),
        ),
        (
            "discord",
            r#"{"id":"1","username":"hidebot"}"#,
            Some("hidebot"),
        ),
        (
            "telegram",
            r#"{"ok":true,"result":{"id":1,"is_bot":true,"first_name":"Hide","username":"hide_bot"}}"#,
            Some("@hide_bot"),
        ),
        (
            "dropbox",
            r#"{"name":{"display_name":"Omar K"},"email":"me@example.com"}"#,
            Some("Omar K"),
        ),
        (
            "mailgun",
            r#"{"total_count":1,"items":[]}"#,
            Some("1 domain"),
        ),
        (
            "resend",
            r#"{"object":"list","data":[{"name":"example.com"}]}"#,
            Some("example.com"),
        ),
        (
            "postmark",
            r#"{"ID":1,"Name":"Production"}"#,
            Some("Production"),
        ),
    ] {
        assert_eq!(
            detail(classify(provider, 200, &h(&[]), body)).as_deref(),
            expected,
            "{provider}"
        );
    }

    // Rejections.
    for (provider, status, body) in [
        (
            "deepseek",
            401,
            r#"{"error":{"type":"authentication_error"}}"#,
        ),
        ("together", 401, r#"{"error":{"message":"Unauthorized"}}"#),
        ("fireworks", 401, r#"{"error":{"code":"UNAUTHORIZED"}}"#),
        (
            "replicate",
            401,
            r#"{"title":"Unauthenticated","status":401}"#,
        ),
        (
            "elevenlabs",
            401,
            r#"{"detail":{"status":"invalid_api_key"}}"#,
        ),
        ("cohere", 200, r#"{"valid":false}"#),
        ("netlify", 401, ""),
        ("render", 401, r#"{"message":"unauthorized"}"#),
        ("heroku", 401, r#"{"id":"unauthorized","message":"m"}"#),
        ("sentry", 401, r#"{"detail":"Invalid token"}"#),
        ("circleci", 401, r#"{"message":"You must log in first."}"#),
        ("supabase", 401, ""),
        (
            "discord",
            401,
            r#"{"message":"401: Unauthorized","code":0}"#,
        ),
        (
            "telegram",
            401,
            r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#,
        ),
        (
            "telegram",
            404,
            r#"{"ok":false,"error_code":404,"description":"Not Found"}"#,
        ),
        ("telegram", 200, r#"{"ok":false}"#),
        (
            "dropbox",
            401,
            r#"{"error_summary":"invalid_access_token/","error":{".tag":"invalid_access_token"}}"#,
        ),
        (
            "resend",
            400,
            r#"{"statusCode":400,"name":"validation_error","message":"API key is invalid"}"#,
        ),
        (
            "resend",
            403,
            r#"{"statusCode":403,"name":"restricted_api_key","message":"API key is not active"}"#,
        ),
        ("postmark", 401, r#"{"ErrorCode":10,"Message":"Bad token"}"#),
    ] {
        assert_eq!(
            classify(provider, status, &h(&[]), body),
            KeyStatus::Invalid {
                http_status: status
            },
            "{provider} {status}"
        );
    }

    // Authenticated but limited.
    assert_eq!(
        detail(classify(
            "resend",
            401,
            &h(&[]),
            r#"{"statusCode":401,"name":"restricted_api_key","message":"This API key is restricted to only send emails"}"#
        ))
        .as_deref(),
        Some("restricted to sending emails")
    );
    assert!(detail(classify("sentry", 403, &h(&[]), "{}")).is_some());
    assert!(detail(classify("supabase", 403, &h(&[]), "{}")).is_some());
    assert!(detail(classify("mailgun", 403, &h(&[]), "")).is_some());
    // Mailgun's 401 is ambiguous.
    assert!(is_unknown(&classify("mailgun", 401, &h(&[]), "Forbidden")));
}

/// Sends made-up keys to a few providers; run with `--ignored` when online.
#[test]
#[ignore = "talks to the network"]
fn live_made_up_keys_are_rejected() {
    for (provider, credential) in [
        ("openai", Credential::new("sk-hideos-made-up")),
        ("telegram", Credential::new(TELEGRAM)),
        (
            "google_oauth",
            Credential::new("GOCSPX-hideos-made-up").with_field("Client ID", GOOGLE_ID),
        ),
        (
            "aws",
            Credential::new(AWS_ID).with_field("Secret access key", AWS_SECRET),
        ),
    ] {
        let status = check(provider, &credential);
        assert!(
            matches!(status, KeyStatus::Invalid { .. }),
            "{provider}: {status:?}"
        );
    }
}
