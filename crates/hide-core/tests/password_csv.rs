//! Google Password Manager and Apple Passwords CSV import and export.
//! Fixtures contain fake credentials. hide:allow
use std::fs;

use hide_core::{
    Entry, EntryKind, KdfParams, TotpAlgorithm, TotpConfig, Vault,
    import::{self, ImportFormat, ImportOptions, PasswordCsv, PasswordCsvStats},
};
use tempfile::TempDir;

const PW: &str = "correct horse battery staple";

fn vault() -> (TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::create(
        dir.path().join("v.hide"),
        PW,
        KdfParams::new(1024, 1, 1).unwrap(),
    )
    .unwrap();
    (dir, v)
}

/// Writes `text` to a file and loads it the way the CLI and app do.
fn load(dir: &TempDir, name: &str, text: &str, format: Option<ImportFormat>) -> import::ImportPlan {
    let path = dir.path().join(name);
    fs::write(&path, text).unwrap();
    import::load(&path, format, &ImportOptions::default()).unwrap()
}

/// (title, username, password, urls, notes, totp) of a login.
type Login = (
    String,
    String,
    String,
    Vec<String>,
    String,
    Option<TotpConfig>,
);

fn login_of(e: &Entry) -> Login {
    match &e.kind {
        EntryKind::Password {
            username,
            password,
            urls,
            totp,
        } => (
            e.title.clone(),
            username.clone(),
            password.expose().to_owned(),
            urls.clone(),
            e.notes.expose().to_owned(),
            totp.clone(),
        ),
        other => panic!("not a login: {other:?}"),
    }
}

fn find(plan: &import::ImportPlan, title: &str) -> Login {
    login_of(
        plan.entries
            .iter()
            .find(|e| e.title == title)
            .unwrap_or_else(|| panic!("no {title:?} in {:?}", titles(plan))),
    )
}

fn titles(plan: &import::ImportPlan) -> Vec<&str> {
    plan.entries.iter().map(|e| e.title.as_str()).collect()
}

/// What Passwords on macOS 15 writes: BOM, CRLF, quoted fields where needed.
const APPLE: &str = "\u{feff}Title,URL,Username,Password,Notes,OTPAuth\r\n\
    github.com (omar),https://github.com/,omar,\"gh,pa\"\"ss\",\"Recovery codes:\r\n1111-2222\r\n3333-4444\",\"otpauth://totp/GitHub:omar?secret=jbsw%20y3dp-ehpk3pxp&issuer=GitHub&digits=8&period=60&algorithm=SHA256\"\r\n\
    Example,https://example.com/login,me@example.com,ex-pass,,\r\n\
    Example,https://app.example.com/,me@example.com,ex-pass,,\r\n\
    Example,https://example.com/login,me@example.com,ex-pass,,\r\n\
    Router,,admin,=cmd|' /C calc'!A0,local only,\r\n\
    Old site,https://old.example.net,me,old-pass,,otpauth://hotp/Old:me?secret=JBSWY3DPEHPK3PXP&counter=1\r\n\
    ,https://www.nameless.org/signin,anon,anon-pass,,\r\n\
    Passkey only,https://passkeys.example,me,,,\r\n";

#[test]
fn detects_apple_and_google_csv() {
    let d = |name: &str, text: &str| import::detect(name, text.as_bytes());
    assert_eq!(
        d("Passwords.csv", APPLE),
        Some(ImportFormat::AppleCsv),
        "BOM and all"
    );
    assert_eq!(
        d(
            "x.csv",
            "\"Title\",\"URL\",\"Username\",\"Password\",\"Notes\",\"OTPAuth\"\n"
        ),
        Some(ImportFormat::AppleCsv)
    );
    // Older Safari exports had no Notes column.
    assert_eq!(
        d(
            "Safari Passwords.csv",
            "Title,URL,Username,Password,OTPAuth\n"
        ),
        Some(ImportFormat::AppleCsv)
    );
    assert_eq!(
        d("Google Passwords.csv", "name,url,username,password,note\n"),
        Some(ImportFormat::BrowserCsv)
    );
    // KeePassXC has Title and Password too, but also Group.
    assert_eq!(
        d(
            "kp.csv",
            "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n"
        ),
        Some(ImportFormat::KeepassCsv)
    );
}

#[test]
fn apple_csv_import() {
    let dir = tempfile::tempdir().unwrap();
    let plan = load(&dir, "Passwords.csv", APPLE, None);
    assert_eq!(plan.format, ImportFormat::AppleCsv);
    assert_eq!(
        titles(&plan),
        [
            "github.com (omar)",
            "Example",
            "Router",
            "Old site",
            "nameless.org"
        ]
    );

    let (_, user, pass, urls, notes, totp) = find(&plan, "github.com (omar)");
    assert_eq!((user.as_str(), pass.as_str()), ("omar", "gh,pa\"ss"));
    assert_eq!(urls, ["https://github.com/"]);
    assert_eq!(notes, "Recovery codes:\r\n1111-2222\r\n3333-4444");
    let totp = totp.expect("OTPAuth becomes the login's 2FA");
    assert_eq!(totp.issuer, "GitHub");
    assert_eq!(totp.account, "omar");
    assert_eq!(totp.secret.expose(), "JBSWY3DPEHPK3PXP");
    assert_eq!((totp.digits, totp.period), (8, 60));
    assert_eq!(totp.algorithm, TotpAlgorithm::Sha256);

    // One row per website: merged into one login; the repeated row is skipped.
    let (_, _, _, urls, _, _) = find(&plan, "Example");
    assert_eq!(
        urls,
        ["https://example.com/login", "https://app.example.com/"]
    );

    // No URL is fine, and a formula-looking password is kept as it is.
    let (_, _, pass, urls, notes, _) = find(&plan, "Router");
    assert_eq!(pass, "=cmd|' /C calc'!A0");
    assert!(urls.is_empty());
    assert_eq!(notes, "local only");

    // A counter-based (HOTP) code can't be used; it's kept in the notes.
    let (_, _, _, _, notes, totp) = find(&plan, "Old site");
    assert!(totp.is_none());
    assert!(notes.contains("otpauth://hotp/"), "{notes}");

    assert_eq!(
        plan.skipped,
        [
            "row 5: same login as row 3",
            "Old site: kept an unreadable 2FA value in the notes",
            "row 9: no password",
        ]
    );
}

#[test]
fn google_csv_import_keeps_notes() {
    let dir = tempfile::tempdir().unwrap();
    let google = "name,url,username,password,note\n\
        accounts.google.com,https://accounts.google.com/,me@gmail.com,\"g pass, with comma\",\"Line one\nLine \"\"two\"\"\"\n\
        Banking app,android://Q2hlY2s=@com.example.bank/,1234567,@bank-pin,\n\
        ,https://shop.example/,buyer,-shop+pass,gift card in drawer\n\
        accounts.google.com,https://accounts.google.com/,me@gmail.com,\"g pass, with comma\",\"Line one\nLine \"\"two\"\"\"\n";
    let plan = load(&dir, "Google Passwords.csv", google, None);
    assert_eq!(plan.format, ImportFormat::BrowserCsv);
    assert_eq!(
        titles(&plan),
        ["accounts.google.com", "Banking app", "shop.example"]
    );
    let (_, user, pass, _, notes, _) = find(&plan, "accounts.google.com");
    assert_eq!(
        (user.as_str(), pass.as_str(), notes.as_str()),
        (
            "me@gmail.com",
            "g pass, with comma",
            "Line one\nLine \"two\""
        )
    );
    assert_eq!(find(&plan, "Banking app").2, "@bank-pin");
    assert_eq!(find(&plan, "shop.example").4, "gift card in drawer");
    assert_eq!(plan.skipped, ["row 5: same login as row 2"]);
}

#[test]
fn forced_apple_format_needs_a_password_column() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.csv");
    fs::write(&path, "Title,URL\nA,https://a\n").unwrap();
    let err = import::load(
        &path,
        Some(ImportFormat::AppleCsv),
        &ImportOptions::default(),
    )
    .err()
    .unwrap();
    assert!(err.to_string().contains("no password column"), "{err}");
}

/// A vault with the awkward cases: several URLs, none, 2FA with non-default
/// settings, quotes, commas, line breaks, formula-like and space-padded passwords.
fn sample_vault() -> (TempDir, Vault) {
    let (dir, mut v) = vault();
    let mut multi = Entry::password("GitHub", "omar", "gh\"pa,ss\nword");
    if let EntryKind::Password { urls, totp, .. } = &mut multi.kind {
        urls.push("https://github.com/login".into());
        urls.push("https://gist.github.com/".into());
        let mut t = TotpConfig::new(
            "GitHub: Enterprise & Co",
            "omar+work@x.com",
            "JBSWY3DPEHPK3PXP",
        );
        t.digits = 8;
        t.period = 45;
        t.algorithm = TotpAlgorithm::Sha512;
        *totp = Some(t);
    }
    multi.notes = "recovery: a, b\n\"c\"".into();
    v.add(multi).unwrap();

    let mut router = Entry::password("Router", "admin", "=HYPERLINK(\"http://evil\")");
    router.notes = "+1 555 0100".into();
    v.add(router).unwrap();

    let mut padded = Entry::password("Café ☕", "", "  spaced out  ");
    if let EntryKind::Password { urls, totp, .. } = &mut padded.kind {
        urls.push("https://café.example/".into());
        *totp = Some(TotpConfig::new("Café", "", "GEZDGNBVGY3TQOJQ"));
    }
    v.add(padded).unwrap();

    let mut extras = Entry::password("Mail", "me", "-mail-pass");
    if let EntryKind::Password { urls, .. } = &mut extras.kind {
        urls.push("https://mail.example".into());
    }
    extras.set_custom("PIN", "1234", true).unwrap();
    v.add(extras).unwrap();

    v.add(Entry::api_key("OpenAI", "openai", "sk-proj-abc", None))
        .unwrap();
    v.add(Entry::note("Wi-Fi", "hunter2")).unwrap();
    (dir, v)
}

#[test]
fn apple_round_trip() {
    let (dir, mut v) = sample_vault();
    let (csv, stats) = v.export_password_csv(PasswordCsv::Apple);
    assert_eq!(
        stats,
        PasswordCsvStats {
            logins: 4,
            rows: 5,
            without_url: 1,
            totp_left_out: 0,
            fields_left_out: 1,
            not_logins: 2,
        }
    );
    assert!(csv.starts_with("Title,URL,Username,Password,Notes,OTPAuth\n"));
    // Exactly as stored: no apostrophe or other "formula guard" added.
    assert!(
        csv.contains("\"=HYPERLINK(\"\"http://evil\"\")\""),
        "{}",
        *csv
    );
    assert!(!csv.contains("sk-proj-abc") && !csv.contains("hunter2"));

    let plan = load(&dir, PasswordCsv::Apple.file_name(), &csv, None);
    assert_eq!(plan.format, ImportFormat::AppleCsv);
    assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
    let mut want: Vec<Login> = v
        .entries()
        .iter()
        .filter(|e| e.kind.type_name() == "password")
        .map(login_of)
        .collect();
    // Import fills an empty 2FA account with the login's username.
    for (_, user, _, _, _, totp) in &mut want {
        if let Some(t) = totp
            && t.account.is_empty()
        {
            t.account = user.clone();
        }
    }
    let got: Vec<Login> = plan.entries.iter().map(login_of).collect();
    assert_eq!(got, want);

    // Importing the file back into the same vault adds nothing.
    let summary = v.import(plan).unwrap();
    assert_eq!((summary.added, summary.duplicates), (0, 4));
}

#[test]
fn google_round_trip() {
    let (dir, v) = sample_vault();
    let (csv, stats) = v.export_password_csv(PasswordCsv::Google);
    assert_eq!((stats.logins, stats.rows, stats.totp_left_out), (4, 5, 2));
    assert!(csv.starts_with("name,url,username,password,note\n"));
    assert!(!csv.contains("otpauth"));

    let plan = load(&dir, PasswordCsv::Google.file_name(), &csv, None);
    assert_eq!(plan.format, ImportFormat::BrowserCsv);
    assert!(plan.skipped.is_empty(), "{:?}", plan.skipped);
    let want: Vec<Login> = v
        .entries()
        .iter()
        .filter(|e| e.kind.type_name() == "password")
        .map(|e| {
            let mut l = login_of(e);
            l.5 = None; // Google's file has no 2FA column.
            l
        })
        .collect();
    let got: Vec<Login> = plan.entries.iter().map(login_of).collect();
    assert_eq!(got, want);
}

#[test]
fn otpauth_uris_round_trip() {
    let mut t = TotpConfig::new("A: B & C+D", "x y/z@q.com", "GEZDGNBVGY3TQOJQ");
    t.digits = 7;
    t.period = 15;
    t.algorithm = TotpAlgorithm::Sha256;
    let uri = import::otpauth_uri(&t);
    assert!(!uri.contains(' ') && !uri.contains('+'), "{}", *uri);
    assert_eq!(TotpConfig::parse_uri(&uri).unwrap(), t);

    let plain = TotpConfig::new("GitHub", "omar", "JBSWY3DPEHPK3PXP");
    assert_eq!(
        import::otpauth_uri(&plain).as_str(),
        "otpauth://totp/GitHub:omar?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
    );
    assert_eq!(
        TotpConfig::parse_uri(&import::otpauth_uri(&plain)).unwrap(),
        plain
    );
}
