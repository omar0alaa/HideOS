// Fixture files below contain fake credentials. hide:allow
use std::fs;

use hide_core::{
    Entry, EntryKind, Error, KdfParams, Profile, Vault,
    import::{self, ImportFormat, ImportOptions, ItemStatus},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

const PW: &str = "correct horse battery staple";

fn cheap() -> KdfParams {
    KdfParams::new(1024, 1, 1).unwrap()
}

fn vault() -> (TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let v = Vault::create(dir.path().join("v.hide"), PW, cheap()).unwrap();
    (dir, v)
}

fn parse(format: ImportFormat, text: &str) -> import::ImportPlan {
    import::parse(format, text, &ImportOptions::default()).unwrap()
}

#[test]
fn detects_formats() {
    let d = |name: &str, text: &str| import::detect(name, text.as_bytes());
    assert_eq!(
        d("Chrome Passwords.csv", "name,url,username,password,note\n"),
        Some(ImportFormat::BrowserCsv)
    );
    assert_eq!(
        d(
            "logins.csv",
            "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\"\n"
        ),
        Some(ImportFormat::BrowserCsv)
    );
    assert_eq!(
        d("bw.json", r#"{"encrypted":false,"items":[]}"#),
        Some(ImportFormat::Bitwarden)
    );
    assert_eq!(
        d(
            "kp.csv",
            "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\"\n"
        ),
        Some(ImportFormat::KeepassCsv)
    );
    assert_eq!(
        d(
            "kp2.csv",
            "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n"
        ),
        Some(ImportFormat::KeepassCsv)
    );
    assert_eq!(
        d(
            "db.xml",
            "<?xml version=\"1.0\"?><KeePassFile></KeePassFile>"
        ),
        Some(ImportFormat::KeepassXml)
    );
    assert_eq!(d(".env.local", "A=1"), Some(ImportFormat::Dotenv));
    assert_eq!(d("backup.hide", "HIDE\x01..."), Some(ImportFormat::Hide));
    assert_eq!(d("random.txt", "hello"), None);
}

#[test]
fn browser_csv_chrome_and_firefox() {
    let chrome = parse(
        ImportFormat::BrowserCsv,
        "name,url,username,password,note\n\
         GitHub,https://github.com/login,omar,gh-pass-1,\n\
         ,https://www.example.com/,me,ex-pass,my note\n\
         Empty,https://x.com,me,,\n",
    );
    assert_eq!(chrome.entries.len(), 2);
    assert_eq!(chrome.entries[0].title, "GitHub");
    assert_eq!(chrome.entries[1].title, "example.com");
    assert_eq!(chrome.entries[1].notes.expose(), "my note");
    assert_eq!(chrome.skipped, ["row 4: no password"]);

    let firefox = parse(
        ImportFormat::BrowserCsv,
        "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\"\n\
         \"https://accounts.example.org\",\"me@x.com\",\"p,with \"\"quotes\"\"\",,\"\",\"{1}\"\n",
    );
    match &firefox.entries[0].kind {
        EntryKind::Password {
            username,
            password,
            urls,
            ..
        } => {
            assert_eq!(username, "me@x.com");
            assert_eq!(password.expose(), "p,with \"quotes\"");
            assert_eq!(urls[0], "https://accounts.example.org");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn bitwarden_json() {
    let json = r#"{
      "encrypted": false,
      "folders": [{"id": "f1", "name": "Work"}],
      "items": [
        {"type": 1, "name": "Email", "folderId": "f1", "favorite": true, "notes": "n",
         "fields": [{"name": "PIN", "value": "1234", "type": 1},
                    {"name": "Client ID", "value": "123.apps", "type": 0},
                    {"name": "  ", "value": "nameless", "type": 0}],
         "login": {"username": "me", "password": "pw1", "totp": "otpauth://totp/Mail:me?secret=JBSWY3DPEHPK3PXP",
                   "uris": [{"uri": "https://mail.example.com"}, {"uri": "https://alt.example.com"}]}},
        {"type": 2, "name": "Recovery", "notes": "codes 1 2 3"},
        {"type": 3, "name": "Visa", "card": {"cardholderName": "O", "number": "4111111111111111", "expMonth": "1", "expYear": "2030", "code": "123"}},
        {"type": 1, "name": "Bad 2FA", "login": {"username": "u", "password": "p", "totp": "not-base32!"}},
        {"type": 1, "name": "No password", "login": {"username": "u"}},
        {"type": 99, "name": "Future"}
      ]
    }"#;
    let plan = parse(ImportFormat::Bitwarden, json);
    let titles: Vec<_> = plan.entries.iter().map(|e| e.title.as_str()).collect();
    assert_eq!(titles, ["Email", "Recovery", "Visa", "Bad 2FA"]);

    let email = &plan.entries[0];
    assert!(email.favorite);
    assert_eq!(email.tags, ["Work"]);
    assert!(email.totp().is_some());
    assert_eq!(email.notes.expose(), "n");
    let pin = email.custom("pin").unwrap();
    assert_eq!((pin.value.expose(), pin.secret), ("1234", true));
    let client_id = email.custom("Client ID").unwrap();
    assert_eq!(
        (client_id.value.expose(), client_id.secret),
        ("123.apps", false)
    );
    match &email.kind {
        EntryKind::Password { urls, .. } => assert_eq!(urls.len(), 2),
        other => panic!("{other:?}"),
    }
    assert!(
        plan.entries[2]
            .primary_secret()
            .expose()
            .contains("Number: 4111111111111111")
    );
    assert!(plan.entries[3].notes.expose().contains("2FA: not-base32!"));
    assert_eq!(plan.skipped.len(), 4, "{:?}", plan.skipped);
    assert!(
        plan.skipped.iter().any(|s| s.contains("can't be empty")),
        "{:?}",
        plan.skipped
    );

    let err = import::parse(
        ImportFormat::Bitwarden,
        r#"{"encrypted":true,"items":[]}"#,
        &ImportOptions::default(),
    );
    assert!(matches!(err, Err(Error::Import(m)) if m.contains("encrypted")));
}

#[test]
fn keepass_csv_and_xml() {
    let csv = parse(
        ImportFormat::KeepassCsv,
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\"\n\
         \"Root/Banking\",\"Bank\",\"me\",\"kp-pass\",\"https://bank.example\",\"\",\"\"\n\
         \"Root\",\"Wifi notes\",\"\",\"\",\"\",\"router: abc\",\"\"\n",
    );
    assert_eq!(csv.entries.len(), 2);
    assert_eq!(csv.entries[0].tags, ["Banking"]);
    assert!(csv.entries[1].tags.is_empty());
    assert!(matches!(csv.entries[1].kind, EntryKind::Note { .. }));

    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<KeePassFile><Root><Group><Name>Root</Name>
  <Entry>
    <String><Key>Title</Key><Value>Server</Value></String>
    <String><Key>UserName</Key><Value>admin</Value></String>
    <String><Key>Password</Key><Value>xml &amp; pass</Value></String>
    <String><Key>URL</Key><Value>ssh://srv</Value></String>
    <String><Key>otp</Key><Value>otpauth://totp/S:admin?secret=JBSWY3DPEHPK3PXP</Value></String>
    <History><Entry><String><Key>Title</Key><Value>Server</Value></String><String><Key>Password</Key><Value>old</Value></String></Entry></History>
  </Entry>
  <Group><Name>Dev</Name>
    <Entry><String><Key>Title</Key><Value>CI</Value></String><String><Key>Password</Key><Value>ci-pass</Value></String></Entry>
  </Group>
  <Group><Name>Recycle Bin</Name>
    <Entry><String><Key>Title</Key><Value>Deleted</Value></String><String><Key>Password</Key><Value>gone</Value></String></Entry>
  </Group>
</Group></Root></KeePassFile>"#;
    let plan = parse(ImportFormat::KeepassXml, xml);
    let titles: Vec<_> = plan.entries.iter().map(|e| e.title.as_str()).collect();
    assert_eq!(
        titles,
        ["Server", "CI"],
        "history and recycle bin are skipped"
    );
    assert_eq!(plan.entries[0].primary_secret().expose(), "xml & pass");
    assert!(plan.entries[0].totp().is_some());
    assert_eq!(plan.entries[1].tags, ["Dev"]);
}

#[test]
fn dotenv_imports_secrets_and_builds_a_profile() {
    let text = "PORT=3000\nANTHROPIC_API_KEY=sk-ant-api03-abc\nGITHUB_TOKEN=ghp_abc\nDB_PASSWORD=hunter22\nNODE_ENV=dev\n";
    let options = ImportOptions {
        profile_name: Some("my-app".into()),
        ..Default::default()
    };
    let plan = import::parse(ImportFormat::Dotenv, text, &options).unwrap();
    let names: Vec<_> = plan.entries.iter().map(|e| e.env_var().unwrap()).collect();
    assert_eq!(names, ["ANTHROPIC_API_KEY", "GITHUB_TOKEN", "DB_PASSWORD"]);
    assert!(matches!(plan.entries[1].kind, EntryKind::Token { .. }));
    match &plan.entries[0].kind {
        EntryKind::ApiKey { provider, .. } => assert_eq!(provider, "anthropic"),
        other => panic!("{other:?}"),
    }
    assert_eq!(plan.skipped.len(), 2);

    let (_dir, mut v) = vault();
    let summary = v.import(plan).unwrap();
    assert_eq!((summary.added, summary.profiles), (3, 1));
    let spec = hide_core::EnvSpec {
        profile: Some("my-app".into()),
        vars: vec![],
    };
    assert_eq!(v.resolve_env(&spec).unwrap().len(), 3);
}

#[test]
fn duplicates_and_title_clashes() {
    let (_dir, mut v) = vault();
    v.add(Entry::password("GitHub", "omar", "same-pass"))
        .unwrap();
    v.add(Entry::password("Bank", "me", "old-bank")).unwrap();

    let plan = parse(
        ImportFormat::BrowserCsv,
        "name,url,username,password\nGitHub,https://github.com,omar,same-pass\nBank,https://bank,me,new-bank\nBank,https://bank2,me,other\nNew,https://n,me,x\n",
    );
    let preview = plan.preview(&v);
    let statuses: Vec<_> = preview
        .items
        .iter()
        .map(|i| (i.title.as_str(), i.status))
        .collect();
    assert_eq!(
        statuses,
        [
            ("GitHub", ItemStatus::Duplicate),
            ("Bank (2)", ItemStatus::Renamed),
            ("Bank (3)", ItemStatus::Renamed),
            ("New", ItemStatus::New),
        ]
    );
    assert_eq!(v.entries().len(), 2, "previewing changes nothing");

    let summary = v.import(plan).unwrap();
    assert_eq!(
        (summary.added, summary.duplicates, summary.renamed),
        (3, 1, 2)
    );
    assert!(v.find_by_title("Bank (3)").is_some());
}

#[test]
fn encrypted_backup_round_trip_keeps_profiles() {
    let (dir, mut v) = vault();
    let key = v
        .add(Entry::api_key(
            "Claude",
            "anthropic",
            "sk-ant-x",
            Some("ANTHROPIC_API_KEY"),
        ))
        .unwrap();
    v.update(key, |e| {
        e.set_custom("Client ID", "123.apps", false).unwrap();
        e.set_custom("Webhook secret", "whsec_x", true).unwrap();
    })
    .unwrap();
    let mut p = Profile::new("dev");
    p.set_var("ANTHROPIC_API_KEY", key, None);
    p.set_var("CLIENT_ID", key, Some("Client ID".into()));
    v.add_profile(p).unwrap();
    v.save().unwrap();

    let backup = dir.path().join("backup.hide");
    v.export_encrypted(&backup, "backup password", cheap())
        .unwrap();
    assert!(matches!(
        Vault::open(&backup, PW),
        Err(Error::WrongPassword)
    ));

    // Restore into a fresh vault.
    let other_dir = tempfile::tempdir().unwrap();
    let mut fresh = Vault::create(
        other_dir.path().join("new.hide"),
        "x".repeat(10).as_str(),
        cheap(),
    )
    .unwrap();
    let options = ImportOptions {
        hide_password: Some(Zeroizing::new("backup password".into())),
        ..Default::default()
    };
    assert!(matches!(
        import::load(&backup, None, &ImportOptions::default()),
        Err(Error::Import(_))
    ));
    let plan = import::load(&backup, None, &options).unwrap();
    assert_eq!(plan.format, ImportFormat::Hide);
    let summary = fresh.import(plan).unwrap();
    assert_eq!((summary.added, summary.profiles), (1, 1));
    let resolved = fresh
        .resolve_env(&hide_core::EnvSpec {
            profile: Some("dev".into()),
            vars: vec![],
        })
        .unwrap();
    assert_eq!(resolved[0].value.expose(), "sk-ant-x");
    assert_eq!(
        resolved[1].value.expose(),
        "123.apps",
        "custom fields survive"
    );
    let restored = fresh.find_by_title("Claude").unwrap();
    assert!(restored.custom("webhook secret").unwrap().secret);
    assert!(!restored.custom("Client ID").unwrap().secret);

    // Importing the same backup again adds nothing.
    let again = fresh
        .import(import::load(&backup, None, &options).unwrap())
        .unwrap();
    assert_eq!((again.added, again.duplicates), (0, 1));
    assert_eq!(again.skipped, ["profile \"dev\" already exists"]);
}

#[test]
fn plaintext_exports_and_shred() {
    let (dir, mut v) = vault();
    v.add(Entry::password("Mail", "me", "p@ss,word")).unwrap();
    let json = v.export_json();
    assert!(json.contains("p@ss,word") && json.contains("\"exported_by\""));
    let csv = v.export_csv();
    assert!(
        csv.lines()
            .next()
            .unwrap()
            .starts_with("title,type,username,secret")
    );
    assert!(csv.contains("\"p@ss,word\""));

    // A HideOS CSV export can be re-imported as browser CSV.
    let file = dir.path().join("export.csv");
    fs::write(&file, csv.as_bytes()).unwrap();
    import::shred(&file).unwrap();
    assert!(!file.exists());
}
