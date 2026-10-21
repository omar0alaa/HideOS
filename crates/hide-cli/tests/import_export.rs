//! `hide import` and `hide export`. Fixtures contain fake credentials. hide:allow

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

const PW: &str = "test master password";

fn run(vault: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_hide"))
        .arg("--vault")
        .arg(vault)
        .arg("--password-stdin")
        .args(args)
        .env("HIDE_NO_AGENT", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn ok(vault: &Path, args: &[&str], stdin: &str) -> String {
    let out = run(vault, args, stdin);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "hide {args:?}: {err}");
    format!("{}{err}", String::from_utf8_lossy(&out.stdout))
}

fn setup() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.hide");
    ok(&vault, &["init"], &format!("{PW}\n"));
    (dir, vault)
}

fn pw() -> String {
    format!("{PW}\n")
}

#[test]
fn import_browser_csv_with_dry_run_and_shred() {
    let (dir, vault) = setup();
    let csv = dir.path().join("Chrome Passwords.csv");
    fs::write(&csv, "name,url,username,password,note\nGitHub,https://github.com,omar,gh-pass,\n,https://example.com/,me,ex-pass,\n").unwrap();

    let dry = ok(
        &vault,
        &["import", csv.to_str().unwrap(), "--dry-run"],
        &pw(),
    );
    assert!(dry.contains("browser passwords (CSV)"), "{dry}");
    assert!(dry.contains("+ GitHub (password)") && dry.contains("+ example.com (password)"));
    assert!(dry.contains("Dry run"));
    assert!(
        ok(&vault, &["list"], &pw()).trim().is_empty()
            || !ok(&vault, &["list"], &pw()).contains("GitHub")
    );

    // No terminal and no --yes: refuse rather than hang.
    assert!(
        !run(&vault, &["import", csv.to_str().unwrap()], &pw())
            .status
            .success()
    );

    let done = ok(
        &vault,
        &["import", csv.to_str().unwrap(), "--yes", "--delete-source"],
        &pw(),
    );
    assert!(done.contains("Imported 2 entries"), "{done}");
    assert!(!csv.exists(), "source was shredded");
    assert_eq!(
        ok(&vault, &["get", "github", "--print"], &pw())
            .lines()
            .next(),
        Some("gh-pass")
    );
}

#[test]
fn import_dotenv_creates_a_runnable_profile() {
    let (dir, vault) = setup();
    let env = dir.path().join(".env");
    fs::write(
        &env,
        "PORT=8080\nOPENAI_API_KEY=sk-proj-abcdefghij\nSTRIPE_SECRET=sk_test_123\n",
    )
    .unwrap();
    let out = ok(
        &vault,
        &[
            "import",
            env.to_str().unwrap(),
            "--profile",
            "shop",
            "--yes",
        ],
        &pw(),
    );
    assert!(out.contains("Imported 2 entries and 1 profile(s)"), "{out}");
    assert!(out.contains("skipped PORT"));

    let shown = ok(&vault, &["profile", "show", "shop"], &pw());
    assert!(
        shown.contains("OPENAI_API_KEY") && shown.contains("STRIPE_SECRET"),
        "{shown}"
    );
}

#[test]
fn encrypted_export_restores_into_a_new_vault() {
    let (dir, vault) = setup();
    ok(
        &vault,
        &["add", "api-key", "Claude", "--secret-stdin"],
        &format!("{PW}\nsk-ant-api03-zzz\n"),
    );
    ok(&vault, &["profile", "create", "dev"], &pw());
    ok(&vault, &["profile", "add", "dev", "Claude"], &pw());

    let backup = dir.path().join("backup.hide");
    ok(
        &vault,
        &["export", backup.to_str().unwrap()],
        &format!("{PW}\nbackup password 1\n"),
    );
    assert!(fs::read(&backup).unwrap().starts_with(b"HIDE"));
    // Won't overwrite.
    assert!(
        !run(
            &vault,
            &["export", backup.to_str().unwrap()],
            &format!("{PW}\nx\n")
        )
        .status
        .success()
    );

    let fresh = dir.path().join("fresh.hide");
    ok(&fresh, &["init"], "other master pw\n");
    let wrong = run(
        &fresh,
        &["import", backup.to_str().unwrap(), "--yes"],
        "other master pw\nnope\n",
    );
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("wrong master password"));

    let restored = ok(
        &fresh,
        &["import", backup.to_str().unwrap(), "--yes"],
        "other master pw\nbackup password 1\n",
    );
    assert!(
        restored.contains("HideOS backup")
            && restored.contains("Imported 1 entry and 1 profile(s)"),
        "{restored}"
    );
    assert!(
        ok(&fresh, &["profile", "show", "dev"], "other master pw\n").contains("ANTHROPIC_API_KEY")
    );
    assert!(fs::metadata(&backup).is_ok(), "backups aren't shredded");
}

#[test]
fn plaintext_export_needs_explicit_flag() {
    let (dir, vault) = setup();
    ok(
        &vault,
        &["add", "note", "N", "--secret-stdin"],
        &format!("{PW}\nsecret body\n"),
    );
    let json = dir.path().join("out.json");
    let refused = run(
        &vault,
        &["export", json.to_str().unwrap(), "--format", "json"],
        &pw(),
    );
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--plaintext"));
    assert!(!json.exists());

    ok(
        &vault,
        &[
            "export",
            json.to_str().unwrap(),
            "--format",
            "json",
            "--plaintext",
        ],
        &pw(),
    );
    assert!(fs::read_to_string(&json).unwrap().contains("secret body"));
    let csv = dir.path().join("out.csv");
    ok(
        &vault,
        &[
            "export",
            csv.to_str().unwrap(),
            "--format",
            "csv",
            "--plaintext",
        ],
        &pw(),
    );
    assert!(fs::read_to_string(&csv).unwrap().starts_with("title,type,"));
}

#[test]
fn apple_and_google_csv_round_trip() {
    let (dir, vault) = setup();
    let apple = dir.path().join("Passwords.csv");
    fs::write(
        &apple,
        "\u{feff}Title,URL,Username,Password,Notes,OTPAuth\r\n\
         GitHub,https://github.com/,omar,\"gh,pass\",\"two\r\nlines\",otpauth://totp/GitHub:omar?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30\r\n\
         GitHub,https://gist.github.com/,omar,\"gh,pass\",\"two\r\nlines\",otpauth://totp/GitHub:omar?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30\r\n\
         Router,,admin,=1+2,,\r\n",
    )
    .unwrap();
    let out = ok(&vault, &["import", apple.to_str().unwrap(), "--yes"], &pw());
    assert!(
        out.contains("Apple Passwords (CSV)") && out.contains("Imported 2 entries"),
        "{out}"
    );
    let code = ok(&vault, &["totp", "GitHub"], &pw());
    assert!(code.trim().lines().next().unwrap().len() == 6, "{code}");
    assert_eq!(
        ok(&vault, &["get", "Router", "--print"], &pw())
            .lines()
            .next(),
        Some("=1+2")
    );

    let google = dir.path().join("hideos-for-google.csv");
    let refused = run(
        &vault,
        &["export", google.to_str().unwrap(), "--format", "google-csv"],
        &pw(),
    );
    assert!(!refused.status.success() && !google.exists());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--plaintext"));

    let mut files = Vec::new();
    for (format, name) in [
        ("google-csv", "hideos-for-google.csv"),
        ("apple-csv", "hideos-for-apple.csv"),
    ] {
        let file = dir.path().join(name);
        let said = ok(
            &vault,
            &[
                "export",
                file.to_str().unwrap(),
                "--format",
                format,
                "--plaintext",
            ],
            &pw(),
        );
        assert!(
            said.contains("Wrote 2 logins") && said.contains("No website on 1 login"),
            "{said}"
        );
        files.push(file);
    }
    let google_text = fs::read_to_string(&files[0]).unwrap();
    assert!(google_text.starts_with("name,url,username,password,note\n"));
    assert!(!google_text.contains("otpauth"));
    let apple_text = fs::read_to_string(&files[1]).unwrap();
    assert!(apple_text.starts_with("Title,URL,Username,Password,Notes,OTPAuth\n"));

    // Each file imports into a fresh vault, and exporting that again gives the same file.
    for (i, (file, format, text)) in [
        (&files[0], "google-csv", &google_text),
        (&files[1], "apple-csv", &apple_text),
    ]
    .into_iter()
    .enumerate()
    {
        let fresh = dir.path().join(format!("fresh{i}.hide"));
        ok(&fresh, &["init"], &pw());
        ok(&fresh, &["import", file.to_str().unwrap(), "--yes"], &pw());
        let again = dir.path().join(format!("again{i}.csv"));
        ok(
            &fresh,
            &[
                "export",
                again.to_str().unwrap(),
                "--format",
                format,
                "--plaintext",
            ],
            &pw(),
        );
        assert_eq!(&fs::read_to_string(&again).unwrap(), text, "{format}");
    }
}
