//! End-to-end tests driving the real `hide` binary through `--password-stdin`.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

const PW: &str = "test master password";

struct Env {
    _dir: TempDir,
    vault: PathBuf,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault.hide");
        let env = Self { _dir: dir, vault };
        env.ok(&["init"], &format!("{PW}\n"));
        env
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        run_hide(&self.vault, args, stdin)
    }

    /// Runs with `--password-stdin` and asserts success; returns stdout.
    fn ok(&self, args: &[&str], stdin: &str) -> String {
        let out = self.run(args, stdin);
        assert!(
            out.status.success(),
            "hide {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn unlocked(&self, args: &[&str]) -> String {
        self.ok(args, &format!("{PW}\n"))
    }

    fn fails(&self, args: &[&str], stdin: &str) -> String {
        let out = self.run(args, stdin);
        assert!(
            !out.status.success(),
            "hide {args:?} unexpectedly succeeded"
        );
        String::from_utf8(out.stderr).unwrap()
    }
}

/// No agent ever listens here, so a running HideOS app can't affect tests.
const NO_AGENT_PIPE: &str = r"\\.\pipe\hideos-cli-tests-no-agent";

fn run_hide(vault: &Path, args: &[&str], stdin: &str) -> Output {
    run_hide_with(vault, args, stdin, NO_AGENT_PIPE, None)
}

fn run_hide_with(
    vault: &Path,
    args: &[&str],
    stdin: &str,
    pipe: &str,
    cwd: Option<&Path>,
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hide"));
    cmd.arg("--vault")
        .arg(vault)
        .arg("--password-stdin")
        .args(args)
        .env_remove("HIDE_VAULT")
        .env_remove("HIDE_NO_AGENT")
        .env("HIDE_AGENT_PIPE", pipe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn add_list_show_get_api_key() {
    let env = Env::new();
    env.ok(
        &[
            "add",
            "api-key",
            "Claude",
            "--provider",
            "anthropic",
            "--env",
            "ANTHROPIC_API_KEY",
            "--tag",
            "work",
            "--secret-stdin",
        ],
        &format!("{PW}\nsk-ant-api03-secret\n"),
    );

    let list = env.unlocked(&["list"]);
    assert!(list.contains("Claude"));
    assert!(list.contains("anthropic (ANTHROPIC_API_KEY)"));
    assert!(!list.contains("sk-ant"));

    let shown = env.unlocked(&["show", "claude"]);
    assert!(shown.contains("********"));
    assert!(!shown.contains("sk-ant"));
    assert!(
        env.unlocked(&["show", "Claude", "--reveal"])
            .contains("sk-ant-api03-secret")
    );

    assert_eq!(
        env.unlocked(&["get", "Claude", "--print"]),
        "sk-ant-api03-secret\n"
    );
    assert_eq!(
        env.unlocked(&["get", "Claude", "--field", "env", "--print"]),
        "ANTHROPIC_API_KEY\n"
    );
    assert!(env.unlocked(&["show", "Claude"]).contains("Last used"));
}

#[test]
fn custom_fields_through_add_show_get_and_edit() {
    let env = Env::new();
    env.ok(
        &[
            "add",
            "api-key",
            "Google Drive",
            "-p",
            "google_oauth",
            "--plain-field",
            "Client ID=123.apps.googleusercontent.com",
            "--field",
            "Webhook secret=whsec_abc",
            "--secret-stdin",
        ],
        &format!("{PW}\nGOCSPX-client-secret\n"),
    );

    let shown = env.unlocked(&["show", "Google Drive"]);
    assert!(
        shown.contains("Client ID  123.apps.googleusercontent.com"),
        "{shown}"
    );
    assert!(shown.contains("Webhook secret  ********"), "{shown}");
    assert!(!shown.contains("whsec_abc"));
    assert!(
        env.unlocked(&["show", "Google Drive", "--reveal"])
            .contains("whsec_abc")
    );

    assert_eq!(
        env.unlocked(&["get", "Google Drive", "--print"]),
        "GOCSPX-client-secret\n"
    );
    assert_eq!(
        env.unlocked(&["get", "Google Drive", "--field", "client id", "--print"]),
        "123.apps.googleusercontent.com\n"
    );
    // Old spellings of the built-in fields still work.
    assert_eq!(
        env.unlocked(&["get", "Google Drive", "--field", "env", "--print"]),
        "GOOGLE_CLIENT_SECRET\n"
    );

    let err = env.fails(
        &["get", "Google Drive", "--field", "Nope", "--print"],
        &format!("{PW}\n"),
    );
    assert!(
        err.contains("Client ID") && err.contains("Webhook secret"),
        "{err}"
    );

    // A bare --field would have to prompt, and stdin holds the master password.
    let err = env.fails(
        &["add", "note", "X", "--field", "PIN", "--secret-stdin"],
        &format!("{PW}\nbody\n"),
    );
    assert!(err.contains("NAME=VALUE"), "{err}");
    assert!(
        env.fails(
            &["add", "note", "Y", "--plain-field", "PIN", "--secret-stdin"],
            &format!("{PW}\nbody\n")
        )
        .contains("--plain-field needs NAME=VALUE")
    );

    env.unlocked(&[
        "edit",
        "Google Drive",
        "--set-plain-field",
        "client id=456.apps.googleusercontent.com",
        "--set-field",
        "Refresh token=rt_1",
        "--rm-field",
        "webhook secret",
    ]);
    let shown = env.unlocked(&["show", "Google Drive"]);
    assert!(shown.contains("Client ID  456.apps"), "{shown}");
    assert!(!shown.contains("Webhook secret"), "{shown}");
    assert!(shown.contains("Refresh token  ********"), "{shown}");
    assert!(
        !shown.contains("previous value"),
        "custom fields stay out of history"
    );

    let err = env.fails(
        &["edit", "Google Drive", "--rm-field", "ghost"],
        &format!("{PW}\n"),
    );
    assert!(err.contains("has no \"ghost\" field"), "{err}");
}

#[test]
fn wrong_password_is_rejected() {
    let env = Env::new();
    let err = env.fails(&["list"], "not it\n");
    assert!(err.contains("wrong master password"), "{err}");
}

#[test]
fn generated_password_and_search_resolution() {
    let env = Env::new();
    env.unlocked(&[
        "add",
        "password",
        "Email",
        "-u",
        "omar",
        "--url",
        "https://mail.example.com",
        "--generate",
        "--length",
        "32",
    ]);
    env.unlocked(&[
        "add",
        "password",
        "Email backup",
        "-u",
        "omar2",
        "--generate",
    ]);

    // Exact title wins over the fuzzy match on "Email backup".
    let pw = env.unlocked(&["get", "email", "--print"]);
    assert_eq!(pw.trim_end().chars().count(), 32);
    assert_eq!(
        env.unlocked(&["get", "backup", "--field", "username", "--print"]),
        "omar2\n"
    );

    let err = env.fails(&["get", "omar", "--print"], &format!("{PW}\n"));
    assert!(err.contains("matches 2 entries"), "{err}");
    assert!(
        env.fails(&["get", "nothing", "--print"], &format!("{PW}\n"))
            .contains("no entry")
    );
}

#[test]
fn edit_rotates_secret_and_updates_fields() {
    let env = Env::new();
    env.ok(
        &[
            "add",
            "token",
            "GitHub",
            "-p",
            "github",
            "--expires",
            "2099-01-31",
            "--secret-stdin",
        ],
        &format!("{PW}\nghp_old\n"),
    );
    env.ok(
        &[
            "edit",
            "GitHub",
            "--title",
            "GitHub PAT",
            "--env",
            "GITHUB_TOKEN",
            "--add-tag",
            "dev",
            "--favorite",
            "--secret-stdin",
        ],
        &format!("{PW}\nghp_new\n"),
    );

    assert_eq!(env.unlocked(&["get", "GitHub PAT", "--print"]), "ghp_new\n");
    let shown = env.unlocked(&["show", "GitHub PAT"]);
    assert!(shown.contains("GITHUB_TOKEN"));
    assert!(shown.contains("1 previous value"));
    assert!(shown.contains("2099-01-31") || shown.contains("2099-02-01"));
    assert!(
        env.unlocked(&["list", "--tag", "dev"])
            .contains("★ GitHub PAT")
    );

    let err = env.fails(&["edit", "GitHub PAT", "-u", "me"], &format!("{PW}\n"));
    assert!(err.contains("only apply to password entries"), "{err}");
}

#[test]
fn remove_requires_yes_without_a_terminal() {
    let env = Env::new();
    env.ok(
        &["add", "note", "Codes", "--secret-stdin"],
        &format!("{PW}\n1111\n2222\n"),
    );
    assert_eq!(env.unlocked(&["get", "Codes", "--print"]), "1111\n2222\n");

    assert!(
        env.fails(&["rm", "Codes"], &format!("{PW}\n"))
            .contains("--yes")
    );
    env.unlocked(&["rm", "Codes", "--yes"]);
    assert!(env.unlocked(&["list"]).is_empty());
}

#[test]
fn init_and_passwd() {
    let env = Env::new();
    assert!(
        env.fails(&["init"], &format!("{PW}\n"))
            .contains("already exists")
    );

    let other = env.vault.with_file_name("short.hide");
    let out = run_hide(&other, &["init"], "short\n");
    assert!(String::from_utf8_lossy(&out.stderr).contains("at least 8"));
    assert!(!other.exists());

    env.ok(&["passwd"], &format!("{PW}\nbrand new password\n"));
    assert!(
        env.fails(&["list"], &format!("{PW}\n"))
            .contains("wrong master password")
    );
    env.ok(&["list"], "brand new password\n");
}

#[test]
fn list_filters_by_type() {
    let env = Env::new();
    env.ok(
        &["add", "note", "A note", "--secret-stdin"],
        &format!("{PW}\nx\n"),
    );
    env.ok(
        &["add", "api-key", "A key", "--secret-stdin"],
        &format!("{PW}\ny\n"),
    );
    let keys = env.unlocked(&["list", "--type", "api-key"]);
    assert!(keys.contains("A key") && !keys.contains("A note"));
}

#[test]
fn gen_needs_no_vault() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("none.hide");
    let out = run_hide(&missing, &["gen", "--length", "40", "--no-symbols"], "");
    assert!(out.status.success());
    let pw = String::from_utf8(out.stdout).unwrap();
    assert_eq!(pw.trim_end().len(), 40);
    assert!(pw.trim_end().chars().all(|c| c.is_ascii_alphanumeric()));

    let out = run_hide(
        &missing,
        &["gen", "--passphrase", "--words", "5", "--separator", "."],
        "",
    );
    assert_eq!(
        String::from_utf8(out.stdout)
            .unwrap()
            .trim_end()
            .split('.')
            .count(),
        5
    );
    assert!(!missing.exists());
}
