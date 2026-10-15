//! `hide totp`, otpauth URIs and key-format detection.

use std::{
    io::Write,
    path::PathBuf,
    process::{Command, Output, Stdio},
};

use hide_core::TotpConfig;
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
        env.ok(&["init"], "");
        env
    }

    fn run(&self, args: &[&str], extra: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_hide"))
            .arg("--vault")
            .arg(&self.vault)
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
            .write_all(format!("{PW}\n{extra}").as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    /// Returns (stdout, stderr), asserting success.
    fn ok(&self, args: &[&str], extra: &str) -> (String, String) {
        let out = self.run(args, extra);
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(out.status.success(), "hide {args:?} failed: {stderr}");
        (String::from_utf8(out.stdout).unwrap(), stderr)
    }
}

const URI: &str = "otpauth://totp/AWS:root?secret=JBSWY3DPEHPK3PXP&issuer=AWS&digits=6&period=30";

#[test]
fn totp_from_uri_prints_the_current_code() {
    let env = Env::new();
    env.ok(
        &["add", "totp", "AWS root", "--secret-stdin"],
        &format!("{URI}\n"),
    );

    let config = TotpConfig::parse_uri(URI).unwrap();
    let before = config.now().unwrap().code;
    let (code, _) = env.ok(&["totp", "aws root"], "");
    let after = config.now().unwrap().code;
    let code = code.trim();
    assert!(
        code == before || code == after,
        "{code} vs {before}/{after}"
    );

    // The URI's issuer/account were used, and the secret was normalised.
    let (shown, _) = env.ok(&["show", "AWS root", "--reveal"], "");
    assert!(shown.contains("Issuer  AWS"), "{shown}");
    assert!(shown.contains("Account  root"), "{shown}");
    assert!(shown.contains("JBSWY3DPEHPK3PXP"));
    assert!(shown.contains("valid for"));
}

#[test]
fn invalid_totp_secret_is_rejected() {
    let env = Env::new();
    let out = env.run(&["add", "totp", "Bad", "--secret-stdin"], "not base32!\n");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("base32"));

    // Entries without 2FA have no code.
    env.ok(&["add", "note", "N", "--secret-stdin"], "x\n");
    let out = env.run(&["totp", "N"], "");
    assert!(String::from_utf8_lossy(&out.stderr).contains("has no 2FA code"));
}

#[test]
fn known_key_formats_fill_provider_and_env() {
    let env = Env::new();
    let (_, note) = env.ok(
        &["add", "api-key", "Claude", "--secret-stdin"],
        "sk-ant-api03-abc\n",
    );
    assert!(note.contains("Anthropic key"), "{note}");
    let (shown, _) = env.ok(&["show", "Claude"], "");
    assert!(shown.contains("anthropic"));
    assert!(shown.contains("ANTHROPIC_API_KEY"));
    assert!(shown.contains("https://console.anthropic.com/settings/keys"));

    // An explicit provider decides the env var even if the key has no prefix.
    env.ok(
        &["add", "token", "Vercel", "-p", "vercel", "--secret-stdin"],
        "abc123\n",
    );
    assert!(env.ok(&["show", "Vercel"], "").0.contains("VERCEL_TOKEN"));

    // Explicit flags always win over detection.
    env.ok(
        &[
            "add",
            "api-key",
            "Other",
            "--env",
            "MY_KEY",
            "--secret-stdin",
        ],
        "sk-proj-zzz\n",
    );
    let (shown, _) = env.ok(&["show", "Other"], "");
    assert!(
        shown.contains("MY_KEY") && shown.contains("openai"),
        "{shown}"
    );

    let (list, _) = env.ok(&["providers"], "");
    assert!(list.contains("ANTHROPIC_API_KEY") && list.contains("ghp_"));
}
