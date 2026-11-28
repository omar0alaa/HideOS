//! Key files, recovery codes and file encryption through the real `hide` binary.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

const PW: &str = "test master password";

struct Env {
    dir: TempDir,
    vault: PathBuf,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault.hide");
        let env = Self { dir, vault };
        env.ok(&["init"], &format!("{PW}\n"));
        env
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        run_hide(&self.vault, args, stdin)
    }

    /// Runs and asserts success; returns stdout.
    fn ok(&self, args: &[&str], stdin: &str) -> String {
        let out = self.run(args, stdin);
        assert!(
            out.status.success(),
            "hide {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// Runs, asserts failure; returns stderr.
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
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_hide"));
    cmd.arg("--vault")
        .arg(vault)
        .arg("--password-stdin")
        .args(args)
        .env_remove("HIDE_VAULT")
        .env_remove("HIDE_NO_AGENT")
        .env_remove("HIDE_KEY_FILE")
        .env("HIDE_AGENT_PIPE", NO_AGENT_PIPE)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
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
fn key_file_is_required_until_removed() {
    let env = Env::new();
    let key = env.path("k.hidekey");
    let key_arg = key.to_str().unwrap();
    let pw = format!("{PW}\n");

    env.ok(&["keyfile", "new", key_arg], &pw);
    assert!(key.exists());

    let err = env.fails(&["list"], &pw);
    assert!(err.contains("key file"), "stderr was: {err}");

    env.ok(&["--key-file", key_arg, "list"], &pw);
    let status = env.ok(&["keyfile", "status"], "");
    assert!(status.contains("needs a key file"), "status was: {status}");

    env.ok(&["--key-file", key_arg, "keyfile", "remove"], &pw);
    env.ok(&["list"], &pw);
    let status = env.ok(&["keyfile", "status"], "");
    assert!(status.contains("doesn't use"), "status was: {status}");
}

#[test]
fn recovery_code_replaces_the_password() {
    let env = Env::new();
    let pw = format!("{PW}\n");

    let code = env.ok(&["recovery", "new", "--yes"], &pw).trim().to_owned();
    let groups: Vec<&str> = code.split('-').collect();
    assert_eq!(groups.len(), 6, "code was: {code}");
    assert!(
        groups.iter().all(|g| g.chars().count() == 5),
        "code was: {code}"
    );

    let shown = env.ok(&["recovery", "show"], &pw);
    assert_eq!(shown.trim(), code);

    let new_pw = "a brand new password";
    env.ok(&["recovery", "use"], &format!("{code}\n{new_pw}\n"));

    env.fails(&["list"], &pw);
    env.ok(&["list"], &format!("{new_pw}\n"));
}

#[test]
fn encrypt_and_decrypt_a_file() {
    let env = Env::new();
    let text = "quarterly numbers nobody should read";
    let source = env.path("report.txt");
    fs::write(&source, text).unwrap();
    let out = env.path("out.bin");
    let restored = env.path("restored");
    let pw = "file password 1\n";

    env.ok(
        &[
            "encrypt",
            source.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ],
        pw,
    );
    let bytes = fs::read(&out).unwrap();
    assert!(!contains(&bytes, text.as_bytes()));
    assert!(!contains(&bytes, b"report"));

    env.ok(
        &[
            "decrypt",
            out.to_str().unwrap(),
            "-o",
            restored.to_str().unwrap(),
        ],
        pw,
    );
    assert_eq!(
        fs::read_to_string(restored.join("report.txt")).unwrap(),
        text
    );

    let err = env.fails(
        &[
            "decrypt",
            out.to_str().unwrap(),
            "-o",
            restored.to_str().unwrap(),
        ],
        "wrong password\n",
    );
    assert!(err.contains("wrong password"), "stderr was: {err}");
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
