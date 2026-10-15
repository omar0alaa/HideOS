//! `hide check` (offline) and `hide scan`.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

const PW: &str = "test master password";
const GH: &str = "ghp_0123456789abcdefghijABCDEFGHIJ012345"; // hide:allow (test fixture)

struct Env {
    dir: TempDir,
    vault: PathBuf,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault.hide");
        let env = Self { dir, vault };
        assert!(env.run(None, &["init"], "").status.success());
        env
    }

    fn run(&self, cwd: Option<&Path>, args: &[&str], extra: &str) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hide"));
        cmd.arg("--vault")
            .arg(&self.vault)
            .arg("--password-stdin")
            .args(args)
            .env("HIDE_NO_AGENT", "1")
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
            .write_all(format!("{PW}\n{extra}").as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn add(&self, args: &[&str], secret: &str) {
        let out = self.run(
            None,
            &[args, &["--secret-stdin"]].concat(),
            &format!("{secret}\n"),
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

#[test]
fn check_reports_weak_reused_and_expired() {
    let env = Env::new();
    env.add(&["add", "password", "Forum", "-u", "me"], "password1");
    env.add(&["add", "password", "Shop", "-u", "me"], "password1");
    env.add(
        &["add", "password", "Bank", "-u", "me"],
        "q8#Lv!2rTz@9mWp$4xYc",
    );
    env.add(
        &[
            "add",
            "token",
            "Old",
            "-p",
            "github",
            "--expires",
            "2020-01-01",
        ],
        "ghp_x",
    );

    let out = env.run(None, &["check"], "");
    assert!(out.status.success());
    let report = text(&out);
    assert!(report.contains("Vault health:"), "{report}");
    assert!(report.contains("Weak passwords (2)"), "{report}");
    assert!(report.contains("Reused passwords (1)"));
    assert!(report.contains("Forum, Shop") || report.contains("Shop, Forum"));
    assert!(report.contains("Expired (1)"));
    assert!(
        !report.contains("Bank"),
        "a strong unique password isn't flagged"
    );
    assert!(
        !report.contains("password1"),
        "secrets never appear in the report"
    );
    assert!(report.contains("Online checks are off"));
}

#[test]
fn scan_finds_known_formats_in_files_including_dotfiles() {
    let env = Env::new();
    let project = env.dir.path().join("project");
    fs::create_dir_all(project.join("src")).unwrap();
    fs::write(project.join(".env"), format!("GITHUB_TOKEN={GH}\n")).unwrap();
    fs::write(project.join("src/app.js"), "const ok = 'nothing here';\n").unwrap();
    fs::write(project.join("blob.bin"), [0u8, 1, 2, 3]).unwrap();

    let out = env.run(Some(&project), &["scan"], "");
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(".env:1:14  github key format  ghp_…(40 chars)"),
        "{stdout}"
    );
    assert!(
        !text(&out).contains(GH),
        "the full key must never be printed"
    );

    fs::remove_file(project.join(".env")).unwrap();
    let clean = env.run(Some(&project), &["scan"], "");
    assert_eq!(clean.status.code(), Some(0));
    assert!(text(&clean).contains("No secrets found"));
}

#[test]
fn scan_with_vault_finds_exact_secrets() {
    let env = Env::new();
    env.add(
        &["add", "password", "Prod DB", "-u", "admin"],
        "correct-horse-db",
    );
    let project = env.dir.path().join("p");
    fs::create_dir_all(&project).unwrap();
    fs::write(
        project.join("config.yml"),
        "db:\n  password: correct-horse-db\n",
    )
    .unwrap();

    // Without --match-vault an arbitrary password isn't recognisable.
    assert_eq!(
        env.run(Some(&project), &["scan"], "").status.code(),
        Some(0)
    );

    let out = env.run(Some(&project), &["scan", "--match-vault"], "");
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("config.yml:2:13  your secret from \"Prod DB\""),
        "{stdout}"
    );
    assert!(!stdout.contains("horse"));
}

#[test]
fn scan_staged_and_git_history() {
    if Command::new("git").arg("--version").output().is_err() {
        eprintln!("git not installed; skipping");
        return;
    }
    let env = Env::new();
    let repo = env.dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    fs::write(repo.join("README.md"), "hello\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "init"]);

    // A key staged for commit is caught by the pre-commit style check.
    fs::write(
        repo.join("deploy.sh"),
        format!("#!/bin/sh\n\nexport TOKEN={GH}\n"),
    )
    .unwrap();
    git(&repo, &["add", "deploy.sh"]);
    let staged = env.run(Some(&repo), &["scan", "--staged"], "");
    assert_eq!(staged.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&staged.stdout).contains("deploy.sh:3:14"),
        "{}",
        text(&staged)
    );

    // Committed, then deleted: still in history.
    git(&repo, &["commit", "-q", "-m", "oops"]);
    fs::remove_file(repo.join("deploy.sh")).unwrap();
    git(&repo, &["commit", "-qam", "remove"]);
    assert_eq!(env.run(Some(&repo), &["scan"], "").status.code(), Some(0));
    let history = env.run(Some(&repo), &["scan", "--git"], "");
    assert_eq!(history.status.code(), Some(1));
    let out = String::from_utf8_lossy(&history.stdout);
    assert!(out.contains(":deploy.sh:3:14  github key format"), "{out}");
    assert!(
        text(&history).contains("1 possible secret in git history"),
        "{}",
        text(&history)
    );
}
