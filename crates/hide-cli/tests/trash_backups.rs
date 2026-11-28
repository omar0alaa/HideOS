//! `hide trash` and `hide backups`.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use tempfile::TempDir;

const PW: &str = "test master password";

fn run(vault: &Path, args: &[&str], extra: &str) -> Output {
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
        .write_all(format!("{PW}\n{extra}").as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn ok(vault: &Path, args: &[&str], extra: &str) -> String {
    let out = run(vault, args, extra);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "hide {args:?}: {err}");
    format!("{}{err}", String::from_utf8_lossy(&out.stdout))
}

fn setup() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.hide");
    ok(&vault, &["init"], "");
    ok(
        &vault,
        &["add", "note", "Recovery codes", "--secret-stdin"],
        "1111\n",
    );
    ok(
        &vault,
        &["add", "password", "GitHub", "-u", "omar", "--secret-stdin"],
        "pw\n",
    );
    (dir, vault)
}

#[test]
fn deleted_entries_can_be_listed_restored_and_emptied() {
    let (_dir, vault) = setup();
    assert!(ok(&vault, &["trash"], "").contains("The Trash is empty."));
    ok(&vault, &["rm", "GitHub", "--yes"], "");
    ok(&vault, &["rm", "Recovery codes", "--yes"], "");

    let list = ok(&vault, &["trash", "list"], "");
    assert!(
        list.contains("GitHub") && list.contains("deleted"),
        "{list}"
    );
    assert!(!ok(&vault, &["list"], "").contains("GitHub"));

    assert!(ok(&vault, &["trash", "restore", "github"], "").contains("Restored \"GitHub\""));
    assert!(ok(&vault, &["list"], "").contains("GitHub"));
    assert!(
        !run(&vault, &["trash", "restore", "nothing like it"], "")
            .status
            .success()
    );

    // No terminal and no --yes: refuse rather than hang.
    assert!(!run(&vault, &["trash", "empty"], "").status.success());
    assert!(ok(&vault, &["trash", "empty", "--yes"], "").contains("Deleted 1 entry for good."));
    assert!(ok(&vault, &["trash"], "").contains("The Trash is empty."));
}

#[test]
fn backups_can_be_listed_and_restored() {
    let (_dir, vault) = setup();
    ok(&vault, &["rm", "GitHub", "--yes"], "");
    ok(&vault, &["trash", "empty", "--yes"], "");

    let list = ok(&vault, &["backups"], "");
    assert!(list.contains("FILE") && list.contains("saved"), "{list}");
    // The copy from before GitHub was deleted holds both entries.
    let line = list
        .lines()
        .find(|l| l.starts_with("rev") && l.trim_end().ends_with(" 2"))
        .unwrap_or_else(|| panic!("{list}"));
    let file = line.split_whitespace().next().unwrap();

    let out = ok(&vault, &["backups", "restore", file], "");
    assert!(out.contains("Brought back 1 entry."), "{out}");
    assert!(ok(&vault, &["list"], "").contains("GitHub"));

    // Going back to the copy from before anything was added.
    let empty = ok(&vault, &["backups", "list"], "")
        .lines()
        .find(|l| l.starts_with("rev") && l.trim_end().ends_with(" 0"))
        .map(|l| l.split_whitespace().next().unwrap().to_owned())
        .unwrap();
    assert!(
        !run(&vault, &["backups", "restore", &empty, "--replace"], "")
            .status
            .success()
    );
    let out = ok(
        &vault,
        &["backups", "restore", &empty, "--replace", "--yes"],
        "",
    );
    assert!(out.contains("moved 2 entries to the Trash"), "{out}");
    assert!(!ok(&vault, &["list"], "").contains("GitHub"));
    assert!(ok(&vault, &["trash"], "").contains("GitHub"));

    assert!(
        !run(&vault, &["backups", "restore", "../vault.hide"], "")
            .status
            .success()
    );
}
