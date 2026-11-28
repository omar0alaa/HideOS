//! `list`, `show`, `get`, `rm` and `export` with cards, identities, SSH keys,
//! passkeys, file keys and attachments, which only the app can add.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use hide_core::{Entry, EntryKind, Vault};
use tempfile::TempDir;

const PW: &str = "test master password";
/// No agent ever listens here, so a running HideOS app can't affect tests.
const NO_AGENT_PIPE: &str = r"\\.\pipe\hideos-cli-tests-no-agent";

fn run(vault: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_hide"))
        .arg("--vault")
        .arg(vault)
        .arg("--password-stdin")
        .args(args)
        .env_remove("HIDE_VAULT")
        .env_remove("HIDE_NO_AGENT")
        .env("HIDE_AGENT_PIPE", NO_AGENT_PIPE)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{PW}\n").as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn ok(vault: &Path, args: &[&str]) -> String {
    let out = run(vault, args);
    assert!(
        out.status.success(),
        "hide {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn setup() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("vault.hide");
    ok(&vault, &["init"]);
    let mut v = Vault::open(&vault, PW).unwrap();
    let card = v
        .add(
            Entry::card(
                "Visa",
                "Ada Lovelace",
                "4242 4242 4242 4242",
                "08/40",
                "123",
            )
            .unwrap(),
        )
        .unwrap();
    v.add_attachment(card, "receipt.pdf", b"%PDF").unwrap();
    v.add(Entry::identity("Home", "Ada Lovelace", "ada@example.com"))
        .unwrap();
    v.add(Entry::new(
        "GitHub passkey",
        EntryKind::passkey("github.com", "ada", "dXNlcg", "Y3JlZA", "cGtjczgtc2VjcmV0"),
    ))
    .unwrap();
    v.add(Entry::new(
        "Taxes",
        EntryKind::file_key(&"ab".repeat(32), "Taxes.pdf", 52_000).unwrap(),
    ))
    .unwrap();
    v.save().unwrap();
    (dir, vault)
}

#[test]
fn list_and_show_every_kind() {
    let (_dir, vault) = setup();
    let list = ok(&vault, &["list"]);
    for expected in [
        "card",
        "visa •••• 4242",
        "identity",
        "Ada Lovelace <ada@example.com>",
        "passkey",
        "ada @ github.com",
        "file_key",
        "Taxes.pdf",
    ] {
        assert!(list.contains(expected), "{expected:?} in\n{list}");
    }
    assert!(!list.contains("4242424242424242"));
    let cards = ok(&vault, &["list", "--type", "card"]);
    assert!(cards.contains("Visa") && !cards.contains("Home"));

    let card = ok(&vault, &["show", "Visa"]);
    assert!(card.contains("•••• 4242") && card.contains("08/40"));
    assert!(card.contains("receipt.pdf (4 B)"));
    assert!(!card.contains("123"), "CVV hidden:\n{card}");
    let revealed = ok(&vault, &["show", "Visa", "--reveal"]);
    assert!(revealed.contains("4242424242424242") && revealed.contains("123"));

    let passkey = ok(&vault, &["show", "GitHub passkey", "--reveal"]);
    assert!(passkey.contains("github.com"));
    assert!(!passkey.contains("cGtjczgtc2VjcmV0"), "never printed");
    let id = ok(&vault, &["show", "Home"]);
    assert!(id.contains("ada@example.com"));

    assert_eq!(
        ok(&vault, &["get", "Visa", "--field", "cvv", "--print"]),
        "123\n"
    );
    assert_eq!(
        ok(&vault, &["get", "Home", "--field", "email", "--print"]),
        "ada@example.com\n"
    );
}

#[test]
fn remove_and_export_every_kind() {
    let (dir, vault) = setup();
    let json = dir.path().join("out.json");
    ok(
        &vault,
        &[
            "export",
            json.to_str().unwrap(),
            "--format",
            "json",
            "--plaintext",
        ],
    );
    let text = std::fs::read_to_string(&json).unwrap();
    for expected in [
        "\"card\"",
        "\"identity\"",
        "\"passkey\"",
        "\"file_key\"",
        "receipt.pdf",
    ] {
        assert!(text.contains(expected), "{expected}");
    }

    for title in ["Visa", "Home", "GitHub passkey", "Taxes"] {
        ok(&vault, &["rm", title, "--yes"]);
    }
    assert!(ok(&vault, &["list"]).is_empty());
}

#[test]
fn add_points_to_the_app_for_new_kinds() {
    let (_dir, vault) = setup();
    let out = run(&vault, &["add", "card", "Amex"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("HideOS app"));
}
