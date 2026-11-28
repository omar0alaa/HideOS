//! Cards, identities, SSH keys, passkeys, file keys and attachments in a real
//! vault file: saving, limits, the health report and exports.

use std::path::PathBuf;

use chrono::Utc;
use hide_core::{
    Entry, EntryKind, Error, KdfParams, Vault,
    attachment::{MAX_ATTACHMENT_SIZE, MAX_ATTACHMENTS_TOTAL},
    health,
    import::PasswordCsv,
};
use tempfile::TempDir;

const PW: &str = "correct horse battery staple";

fn cheap() -> KdfParams {
    KdfParams::new(1024, 1, 1).unwrap()
}

fn setup() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.hide");
    (dir, path)
}

fn every_kind() -> Vec<Entry> {
    let mut card = Entry::card(
        "Visa",
        "Ada Lovelace",
        "4242 4242 4242 4242",
        "08/40",
        "123",
    )
    .unwrap();
    card.notes = "travel card".into();
    vec![
        card,
        Entry::identity("Home", "Ada Lovelace", "ada@example.com"),
        Entry::new(
            "GitHub passkey",
            EntryKind::passkey("github.com", "ada", "dXNlcg", "Y3JlZA", "cGtjczg"),
        ),
        Entry::new(
            "Taxes.pdf",
            EntryKind::file_key(&"a1".repeat(32), "Taxes.pdf", 52_000).unwrap(),
        ),
        Entry::password("Mail", "ada", "hunter2"),
    ]
}

#[test]
fn new_kinds_and_attachments_survive_save_and_open() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let ids: Vec<_> = every_kind()
        .into_iter()
        .map(|e| vault.add(e).unwrap())
        .collect();
    let att = vault
        .add_attachment(ids[0], "receipt.pdf", b"%PDF-1.7 bytes")
        .unwrap();
    vault.save().unwrap();

    let vault = Vault::open(&path, PW).unwrap();
    assert_eq!(vault.entries().len(), 5);
    let (name, bytes) = vault.read_attachment(ids[0], att).unwrap();
    assert_eq!(name, "receipt.pdf");
    assert_eq!(&bytes[..], b"%PDF-1.7 bytes");
    assert_eq!(vault.get(ids[0]).unwrap().rev, 1, "adding one is an edit");
    assert!(matches!(
        vault.get(ids[1]).unwrap().kind,
        EntryKind::Identity { .. }
    ));
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(14).any(|w| w == b"%PDF-1.7 bytes"));
}

#[test]
fn attachments_are_capped_per_vault() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let full = vec![1u8; MAX_ATTACHMENT_SIZE as usize];
    let files = (MAX_ATTACHMENTS_TOTAL / MAX_ATTACHMENT_SIZE) as usize;
    let mut last = None;
    for i in 0..files.div_ceil(10) {
        let id = vault.add(Entry::note(format!("Scans {i}"), "x")).unwrap();
        for j in 0..10.min(files - i * 10) {
            vault
                .add_attachment(id, &format!("{j}.bin"), &full)
                .unwrap();
        }
        last = Some(id);
    }
    assert_eq!(vault.attachments_size(), MAX_ATTACHMENTS_TOTAL);
    let other = vault.add(Entry::note("One more", "x")).unwrap();
    let err = vault.add_attachment(other, "a.txt", b"x").unwrap_err();
    assert!(matches!(err, Error::Attachment(_)), "{err}");
    assert!(err.to_string().contains("25 MB"), "{err}");

    // Removing one makes room again.
    let last = last.unwrap();
    let first = vault.get(last).unwrap().attachments[0].id;
    let removed = vault.remove_attachment(last, first).unwrap();
    assert_eq!(removed.size, MAX_ATTACHMENT_SIZE);
    assert!(vault.remove_attachment(last, first).is_err());
    vault.add_attachment(other, "a.txt", b"x").unwrap();
}

#[test]
fn an_expired_card_shows_in_the_health_report() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault
        .add(Entry::card("Old card", "", "4242424242424242", "01/21", "").unwrap())
        .unwrap();
    vault
        .add(Entry::card("Good card", "", "5555555555554444", "01/40", "").unwrap())
        .unwrap();
    let r = health::report(&vault, Utc::now());
    let expired: Vec<&str> = r.expired.iter().map(|x| x.entry.title.as_str()).collect();
    assert_eq!(expired, ["Old card"]);
    assert_eq!(r.expired[0].entry.kind, "card");
    assert!(
        r.weak.is_empty() && r.reused.is_empty(),
        "cards aren't passwords"
    );
}

#[test]
fn exports_handle_every_kind() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let ids: Vec<_> = every_kind()
        .into_iter()
        .map(|e| vault.add(e).unwrap())
        .collect();
    vault
        .add_attachment(ids[1], "passport.jpg", b"JPEG")
        .unwrap();

    // The plain-text JSON has everything, attachments included.
    let json: serde_json::Value = serde_json::from_str(&vault.export_json()).unwrap();
    let card = &json["entries"][0]["kind"];
    assert_eq!(card["type"], "card");
    assert_eq!(card["number"], "4242424242424242");
    assert_eq!(card["cvv"], "123");
    assert_eq!(json["entries"][1]["attachments"][0]["name"], "passport.jpg");
    assert_eq!(json["entries"][1]["attachments"][0]["data"], "SlBFRw==");
    assert_eq!(json["entries"][2]["kind"]["private_key"], "cGtjczg");

    // Google and Apple CSVs are for logins only.
    let (csv, stats) = vault.export_password_csv(PasswordCsv::Google);
    assert_eq!((stats.logins, stats.not_logins), (1, 4));
    assert!(!csv.contains("4242424242424242") && !csv.contains("Lovelace"));

    // The generic CSV has a row each.
    let csv = vault.export_csv();
    assert_eq!(csv.lines().count(), 6);
    assert!(csv.contains("card") && csv.contains("Ada Lovelace"));
}
