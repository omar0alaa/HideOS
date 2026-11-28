use std::{fs, path::PathBuf};

use chrono::{Duration, Utc};
use hide_core::{
    Entry, EntryKind, Error, KdfParams, SecretString, TotpConfig, Vault,
    format::{HEADER_LEN, KDF_SECTION_LEN},
};
use tempfile::TempDir;

const PW: &str = "correct horse battery staple";

/// Real vaults use `KdfParams::default()`; tests use cheap params to stay fast.
fn cheap() -> KdfParams {
    KdfParams::new(1024, 1, 1).unwrap()
}

fn setup() -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.hide");
    (dir, path)
}

fn sample_entries() -> Vec<Entry> {
    let mut login = Entry::password("Email", "omar", "hunter2").with_tags(["personal"]);
    if let EntryKind::Password { urls, totp, .. } = &mut login.kind {
        urls.push("https://mail.example.com".into());
        *totp = Some(TotpConfig::new("Example", "omar", "JBSWY3DPEHPK3PXP"));
    }
    let mut oauth = Entry::api_key(
        "Google Drive",
        "google_oauth",
        "GOCSPX-client-secret",
        Some("GOOGLE_CLIENT_SECRET"),
    );
    oauth
        .set_custom("Client ID", "123.apps.googleusercontent.com", false)
        .unwrap();
    vec![
        login,
        oauth,
        Entry::api_key(
            "Claude",
            "anthropic",
            "sk-ant-api03-abc",
            Some("ANTHROPIC_API_KEY"),
        ),
        Entry::token("GitHub", "github", "ghp_abcdef", Some("GITHUB_TOKEN"))
            .with_expiry(Utc::now() + Duration::days(30)),
        Entry::new(
            "AWS root 2FA",
            EntryKind::Totp(TotpConfig::new("AWS", "root", "GEZDGNBVGY3TQOJQ")),
        ),
        Entry::note("Recovery codes", "1111-2222\n3333-4444"),
    ]
}

/// Flips one bit at `offset` in the vault file.
fn flip_byte(path: &PathBuf, offset: usize) {
    let mut bytes = fs::read(path).unwrap();
    bytes[offset] ^= 0x01;
    fs::write(path, bytes).unwrap();
}

#[test]
fn round_trip_all_entry_types() {
    let (_dir, path) = setup();
    let entries = sample_entries();
    {
        let mut vault = Vault::create(&path, PW, cheap()).unwrap();
        for e in entries.clone() {
            vault.add(e).unwrap();
        }
        vault.save().unwrap();
    }
    let vault = Vault::open(&path, PW).unwrap();
    assert_eq!(vault.entries(), entries.as_slice());
    let oauth = vault.find_by_title("Google Drive").unwrap();
    assert_eq!(
        oauth.custom("client id").unwrap().value.expose(),
        "123.apps.googleusercontent.com"
    );
    assert!(!oauth.custom("Client ID").unwrap().secret);
    assert_eq!(vault.kdf_params(), cheap());
    assert!(!vault.is_dirty());
}

#[test]
fn file_contains_no_plaintext() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    for e in sample_entries() {
        vault.add(e).unwrap();
    }
    vault.save().unwrap();

    let raw = fs::read(&path).unwrap();
    for needle in [
        "GOCSPX-client-secret",
        "123.apps.googleusercontent.com",
        "sk-ant-api03-abc",
        "ghp_abcdef",
        "hunter2",
        "Claude",
        "anthropic",
        PW,
    ] {
        assert!(
            !raw.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "found {needle:?} in vault file"
        );
    }
}

#[test]
fn wrong_password_fails() {
    let (_dir, path) = setup();
    Vault::create(&path, PW, cheap()).unwrap();
    assert!(matches!(
        Vault::open(&path, "wrong"),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(Vault::open(&path, ""), Err(Error::WrongPassword)));
}

#[test]
fn tampered_kdf_section_fails_unlock() {
    let (_dir, path) = setup();
    Vault::create(&path, PW, cheap()).unwrap();
    // Last byte of the salt.
    flip_byte(&path, KDF_SECTION_LEN - 1);
    assert!(matches!(Vault::open(&path, PW), Err(Error::WrongPassword)));
}

#[test]
fn tampered_revision_or_nonce_fails_authentication() {
    for offset in [KDF_SECTION_LEN, HEADER_LEN - 1] {
        let (_dir, path) = setup();
        Vault::create(&path, PW, cheap()).unwrap();
        flip_byte(&path, offset);
        assert!(
            matches!(Vault::open(&path, PW), Err(Error::Corrupted)),
            "offset {offset}"
        );
    }
}

#[test]
fn tampered_wrapped_key_fails_unlock() {
    let (_dir, path) = setup();
    Vault::create(&path, PW, cheap()).unwrap();
    // Inside the wrapped vault key (starts at 67).
    flip_byte(&path, 70);
    assert!(matches!(Vault::open(&path, PW), Err(Error::WrongPassword)));
}

#[test]
fn tampered_ciphertext_fails_authentication() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.add(Entry::note("n", "body")).unwrap();
    vault.save().unwrap();
    let len = fs::read(&path).unwrap().len();
    for offset in [HEADER_LEN, len - 1] {
        let mut copy = fs::read(&path).unwrap();
        copy[offset] ^= 0x80;
        let tampered = path.with_extension("tampered.hide");
        fs::write(&tampered, copy).unwrap();
        assert!(matches!(Vault::open(&tampered, PW), Err(Error::Corrupted)));
    }
}

#[test]
fn malformed_files_are_rejected() {
    let (dir, path) = setup();
    Vault::create(&path, PW, cheap()).unwrap();
    let bytes = fs::read(&path).unwrap();

    let truncated = dir.path().join("truncated.hide");
    fs::write(&truncated, &bytes[..HEADER_LEN + 4]).unwrap();
    assert!(matches!(
        Vault::open(&truncated, PW),
        Err(Error::InvalidFormat(_))
    ));

    let not_vault = dir.path().join("notes.txt");
    fs::write(&not_vault, "just some text").unwrap();
    assert!(matches!(Vault::open(&not_vault, PW), Err(Error::NotAVault)));

    assert!(matches!(
        Vault::open(dir.path().join("missing.hide"), PW),
        Err(Error::Missing(_))
    ));
}

#[test]
fn create_refuses_to_overwrite() {
    let (_dir, path) = setup();
    Vault::create(&path, PW, cheap()).unwrap();
    assert!(matches!(
        Vault::create(&path, "other", cheap()),
        Err(Error::AlreadyExists(_))
    ));
    Vault::open(&path, PW).unwrap();
}

#[test]
fn every_save_uses_a_fresh_nonce_and_bumps_revision() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    assert_eq!(vault.revision(), 1);
    let first = fs::read(&path).unwrap();

    let id = vault.add(Entry::note("n", "same")).unwrap();
    vault.save().unwrap();
    vault.update(id, |_| {}).unwrap();
    vault.save().unwrap();
    assert_eq!(vault.revision(), 3);
    let third = fs::read(&path).unwrap();
    assert_ne!(
        first[HEADER_LEN - 24..HEADER_LEN],
        third[HEADER_LEN - 24..HEADER_LEN]
    );
}

#[test]
fn save_without_changes_is_a_no_op() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.save().unwrap();
    assert_eq!(vault.revision(), 1);
}

#[test]
fn concurrent_writers_get_a_conflict_instead_of_losing_data() {
    let (_dir, path) = setup();
    Vault::create(&path, PW, cheap()).unwrap();
    let mut gui = Vault::open(&path, PW).unwrap();
    let mut cli = Vault::open(&path, PW).unwrap();

    gui.add(Entry::note("from gui", "a")).unwrap();
    gui.save().unwrap();

    cli.add(Entry::note("from cli", "b")).unwrap();
    assert!(matches!(
        cli.save(),
        Err(Error::Conflict {
            expected: 1,
            found: 2
        })
    ));

    // The GUI's write survived.
    let reopened = Vault::open(&path, PW).unwrap();
    assert_eq!(reopened.entries().len(), 1);
    assert_eq!(reopened.entries()[0].title, "from gui");
}

#[test]
fn change_password() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault
        .add(Entry::api_key("Claude", "anthropic", "sk-ant", None))
        .unwrap();
    vault.save().unwrap();

    let stronger = KdfParams::new(2048, 2, 1).unwrap();
    vault
        .change_password(PW, "new password", Some(stronger))
        .unwrap();
    assert!(!vault.is_dirty());

    assert!(matches!(Vault::open(&path, PW), Err(Error::WrongPassword)));
    let reopened = Vault::open(&path, "new password").unwrap();
    assert_eq!(reopened.entries().len(), 1);
    assert_eq!(reopened.kdf_params(), stronger);
}

#[test]
fn change_password_requires_current_password() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    assert!(matches!(
        vault.change_password("guess", "new", None),
        Err(Error::WrongPassword)
    ));
    vault.verify_password(PW).unwrap();
    Vault::open(&path, PW).unwrap();
}

#[test]
fn failed_password_change_leaves_vault_usable() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let mut other = Vault::open(&path, PW).unwrap();
    other.add(Entry::note("n", "x")).unwrap();
    other.save().unwrap();

    // Stale in-memory copy: the save inside change_password must conflict...
    assert!(matches!(
        vault.change_password(PW, "new", None),
        Err(Error::Conflict { .. })
    ));
    // ...and roll back, so the old password still works for this instance.
    vault.verify_password(PW).unwrap();
    Vault::open(&path, PW).unwrap();
}

#[test]
fn backups_are_kept_pruned_and_openable() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.set_backup_count(3);
    for i in 0..6 {
        vault.add(Entry::note(format!("note {i}"), "x")).unwrap();
        vault.save().unwrap();
    }
    let mut backups: Vec<_> = fs::read_dir(vault.backup_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    backups.sort();
    assert_eq!(backups.len(), 3);

    // Newest backup is the revision just before the current one.
    let latest = Vault::open(backups.last().unwrap(), PW).unwrap();
    assert_eq!(latest.revision(), vault.revision() - 1);
    assert_eq!(latest.entries().len(), 5);
}

#[test]
fn a_synced_save_keeps_the_file_from_before_it() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.set_backup_count(2);
    vault.add(Entry::note("keep me", "x")).unwrap();
    vault.save().unwrap();
    let before_sync = |vault: &Vault| -> Vec<_> {
        let mut found: Vec<_> = fs::read_dir(vault.backup_dir())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                name.starts_with("before-sync-")
            })
            .collect();
        found.sort();
        found
    };
    assert!(before_sync(&vault).is_empty(), "ordinary saves keep none");

    // The other device deleted everything.
    let mut wiped = vault.replica();
    wiped.entries.clear();
    vault.apply_replica(wiped);
    vault.save().unwrap();
    assert!(vault.entries().is_empty());
    let kept = before_sync(&vault);
    assert_eq!(kept.len(), 1);

    // More saves and syncs the same day push out the rolling backups, but
    // not that copy, and don't replace it with a later state.
    for i in 0..5 {
        vault.add(Entry::note(format!("later {i}"), "x")).unwrap();
        vault.save().unwrap();
        let mut again = vault.replica();
        again.entries.clear();
        vault.apply_replica(again);
        vault.save().unwrap();
    }
    assert_eq!(before_sync(&vault), kept);
    let restored = Vault::open(&kept[0], PW).unwrap();
    assert_eq!(restored.entries().len(), 1);
    assert_eq!(restored.entries()[0].title, "keep me");
}

#[test]
fn a_new_password_means_a_new_key_for_the_vault_and_its_backups() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    for i in 0..3 {
        vault.add(Entry::note(format!("note {i}"), "x")).unwrap();
        vault.save().unwrap();
    }
    // A sync leaves a "before sync" copy too.
    let mut synced = vault.replica();
    synced.entries.pop();
    vault.apply_replica(synced);
    vault.save().unwrap();
    let old_key = vault.vault_key_bytes();
    // Something else in the folder that isn't this vault's backup.
    let foreign = vault.backup_dir().join("rev99999999999999999999.hide");
    fs::write(&foreign, b"not a vault").unwrap();

    vault.change_password(PW, "the new password", None).unwrap();
    assert_ne!(*vault.vault_key_bytes(), *old_key);

    // What the old password or the old key could open before, they can't now.
    assert!(matches!(Vault::open(&path, PW), Err(Error::WrongPassword)));
    assert!(Vault::open_with_key(&path, &old_key).is_err());
    let mut backups: Vec<_> = fs::read_dir(vault.backup_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| *p != foreign)
        .collect();
    backups.sort();
    assert!(backups.len() >= 5, "{backups:?}");
    let mut sizes = Vec::new();
    for backup in &backups {
        assert!(matches!(Vault::open(backup, PW), Err(Error::WrongPassword)));
        assert!(Vault::open_with_key(backup, &old_key).is_err());
        let opened = Vault::open(backup, "the new password").unwrap();
        // The new key opens them as well, as it does the vault itself.
        Vault::open_with_key(backup, &vault.vault_key_bytes()).unwrap();
        sizes.push(opened.entries().len());
    }
    // Still the history they were: the file before each save.
    sizes.sort_unstable();
    assert_eq!(sizes.first(), Some(&0));
    assert_eq!(sizes.last(), Some(&3));
    assert_eq!(fs::read(&foreign).unwrap(), b"not a vault");

    // The vault carries on as usual.
    vault.add(Entry::note("after", "x")).unwrap();
    vault.save().unwrap();
    let reopened = Vault::open(&path, "the new password").unwrap();
    assert_eq!(reopened.entries().len(), 3);
}

#[test]
fn a_recovery_code_replaces_a_forgotten_password() {
    let (dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.add(Entry::note("kept", "x")).unwrap();
    vault.save().unwrap();
    assert!(!Vault::has_recovery(&path));
    assert!(vault.recovery_code().is_none());
    assert!(matches!(
        Vault::open_with_recovery(&path, "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA"),
        Err(Error::NoRecovery)
    ));

    let code = vault.enable_recovery().unwrap();
    assert!(!vault.is_dirty(), "saved straight away");
    assert!(Vault::has_recovery(&path));
    // Six groups of five from an alphabet without look-alikes.
    let groups: Vec<&str> = code.split('-').collect();
    assert_eq!(groups.len(), 6);
    assert!(groups.iter().all(|g| g.len() == 5));
    assert!(
        code.chars()
            .all(|c| c == '-' || (c.is_ascii_alphanumeric() && !"ILOU".contains(c)))
    );
    assert_eq!(vault.recovery_code(), Some(code.as_str()));
    // The file next to the vault doesn't contain the code or the key.
    let file = fs::read_to_string(dir.path().join("vault.hide.recovery")).unwrap();
    assert!(!file.contains(&code) && !file.contains(&code.replace('-', "")));

    // A wrong code, and one that isn't a code at all.
    let mut wrong: Vec<char> = code.chars().collect();
    wrong[0] = if wrong[0] == '7' { '8' } else { '7' };
    let wrong: String = wrong.into_iter().collect();
    assert!(matches!(
        Vault::open_with_recovery(&path, &wrong),
        Err(Error::WrongRecoveryCode)
    ));
    assert!(matches!(
        Vault::open_with_recovery(&path, "hello"),
        Err(Error::WrongRecoveryCode)
    ));

    // Typed the way people type: lower case, spaces, O for 0, l for 1.
    let sloppy = code
        .to_lowercase()
        .replace('-', " ")
        .replace('0', "o")
        .replace('1', "l");
    let mut recovered = Vault::open_with_recovery(&path, &sloppy).unwrap();
    assert_eq!(recovered.entries()[0].title, "kept");
    recovered
        .set_password_after_recovery("a brand new password")
        .unwrap();
    assert!(matches!(Vault::open(&path, PW), Err(Error::WrongPassword)));
    let mut vault = Vault::open(&path, "a brand new password").unwrap();
    assert_eq!(vault.entries().len(), 1);
    // Only once per recovery.
    assert!(recovered.set_password_after_recovery("again").is_err());

    // The same code still works: after the reset, and after an ordinary change.
    assert_eq!(vault.recovery_code(), Some(code.as_str()));
    Vault::open_with_recovery(&path, &code).unwrap();
    vault
        .change_password("a brand new password", "and another one", None)
        .unwrap();
    Vault::open_with_recovery(&path, &code).unwrap();

    // A vault opened normally can't have its password replaced this way.
    assert!(matches!(
        vault.set_password_after_recovery("no"),
        Err(Error::NoRecovery)
    ));

    // Not synced, not exported.
    assert!(
        !serde_json::to_string(&vault.replica())
            .unwrap()
            .contains(&code)
    );
    let copy = dir.path().join("copy.hide");
    vault.export_encrypted(&copy, PW, cheap()).unwrap();
    assert!(Vault::open(&copy, PW).unwrap().recovery_code().is_none());

    // A new code replaces the old one; turning it off removes the file.
    let second = vault.enable_recovery().unwrap();
    assert_ne!(second, code);
    assert!(matches!(
        Vault::open_with_recovery(&path, &code),
        Err(Error::WrongRecoveryCode)
    ));
    Vault::open_with_recovery(&path, &second).unwrap();
    vault.disable_recovery().unwrap();
    assert!(!Vault::has_recovery(&path));
    assert!(vault.recovery_code().is_none());
    assert!(
        Vault::open(&path, "and another one")
            .unwrap()
            .recovery_code()
            .is_none()
    );
}

#[test]
fn a_key_file_is_needed_besides_the_password() {
    use hide_core::KeyFile;

    let (dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.add(Entry::note("kept", "x")).unwrap();
    vault.save().unwrap();
    assert!(!vault.uses_key_file());
    assert!(!Vault::needs_key_file(&path).unwrap());
    let before = vault.vault_key_bytes();

    let key_file = KeyFile::generate().unwrap();
    assert!(matches!(
        vault.set_key_file("not the password", Some(&key_file)),
        Err(Error::WrongPassword)
    ));
    vault.set_key_file(PW, Some(&key_file)).unwrap();
    assert!(vault.uses_key_file());
    assert!(Vault::needs_key_file(&path).unwrap());
    assert_ne!(*vault.vault_key_bytes(), *before, "a new vault key too");

    // The password alone opens nothing now; nor does another key file.
    assert!(matches!(
        Vault::open(&path, PW),
        Err(Error::KeyFileRequired)
    ));
    let other = KeyFile::generate().unwrap();
    assert!(matches!(
        Vault::open_with_key_file(&path, PW, &other),
        Err(Error::WrongPassword)
    ));
    assert!(matches!(
        Vault::open_with_key_file(&path, "not the password", &key_file),
        Err(Error::WrongPassword)
    ));
    let mut opened = Vault::open_with_key_file(&path, PW, &key_file).unwrap();
    assert_eq!(opened.entries()[0].title, "kept");

    // Editing the header to say "no key file" doesn't get around it.
    let mut bytes = fs::read(&path).unwrap();
    assert_eq!(bytes[6], 2);
    bytes[6] = 1;
    let forged = dir.path().join("forged.hide");
    fs::write(&forged, &bytes).unwrap();
    assert!(Vault::open(&forged, PW).is_err());

    // A password change keeps the key file.
    opened.change_password(PW, "a new password", None).unwrap();
    assert!(matches!(
        Vault::open(&path, "a new password"),
        Err(Error::KeyFileRequired)
    ));
    Vault::open_with_key_file(&path, "a new password", &key_file).unwrap();

    // Opened without it (PIN, Windows Hello), the password can't be checked
    // or changed until the key file is handed over.
    let mut by_key = Vault::open_with_key(&path, &opened.vault_key_bytes()).unwrap();
    assert!(matches!(
        by_key.verify_password("a new password"),
        Err(Error::KeyFileRequired)
    ));
    by_key.provide_key_file(&other);
    assert!(matches!(
        by_key.verify_password("a new password"),
        Err(Error::WrongPassword)
    ));
    by_key.provide_key_file(&key_file);
    by_key.verify_password("a new password").unwrap();

    // Taking it off again.
    by_key.set_key_file("a new password", None).unwrap();
    assert!(!Vault::needs_key_file(&path).unwrap());
    let mut plain = Vault::open(&path, "a new password").unwrap();
    // A key file the vault doesn't use is ignored.
    Vault::open_with_key_file(&path, "a new password", &other).unwrap();

    // Recovery gets in without the key file, and drops it.
    plain
        .set_key_file("a new password", Some(&key_file))
        .unwrap();
    let code = plain.enable_recovery().unwrap();
    let mut recovered = Vault::open_with_recovery(&path, &code).unwrap();
    recovered
        .set_password_after_recovery("after recovery")
        .unwrap();
    assert!(!Vault::needs_key_file(&path).unwrap());
    assert_eq!(
        Vault::open(&path, "after recovery")
            .unwrap()
            .entries()
            .len(),
        1
    );
}

#[test]
fn local_keys_stay_with_the_file_and_differ_by_context() {
    // Keys are opaque, so compare what they do.
    let tag = |key: &hide_core::crypto::Key| hide_core::crypto::mac(key, b"probe");

    let (dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    assert!(vault.local_key(b"devices").is_none());
    let devices = tag(&vault.ensure_local_key(b"devices").unwrap());
    assert!(vault.is_dirty());
    vault.save().unwrap();

    // The same after reopening, and after a change of master password.
    let mut vault = Vault::open(&path, PW).unwrap();
    assert_eq!(tag(&vault.local_key(b"devices").unwrap()), devices);
    vault
        .change_password(PW, "another long password", None)
        .unwrap();
    assert_eq!(tag(&vault.local_key(b"devices").unwrap()), devices);
    assert_ne!(tag(&vault.local_key(b"browsers").unwrap()), devices);

    // A one-time step is the first time once, and that survives reopening.
    assert!(vault.first_time("adopt old pairings"));
    assert!(!vault.first_time("adopt old pairings"));
    assert!(vault.first_time("something else"));
    vault.save().unwrap();
    let mut vault = Vault::open(&path, "another long password").unwrap();
    assert!(!vault.first_time("adopt old pairings"));
    assert!(!vault.is_dirty(), "asking again changes nothing");

    // Local values: kept across reopening, changed only when they change.
    assert_eq!(vault.local_value("cloud key"), None);
    vault.set_local_value("cloud key", Some("s3cret-value"));
    assert!(vault.is_dirty());
    vault.save().unwrap();
    vault.set_local_value("cloud key", Some("s3cret-value"));
    vault.set_local_value("never set", None);
    assert!(!vault.is_dirty(), "setting the same value changes nothing");
    assert_eq!(vault.local_value("cloud key"), Some("s3cret-value"));

    // Not in what syncs, and not in an exported copy.
    let synced = serde_json::to_string(&vault.replica()).unwrap();
    assert!(!synced.contains("local_secret"));
    assert!(!synced.contains("s3cret-value"));
    assert!(!synced.contains("adopt old pairings"));
    let copy = dir.path().join("copy.hide");
    vault.export_encrypted(&copy, PW, cheap()).unwrap();
    let copy = Vault::open(&copy, PW).unwrap();
    assert!(copy.local_key(b"devices").is_none());
}

#[test]
fn backups_can_be_disabled() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.set_backup_count(0);
    vault.add(Entry::note("n", "x")).unwrap();
    vault.save().unwrap();
    assert!(!vault.backup_dir().exists());
}

#[test]
fn leftover_temp_file_from_a_crash_is_harmless() {
    let (dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.add(Entry::note("before crash", "x")).unwrap();
    vault.save().unwrap();

    // Simulate a crash halfway through writing the next revision.
    let tmp = dir.path().join("vault.hide.tmp");
    fs::write(&tmp, b"HIDE\x01partial garbage").unwrap();

    let mut reopened = Vault::open(&path, PW).unwrap();
    assert_eq!(reopened.entries()[0].title, "before crash");
    reopened.add(Entry::note("after crash", "y")).unwrap();
    reopened.save().unwrap();
    assert!(!tmp.exists());
    assert_eq!(Vault::open(&path, PW).unwrap().entries().len(), 2);
}

#[test]
fn crud_and_search() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let ids: Vec<_> = sample_entries()
        .into_iter()
        .map(|e| vault.add(e).unwrap())
        .collect();

    let claude = vault.find_by_title("claude").unwrap().id;
    assert_eq!(vault.search("anthropic").count(), 1);
    assert_eq!(vault.search("personal").count(), 1);
    assert_eq!(vault.search("").count(), ids.len());

    vault
        .update(claude, |e| {
            e.set_primary_secret("sk-ant-rotated");
            e.favorite = true;
            e.id = uuid::Uuid::nil(); // ignored
        })
        .unwrap();
    let e = vault.get(claude).unwrap();
    assert_eq!(e.primary_secret().expose(), "sk-ant-rotated");
    assert_eq!(e.history[0].value, SecretString::new("sk-ant-api03-abc"));
    assert!(e.favorite);

    vault.mark_used(claude).unwrap();
    assert!(vault.get(claude).unwrap().last_used.is_some());

    let duplicate = vault.get(claude).unwrap().clone();
    assert!(matches!(
        vault.add(duplicate),
        Err(Error::DuplicateEntry(_))
    ));

    let removed = vault.remove(ids[0]).unwrap();
    assert_eq!(removed.title, "Email");
    assert!(matches!(vault.remove(ids[0]), Err(Error::EntryNotFound(_))));
    assert!(matches!(
        vault.update(ids[0], |_| {}),
        Err(Error::EntryNotFound(_))
    ));

    vault.save().unwrap();
    assert_eq!(
        Vault::open(&path, PW).unwrap().entries().len(),
        ids.len() - 1
    );
}

#[test]
fn debug_output_never_contains_secrets() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    for e in sample_entries() {
        vault.add(e).unwrap();
    }
    let dump = format!("{vault:?} {:?}", vault.entries());
    for secret in [
        "sk-ant-api03-abc",
        "ghp_abcdef",
        "hunter2",
        "1111-2222",
        "JBSWY3DP",
    ] {
        assert!(!dump.contains(secret), "{secret} leaked into Debug output");
    }
}

/// Measures the real default KDF cost: `cargo test -p hide-core -- --ignored --nocapture`
#[test]
#[ignore]
fn default_kdf_unlock_time() {
    let (_dir, path) = setup();
    Vault::create(&path, PW, KdfParams::default()).unwrap();
    let start = std::time::Instant::now();
    Vault::open(&path, PW).unwrap();
    println!("default KDF unlock took {:?}", start.elapsed());
}

#[test]
fn refresh_picks_up_other_writers() {
    let (_dir, path) = setup();
    Vault::create(&path, PW, cheap()).unwrap();
    let mut gui = Vault::open(&path, PW).unwrap();
    assert!(!gui.refresh().unwrap());

    let mut cli = Vault::open(&path, PW).unwrap();
    cli.add(Entry::note("from cli", "x")).unwrap();
    cli.save().unwrap();

    assert!(gui.refresh().unwrap());
    assert_eq!(gui.entries()[0].title, "from cli");
    assert_eq!(gui.revision(), cli.revision());
    // The GUI can keep saving.
    gui.add(Entry::note("from gui", "y")).unwrap();
    gui.save().unwrap();
    assert!(cli.refresh().unwrap());
    assert_eq!(cli.entries().len(), 2);

    // A password change elsewhere gives the vault a new key: the GUI's copy
    // of the old one is no use, and it has to be unlocked again.
    cli.change_password(PW, "changed elsewhere", None).unwrap();
    assert!(matches!(gui.refresh(), Err(Error::Rekeyed)));
    assert_eq!(gui.entries().len(), 2, "what it had loaded is untouched");
    let gui = Vault::open(&path, "changed elsewhere").unwrap();
    assert_eq!(gui.entries().len(), 2);
}

#[test]
fn refresh_with_unsaved_changes_conflicts() {
    let (_dir, path) = setup();
    Vault::create(&path, PW, cheap()).unwrap();
    let mut gui = Vault::open(&path, PW).unwrap();
    let mut cli = Vault::open(&path, PW).unwrap();
    cli.add(Entry::note("a", "x")).unwrap();
    cli.save().unwrap();

    gui.add(Entry::note("b", "y")).unwrap();
    assert!(matches!(gui.refresh(), Err(Error::Conflict { .. })));
}

#[test]
fn revert_discards_unsaved_changes() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.add(Entry::note("kept", "x")).unwrap();
    vault.save().unwrap();
    vault.add(Entry::note("discarded", "y")).unwrap();
    assert!(vault.is_dirty());

    vault.revert().unwrap();
    assert!(!vault.is_dirty());
    assert_eq!(vault.entries().len(), 1);
    assert_eq!(vault.entries()[0].title, "kept");
}

#[test]
fn open_with_key_round_trips_until_the_password_changes() {
    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault.add(Entry::note("n", "x")).unwrap();
    vault.save().unwrap();
    let key = vault.vault_key_bytes();
    let reopened = Vault::open_with_key(&path, &key).unwrap();
    assert_eq!(reopened.entries().len(), 1);

    // A new password comes with a new key; a stored copy of the old one
    // (PIN, Windows Hello) fails like a wrong password.
    vault.change_password(PW, "a new password", None).unwrap();
    assert!(matches!(
        Vault::open_with_key(&path, &key),
        Err(Error::WrongPassword)
    ));
    let key = vault.vault_key_bytes();
    let reopened = Vault::open_with_key(&path, &key).unwrap();
    assert_eq!(reopened.entries().len(), 1);

    let mut wrong = *key;
    wrong[0] ^= 1;
    assert!(matches!(
        Vault::open_with_key(&path, &wrong),
        Err(Error::WrongPassword)
    ));
}

#[test]
fn health_report_flags_weak_reused_old_and_expiring() {
    use chrono::Duration as D;
    use hide_core::{HistoryItem, SecretString, health};

    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    let now = Utc::now();
    vault
        .add(Entry::password("Forum", "me", "password1"))
        .unwrap();
    vault
        .add(Entry::password("Shop", "me", "password1"))
        .unwrap();
    vault
        .add(Entry::password("Bank", "me", "q8#Lv!2rTz@9mWp$4xYc"))
        .unwrap();
    let mut old_key = Entry::api_key("Old key", "openai", "sk-proj-abc", None);
    old_key.created = now - D::days(200);
    old_key.history.push(HistoryItem {
        value: SecretString::new("sk-older"),
        replaced_at: now - D::days(120),
    });
    vault.add(old_key).unwrap();
    vault
        .add(Entry::token("Fresh", "github", "ghp_x", None).with_expiry(now + D::days(3)))
        .unwrap();
    vault
        .add(Entry::token("Dead", "github", "ghp_y", None).with_expiry(now - D::days(2)))
        .unwrap();

    let r = health::report(&vault, now);
    let titles = |v: &[health::Aged]| v.iter().map(|a| a.entry.title.clone()).collect::<Vec<_>>();
    assert_eq!(r.weak.len(), 2, "{:?}", r.weak);
    assert!(r.weak.iter().all(|w| w.entry.title != "Bank"));
    assert_eq!(r.reused.len(), 1);
    assert_eq!(r.reused[0].len(), 2);
    assert_eq!(titles(&r.keys_to_rotate), ["Old key"]);
    assert_eq!(r.keys_to_rotate[0].age_days, 120);
    assert_eq!(r.expiring[0].entry.title, "Fresh");
    assert_eq!(r.expired[0].entry.title, "Dead");
    assert!(r.score < 60, "score {}", r.score);
    assert_eq!(r.issue_count(), 2 + 2 + 1 + 1 + 1);
}

#[test]
fn scanner_finds_exact_vault_secrets() {
    use hide_core::scan::{FindingKind, Scanner};

    let (_dir, path) = setup();
    let mut vault = Vault::create(&path, PW, cheap()).unwrap();
    vault
        .add(Entry::password("DB", "admin", "correct-horse-db"))
        .unwrap();
    vault.add(Entry::password("Short", "x", "abc")).unwrap();
    vault
        .add(Entry::note("Recovery", "correct-horse-db"))
        .unwrap();
    let mut drive = Entry::api_key("Drive", "google_oauth", "GOCSPX-main-secret", None);
    drive
        .set_custom("Webhook secret", "whsec-field-secret", true)
        .unwrap();
    drive
        .set_custom("Client ID", "123456.apps.googleusercontent.com", false)
        .unwrap();
    vault.add(drive).unwrap();

    let text = "DATABASE_URL=postgres://admin:correct-horse-db@localhost/app\npw=abc\n\
                const hook = \"whsec-field-secret\";\n\
                client = \"123456.apps.googleusercontent.com\"\n";
    let findings = Scanner::new().with_vault_secrets(&vault).scan(text);
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert_eq!(
        findings[0].kind,
        FindingKind::VaultSecret {
            entry: "DB".into(),
            field: None
        }
    );
    assert_eq!(findings[0].column, 31);
    assert!(!findings[0].preview.contains("horse"));
    assert_eq!(
        findings[1].kind,
        FindingKind::VaultSecret {
            entry: "Drive".into(),
            field: Some("Webhook secret".into())
        },
        "fields that aren't secret are left alone"
    );
    assert!(!findings[1].preview.contains("field-secret"));
}
