//! The same API key or token saved in more than one entry.

use chrono::Utc;
use hide_core::{Entry, KdfParams, Vault, health};

fn vault() -> (tempfile::TempDir, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let vault = Vault::create(
        dir.path().join("vault.hide"),
        "correct horse battery staple",
        KdfParams::new(1024, 1, 1).unwrap(),
    )
    .unwrap();
    (dir, vault)
}

#[test]
fn report_groups_keys_and_tokens_with_the_same_secret() {
    let (_dir, mut vault) = vault();
    let claude = vault
        .add(Entry::api_key(
            "Claude API",
            "anthropic",
            "sk-ant-api03-same",
            None,
        ))
        .unwrap();
    // Same key, saved again with stray whitespace from a paste.
    vault
        .add(Entry::api_key(
            "Claude (work)",
            "anthropic",
            "  sk-ant-api03-same\n",
            None,
        ))
        .unwrap();
    // A token holding the same string still counts: it's the same credential.
    vault
        .add(Entry::token("Copied", "", "sk-ant-api03-same", None))
        .unwrap();
    vault
        .add(Entry::api_key(
            "OpenAI",
            "openai",
            "sk-proj-different",
            None,
        ))
        .unwrap();
    // A login whose password happens to match is not a duplicate key.
    vault
        .add(Entry::password("Site", "me", "sk-proj-different"))
        .unwrap();

    let r = health::report(&vault, Utc::now());
    assert_eq!(r.duplicate_keys.len(), 1, "{:?}", r.duplicate_keys);
    let mut titles: Vec<_> = r.duplicate_keys[0]
        .iter()
        .map(|e| e.title.as_str())
        .collect();
    titles.sort_unstable();
    assert_eq!(titles, ["Claude (work)", "Claude API", "Copied"]);
    assert!(r.reused.is_empty(), "one login can't be reused");

    // Without the duplicates the score is higher.
    let with_dupes = r.score;
    for e in r.duplicate_keys[0].iter().filter(|e| e.id != claude) {
        vault.remove(e.id).unwrap();
    }
    let r = health::report(&vault, Utc::now());
    assert!(r.duplicate_keys.is_empty());
    assert!(r.score > with_dupes, "{} vs {with_dupes}", r.score);
}

#[test]
fn entries_with_key_finds_other_copies_only() {
    let (_dir, mut vault) = vault();
    let a = vault
        .add(Entry::api_key("A", "openai", "sk-proj-abc", None))
        .unwrap();
    let b = vault
        .add(Entry::token("B", "github", "sk-proj-abc", None))
        .unwrap();

    let found = health::entries_with_key(&vault, " sk-proj-abc ", None);
    assert_eq!(found.len(), 2);
    let found = health::entries_with_key(&vault, "sk-proj-abc", Some(a));
    assert_eq!(found.iter().map(|e| e.id).collect::<Vec<_>>(), [b]);
    assert!(health::entries_with_key(&vault, "sk-proj-other", None).is_empty());
    assert!(health::entries_with_key(&vault, "   ", None).is_empty());
}
