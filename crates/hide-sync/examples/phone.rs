//! A stand-in phone for trying sync against the desktop app, until the
//! Android build exists. Keeps its state in a folder: `phone.hide` (a real
//! vault) and `phone.json` (its static key in plain text and the paired PC;
//! a real phone keeps these Keystore-protected).
//!
//! ```text
//! cargo run -p hide-sync --example phone -- <dir> pair "<hideos-pair:1?…>" [name]
//! cargo run -p hide-sync --example phone -- <dir> sync
//! cargo run -p hide-sync --example phone -- <dir> add <title> <secret>
//! cargo run -p hide-sync --example phone -- <dir> delete <title>
//! cargo run -p hide-sync --example phone -- <dir> list
//! ```

use std::{fs, path::Path, process::ExitCode};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hide_core::{Entry, KdfParams, Vault};
use hide_sync::{PairedDesktop, StaticKeypair, VaultStore};
use serde::{Deserialize, Serialize};

const PASSWORD: &str = "phone-example-password";

#[derive(Serialize, Deserialize)]
struct State {
    private_key: String,
    name: String,
    desktop: Option<PairedDesktop>,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn load(dir: &Path) -> Result<(State, StaticKeypair), String> {
    let text =
        fs::read_to_string(dir.join("phone.json")).map_err(|e| format!("not paired yet: {e}"))?;
    let state: State = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let bytes = URL_SAFE_NO_PAD
        .decode(&state.private_key)
        .map_err(|e| e.to_string())?;
    let keys = StaticKeypair::from_private(bytes.try_into().map_err(|_| "bad key")?);
    Ok((state, keys))
}

fn save(dir: &Path, state: &State) -> Result<(), String> {
    fs::write(
        dir.join("phone.json"),
        serde_json::to_vec_pretty(state).unwrap(),
    )
    .map_err(|e| e.to_string())
}

fn open(dir: &Path) -> Result<Vault, String> {
    Vault::open(dir.join("phone.hide"), PASSWORD).map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, command, rest @ ..] = args.as_slice() else {
        return Err("usage: phone <dir> pair|sync|add|delete|list …".into());
    };
    let dir = Path::new(dir);
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    match (command.as_str(), rest) {
        ("pair", [uri, name @ ..]) => {
            let name = name
                .first()
                .cloned()
                .unwrap_or_else(|| "Example phone".into());
            let keys = StaticKeypair::generate().map_err(|e| e.to_string())?;
            println!("fingerprint: {}", keys.public().fingerprint_text());
            let vault = Vault::create(
                dir.join("phone.hide"),
                PASSWORD,
                KdfParams::new(1024, 1, 1).unwrap(),
            )
            .map_err(|e| e.to_string())?;
            let store = VaultStore::new(vault);
            let paired = hide_sync::pair(uri, &name, &keys, &store).map_err(|e| e.to_string())?;
            println!(
                "paired with {} ({})",
                paired.desktop.name,
                paired.desktop.public_key.fingerprint_text()
            );
            save(
                dir,
                &State {
                    private_key: URL_SAFE_NO_PAD.encode(*keys.private_bytes()),
                    name,
                    desktop: Some(paired.desktop),
                },
            )?;
            let report = paired.sync.map_err(|e| e.to_string())?;
            println!("synced: {}", serde_json::to_string(&report).unwrap());
        }
        ("sync", []) => {
            let (state, keys) = load(dir)?;
            let desktop = state.desktop.ok_or("not paired")?;
            let store = VaultStore::new(open(dir)?);
            let report = hide_sync::sync(
                desktop.address,
                &desktop.public_key,
                &state.name,
                &keys,
                &store,
            )
            .map_err(|e| e.to_string())?;
            println!("synced: {}", serde_json::to_string(&report).unwrap());
        }
        ("add", [title, secret]) => {
            let mut v = open(dir)?;
            v.add(Entry::password(title.as_str(), "phone", secret.as_str()))
                .map_err(|e| e.to_string())?;
            v.save().map_err(|e| e.to_string())?;
        }
        ("delete", [title]) => {
            let mut v = open(dir)?;
            let id = v.find_by_title(title).ok_or("no such entry")?.id;
            v.remove(id).map_err(|e| e.to_string())?;
            v.save().map_err(|e| e.to_string())?;
        }
        ("list", []) => {
            let v = open(dir)?;
            for e in v.entries() {
                println!(
                    "{}\t{}\trev {}",
                    e.title,
                    e.primary_secret().expose(),
                    e.rev
                );
            }
        }
        _ => return Err("unknown command".into()),
    }
    Ok(())
}
