//! Paired browsers, kept in `browsers.json` in the app config folder. Only a
//! SHA-256 of each token is stored; the token itself lives in the extension.
//!
//! Any program running as the user can edit that file, so each record carries
//! an HMAC under a key only the open vault can produce
//! ([`hide_core::Vault::local_key`] with [`KEY_CONTEXT`]). A record whose MAC
//! doesn't verify is ignored and shown in Settings as needing a new pairing.
//! The key is learnt on unlock and kept in memory until the app quits, so
//! token checks keep working while the vault is locked; before the first
//! unlock, tokens can't be verified.
//!
//! Version 0.9.0 wrote no MACs and no `version`. The first unlock with a key
//! adopts such a file once: every record gets its MAC and the file
//! `version: 2`. After that, records without a valid MAC are never adopted.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use chrono::{DateTime, Duration, Utc};
use hide_core::{SecretString, Uuid, crypto::Key};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::caller::BrowserProgram;

/// The one-time step of adopting a 0.9.0 file, for
/// [`hide_core::Vault::first_time`].
pub(crate) const ADOPT_STEP: &str = "adopt browser pairings from 0.9.0";
/// What the pairings key is derived for; see [`hide_core::Vault::local_key`].
pub(crate) const KEY_CONTEXT: &[u8] = b"hideos browser pairings";
/// Files written since records carry a MAC.
const FILE_VERSION: u32 = 2;
/// `last_used_at` is only rewritten when it's at least this stale, so a busy
/// page doesn't rewrite the file on every request.
const LAST_USED_GRANULARITY: Duration = Duration::minutes(1);
const MAX_NAME_LEN: usize = 64;
/// Sites one browser may be allowed to fill on without asking.
const MAX_SITES: usize = 2000;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    id: Uuid,
    name: String,
    /// What the native host reported, e.g. `chrome-extension://…/`.
    #[serde(default)]
    origin: String,
    /// Lower-case hex SHA-256 of the token.
    token_sha256: String,
    paired_at: DateTime<Utc>,
    /// Not covered by the MAC: rewritten on use, even while locked.
    #[serde(default)]
    last_used_at: Option<DateTime<Utc>>,
    /// The browser that started the native host when pairing. Missing for
    /// pairings made by 0.9.0, which record it on their next use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    program: Option<BrowserProgram>,
    /// Sites this browser may fill logins on without asking ("Always allow").
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    sites: Vec<String>,
    /// Sites this browser may fill cards on without asking, kept apart from
    /// logins. Added in 0.10.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    card_sites: Vec<String>,
    /// Hex HMAC-SHA256 of [`Signed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
}

/// The part of a record the MAC covers.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Signed<'a> {
    purpose: &'static str,
    id: &'a Uuid,
    name: &'a str,
    origin: &'a str,
    token_sha256: &'a str,
    paired_at: &'a DateTime<Utc>,
    program: &'a Option<BrowserProgram>,
    sites: &'a [String],
    /// Left out when empty, so records signed before 0.10 still verify.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    card_sites: &'a [String],
}

impl Record {
    fn signed(&self) -> Vec<u8> {
        serde_json::to_vec(&Signed {
            purpose: "hideos browser pairing",
            id: &self.id,
            name: &self.name,
            origin: &self.origin,
            token_sha256: &self.token_sha256,
            paired_at: &self.paired_at,
            program: &self.program,
            sites: &self.sites,
            card_sites: &self.card_sites,
        })
        .unwrap_or_default()
    }

    fn list(&self, kind: SiteKind) -> &Vec<String> {
        match kind {
            SiteKind::Logins => &self.sites,
            SiteKind::Cards => &self.card_sites,
        }
    }

    fn list_mut(&mut self, kind: SiteKind) -> &mut Vec<String> {
        match kind {
            SiteKind::Logins => &mut self.sites,
            SiteKind::Cards => &mut self.card_sites,
        }
    }
}

/// What a browser is allowed to fill on a site without asking. Each has its
/// own list: allowing logins on a site doesn't allow cards there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SiteKind {
    Logins,
    Cards,
}

impl Record {
    fn sign(&mut self, key: &Key) {
        self.mac = Some(hex(&hide_core::crypto::mac(key, &self.signed())).to_string());
    }

    fn trusted(&self, key: &Key) -> bool {
        self.mac
            .as_deref()
            .and_then(unhex)
            .is_some_and(|tag| hide_core::crypto::mac_matches(key, &self.signed(), &tag))
    }
}

#[derive(Default, Serialize, Deserialize)]
struct FileData {
    /// [`FILE_VERSION`]; missing (0) in files from 0.9.0.
    #[serde(default)]
    version: u32,
    #[serde(default)]
    browsers: Vec<Record>,
}

/// What a token belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Unknown,
    Paired(Paired),
    /// A record has this token, but its MAC doesn't verify: ignored.
    Tampered,
    /// A record has this token, but HideOS hasn't been unlocked since it
    /// started, so the MAC can't be checked yet.
    Unverified,
}

/// A verified pairing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Paired {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) program: Option<BrowserProgram>,
}

/// A paired browser as shown in Settings: never the token or its hash.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PairedBrowser {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) origin: String,
    pub(crate) paired_at: DateTime<Utc>,
    pub(crate) last_used_at: Option<DateTime<Utc>>,
    /// The browser program it was paired with, e.g. `chrome.exe in C:\…`.
    pub(crate) program: Option<String>,
    /// How many sites it may fill logins on without asking.
    pub(crate) approved_sites: usize,
    /// How many sites it may fill cards on without asking.
    pub(crate) approved_card_sites: usize,
    /// The record failed its check and is ignored: pair the browser again.
    pub(crate) needs_repair: bool,
}

pub(crate) struct Pairings {
    path: PathBuf,
    /// Serialises read-modify-write cycles of the file.
    lock: Mutex<()>,
    key: Mutex<Option<Key>>,
}

fn hash(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        out.push(char::from_digit(u32::from(b >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(b & 0xf), 16).unwrap_or('0'));
    }
    out
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn no_key() -> io::Error {
    io::Error::other("HideOS hasn't been unlocked since it started.")
}

/// A browser name fit for a dialog: trimmed, short, no control characters.
pub(crate) fn clean_name(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_LEN)
        .collect();
    let name = name.trim();
    if name.is_empty() {
        "A browser".to_owned()
    } else {
        name.to_owned()
    }
}

impl Pairings {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
            key: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    fn guard(&self) -> MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn key(&self) -> MutexGuard<'_, Option<Key>> {
        self.key.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn load(&self) -> io::Result<FileData> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| io::Error::other(format!("{} is damaged: {e}", self.path.display()))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(FileData::default()),
            Err(e) => Err(e),
        }
    }

    fn store(&self, data: &FileData) -> io::Result<()> {
        write_atomic(&self.path, &serde_json::to_vec_pretty(data)?)
    }

    /// Takes the key from the unlocked vault. With `adopt`, a file from 0.9.0
    /// has its records signed (see the module docs). The caller passes `true`
    /// only the first time this vault is asked ([`ADOPT_STEP`]): the file's
    /// own `version` can be edited by anyone who can edit the file, so it
    /// can't be what decides.
    pub(crate) fn set_key(&self, key: Key, adopt: bool) -> io::Result<()> {
        let _g = self.guard();
        let mut slot = self.key();
        let key = slot.insert(key);
        let mut data = self.load()?;
        if data.version < FILE_VERSION {
            if adopt {
                for r in &mut data.browsers {
                    r.sign(key);
                }
            }
            data.version = FILE_VERSION;
            if !data.browsers.is_empty() {
                self.store(&data)?;
            }
        }
        Ok(())
    }

    /// Forgets every paired browser and the key that checked them: the vault
    /// they were paired with is gone.
    pub(crate) fn forget(&self) {
        let _g = self.guard();
        *self.key() = None;
        let _ = fs::remove_file(&self.path);
    }

    /// Whether tokens can be verified: HideOS was unlocked since it started.
    pub(crate) fn has_key(&self) -> bool {
        self.key().is_some()
    }

    /// Changes the trusted record `id` and signs it again. `false` if there's
    /// no such trusted record.
    fn edit(&self, id: Uuid, f: impl FnOnce(&mut Record)) -> io::Result<bool> {
        let _g = self.guard();
        let key = self.key();
        let key = key.as_ref().ok_or_else(no_key)?;
        let mut data = self.load()?;
        let Some(r) = data
            .browsers
            .iter_mut()
            .find(|r| r.id == id && r.trusted(key))
        else {
            return Ok(false);
        };
        f(r);
        r.sign(key);
        data.version = FILE_VERSION;
        self.store(&data)?;
        Ok(true)
    }

    /// Pairs a browser and returns its new token. Only the hash is kept.
    pub(crate) fn add(
        &self,
        name: &str,
        origin: &str,
        program: BrowserProgram,
    ) -> io::Result<SecretString> {
        let bytes = Zeroizing::new(
            hide_core::crypto::random_array::<32>().map_err(|e| io::Error::other(e.to_string()))?,
        );
        let token = hex(&*bytes);
        let _g = self.guard();
        let key = self.key();
        let key = key.as_ref().ok_or_else(no_key)?;
        let mut data = self.load()?;
        let mut record = Record {
            id: Uuid::new_v4(),
            name: clean_name(name),
            origin: origin.chars().take(256).collect(),
            token_sha256: hash(&token),
            paired_at: Utc::now(),
            last_used_at: None,
            program: Some(program),
            sites: Vec::new(),
            card_sites: Vec::new(),
            mac: None,
        };
        record.sign(key);
        data.browsers.push(record);
        data.version = FILE_VERSION;
        self.store(&data)?;
        Ok(SecretString::new(token.as_str()))
    }

    /// What this token belongs to, recording the use of a verified pairing.
    pub(crate) fn lookup(&self, token: &str) -> io::Result<Lookup> {
        let wanted = hash(token);
        let _g = self.guard();
        let mut data = self.load()?;
        // Compare against every record, so timing doesn't tell which one matched.
        let mut found = None;
        for (i, r) in data.browsers.iter().enumerate() {
            let same: bool = r.token_sha256.as_bytes().ct_eq(wanted.as_bytes()).into();
            if same && found.is_none() {
                found = Some(i);
            }
        }
        let Some(i) = found else {
            return Ok(Lookup::Unknown);
        };
        let key = self.key();
        let Some(key) = key.as_ref() else {
            return Ok(Lookup::Unverified);
        };
        let record = &mut data.browsers[i];
        if !record.trusted(key) {
            return Ok(Lookup::Tampered);
        }
        let paired = Paired {
            id: record.id,
            name: record.name.clone(),
            program: record.program.clone(),
        };
        let now = Utc::now();
        if record
            .last_used_at
            .is_none_or(|t| now - t >= LAST_USED_GRANULARITY)
        {
            record.last_used_at = Some(now);
            // Best effort: a failed timestamp write mustn't fail the request.
            let _ = self.store(&data);
        }
        Ok(Lookup::Paired(paired))
    }

    /// Records the browser program of a pairing made by 0.9.0.
    pub(crate) fn set_program(&self, id: Uuid, program: BrowserProgram) -> io::Result<bool> {
        self.edit(id, |r| r.program = Some(program))
    }

    /// The sites a verified pairing may fill `kind` on without asking.
    pub(crate) fn sites(&self, id: Uuid, kind: SiteKind) -> io::Result<Vec<String>> {
        let _g = self.guard();
        let key = self.key();
        let Some(key) = key.as_ref() else {
            return Ok(Vec::new());
        };
        Ok(self
            .load()?
            .browsers
            .into_iter()
            .find(|r| r.id == id && r.trusted(key))
            .map(|r| r.list(kind).clone())
            .unwrap_or_default())
    }

    /// "Always allow" filling `kind` on `site` for this pairing.
    pub(crate) fn allow_site(&self, id: Uuid, kind: SiteKind, site: &str) -> io::Result<bool> {
        self.edit(id, |r| {
            let sites = r.list_mut(kind);
            if !sites.iter().any(|s| s == site) {
                if sites.len() >= MAX_SITES {
                    sites.remove(0);
                }
                sites.push(site.to_owned());
                sites.sort();
            }
        })
    }

    /// Forgets every site this pairing may fill logins or cards on without
    /// asking.
    pub(crate) fn forget_sites(&self, id: Uuid) -> io::Result<bool> {
        self.edit(id, |r| {
            r.sites.clear();
            r.card_sites.clear();
        })
    }

    pub(crate) fn remove(&self, id: Uuid) -> io::Result<bool> {
        let _g = self.guard();
        let mut data = self.load()?;
        let before = data.browsers.len();
        data.browsers.retain(|r| r.id != id);
        let removed = data.browsers.len() != before;
        if removed {
            self.store(&data)?;
        }
        Ok(removed)
    }

    /// Forgets the pairing with this token (`unpair`). Removing needs no key:
    /// it can't let anything in, and other records keep their own MACs.
    pub(crate) fn remove_token(&self, token: &str) -> io::Result<bool> {
        let wanted = hash(token);
        let _g = self.guard();
        let mut data = self.load()?;
        let before = data.browsers.len();
        data.browsers
            .retain(|r| !bool::from(r.token_sha256.as_bytes().ct_eq(wanted.as_bytes())));
        let removed = data.browsers.len() != before;
        if removed {
            self.store(&data)?;
        }
        Ok(removed)
    }

    pub(crate) fn list(&self) -> io::Result<Vec<PairedBrowser>> {
        let _g = self.guard();
        let key = self.key();
        let mut list: Vec<PairedBrowser> = self
            .load()?
            .browsers
            .into_iter()
            .map(|r| {
                // Before the first unlock nothing can be checked; Settings
                // only shows while unlocked anyway.
                let trusted = key.as_ref().is_none_or(|k| r.trusted(k));
                PairedBrowser {
                    id: r.id,
                    program: r.program.as_ref().map(BrowserProgram::describe),
                    approved_sites: if trusted { r.sites.len() } else { 0 },
                    approved_card_sites: if trusted { r.card_sites.len() } else { 0 },
                    needs_repair: !trusted,
                    name: r.name,
                    origin: r.origin,
                    paired_at: r.paired_at,
                    last_used_at: r.last_used_at,
                }
            })
            .collect();
        list.sort_by_key(|b| b.paired_at);
        Ok(list)
    }
}

/// Writes through a temporary file so a crash can't leave half a file.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)
}

#[cfg(test)]
pub(crate) mod tests {
    use hide_core::{KdfParams, Vault};
    use serde_json::{Value, json};

    use super::*;

    /// The pairings key of the throwaway vault `name`, as the app gets it on
    /// unlock: the same key every time for the same vault.
    fn test_key(dir: &Path, name: &str) -> Key {
        let path = dir.join(format!("{name}.hide"));
        if path.exists() {
            let v = Vault::open(&path, "correct horse battery").unwrap();
            return v.local_key(KEY_CONTEXT).unwrap();
        }
        let mut v = Vault::create(
            &path,
            "correct horse battery",
            KdfParams::new(1024, 1, 1).unwrap(),
        )
        .unwrap();
        let key = v.ensure_local_key(KEY_CONTEXT).unwrap();
        v.save().unwrap();
        key
    }

    pub(crate) fn chrome() -> BrowserProgram {
        BrowserProgram::from_path(r"C:\Program Files\Google\Chrome\Application\chrome.exe").unwrap()
    }

    fn store() -> (tempfile::TempDir, Pairings) {
        let dir = tempfile::tempdir().unwrap();
        let p = Pairings::new(dir.path().join("browsers.json"));
        p.set_key(test_key(dir.path(), "v"), true).unwrap();
        (dir, p)
    }

    fn paired(p: &Pairings, token: &str) -> Paired {
        match p.lookup(token).unwrap() {
            Lookup::Paired(paired) => paired,
            other => panic!("expected a pairing, got {other:?}"),
        }
    }

    fn raw(p: &Pairings) -> Value {
        serde_json::from_slice(&fs::read(p.path()).unwrap()).unwrap()
    }

    fn write_raw(p: &Pairings, v: &Value) {
        fs::write(p.path(), serde_json::to_vec(v).unwrap()).unwrap();
    }

    #[test]
    fn pair_verify_revoke() {
        let (_dir, p) = store();
        assert!(p.list().unwrap().is_empty());
        let token = p.add("Chrome", "chrome-extension://x/", chrome()).unwrap();
        assert_eq!(token.len(), 64);
        let found = paired(&p, token.expose());
        assert_eq!(found.name, "Chrome");
        assert_eq!(found.program, Some(chrome()));
        assert_eq!(p.lookup("nope").unwrap(), Lookup::Unknown);
        assert_eq!(p.lookup("").unwrap(), Lookup::Unknown);

        let list = p.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, found.id);
        assert!(list[0].last_used_at.is_some());
        assert!(!list[0].needs_repair);
        assert_eq!(
            list[0].program.as_deref(),
            Some(r"chrome.exe in C:\Program Files\Google\Chrome\Application")
        );

        // Only the hash is on disk, with a MAC and the version.
        let text = fs::read_to_string(p.path()).unwrap();
        assert!(!text.contains(token.expose()));
        assert!(text.contains(&hash(token.expose())));
        assert_eq!(raw(&p)["version"], 2);
        assert!(raw(&p)["browsers"][0]["mac"].is_string());

        assert!(p.remove(found.id).unwrap());
        assert!(!p.remove(found.id).unwrap());
        assert_eq!(p.lookup(token.expose()).unwrap(), Lookup::Unknown);
    }

    #[test]
    fn tokens_are_distinct_per_pairing() {
        let (_dir, p) = store();
        let a = p.add("Chrome", "", chrome()).unwrap();
        let b = p.add("Firefox", "", chrome()).unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(paired(&p, a.expose()).id, paired(&p, b.expose()).id);
    }

    #[test]
    fn a_hand_added_pairing_is_ignored() {
        let (dir, p) = store();
        let real = p.add("Chrome", "", chrome()).unwrap();
        // Another program adds a record for a token it made up.
        let mut v = raw(&p);
        let mut forged = v["browsers"][0].clone();
        forged["id"] = json!(Uuid::new_v4());
        forged["tokenSha256"] = json!(hash("attacker"));
        forged["mac"] = Value::Null;
        v["browsers"].as_array_mut().unwrap().push(forged.clone());
        // ...or copies a real MAC onto its record.
        let mut copied = forged;
        copied["id"] = json!(Uuid::new_v4());
        copied["tokenSha256"] = json!(hash("attacker 2"));
        copied["mac"] = v["browsers"][0]["mac"].clone();
        v["browsers"].as_array_mut().unwrap().push(copied);
        write_raw(&p, &v);

        assert_eq!(p.lookup("attacker").unwrap(), Lookup::Tampered);
        assert_eq!(p.lookup("attacker 2").unwrap(), Lookup::Tampered);
        // The real pairing still works.
        paired(&p, real.expose());
        let list = p.list().unwrap();
        assert_eq!(list.iter().filter(|b| b.needs_repair).count(), 2);
        // Signed by another vault's key: also ignored.
        let other = Pairings::new(dir.path().join("other.json"));
        other.set_key(test_key(dir.path(), "other"), true).unwrap();
        let theirs = other.add("Chrome", "", chrome()).unwrap();
        let mut v = raw(&p);
        v["browsers"]
            .as_array_mut()
            .unwrap()
            .push(raw(&other)["browsers"][0].clone());
        write_raw(&p, &v);
        assert_eq!(p.lookup(theirs.expose()).unwrap(), Lookup::Tampered);
    }

    #[test]
    fn edits_by_hand_break_the_mac() {
        let (_dir, p) = store();
        let token = p.add("Chrome", "", chrome()).unwrap();
        let id = paired(&p, token.expose()).id;
        for (field, value) in [
            ("sites", json!(["bank.com"])),
            ("cardSites", json!(["shop.com"])),
            ("program", json!({"exe": "evil.exe", "folder": r"C:\Temp"})),
            ("name", json!("Firefox")),
        ] {
            let before = raw(&p);
            let mut v = before.clone();
            v["browsers"][0][field] = value;
            write_raw(&p, &v);
            assert_eq!(
                p.lookup(token.expose()).unwrap(),
                Lookup::Tampered,
                "{field}"
            );
            // A tampered record can't be made good through the app either.
            assert!(!p.allow_site(id, SiteKind::Logins, "x.com").unwrap());
            assert!(!p.allow_site(id, SiteKind::Cards, "x.com").unwrap());
            assert!(!p.forget_sites(id).unwrap());
            write_raw(&p, &before);
            paired(&p, token.expose());
        }
        // last_used_at isn't covered: it changes while locked.
        let mut v = raw(&p);
        v["browsers"][0]["lastUsedAt"] = json!("2020-01-01T00:00:00Z");
        write_raw(&p, &v);
        paired(&p, token.expose());
    }

    #[test]
    fn a_090_file_is_adopted_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("browsers.json");
        let token = "a".repeat(64);
        fs::write(
            &path,
            serde_json::to_vec(&json!({"browsers": [{
                "id": Uuid::new_v4(), "name": "Chrome", "origin": "chrome-extension://x/",
                "tokenSha256": hash(&token), "pairedAt": "2026-10-01T10:00:00Z", "lastUsedAt": null
            }]}))
            .unwrap(),
        )
        .unwrap();
        let p = Pairings::new(path);
        // Before the first unlock: known, but not verified.
        assert_eq!(p.lookup(&token).unwrap(), Lookup::Unverified);
        assert!(p.add("Chrome", "", chrome()).is_err());
        let key = test_key(dir.path(), "v");
        p.set_key(key, true).unwrap();
        let found = paired(&p, &token);
        assert_eq!(found.program, None, "recorded on next use");
        assert_eq!(raw(&p)["version"], 2);
        assert!(p.set_program(found.id, chrome()).unwrap());
        assert_eq!(paired(&p, &token).program, Some(chrome()));

        // A later unlock is told not to adopt, so taking the version out of
        // the file doesn't get a record added by hand adopted.
        {
            let mut v = raw(&p);
            let mut forged = v["browsers"][0].clone();
            forged["tokenSha256"] = json!(hash("downgrade"));
            forged["mac"] = Value::Null;
            v["browsers"].as_array_mut().unwrap().push(forged);
            v.as_object_mut().unwrap().remove("version");
            write_raw(&p, &v);
            let again = Pairings::new(p.path().to_owned());
            again.set_key(test_key(dir.path(), "v"), false).unwrap();
            assert_eq!(again.lookup("downgrade").unwrap(), Lookup::Tampered);
            assert_eq!(paired(&again, &token).program, Some(chrome()));
            // Drop the forged record again for what follows.
            let mut v = raw(&again);
            v["browsers"].as_array_mut().unwrap().pop();
            write_raw(&again, &v);
        }

        // Once adopted, a record added by hand isn't adopted on a later unlock.
        let mut v = raw(&p);
        let mut forged = v["browsers"][0].clone();
        forged["tokenSha256"] = json!(hash("attacker"));
        forged["mac"] = Value::Null;
        v["browsers"].as_array_mut().unwrap().push(forged);
        write_raw(&p, &v);
        p.set_key(test_key(dir.path(), "v"), true).unwrap();
        assert_eq!(p.lookup("attacker").unwrap(), Lookup::Tampered);
        paired(&p, &token);
    }

    #[test]
    fn approved_sites() {
        let (_dir, p) = store();
        let token = p.add("Chrome", "", chrome()).unwrap();
        let id = paired(&p, token.expose()).id;
        let logins = |p: &Pairings| p.sites(id, SiteKind::Logins).unwrap();
        let cards = |p: &Pairings| p.sites(id, SiteKind::Cards).unwrap();
        assert!(logins(&p).is_empty());
        assert!(p.allow_site(id, SiteKind::Logins, "github.com").unwrap());
        assert!(p.allow_site(id, SiteKind::Logins, "bank.com").unwrap());
        assert!(p.allow_site(id, SiteKind::Logins, "github.com").unwrap());
        assert_eq!(logins(&p), ["bank.com", "github.com"]);
        assert_eq!(p.list().unwrap()[0].approved_sites, 2);
        // Cards are remembered apart from logins.
        assert!(cards(&p).is_empty());
        assert!(p.allow_site(id, SiteKind::Cards, "shop.com").unwrap());
        assert_eq!(cards(&p), ["shop.com"]);
        assert_eq!(logins(&p), ["bank.com", "github.com"]);
        assert_eq!(p.list().unwrap()[0].approved_card_sites, 1);
        // Still verifies after the edits.
        paired(&p, token.expose());
        assert!(p.forget_sites(id).unwrap());
        assert!(logins(&p).is_empty() && cards(&p).is_empty());
        assert!(p.allow_site(id, SiteKind::Logins, "github.com").unwrap());
        // Revoking forgets them with the pairing.
        assert!(p.remove(id).unwrap());
        assert!(logins(&p).is_empty());
        assert!(!p.allow_site(id, SiteKind::Logins, "github.com").unwrap());
    }

    #[test]
    fn records_signed_before_card_sites_still_verify() {
        let (_dir, p) = store();
        let token = p.add("Chrome", "", chrome()).unwrap();
        let id = paired(&p, token.expose()).id;
        assert!(p.allow_site(id, SiteKind::Logins, "github.com").unwrap());
        // What 0.9.1 signed: the same fields, without cardSites.
        let v = raw(&p);
        assert!(v["browsers"][0].get("cardSites").is_none());
        let record: Record = serde_json::from_value(v["browsers"][0].clone()).unwrap();
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Old<'a> {
            purpose: &'static str,
            id: &'a Uuid,
            name: &'a str,
            origin: &'a str,
            token_sha256: &'a str,
            paired_at: &'a DateTime<Utc>,
            program: &'a Option<BrowserProgram>,
            sites: &'a [String],
        }
        let old = serde_json::to_vec(&Old {
            purpose: "hideos browser pairing",
            id: &record.id,
            name: &record.name,
            origin: &record.origin,
            token_sha256: &record.token_sha256,
            paired_at: &record.paired_at,
            program: &record.program,
            sites: &record.sites,
        })
        .unwrap();
        assert_eq!(record.signed(), old);
        paired(&p, token.expose());
    }

    #[test]
    fn unpair_removes_by_token_without_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("browsers.json");
        let p = Pairings::new(path.clone());
        p.set_key(test_key(dir.path(), "v"), true).unwrap();
        let a = p.add("Chrome", "", chrome()).unwrap();
        let b = p.add("Firefox", "", chrome()).unwrap();
        // A fresh start: no key yet.
        let p = Pairings::new(path);
        assert!(p.remove_token(a.expose()).unwrap());
        assert!(!p.remove_token(a.expose()).unwrap());
        p.set_key(test_key(dir.path(), "v"), true).unwrap();
        assert_eq!(p.lookup(a.expose()).unwrap(), Lookup::Unknown);
        paired(&p, b.expose());
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  Chrome \n"), "Chrome");
        assert_eq!(clean_name(""), "A browser");
        assert_eq!(clean_name("a\u{7}b"), "ab");
        assert_eq!(clean_name(&"x".repeat(500)).len(), MAX_NAME_LEN);
    }

    #[test]
    fn a_damaged_file_is_an_error_not_an_empty_list() {
        let (_dir, p) = store();
        fs::write(p.path(), b"{not json").unwrap();
        assert!(p.lookup("x").is_err());
        assert!(p.list().is_err());
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(
            unhex(&hex(&[0, 1, 0xab, 0xff])).unwrap(),
            [0, 1, 0xab, 0xff]
        );
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }
}
