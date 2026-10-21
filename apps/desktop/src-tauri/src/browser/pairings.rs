//! Paired browsers, kept in `browsers.json` in the app config folder. Only a
//! SHA-256 of each token is stored; the token itself lives in the extension.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::Mutex,
};

use chrono::{DateTime, Duration, Utc};
use hide_core::{SecretString, Uuid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// `last_used_at` is only rewritten when it's at least this stale, so a busy
/// page doesn't rewrite the file on every request.
const LAST_USED_GRANULARITY: Duration = Duration::minutes(1);
const MAX_NAME_LEN: usize = 64;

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
    #[serde(default)]
    last_used_at: Option<DateTime<Utc>>,
}

#[derive(Default, Serialize, Deserialize)]
struct FileData {
    #[serde(default)]
    browsers: Vec<Record>,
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
}

pub(crate) struct Pairings {
    path: PathBuf,
    /// Serialises read-modify-write cycles of the file.
    lock: Mutex<()>,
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
        }
    }

    #[cfg(test)]
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.lock.lock().unwrap_or_else(|p| p.into_inner())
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

    /// Pairs a browser and returns its new token. Only the hash is kept.
    pub(crate) fn add(&self, name: &str, origin: &str) -> io::Result<SecretString> {
        let bytes = Zeroizing::new(
            hide_core::crypto::random_array::<32>().map_err(|e| io::Error::other(e.to_string()))?,
        );
        let token = hex(&*bytes);
        let _g = self.guard();
        let mut data = self.load()?;
        data.browsers.push(Record {
            id: Uuid::new_v4(),
            name: clean_name(name),
            origin: origin.chars().take(256).collect(),
            token_sha256: hash(&token),
            paired_at: Utc::now(),
            last_used_at: None,
        });
        self.store(&data)?;
        Ok(SecretString::new(token.as_str()))
    }

    /// The paired browser this token belongs to, recording the use.
    pub(crate) fn verify(&self, token: &str) -> io::Result<Option<Uuid>> {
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
            return Ok(None);
        };
        let now = Utc::now();
        let record = &mut data.browsers[i];
        let id = record.id;
        if record
            .last_used_at
            .is_none_or(|t| now - t >= LAST_USED_GRANULARITY)
        {
            record.last_used_at = Some(now);
            // Best effort: a failed timestamp write mustn't fail the request.
            let _ = self.store(&data);
        }
        Ok(Some(id))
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

    pub(crate) fn list(&self) -> io::Result<Vec<PairedBrowser>> {
        let _g = self.guard();
        let mut list: Vec<PairedBrowser> = self
            .load()?
            .browsers
            .into_iter()
            .map(|r| PairedBrowser {
                id: r.id,
                name: r.name,
                origin: r.origin,
                paired_at: r.paired_at,
                last_used_at: r.last_used_at,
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
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Pairings) {
        let dir = tempfile::tempdir().unwrap();
        let p = Pairings::new(dir.path().join("browsers.json"));
        (dir, p)
    }

    #[test]
    fn pair_verify_revoke() {
        let (_dir, p) = store();
        assert!(p.list().unwrap().is_empty());
        let token = p.add("Chrome", "chrome-extension://x/").unwrap();
        assert_eq!(token.len(), 64);
        let id = p.verify(token.expose()).unwrap().expect("known token");
        assert!(p.verify("nope").unwrap().is_none());
        assert!(p.verify("").unwrap().is_none());

        let list = p.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, id);
        assert_eq!(list[0].name, "Chrome");
        assert!(list[0].last_used_at.is_some());

        // Only the hash is on disk.
        let raw = fs::read_to_string(p.path()).unwrap();
        assert!(!raw.contains(token.expose()));
        assert!(raw.contains(&hash(token.expose())));

        assert!(p.remove(id).unwrap());
        assert!(!p.remove(id).unwrap());
        assert!(p.verify(token.expose()).unwrap().is_none());
    }

    #[test]
    fn tokens_are_distinct_per_pairing() {
        let (_dir, p) = store();
        let a = p.add("Chrome", "").unwrap();
        let b = p.add("Firefox", "").unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_ne!(p.verify(a.expose()).unwrap(), p.verify(b.expose()).unwrap());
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
        assert!(p.verify("x").is_err());
        assert!(p.list().is_err());
    }
}
