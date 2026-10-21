//! Paired phones, kept in `devices.json` in the app config folder: each
//! phone's name, static public key and when it last synced. Nothing here is
//! secret; the keys only let a phone in because the PC's own private key
//! (DPAPI-protected, elsewhere) completes the handshake.

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use chrono::{DateTime, Duration, Utc};
use hide_core::Uuid;
use hide_sync::{PublicKey, pairing::clean_name};
use serde::{Deserialize, Serialize};

/// `last_sync_at` is rewritten at most this often per phone, so a phone that
/// syncs after every change doesn't rewrite the file each time.
const TOUCH_GRANULARITY: Duration = Duration::seconds(30);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    id: Uuid,
    name: String,
    public_key: PublicKey,
    paired_at: DateTime<Utc>,
    #[serde(default)]
    last_sync_at: Option<DateTime<Utc>>,
    #[serde(default)]
    last_address: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct FileData {
    #[serde(default)]
    devices: Vec<Record>,
}

/// A paired phone as Settings shows it.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PairedDevice {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    /// The 4 words shown when it paired.
    pub(crate) fingerprint: String,
    pub(crate) paired_at: DateTime<Utc>,
    pub(crate) last_sync_at: Option<DateTime<Utc>>,
    pub(crate) last_address: Option<String>,
}

impl From<&Record> for PairedDevice {
    fn from(r: &Record) -> Self {
        Self {
            id: r.id,
            name: r.name.clone(),
            fingerprint: r.public_key.fingerprint_text(),
            paired_at: r.paired_at,
            last_sync_at: r.last_sync_at,
            last_address: r.last_address.clone(),
        }
    }
}

pub(crate) struct Devices {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Devices {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    fn guard(&self) -> MutexGuard<'_, ()> {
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

    pub(crate) fn list(&self) -> io::Result<Vec<PairedDevice>> {
        let _g = self.guard();
        Ok(self
            .load()?
            .devices
            .iter()
            .map(PairedDevice::from)
            .collect())
    }

    pub(crate) fn keys(&self) -> io::Result<Vec<PublicKey>> {
        let _g = self.guard();
        Ok(self.load()?.devices.iter().map(|d| d.public_key).collect())
    }

    /// Adds a phone; pairing a key that's already there again replaces it.
    pub(crate) fn add(
        &self,
        key: PublicKey,
        name: &str,
        address: Option<String>,
    ) -> io::Result<Uuid> {
        let _g = self.guard();
        let mut data = self.load()?;
        data.devices.retain(|d| d.public_key != key);
        let id = Uuid::new_v4();
        data.devices.push(Record {
            id,
            name: clean_name(name),
            public_key: key,
            paired_at: Utc::now(),
            last_sync_at: None,
            last_address: address,
        });
        self.store(&data)?;
        Ok(id)
    }

    /// Returns whether there was such a phone.
    pub(crate) fn remove(&self, id: Uuid) -> io::Result<bool> {
        let _g = self.guard();
        let mut data = self.load()?;
        let before = data.devices.len();
        data.devices.retain(|d| d.id != id);
        if data.devices.len() == before {
            return Ok(false);
        }
        self.store(&data)?;
        Ok(true)
    }

    pub(crate) fn rename(&self, id: Uuid, name: &str) -> io::Result<bool> {
        let _g = self.guard();
        let mut data = self.load()?;
        let Some(d) = data.devices.iter_mut().find(|d| d.id == id) else {
            return Ok(false);
        };
        d.name = clean_name(name);
        self.store(&data)?;
        Ok(true)
    }

    /// Records a sync. Returns the phone's name.
    pub(crate) fn touch(
        &self,
        key: &PublicKey,
        address: String,
        at: DateTime<Utc>,
    ) -> io::Result<Option<String>> {
        let _g = self.guard();
        let mut data = self.load()?;
        let Some(d) = data.devices.iter_mut().find(|d| d.public_key == *key) else {
            return Ok(None);
        };
        let name = d.name.clone();
        let stale = d.last_sync_at.is_none_or(|t| at - t >= TOUCH_GRANULARITY);
        if stale || d.last_address.as_deref() != Some(address.as_str()) {
            d.last_sync_at = Some(at);
            d.last_address = Some(address);
            self.store(&data)?;
        }
        Ok(Some(name))
    }
}

/// Writes through a temporary file, so a crash never leaves half a file.
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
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

    #[test]
    fn add_rename_touch_remove() {
        let dir = tempfile::tempdir().unwrap();
        let devices = Devices::new(dir.path().join("devices.json"));
        assert!(devices.list().unwrap().is_empty());
        let key = PublicKey::from_bytes([3; 32]);
        let id = devices
            .add(key, " Pixel\n9 ", Some("10.0.0.2:5000".into()))
            .unwrap();
        let listed = devices.list().unwrap();
        assert_eq!(listed[0].name, "Pixel9");
        assert_eq!(listed[0].fingerprint, key.fingerprint_text());
        assert_eq!(devices.keys().unwrap(), vec![key]);

        // Pairing the same phone again replaces it.
        let id2 = devices.add(key, "Pixel", None).unwrap();
        assert_eq!(devices.list().unwrap().len(), 1);
        assert!(!devices.remove(id).unwrap());

        assert!(devices.rename(id2, "Work phone").unwrap());
        assert_eq!(devices.list().unwrap()[0].name, "Work phone");
        let now = Utc::now();
        assert_eq!(
            devices
                .touch(&key, "10.0.0.3:6000".into(), now)
                .unwrap()
                .as_deref(),
            Some("Work phone")
        );
        let d = &devices.list().unwrap()[0];
        assert_eq!(d.last_sync_at, Some(now));
        assert_eq!(d.last_address.as_deref(), Some("10.0.0.3:6000"));
        assert!(
            devices
                .touch(&PublicKey::from_bytes([4; 32]), String::new(), now)
                .unwrap()
                .is_none()
        );

        assert!(devices.remove(id2).unwrap());
        assert!(devices.keys().unwrap().is_empty());
    }

    #[test]
    fn a_damaged_file_is_an_error_not_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("devices.json");
        fs::write(&path, b"{not json").unwrap();
        assert!(Devices::new(path).keys().is_err());
    }
}
