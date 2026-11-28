//! Paired phones, kept in `devices.json` in the app config folder: each
//! phone's name, static public key and when it last synced. Nothing here is
//! secret, but the list decides who may receive the vault, so each phone's
//! record carries an HMAC (of its id, key, name and pairing date) under the
//! vault's local key ([`hide_core::Vault::local_key`]). Only someone with the
//! vault open can make one: another program can add a key to the file, but
//! that phone isn't trusted, can't connect, and shows as not trusted in
//! Settings. When it last synced and from where aren't covered.
//!
//! Version 2 is this format. A 0.9.0 file (no version, no HMACs) is adopted
//! once, as it is, on the first unlock of a vault that has no local secret
//! yet (see `sync::unlocked`).

use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
};

use chrono::{DateTime, Duration, Utc};
use hide_core::{
    Uuid,
    crypto::{self, Key},
};
use hide_sync::{PublicKey, pairing::clean_name};
use serde::{Deserialize, Serialize};

use super::{hex, unhex};

/// `last_sync_at` is rewritten at most this often per phone, so a phone that
/// syncs after every change doesn't rewrite the file each time.
const TOUCH_GRANULARITY: Duration = Duration::seconds(30);
const FILE_VERSION: u32 = 2;
/// Bound into every record's HMAC.
const MAC_LABEL: &str = "hideos paired phone v2";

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
    /// Hex HMAC-SHA256 of [`Record::mac_input`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
}

impl Record {
    fn mac_input(&self) -> Vec<u8> {
        serde_json::to_vec(&(
            MAC_LABEL,
            self.id,
            &self.public_key,
            self.paired_at,
            &self.name,
        ))
        .expect("serializes")
    }

    fn sign(&mut self, key: &Key) {
        self.mac = Some(hex(&crypto::mac(key, &self.mac_input())));
    }

    fn trusted(&self, key: Option<&Key>) -> bool {
        let tag = self.mac.as_deref().and_then(unhex);
        match (key, tag) {
            (Some(key), Some(tag)) => crypto::mac_matches(key, &self.mac_input(), &tag),
            _ => false,
        }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct FileData {
    /// 0 for a 0.9.0 file.
    #[serde(default)]
    version: u32,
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
    /// Its record checks out against the open vault. If not, it was added or
    /// changed outside HideOS: it can't sync, and the user should remove it.
    pub(crate) trusted: bool,
}

impl PairedDevice {
    fn of(r: &Record, key: Option<&Key>) -> Self {
        Self {
            id: r.id,
            name: r.name.clone(),
            fingerprint: r.public_key.fingerprint_text(),
            paired_at: r.paired_at,
            last_sync_at: r.last_sync_at,
            last_address: r.last_address.clone(),
            trusted: r.trusted(key),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Renamed {
    Done,
    NotFound,
    /// Its record doesn't check out, so it isn't signed again under a new name.
    Untrusted,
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

    /// Every phone in the file, each marked trusted or not. `key` is the
    /// vault's local key for paired phones; without it none is trusted.
    pub(crate) fn list(&self, key: Option<&Key>) -> io::Result<Vec<PairedDevice>> {
        let _g = self.guard();
        Ok(self
            .load()?
            .devices
            .iter()
            .map(|d| PairedDevice::of(d, key))
            .collect())
    }

    /// The keys of the trusted phones: the only ones that may connect.
    pub(crate) fn trusted_keys(&self, key: &Key) -> io::Result<Vec<PublicKey>> {
        let _g = self.guard();
        Ok(self
            .load()?
            .devices
            .iter()
            .filter(|d| d.trusted(Some(key)))
            .map(|d| d.public_key)
            .collect())
    }

    /// Adds a phone; pairing a key that's already there again replaces it.
    pub(crate) fn add(
        &self,
        public_key: PublicKey,
        name: &str,
        address: Option<String>,
        key: &Key,
    ) -> io::Result<Uuid> {
        let _g = self.guard();
        let mut data = self.load()?;
        data.devices.retain(|d| d.public_key != public_key);
        let id = Uuid::new_v4();
        let mut record = Record {
            id,
            name: clean_name(name),
            public_key,
            paired_at: Utc::now(),
            last_sync_at: None,
            last_address: address,
            mac: None,
        };
        record.sign(key);
        data.devices.push(record);
        data.version = FILE_VERSION;
        self.store(&data)?;
        Ok(id)
    }

    /// Trusts every phone in the file as it is, once: a 0.9.0 list on the
    /// first unlock since. Returns how many there were.
    pub(crate) fn adopt(&self, key: &Key) -> io::Result<usize> {
        let _g = self.guard();
        let mut data = self.load()?;
        if data.devices.is_empty() {
            return Ok(0);
        }
        for d in &mut data.devices {
            d.sign(key);
        }
        data.version = FILE_VERSION;
        self.store(&data)?;
        Ok(data.devices.len())
    }

    /// Returns whether there was such a phone. Works for untrusted ones too.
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

    /// Forgets every phone (the PC's key changed, so they can't connect).
    pub(crate) fn clear(&self) -> io::Result<()> {
        let _g = self.guard();
        let mut data = self.load()?;
        if data.devices.is_empty() {
            return Ok(());
        }
        data.devices.clear();
        self.store(&data)
    }

    pub(crate) fn rename(&self, id: Uuid, name: &str, key: &Key) -> io::Result<Renamed> {
        let _g = self.guard();
        let mut data = self.load()?;
        let Some(d) = data.devices.iter_mut().find(|d| d.id == id) else {
            return Ok(Renamed::NotFound);
        };
        if !d.trusted(Some(key)) {
            return Ok(Renamed::Untrusted);
        }
        d.name = clean_name(name);
        d.sign(key);
        self.store(&data)?;
        Ok(Renamed::Done)
    }

    /// Records a sync. Returns the phone's name. Prefers the trusted record
    /// for `public_key` when `key` is given.
    pub(crate) fn touch(
        &self,
        public_key: &PublicKey,
        address: String,
        at: DateTime<Utc>,
        key: Option<&Key>,
    ) -> io::Result<Option<String>> {
        let _g = self.guard();
        let mut data = self.load()?;
        let index = data
            .devices
            .iter()
            .position(|d| d.public_key == *public_key && d.trusted(key))
            .or_else(|| {
                data.devices
                    .iter()
                    .position(|d| d.public_key == *public_key)
            });
        let Some(d) = index.map(|i| &mut data.devices[i]) else {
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

    fn key(n: u8) -> Key {
        crypto::key_from_material(b"test devices", &[n])
    }

    #[test]
    fn add_rename_touch_remove() {
        let dir = tempfile::tempdir().unwrap();
        let k = key(1);
        let devices = Devices::new(dir.path().join("devices.json"));
        assert!(devices.list(Some(&k)).unwrap().is_empty());
        let phone = PublicKey::from_bytes([3; 32]);
        let id = devices
            .add(phone, " Pixel\n9 ", Some("10.0.0.2:5000".into()), &k)
            .unwrap();
        let listed = devices.list(Some(&k)).unwrap();
        assert_eq!(listed[0].name, "Pixel9");
        assert_eq!(listed[0].fingerprint, phone.fingerprint_text());
        assert!(listed[0].trusted);
        assert_eq!(devices.trusted_keys(&k).unwrap(), vec![phone]);

        // Pairing the same phone again replaces it.
        let id2 = devices.add(phone, "Pixel", None, &k).unwrap();
        assert_eq!(devices.list(Some(&k)).unwrap().len(), 1);
        assert!(!devices.remove(id).unwrap());

        assert_eq!(
            devices.rename(id2, "Work phone", &k).unwrap(),
            Renamed::Done
        );
        let listed = devices.list(Some(&k)).unwrap();
        assert_eq!(listed[0].name, "Work phone");
        assert!(listed[0].trusted, "signed again under the new name");
        let now = Utc::now();
        assert_eq!(
            devices
                .touch(&phone, "10.0.0.3:6000".into(), now, Some(&k))
                .unwrap()
                .as_deref(),
            Some("Work phone")
        );
        let d = &devices.list(Some(&k)).unwrap()[0];
        assert_eq!(d.last_sync_at, Some(now));
        assert_eq!(d.last_address.as_deref(), Some("10.0.0.3:6000"));
        assert!(d.trusted, "the sync record isn't signed");
        assert!(
            devices
                .touch(&PublicKey::from_bytes([4; 32]), String::new(), now, None)
                .unwrap()
                .is_none()
        );

        assert!(devices.remove(id2).unwrap());
        assert!(devices.trusted_keys(&k).unwrap().is_empty());
    }

    #[test]
    fn a_damaged_file_is_an_error_not_an_empty_list() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("devices.json");
        fs::write(&path, b"{not json").unwrap();
        assert!(Devices::new(path).trusted_keys(&key(1)).is_err());
    }

    /// What another program running as the user could do to the file.
    #[test]
    fn a_tampered_list_isnt_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("devices.json");
        let k = key(1);
        let devices = Devices::new(path.clone());
        let real = PublicKey::from_bytes([3; 32]);
        devices.add(real, "Pixel 9", None, &k).unwrap();
        let mut file: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();

        // A record added by hand, without an HMAC or with a copied one.
        let intruder = PublicKey::from_bytes([9; 32]);
        let mut added = file["devices"][0].clone();
        added["id"] = serde_json::json!(Uuid::new_v4());
        added["publicKey"] = serde_json::json!(intruder);
        added["name"] = serde_json::json!("Intruder");
        file["devices"].as_array_mut().unwrap().push(added.clone());
        added.as_object_mut().unwrap().remove("mac");
        file["devices"].as_array_mut().unwrap().push(added);
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert_eq!(devices.trusted_keys(&k).unwrap(), vec![real]);
        let listed = devices.list(Some(&k)).unwrap();
        assert_eq!(
            listed.iter().map(|d| d.trusted).collect::<Vec<_>>(),
            [true, false, false]
        );
        // Untrusted ones can be removed but not renamed into trust.
        assert_eq!(
            devices.rename(listed[1].id, "Mine", &k).unwrap(),
            Renamed::Untrusted
        );
        assert!(devices.remove(listed[1].id).unwrap());

        // A real record with its key swapped stops being trusted.
        file = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        file["devices"][0]["publicKey"] = serde_json::json!(intruder);
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert!(devices.trusted_keys(&k).unwrap().is_empty());

        // Under another vault's key, nothing is trusted; locked, neither.
        devices.add(real, "Pixel 9", None, &k).unwrap();
        assert!(devices.trusted_keys(&key(2)).unwrap().is_empty());
        assert!(devices.list(None).unwrap().iter().all(|d| !d.trusted));
    }

    #[test]
    fn a_090_list_is_adopted_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("devices.json");
        let phone = PublicKey::from_bytes([3; 32]);
        let old = serde_json::json!({ "devices": [{
            "id": Uuid::new_v4(),
            "name": "Pixel 9",
            "publicKey": phone,
            "pairedAt": Utc::now(),
            "lastSyncAt": null,
            "lastAddress": "10.0.0.2:5000",
        }]});
        fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        let devices = Devices::new(path.clone());
        let k = key(1);
        assert!(devices.trusted_keys(&k).unwrap().is_empty(), "not before");
        assert_eq!(devices.adopt(&k).unwrap(), 1);
        assert_eq!(devices.trusted_keys(&k).unwrap(), vec![phone]);
        let file: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(file["version"], 2);
        assert_eq!(devices.list(Some(&k)).unwrap()[0].name, "Pixel 9");

        // No file: nothing to adopt, nothing written.
        let none = Devices::new(dir.path().join("none.json"));
        assert_eq!(none.adopt(&k).unwrap(), 0);
        assert!(!dir.path().join("none.json").exists());
    }
}
