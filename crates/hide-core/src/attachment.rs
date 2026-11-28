//! Small files kept inside an entry, encrypted with the rest of the vault.
//! They travel whole with their entry (sync, backups, JSON export), so they
//! are capped to keep the vault quick to open and to sync.

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    entry::Entry,
    error::{Error, Result},
    secret::SecretString,
    vault::Vault,
};

/// The largest file one attachment can hold, in bytes.
pub const MAX_ATTACHMENT_SIZE: u64 = 1024 * 1024;
/// How many attachments one entry can hold.
pub const MAX_ATTACHMENTS_PER_ENTRY: usize = 10;
/// All the attachments in a vault together, in bytes.
pub const MAX_ATTACHMENTS_TOTAL: u64 = 25 * 1024 * 1024;
/// How long an attachment's name may be, in characters.
pub const MAX_ATTACHMENT_NAME_LEN: usize = 255;

/// The length of [`MAX_ATTACHMENT_SIZE`] bytes in base64, the most an
/// attachment's `data` can hold.
pub const MAX_ATTACHMENT_DATA_LEN: usize = (MAX_ATTACHMENT_SIZE as usize).div_ceil(3) * 4;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Attachment {
    pub id: Uuid,
    /// The file's name, without any folder.
    pub name: String,
    /// In bytes, before base64.
    pub size: u64,
    pub added: DateTime<Utc>,
    /// The file's bytes, base64.
    pub data: SecretString,
}

impl Attachment {
    pub fn new(name: &str, bytes: &[u8]) -> Result<Self> {
        let name = clean_name(name)?;
        if bytes.len() as u64 > MAX_ATTACHMENT_SIZE {
            return Err(too_large());
        }
        Ok(Self {
            id: Uuid::new_v4(),
            name,
            size: bytes.len() as u64,
            added: Utc::now(),
            data: SecretString::new(STANDARD.encode(bytes)),
        })
    }

    /// The file's bytes.
    pub fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        STANDARD
            .decode(self.data.expose())
            .map(Zeroizing::new)
            .map_err(|_| Error::Attachment(format!("the attachment {:?} is damaged", self.name)))
    }
}

fn too_large() -> Error {
    Error::Attachment("an attachment can be at most 1 MB".into())
}

/// The last part of a path, trimmed, at most [`MAX_ATTACHMENT_NAME_LEN`]
/// characters and free of control characters.
fn clean_name(name: &str) -> Result<String> {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name).trim();
    if name.is_empty() || name == "." || name == ".." {
        return Err(Error::Attachment("the file needs a name".into()));
    }
    if name.chars().count() > MAX_ATTACHMENT_NAME_LEN {
        return Err(Error::Attachment(format!(
            "file names are at most {MAX_ATTACHMENT_NAME_LEN} characters"
        )));
    }
    if name.chars().any(char::is_control) {
        return Err(Error::Attachment(
            "file names can't contain control characters".into(),
        ));
    }
    Ok(name.to_owned())
}

impl Entry {
    pub fn attachment(&self, id: Uuid) -> Option<&Attachment> {
        self.attachments.iter().find(|a| a.id == id)
    }

    /// Adds a file, checking the per-file and per-entry limits. The vault-wide
    /// limit needs the vault: use [`Vault::add_attachment`].
    pub fn add_attachment(&mut self, name: &str, bytes: &[u8]) -> Result<Uuid> {
        if self.attachments.len() >= MAX_ATTACHMENTS_PER_ENTRY {
            return Err(Error::Attachment(format!(
                "an entry can hold at most {MAX_ATTACHMENTS_PER_ENTRY} attachments"
            )));
        }
        let attachment = Attachment::new(name, bytes)?;
        let id = attachment.id;
        self.attachments.push(attachment);
        self.updated = Utc::now();
        Ok(id)
    }

    /// Returns the removed attachment, if there was one with that id.
    pub fn remove_attachment(&mut self, id: Uuid) -> Option<Attachment> {
        let i = self.attachments.iter().position(|a| a.id == id)?;
        self.updated = Utc::now();
        Some(self.attachments.remove(i))
    }

    pub fn attachments_size(&self) -> u64 {
        self.attachments.iter().map(|a| a.size).sum()
    }
}

impl Vault {
    /// The size of every attachment in the vault, in bytes.
    pub fn attachments_size(&self) -> u64 {
        self.entries().iter().map(Entry::attachments_size).sum()
    }

    /// Adds a file to an entry, within every limit: [`MAX_ATTACHMENT_SIZE`],
    /// [`MAX_ATTACHMENTS_PER_ENTRY`] and [`MAX_ATTACHMENTS_TOTAL`].
    pub fn add_attachment(&mut self, entry: Uuid, name: &str, bytes: &[u8]) -> Result<Uuid> {
        let mut scratch = self.get(entry).ok_or(Error::EntryNotFound(entry))?.clone();
        let id = scratch.add_attachment(name, bytes)?;
        if self.attachments_size() + bytes.len() as u64 > MAX_ATTACHMENTS_TOTAL {
            return Err(Error::Attachment(
                "attachments in a vault can add up to at most 25 MB; remove some first".into(),
            ));
        }
        self.update(entry, |e| e.attachments = scratch.attachments)?;
        Ok(id)
    }

    pub fn remove_attachment(&mut self, entry: Uuid, attachment: Uuid) -> Result<Attachment> {
        let e = self.get(entry).ok_or(Error::EntryNotFound(entry))?;
        if e.attachment(attachment).is_none() {
            return Err(no_attachment());
        }
        let mut removed = None;
        self.update(entry, |e| removed = e.remove_attachment(attachment))?;
        removed.ok_or_else(no_attachment)
    }

    /// An attachment's name and bytes.
    pub fn read_attachment(
        &self,
        entry: Uuid,
        attachment: Uuid,
    ) -> Result<(String, Zeroizing<Vec<u8>>)> {
        let a = self
            .get(entry)
            .ok_or(Error::EntryNotFound(entry))?
            .attachment(attachment)
            .ok_or_else(no_attachment)?;
        Ok((a.name.clone(), a.bytes()?))
    }
}

fn no_attachment() -> Error {
    Error::Attachment("that attachment no longer exists".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_cleans_names() {
        let mut e = Entry::note("N", "x");
        let id = e
            .add_attachment("C:\\Users\\me\\scan.pdf", b"%PDF-1.7")
            .unwrap();
        let a = e.attachment(id).unwrap();
        assert_eq!(a.name, "scan.pdf");
        assert_eq!(a.size, 8);
        assert_eq!(&a.bytes().unwrap()[..], b"%PDF-1.7");
        assert!(
            !format!("{a:?}").contains("JVBER"),
            "data stays out of Debug"
        );
        assert!(e.remove_attachment(id).is_some());
        assert!(e.remove_attachment(id).is_none());
        for bad in ["", "  ", "dir/", "..", "a\u{7}b"] {
            assert!(Attachment::new(bad, b"x").is_err(), "{bad:?}");
        }
        assert!(Attachment::new(&"n".repeat(MAX_ATTACHMENT_NAME_LEN + 1), b"x").is_err());
    }

    #[test]
    fn per_file_and_per_entry_limits() {
        let mut e = Entry::note("N", "x");
        let full = vec![7u8; MAX_ATTACHMENT_SIZE as usize];
        let id = e.add_attachment("full.bin", &full).unwrap();
        assert_eq!(
            e.attachment(id).unwrap().data.len(),
            MAX_ATTACHMENT_DATA_LEN
        );
        let err = e.add_attachment("big.bin", &[0; MAX_ATTACHMENT_SIZE as usize + 1]);
        assert!(err.unwrap_err().to_string().contains("1 MB"));
        for i in 1..MAX_ATTACHMENTS_PER_ENTRY {
            e.add_attachment(&format!("{i}.txt"), b"x").unwrap();
        }
        let err = e.add_attachment("one more.txt", b"x").unwrap_err();
        assert!(matches!(err, Error::Attachment(_)), "{err}");
    }
}
