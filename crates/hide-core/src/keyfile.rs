//! A key file: an optional second thing the vault needs besides the master
//! password. It holds 32 random bytes, and a vault that uses one derives its
//! key from the password and those bytes together, so the password alone (or
//! a copy of the vault and the password) opens nothing. Keep it somewhere the
//! vault isn't, such as a USB stick. Lose it and only the recovery code helps.
//!
//! The file is text, so it survives being e-mailed or printed:
//!
//! ```text
//! HideOS key file v1
//! 3f9a…  (64 hex digits)
//! ```

use std::{fmt, fs, io::Write, path::Path};

use zeroize::Zeroizing;

use crate::{
    crypto::{self, KEY_LEN},
    error::{Error, Result},
};

const FIRST_LINE: &str = "HideOS key file v1";

#[derive(Clone)]
pub struct KeyFile(Zeroizing<[u8; KEY_LEN]>);

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyFile(***)")
    }
}

impl KeyFile {
    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(crypto::random_array()?)))
    }

    /// Reads a key file. Anything that isn't one is [`Error::BadKeyFile`].
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        // A key file is under 100 bytes; don't read someone's video by mistake.
        if fs::metadata(path)?.len() > 4096 {
            return Err(Error::BadKeyFile);
        }
        let text = Zeroizing::new(fs::read_to_string(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidData {
                Error::BadKeyFile
            } else {
                Error::Io(e)
            }
        })?);
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        if lines.next() != Some(FIRST_LINE) {
            return Err(Error::BadKeyFile);
        }
        let hex = lines.next().ok_or(Error::BadKeyFile)?;
        if hex.len() != KEY_LEN * 2 || !hex.is_ascii() || lines.next().is_some() {
            return Err(Error::BadKeyFile);
        }
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte =
                u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| Error::BadKeyFile)?;
        }
        Ok(Self(bytes))
    }

    /// Writes the key file. Never replaces an existing file.
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let mut text = Zeroizing::new(String::with_capacity(FIRST_LINE.len() + KEY_LEN * 2 + 2));
        text.push_str(FIRST_LINE);
        text.push('\n');
        for byte in self.0.iter() {
            text.push_str(&format!("{byte:02x}"));
        }
        text.push('\n');
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    /// What goes into Argon2id for a vault with a key file: the password, a
    /// zero byte, then the key file's bytes (a fixed length, so where one
    /// ends and the other starts is never in doubt).
    pub(crate) fn with_password(&self, password: &str) -> Zeroizing<Vec<u8>> {
        let mut input = Zeroizing::new(Vec::with_capacity(password.len() + 1 + KEY_LEN));
        input.extend_from_slice(password.as_bytes());
        input.push(0);
        input.extend_from_slice(&self.0[..]);
        input
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_loads_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.hidekey");
        let key = KeyFile::generate().unwrap();
        key.save(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("HideOS key file v1"));
        let loaded = KeyFile::load(&path).unwrap();
        assert_eq!(loaded.with_password("pw"), key.with_password("pw"));
        assert_ne!(
            KeyFile::generate().unwrap().with_password("pw"),
            key.with_password("pw")
        );
        // Saving again must not replace the file a vault depends on.
        assert!(KeyFile::generate().unwrap().save(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
        // Windows line endings and a trailing blank line are fine.
        let other = dir.path().join("crlf.hidekey");
        fs::write(&other, text.replace('\n', "\r\n") + "\r\n").unwrap();
        assert_eq!(
            KeyFile::load(&other).unwrap().with_password("pw"),
            key.with_password("pw")
        );
    }

    #[test]
    fn other_files_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x");
        for content in [
            &b""[..],
            b"hello",
            b"HideOS key file v1",
            b"HideOS key file v1\nnot hex\n",
            b"HideOS key file v2\n00\n",
            &[0xff, 0xfe, 0x00, 0x01],
            &vec![b'a'; 10_000][..],
        ] {
            fs::write(&path, content).unwrap();
            assert!(
                matches!(KeyFile::load(&path), Err(Error::BadKeyFile)),
                "{content:?}"
            );
        }
        assert!(matches!(
            KeyFile::load(dir.path().join("missing")),
            Err(Error::Io(_))
        ));
    }
}
