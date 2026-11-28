//! On-disk layout of `vault.hide` (all integers little-endian):
//!
//! ```text
//! offset len  field
//! 0      4    magic "HIDE"                ┐
//! 4      2    format version (1)          │ KDF section: AAD for the
//! 6      1    kdf id (1 = Argon2id, 2 =   │ wrapped vault key
//!             Argon2id with a key file)   │
//! 7      12   memory KiB, passes, lanes   │
//! 19     16   salt                        ┘
//! 35     8    revision (incremented on every save)
//! 43     24   wrap nonce
//! 67     48   wrapped vault key (32 + 16-byte tag)
//! 115    24   payload nonce
//! 139    ..   payload ciphertext (JSON + 16-byte tag)
//! ```
//!
//! The whole 139-byte header is the AAD for the payload, so changing any header
//! byte makes decryption fail.

use crate::{
    crypto::{KEY_LEN, KdfParams, NONCE_LEN, SALT_LEN, TAG_LEN},
    error::{Error, Result},
};

pub const MAGIC: &[u8; 4] = b"HIDE";
pub const FORMAT_VERSION: u16 = 1;
const KDF_ARGON2ID: u8 = 1;
/// Argon2id over the password and a key file's bytes ([`crate::KeyFile`]).
const KDF_ARGON2ID_KEY_FILE: u8 = 2;

pub const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;
pub const KDF_SECTION_LEN: usize = 4 + 2 + 1 + 12 + SALT_LEN;
pub const HEADER_LEN: usize = KDF_SECTION_LEN + 8 + NONCE_LEN + WRAPPED_KEY_LEN + NONCE_LEN;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    /// The vault key is wrapped under the password and a key file together.
    pub key_file: bool,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub revision: u64,
    pub wrap_nonce: [u8; NONCE_LEN],
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
    pub payload_nonce: [u8; NONCE_LEN],
}

impl Header {
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        let mut w = Writer {
            buf: &mut out,
            pos: 0,
        };
        w.put(MAGIC);
        w.put(&FORMAT_VERSION.to_le_bytes());
        w.put(&[if self.key_file {
            KDF_ARGON2ID_KEY_FILE
        } else {
            KDF_ARGON2ID
        }]);
        w.put(&self.kdf.memory_kib.to_le_bytes());
        w.put(&self.kdf.iterations.to_le_bytes());
        w.put(&self.kdf.parallelism.to_le_bytes());
        w.put(&self.salt);
        w.put(&self.revision.to_le_bytes());
        w.put(&self.wrap_nonce);
        w.put(&self.wrapped_key);
        w.put(&self.payload_nonce);
        debug_assert_eq!(w.pos, HEADER_LEN);
        out
    }

    /// Splits a vault file into its header and payload ciphertext.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8])> {
        if bytes.len() < MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
            return Err(Error::NotAVault);
        }
        if bytes.len() < HEADER_LEN {
            return Err(Error::InvalidFormat("truncated header"));
        }
        let mut r = Reader { buf: bytes, pos: 4 };
        let version = u16::from_le_bytes(r.take());
        if version != FORMAT_VERSION {
            return Err(Error::UnsupportedVersion(version));
        }
        let key_file = match r.take::<1>()[0] {
            KDF_ARGON2ID => false,
            KDF_ARGON2ID_KEY_FILE => true,
            _ => return Err(Error::InvalidFormat("unknown key-derivation function")),
        };
        let kdf = KdfParams {
            memory_kib: u32::from_le_bytes(r.take()),
            iterations: u32::from_le_bytes(r.take()),
            parallelism: u32::from_le_bytes(r.take()),
        };
        kdf.validate()?;
        let header = Header {
            key_file,
            kdf,
            salt: r.take(),
            revision: u64::from_le_bytes(r.take()),
            wrap_nonce: r.take(),
            wrapped_key: r.take(),
            payload_nonce: r.take(),
        };
        let ciphertext = &bytes[HEADER_LEN..];
        if ciphertext.len() < TAG_LEN {
            return Err(Error::InvalidFormat("truncated payload"));
        }
        Ok((header, ciphertext))
    }
}

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
    }
}

/// Only used after the length has been checked against `HEADER_LEN`.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let out = self.buf[self.pos..self.pos + N]
            .try_into()
            .expect("slice has length N");
        self.pos += N;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_file_flag_round_trips() {
        let mut header = sample();
        header.key_file = true;
        let mut bytes = header.encode().to_vec();
        bytes.extend_from_slice(&[0u8; TAG_LEN]);
        assert_eq!(bytes[6], 2);
        assert!(Header::decode(&bytes).unwrap().0.key_file);
        bytes[6] = 3;
        assert!(Header::decode(&bytes).is_err());
    }

    fn sample() -> Header {
        Header {
            key_file: false,
            kdf: KdfParams::new(1024, 2, 1).unwrap(),
            salt: [7; SALT_LEN],
            revision: 42,
            wrap_nonce: [1; NONCE_LEN],
            wrapped_key: [2; WRAPPED_KEY_LEN],
            payload_nonce: [3; NONCE_LEN],
        }
    }

    #[test]
    fn header_len_matches_documented_layout() {
        assert_eq!(KDF_SECTION_LEN, 35);
        assert_eq!(HEADER_LEN, 139);
    }

    #[test]
    fn round_trip() {
        let mut file = sample().encode().to_vec();
        file.extend_from_slice(&[9; TAG_LEN + 5]);
        let (decoded, ct) = Header::decode(&file).unwrap();
        assert_eq!(decoded, sample());
        assert_eq!(ct.len(), TAG_LEN + 5);
    }

    #[test]
    fn rejects_bad_input() {
        let mut file = sample().encode().to_vec();
        file.extend_from_slice(&[0; TAG_LEN]);

        assert!(matches!(Header::decode(b"nope"), Err(Error::NotAVault)));
        assert!(matches!(
            Header::decode(&file[..50]),
            Err(Error::InvalidFormat(_))
        ));
        assert!(matches!(
            Header::decode(&file[..HEADER_LEN + 3]),
            Err(Error::InvalidFormat(_))
        ));

        let mut bad_version = file.clone();
        bad_version[4] = 9;
        assert!(matches!(
            Header::decode(&bad_version),
            Err(Error::UnsupportedVersion(9))
        ));

        let mut huge_memory = file.clone();
        huge_memory[7..11].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            Header::decode(&huge_memory),
            Err(Error::InvalidKdfParams(_))
        ));
    }
}
