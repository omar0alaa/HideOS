//! Thin wrappers over vetted primitives: Argon2id for key derivation and
//! XChaCha20-Poly1305 for authenticated encryption. No custom crypto lives here.

use std::fmt;

use argon2::{Algorithm, Argon2, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// A 256-bit symmetric key, wiped from memory on drop.
pub struct Key(Zeroizing<[u8; KEY_LEN]>);

impl Key {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
        fill_random(bytes.as_mut())?;
        Ok(Self(bytes))
    }

    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        if bytes.len() != KEY_LEN {
            return None;
        }
        key.copy_from_slice(bytes);
        Some(Self(key))
    }

    pub(crate) fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new_from_slice(self.as_bytes()).expect("key is KEY_LEN bytes")
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(***)")
    }
}

/// Argon2id cost parameters, stored in the vault header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// Upper bounds accepted when opening a vault, so a crafted header (say, a
    /// backup file offered for import) can't make us allocate gigabytes or spin
    /// for minutes on every password try. Well above the defaults, which are
    /// the only values HideOS itself writes, and within reach of a phone.
    pub const MAX_MEMORY_KIB: u32 = 1024 * 1024;
    pub const MAX_ITERATIONS: u32 = 16;
    pub const MAX_PARALLELISM: u32 = 16;

    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self> {
        let params = Self {
            memory_kib,
            iterations,
            parallelism,
        };
        params.validate()?;
        Ok(params)
    }

    pub fn validate(&self) -> Result<()> {
        if self.memory_kib > Self::MAX_MEMORY_KIB {
            return Err(Error::InvalidKdfParams(format!(
                "memory {} KiB exceeds {} KiB",
                self.memory_kib,
                Self::MAX_MEMORY_KIB
            )));
        }
        if self.iterations > Self::MAX_ITERATIONS {
            return Err(Error::InvalidKdfParams(format!(
                "iterations {} exceeds {}",
                self.iterations,
                Self::MAX_ITERATIONS
            )));
        }
        if self.parallelism > Self::MAX_PARALLELISM {
            return Err(Error::InvalidKdfParams(format!(
                "parallelism {} exceeds {}",
                self.parallelism,
                Self::MAX_PARALLELISM
            )));
        }
        self.argon2_params().map(|_| ())
    }

    fn argon2_params(&self) -> Result<argon2::Params> {
        argon2::Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(KEY_LEN),
        )
        .map_err(|e| Error::InvalidKdfParams(e.to_string()))
    }
}

impl Default for KdfParams {
    /// 256 MiB, 3 passes, 4 lanes.
    fn default() -> Self {
        Self {
            memory_kib: 256 * 1024,
            iterations: 3,
            parallelism: 4,
        }
    }
}

pub fn derive_key(password: &[u8], salt: &[u8; SALT_LEN], params: &KdfParams) -> Result<Key> {
    params.validate()?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.argon2_params()?);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| Error::InvalidKdfParams(e.to_string()))?;
    Ok(Key(out))
}

/// A key derived from high-entropy material such as a device signature:
/// SHA-256 over a context label and the material. Not for passwords; use
/// [`derive_key`] (Argon2id) for those.
pub fn key_from_material(context: &[u8], material: &[u8]) -> Key {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(context);
    hasher.update([0u8]);
    hasher.update(material);
    let digest = hasher.finalize();
    let mut bytes = Zeroizing::new([0u8; KEY_LEN]);
    bytes.copy_from_slice(&digest);
    Key(bytes)
}

pub fn seal(key: &Key, nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    key.cipher()
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Encryption)
}

/// Returns `None` when authentication fails; callers decide what that means.
pub fn open(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    key.cipher()
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|e| Error::Random(e.to_string()))
}

pub const MAC_LEN: usize = 32;

/// HMAC-SHA256 of `data`. For authenticating files kept outside the vault
/// with a key only the open vault can produce ([`crate::Vault::local_key`]).
pub fn mac(key: &Key, data: &[u8]) -> [u8; MAC_LEN] {
    mac_state(key, data).finalize().into_bytes().into()
}

/// Whether `tag` is the MAC of `data`, compared in constant time.
pub fn mac_matches(key: &Key, data: &[u8], tag: &[u8]) -> bool {
    mac_state(key, data).verify_slice(tag).is_ok()
}

fn mac_state(key: &Key, data: &[u8]) -> Hmac<sha2::Sha256> {
    let mut mac = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(data);
    mac
}

pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cheap() -> KdfParams {
        KdfParams::new(1024, 1, 1).unwrap()
    }

    #[test]
    fn mac_binds_key_and_data() {
        let key = key_from_material(b"test", b"material");
        let other = key_from_material(b"test", b"other material");
        let tag = mac(&key, b"paired devices");
        assert!(mac_matches(&key, b"paired devices", &tag));
        assert!(!mac_matches(&key, b"paired devices!", &tag));
        assert!(!mac_matches(&other, b"paired devices", &tag));
        assert!(!mac_matches(&key, b"paired devices", &tag[..31]));
        // RFC 4231 test case 2.
        let jefe = Key::from_slice(&{
            let mut k = [0u8; KEY_LEN];
            k[..4].copy_from_slice(b"Jefe");
            k
        })
        .unwrap();
        // HMAC pads short keys with zeros, so the padded key gives the RFC's tag.
        assert_eq!(
            mac(&jefe, b"what do ya want for nothing?")[..4],
            [0x5b, 0xdc, 0xc1, 0x46]
        );
    }

    #[test]
    fn derive_is_deterministic_and_salted() {
        let salt_a = [1u8; SALT_LEN];
        let salt_b = [2u8; SALT_LEN];
        let a1 = derive_key(b"pw", &salt_a, &cheap()).unwrap();
        let a2 = derive_key(b"pw", &salt_a, &cheap()).unwrap();
        let b = derive_key(b"pw", &salt_b, &cheap()).unwrap();
        assert_eq!(a1.as_bytes(), a2.as_bytes());
        assert_ne!(a1.as_bytes(), b.as_bytes());
    }

    #[test]
    fn seal_open_round_trip_and_aad_binding() {
        let key = Key::generate().unwrap();
        let nonce = random_array().unwrap();
        let ct = seal(&key, &nonce, b"aad", b"secret").unwrap();
        assert_eq!(&**open(&key, &nonce, b"aad", &ct).unwrap(), b"secret");
        assert!(open(&key, &nonce, b"other", &ct).is_none());
        assert!(open(&Key::generate().unwrap(), &nonce, b"aad", &ct).is_none());
    }

    #[test]
    fn rejects_oversized_params() {
        assert!(KdfParams::new(KdfParams::MAX_MEMORY_KIB + 1, 1, 1).is_err());
        assert!(KdfParams::new(1024, KdfParams::MAX_ITERATIONS + 1, 1).is_err());
        assert!(KdfParams::new(1024, 1, 0).is_err());
        assert!(KdfParams::default().validate().is_ok());
    }

    #[test]
    fn debug_never_prints_key_bytes() {
        assert_eq!(format!("{:?}", Key::generate().unwrap()), "Key(***)");
    }
}
