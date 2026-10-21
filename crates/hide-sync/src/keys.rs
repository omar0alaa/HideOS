//! Static Curve25519 keys: each device has one, kept outside the vault in
//! keystore-protected settings (DPAPI on Windows, the Android Keystore on a
//! phone). Pairing exchanges the public halves.

use std::{fmt, str::FromStr};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use curve25519_dalek::MontgomeryPoint;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{SyncError, words};

pub const KEY_LEN: usize = 32;
const FINGERPRINT_CONTEXT: &[u8] = b"hideos-sync-fingerprint-v1";

/// A device's static public key. Shown and stored as unpadded base64url.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey([u8; KEY_LEN]);

impl PublicKey {
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        bytes.try_into().ok().map(Self)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn to_base64(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// Strict: exactly 43 unpadded base64url characters for 32 bytes.
    pub fn from_base64(s: &str) -> Option<Self> {
        let bytes = URL_SAFE_NO_PAD.decode(s).ok()?;
        Self::from_slice(&bytes)
    }

    /// The first 8 bytes of SHA-256 of the key, as 16 hex digits: the mDNS TXT
    /// record, so a phone can find its PC again without the full key on air.
    pub fn key_hash(&self) -> String {
        Sha256::digest(self.0)[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// Four words from the EFF short list (about 41 bits) that both screens
    /// show while pairing, so the user can see the right phone is pairing.
    pub fn fingerprint(&self) -> [&'static str; 4] {
        let digest = Sha256::new()
            .chain_update(FINGERPRINT_CONTEXT)
            .chain_update(self.0)
            .finalize();
        let mut n = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
        let list = words::list();
        let mut out = [""; 4];
        for word in &mut out {
            *word = list[(n % words::COUNT as u64) as usize];
            n /= words::COUNT as u64;
        }
        out
    }

    /// The fingerprint as one string, e.g. `"acorn frisk mango zoom"`.
    pub fn fingerprint_text(&self) -> String {
        self.fingerprint().join(" ")
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base64())
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_base64())
    }
}

impl FromStr for PublicKey {
    type Err = SyncError;
    fn from_str(s: &str) -> Result<Self, SyncError> {
        Self::from_base64(s).ok_or(SyncError::InvalidKey)
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_base64())
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::from_base64(&s).ok_or_else(|| serde::de::Error::custom("not a 32-byte base64url key"))
    }
}

/// A device's static key pair. The private half is wiped on drop and never
/// printed.
#[derive(Clone)]
pub struct StaticKeypair {
    private: Zeroizing<[u8; KEY_LEN]>,
    public: PublicKey,
}

impl StaticKeypair {
    pub fn generate() -> Result<Self, SyncError> {
        let mut private = Zeroizing::new([0u8; KEY_LEN]);
        hide_core::crypto::fill_random(private.as_mut())
            .map_err(|e| SyncError::Noise(e.to_string()))?;
        Ok(Self::from_private(*private))
    }

    /// Rebuilds the pair from a stored private key.
    pub fn from_private(private: [u8; KEY_LEN]) -> Self {
        let private = Zeroizing::new(private);
        let public = MontgomeryPoint::mul_base_clamped(*private).to_bytes();
        Self {
            private,
            public: PublicKey(public),
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// The private key, for the caller to store protected (DPAPI, Keystore).
    pub fn private_bytes(&self) -> Zeroizing<[u8; KEY_LEN]> {
        self.private.clone()
    }

    pub(crate) fn private(&self) -> &[u8; KEY_LEN] {
        &self.private
    }
}

impl fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_derives_the_public_key() {
        let k = StaticKeypair::generate().unwrap();
        let again = StaticKeypair::from_private(*k.private_bytes());
        assert_eq!(again.public(), k.public());
        let text = k.public().to_base64();
        assert_eq!(text.len(), 43);
        assert_eq!(PublicKey::from_base64(&text), Some(*k.public()));
        assert_eq!(text.parse::<PublicKey>().unwrap(), *k.public());
        let json = serde_json::to_string(k.public()).unwrap();
        assert_eq!(
            serde_json::from_str::<PublicKey>(&json).unwrap(),
            *k.public()
        );
        assert!(!format!("{k:?}").contains(&URL_SAFE_NO_PAD.encode(*k.private_bytes())));
    }

    #[test]
    fn matches_snow_key_generation() {
        let pair = snow::Builder::new("Noise_KK_25519_ChaChaPoly_BLAKE2s".parse().unwrap())
            .generate_keypair()
            .unwrap();
        let ours = StaticKeypair::from_private(pair.private.as_slice().try_into().unwrap());
        assert_eq!(ours.public().as_bytes().as_slice(), pair.public.as_slice());
    }

    #[test]
    fn rejects_bad_base64() {
        let good = PublicKey::from_bytes([7; 32]).to_base64();
        assert!(
            PublicKey::from_base64(&format!("{good}=")).is_none(),
            "padding"
        );
        assert!(PublicKey::from_base64(&good[..42]).is_none(), "short");
        assert!(
            PublicKey::from_base64(&format!("{good}A")).is_none(),
            "long"
        );
        assert!(PublicKey::from_base64(&good.replace('B', "+")).is_none() || !good.contains('B'));
        assert!(PublicKey::from_base64("").is_none());
    }

    #[test]
    fn fingerprints_are_stable_and_distinct() {
        let a = PublicKey::from_bytes([1; 32]);
        let b = PublicKey::from_bytes([2; 32]);
        assert_eq!(a.fingerprint(), a.fingerprint());
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_eq!(a.fingerprint_text().split(' ').count(), 4);
        assert_eq!(a.key_hash().len(), 16);
        assert_ne!(a.key_hash(), b.key_hash());
    }
}
