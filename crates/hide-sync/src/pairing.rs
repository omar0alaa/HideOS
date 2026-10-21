//! The pairing URI shown as a QR code:
//!
//! `hideos-pair:1?h=<LAN IPv4>&p=<port>&k=<PC static key>&s=<one-time secret>&n=<PC name>`
//!
//! `k` is 32 bytes and `s` 16 bytes, both unpadded base64url; `n` is
//! percent-encoded UTF-8. Parsing is strict: every field exactly once, nothing
//! else, canonical forms only.

use std::{fmt, net::Ipv4Addr, time::Duration};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use sha2::{Digest, Sha256};
use subtle_eq::ct_eq;
use zeroize::Zeroizing;

use crate::{PublicKey, SyncError};

pub const SCHEME: &str = "hideos-pair:1?";
pub const SECRET_LEN: usize = 16;
/// How long a pairing QR code works.
pub const PAIRING_TTL: Duration = Duration::from_secs(5 * 60);
pub const MAX_NAME_CHARS: usize = 64;
const MAX_URI_LEN: usize = 512;
const PSK_CONTEXT: &[u8] = b"hideos-sync-pairing-psk-v1";

/// Unreserved characters stay; everything else is escaped.
const NAME_ESCAPES: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// The QR code's one-time secret. Wiped on drop, never printed.
#[derive(Clone)]
pub struct PairingSecret(Zeroizing<[u8; SECRET_LEN]>);

impl PairingSecret {
    pub fn generate() -> Result<Self, SyncError> {
        let mut bytes = Zeroizing::new([0u8; SECRET_LEN]);
        hide_core::crypto::fill_random(bytes.as_mut())
            .map_err(|e| SyncError::Noise(e.to_string()))?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; SECRET_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; SECRET_LEN] {
        &self.0
    }

    /// The 32-byte Noise PSK: SHA-256 of a context string and the secret.
    pub(crate) fn psk(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(
            Sha256::new()
                .chain_update(PSK_CONTEXT)
                .chain_update(*self.0)
                .finalize()
                .into(),
        )
    }
}

impl PartialEq for PairingSecret {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.0.as_slice(), other.0.as_slice())
    }
}

impl Eq for PairingSecret {}

impl fmt::Debug for PairingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairingSecret(***)")
    }
}

mod subtle_eq {
    /// Constant-time comparison of equal-length secrets.
    pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingUri {
    pub host: Ipv4Addr,
    pub port: u16,
    /// The PC's static key; the phone refuses any other.
    pub key: PublicKey,
    pub secret: PairingSecret,
    /// The PC's name, shown on the phone.
    pub name: String,
}

impl PairingUri {
    /// The URI text. It holds the secret, so it's wiped on drop.
    pub fn to_uri(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{SCHEME}h={}&p={}&k={}&s={}&n={}",
            self.host,
            self.port,
            self.key.to_base64(),
            Zeroizing::new(URL_SAFE_NO_PAD.encode(self.secret.as_bytes())).as_str(),
            utf8_percent_encode(&clean_name(&self.name), NAME_ESCAPES),
        ))
    }

    pub fn parse(uri: &str) -> Result<Self, SyncError> {
        let bad = SyncError::InvalidPairingUri;
        if uri.len() > MAX_URI_LEN {
            return Err(bad("too long"));
        }
        let query = uri
            .strip_prefix(SCHEME)
            .ok_or(bad("wrong scheme or version"))?;
        let (mut h, mut p, mut k, mut s, mut n) = (None, None, None, None, None);
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or(bad("malformed field"))?;
            let slot = match key {
                "h" => &mut h,
                "p" => &mut p,
                "k" => &mut k,
                "s" => &mut s,
                "n" => &mut n,
                _ => return Err(bad("unknown field")),
            };
            if slot.replace(value).is_some() {
                return Err(bad("repeated field"));
            }
        }
        let (Some(h), Some(p), Some(k), Some(s), Some(n)) = (h, p, k, s, n) else {
            return Err(bad("missing field"));
        };

        let host: Ipv4Addr = h.parse().map_err(|_| bad("bad address"))?;
        if host.is_unspecified() || host.is_broadcast() || host.is_multicast() {
            return Err(bad("bad address"));
        }
        let port: u16 = p.parse().map_err(|_| bad("bad port"))?;
        if port == 0 || port.to_string() != p {
            return Err(bad("bad port"));
        }
        let key = PublicKey::from_base64(k).ok_or(bad("bad key"))?;
        let secret_bytes =
            Zeroizing::new(URL_SAFE_NO_PAD.decode(s).map_err(|_| bad("bad secret"))?);
        let secret: [u8; SECRET_LEN] = secret_bytes
            .as_slice()
            .try_into()
            .map_err(|_| bad("bad secret"))?;
        let name = percent_decode_str(n)
            .decode_utf8()
            .map_err(|_| bad("bad name"))?;
        if name.chars().count() > MAX_NAME_CHARS
            || name.chars().any(char::is_control)
            || name.trim().is_empty()
            || name.trim() != name
        {
            return Err(bad("bad name"));
        }
        Ok(Self {
            host,
            port,
            key,
            secret: PairingSecret::from_bytes(secret),
            name: name.into_owned(),
        })
    }
}

/// A device name fit for a dialog: no control characters, trimmed, at most
/// [`MAX_NAME_CHARS`], never empty.
pub fn clean_name(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect();
    match name.trim() {
        "" => "HideOS device".to_owned(),
        trimmed => trimmed.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> PairingUri {
        PairingUri {
            host: Ipv4Addr::new(192, 168, 1, 23),
            port: 48217,
            key: PublicKey::from_bytes([9; 32]),
            secret: PairingSecret::from_bytes([5; SECRET_LEN]),
            name: "Omar's PC & co".into(),
        }
    }

    #[test]
    fn round_trips() {
        let uri = sample().to_uri();
        assert!(uri.starts_with("hideos-pair:1?h=192.168.1.23&p=48217&k="));
        assert!(uri.ends_with("&n=Omar%27s%20PC%20%26%20co"));
        assert_eq!(PairingUri::parse(&uri).unwrap(), sample());
    }

    #[test]
    fn field_order_doesnt_matter() {
        let uri = sample().to_uri();
        let query = uri.strip_prefix(SCHEME).unwrap();
        let mut fields: Vec<&str> = query.split('&').collect();
        fields.reverse();
        let reordered = format!("{SCHEME}{}", fields.join("&"));
        assert_eq!(PairingUri::parse(&reordered).unwrap(), sample());
    }

    #[test]
    fn rejects_anything_off() {
        let good = sample().to_uri().to_string();
        let k = PublicKey::from_bytes([9; 32]).to_base64();
        let s = URL_SAFE_NO_PAD.encode([5u8; SECRET_LEN]);
        let with = |from: &str, to: &str| good.replacen(from, to, 1);
        let cases = [
            with("hideos-pair:1?", "hideos-pair:2?"),
            with("hideos-pair:1?", "hideos-pair://1?"),
            with("h=192.168.1.23", "h=192.168.1"),
            with("h=192.168.1.23", "h=0.0.0.0"),
            with("h=192.168.1.23", "h=255.255.255.255"),
            with("h=192.168.1.23", "h=224.0.0.1"),
            with("h=192.168.1.23", "h=pc.local"),
            with("h=192.168.1.23", "h=192.168.001.23"),
            with("p=48217", "p=0"),
            with("p=48217", "p=048217"),
            with("p=48217", "p=+48217"),
            with("p=48217", "p=70000"),
            with(&k, &k[..42]),
            with(&k, &format!("{k}=")),
            with(&s, &format!("{s}AA")),
            with(&s, &s[..20]),
            with("&n=Omar", "&n=%FF%FEOmar"),
            with("&n=Omar", "&n=%0AOmar"),
            with("&n=Omar", "&n=%20Omar"),
            with("&n=Omar%27s%20PC%20%26%20co", "&n="),
            format!("{good}&x=1"),
            format!("{good}&h=10.0.0.1"),
            format!("{good}&"),
            good.replacen("&p=48217", "", 1),
            good.replacen("p=48217", "p", 1),
            format!("{good}{}", "a".repeat(600)),
            format!("{good}&n={}", "a".repeat(65)),
            String::new(),
        ];
        for uri in cases {
            assert!(PairingUri::parse(&uri).is_err(), "accepted {uri}");
        }
        let long_name = good.replacen("Omar%27s%20PC%20%26%20co", &"a".repeat(65), 1);
        assert!(PairingUri::parse(&long_name).is_err());
        let max_name = good.replacen("Omar%27s%20PC%20%26%20co", &"é".repeat(64), 1);
        assert!(PairingUri::parse(&max_name).is_ok());
    }

    #[test]
    fn secrets_differ_and_stay_out_of_debug() {
        let a = PairingSecret::generate().unwrap();
        let b = PairingSecret::generate().unwrap();
        assert_ne!(a, b);
        assert_eq!(a, a.clone());
        assert_ne!(*a.psk(), *b.psk());
        assert_eq!(format!("{a:?}"), "PairingSecret(***)");
        assert!(!format!("{:?}", sample()).contains(&URL_SAFE_NO_PAD.encode([5u8; SECRET_LEN])));
    }

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("  Pixel\n9 "), "Pixel9");
        assert_eq!(clean_name("\u{7}"), "HideOS device");
        assert_eq!(clean_name(&"x".repeat(100)).len(), MAX_NAME_CHARS);
    }
}
