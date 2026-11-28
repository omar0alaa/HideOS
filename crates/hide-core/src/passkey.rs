//! Passkeys: the authenticator side of WebAuthn, for the browser extension.
//!
//! A passkey is an ECDSA P-256 key pair made for one site (the "relying
//! party", named by its `rp_id`, e.g. `github.com`). The site keeps the
//! public key; the private key lives in the vault. To sign in, the site sends
//! a random challenge and gets back a signature over it, bound to the site's
//! id and the page's origin, so a look-alike site can't replay it.
//!
//! This module builds exactly the byte structures a site verifies:
//!
//! - `clientDataJSON`: what was asked and from which origin.
//! - `authenticatorData`: SHA-256 of the `rp_id`, flags, a counter, and at
//!   registration the new credential's id and public key (as a COSE key).
//! - at registration, an `attestationObject` with format `none` (no claim
//!   about what made the key);
//! - at sign-in, a DER signature over `authenticatorData || SHA-256(clientDataJSON)`.
//!
//! Whether a page may use an `rp_id` at all ([`rp_id_allowed`]), which origin
//! is asking, and the user's consent are the caller's job. Only ES256
//! (`alg: -7`) is supported, which every site that takes passkeys accepts.

use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    crypto,
    error::{Error, Result},
};

/// Identifies HideOS as the kind of authenticator that made a credential.
/// Random, fixed, and the same for everyone, so it identifies no one.
pub const AAGUID: [u8; 16] = [
    0x8a, 0x4f, 0x1c, 0x6e, 0x52, 0xd3, 0x4b, 0x7a, 0x9e, 0x15, 0x3c, 0x80, 0x6b, 0xf2, 0x47, 0xd9,
];

/// The COSE algorithm number of ES256 (ECDSA with P-256 and SHA-256).
pub const ES256: i32 = -7;
pub const CREDENTIAL_ID_LEN: usize = 32;

// Flag bits of authenticatorData.
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;
/// The credential may be backed up, and is: the vault syncs between devices.
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const HAS_CREDENTIAL: u8 = 0x40;
const FLAGS: u8 = USER_PRESENT | USER_VERIFIED | BACKUP_ELIGIBLE | BACKED_UP;

/// What the vault keeps for a new passkey.
pub struct NewPasskey {
    pub credential_id: Vec<u8>,
    /// PKCS#8 DER.
    pub private_key: Zeroizing<Vec<u8>>,
}

/// What goes back to the page from `navigator.credentials.create()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// SubjectPublicKeyInfo DER, for `getPublicKey()`.
    pub public_key: Vec<u8>,
}

/// What goes back to the page from `navigator.credentials.get()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// ASN.1 DER, as WebAuthn asks for ES256.
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

/// Which page is asking: its origin as the browser reports it (never as the
/// page claims), e.g. `https://github.com`, and whether it sits in a frame of
/// another origin.
#[derive(Debug, Clone, Copy)]
pub struct Page<'a> {
    pub origin: &'a str,
    pub cross_origin: bool,
}

/// Makes a passkey for `rp_id` and the response that registers it.
pub fn register(rp_id: &str, page: Page, challenge: &[u8]) -> Result<(NewPasskey, Registration)> {
    let key = new_key()?;
    let credential_id = crypto::random_array::<CREDENTIAL_ID_LEN>()?.to_vec();
    let public = key.verifying_key();
    let point = public.to_sec1_point(false);
    let (x, y) = (
        point.x().ok_or(Error::Passkey("no x coordinate"))?,
        point.y().ok_or(Error::Passkey("no y coordinate"))?,
    );

    // rpIdHash || flags || signCount || aaguid || L || credentialId || COSE key
    let mut auth_data = authenticator_data(rp_id, FLAGS | HAS_CREDENTIAL);
    auth_data.extend_from_slice(&AAGUID);
    auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&cose_key(x, y));

    // {"fmt": "none", "attStmt": {}, "authData": bytes}, in CTAP2 canonical order.
    let mut attestation = vec![0xa3];
    cbor_text(&mut attestation, "fmt");
    cbor_text(&mut attestation, "none");
    cbor_text(&mut attestation, "attStmt");
    attestation.push(0xa0);
    cbor_text(&mut attestation, "authData");
    cbor_bytes(&mut attestation, &auth_data);

    let private_key = Zeroizing::new(
        key.to_pkcs8_der()
            .map_err(|_| Error::Passkey("couldn't encode the key"))?
            .as_bytes()
            .to_vec(),
    );
    let public_key = public
        .to_public_key_der()
        .map_err(|_| Error::Passkey("couldn't encode the public key"))?
        .as_bytes()
        .to_vec();
    Ok((
        NewPasskey {
            credential_id: credential_id.clone(),
            private_key,
        },
        Registration {
            credential_id,
            client_data_json: client_data_json("webauthn.create", page, challenge),
            attestation_object: attestation,
            authenticator_data: auth_data,
            public_key,
        },
    ))
}

/// Signs in with a stored passkey: proves to `rp_id` that this is the key
/// holder, for this challenge, from this page.
pub fn assert(
    private_key_pkcs8: &[u8],
    credential_id: &[u8],
    user_handle: &[u8],
    rp_id: &str,
    page: Page,
    challenge: &[u8],
) -> Result<Assertion> {
    let key = SigningKey::from_pkcs8_der(private_key_pkcs8)
        .map_err(|_| Error::Passkey("the stored passkey is damaged"))?;
    let auth_data = authenticator_data(rp_id, FLAGS);
    let client_data = client_data_json("webauthn.get", page, challenge);
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data));
    let signature: Signature = key.sign(&signed);
    Ok(Assertion {
        credential_id: credential_id.to_vec(),
        client_data_json: client_data,
        authenticator_data: auth_data,
        signature: signature.to_der().to_bytes().to_vec(),
        user_handle: user_handle.to_vec(),
    })
}

/// Whether a page on `origin_host` may use `rp_id`: the id must be the host
/// itself or a parent domain of it, and not a public suffix (`com`,
/// `co.uk`, `github.io`), so `login.example.com` can use `example.com` but
/// no page can claim `com` or another site. `is_public_suffix` comes from
/// the public suffix list. Both names are compared lower-cased.
pub fn rp_id_allowed(
    origin_host: &str,
    rp_id: &str,
    is_public_suffix: impl Fn(&str) -> bool,
) -> bool {
    let host = origin_host.trim_end_matches('.').to_ascii_lowercase();
    let rp_id = rp_id.to_ascii_lowercase();
    if rp_id.is_empty()
        || rp_id.starts_with('.')
        || rp_id.ends_with('.')
        || rp_id.contains(['/', ':', '@', ' '])
    {
        return false;
    }
    if host == rp_id {
        // A page may always name its own host (this covers `localhost`).
        return true;
    }
    // An IP address has no parent domain, and neither does anything whose
    // last label is a number (`1.10` is an address to a browser). A parent
    // domain that can be registered has at least two labels.
    let numeric_end = |name: &str| {
        name.rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()))
    };
    if host.parse::<std::net::IpAddr>().is_ok()
        || numeric_end(&host)
        || numeric_end(&rp_id)
        || !rp_id.contains('.')
    {
        return false;
    }
    host.ends_with(&format!(".{rp_id}")) && !is_public_suffix(&rp_id)
}

/// A fresh P-256 key from the OS random source. A random 32 bytes is a valid
/// key except about once in 2^32 times (zero, or not below the curve order);
/// then another is drawn.
fn new_key() -> Result<SigningKey> {
    for _ in 0..8 {
        let bytes = Zeroizing::new(crypto::random_array::<32>()?);
        if let Ok(key) = SigningKey::from_slice(&bytes[..]) {
            return Ok(key);
        }
    }
    Err(Error::Passkey("couldn't make a key"))
}

/// `rpIdHash (32) || flags (1) || signCount (4)`. The counter stays 0, as it
/// must for a passkey that lives on more than one device: counters that
/// moved independently would look like a cloned key.
fn authenticator_data(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut data = Vec::with_capacity(37 + 16 + 2 + CREDENTIAL_ID_LEN + 77);
    data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    data.push(flags);
    data.extend_from_slice(&0u32.to_be_bytes());
    data
}

/// The exact serialization WebAuthn defines for `clientDataJSON` (§5.8.1.1),
/// so sites that compare bytes instead of parsing still agree.
fn client_data_json(kind: &str, page: Page, challenge: &[u8]) -> Vec<u8> {
    let quoted = |s: &str| serde_json::to_string(s).expect("strings always serialize");
    format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":{}}}",
        quoted(kind),
        quoted(&b64url_encode(challenge)),
        quoted(page.origin),
        page.cross_origin
    )
    .into_bytes()
}

/// An EC2 public key as a COSE_Key map:
/// `{1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}`.
fn cose_key(x: &[u8], y: &[u8]) -> Vec<u8> {
    let mut key = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    cbor_bytes(&mut key, x);
    key.push(0x22);
    cbor_bytes(&mut key, y);
    key
}

fn cbor_head(out: &mut Vec<u8>, major: u8, len: usize) {
    let major = major << 5;
    match len {
        0..=23 => out.push(major | len as u8),
        24..=0xff => out.extend_from_slice(&[major | 24, len as u8]),
        _ => {
            out.push(major | 25);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
    }
}

fn cbor_text(out: &mut Vec<u8>, text: &str) {
    cbor_head(out, 3, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn cbor_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(out, 2, bytes.len());
    out.extend_from_slice(bytes);
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64url without padding: how WebAuthn writes binary values in JSON.
pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            out.push(B64URL[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    out
}

/// The reverse of [`b64url_encode`]; padding is accepted and ignored.
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in text.bytes() {
        let value = B64URL.iter().position(|&b| b == c)? as u32;
        acc = acc << 6 | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Leftover bits must be zero, or two texts would decode to the same bytes.
    (acc == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::{VerifyingKey, signature::Verifier};
    use p256::pkcs8::DecodePublicKey;

    use super::*;

    const PAGE: Page = Page {
        origin: "https://login.example.com",
        cross_origin: false,
    };

    #[test]
    fn registration_has_the_shape_a_site_checks() {
        let challenge = [7u8; 32];
        let (stored, reg) = register("example.com", PAGE, &challenge).unwrap();
        assert_eq!(stored.credential_id.len(), CREDENTIAL_ID_LEN);
        assert_eq!(reg.credential_id, stored.credential_id);

        // clientDataJSON: exact bytes.
        assert_eq!(
            String::from_utf8(reg.client_data_json.clone()).unwrap(),
            format!(
                "{{\"type\":\"webauthn.create\",\"challenge\":\"{}\",\"origin\":\"https://login.example.com\",\"crossOrigin\":false}}",
                b64url_encode(&challenge)
            )
        );

        // authenticatorData, field by field.
        let d = &reg.authenticator_data;
        assert_eq!(&d[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(d[32], 0x5d, "UP | UV | BE | BS | AT");
        assert_eq!(&d[33..37], [0, 0, 0, 0], "sign count");
        assert_eq!(&d[37..53], AAGUID);
        assert_eq!(&d[53..55], [0, 32]);
        assert_eq!(&d[55..87], stored.credential_id.as_slice());
        let cose = &d[87..];
        assert_eq!(cose.len(), 77);
        assert_eq!(
            &cose[..10],
            [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20]
        );
        assert_eq!(&cose[42..45], [0x22, 0x58, 0x20]);

        // The COSE key is the same public key as getPublicKey() returns, and
        // the one the stored private key belongs to.
        let mut sec1 = vec![4u8];
        sec1.extend_from_slice(&cose[10..42]);
        sec1.extend_from_slice(&cose[45..77]);
        let from_cose = VerifyingKey::from_sec1_bytes(&sec1).unwrap();
        let from_spki = VerifyingKey::from_public_key_der(&reg.public_key).unwrap();
        assert_eq!(from_cose, from_spki);
        let private = SigningKey::from_pkcs8_der(&stored.private_key).unwrap();
        assert_eq!(private.verifying_key(), &from_cose);

        // attestationObject: {"fmt": "none", "attStmt": {}, "authData": <164 bytes>}.
        let mut expected = vec![0xa3, 0x63];
        expected.extend_from_slice(b"fmt");
        expected.push(0x64);
        expected.extend_from_slice(b"none");
        expected.push(0x67);
        expected.extend_from_slice(b"attStmt");
        expected.push(0xa0);
        expected.push(0x68);
        expected.extend_from_slice(b"authData");
        expected.extend_from_slice(&[0x58, d.len() as u8]);
        expected.extend_from_slice(d);
        assert_eq!(d.len(), 164);
        assert_eq!(reg.attestation_object, expected);

        // Every passkey is its own key and id.
        let (other, _) = register("example.com", PAGE, &challenge).unwrap();
        assert_ne!(other.credential_id, stored.credential_id);
        assert_ne!(*other.private_key, *stored.private_key);
    }

    #[test]
    fn an_assertion_verifies_for_its_site_challenge_and_origin_only() {
        let (stored, reg) = register("example.com", PAGE, &[1u8; 32]).unwrap();
        let public = VerifyingKey::from_public_key_der(&reg.public_key).unwrap();
        let challenge = [9u8; 32];
        let a = assert(
            &stored.private_key,
            &stored.credential_id,
            b"user-1",
            "example.com",
            PAGE,
            &challenge,
        )
        .unwrap();
        assert_eq!(a.user_handle, b"user-1");
        assert_eq!(a.credential_id, stored.credential_id);
        assert_eq!(a.authenticator_data.len(), 37);
        assert_eq!(a.authenticator_data[32], 0x1d, "UP | UV | BE | BS");
        assert!(
            String::from_utf8(a.client_data_json.clone())
                .unwrap()
                .starts_with("{\"type\":\"webauthn.get\",\"challenge\":\"")
        );

        // What the site does: verify over authData || SHA-256(clientDataJSON).
        let verifies = |auth_data: &[u8], client_data: &[u8], signature: &[u8]| {
            let mut signed = auth_data.to_vec();
            signed.extend_from_slice(&Sha256::digest(client_data));
            Signature::from_der(signature)
                .map(|sig| public.verify(&signed, &sig).is_ok())
                .unwrap_or(false)
        };
        assert!(verifies(
            &a.authenticator_data,
            &a.client_data_json,
            &a.signature
        ));

        // Another challenge, origin or site gives data the signature doesn't cover.
        let other = |rp_id: &str, page: Page, challenge: &[u8]| {
            assert(
                &stored.private_key,
                &stored.credential_id,
                b"user-1",
                rp_id,
                page,
                challenge,
            )
            .unwrap()
        };
        let replay = other("example.com", PAGE, &[8u8; 32]);
        assert!(!verifies(
            &a.authenticator_data,
            &replay.client_data_json,
            &a.signature
        ));
        let phish = Page {
            origin: "https://examp1e.com",
            cross_origin: false,
        };
        let phished = other("example.com", phish, &challenge);
        assert!(!verifies(
            &a.authenticator_data,
            &phished.client_data_json,
            &a.signature
        ));
        assert!(
            String::from_utf8(phished.client_data_json)
                .unwrap()
                .contains("examp1e.com"),
            "the site sees the origin that really asked"
        );
        let elsewhere = other("other.com", PAGE, &challenge);
        assert_ne!(
            elsewhere.authenticator_data[..32],
            a.authenticator_data[..32]
        );
        assert!(!verifies(
            &elsewhere.authenticator_data,
            &a.client_data_json,
            &a.signature
        ));

        // A different passkey doesn't verify under this one's public key.
        let (stranger, _) = register("example.com", PAGE, &[1u8; 32]).unwrap();
        let forged = assert(
            &stranger.private_key,
            &stored.credential_id,
            b"user-1",
            "example.com",
            PAGE,
            &challenge,
        )
        .unwrap();
        assert!(!verifies(
            &forged.authenticator_data,
            &forged.client_data_json,
            &forged.signature
        ));

        assert!(assert(b"not a key", b"id", b"u", "example.com", PAGE, &challenge).is_err());
    }

    #[test]
    fn client_data_escapes_what_json_must() {
        let page = Page {
            origin: "https://a\"b\\c",
            cross_origin: true,
        };
        let json = String::from_utf8(client_data_json("webauthn.get", page, b"hi")).unwrap();
        assert_eq!(
            json,
            "{\"type\":\"webauthn.get\",\"challenge\":\"aGk\",\"origin\":\"https://a\\\"b\\\\c\",\"crossOrigin\":true}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["origin"], "https://a\"b\\c");
    }

    #[test]
    fn rp_ids_must_be_the_host_or_a_real_parent_domain() {
        let suffix = |d: &str| matches!(d, "com" | "co.uk" | "github.io" | "uk" | "io");
        for (host, rp_id, ok) in [
            ("example.com", "example.com", true),
            ("login.example.com", "example.com", true),
            ("a.b.example.com", "b.example.com", true),
            ("LOGIN.Example.com", "example.COM", true),
            ("localhost", "localhost", true),
            // Not a parent of the host.
            ("example.com", "login.example.com", false),
            ("evil.com", "example.com", false),
            ("notexample.com", "example.com", false),
            ("example.com.evil.io", "example.com", false),
            // Public suffixes can't be claimed.
            ("example.com", "com", false),
            ("shop.co.uk", "co.uk", false),
            ("alice.github.io", "github.io", false),
            // An account's own page on a shared suffix can name itself.
            ("alice.github.io", "alice.github.io", true),
            // Malformed ids.
            ("example.com", "", false),
            ("example.com", ".example.com", false),
            ("example.com", "example.com.", false),
            ("example.com", "example.com/login", false),
            ("example.com", "https://example.com", false),
            // IP addresses only as themselves.
            ("192.168.1.10", "192.168.1.10", true),
            ("192.168.1.10", "168.1.10", false),
            ("1.10", "10", false),
            ("foo.internal", "internal", false),
            ("a.example.123", "example.123", false),
        ] {
            assert_eq!(
                rp_id_allowed(host, rp_id, suffix),
                ok,
                "{host} using {rp_id}"
            );
        }
    }

    #[test]
    fn base64url_round_trips_and_rejects_noise() {
        for (bytes, text) in [
            (&b""[..], ""),
            (b"f", "Zg"),
            (b"fo", "Zm8"),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg"),
            (&[0xfb, 0xff, 0xfe][..], "-__-"),
        ] {
            assert_eq!(b64url_encode(bytes), text);
            assert_eq!(b64url_decode(text).as_deref(), Some(bytes));
        }
        assert_eq!(b64url_decode("Zm8=").as_deref(), Some(&b"fo"[..]));
        for bad in ["Z", "Zm9v!", "Zm+v", "Zh"] {
            assert_eq!(b64url_decode(bad), None, "{bad}");
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(b64url_decode(&b64url_encode(&all)).unwrap(), all);
    }
}
