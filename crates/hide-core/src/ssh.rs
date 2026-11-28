//! Just enough of the SSH key formats to store a key pair: reading a public
//! key line, its `SHA256:` fingerprint, and the public half and comment that
//! an unencrypted OpenSSH private key carries in the clear. Signing (for the
//! desktop app's SSH agent) and making new keys go through `ssh-key`.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use sha2::{Digest, Sha256};
use signature::Signer;
use ssh_key::{
    Algorithm, EcdsaCurve, HashAlg, LineEnding, PrivateKey,
    encoding::Encode,
    private::{Ed25519Keypair, KeypairData},
};
use zeroize::Zeroizing;

use crate::{
    crypto,
    error::{Error, Result},
    secret::SecretString,
};

/// The key types the SSH agent can sign with.
pub const AGENT_KEY_TYPES: &[&str] = &["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"];

const OPENSSH_BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const OPENSSH_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const MAGIC: &[u8] = b"openssh-key-v1\0";

/// What an SSH key entry stores, checked and with the derived parts filled in.
pub struct KeyPair {
    /// The private key text with `\n` line ends and a final newline, which
    /// `ssh` needs to read the file.
    pub private_key: SecretString,
    /// `type base64 comment`.
    pub public_key: String,
    pub fingerprint: String,
    pub key_type: String,
}

impl KeyPair {
    /// `public_key` may be empty when `private_key` is in OpenSSH format; when
    /// both are given they must belong together.
    pub fn parse(private_key: &str, public_key: &str) -> Result<Self> {
        let private_key = normalize_private(private_key)?;
        let given = match public_key.trim() {
            "" => None,
            line => Some(PublicKey::parse(line)?),
        };
        let public = match (openssh_public(&private_key)?, given) {
            (Some(derived), Some(given)) if derived.blob != given.blob => {
                return Err(Error::Field(
                    "the public key doesn't belong to this private key".into(),
                ));
            }
            // The pasted line may carry a better comment than the key file.
            (Some(derived), Some(given)) if given.comment.is_empty() => derived,
            (_, Some(given)) => given,
            (Some(derived), None) => derived,
            (None, None) => {
                return Err(Error::Field(
                    "paste the public key too (the .pub file): HideOS can only work it out from an OpenSSH private key".into(),
                ));
            }
        };
        Ok(Self {
            private_key: SecretString::new(private_key.as_str()),
            fingerprint: public.fingerprint(),
            public_key: public.line(),
            key_type: public.key_type,
        })
    }
}

/// A new Ed25519 key pair with `comment`. It is made here so the private key
/// never has to pass through anything else.
pub fn generate_ed25519(comment: &str) -> Result<KeyPair> {
    let mut seed = Zeroizing::new([0u8; 32]);
    crypto::fill_random(&mut seed[..])?;
    let keypair = KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed));
    let failed = |e: ssh_key::Error| Error::Field(format!("couldn't make the SSH key: {e}"));
    let key = PrivateKey::new(keypair, comment.trim()).map_err(failed)?;
    let text = key.to_openssh(LineEnding::LF).map_err(failed)?;
    KeyPair::parse(&text, "")
}

/// Which hash an RSA signature uses (RFC 8332). SHA-1 (plain `ssh-rsa`)
/// isn't offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaHash {
    Sha256,
    Sha512,
}

/// A private key ready to sign with, for the SSH agent. Its key material is
/// wiped when it's dropped.
pub struct SigningKey(PrivateKey);

impl SigningKey {
    /// An unencrypted OpenSSH private key of one of [`AGENT_KEY_TYPES`].
    pub fn from_private(text: &str) -> Result<Self> {
        let text = normalize_private(text)?;
        let key = PrivateKey::from_openssh(text.as_bytes())
            .map_err(|_| Error::Field("HideOS can only sign with keys in OpenSSH format".into()))?;
        if key.is_encrypted() {
            return Err(passphrase_protected());
        }
        match key.algorithm() {
            Algorithm::Ed25519
            | Algorithm::Rsa { .. }
            | Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            } => Ok(Self(key)),
            other => Err(Error::Field(format!(
                "HideOS can't sign with {} keys",
                other.as_str()
            ))),
        }
    }

    /// The public key in the SSH wire format, as the agent lists it.
    pub fn public_blob(&self) -> Vec<u8> {
        self.0.public_key().to_bytes().unwrap_or_default()
    }

    /// Signs `data`: `string algorithm, string signature`, as an SSH signature
    /// is sent. An RSA key needs `rsa`; the other types ignore it.
    pub fn sign(&self, data: &[u8], rsa: Option<RsaHash>) -> Result<Vec<u8>> {
        let failed = || Error::Field("couldn't sign with this SSH key".into());
        let signature = match self.0.key_data() {
            KeypairData::Rsa(keypair) => {
                let hash = match rsa {
                    Some(RsaHash::Sha256) => HashAlg::Sha256,
                    Some(RsaHash::Sha512) => HashAlg::Sha512,
                    None => {
                        return Err(Error::Field(
                            "RSA signatures with SHA-1 (ssh-rsa) aren't supported".into(),
                        ));
                    }
                };
                (keypair, Some(hash)).try_sign(data)
            }
            other => other.try_sign(data),
        }
        .map_err(|_| failed())?;
        signature.encode_vec().map_err(|_| failed())
    }
}

/// A public key: `ssh-ed25519 AAAA… comment`.
#[derive(Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub key_type: String,
    pub blob: Vec<u8>,
    pub comment: String,
}

impl PublicKey {
    pub fn parse(line: &str) -> Result<Self> {
        let bad = || Error::Field("that isn't an SSH public key".into());
        let mut parts = line.split_whitespace();
        let (Some(key_type), Some(data)) = (parts.next(), parts.next()) else {
            return Err(bad());
        };
        let blob = STANDARD.decode(data).map_err(|_| bad())?;
        if Reader::new(&blob).string().ok() != Some(key_type.as_bytes()) {
            return Err(bad());
        }
        Ok(Self {
            key_type: key_type.to_owned(),
            blob,
            comment: parts.collect::<Vec<_>>().join(" "),
        })
    }

    pub fn line(&self) -> String {
        let mut line = format!("{} {}", self.key_type, STANDARD.encode(&self.blob));
        if !self.comment.is_empty() {
            line.push(' ');
            line.push_str(&self.comment);
        }
        line
    }

    /// As `ssh-keygen -l` prints it: `SHA256:` and unpadded base64.
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(&self.blob))
        )
    }
}

/// The comment of a public key line, if it has one.
pub fn comment(public_key: &str) -> Option<&str> {
    let mut rest = public_key.trim();
    for _ in 0..2 {
        rest = rest.split_once(char::is_whitespace)?.1.trim_start();
    }
    (!rest.is_empty()).then_some(rest)
}

fn normalize_private(text: &str) -> Result<Zeroizing<String>> {
    let text = Zeroizing::new(text.replace("\r\n", "\n"));
    let trimmed = text.trim();
    if !(trimmed.starts_with("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----")) {
        return Err(Error::Field(
            "that isn't an SSH private key (it starts with -----BEGIN … PRIVATE KEY-----)".into(),
        ));
    }
    if trimmed.contains("ENCRYPTED") {
        return Err(passphrase_protected());
    }
    let mut out = Zeroizing::new(String::with_capacity(trimmed.len() + 1));
    out.push_str(trimmed);
    out.push('\n');
    Ok(out)
}

fn passphrase_protected() -> Error {
    Error::Field(
        "this private key has a passphrase. Remove it with ssh-keygen -p first, or keep the key in a secure note".into(),
    )
}

/// The public key inside an OpenSSH private key, with the comment from its
/// private part. `None` for other formats (PKCS#1, PKCS#8), which don't
/// carry the public key in a form this can read without the crypto.
fn openssh_public(text: &str) -> Result<Option<PublicKey>> {
    let damaged = || Error::Field("this OpenSSH private key is damaged or incomplete".into());
    let Some(body) = text
        .split_once(OPENSSH_BEGIN)
        .and_then(|(_, rest)| rest.split_once(OPENSSH_END))
        .map(|(body, _)| body)
    else {
        return Ok(None);
    };
    let b64: Zeroizing<String> = Zeroizing::new(body.split_whitespace().collect());
    let bytes = Zeroizing::new(STANDARD.decode(b64.as_bytes()).map_err(|_| damaged())?);
    let rest = bytes.strip_prefix(MAGIC).ok_or_else(damaged)?;
    let mut r = Reader::new(rest);
    let cipher = r.string()?;
    let _kdf = r.string()?;
    let _kdf_options = r.string()?;
    if cipher != b"none" {
        return Err(passphrase_protected());
    }
    if r.u32()? < 1 {
        return Err(damaged());
    }
    let blob = r.string()?.to_vec();
    let key_type = std::str::from_utf8(Reader::new(&blob).string()?)
        .map_err(|_| damaged())?
        .to_owned();
    let private = r.string()?;
    let mut p = Reader::new(private);
    if p.u32()? != p.u32()? {
        return Err(damaged());
    }
    if p.string()? != key_type.as_bytes() {
        return Err(damaged());
    }
    // Skip to the comment; only the common key types are laid out here.
    let skip = match key_type.as_str() {
        "ssh-ed25519" => Some(2),
        "ssh-rsa" => Some(6),
        "ssh-dss" => Some(5),
        t if t.starts_with("ecdsa-sha2-") => Some(3),
        _ => None,
    };
    let comment = match skip {
        Some(n) => {
            for _ in 0..n {
                p.string()?;
            }
            String::from_utf8_lossy(p.string()?).into_owned()
        }
        None => String::new(),
    };
    Ok(Some(PublicKey {
        key_type,
        blob,
        comment,
    }))
}

/// Reads the SSH wire format: big-endian `u32`s and length-prefixed strings.
struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.data.len() < n {
            return Err(Error::Field("the SSH key is damaged or incomplete".into()));
        }
        let (head, rest) = self.data.split_at(n);
        self.data = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn string(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Throwaway keys made with `ssh-keygen -N "" -C …`; fingerprints from `ssh-keygen -l`.
    pub(crate) const ED25519_PRIVATE: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCp4OpnDUloQGdnw8vGYjiUSJlQ4zJvnFn4F4hhQYHyCwAAAJDy381W8t/N
VgAAAAtzc2gtZWQyNTUxOQAAACCp4OpnDUloQGdnw8vGYjiUSJlQ4zJvnFn4F4hhQYHyCw
AAAEA096lSL+GkdaMgElZb91DOJOwFQhiGmPdQPL6kZD4Yxqng6mcNSWhAZ2fDy8ZiOJRI
mVDjMm+cWfgXiGFBgfILAAAAC3Rlc3RAaGlkZW9zAQI=
-----END OPENSSH PRIVATE KEY-----
";
    pub(crate) const ED25519_PUBLIC: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKng6mcNSWhAZ2fDy8ZiOJRImVDjMm+cWfgXiGFBgfIL test@hideos";
    const ED25519_FINGERPRINT: &str = "SHA256:f521lPTPJ0by4Sa5DKXeYsgMcl3C9NIV01cn4V4QOBE";
    const OTHER_PUBLIC: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHyPeMJ5lqBPkwAvkkqC80+nzLfaSEftRENrfJSGaJVu other";
    const RSA_PRIVATE: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAIEAtCD/RU4ajYe3ljKfUSqMf9xOhZEN/cWPnQTctoUzXt3M+ubjPuZ+
8Yxwp09/OEVtu8b4a2lVDLURa8mkZDeEMRSKWKz3nKFeKm4J3NrUeaJPV7/EGXGq0+lwBp
ZdU7XHfu5Gqzcd7ohmzPeSnWKjZco3XAxLoLqWj0+wJGSaIb0AAAIIuqmR2rqpkdoAAAAH
c3NoLXJzYQAAAIEAtCD/RU4ajYe3ljKfUSqMf9xOhZEN/cWPnQTctoUzXt3M+ubjPuZ+8Y
xwp09/OEVtu8b4a2lVDLURa8mkZDeEMRSKWKz3nKFeKm4J3NrUeaJPV7/EGXGq0+lwBpZd
U7XHfu5Gqzcd7ohmzPeSnWKjZco3XAxLoLqWj0+wJGSaIb0AAAADAQABAAAAgQCUqUcEo9
k2RXQ2+cCS9FLQk7oacgTiFFLafFDMMlKbUOMDj9qs5v6NzCKNcwbEIkjWWPhdbalLu4SN
OPX73/WwSY/vymY7EIGNlXE2dM7Vy3st1m3NItNPUZfoXwK668To25fynaGlf30Z40Zwwf
7G+YTdaEkRnyivQYSR2lsX4QAAAEEAjXkxCTt1mkq4HWLlc0bGPT7YKb33LV5t2/qiPcBx
ZBljVH/VRXyvf9vwnsHdJiP3eaMqirurl5ER9q6uByzw9AAAAEEA2WEweOgvJUrHNthZH4
2Xg7zVaHCJSTXSjQXL9JPRWdj1BEW5r5kTB3PGlPmrV6FCv6q2pkcy4uwTqrQEMKyFWwAA
AEEA1CGT6n/bygQs2OrNukRymSwK1YK5ncvRXSNWgVKk763E3cUM/g06w8RyCAZQ7b3TQo
hL+gknL82NgYad/izoxwAAAApyc2FAaGlkZW9zAQIDBAUGBw==
-----END OPENSSH PRIVATE KEY-----
";
    const RSA_PUBLIC: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC0IP9FThqNh7eWMp9RKox/3E6FkQ39xY+dBNy2hTNe3cz65uM+5n7xjHCnT384RW27xvhraVUMtRFryaRkN4QxFIpYrPecoV4qbgnc2tR5ok9Xv8QZcarT6XAGll1Ttcd+7karNx3uiGbM95KdYqNlyjdcDEugupaPT7AkZJohvQ== rsa@hideos";

    #[test]
    fn derives_the_public_key_from_an_openssh_private_key() {
        let pair = KeyPair::parse(&ED25519_PRIVATE.replace('\n', "\r\n"), "").unwrap();
        assert_eq!(pair.public_key, ED25519_PUBLIC);
        assert_eq!(pair.key_type, "ssh-ed25519");
        assert_eq!(pair.fingerprint, ED25519_FINGERPRINT);
        assert_eq!(pair.private_key.expose(), ED25519_PRIVATE, "\\n line ends");
        assert_eq!(comment(&pair.public_key), Some("test@hideos"));

        let rsa = KeyPair::parse(RSA_PRIVATE.trim_end(), "").unwrap();
        assert_eq!(rsa.public_key, RSA_PUBLIC);
        assert_eq!(rsa.key_type, "ssh-rsa");
        assert_eq!(
            rsa.fingerprint,
            "SHA256:MvYgk5hNrJCRJWis3PgdCecOphQjlQgImcl3kSoZXyc"
        );
        assert_eq!(rsa.private_key.expose(), RSA_PRIVATE, "a final newline");
    }

    #[test]
    fn checks_that_the_halves_match() {
        let pair = KeyPair::parse(ED25519_PRIVATE, ED25519_PUBLIC).unwrap();
        assert_eq!(pair.public_key, ED25519_PUBLIC);
        // A pasted line's own comment wins.
        let renamed = ED25519_PUBLIC.replace("test@hideos", "laptop key");
        let pair = KeyPair::parse(ED25519_PRIVATE, &renamed).unwrap();
        assert_eq!(pair.public_key, renamed);
        let err = KeyPair::parse(ED25519_PRIVATE, OTHER_PUBLIC).err().unwrap();
        assert!(err.to_string().contains("doesn't belong"), "{err}");
    }

    #[test]
    fn other_formats_need_the_public_key() {
        let pkcs1 =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        assert!(KeyPair::parse(pkcs1, "").is_err());
        let pair = KeyPair::parse(pkcs1, OTHER_PUBLIC).unwrap();
        assert_eq!(pair.public_key, OTHER_PUBLIC);
        assert!(pair.private_key.expose().ends_with("-----\n"));
    }

    // Throwaway keys from Windows' ssh-keygen, for signing.
    const SIGNING_KEYS: [(&str, &str); 3] = [
        (
            include_str!("../testdata/ssh/ed25519"),
            include_str!("../testdata/ssh/ed25519.pub"),
        ),
        (
            include_str!("../testdata/ssh/rsa"),
            include_str!("../testdata/ssh/rsa.pub"),
        ),
        (
            include_str!("../testdata/ssh/ecdsa"),
            include_str!("../testdata/ssh/ecdsa.pub"),
        ),
    ];

    /// Checks `signature` (as [`SigningKey::sign`] returns it) over `data`
    /// with the public key line, and returns its algorithm name.
    fn verify(public: &str, data: &[u8], signature: &[u8]) -> String {
        use signature::Verifier;
        use ssh_key::encoding::Decode;
        let public = ssh_key::PublicKey::from_openssh(public.trim()).unwrap();
        let signature = ssh_key::Signature::decode(&mut &signature[..]).unwrap();
        Verifier::verify(&public, data, &signature).unwrap();
        assert!(Verifier::verify(&public, b"other data", &signature).is_err());
        signature.algorithm().as_str().to_owned()
    }

    #[test]
    fn signs_with_each_key_type() {
        let data = b"session id and userauth request";
        for (private, public) in SIGNING_KEYS {
            let key = SigningKey::from_private(&private.replace("\r\n", "\n")).unwrap();
            assert_eq!(key.public_blob(), PublicKey::parse(public).unwrap().blob);
            let signature = key.sign(data, Some(RsaHash::Sha512)).unwrap();
            let alg = verify(public, data, &signature);
            let expected = match public.split(' ').next().unwrap() {
                "ssh-rsa" => "rsa-sha2-512",
                other => other,
            };
            assert_eq!(alg, expected);
        }
    }

    #[test]
    fn rsa_follows_the_requested_hash_and_refuses_sha1() {
        let (private, public) = SIGNING_KEYS[1];
        let key = SigningKey::from_private(private).unwrap();
        let sha256 = key.sign(b"x", Some(RsaHash::Sha256)).unwrap();
        assert_eq!(verify(public, b"x", &sha256), "rsa-sha2-256");
        let err = key.sign(b"x", None).err().unwrap();
        assert!(err.to_string().contains("SHA-1"), "{err}");
    }

    #[test]
    fn signing_needs_an_openssh_key() {
        let pkcs1 =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----";
        assert!(SigningKey::from_private(pkcs1).is_err());
        assert!(SigningKey::from_private("not a key").is_err());
        assert!(SigningKey::from_private(ED25519_PRIVATE).is_ok());
    }

    #[test]
    fn generates_ed25519_keys() {
        let pair = generate_ed25519("  Laptop key ").unwrap();
        assert_eq!(pair.key_type, "ssh-ed25519");
        assert_eq!(comment(&pair.public_key), Some("Laptop key"));
        assert!(pair.fingerprint.starts_with("SHA256:"));
        let key = SigningKey::from_private(pair.private_key.expose()).unwrap();
        let signature = key.sign(b"hi", None).unwrap();
        assert_eq!(verify(&pair.public_key, b"hi", &signature), "ssh-ed25519");
        let other = generate_ed25519("").unwrap();
        assert_ne!(other.public_key, pair.public_key);
        assert_eq!(comment(&other.public_key), None);
    }

    #[test]
    fn rejects_what_it_cannot_store() {
        assert!(KeyPair::parse("not a key", ED25519_PUBLIC).is_err());
        let encrypted = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nabc\n-----END RSA PRIVATE KEY-----";
        let err = KeyPair::parse(encrypted, ED25519_PUBLIC).err().unwrap();
        assert!(err.to_string().contains("passphrase"), "{err}");
        let truncated = ED25519_PRIVATE.replace("mVDjMm+cWfgXiGFBgfILAAAAC3Rlc3RAaGlkZW9zAQI=", "");
        assert!(KeyPair::parse(&truncated, "").is_err());
        assert!(PublicKey::parse("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIEnWFb0AWlukG4vdKSY2").is_err());
        assert!(PublicKey::parse("ssh-ed25519 !!!").is_err());
        assert_eq!(comment("ssh-ed25519 AAAA"), None);
    }
}
