//! Time-based one-time passwords (RFC 6238) and `otpauth://` URIs, the format
//! inside 2FA QR codes.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::{
    entry::{TotpAlgorithm, TotpConfig},
    error::{Error, Result},
    secret::SecretString,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TotpCode {
    pub code: String,
    /// Seconds until the next code.
    pub remaining: u32,
    pub period: u32,
}

impl TotpConfig {
    /// Checks the secret decodes and the settings are usable.
    pub fn validate(&self) -> Result<()> {
        if !(6..=8).contains(&self.digits) {
            return Err(invalid("codes must have 6 to 8 digits"));
        }
        if !(1..=3600).contains(&self.period) {
            return Err(invalid("the period must be 1 to 3600 seconds"));
        }
        match base32_decode(self.secret.expose()) {
            Some(key) if !key.is_empty() => Ok(()),
            _ => Err(invalid("the 2FA secret isn't valid base32")),
        }
    }

    pub fn code_at(&self, unix_secs: u64) -> Result<String> {
        self.validate()?;
        let key = Zeroizing::new(base32_decode(self.secret.expose()).expect("validated"));
        let counter = (unix_secs / u64::from(self.period)).to_be_bytes();
        let hash = Zeroizing::new(hmac(self.algorithm, &key, &counter));
        let offset = (hash[hash.len() - 1] & 0x0f) as usize;
        let binary =
            u32::from_be_bytes(hash[offset..offset + 4].try_into().expect("4 bytes")) & 0x7fff_ffff;
        let code = binary % 10u32.pow(u32::from(self.digits));
        Ok(format!("{code:0width$}", width = usize::from(self.digits)))
    }

    pub fn now(&self) -> Result<TotpCode> {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Ok(TotpCode {
            code: self.code_at(secs)?,
            remaining: self.period - (secs % u64::from(self.period)) as u32,
            period: self.period,
        })
    }

    /// Parses `otpauth://totp/Issuer:account?secret=…&issuer=…&digits=6&period=30`.
    pub fn parse_uri(uri: &str) -> Result<Self> {
        let rest = uri
            .trim()
            .strip_prefix("otpauth://")
            .ok_or_else(|| invalid("not an otpauth:// URI"))?;
        let (kind, rest) = rest
            .split_once('/')
            .ok_or_else(|| invalid("malformed otpauth URI"))?;
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(invalid("only time-based (TOTP) codes are supported"));
        }
        let (label, query) = rest.split_once('?').unwrap_or((rest, ""));
        let label = percent_decode(label);
        let (label_issuer, account) = match label.split_once(':') {
            Some((issuer, account)) => (Some(issuer.trim().to_owned()), account.trim().to_owned()),
            None => (None, label.trim().to_owned()),
        };

        let mut config = TotpConfig::new(label_issuer.unwrap_or_default(), account, "");
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = percent_decode(value);
            match key.to_ascii_lowercase().as_str() {
                "secret" => config.secret = SecretString::new(value),
                "issuer" if !value.is_empty() => config.issuer = value,
                "digits" => {
                    config.digits = value.parse().map_err(|_| invalid("bad digits"))?;
                }
                "period" => {
                    config.period = value.parse().map_err(|_| invalid("bad period"))?;
                }
                "algorithm" => {
                    config.algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => TotpAlgorithm::Sha1,
                        "SHA256" => TotpAlgorithm::Sha256,
                        "SHA512" => TotpAlgorithm::Sha512,
                        other => return Err(invalid(&format!("unsupported algorithm {other}"))),
                    };
                }
                _ => {}
            }
        }
        if config.secret.is_empty() {
            return Err(invalid("the URI has no secret"));
        }
        config.secret = SecretString::new(normalize_secret(config.secret.expose()));
        config.validate()?;
        Ok(config)
    }

    /// Accepts either a base32 secret or an `otpauth://` URI.
    pub fn from_input(input: &str, issuer: &str, account: &str) -> Result<Self> {
        if input.trim_start().starts_with("otpauth://") {
            let mut config = Self::parse_uri(input)?;
            if config.issuer.is_empty() {
                config.issuer = issuer.to_owned();
            }
            if config.account.is_empty() {
                config.account = account.to_owned();
            }
            return Ok(config);
        }
        let config = TotpConfig::new(issuer, account, normalize_secret(input));
        config.validate()?;
        Ok(config)
    }
}

fn invalid(message: &str) -> Error {
    Error::Totp(message.to_owned())
}

/// Uppercase, without spaces, dashes or padding, as authenticator apps show it.
fn normalize_secret(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// RFC 4648 base32, ignoring case, spaces, dashes and padding.
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u64, 0u32);
    for c in normalize_secret(input).bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        buffer = (buffer << 5) | u64::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

fn hmac(algorithm: TotpAlgorithm, key: &[u8], message: &[u8]) -> Vec<u8> {
    fn run<M: Mac + KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(message);
        mac.finalize().into_bytes().to_vec()
    }
    match algorithm {
        TotpAlgorithm::Sha1 => run::<Hmac<sha1::Sha1>>(key, message),
        TotpAlgorithm::Sha256 => run::<Hmac<sha2::Sha256>>(key, message),
        TotpAlgorithm::Sha512 => run::<Hmac<sha2::Sha512>>(key, message),
    }
}

fn percent_decode(s: &str) -> String {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (
            bytes[i],
            bytes.get(i + 1).copied().and_then(hex),
            bytes.get(i + 2).copied().and_then(hex),
        ) {
            (b'%', Some(hi), Some(lo)) => {
                out.push(hi << 4 | lo);
                i += 3;
                continue;
            }
            (b'+', _, _) => out.push(b' '),
            (b, _, _) => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B. The seeds are ASCII "12345678901234567890" repeated
    /// to each hash's length.
    #[test]
    fn rfc6238_vectors() {
        let seed = |len: usize| -> String {
            let ascii: Vec<u8> = b"1234567890".iter().cycle().take(len).copied().collect();
            base32_encode(&ascii)
        };
        let cases = [
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for (time, sha1, sha256, sha512) in cases {
            for (alg, len, want) in [
                (TotpAlgorithm::Sha1, 20, sha1),
                (TotpAlgorithm::Sha256, 32, sha256),
                (TotpAlgorithm::Sha512, 64, sha512),
            ] {
                let mut c = TotpConfig::new("x", "y", seed(len));
                c.digits = 8;
                c.algorithm = alg;
                assert_eq!(c.code_at(time).unwrap(), want, "{alg:?} at {time}");
            }
        }
    }

    fn base32_encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
        for &b in bytes {
            buffer = (buffer << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    #[test]
    fn base32_is_lenient_about_formatting() {
        assert_eq!(
            base32_decode("jbsw y3dp-ehpk3pxp====").unwrap(),
            b"Hello!\xde\xad\xbe\xef"
        );
        assert!(base32_decode("not base32!").is_none());
    }

    #[test]
    fn parses_otpauth_uris() {
        let c = TotpConfig::parse_uri(
            "otpauth://totp/ACME%20Co:john.doe%40email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&algorithm=SHA256&digits=7&period=60",
        )
        .unwrap();
        assert_eq!(c.issuer, "ACME Co");
        assert_eq!(c.account, "john.doe@email.com");
        assert_eq!(c.digits, 7);
        assert_eq!(c.period, 60);
        assert_eq!(c.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(c.now().unwrap().code.len(), 7);

        let minimal =
            TotpConfig::parse_uri("otpauth://totp/alice?secret=jbswy3dpehpk3pxp").unwrap();
        assert_eq!(minimal.account, "alice");
        assert_eq!(minimal.secret.expose(), "JBSWY3DPEHPK3PXP");

        assert!(TotpConfig::parse_uri("otpauth://hotp/a?secret=JBSWY3DP&counter=1").is_err());
        assert!(TotpConfig::parse_uri("otpauth://totp/a?issuer=x").is_err());
        assert!(TotpConfig::parse_uri("otpauth://totp/a?secret=JBSWY3DP&digits=12").is_err());
        assert!(TotpConfig::parse_uri("https://example.com").is_err());
    }

    #[test]
    fn from_input_accepts_secrets_and_uris() {
        let c = TotpConfig::from_input(" jbsw y3dp ehpk 3pxp ", "AWS", "root").unwrap();
        assert_eq!(c.secret.expose(), "JBSWY3DPEHPK3PXP");
        assert_eq!((c.issuer.as_str(), c.account.as_str()), ("AWS", "root"));
        let u = TotpConfig::from_input("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", "Fallback", "")
            .unwrap();
        assert_eq!(u.issuer, "Fallback");
        assert!(TotpConfig::from_input("nope!", "a", "b").is_err());
    }

    #[test]
    fn remaining_counts_down_within_the_period() {
        let c = TotpConfig::new("x", "y", "JBSWY3DPEHPK3PXP");
        let now = c.now().unwrap();
        assert!((1..=30).contains(&now.remaining));
        assert_eq!(now.code.len(), 6);
    }
}
