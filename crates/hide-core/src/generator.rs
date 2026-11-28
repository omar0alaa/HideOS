//! Password and passphrase generation. All randomness comes from the OS RNG with
//! rejection sampling, so every character/word is uniformly distributed.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    error::{Error, Result},
    secret::SecretString,
};

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.<>?/~";
const AMBIGUOUS: &str = "Il1O0o";

pub const MAX_PASSWORD_LEN: usize = 1024;
pub const MAX_PASSPHRASE_WORDS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            words: 6,
            separator: "-".into(),
            capitalize: false,
            include_number: false,
        }
    }
}

#[derive(Debug)]
pub struct Generated {
    pub value: SecretString,
    /// Strength of the generation process, not of this particular output.
    pub entropy_bits: f64,
}

/// Generates a password containing at least one character from every enabled class.
pub fn password(opts: &PasswordOptions) -> Result<Generated> {
    let classes: Vec<Vec<char>> = [
        (opts.lowercase, LOWER),
        (opts.uppercase, UPPER),
        (opts.digits, DIGITS),
        (opts.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, set)| {
        set.chars()
            .filter(|c| !opts.avoid_ambiguous || !AMBIGUOUS.contains(*c))
            .collect()
    })
    .collect();

    if classes.is_empty() {
        return Err(Error::Generator("enable at least one character set".into()));
    }
    if opts.length < classes.len() || opts.length > MAX_PASSWORD_LEN {
        return Err(Error::Generator(format!(
            "length must be between {} and {MAX_PASSWORD_LEN}",
            classes.len()
        )));
    }

    let pool: Vec<char> = classes.iter().flatten().copied().collect();
    let mut chars = Zeroizing::new(Vec::with_capacity(opts.length));
    for class in &classes {
        chars.push(class[random_below(class.len())?]);
    }
    while chars.len() < opts.length {
        chars.push(pool[random_below(pool.len())?]);
    }
    shuffle(&mut chars)?;

    Ok(Generated {
        value: SecretString::new(chars.iter().collect::<String>()),
        entropy_bits: opts.length as f64 * (pool.len() as f64).log2(),
    })
}

/// Generates a passphrase from the EFF large wordlist (7776 words, ~12.9 bits each).
pub fn passphrase(opts: &PassphraseOptions) -> Result<Generated> {
    if opts.words == 0 || opts.words > MAX_PASSPHRASE_WORDS {
        return Err(Error::Generator(format!(
            "word count must be between 1 and {MAX_PASSPHRASE_WORDS}"
        )));
    }
    let list = crate::words::list();
    let mut words: Zeroizing<Vec<String>> = Zeroizing::new(Vec::with_capacity(opts.words));
    for _ in 0..opts.words {
        let word = list[random_below(list.len())?];
        words.push(if opts.capitalize {
            capitalize(word)
        } else {
            word.to_owned()
        });
    }
    let mut entropy_bits = opts.words as f64 * (list.len() as f64).log2();
    if opts.include_number {
        let at = random_below(words.len())?;
        let digit = char::from(b'0' + random_below(10)? as u8);
        words[at].push(digit);
        entropy_bits += 10f64.log2() + (words.len() as f64).log2();
    }
    Ok(Generated {
        value: SecretString::new(words.join(&opts.separator)),
        entropy_bits,
    })
}

/// Uniform integer in `0..n` without modulo bias.
fn random_below(n: usize) -> Result<usize> {
    assert!(n > 0, "random_below(0)");
    let n = n as u64;
    let limit = u64::MAX - u64::MAX % n;
    loop {
        let v = getrandom::u64().map_err(|e| Error::Random(e.to_string()))?;
        if v < limit {
            return Ok((v % n) as usize);
        }
    }
}

fn shuffle<T>(items: &mut [T]) -> Result<()> {
    for i in (1..items.len()).rev() {
        items.swap(i, random_below(i + 1)?);
    }
    Ok(())
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_has_every_enabled_class() {
        for _ in 0..200 {
            let p = password(&PasswordOptions {
                length: 4,
                ..Default::default()
            })
            .unwrap();
            let s = p.value.expose();
            assert_eq!(s.chars().count(), 4);
            assert!(s.chars().any(|c| c.is_ascii_lowercase()));
            assert!(s.chars().any(|c| c.is_ascii_uppercase()));
            assert!(s.chars().any(|c| c.is_ascii_digit()));
            assert!(s.chars().any(|c| SYMBOLS.contains(c)));
        }
    }

    #[test]
    fn password_respects_options() {
        let opts = PasswordOptions {
            length: 64,
            symbols: false,
            uppercase: false,
            avoid_ambiguous: true,
            ..Default::default()
        };
        let p = password(&opts).unwrap();
        let s = p.value.expose();
        assert!(
            s.chars()
                .all(|c| (c.is_ascii_lowercase() || c.is_ascii_digit()) && !AMBIGUOUS.contains(c))
        );
        // 24 lowercase + 8 digits after removing l, o, 0, 1.
        assert!((p.entropy_bits - 64.0 * 32f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn password_rejects_bad_options() {
        let none = PasswordOptions {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..Default::default()
        };
        assert!(password(&none).is_err());
        assert!(
            password(&PasswordOptions {
                length: 3,
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            password(&PasswordOptions {
                length: MAX_PASSWORD_LEN + 1,
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn passphrase_shape() {
        assert_eq!(crate::words::list().len(), crate::words::COUNT);
        let p = passphrase(&PassphraseOptions {
            words: 5,
            separator: " ".into(),
            capitalize: true,
            include_number: true,
        })
        .unwrap();
        let words: Vec<&str> = p.value.expose().split(' ').collect();
        assert_eq!(words.len(), 5);
        assert!(
            words
                .iter()
                .all(|w| w.chars().next().unwrap().is_uppercase())
        );
        assert_eq!(
            words
                .iter()
                .filter(|w| w.ends_with(|c: char| c.is_ascii_digit()))
                .count(),
            1
        );
        assert!(p.entropy_bits > 5.0 * 12.9);
        assert!(
            passphrase(&PassphraseOptions {
                words: 0,
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn random_below_covers_range() {
        let mut seen = [false; 7];
        for _ in 0..1000 {
            seen[random_below(7).unwrap()] = true;
        }
        assert!(seen.iter().all(|s| *s));
    }
}
