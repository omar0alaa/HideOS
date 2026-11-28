use std::{fmt, io};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// A string holding secret material.
///
/// The buffer is wiped on drop and `Debug` never prints the value, so secrets
/// don't end up in logs or panic messages. Read it with [`SecretString::expose`].
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub const fn empty() -> Self {
        Self(String::new())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// `value` as JSON in a buffer that is wiped on drop and whenever it grows.
/// `serde_json::to_vec` builds in a plain `Vec`, which leaves a copy of
/// everything written so far in freed memory each time it reallocates.
pub(crate) fn to_json<T: Serialize>(value: &T) -> serde_json::Result<Zeroizing<Vec<u8>>> {
    let mut out = WipingBuf(Vec::with_capacity(4096));
    serde_json::to_writer(&mut out, value)?;
    Ok(Zeroizing::new(std::mem::take(&mut out.0)))
}

struct WipingBuf(Vec<u8>);

impl io::Write for WipingBuf {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.0.capacity() - self.0.len() < data.len() {
            let wanted = (self.0.len() + data.len()).max(self.0.capacity() * 2);
            let mut bigger = Vec::with_capacity(wanted);
            bigger.extend_from_slice(&self.0);
            self.0.zeroize();
            self.0 = bigger;
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for WipingBuf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_json_matches_serde_across_many_regrowths() {
        let value: Vec<String> = (0..2000).map(|i| format!("secret number {i}")).collect();
        let json = to_json(&value).unwrap();
        assert!(json.len() > 4096 * 8, "grew several times");
        assert_eq!(*json, serde_json::to_vec(&value).unwrap());
    }
}
