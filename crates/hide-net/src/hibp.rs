//! Have I Been Pwned "Pwned Passwords" with k-anonymity: we send the first 5
//! hex characters of the SHA-1 and compare the returned suffixes locally.

use std::collections::HashMap;

use sha1::{Digest, Sha1};

use crate::{NetError, agent, read_body};

const RANGE_API: &str = "https://api.pwnedpasswords.com/range/";

/// Uppercase hex SHA-1, as the API uses.
pub fn sha1_hex(password: &str) -> String {
    Sha1::digest(password.as_bytes())
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect()
}

/// How often `suffix` appears in a range response (padding lines count 0).
pub fn count_in_range(body: &str, suffix: &str) -> u64 {
    body.lines()
        .filter_map(|line| line.trim().split_once(':'))
        .find(|(s, _)| s.eq_ignore_ascii_case(suffix))
        .and_then(|(_, count)| count.trim().parse().ok())
        .unwrap_or(0)
}

fn fetch_range(prefix: &str) -> Result<String, NetError> {
    let mut response = agent()
        .get(format!("{RANGE_API}{prefix}"))
        // Padding hides how many results a prefix has from anyone watching.
        .header("Add-Padding", "true")
        .call()?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(NetError(format!("Have I Been Pwned answered {status}")));
    }
    read_body(&mut response)
}

/// Times each password appears in known breaches. Passwords sharing a hash
/// prefix share one request.
pub fn breach_counts<'a, I>(passwords: I) -> Result<Vec<u64>, NetError>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut ranges: HashMap<String, String> = HashMap::new();
    let mut counts = Vec::new();
    for password in passwords {
        let hash = sha1_hex(password);
        let (prefix, suffix) = hash.split_at(5);
        if !ranges.contains_key(prefix) {
            ranges.insert(prefix.to_owned(), fetch_range(prefix)?);
        }
        counts.push(count_in_range(&ranges[prefix], suffix));
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_like_the_api() {
        // The well-known SHA-1 of "password".
        assert_eq!(
            sha1_hex("password"),
            "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
        );
    }

    #[test]
    fn parses_range_bodies_including_padding() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:10\r\n\
                    1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n\
                    FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\r\n";
        assert_eq!(
            count_in_range(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            9_545_824
        );
        assert_eq!(
            count_in_range(body, "1e4c9b93f3f0682250b6cf8331b7ee68fd8"),
            9_545_824
        );
        assert_eq!(
            count_in_range(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            0
        );
        assert_eq!(count_in_range(body, "ABC"), 0);
    }

    /// Calls the real API. `cargo test -p hide-net -- --ignored`
    #[test]
    #[ignore]
    fn live_known_breached_password() {
        let counts = breach_counts(["password", "kJ8#vQ2!xR9@mW4$zT7&pL1"]).unwrap();
        assert!(counts[0] > 1_000_000, "{counts:?}");
        assert_eq!(counts[1], 0);
    }
}
