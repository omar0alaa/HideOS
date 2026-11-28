//! Payment card numbers and expiry dates: the checks and clean-ups behind
//! [`crate::EntryKind::card`].

use chrono::{DateTime, NaiveDate, Utc};

use crate::error::{Error, Result};

/// The number with spaces and dashes removed. Card numbers are 12 to 19 digits.
pub fn normalize_number(number: &str) -> Result<String> {
    let digits: String = number
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if digits.is_empty() {
        return Err(Error::Field("enter the card number".into()));
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) || !(12..=19).contains(&digits.len()) {
        return Err(Error::Field("a card number has 12 to 19 digits".into()));
    }
    Ok(digits)
}

/// The Luhn checksum every real card number passes. A miss is usually a typo.
pub fn luhn_valid(digits: &str) -> bool {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let sum: u32 = digits
        .bytes()
        .rev()
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0');
            match (i % 2 == 1, d * 2) {
                (false, _) => d,
                (true, doubled) if doubled > 9 => doubled - 9,
                (true, doubled) => doubled,
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// The card network, from the number's first digits; empty if unknown.
pub fn brand(digits: &str) -> &'static str {
    let prefix = |n: usize| digits.get(..n).and_then(|p| p.parse::<u32>().ok());
    let in_range = |n: usize, lo: u32, hi: u32| prefix(n).is_some_and(|p| (lo..=hi).contains(&p));
    if in_range(2, 34, 34) || in_range(2, 37, 37) {
        "amex"
    } else if in_range(4, 2200, 2204) {
        "mir"
    } else if in_range(2, 51, 55) || in_range(4, 2221, 2720) {
        "mastercard"
    } else if in_range(1, 4, 4) {
        "visa"
    } else if in_range(4, 6011, 6011) || in_range(3, 644, 649) || in_range(2, 65, 65) {
        "discover"
    } else if in_range(4, 3528, 3589) {
        "jcb"
    } else if in_range(3, 300, 305) || in_range(2, 36, 36) || in_range(2, 38, 39) {
        "diners"
    } else if in_range(2, 62, 62) {
        "unionpay"
    } else if in_range(2, 50, 50)
        || in_range(2, 56, 58)
        || in_range(2, 63, 63)
        || in_range(2, 67, 67)
    {
        "maestro"
    } else {
        ""
    }
}

/// `MM/YY` from `MM/YY`, `MM/YYYY`, `MM-YY`, `MMYY` or `M/YY`; empty stays empty.
pub fn normalize_expiry(expiry: &str) -> Result<String> {
    let expiry = expiry.trim();
    if expiry.is_empty() {
        return Ok(String::new());
    }
    parse_expiry(expiry)
        .map(|(month, year)| format!("{month:02}/{:02}", year % 100))
        .ok_or_else(|| Error::Field("enter the expiry as MM/YY".into()))
}

/// Month and four-digit year.
fn parse_expiry(expiry: &str) -> Option<(u32, i32)> {
    let compact: String = expiry.chars().filter(|c| !c.is_whitespace()).collect();
    let (month, year) = match compact.split_once(['/', '-', '.']) {
        Some(parts) => parts,
        None if compact.len() == 4 => compact.split_at(2),
        None => return None,
    };
    if month.is_empty() || month.len() > 2 || !matches!(year.len(), 2 | 4) {
        return None;
    }
    if !month
        .bytes()
        .chain(year.bytes())
        .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let month: u32 = month.parse().ok()?;
    let year: i32 = year.parse().ok()?;
    let year = if year < 100 { 2000 + year } else { year };
    (1..=12).contains(&month).then_some((month, year))
}

/// The first moment after the card's last valid day: cards work through the
/// end of their expiry month. `None` for an empty or unreadable expiry.
pub fn expiry_end(expiry: &str) -> Option<DateTime<Utc>> {
    let (month, year) = parse_expiry(expiry.trim())?;
    let (year, month) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, month + 1)
    };
    Some(
        NaiveDate::from_ymd_opt(year, month, 1)?
            .and_hms_opt(0, 0, 0)?
            .and_utc(),
    )
}

/// A security code is 3 or 4 digits; empty is fine.
pub fn check_cvv(cvv: &str) -> Result<&str> {
    let cvv = cvv.trim();
    if cvv.is_empty() || (matches!(cvv.len(), 3 | 4) && cvv.bytes().all(|b| b.is_ascii_digit())) {
        Ok(cvv)
    } else {
        Err(Error::Field("a security code has 3 or 4 digits".into()))
    }
}

/// A card PIN is 4 to 12 digits; empty is fine.
pub fn check_pin(pin: &str) -> Result<&str> {
    let pin = pin.trim();
    if pin.is_empty() || ((4..=12).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit()))
    {
        Ok(pin)
    } else {
        Err(Error::Field("a card PIN has 4 to 12 digits".into()))
    }
}

/// The last four digits, for showing a card as `•••• 4242`.
pub fn last_four(digits: &str) -> &str {
    digits.get(digits.len().saturating_sub(4)..).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_cleaned_and_checked() {
        assert_eq!(
            normalize_number(" 4242 4242-4242 4242 ").unwrap(),
            "4242424242424242"
        );
        assert!(normalize_number("").is_err());
        assert!(normalize_number("4242 42").is_err(), "too short");
        assert!(normalize_number(&"4".repeat(20)).is_err(), "too long");
        assert!(normalize_number("4242 4242 4242 424x").is_err());
    }

    #[test]
    fn luhn() {
        assert!(luhn_valid("4242424242424242"));
        assert!(luhn_valid("378282246310005"));
        assert!(luhn_valid("5555555555554444"));
        assert!(!luhn_valid("4242424242424241"));
        assert!(!luhn_valid(""));
    }

    #[test]
    fn brands() {
        for (number, expected) in [
            ("4242424242424242", "visa"),
            ("5555555555554444", "mastercard"),
            ("2223003122003222", "mastercard"),
            ("378282246310005", "amex"),
            ("6011111111111117", "discover"),
            ("3566002020360505", "jcb"),
            ("30569309025904", "diners"),
            ("6200000000000005", "unionpay"),
            ("2200000000000004", "mir"),
            ("9999999999999995", ""),
        ] {
            assert_eq!(brand(number), expected, "{number}");
        }
    }

    #[test]
    fn expiry_shapes() {
        for (input, expected) in [
            ("08/27", "08/27"),
            ("8/27", "08/27"),
            ("08/2027", "08/27"),
            ("08-27", "08/27"),
            ("0827", "08/27"),
            (" 12 / 30 ", "12/30"),
            ("", ""),
        ] {
            assert_eq!(normalize_expiry(input).unwrap(), expected, "{input:?}");
        }
        for bad in ["13/27", "00/27", "8/2", "082027", "aa/bb", "08/27/1"] {
            assert!(normalize_expiry(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_card_is_valid_through_its_expiry_month() {
        let end = expiry_end("02/28").unwrap();
        assert_eq!(end.to_rfc3339(), "2028-03-01T00:00:00+00:00");
        assert_eq!(
            expiry_end("12/29").unwrap().to_rfc3339(),
            "2030-01-01T00:00:00+00:00"
        );
        assert_eq!(expiry_end(""), None);
    }

    #[test]
    fn cvv_pin_and_last_four() {
        assert!(check_cvv("123").is_ok() && check_cvv("1234").is_ok() && check_cvv("").is_ok());
        assert!(check_cvv("12").is_err() && check_cvv("12a").is_err());
        assert!(check_pin("1234").is_ok() && check_pin("").is_ok());
        assert!(check_pin("12").is_err() && check_pin("12ab").is_err());
        assert_eq!(last_four("4242424242424242"), "4242");
        assert_eq!(last_four("42"), "42");
    }
}
