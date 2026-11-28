//! The EFF large word list (7776 words, five dice), from
//! <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>, embedded
//! unchanged. © Electronic Frontier Foundation, licensed under CC BY 3.0 US
//! (<https://creativecommons.org/licenses/by/3.0/us/>). Made for passphrases:
//! common words that are easy to type and tell apart.

use std::sync::OnceLock;

const RAW: &str = include_str!("eff_large_wordlist.txt");
#[cfg(test)]
pub(crate) const COUNT: usize = 7776;

pub(crate) fn list() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        RAW.lines()
            .filter_map(|line| line.split('\t').nth(1))
            .map(str::trim)
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_is_whole() {
        let words = list();
        assert_eq!(words.len(), COUNT);
        assert_eq!((words[0], words[COUNT - 1]), ("abacus", "zoom"));
        let unique: std::collections::HashSet<_> = words.iter().collect();
        assert_eq!(unique.len(), COUNT);
        assert!(words.iter().all(|w| {
            (3..=9).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        }));
    }
}
