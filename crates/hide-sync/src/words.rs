//! The EFF short word list #1 (1296 words, four dice), from
//! <https://www.eff.org/files/2016/09/08/eff_short_wordlist_1.txt>, embedded
//! unchanged. © Electronic Frontier Foundation, licensed under CC BY 3.0 US
//! (<https://creativecommons.org/licenses/by/3.0/us/>). Its words are short,
//! distinct and easy to read aloud, which is what a fingerprint needs.

use std::sync::OnceLock;

const RAW: &str = include_str!("eff_short_wordlist_1.txt");
pub(crate) const COUNT: usize = 1296;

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
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn the_list_is_complete_and_unique() {
        let words = list();
        assert_eq!(words.len(), COUNT);
        assert_eq!(words.iter().collect::<HashSet<_>>().len(), COUNT);
        assert_eq!((words[0], words[COUNT - 1]), ("acid", "zoom"));
        assert!(
            words
                .iter()
                .all(|w| w.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
        );
    }
}
