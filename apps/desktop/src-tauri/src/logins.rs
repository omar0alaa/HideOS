//! Small rules shared by the browser extension (`browser/ops.rs`) and Android
//! autofill (`autofill.rs`) when they compare or save logins.

use hide_core::{SecretString, Vault};
use subtle::ConstantTimeEq;

pub(crate) const MAX_TITLE_LEN: usize = 120;
pub(crate) const MAX_USERNAME_LEN: usize = 512;
pub(crate) const MAX_PASSWORD_LEN: usize = 4096;

/// Compares passwords in constant time (for equal lengths).
pub(crate) fn same_secret(a: &SecretString, b: &SecretString) -> bool {
    a.len() == b.len() && bool::from(a.expose().as_bytes().ct_eq(b.expose().as_bytes()))
}

pub(crate) fn same_username(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

/// A title nobody else uses: `github.com`, then `github.com (omar)`, then
/// `github.com 2`, …
pub(crate) fn free_title(vault: &Vault, base: &str, user: &str) -> String {
    let base: String = base.chars().take(MAX_TITLE_LEN).collect();
    let base = base.trim();
    let taken = |t: &str| vault.find_by_title(t).is_some();
    if !taken(base) {
        return base.to_owned();
    }
    let user = user.trim();
    if !user.is_empty() {
        let with_user = format!("{base} ({user})");
        if !taken(&with_user) {
            return with_user;
        }
    }
    (2..)
        .map(|n| format!("{base} {n}"))
        .find(|t| !taken(t))
        .expect("some number is free")
}
