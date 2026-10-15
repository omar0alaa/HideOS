use std::path::PathBuf;

/// Overrides the vault location for both the CLI and the desktop app.
pub const VAULT_ENV: &str = "HIDE_VAULT";

/// `$HIDE_VAULT`, else `%APPDATA%\HideOS\vault.hide` (the platform data dir elsewhere).
pub fn default_vault_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(VAULT_ENV).filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(path));
    }
    dirs::data_dir().map(|dir| dir.join("HideOS").join("vault.hide"))
}
