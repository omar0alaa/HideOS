//! Registers `hideos-native-host.exe` with the browsers: two host manifests in
//! `%LOCALAPPDATA%\HideOS\native-messaging\`, and a per-user (HKCU) registry
//! key per browser whose default value is the manifest's path. No admin
//! rights needed, and safe to repeat.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use hide_agent::browser::{
    CHROME_EXTENSION_ID, FIREFOX_EXTENSION_ID, NATIVE_HOST_EXE, NATIVE_HOST_NAME,
};
use serde::Serialize;
use serde_json::json;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Style {
    Chrome,
    Firefox,
}

struct Target {
    id: &'static str,
    name: &'static str,
    /// Under HKCU; the host name is appended.
    key: &'static str,
    style: Style,
}

const TARGETS: [Target; 4] = [
    Target {
        id: "chrome",
        // Opera documents the Chrome key for its native hosts.
        name: "Chrome and Opera",
        key: r"Software\Google\Chrome\NativeMessagingHosts",
        style: Style::Chrome,
    },
    Target {
        id: "edge",
        name: "Microsoft Edge",
        key: r"Software\Microsoft\Edge\NativeMessagingHosts",
        style: Style::Chrome,
    },
    Target {
        id: "chromium",
        name: "Chromium",
        key: r"Software\Chromium\NativeMessagingHosts",
        style: Style::Chrome,
    },
    Target {
        id: "firefox",
        name: "Firefox",
        key: r"Software\Mozilla\NativeMessagingHosts",
        style: Style::Firefox,
    },
];

/// Where the native host should be: next to the running app.
pub(crate) fn host_path() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| io::Error::other("the app has no folder"))?;
    Ok(dir.join(NATIVE_HOST_EXE))
}

/// `%LOCALAPPDATA%\HideOS\native-messaging`.
pub(crate) fn manifest_dir() -> io::Result<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(|d| PathBuf::from(d).join("HideOS").join("native-messaging"))
        .ok_or_else(|| io::Error::other("LOCALAPPDATA isn't set"))
}

fn manifest_path(dir: &Path, style: Style) -> PathBuf {
    dir.join(match style {
        Style::Chrome => format!("{NATIVE_HOST_NAME}.json"),
        Style::Firefox => format!("{NATIVE_HOST_NAME}.firefox.json"),
    })
}

fn manifest(style: Style, host: &Path) -> serde_json::Value {
    let mut m = json!({
        "name": NATIVE_HOST_NAME,
        "description": "HideOS: fills and saves logins from your HideOS vault",
        "path": host.display().to_string(),
        "type": "stdio",
    });
    match style {
        Style::Chrome => {
            m["allowed_origins"] = json!([format!("chrome-extension://{CHROME_EXTENSION_ID}/")]);
        }
        Style::Firefox => m["allowed_extensions"] = json!([FIREFOX_EXTENSION_ID]),
    }
    m
}

fn key_path(target: &Target) -> String {
    format!(r"{}\{NATIVE_HOST_NAME}", target.key)
}

/// Writes both manifests (only when they differ) and points every browser's
/// registry key at them.
pub(crate) fn register(dir: &Path, host: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    for style in [Style::Chrome, Style::Firefox] {
        let path = manifest_path(dir, style);
        let bytes = serde_json::to_vec_pretty(&manifest(style, host))?;
        if fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
            super::pairings::write_atomic(&path, &bytes)?;
        }
    }
    let mut failures = Vec::new();
    for target in &TARGETS {
        let manifest = manifest_path(dir, target.style);
        if let Err(e) = registry::set_default(&key_path(target), &manifest.display().to_string()) {
            failures.push(format!("{}: {e}", target.name));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "couldn't write the registry for {}",
            failures.join("; ")
        )))
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BrowserRegistration {
    pub(crate) id: &'static str,
    pub(crate) name: &'static str,
    pub(crate) registry_key: String,
    pub(crate) manifest_path: String,
    /// The key points at the manifest, and the manifest at this app's host.
    pub(crate) registered: bool,
}

pub(crate) fn status(dir: &Path, host: &Path) -> Vec<BrowserRegistration> {
    TARGETS
        .iter()
        .map(|target| {
            let manifest = manifest_path(dir, target.style);
            let key = key_path(target);
            let points_here = registry::get_default(&key)
                .is_some_and(|v| same_path(Path::new(v.trim()), &manifest));
            let manifest_ok = fs::read(&manifest)
                .ok()
                .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|m| m["path"].as_str().map(|p| same_path(Path::new(p), host)))
                .unwrap_or(false);
            BrowserRegistration {
                id: target.id,
                name: target.name,
                registry_key: format!(r"HKEY_CURRENT_USER\{key}"),
                manifest_path: manifest.display().to_string(),
                registered: points_here && manifest_ok,
            }
        })
        .collect()
}

/// Windows paths compare case-insensitively.
pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    if let (Ok(a), Ok(b)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        return a.as_os_str().eq_ignore_ascii_case(b.as_os_str());
    }
    a.as_os_str().eq_ignore_ascii_case(b.as_os_str())
}

#[cfg(windows)]
mod registry {
    use std::io;

    use winreg::{RegKey, enums::HKEY_CURRENT_USER};

    pub(super) fn set_default(key: &str, value: &str) -> io::Result<()> {
        let (k, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(key)?;
        k.set_value("", &value)
    }

    pub(super) fn get_default(key: &str) -> Option<String> {
        RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(key)
            .ok()?
            .get_value::<String, _>("")
            .ok()
    }
}

#[cfg(not(windows))]
mod registry {
    use std::io;

    pub(super) fn set_default(_key: &str, _value: &str) -> io::Result<()> {
        Err(io::Error::other("native host registration is Windows-only"))
    }

    pub(super) fn get_default(_key: &str) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_match_the_doc() {
        let host = Path::new(r"C:\Apps\HideOS\hideos-native-host.exe");
        let chrome = manifest(Style::Chrome, host);
        assert_eq!(chrome["name"], "com.hideos.native");
        assert_eq!(chrome["type"], "stdio");
        assert_eq!(chrome["path"], r"C:\Apps\HideOS\hideos-native-host.exe");
        assert_eq!(
            chrome["allowed_origins"],
            json!(["chrome-extension://meiillcoaphofhdnfondgggbngckghog/"])
        );
        assert!(chrome.get("allowed_extensions").is_none());
        let firefox = manifest(Style::Firefox, host);
        assert_eq!(
            firefox["allowed_extensions"],
            json!(["hideos@omar0alaa.github.io"])
        );
        assert!(firefox.get("allowed_origins").is_none());
    }

    #[test]
    fn registry_keys_match_the_doc() {
        let keys: Vec<String> = TARGETS.iter().map(key_path).collect();
        assert_eq!(
            keys,
            [
                r"Software\Google\Chrome\NativeMessagingHosts\com.hideos.native",
                r"Software\Microsoft\Edge\NativeMessagingHosts\com.hideos.native",
                r"Software\Chromium\NativeMessagingHosts\com.hideos.native",
                r"Software\Mozilla\NativeMessagingHosts\com.hideos.native",
            ]
        );
    }

    #[test]
    fn manifests_are_written_and_status_reads_them() {
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().join(NATIVE_HOST_EXE);
        // Only the files: the registry here belongs to whoever runs the tests.
        fs::create_dir_all(dir.path()).unwrap();
        for style in [Style::Chrome, Style::Firefox] {
            let bytes = serde_json::to_vec_pretty(&manifest(style, &host)).unwrap();
            super::super::pairings::write_atomic(&manifest_path(dir.path(), style), &bytes)
                .unwrap();
        }
        let list = status(dir.path(), &host);
        assert_eq!(list.len(), 4);
        assert!(list.iter().all(|b| b.manifest_path.ends_with(".json")));
        assert!(
            list[0]
                .registry_key
                .starts_with(r"HKEY_CURRENT_USER\Software\Google\Chrome")
        );
    }

    #[test]
    fn paths_compare_without_case() {
        assert!(same_path(
            Path::new(r"C:\No\Such\A.exe"),
            Path::new(r"c:\no\such\a.EXE")
        ));
        assert!(!same_path(
            Path::new(r"C:\No\Such\A.exe"),
            Path::new(r"C:\No\Such\B.exe")
        ));
    }

    /// Exercises the real registry calls on a throwaway HKCU key, never on a
    /// browser's key.
    #[cfg(windows)]
    #[test]
    fn registry_default_value_round_trips() {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        let parent = format!(r"Software\HideOS-tests-{}", std::process::id());
        let key = format!(r"{parent}\NativeMessagingHosts\{NATIVE_HOST_NAME}");
        assert_eq!(registry::get_default(&key), None);
        registry::set_default(&key, r"C:\x\com.hideos.native.json").unwrap();
        // Rewriting is harmless.
        registry::set_default(&key, r"C:\x\com.hideos.native.json").unwrap();
        let got = registry::get_default(&key);
        let _ = RegKey::predef(HKEY_CURRENT_USER).delete_subkey_all(&parent);
        assert_eq!(got.as_deref(), Some(r"C:\x\com.hideos.native.json"));
        assert_eq!(registry::get_default(&key), None);
    }
}
