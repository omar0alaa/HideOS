//! Which browser is behind a request. The pipe check (`is_native_host`) only
//! proves the client is our native host, and anyone can start that and feed
//! it requests. So the app also looks at the host's ancestors, as Windows
//! reports them: one of the nearest [`MAX_DEPTH`] must be the browser program
//! recorded when the browser was paired. Chrome-family browsers start hosts
//! through `cmd.exe`; Firefox starts them directly.
//!
//! The decision is [`check`], a pure function over the chain; [`chain_of`]
//! gathers the chain from Windows.

use serde::{Deserialize, Serialize};

/// How many ancestors of the host are looked at.
pub(crate) const MAX_DEPTH: usize = 3;
/// Programs that sit between a browser and the host, never the browser itself.
const LAUNCHERS: &[&str] = &["cmd.exe", "conhost.exe"];

/// A process in the chain: the host first, then its parent, and so on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Proc {
    /// Full path of its executable.
    pub(crate) exe: String,
    /// Creation time (Windows FILETIME ticks).
    pub(crate) started: u64,
}

/// A browser program, as recorded at pairing time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BrowserProgram {
    /// File name, e.g. `chrome.exe`.
    pub(crate) exe: String,
    /// Install folder, without a versioned sub-folder (Opera runs from
    /// `Opera\115.0.5322.68\opera.exe`, a folder that changes with updates).
    pub(crate) folder: String,
}

impl BrowserProgram {
    pub(crate) fn from_path(path: &str) -> Option<Self> {
        let path = path.strip_prefix(r"\\?\").unwrap_or(path);
        let mut parts: Vec<&str> = path.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
        let exe = parts.pop()?.to_owned();
        if parts.last().is_some_and(|p| is_version(p)) {
            parts.pop();
        }
        if parts.is_empty() {
            return None;
        }
        Some(Self {
            exe,
            folder: parts.join("\\"),
        })
    }

    /// The same program: same file name and install folder, ignoring case.
    fn same_as(&self, other: &Self) -> bool {
        self.exe.eq_ignore_ascii_case(&other.exe) && self.folder.eq_ignore_ascii_case(&other.folder)
    }

    /// `chrome.exe in C:\Program Files\Google\Chrome\Application`.
    pub(crate) fn describe(&self) -> String {
        format!("{} in {}", self.exe, self.folder)
    }
}

/// `115.0.5322.68`: digits and dots, starting with a digit.
fn is_version(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_digit())
        && name.contains('.')
        && name.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// The host's ancestors that can be trusted, nearest first: at most
/// [`MAX_DEPTH`], and only while each started before its child. A parent
/// that exited may have its PID reused by a newer process, which must not
/// count as the parent.
fn ancestors(chain: &[Proc]) -> impl Iterator<Item = &Proc> {
    chain
        .windows(2)
        .take(MAX_DEPTH)
        .take_while(|pair| pair[1].started <= pair[0].started)
        .map(|pair| &pair[1])
}

/// The browser that started the host: its nearest trusted ancestor that
/// isn't a launcher like `cmd.exe`. Recorded when pairing.
pub(crate) fn browser_of(chain: &[Proc]) -> Option<BrowserProgram> {
    ancestors(chain)
        .filter_map(|p| BrowserProgram::from_path(&p.exe))
        .find(|p| !LAUNCHERS.iter().any(|l| p.exe.eq_ignore_ascii_case(l)))
}

/// Whether the host was started by `recorded`.
pub(crate) fn check(chain: &[Proc], recorded: &BrowserProgram) -> bool {
    ancestors(chain)
        .filter_map(|p| BrowserProgram::from_path(&p.exe))
        .any(|p| p.same_as(recorded))
}

/// The process `pid` and its ancestors, as far as Windows can tell (at most
/// [`MAX_DEPTH`] above it). Empty if `pid` itself can't be read.
#[cfg(windows)]
pub(crate) fn chain_of(pid: u32) -> Vec<Proc> {
    win::chain_of(pid)
}

#[cfg(not(windows))]
pub(crate) fn chain_of(_pid: u32) -> Vec<Proc> {
    Vec::new()
}

#[cfg(windows)]
mod win {
    use std::collections::HashMap;

    use windows::{
        Win32::{
            Foundation::{CloseHandle, FILETIME, HANDLE},
            System::{
                Diagnostics::ToolHelp::{
                    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                    TH32CS_SNAPPROCESS,
                },
                Threading::{
                    GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
                    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
                },
            },
        },
        core::PWSTR,
    };

    use super::{MAX_DEPTH, Proc};

    struct Owned(HANDLE);

    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: the handle came from a successful open and is closed once.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// Every process's parent PID, from one snapshot.
    fn parents() -> HashMap<u32, u32> {
        let mut out = HashMap::new();
        // SAFETY: plain Win32 calls on a snapshot handle we own; the entry's
        // size field is set as the API requires.
        unsafe {
            let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return out;
            };
            let snapshot = Owned(snapshot);
            let mut entry = PROCESSENTRY32W {
                dwSize: size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut more = Process32FirstW(snapshot.0, &mut entry).is_ok();
            while more {
                out.insert(entry.th32ProcessID, entry.th32ParentProcessID);
                more = Process32NextW(snapshot.0, &mut entry).is_ok();
            }
        }
        out
    }

    fn info(pid: u32) -> Option<Proc> {
        // SAFETY: the buffers outlive the calls and their sizes are passed.
        unsafe {
            let process = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
            let mut buf = vec![0u16; 1024];
            let mut len = buf.len() as u32;
            QueryFullProcessImageNameW(
                process.0,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .ok()?;
            let (mut created, mut exited, mut kernel, mut user) = (
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
                FILETIME::default(),
            );
            GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user).ok()?;
            Some(Proc {
                exe: String::from_utf16_lossy(&buf[..len as usize]),
                started: (u64::from(created.dwHighDateTime) << 32)
                    | u64::from(created.dwLowDateTime),
            })
        }
    }

    pub(super) fn chain_of(pid: u32) -> Vec<Proc> {
        let parents = parents();
        let mut chain = Vec::new();
        let mut pid = pid;
        for _ in 0..=MAX_DEPTH {
            let Some(proc) = info(pid) else { break };
            chain.push(proc);
            match parents.get(&pid) {
                Some(&parent) if parent != 0 && parent != pid => pid = parent,
                _ => break,
            }
        }
        chain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real thing, not a made-up chain: this test's own process and
    /// whatever started it.
    #[cfg(windows)]
    #[test]
    fn the_real_chain_starts_with_this_process_and_goes_back_in_time() {
        let chain = chain_of(std::process::id());
        assert!((2..=MAX_DEPTH + 1).contains(&chain.len()), "{chain:?}");
        let me = std::env::current_exe().unwrap();
        assert_eq!(
            std::path::Path::new(&chain[0].exe).file_name(),
            me.file_name(),
            "{chain:?}"
        );
        // Our ancestors are still running (they wait for us), so each
        // started before its child.
        assert!(chain.windows(2).all(|w| w[1].started <= w[0].started));
        // Whatever ran the tests stands in for the browser.
        let parent = browser_of(&chain).expect("a parent that isn't cmd.exe");
        assert!(check(&chain, &parent));
        let other = BrowserProgram::from_path(CHROME).unwrap();
        assert!(!check(&chain, &other));
    }

    const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    const HOST: &str = r"C:\Program Files\HideOS\hideos-native-host.exe";
    const CMD: &str = r"C:\Windows\System32\cmd.exe";

    fn p(exe: &str, started: u64) -> Proc {
        Proc {
            exe: exe.into(),
            started,
        }
    }

    fn program(path: &str) -> BrowserProgram {
        BrowserProgram::from_path(path).unwrap()
    }

    #[test]
    fn programs_from_paths() {
        let chrome = program(CHROME);
        assert_eq!(chrome.exe, "chrome.exe");
        assert_eq!(chrome.folder, r"C:\Program Files\Google\Chrome\Application");
        // The versioned folder is dropped, so a browser update keeps the match.
        let opera = program(r"C:\Users\me\AppData\Local\Programs\Opera\115.0.5322.68\opera.exe");
        assert_eq!(opera.folder, r"C:\Users\me\AppData\Local\Programs\Opera");
        assert!(opera.same_as(&program(
            r"C:\Users\me\AppData\Local\Programs\Opera\116.0.5366.21\opera.exe"
        )));
        // Long-path prefix and case don't matter.
        assert!(chrome.same_as(&program(
            r"\\?\c:\program files\google\chrome\application\CHROME.EXE"
        )));
        assert!(!chrome.same_as(&program(r"C:\Temp\chrome.exe")));
        assert!(!chrome.same_as(&program(
            r"C:\Program Files\Google\Chrome\Application\evil.exe"
        )));
        // A folder that only looks like a version must be all digits and dots.
        assert_eq!(program(r"C:\Apps\v1.2\b.exe").folder, r"C:\Apps\v1.2");
        assert!(BrowserProgram::from_path("chrome.exe").is_none());
        assert!(BrowserProgram::from_path("").is_none());
    }

    #[test]
    fn chrome_through_cmd_and_firefox_directly() {
        let chrome = vec![p(HOST, 30), p(CMD, 20), p(CHROME, 10)];
        assert_eq!(browser_of(&chrome), Some(program(CHROME)));
        assert!(check(&chrome, &program(CHROME)));

        let firefox_exe = r"C:\Program Files\Mozilla Firefox\firefox.exe";
        let firefox = vec![p(HOST, 30), p(firefox_exe, 10)];
        assert_eq!(browser_of(&firefox), Some(program(firefox_exe)));
        assert!(check(&firefox, &program(firefox_exe)));
        assert!(!check(&firefox, &program(CHROME)));
    }

    #[test]
    fn another_program_starting_the_host_fails() {
        let script = vec![
            p(HOST, 40),
            p(r"C:\Users\me\evil.exe", 30),
            p(r"C:\Windows\explorer.exe", 5),
        ];
        assert!(!check(&script, &program(CHROME)));
        // A copy of the browser elsewhere isn't the browser.
        let copy = vec![p(HOST, 40), p(r"C:\Users\me\Downloads\chrome.exe", 30)];
        assert!(!check(&copy, &program(CHROME)));
        // Nothing known about the host or its parents.
        assert!(!check(&[], &program(CHROME)));
        assert!(!check(&[p(HOST, 1)], &program(CHROME)));
        assert_eq!(browser_of(&[p(HOST, 1)]), None);
        // Only launchers above the host: no browser to record.
        assert_eq!(browser_of(&[p(HOST, 3), p(CMD, 2)]), None);
    }

    #[test]
    fn only_three_levels_up() {
        let deep = vec![
            p(HOST, 50),
            p(CMD, 40),
            p(CMD, 30),
            p(CMD, 20),
            p(CHROME, 10),
        ];
        assert!(!check(&deep, &program(CHROME)));
        let three = vec![p(HOST, 50), p(CMD, 40), p(CMD, 30), p(CHROME, 10)];
        assert!(check(&three, &program(CHROME)));
    }

    #[test]
    fn a_reused_pid_is_not_an_ancestor() {
        // The real parent exited and a newer chrome.exe got its PID.
        let reused = vec![p(HOST, 30), p(CHROME, 31)];
        assert!(!check(&reused, &program(CHROME)));
        assert_eq!(browser_of(&reused), None);
        // The chain stops at the first newer "parent", even if older ones follow.
        let behind = vec![p(HOST, 30), p(CMD, 35), p(CHROME, 10)];
        assert!(!check(&behind, &program(CHROME)));
        // Started in the same tick is fine.
        assert!(check(&[p(HOST, 30), p(CHROME, 30)], &program(CHROME)));
    }
}
