//! The Windows side of auto-type: facts about a window, focus, and
//! `SendInput`. The decisions are in the parent module.

use std::{ffi::c_void, thread, time::Duration};

use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE, HWND},
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::{
            StationsAndDesktops::{
                CloseDesktop, DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS,
                GetUserObjectInformationW, OpenInputDesktop, UOI_NAME,
            },
            Threading::{
                GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
            },
        },
        UI::{
            Input::KeyboardAndMouse::{
                GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBD_EVENT_FLAGS, KEYBDINPUT,
                KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, SendInput, VIRTUAL_KEY, VK_CONTROL, VK_LWIN,
                VK_MENU, VK_RETURN, VK_RWIN, VK_SHIFT,
            },
            WindowsAndMessaging::{
                GetClassNameW, GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId,
                IsIconic, IsWindow, SW_RESTORE, SetForegroundWindow, ShowWindow,
            },
        },
    },
    core::PWSTR,
};

use super::{Captured, KeyEvent, Keyboard, WindowFacts};

/// Window classes of the taskbar and the desktop.
const SHELL_CLASSES: &[&str] = &[
    "Shell_TrayWnd",
    "Shell_SecondaryTrayWnd",
    "Progman",
    "WorkerW",
];
/// Keys that would turn typed text into shortcuts, plus Enter, which would
/// repeat into the window while held.
const HELD_KEYS: [VIRTUAL_KEY; 6] = [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN, VK_RETURN];

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful open and is closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn hwnd(h: isize) -> HWND {
    HWND(h as *mut c_void)
}

pub(super) fn foreground_window() -> isize {
    // SAFETY: no arguments.
    unsafe { GetForegroundWindow() }.0 as isize
}

/// The window with the focus now, if any.
pub(super) fn foreground() -> Option<Captured> {
    let h = foreground_window();
    if h == 0 {
        return None;
    }
    let pid = pid_of(h);
    let title = Some(window_text(h))
        .filter(|t| !t.trim().is_empty())
        .or_else(|| exe_name(pid))
        .unwrap_or_else(|| "the window".into());
    Some(Captured {
        hwnd: h,
        pid,
        title,
    })
}

fn pid_of(h: isize) -> u32 {
    let mut pid = 0u32;
    // SAFETY: `pid` outlives the call.
    unsafe { GetWindowThreadProcessId(hwnd(h), Some(&mut pid)) };
    pid
}

fn window_text(h: isize) -> String {
    let mut buf = [0u16; 512];
    // SAFETY: the buffer's length is passed with it.
    let len = unsafe { GetWindowTextW(hwnd(h), &mut buf) };
    String::from_utf16_lossy(&buf[..len.max(0) as usize])
}

fn class_name(h: isize) -> String {
    let mut buf = [0u16; 256];
    // SAFETY: the buffer's length is passed with it.
    let len = unsafe { GetClassNameW(hwnd(h), &mut buf) };
    String::from_utf16_lossy(&buf[..len.max(0) as usize])
}

/// `notepad.exe` → `notepad`, for windows without a title.
fn exe_name(pid: u32) -> Option<String> {
    // SAFETY: the buffer outlives the call and its size is passed.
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
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        let file = path.rsplit('\\').next()?;
        Some(file.strip_suffix(".exe").unwrap_or(file).to_owned())
    }
}

/// Whether `process` runs elevated; `None` if its token can't be read.
fn elevated(process: HANDLE) -> Option<bool> {
    // SAFETY: the token is closed by `Owned`; the output struct's size is passed.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(process, TOKEN_QUERY, &mut token).ok()?;
        let token = Owned(token);
        let mut info = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some(&mut info as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .ok()?;
        Some(info.TokenIsElevated != 0)
    }
}

fn process_elevated(pid: u32) -> Option<bool> {
    // SAFETY: the handle is closed by `Owned`.
    unsafe {
        let process = Owned(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        elevated(process.0)
    }
}

/// The name of the desktop that receives input, or `None` if it can't be
/// opened (a secure desktop: the lock screen or a UAC prompt).
fn input_desktop() -> Option<String> {
    // SAFETY: the desktop handle is closed below; the buffer's size is passed.
    unsafe {
        let desk = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS).ok()?;
        let mut buf = [0u16; 128];
        let mut needed = 0u32;
        let read = GetUserObjectInformationW(
            HANDLE(desk.0),
            UOI_NAME,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 2) as u32,
            Some(&mut needed),
        );
        let _ = CloseDesktop(desk);
        read.ok()?;
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..end]))
    }
}

pub(super) fn facts(h: isize) -> WindowFacts {
    // SAFETY: `IsWindow` accepts any value.
    let exists = h != 0 && unsafe { IsWindow(Some(hwnd(h))) }.as_bool();
    let pid = if exists { pid_of(h) } else { 0 };
    let class = if exists { class_name(h) } else { String::new() };
    WindowFacts {
        exists,
        pid,
        own_pid: std::process::id(),
        input_desktop: input_desktop(),
        shell: SHELL_CLASSES.contains(&class.as_str()),
        elevated: if exists { process_elevated(pid) } else { None },
        // SAFETY: the pseudo-handle needs no closing.
        self_elevated: elevated(unsafe { GetCurrentProcess() }).unwrap_or(false),
    }
}

/// Restores the window if minimized and asks for it to come to the front.
pub(super) fn bring_to_front(h: isize) {
    // SAFETY: both calls accept any window handle.
    unsafe {
        if IsIconic(hwnd(h)).as_bool() {
            let _ = ShowWindow(hwnd(h), SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd(h));
    }
}

/// Any of [`HELD_KEYS`] physically down right now.
pub(super) fn keys_held() -> bool {
    // SAFETY: plain query; the high bit means "down".
    HELD_KEYS
        .iter()
        .any(|vk| unsafe { GetAsyncKeyState(i32::from(vk.0)) } < 0)
}

pub(super) fn to_input(e: KeyEvent) -> INPUT {
    let (vk, scan, flags) = match e {
        KeyEvent::None => (0, 0, KEYBD_EVENT_FLAGS(0)),
        KeyEvent::Unicode { unit, up } => (
            0,
            unit,
            if up {
                KEYEVENTF_UNICODE | KEYEVENTF_KEYUP
            } else {
                KEYEVENTF_UNICODE
            },
        ),
        KeyEvent::Virtual { vk, scan, up } => (
            vk,
            scan,
            if up {
                KEYEVENTF_KEYUP
            } else {
                KEYBD_EVENT_FLAGS(0)
            },
        ),
    };
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(vk),
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

/// The real keyboard.
pub(super) struct SendKeys;

impl Keyboard for SendKeys {
    fn foreground(&self) -> isize {
        foreground_window()
    }

    fn send(&self, events: &[KeyEvent]) -> bool {
        // On the stack, and wiped after: the events carry secret characters.
        let mut inputs = [to_input(KeyEvent::None); 4];
        let n = events.len().min(inputs.len());
        for (slot, e) in inputs.iter_mut().zip(events) {
            *slot = to_input(*e);
        }
        // SAFETY: a slice of initialized keyboard INPUTs and their size.
        let sent = unsafe { SendInput(&inputs[..n], size_of::<INPUT>() as i32) };
        inputs = [to_input(KeyEvent::None); 4];
        std::hint::black_box(&inputs);
        sent as usize == n
    }

    fn pause(&self, d: Duration) {
        thread::sleep(d);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autotype::{Key, char_strokes, key_strokes};

    fn ki(input: &INPUT) -> KEYBDINPUT {
        assert_eq!(input.r#type, INPUT_KEYBOARD);
        // SAFETY: built as a keyboard input.
        unsafe { input.Anonymous.ki }
    }

    #[test]
    fn unicode_events_become_inputs() {
        let inputs: Vec<INPUT> = char_strokes('ß')
            .as_slice()
            .iter()
            .map(|e| to_input(*e))
            .collect();
        assert_eq!(inputs.len(), 2);
        let (down, up) = (ki(&inputs[0]), ki(&inputs[1]));
        assert_eq!(
            (down.wVk, down.wScan, down.dwFlags),
            (VIRTUAL_KEY(0), 0xDF, KEYEVENTF_UNICODE)
        );
        assert_eq!(
            (up.wVk, up.wScan, up.dwFlags),
            (VIRTUAL_KEY(0), 0xDF, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP)
        );
    }

    #[test]
    fn keys_become_virtual_key_inputs() {
        let inputs: Vec<INPUT> = key_strokes(Key::Enter)
            .as_slice()
            .iter()
            .map(|e| to_input(*e))
            .collect();
        let (down, up) = (ki(&inputs[0]), ki(&inputs[1]));
        assert_eq!(
            (down.wVk, down.wScan, down.dwFlags),
            (VK_RETURN, 0x1C, KEYBD_EVENT_FLAGS(0))
        );
        assert_eq!(up.dwFlags, KEYEVENTF_KEYUP);
        assert_eq!(down.time, 0);
        assert_eq!(down.dwExtraInfo, 0);
    }
}
