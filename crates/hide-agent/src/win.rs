//! Small Win32 helpers: a current-user-only security descriptor for the pipe,
//! who owns a pipe, and the path of the process on the other end of one.

#![allow(dead_code)] // Parts are only used with the `server` feature.

use std::{ffi::c_void, io, ptr};

use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
        },
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    System::{
        Pipes::GetNamedPipeClientProcessId,
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    },
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// String SID of the user running this process, e.g. `S-1-5-21-…`.
pub fn current_user_sid() -> io::Result<String> {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(last_error());
        }
        let token = OwnedHandle(token);
        let mut len = 0u32;
        GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut len);
        // u64 storage keeps the buffer aligned for TOKEN_USER.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        if GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
            return Err(last_error());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        sid_string(user.User.Sid)
    }
}

/// `sid` in its string form. `sid` must point to a valid SID.
unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    unsafe {
        let mut sid_str = ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut sid_str) == 0 {
            return Err(last_error());
        }
        let mut n = 0;
        while *sid_str.add(n) != 0 {
            n += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_str, n));
        LocalFree(sid_str.cast());
        Ok(sid)
    }
}

/// Whether the pipe behind `handle` was created by the user running this
/// process. A client checks this before sending anything: the pipe's name is
/// predictable, so another account could create it first while the app isn't
/// running and collect what the CLI or the browser helper sends.
pub fn owned_by_current_user(handle: HANDLE) -> io::Result<bool> {
    unsafe {
        let mut owner: PSID = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        let status = GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        // `owner` points into `descriptor`, so read it before freeing.
        let owner = if owner.is_null() {
            Ok(String::new())
        } else {
            sid_string(owner)
        };
        LocalFree(descriptor);
        Ok(owner? == current_user_sid()?)
    }
}

/// A security descriptor granting access only to the current user and SYSTEM.
pub struct SecurityDescriptor(*mut c_void);

// The descriptor is immutable after creation and freed exactly once.
unsafe impl Send for SecurityDescriptor {}

impl SecurityDescriptor {
    pub fn current_user_only() -> io::Result<Self> {
        // The owner is set explicitly: an elevated process would otherwise
        // create objects owned by the Administrators group, and clients only
        // trust a pipe their own user owns (`owned_by_current_user`).
        let sid = current_user_sid()?;
        let sddl = format!("O:{sid}D:P(A;;GA;;;{sid})(A;;GA;;;SY)");
        let mut sd = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(&sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error());
        }
        Ok(Self(sd))
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// PID of the client connected to a server pipe handle.
pub fn pipe_client_pid(pipe: HANDLE) -> Option<u32> {
    let mut pid = 0u32;
    (unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } != 0).then_some(pid)
}

/// Full path of a process's executable.
pub fn process_image(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let handle = OwnedHandle(handle);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        if QueryFullProcessImageNameW(handle.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) == 0
        {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}
