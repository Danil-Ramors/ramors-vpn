//! Thin wrappers around the WinAPI calls we need.
//! Compiled only on Windows; `mod.rs` guards every use with `#[cfg(windows)]`.

use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Console::{
    AttachConsole, FreeConsole, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler, CTRL_C_EVENT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Job object with KILL_ON_JOB_CLOSE: if our process dies for any reason,
/// Windows also terminates `openconnect.exe` (no orphaned tunnels).
///
/// NOTE: `CreateJobObjectW` is behind the `Win32_Security` feature of
/// `windows-sys` (it takes a `SECURITY_ATTRIBUTES` pointer). Without that
/// feature the import fails with E0432 "no `CreateJobObject*` in `JobObjects`".
pub struct JobGuard {
    handle: HANDLE,
}

unsafe impl Send for JobGuard {}
unsafe impl Sync for JobGuard {}

impl JobGuard {
    pub fn new() -> Option<Self> {
        unsafe {
            let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if h.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(h);
                return None;
            }
            Some(Self { handle: h })
        }
    }

    pub fn assign_pid(&self, pid: u32) {
        unsafe {
            let proc_h = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if !proc_h.is_null() {
                let _ = AssignProcessToJobObject(self.handle, proc_h);
                CloseHandle(proc_h);
            }
        }
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Sends Ctrl+C to a console child process that has no visible window.
///
/// `TerminateProcess` (what `Child::kill` does) gives `openconnect.exe` no chance
/// to run `vpnc-script-win.js` with `reason=disconnect`, which is the script that
/// removes the routes / tunnel IP / DNS it added. Ctrl+C makes OpenConnect shut
/// down cleanly and run that script.
///
/// Must not be called concurrently (it temporarily changes this process's console).
/// Returns `true` if the event was dispatched.
pub fn send_ctrl_c(pid: u32) -> bool {
    unsafe {
        // We are a GUI process: normally no console is attached; detach just in case.
        FreeConsole();
        if AttachConsole(pid) == 0 {
            return false;
        }
        // Ignore the event in *our* process; only the child should react.
        SetConsoleCtrlHandler(None, 1);
        let ok = GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0);
        // Let the event get delivered before we leave the child's console.
        std::thread::sleep(std::time::Duration::from_millis(150));
        FreeConsole();
        SetConsoleCtrlHandler(None, 0);
        ok != 0
    }
}
