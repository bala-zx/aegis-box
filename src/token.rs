use std::mem::size_of;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    AllocateAndInitializeSid, CreateRestrictedToken, FreeSid, SetTokenInformation,
    TokenIntegrityLevel, DISABLE_MAX_PRIVILEGE, PSID, SECURITY_MANDATORY_LABEL_AUTHORITY,
    SID_AND_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
    TOKEN_IMPERSONATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
};
use windows::Win32::System::SystemServices::{SECURITY_MANDATORY_LOW_RID, SE_GROUP_INTEGRITY};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub struct RestrictedToken {
    handle: HANDLE,
}

impl RestrictedToken {
    pub fn low_integrity() -> windows::core::Result<Self> {
        let mut current = HANDLE::default();
        let desired = TOKEN_DUPLICATE
            | TOKEN_ASSIGN_PRIMARY
            | TOKEN_QUERY
            | TOKEN_ADJUST_DEFAULT
            | TOKEN_IMPERSONATE;

        unsafe {
            OpenProcessToken(GetCurrentProcess(), desired, &mut current)?;
        }

        let mut restricted = HANDLE::default();
        let res = unsafe {
            CreateRestrictedToken(
                current,
                DISABLE_MAX_PRIVILEGE,
                None,
                None,
                None,
                &mut restricted,
            )
        };

        unsafe {
            let _ = CloseHandle(current);
        }
        res?;

        if let Err(err) = Self::apply_low_integrity_label(restricted) {
            unsafe {
                let _ = CloseHandle(restricted);
            }
            return Err(err);
        }

        Ok(Self { handle: restricted })
    }

    fn apply_low_integrity_label(token: HANDLE) -> windows::core::Result<()> {
        let mut sid = PSID::default();

        unsafe {
            AllocateAndInitializeSid(
                &SECURITY_MANDATORY_LABEL_AUTHORITY,
                1,
                SECURITY_MANDATORY_LOW_RID as u32,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                &mut sid,
            )?;
        }

        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: SE_GROUP_INTEGRITY as u32,
            },
        };

        let set_res = unsafe {
            SetTokenInformation(
                token,
                TokenIntegrityLevel,
                &label as *const _ as *const _,
                size_of::<TOKEN_MANDATORY_LABEL>() as u32,
            )
        };

        unsafe {
            FreeSid(sid);
        }

        set_res
    }

    pub fn raw(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for RestrictedToken {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

pub fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn build_command_line(program: &str, args: &[String]) -> Vec<u16> {
    let mut cmd = String::new();
    push_quoted(&mut cmd, program);
    for arg in args {
        cmd.push(' ');
        push_quoted(&mut cmd, arg);
    }
    wide_null(&cmd)
}

fn push_quoted(out: &mut String, arg: &str) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(backslashes));
                out.push(ch);
                backslashes = 0;
            }
        }
    }
    out.push_str(&"\\".repeat(backslashes * 2));
    out.push('"');
}