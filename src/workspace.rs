use crate::token::wide_null;
use std::fs;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use windows::core::PWSTR;
use windows::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows::Win32::Security::{
    AddMandatoryAce, AllocateAndInitializeSid, FreeSid, InitializeAcl, ACL, ACL_REVISION,
    CONTAINER_INHERIT_ACE, LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PSID,
    SECURITY_MANDATORY_LABEL_AUTHORITY,
};
use windows::Win32::System::SystemServices::SECURITY_MANDATORY_LOW_RID;

pub struct ScratchWorkspace {
    path: PathBuf,
}

impl ScratchWorkspace {
    pub fn create() -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("aegis-box-{pid}-{nanos}"));
        fs::create_dir_all(&path)?;

        if let Err(err) = apply_low_integrity_sacl(&path) {
            let _ = fs::remove_dir_all(&path);
            return Err(std::io::Error::other(format!("failed to label workspace: {err}")));
        }

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn apply_low_integrity_sacl(path: &Path) -> windows::core::Result<()> {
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

    let mut acl_buf = [0u8; 64];
    let acl_ptr = acl_buf.as_mut_ptr() as *mut ACL;
    let mut wide_path = wide_null(&path.to_string_lossy());

    let res = unsafe {
        InitializeAcl(acl_ptr, size_of::<[u8; 64]>() as u32, ACL_REVISION)?;
        AddMandatoryAce(
            acl_ptr,
            ACL_REVISION,
            OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            0,
            sid,
        )?;

        let win_err = SetNamedSecurityInfoW(
            PWSTR(wide_path.as_mut_ptr()),
            SE_FILE_OBJECT,
            LABEL_SECURITY_INFORMATION,
            None,
            None,
            None,
            Some(acl_ptr),
        );

        if win_err.is_err() {
            Err(windows::core::Error::from(win_err))
        } else {
            Ok(())
        }
    };

    unsafe {
        FreeSid(sid);
    }

    res
}