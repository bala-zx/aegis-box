use crate::token::wide_null;
use std::path::Path;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Authorization::{
    SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows::Win32::Security::{
    FreeSid, ACL, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, PSID,
    SECURITY_CAPABILITIES,
};

const PROFILE_NAME: &str = "aegis.box.isolated.worker";
const DISPLAY_NAME: &str = "aegis-box isolated worker";
const GENERIC_ALL_ACCESS: u32 = 0x1000_0000;

pub struct AppContainerGuard {
    sid: PSID,
}

impl AppContainerGuard {
    pub fn acquire() -> windows::core::Result<Self> {
        let name_w = wide_null(PROFILE_NAME);
        let disp_w = wide_null(DISPLAY_NAME);

        let sid = match unsafe {
            CreateAppContainerProfile(
                PCWSTR(name_w.as_ptr()),
                PCWSTR(disp_w.as_ptr()),
                PCWSTR(disp_w.as_ptr()),
                None,
            )
        } {
            Ok(s) => s,
            Err(_) => unsafe {
                DeriveAppContainerSidFromAppContainerName(PCWSTR(name_w.as_ptr()))?
            },
        };

        Ok(Self { sid })
    }

    pub fn capabilities(&self) -> SECURITY_CAPABILITIES {
        SECURITY_CAPABILITIES {
            AppContainerSid: self.sid,
            Capabilities: std::ptr::null_mut(),
            CapabilityCount: 0,
            Reserved: 0,
        }
    }

    pub fn grant_workspace_access(&self, path: &Path) -> windows::core::Result<()> {
        let mut wide_path = wide_null(&path.to_string_lossy());
        let ea = EXPLICIT_ACCESS_W {
            grfAccessPermissions: GENERIC_ALL_ACCESS,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
                ptstrName: windows::core::PWSTR(self.sid.0 as *mut _),
            },
        };

        let mut new_dacl: *mut ACL = std::ptr::null_mut();
        unsafe {
            let err = SetEntriesInAclW(Some(&[ea]), None, &mut new_dacl);
            if err.is_err() {
                return Err(windows::core::Error::from(err));
            }

            let set_err = SetNamedSecurityInfoW(
                windows::core::PWSTR(wide_path.as_mut_ptr()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(new_dacl),
                None,
            );

            if !new_dacl.is_null() {
                let _ = LocalFree(HLOCAL(new_dacl as *mut _));
            }

            if set_err.is_err() {
                return Err(windows::core::Error::from(set_err));
            }
        }
        Ok(())
    }
}

impl Drop for AppContainerGuard {
    fn drop(&mut self) {
        if !self.sid.is_invalid() {
            unsafe {
                let _ = FreeSid(self.sid);
            }
        }
    }
}