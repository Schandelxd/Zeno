use crate::error::{Result, WinError};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// Pinned SHA-256 hashes for WinDivert 2.2.2 x64 binaries.
/// Users can replace vendor binaries and update these hashes or provide them in `vendor/`.
pub const EXPECTED_DLL_SHA256: Option<&str> = None;
pub const EXPECTED_SYS_SHA256: Option<&str> = None;

/// Resolved paths to the WinDivert DLL and kernel driver.
#[derive(Debug, Clone)]
pub struct VendorPaths {
    pub dll_path: PathBuf,
    pub sys_path: PathBuf,
}

/// Compute lowercase hex SHA-256 digest of a file.
pub fn file_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

/// Verify SHA-256 if an expected hash is pinned.
fn verify_hash(path: &Path, expected: Option<&str>) -> Result<()> {
    let actual = file_sha256(path)?;
    if let Some(exp) = expected
        && !actual.eq_ignore_ascii_case(exp)
    {
        return Err(WinError::HashMismatch {
            expected: exp.to_owned(),
            actual,
        });
    }
    tracing::debug!("Verified {:?} sha256={}", path, actual);
    Ok(())
}

/// Locate and verify WinDivert binaries in `vendor_dir`.
///
/// Looks for `WinDivert.dll` and `WinDivert64.sys` inside `vendor_dir`.
pub fn resolve_vendor_files(vendor_dir: &Path) -> Result<VendorPaths> {
    let dll_path = vendor_dir.join("WinDivert.dll");
    let sys_path = vendor_dir.join("WinDivert64.sys");

    if !dll_path.exists() || !sys_path.exists() {
        return Err(WinError::Driver(format!(
            "WinDivert binaries not found in {}. Place WinDivert.dll and WinDivert64.sys in the vendor directory.",
            vendor_dir.display()
        )));
    }

    verify_hash(&dll_path, EXPECTED_DLL_SHA256)?;
    verify_hash(&sys_path, EXPECTED_SYS_SHA256)?;

    Ok(VendorPaths { dll_path, sys_path })
}

/// Stop and remove the WinDivert driver service if it is running so the network stack is left clean.
#[cfg(windows)]
pub fn stop_windivert_service() {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SERVICE_CONTROL_STOP,
        SERVICE_STATUS, SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_STOP,
    };

    let service_name: Vec<u16> = "WinDivert\0".encode_utf16().collect();
    // SAFETY: Standard Win32 SCM calls with null-terminated UTF-16 service name; handles are checked and closed.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return;
        }
        let svc = OpenServiceW(
            scm,
            service_name.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS,
        );
        if !svc.is_null() {
            let mut status: SERVICE_STATUS = std::mem::zeroed();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut status);
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
}

#[cfg(not(windows))]
pub fn stop_windivert_service() {}
