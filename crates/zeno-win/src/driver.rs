use crate::error::{Result, WinError};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

/// Pinned SHA-256 hashes for official GoodbyeDPI v0.2.2 (`x86_64`) and matching WinDivert binaries.
pub const EXPECTED_GOODBYEDPI_SHA256: &str =
    "331AC6C1D22BA5A0A217F3F27D0D823051869CAFC8B8EF7F2002FA2ACCEBC74E";
pub const EXPECTED_DLL_SHA256: &str =
    "A97859785A2DF1D4462E7D48D33CCBD89FEDD40DAC4970F4AFD89E63F59EE1EC";
pub const EXPECTED_SYS_SHA256: &str =
    "53AB28EC00BE6E6F8AEFA9EE76FC2735E94D7F3F9DBC06EB2B7AC8CD3084A6AF";

/// Resolved paths to the verified GoodbyeDPI executable, WinDivert DLL, and kernel driver.
#[derive(Debug, Clone)]
pub struct VendorPaths {
    pub goodbyedpi_path: PathBuf,
    pub dll_path: PathBuf,
    pub sys_path: PathBuf,
}

/// Compute lowercase hex SHA-256 digest of a file.
pub fn file_sha256(path: &Path) -> Result<String> {
    let bytes = fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

/// Verify SHA-256 against a mandatory expected hex digest.
pub fn verify_pinned_hash(path: &Path, expected: &str) -> Result<()> {
    let actual = file_sha256(path)?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(WinError::HashMismatch {
            expected: expected.to_owned(),
            actual,
        });
    }
    tracing::debug!("Verified {:?} sha256={}", path, actual);
    Ok(())
}

/// Locate and verify `goodbyedpi.exe`, `WinDivert.dll`, and `WinDivert64.sys` in `vendor_dir`
/// against the pinned SHA-256 digests from the official GoodbyeDPI v0.2.2 release.
pub fn resolve_vendor_files(vendor_dir: &Path) -> Result<VendorPaths> {
    resolve_vendor_files_with_hashes(
        vendor_dir,
        EXPECTED_GOODBYEDPI_SHA256,
        EXPECTED_DLL_SHA256,
        EXPECTED_SYS_SHA256,
    )
}

/// Parameterized verifier used by both production (`resolve_vendor_files`) and unit tests.
pub fn resolve_vendor_files_with_hashes(
    vendor_dir: &Path,
    expected_gdpi_sha256: &str,
    expected_dll_sha256: &str,
    expected_sys_sha256: &str,
) -> Result<VendorPaths> {
    let goodbyedpi_path = vendor_dir.join("goodbyedpi.exe");
    let dll_path = vendor_dir.join("WinDivert.dll");
    let sys_path = vendor_dir.join("WinDivert64.sys");

    if !goodbyedpi_path.exists() || !dll_path.exists() || !sys_path.exists() {
        return Err(WinError::Driver(
            "Zeno’s driver files are missing or damaged".into(),
        ));
    }

    verify_pinned_hash(&goodbyedpi_path, expected_gdpi_sha256)?;
    verify_pinned_hash(&dll_path, expected_dll_sha256)?;
    verify_pinned_hash(&sys_path, expected_sys_sha256)?;

    Ok(VendorPaths {
        goodbyedpi_path,
        dll_path,
        sys_path,
    })
}

/// Stop and unload any lingering WinDivert kernel driver services (`WinDivert1.4` and `WinDivert`).
#[cfg(windows)]
pub fn stop_windivert_service() {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
        SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOP,
    };

    // SAFETY: Standard Win32 SCM calls with null-terminated UTF-16 service names; handles are checked and closed.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return;
        }
        for name in ["WinDivert1.4", "WinDivert"] {
            let service_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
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
        }
        CloseServiceHandle(scm);
    }
}

#[cfg(not(windows))]
pub fn stop_windivert_service() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_tampered_goodbyedpi_binary() {
        let dir = std::env::temp_dir().join("zeno_tampered_gdpi_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("goodbyedpi.exe"), b"tampered-gdpi-bytes").unwrap();
        fs::write(dir.join("WinDivert.dll"), b"dll").unwrap();
        fs::write(dir.join("WinDivert64.sys"), b"sys").unwrap();

        let err = resolve_vendor_files(&dir).unwrap_err();
        assert!(matches!(err, WinError::HashMismatch { .. }));
        let _ = fs::remove_dir_all(&dir);
    }
}
