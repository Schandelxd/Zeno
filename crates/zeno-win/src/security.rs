use crate::error::{Result, WinError};
use std::path::Path;

/// Validate that `path` is safe for an elevated install target:
/// - Must be an absolute local drive path (no UNC `\\server\share`, no relative paths)
/// - Must not be on a network (`DRIVE_REMOTE`) or removable (`DRIVE_REMOVABLE`) drive
/// - No existing path component may be a reparse point / junction / symlink
pub fn is_safe_install_path(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(WinError::Driver(
            "UNC network paths are not allowed for installation".into(),
        ));
    }
    if !path.is_absolute() {
        return Err(WinError::Driver("Install path must be absolute".into()));
    }
    let lower = raw.to_ascii_lowercase();
    if lower == r"c:\windows" || lower.starts_with(r"c:\windows\") {
        return Err(WinError::Driver(
            "Cannot install into a Windows system folder".into(),
        ));
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, GetDriveTypeW, GetFileAttributesW,
            INVALID_FILE_ATTRIBUTES,
        };

        // DRIVE_REMOVABLE = 2, DRIVE_REMOTE = 4
        if let Some(root) = path.ancestors().last() {
            let wide_root: Vec<u16> = root
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(b'\\' as u16))
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: `wide_root` is a null-terminated UTF-16 drive root string.
            let drive_type = unsafe { GetDriveTypeW(wide_root.as_ptr()) };
            if drive_type == 2 || drive_type == 4 {
                return Err(WinError::Driver(
                    "Removable and network drives are not allowed for installation".into(),
                ));
            }
        }

        // Check existing ancestors for reparse points / junctions
        for ancestor in path.ancestors() {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            let wide: Vec<u16> = ancestor
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: `wide` is a null-terminated UTF-16 path.
            let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
            if attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(WinError::Driver(format!(
                    "Reparse points/junctions are not allowed in install path: {}",
                    ancestor.display()
                )));
            }
        }
    }

    Ok(())
}

/// Apply an explicit restrictive ACL to an installed directory:
/// SYSTEM & Administrators: Full Control; Users: Read & Execute only (if `allow_users_rx` is true).
#[cfg(windows)]
pub fn apply_restricted_acl(dir: &Path, allow_users_rx: bool) -> Result<()> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut cmd = Command::new("icacls");
    cmd.creation_flags(CREATE_NO_WINDOW)
        .arg(dir)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg("SYSTEM:(OI)(CI)F")
        .arg("/grant:r")
        .arg("Administrators:(OI)(CI)F");
    if allow_users_rx {
        cmd.arg("/grant:r").arg("Users:(OI)(CI)RX");
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(WinError::Driver(format!(
            "Failed to apply restrictive ACL to {}",
            dir.display()
        )));
    }
    Ok(())
}

/// Re-launch the current executable with UAC elevation (`runas`).
/// Returns `Ok(true)` if elevated launch succeeded, `Ok(false)` if the user declined UAC.
#[cfg(windows)]
pub fn relaunch_elevated(args: &str) -> Result<bool> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let exe = std::env::current_exe()?;
    let wide_verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let wide_exe: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let wide_args: Vec<u16> = args.encode_utf16().chain(std::iter::once(0)).collect();

    // SAFETY: All strings are valid null-terminated UTF-16 buffers.
    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            wide_verb.as_ptr(),
            wide_exe.as_ptr(),
            wide_args.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;

    // ShellExecuteW returns > 32 on success; 5/1223 indicate access denied / UAC cancelled.
    if res > 32 { Ok(true) } else { Ok(false) }
}

#[cfg(not(windows))]
pub fn relaunch_elevated(_args: &str) -> Result<bool> {
    Ok(false)
}

#[cfg(not(windows))]
pub fn apply_restricted_acl(_dir: &Path, _allow_users_rx: bool) -> Result<()> {
    Ok(())
}

/// Check if the current process is running with Administrator privileges.
#[cfg(windows)]
pub fn is_user_admin() -> bool {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: Standard Win32 token elevation query; handle is closed before returning.
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        windows_sys::Win32::Foundation::CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_user_admin() -> bool {
    false
}

/// Named-mutex single-instance guard.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

impl SingleInstanceGuard {
    /// Acquire the single-instance mutex. Returns `Ok(None)` if another instance is already running.
    #[cfg(windows)]
    pub fn try_acquire() -> Result<Option<Self>> {
        use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let name: Vec<u16> = "Local\\ZenoSingleInstanceMutex\0".encode_utf16().collect();
        // SAFETY: `name` is a valid null-terminated UTF-16 string; handle is owned and closed on Drop.
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return Err(WinError::WinApi(unsafe { GetLastError() }));
        }
        // SAFETY: `GetLastError` is safe immediately after `CreateMutexW`.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // SAFETY: Close duplicate handle before returning.
            unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
            return Ok(None);
        }
        Ok(Some(Self { handle }))
    }

    #[cfg(not(windows))]
    pub fn try_acquire() -> Result<Option<Self>> {
        Ok(Some(Self {}))
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        // SAFETY: `self.handle` is a valid mutex handle owned by this guard.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unc_and_relative_paths() {
        assert!(is_safe_install_path(Path::new(r"\\server\share\Zeno")).is_err());
        assert!(is_safe_install_path(Path::new("relative\\Zeno")).is_err());
    }

    #[test]
    fn accepts_program_files_and_unicode_paths() {
        assert!(is_safe_install_path(Path::new(r"C:\Program Files\Zeno")).is_ok());
        assert!(is_safe_install_path(Path::new(r"C:\Program Files\Zeno App 日本語")).is_ok());
    }
}
