use std::path::PathBuf;

/// Read Windows 10/11 `AppsUseLightTheme` registry value.
/// Returns `true` if Windows is in dark mode.
#[cfg(windows)]
pub fn is_windows_dark_theme() -> bool {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, KEY_READ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };

    let subkey: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize\0"
        .encode_utf16()
        .collect();
    let val_name: Vec<u16> = "AppsUseLightTheme\0".encode_utf16().collect();

    // SAFETY: Standard Win32 registry read; handle is closed before returning.
    unsafe {
        let mut hkey = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return false;
        }
        let mut data: u32 = 1;
        let mut size: u32 = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut data as *mut u32 as *mut u8,
            &mut size,
        );
        RegCloseKey(hkey);
        rc == 0 && data == 0
    }
}

#[cfg(not(windows))]
pub fn is_windows_dark_theme() -> bool {
    false
}

/// Launch an executable via ShellExecuteW ("open"), honoring its embedded manifest (such as UAC).
#[cfg(windows)]
pub fn launch_executable(path: &std::path::Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb: Vec<u16> = "open\0".encode_utf16().collect();
    let exe: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dir: Option<Vec<u16>> = path.parent().map(|p| {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    });
    let dir_ptr = dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr());

    // SAFETY: All strings are null-terminated UTF-16 buffers.
    let rc = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            exe.as_ptr(),
            std::ptr::null(),
            dir_ptr,
            SW_SHOWNORMAL,
        )
    } as isize;
    rc > 32
}

#[cfg(not(windows))]
pub fn launch_executable(_path: &std::path::Path) -> bool {
    false
}

/// Find an existing Zeno window by title and bring it to the foreground.
#[cfg(windows)]
pub fn focus_existing_window(title: &str) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ASFW_ANY, AllowSetForegroundWindow, BringWindowToTop, FindWindowW, IsIconic, SW_RESTORE,
        SW_SHOW, SetForegroundWindow, ShowWindow,
    };

    let wide_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide_title` is null-terminated UTF-16.
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), wide_title.as_ptr());
        if hwnd.is_null() {
            return false;
        }
        AllowSetForegroundWindow(ASFW_ANY);
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        } else {
            ShowWindow(hwnd, SW_SHOW);
        }
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);
        true
    }
}

#[cfg(not(windows))]
pub fn focus_existing_window(_title: &str) -> bool {
    false
}

/// Initiate native window drag from a custom Slint title bar.
#[cfg(windows)]
pub fn drag_active_window() {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, HTCAPTION, SendMessageW, WM_NCLBUTTONDOWN,
    };

    // SAFETY: Operates on the foreground window owned by this thread.
    unsafe {
        let hwnd = GetForegroundWindow();
        if !hwnd.is_null() {
            ReleaseCapture();
            SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION as usize, 0);
        }
    }
}

#[cfg(not(windows))]
pub fn drag_active_window() {}

/// Query available free bytes on the drive containing `path` (or its closest existing ancestor).
#[cfg(windows)]
pub fn free_disk_space_bytes(path: &std::path::Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut check = path.to_path_buf();
    while !check.exists() {
        if !check.pop() {
            break;
        }
    }
    let wide: Vec<u16> = check
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_bytes: u64 = 0;
    // SAFETY: `wide` is null-terminated UTF-16 and `free_bytes` is a valid out pointer.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok != 0 { Some(free_bytes) } else { None }
}

#[cfg(not(windows))]
pub fn free_disk_space_bytes(_path: &std::path::Path) -> Option<u64> {
    None
}

/// Open a native Windows folder picker dialog (PowerShell FolderBrowserDialog fallback-free).
#[cfg(windows)]
pub fn browse_for_folder(initial: &str) -> Option<PathBuf> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let escaped = initial.replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; \
         $d = New-Object System.Windows.Forms.FolderBrowserDialog; \
         $d.SelectedPath = '{escaped}'; \
         $d.ShowNewFolderButton = $true; \
         if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ Write-Output $d.SelectedPath }}"
    );
    let out = std::process::Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-STA", "-Command", &script])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

#[cfg(not(windows))]
pub fn browse_for_folder(_initial: &str) -> Option<PathBuf> {
    None
}
