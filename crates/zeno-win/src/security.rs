use crate::error::{Result, WinError};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

#[cfg(windows)]
const MUTEX_NAME: &str = "Local\\ZenoSingleInstanceMutex";
#[cfg(windows)]
const PIPE_NAME: &str = r"\\.\pipe\ZenoSingleInstanceIpc";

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
/// Used only by Setup when switching from non-admin UI into Install mode.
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

#[cfg(windows)]
fn is_app_container_token() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenIsAppContainer};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: Standard read-only `TokenIsAppContainer` query on current process token.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut val: u32 = 0;
        let mut ret = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenIsAppContainer,
            &mut val as *mut _ as *mut _,
            std::mem::size_of::<u32>() as u32,
            &mut ret,
        );
        CloseHandle(token);
        ok != 0 && val != 0
    }
}

#[cfg(windows)]
fn current_user_sid_string() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // SAFETY: Standard Win32 TokenUser + ConvertSidToStringSidW lookup with proper handle/memory release.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        );
        CloseHandle(token);
        if ok == 0 {
            return None;
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut str_ptr = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut str_ptr) == 0 || str_ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *str_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(str_ptr, len);
        let sid_str = String::from_utf16_lossy(slice);
        LocalFree(str_ptr as _);
        Some(sid_str)
    }
}

/// Build an explicit restrictive DACL (`SYSTEM` + `Administrators` when elevated, plus exact current
/// user SID in non-admin unit tests/portable runs) for kernel mutexes and named pipes.
#[cfg(windows)]
struct OwnedSecurityDescriptor {
    sd: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
}

#[cfg(windows)]
impl OwnedSecurityDescriptor {
    fn for_current_privilege() -> Option<Self> {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        // In AppContainer sandboxes, kernel requires the container's default DACL rather than
        // a custom SDDL lacking the package SID. On normal desktop tokens, enforce strict DACL.
        if is_app_container_token() {
            return None;
        }
        let sddl = if is_user_admin() {
            "D:(A;;GA;;;SY)(A;;GA;;;BA)\0".to_owned()
        } else if let Some(user_sid) = current_user_sid_string() {
            format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user_sid})\0")
        } else {
            "D:(A;;GA;;;SY)(A;;GA;;;BA)\0".to_owned()
        };
        let wide: Vec<u16> = sddl.encode_utf16().collect();
        let mut sd = std::ptr::null_mut();
        // SAFETY: `wide` is null-terminated SDDL; `sd` is freed by `LocalFree` in `Drop`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 && !sd.is_null() {
            Some(Self { sd })
        } else {
            None
        }
    }

    fn as_attributes(&mut self) -> windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>()
                as u32,
            lpSecurityDescriptor: self.sd,
            bInheritHandle: 0,
        }
    }
}

#[cfg(windows)]
impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            // SAFETY: `self.sd` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
            unsafe {
                windows_sys::Win32::Foundation::LocalFree(self.sd as _);
            }
        }
    }
}

/// Detect any lingering non-elevated `Zeno.exe` process from an older version and close it cleanly
/// (WM_CLOSE first, fallback terminate after timeout) before starting the elevated instance.
#[cfg(windows)]
pub fn close_legacy_unelevated_zeno() -> usize {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    unsafe extern "system" fn enum_close_pid(
        hwnd: windows_sys::Win32::Foundation::HWND,
        lparam: windows_sys::Win32::Foundation::LPARAM,
    ) -> windows_sys::Win32::Foundation::BOOL {
        let target_pid = lparam as u32;
        let mut wpid: u32 = 0;
        // SAFETY: Valid HWND from `EnumWindows`.
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut wpid);
            if wpid == target_pid {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
        1
    }

    let current_pid = unsafe { GetCurrentProcessId() };
    let mut closed = 0usize;

    // SAFETY: Standard Win32 process enumeration and token elevation inspection.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                if entry.th32ProcessID != current_pid && exe_name.eq_ignore_ascii_case("zeno.exe") {
                    let hproc = OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                        0,
                        entry.th32ProcessID,
                    );
                    if !hproc.is_null() {
                        let mut token = std::ptr::null_mut();
                        let is_elevated = if OpenProcessToken(hproc, TOKEN_QUERY, &mut token) != 0 {
                            let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
                            let mut ret_len = 0u32;
                            let ok = GetTokenInformation(
                                token,
                                TokenElevation,
                                &mut elev as *mut _ as *mut _,
                                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                                &mut ret_len,
                            );
                            CloseHandle(token);
                            ok != 0 && elev.TokenIsElevated != 0
                        } else {
                            // Cannot query token -> treat conservatively as elevated/protected
                            true
                        };

                        if !is_elevated {
                            EnumWindows(Some(enum_close_pid), entry.th32ProcessID as isize);
                            let waited = WaitForSingleObject(hproc, 1800);
                            if waited != WAIT_OBJECT_0 {
                                TerminateProcess(hproc, 0);
                                WaitForSingleObject(hproc, 500);
                            }
                            closed += 1;
                        }
                        CloseHandle(hproc);
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    closed
}

#[cfg(not(windows))]
pub fn close_legacy_unelevated_zeno() -> usize {
    0
}

/// Named-mutex single-instance guard protected with a restrictive ACL.
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    owns_mutex: bool,
}

impl SingleInstanceGuard {
    /// Acquire the named single-instance mutex with restrictive ACL.
    /// Returns `Ok(None)` if another active instance holds the mutex.
    #[cfg(windows)]
    pub fn try_acquire() -> Result<Option<Self>> {
        Self::try_acquire_named(MUTEX_NAME)
    }

    /// Acquire an arbitrary named mutex with restrictive ACL (used by tests as well).
    #[cfg(windows)]
    pub fn try_acquire_named(mutex_name: &str) -> Result<Option<Self>> {
        use windows_sys::Win32::Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError,
        };
        use windows_sys::Win32::System::Threading::CreateMutexW;

        let name: Vec<u16> = mutex_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd = OwnedSecurityDescriptor::for_current_privilege();
        let mut sa = sd.as_mut().map(|s| s.as_attributes());
        let sa_ptr = sa
            .as_mut()
            .map(|a| a as *mut _ as *const _)
            .unwrap_or(std::ptr::null());

        // SAFETY: `name` is null-terminated UTF-16 and `sa_ptr` points to a valid security descriptor.
        let handle = unsafe { CreateMutexW(sa_ptr, 1, name.as_ptr()) };
        if handle.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                return Ok(None);
            }
            return Err(WinError::WinApi(err));
        }
        // SAFETY: `GetLastError` is valid immediately after `CreateMutexW`.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(handle) };
            return Ok(None);
        }
        Ok(Some(Self {
            handle,
            owns_mutex: true,
        }))
    }

    #[cfg(not(windows))]
    pub fn try_acquire() -> Result<Option<Self>> {
        Ok(Some(Self {}))
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::ReleaseMutex;
        // SAFETY: `self.handle` is owned by this guard; `ReleaseMutex` + `CloseHandle` frees ownership cleanly.
        unsafe {
            if self.owns_mutex {
                ReleaseMutex(self.handle);
            }
            CloseHandle(self.handle);
        }
    }
}

/// Admin-only named-pipe server allowing a second launch to tell the running instance to show its window.
pub struct SingleInstanceIpcServer {
    #[cfg(windows)]
    stop_event: usize,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SingleInstanceIpcServer {
    /// Start the IPC server on `\\.\pipe\ZenoSingleInstanceIpc`.
    #[cfg(windows)]
    pub fn start(on_show: impl Fn() + Send + 'static) -> Option<Self> {
        Self::start_named(PIPE_NAME, on_show)
    }

    /// Start the IPC server on a custom pipe name (shared with unit tests).
    #[cfg(windows)]
    pub fn start_named(pipe_name: &str, on_show: impl Fn() + Send + 'static) -> Option<Self> {
        use windows_sys::Win32::System::Threading::CreateEventW;

        // SAFETY: Creates a manual-reset unnamed Win32 event closed after thread join in `Drop`.
        let stop_ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if stop_ev.is_null() {
            return None;
        }
        let stop_raw = stop_ev as usize;
        let name_c = pipe_name.to_owned();
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&shutdown);

        let thread = match thread::Builder::new()
            .name("zeno-ipc".into())
            .spawn(move || {
                run_ipc_loop(&name_c, &stop_flag, stop_raw, on_show);
            }) {
            Ok(t) => t,
            Err(_) => {
                // SAFETY: `stop_ev` is valid and unused because thread spawn failed.
                unsafe { windows_sys::Win32::Foundation::CloseHandle(stop_ev) };
                return None;
            }
        };

        Some(Self {
            stop_event: stop_raw,
            shutdown,
            thread: Some(thread),
        })
    }

    #[cfg(not(windows))]
    pub fn start(_on_show: impl Fn() + Send + 'static) -> Option<Self> {
        let _ = &_on_show;
        None
    }
}

impl Drop for SingleInstanceIpcServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        #[cfg(windows)]
        if self.stop_event != 0 {
            use windows_sys::Win32::System::Threading::SetEvent;
            // SAFETY: Wakes `WaitForMultipleObjects` in `run_ipc_loop` immediately.
            unsafe {
                SetEvent(self.stop_event as *mut _);
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        #[cfg(windows)]
        if self.stop_event != 0 {
            // SAFETY: Thread has joined; safe to close the event handle.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.stop_event as *mut _);
            }
            self.stop_event = 0;
        }
    }
}

#[cfg(windows)]
fn run_ipc_loop(
    pipe_name: &str,
    shutdown: &AtomicBool,
    stop_event_raw: usize,
    on_show: impl Fn() + Send + 'static,
) {
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, GetLastError, HANDLE,
        INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers, PIPE_ACCESS_DUPLEX,
        ReadFile, WriteFile,
    };
    use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForMultipleObjects};

    let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: Creates manual-reset overlapped I/O event owned by this thread.
    let io_ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if io_ev.is_null() {
        return;
    }

    let mut first = true;
    while !shutdown.load(Ordering::SeqCst) {
        let mut sd = OwnedSecurityDescriptor::for_current_privilege();
        let mut sa = sd.as_mut().map(|s| s.as_attributes());
        let sa_ptr = sa
            .as_mut()
            .map(|a| a as *mut _ as *const _)
            .unwrap_or(std::ptr::null());

        let open_mode = if first {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        };
        first = false;

        // SAFETY: Valid null-terminated UTF-16 pipe path and restrictive DACL security attributes.
        let hpipe = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                open_mode,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                256,
                256,
                1000,
                sa_ptr,
            )
        };
        if hpipe == INVALID_HANDLE_VALUE {
            std::thread::sleep(std::time::Duration::from_millis(80));
            continue;
        }

        // SAFETY: Overlapped `ConnectNamedPipe` paired with `WaitForMultipleObjects` on `[stop_event, io_ev]`.
        let connected = unsafe {
            ResetEvent(io_ev);
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = io_ev;
            if ConnectNamedPipe(hpipe, &mut ov) != 0 {
                true
            } else {
                let err = GetLastError();
                if err == ERROR_PIPE_CONNECTED {
                    true
                } else if err == ERROR_IO_PENDING {
                    let handles: [HANDLE; 2] = [stop_event_raw as HANDLE, io_ev];
                    let waited = WaitForMultipleObjects(2, handles.as_ptr(), 0, u32::MAX);
                    if waited == WAIT_OBJECT_0 || shutdown.load(Ordering::SeqCst) {
                        CancelIoEx(hpipe, &ov);
                        false
                    } else if waited == WAIT_OBJECT_0 + 1 {
                        let mut dummy = 0u32;
                        GetOverlappedResult(hpipe, &ov, &mut dummy, 1) != 0
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
        };

        if shutdown.load(Ordering::SeqCst) {
            // SAFETY: Clean shutdown before processing any request.
            unsafe {
                DisconnectNamedPipe(hpipe);
                CloseHandle(hpipe);
            }
            break;
        }

        if connected {
            let mut buf = [0u8; 64];
            let mut read = 0u32;
            // SAFETY: Valid overlapped `ReadFile` waited to completion via `GetOverlappedResult`.
            let ok = unsafe {
                ResetEvent(io_ev);
                let mut ov: OVERLAPPED = std::mem::zeroed();
                ov.hEvent = io_ev;
                let r = ReadFile(
                    hpipe,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut read,
                    &mut ov,
                );
                if r != 0 {
                    true
                } else if GetLastError() == ERROR_IO_PENDING {
                    GetOverlappedResult(hpipe, &ov, &mut read, 1) != 0
                } else {
                    false
                }
            };
            if ok {
                let cmd = String::from_utf8_lossy(&buf[..read as usize]);
                if cmd.trim().eq_ignore_ascii_case("SHOW") {
                    on_show();
                    let ack = b"OK\n";
                    let mut written = 0u32;
                    // SAFETY: Valid overlapped `WriteFile` waited to completion via `GetOverlappedResult`.
                    unsafe {
                        ResetEvent(io_ev);
                        let mut ov: OVERLAPPED = std::mem::zeroed();
                        ov.hEvent = io_ev;
                        let w =
                            WriteFile(hpipe, ack.as_ptr(), ack.len() as u32, &mut written, &mut ov);
                        if w == 0 && GetLastError() == ERROR_IO_PENDING {
                            let _ = GetOverlappedResult(hpipe, &ov, &mut written, 1);
                        }
                        FlushFileBuffers(hpipe);
                    }
                }
            }
        }

        // SAFETY: Cleanly disconnect and close the pipe instance before looping.
        unsafe {
            DisconnectNamedPipe(hpipe);
            CloseHandle(hpipe);
        }
    }

    // SAFETY: `io_ev` was created in this thread and is closed on exit.
    unsafe {
        CloseHandle(io_ev);
    }
}

/// Signal the already-running Zeno instance over its admin-only named pipe to bring its window forward.
#[cfg(windows)]
pub fn signal_existing_instance() -> bool {
    signal_pipe(PIPE_NAME, 12, 100)
}

#[cfg(not(windows))]
pub fn signal_existing_instance() -> bool {
    false
}

#[cfg(windows)]
pub fn signal_pipe(pipe_name: &str, attempts: usize, sleep_ms: u64) -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_NONE, OPEN_EXISTING, ReadFile, WriteFile,
    };

    let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
    for _ in 0..attempts {
        // SAFETY: Valid null-terminated UTF-16 pipe path.
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            let msg = b"SHOW\n";
            let mut written = 0u32;
            let mut ack = [0u8; 16];
            let mut read = 0u32;
            // SAFETY: Valid connected client pipe handle.
            let wrote = unsafe {
                WriteFile(
                    h,
                    msg.as_ptr(),
                    msg.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                )
            };
            let _ = unsafe {
                ReadFile(
                    h,
                    ack.as_mut_ptr(),
                    ack.len() as u32,
                    &mut read,
                    std::ptr::null_mut(),
                )
            };
            unsafe { CloseHandle(h) };
            return wrote != 0;
        }
        std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
    }
    false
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

    #[test]
    fn restricted_single_instance_mutex_excludes_and_releases_on_drop() {
        let name = format!("Local\\ZenoUnitMutex_{}", std::process::id());
        let guard1 = SingleInstanceGuard::try_acquire_named(&name)
            .expect("create mutex")
            .expect("first holder succeeds");
        assert!(
            SingleInstanceGuard::try_acquire_named(&name)
                .expect("second try")
                .is_none()
        );
        drop(guard1);
        let guard2 = SingleInstanceGuard::try_acquire_named(&name)
            .expect("re-acquire after drop")
            .expect("succeeds after first released");
        drop(guard2);
    }

    #[test]
    fn named_pipe_ipc_signals_running_instance_to_show() {
        let pipe = format!(r"\\.\pipe\ZenoUnitIpc_{}", std::process::id());
        let hit = Arc::new(AtomicBool::new(false));
        let hit_cb = Arc::clone(&hit);
        let server = SingleInstanceIpcServer::start_named(&pipe, move || {
            hit_cb.store(true, Ordering::SeqCst);
        })
        .expect("ipc server started");
        assert!(signal_pipe(&pipe, 10, 40));
        assert!(hit.load(Ordering::SeqCst));
        drop(server);
    }
}
