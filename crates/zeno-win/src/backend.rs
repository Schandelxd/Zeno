#![allow(unsafe_code)]

use crate::driver::{resolve_vendor_files, stop_windivert_service};
use crate::error::{Result, WinError};
use crate::ffi::{WinDivertHandle, WinDivertLib};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeno_core::backend::{BackendMetrics, DesyncBackend};
use zeno_core::strategy::{Strategy, build_goodbyedpi_args, format_active_flags};

/// Filter expression used by the independent WinDivert QUIC-drop handle.
pub const QUIC_DROP_FILTER: &str = "outbound and udp.DstPort == 443";

/// Windows Job Object wrapper configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// so all assigned child processes are automatically terminated by the kernel if
/// Zeno exits, crashes, or is killed.
pub struct KillOnCloseJob {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: Windows Job Object handles are kernel objects safe to send/close across threads.
#[cfg(windows)]
unsafe impl Send for KillOnCloseJob {}
#[cfg(windows)]
unsafe impl Sync for KillOnCloseJob {}

impl KillOnCloseJob {
    #[cfg(windows)]
    pub fn new() -> Result<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };

        // SAFETY: `CreateJobObjectW` creates an unnamed job object; `SetInformationJobObject` configures KILL_ON_JOB_CLOSE.
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return Err(WinError::Driver(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

            let ok = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                CloseHandle(handle);
                return Err(WinError::Driver(format!(
                    "SetInformationJobObject failed: {err}"
                )));
            }
            Ok(Self { handle })
        }
    }

    #[cfg(not(windows))]
    pub fn new() -> Result<Self> {
        Ok(Self {})
    }

    #[cfg(windows)]
    pub fn assign_child(&self, child: &Child) -> Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        let proc_handle = child.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        // SAFETY: `self.handle` is a valid Job Object and `proc_handle` is the live child process handle.
        let ok = unsafe { AssignProcessToJobObject(self.handle, proc_handle) };
        if ok == 0 {
            return Err(WinError::Driver(format!(
                "AssignProcessToJobObject failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn assign_child(&self, _child: &Child) -> Result<()> {
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for KillOnCloseJob {
    fn drop(&mut self) {
        // SAFETY: Closing the Job Object handle triggers `KILL_ON_JOB_CLOSE` for any assigned process.
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.handle);
        }
    }
}

/// Terminate any orphaned `goodbyedpi.exe` processes left over from an earlier run/crash.
#[cfg(windows)]
pub fn kill_stale_goodbyedpi() {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};

    // SAFETY: Standard Win32 ToolHelp process snapshot; every opened handle is closed.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return;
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
                if exe_name.eq_ignore_ascii_case("goodbyedpi.exe") {
                    let proc_h = OpenProcess(PROCESS_TERMINATE, 0, entry.th32ProcessID);
                    if !proc_h.is_null() {
                        let _ = TerminateProcess(proc_h, 1);
                        CloseHandle(proc_h);
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
}

#[cfg(not(windows))]
pub fn kill_stale_goodbyedpi() {}

/// Supervised GoodbyeDPI + WinDivert QUIC-drop backend implementing [`DesyncBackend`].
pub struct GoodbyeDpiBackend {
    running: Arc<AtomicBool>,
    strategy: Arc<RwLock<Strategy>>,
    errors: Arc<AtomicU64>,
    restarts: Arc<AtomicU64>,
    started_at: Option<Instant>,
    vendor_dir: PathBuf,
    job: Arc<Mutex<Option<KillOnCloseJob>>>,
    supervisor_handle: Option<JoinHandle<()>>,
    quic_stop: Arc<AtomicBool>,
    quic_handle: Option<JoinHandle<()>>,
}

impl GoodbyeDpiBackend {
    pub fn new(vendor_dir: PathBuf) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            strategy: Arc::new(RwLock::new(Strategy::default())),
            errors: Arc::new(AtomicU64::new(0)),
            restarts: Arc::new(AtomicU64::new(0)),
            started_at: None,
            vendor_dir,
            job: Arc::new(Mutex::new(None)),
            supervisor_handle: None,
            quic_stop: Arc::new(AtomicBool::new(false)),
            quic_handle: None,
        }
    }

    pub fn active_flags_summary(&self) -> String {
        let strat = self.strategy.read().map(|g| g.clone()).unwrap_or_default();
        format_active_flags(&strat)
    }

    fn spawn_goodbyedpi(
        vendor_dir: &PathBuf,
        strategy: &Strategy,
        job: &KillOnCloseJob,
    ) -> Result<Child> {
        let paths = resolve_vendor_files(vendor_dir)?;
        let args = build_goodbyedpi_args(strategy)
            .map_err(|e| WinError::Driver(format!("Invalid strategy flags: {e}")))?;

        let mut cmd = Command::new(&paths.goodbyedpi_path);
        cmd.args(&args)
            .current_dir(vendor_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd.spawn().map_err(|e| {
            let msg = if e.raw_os_error() == Some(5) || e.raw_os_error() == Some(225) {
                "Windows Security blocked goodbyedpi.exe. Allow it in Windows Security -> Protection history and try again.".to_owned()
            } else {
                format!("Failed to start GoodbyeDPI: {e}")
            };
            WinError::Driver(msg)
        })?;

        if let Err(e) = job.assign_child(&child) {
            // Do not leave an orphan process if job assignment fails
            let mut c = child;
            let _ = c.kill();
            let _ = c.wait();
            return Err(e);
        }

        tracing::info!("Started goodbyedpi.exe with flags: {}", args.join(" "));
        Ok(child)
    }

    fn start_quic_blocker(&mut self) {
        self.stop_quic_blocker();
        let Ok(paths) = resolve_vendor_files(&self.vendor_dir) else {
            return;
        };
        let stop_flag = Arc::new(AtomicBool::new(false));
        self.quic_stop = Arc::clone(&stop_flag);

        let dll_path = paths.dll_path;
        let errs = Arc::clone(&self.errors);
        let handle = thread::Builder::new()
            .name("zeno-quic-block".into())
            .spawn(move || {
                // Allow GoodbyeDPI a brief moment to initialize the WinDivert1.4 kernel driver first.
                thread::sleep(Duration::from_millis(120));
                if stop_flag.load(Ordering::Relaxed) {
                    return;
                }
                // SAFETY: `resolve_vendor_files` verified `WinDivert.dll`'s pinned SHA-256 digest above.
                let Ok(lib) = (unsafe { WinDivertLib::load(&dll_path) }) else {
                    errs.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!("Could not load WinDivert.dll for QUIC blocker");
                    return;
                };
                match WinDivertHandle::open_drop(&lib, QUIC_DROP_FILTER, 0) {
                    Ok(_drop_handle) => {
                        tracing::info!("QUIC blocker active ({QUIC_DROP_FILTER})");
                        while !stop_flag.load(Ordering::Relaxed) {
                            thread::sleep(Duration::from_millis(100));
                        }
                    }
                    Err(e) => {
                        errs.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!("Failed to open QUIC drop filter: {e}");
                    }
                }
            })
            .ok();
        self.quic_handle = handle;
    }

    fn stop_quic_blocker(&mut self) {
        self.quic_stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.quic_handle.take() {
            let _ = h.join();
        }
    }
}

impl DesyncBackend for GoodbyeDpiBackend {
    fn start(&mut self, strategy: &Strategy) -> zeno_core::Result<()> {
        if self.running.load(Ordering::SeqCst) {
            return Ok(());
        }

        // Validate strategy flags before touching processes or drivers
        let _ = build_goodbyedpi_args(strategy)?;

        {
            let mut guard = self
                .strategy
                .write()
                .map_err(|_| zeno_core::ZenoError::Strategy("Strategy lock poisoned".into()))?;
            *guard = strategy.clone();
        }

        kill_stale_goodbyedpi();
        stop_windivert_service();

        let job =
            KillOnCloseJob::new().map_err(|e| zeno_core::ZenoError::Strategy(e.to_string()))?;
        let child = Self::spawn_goodbyedpi(&self.vendor_dir, strategy, &job)
            .map_err(|e| zeno_core::ZenoError::Strategy(e.to_string()))?;

        if let Ok(mut guard) = self.job.lock() {
            *guard = Some(job);
        }

        self.running.store(true, Ordering::SeqCst);
        self.started_at = Some(Instant::now());

        if strategy.block_quic {
            self.start_quic_blocker();
        }

        let running = Arc::clone(&self.running);
        let strat_arc = Arc::clone(&self.strategy);
        let vendor_dir = self.vendor_dir.clone();
        let job_arc = Arc::clone(&self.job);
        let errs_arc = Arc::clone(&self.errors);
        let restarts_arc = Arc::clone(&self.restarts);

        let sup = thread::Builder::new()
            .name("zeno-gdpi-supervisor".into())
            .spawn(move || {
                let mut child = child;
                let mut rapid_crashes = 0u32;
                let mut last_crash = Instant::now();

                while running.load(Ordering::Relaxed) {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            if !running.load(Ordering::Relaxed) {
                                break;
                            }
                            errs_arc.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!("goodbyedpi.exe exited unexpectedly: {status}");

                            if last_crash.elapsed() > Duration::from_secs(15) {
                                rapid_crashes = 0;
                            }
                            rapid_crashes += 1;
                            last_crash = Instant::now();
                            if rapid_crashes > 5 {
                                tracing::error!(
                                    "goodbyedpi.exe crashed repeatedly; stopping supervisor"
                                );
                                running.store(false, Ordering::SeqCst);
                                break;
                            }

                            thread::sleep(Duration::from_millis(400));
                            if !running.load(Ordering::Relaxed) {
                                break;
                            }

                            let strat = strat_arc.read().map(|g| g.clone()).unwrap_or_default();
                            let guard = job_arc.lock().ok();
                            if let Some(ref g) = guard
                                && let Some(ref j) = **g
                            {
                                match Self::spawn_goodbyedpi(&vendor_dir, &strat, j) {
                                    Ok(new_child) => {
                                        restarts_arc.fetch_add(1, Ordering::Relaxed);
                                        child = new_child;
                                    }
                                    Err(e) => {
                                        tracing::error!("Failed to restart goodbyedpi.exe: {e}");
                                        running.store(false, Ordering::SeqCst);
                                        break;
                                    }
                                }
                            } else {
                                break;
                            }
                        }
                        Ok(None) => {
                            thread::sleep(Duration::from_millis(150));
                        }
                        Err(e) => {
                            tracing::warn!("Error polling goodbyedpi.exe: {e}");
                            thread::sleep(Duration::from_millis(200));
                        }
                    }
                }

                let _ = child.kill();
                let _ = child.wait();
            })
            .map_err(zeno_core::ZenoError::Io)?;

        self.supervisor_handle = Some(sup);
        Ok(())
    }

    fn stop(&mut self) -> zeno_core::Result<()> {
        self.running.store(false, Ordering::SeqCst);
        self.stop_quic_blocker();
        // Dropping the Job Object immediately terminates goodbyedpi.exe via KILL_ON_JOB_CLOSE
        if let Ok(mut guard) = self.job.lock() {
            *guard = None;
        }
        if let Some(handle) = self.supervisor_handle.take() {
            let _ = handle.join();
        }
        kill_stale_goodbyedpi();
        stop_windivert_service();
        self.started_at = None;
        Ok(())
    }

    fn apply(&mut self, strategy: &Strategy) -> zeno_core::Result<()> {
        let was_running = self.is_running();
        if was_running {
            self.stop()?;
            self.start(strategy)?;
        } else {
            let mut guard = self
                .strategy
                .write()
                .map_err(|_| zeno_core::ZenoError::Strategy("Strategy lock poisoned".into()))?;
            *guard = strategy.clone();
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn metrics(&self) -> BackendMetrics {
        BackendMetrics {
            packets_processed: self.restarts.load(Ordering::Relaxed),
            hellos_desynchronized: 0,
            errors: self.errors.load(Ordering::Relaxed),
            uptime_secs: self.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
        }
    }
}

impl Drop for GoodbyeDpiBackend {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl From<WinError> for zeno_core::ZenoError {
    fn from(err: WinError) -> Self {
        zeno_core::ZenoError::Strategy(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_drop_filter_targets_outbound_udp_443() {
        assert_eq!(QUIC_DROP_FILTER, "outbound and udp.DstPort == 443");
    }

    #[test]
    #[cfg(windows)]
    fn job_object_kills_child_when_dropped() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let job = KillOnCloseJob::new().expect("create job object");
        let mut child = Command::new("cmd")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn dummy child");
        job.assign_child(&child).expect("assign child to job");

        // Confirm child is alive
        assert!(child.try_wait().unwrap().is_none());

        // Drop the Job Object handle -> kernel must kill child immediately
        drop(job);

        let mut exited = false;
        for _ in 0..30 {
            if child.try_wait().unwrap().is_some() {
                exited = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(exited, "Child process was not killed on Job Object close");
    }

    #[test]
    fn tampered_goodbyedpi_refuses_to_start() {
        let dir = std::env::temp_dir().join("zeno_backend_tamper_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("goodbyedpi.exe"), b"not-valid").unwrap();
        std::fs::write(dir.join("WinDivert.dll"), b"not-valid").unwrap();
        std::fs::write(dir.join("WinDivert64.sys"), b"not-valid").unwrap();

        let mut backend = GoodbyeDpiBackend::new(dir.clone());
        let res = backend.start(&Strategy::default());
        assert!(res.is_err());
        assert!(!backend.is_running());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
