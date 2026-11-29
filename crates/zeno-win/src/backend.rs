#![allow(unsafe_code)]

use crate::driver::{resolve_vendor_files, stop_windivert_service};
use crate::error::{Result, WinError};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use zeno_core::backend::{BackendMetrics, DesyncBackend};
use zeno_core::strategy::{Strategy, build_goodbyedpi_args, format_active_flags};

/// Windows Job Object wrapper configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// so `goodbyedpi.exe` is guaranteed to terminate immediately if Zeno exits,
/// crashes, or is terminated.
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

fn spawn_output_reader<R: Read + Send + 'static>(
    stream: R,
    gen_id: u64,
    active_gen: Arc<AtomicU64>,
    confirmed: Arc<AtomicBool>,
    log_queue: Arc<Mutex<VecDeque<String>>>,
) {
    thread::spawn(move || {
        let reader = BufReader::new(stream);
        for line in reader.split(b'\n') {
            let Ok(bytes) = line else { break };
            if active_gen.load(Ordering::Relaxed) != gen_id {
                break;
            }
            let text = String::from_utf8_lossy(&bytes).trim_end().to_string();
            if text.is_empty() {
                continue;
            }
            if text.contains("Filter activated") {
                confirmed.store(true, Ordering::SeqCst);
            }
            if let Ok(mut q) = log_queue.lock() {
                if q.len() >= 200 {
                    q.pop_front();
                }
                q.push_back(format!("gdpi| {text}"));
            }
        }
    });
}

/// Sidestep-model supervised GoodbyeDPI v0.2.3rc3-2 backend implementing [`DesyncBackend`].
/// Reads live stdout/stderr, confirms `"Filter activated"` (or 1500 ms survival),
/// and places every child process in a `KILL_ON_JOB_CLOSE` Job Object.
pub struct GoodbyeDpiBackend {
    vendor_dir: PathBuf,
    strategy: Arc<RwLock<Strategy>>,
    child: Mutex<Option<Child>>,
    job: Mutex<Option<KillOnCloseJob>>,
    generation: Arc<AtomicU64>,
    confirmed: Arc<AtomicBool>,
    errors: Arc<AtomicU64>,
    started_at: Option<Instant>,
    output_lines: Arc<Mutex<VecDeque<String>>>,
}

impl GoodbyeDpiBackend {
    pub fn new(vendor_dir: PathBuf) -> Self {
        Self {
            vendor_dir,
            strategy: Arc::new(RwLock::new(Strategy::default())),
            child: Mutex::new(None),
            job: Mutex::new(None),
            generation: Arc::new(AtomicU64::new(0)),
            confirmed: Arc::new(AtomicBool::new(false)),
            errors: Arc::new(AtomicU64::new(0)),
            started_at: None,
            output_lines: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub fn active_flags_summary(&self) -> String {
        let strat = self.strategy.read().map(|g| g.clone()).unwrap_or_default();
        format_active_flags(&strat)
    }

    pub fn child_pid(&self) -> Option<u32> {
        self.child
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.id()))
    }

    /// True once `goodbyedpi.exe` printed `"Filter activated"` or stayed alive >= 1500 ms.
    pub fn is_confirmed(&self) -> bool {
        if self.confirmed.load(Ordering::SeqCst) {
            return true;
        }
        if self.is_running()
            && self
                .started_at
                .is_some_and(|t| t.elapsed() >= Duration::from_millis(1500))
        {
            self.confirmed.store(true, Ordering::SeqCst);
            return true;
        }
        false
    }

    /// Drain buffered stdout/stderr lines from `goodbyedpi.exe`.
    pub fn drain_output(&self) -> Vec<String> {
        self.output_lines
            .lock()
            .map(|mut q| q.drain(..).collect())
            .unwrap_or_default()
    }

    /// Non-blocking liveness poll matching Sidestep's `Engine::poll`.
    /// Returns `Some(reason)` if `goodbyedpi.exe` exited on its own.
    pub fn poll_exited(&mut self) -> Option<String> {
        let mut guard = self.child.lock().ok()?;
        let child = guard.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                let pid = child.id();
                *guard = None;
                self.started_at = None;
                self.confirmed.store(false, Ordering::SeqCst);
                self.errors.fetch_add(1, Ordering::Relaxed);
                Some(format!("goodbyedpi (PID {pid}) exited: {status}"))
            }
            Ok(None) => None,
            Err(e) => Some(format!("could not query goodbyedpi status: {e}")),
        }
    }
}

impl DesyncBackend for GoodbyeDpiBackend {
    fn start(&mut self, strategy: &Strategy) -> zeno_core::Result<()> {
        let _ = self.stop();

        let args = build_goodbyedpi_args(strategy)?;
        let paths = resolve_vendor_files(&self.vendor_dir)
            .map_err(|e| zeno_core::ZenoError::Strategy(e.to_string()))?;

        if let Ok(mut guard) = self.strategy.write() {
            *guard = strategy.clone();
        }

        kill_stale_goodbyedpi();
        stop_windivert_service();

        let job =
            KillOnCloseJob::new().map_err(|e| zeno_core::ZenoError::Strategy(e.to_string()))?;

        let mut cmd = Command::new(&paths.goodbyedpi_path);
        cmd.args(&args)
            .current_dir(&self.vendor_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| {
            let msg = if e.raw_os_error() == Some(5) || e.raw_os_error() == Some(225) {
                "Windows Security blocked goodbyedpi.exe. Allow it in Windows Security -> Protection history and try again.".to_owned()
            } else if e.raw_os_error() == Some(740) {
                "Administrator permission is required to start goodbyedpi.exe.".to_owned()
            } else {
                format!("Failed to start goodbyedpi.exe: {e}")
            };
            zeno_core::ZenoError::Strategy(msg)
        })?;

        if let Err(e) = job.assign_child(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(zeno_core::ZenoError::Strategy(e.to_string()));
        }

        let gen_id = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.confirmed.store(false, Ordering::SeqCst);

        if let Some(out) = child.stdout.take() {
            spawn_output_reader(
                out,
                gen_id,
                Arc::clone(&self.generation),
                Arc::clone(&self.confirmed),
                Arc::clone(&self.output_lines),
            );
        }
        if let Some(err) = child.stderr.take() {
            spawn_output_reader(
                err,
                gen_id,
                Arc::clone(&self.generation),
                Arc::clone(&self.confirmed),
                Arc::clone(&self.output_lines),
            );
        }

        if let Ok(mut guard) = self.child.lock() {
            *guard = Some(child);
        }
        if let Ok(mut guard) = self.job.lock() {
            *guard = Some(job);
        }
        self.started_at = Some(Instant::now());
        tracing::info!("Started goodbyedpi.exe with flags: {}", args.join(" "));
        Ok(())
    }

    fn stop(&mut self) -> zeno_core::Result<()> {
        self.generation.fetch_add(1, Ordering::SeqCst);
        self.confirmed.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = self.child.lock()
            && let Some(mut c) = guard.take()
        {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Ok(mut guard) = self.job.lock() {
            *guard = None;
        }
        kill_stale_goodbyedpi();
        stop_windivert_service();
        self.started_at = None;
        Ok(())
    }

    fn apply(&mut self, strategy: &Strategy) -> zeno_core::Result<()> {
        if self.is_running() {
            self.stop()?;
            self.start(strategy)?;
        } else if let Ok(mut guard) = self.strategy.write() {
            *guard = strategy.clone();
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.child.lock().ok().is_some_and(|g| g.is_some())
    }

    fn metrics(&self) -> BackendMetrics {
        BackendMetrics {
            packets_processed: self.child_pid().map(u64::from).unwrap_or(0),
            hellos_desynchronized: u64::from(self.confirmed.load(Ordering::Relaxed)),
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

        assert!(child.try_wait().unwrap().is_none());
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
