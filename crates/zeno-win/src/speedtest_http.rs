use crate::error::{Result, WinError};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeno_core::config::validate_hostname;
use zeno_core::speedtest::{MAX_SPEED_TEST_BYTES, MAX_SPEED_TEST_SECS, SpeedTestResult};

/// Run a bounded, user-initiated HTTPS speed test against `host` (e.g. `speed.cloudflare.com`).
/// Uses Windows WinHTTP with OS certificate validation always enabled.
/// Never sends cookies, identifiers, or account data.
#[cfg(windows)]
pub fn run_https_speed_test(
    host: &str,
    cancel: &Arc<AtomicBool>,
    mut on_phase: impl FnMut(&str, u8),
) -> Result<SpeedTestResult> {
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WinHttpCloseHandle,
        WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest,
    };

    let clean_host = validate_hostname(host)?;
    let wide_ua: Vec<u16> = "Zeno/0.1\0".encode_utf16().collect();
    let wide_host: Vec<u16> = clean_host
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(MAX_SPEED_TEST_SECS);

    // SAFETY: WinHTTP session, connection, and request handles are checked for null and closed cleanly.
    unsafe {
        let session = WinHttpOpen(
            wide_ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        );
        if session.is_null() {
            return Err(WinError::Driver("Couldn't reach the test server".into()));
        }

        let conn = WinHttpConnect(session, wide_host.as_ptr(), 443, 0);
        if conn.is_null() {
            WinHttpCloseHandle(session);
            return Err(WinError::Driver("Couldn't reach the test server".into()));
        }

        // 1. Ping phase: small HTTPS GET /__down?bytes=0
        on_phase("Testing ping…", 20);
        let ping_start = Instant::now();
        let ping_path: Vec<u16> = "/__down?bytes=0\0".encode_utf16().collect();
        let get_verb: Vec<u16> = "GET\0".encode_utf16().collect();
        let req_ping = WinHttpOpenRequest(
            conn,
            get_verb.as_ptr(),
            ping_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if req_ping.is_null()
            || WinHttpSendRequest(req_ping, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) == 0
            || WinHttpReceiveResponse(req_ping, std::ptr::null_mut()) == 0
        {
            if !req_ping.is_null() {
                WinHttpCloseHandle(req_ping);
            }
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err(WinError::Driver("Couldn't reach the test server".into()));
        }
        let ping_ms = ping_start.elapsed().as_millis().max(1) as u64;
        WinHttpCloseHandle(req_ping);

        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err(WinError::Driver("Test stopped".into()));
        }

        // 2. Download phase: /__down?bytes=10000000 (10 MB, bounded by MAX_SPEED_TEST_BYTES & deadline)
        on_phase("Testing download…", 55);
        let dl_path: Vec<u16> = "/__down?bytes=10000000\0".encode_utf16().collect();
        let req_dl = WinHttpOpenRequest(
            conn,
            get_verb.as_ptr(),
            dl_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        let mut dl_bytes = 0usize;
        let dl_start = Instant::now();
        if !req_dl.is_null()
            && WinHttpSendRequest(req_dl, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0) != 0
            && WinHttpReceiveResponse(req_dl, std::ptr::null_mut()) != 0
        {
            let mut buf = [0u8; 32768];
            let mut read: u32 = 0;
            while dl_bytes < MAX_SPEED_TEST_BYTES
                && !cancel.load(Ordering::Relaxed)
                && Instant::now() < deadline
            {
                if WinHttpReadData(
                    req_dl,
                    buf.as_mut_ptr() as *mut _,
                    buf.len() as u32,
                    &mut read,
                ) == 0
                    || read == 0
                {
                    break;
                }
                dl_bytes += read as usize;
            }
        }
        if !req_dl.is_null() {
            WinHttpCloseHandle(req_dl);
        }
        let dl_secs = dl_start.elapsed().as_secs_f64().max(0.001);
        let down_mbps = (dl_bytes as f64 * 8.0) / (dl_secs * 1_000_000.0);

        if cancel.load(Ordering::Relaxed) {
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            return Err(WinError::Driver("Test stopped".into()));
        }

        // 3. Upload phase: POST /__up with 2 MB zero payload
        on_phase("Testing upload…", 85);
        let up_path: Vec<u16> = "/__up\0".encode_utf16().collect();
        let post_verb: Vec<u16> = "POST\0".encode_utf16().collect();
        let payload = vec![0u8; 2 * 1024 * 1024];
        let req_up = WinHttpOpenRequest(
            conn,
            post_verb.as_ptr(),
            up_path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        let up_start = Instant::now();
        let mut up_bytes = 0usize;
        if !req_up.is_null()
            && WinHttpSendRequest(
                req_up,
                std::ptr::null(),
                0,
                payload.as_ptr() as *const _,
                payload.len() as u32,
                payload.len() as u32,
                0,
            ) != 0
            && WinHttpReceiveResponse(req_up, std::ptr::null_mut()) != 0
        {
            up_bytes = payload.len();
        }
        if !req_up.is_null() {
            WinHttpCloseHandle(req_up);
        }
        let up_secs = up_start.elapsed().as_secs_f64().max(0.001);
        let up_mbps = (up_bytes as f64 * 8.0) / (up_secs * 1_000_000.0);

        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);

        Ok(SpeedTestResult {
            down_mbps,
            up_mbps,
            ping_ms,
        })
    }
}

#[cfg(not(windows))]
pub fn run_https_speed_test(
    _host: &str,
    _cancel: &Arc<AtomicBool>,
    _on_phase: impl FnMut(&str, u8),
) -> Result<SpeedTestResult> {
    Err(WinError::Driver("Speed test requires Windows".into()))
}
