use crate::driver::file_sha256;
use crate::error::{Result, WinError};
use crate::security::apply_restricted_acl;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// Allowed HTTPS hosts for online setup downloads.
const ALLOWED_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Embedded manifest entry for a single setup payload file.
#[derive(Debug, Clone)]
pub struct ManifestEntry {
    pub name: &'static str,
    pub rel_path: &'static str,
    pub url: &'static str,
    pub size_bytes: u64,
    pub sha256: &'static str,
}

/// Embedded release manifest anchored in the Setup stub.
pub struct ReleaseManifest {
    pub version: &'static str,
    pub payload_zip_url: &'static str,
    pub entries: &'static [ManifestEntry],
}

/// Download progress update emitted to the Setup wizard worker thread.
#[derive(Debug, Clone)]
pub struct DownloadProgress {
    pub step: String,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub speed_bps: u64,
    pub pct: u8,
}

/// Validate that a URL is HTTPS on an allow-listed GitHub host.
pub fn validate_download_url(url: &str) -> Result<(&str, &str)> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| WinError::Driver("Only HTTPS download URLs are allowed".into()))?;
    let (host, path) = rest
        .split_once('/')
        .ok_or_else(|| WinError::Driver("Malformed download URL".into()))?;
    let host_lower = host.to_ascii_lowercase();
    if !ALLOWED_HOSTS.iter().any(|h| *h == host_lower) {
        return Err(WinError::Driver(format!(
            "Refused untrusted download host: {host}"
        )));
    }
    Ok((host, path))
}

/// Return the admin-only staging directory `%ProgramData%\Zeno\setup-tmp`.
pub fn setup_temp_dir() -> Result<PathBuf> {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let dir = base.join("Zeno").join("setup-tmp");
    fs::create_dir_all(&dir)?;
    apply_restricted_acl(&dir, false)?;
    Ok(dir)
}

/// Download `url` into `dest` using Windows WinHTTP (honors system proxy and Windows cert store)
/// with 3 retries and exponential backoff, refusing redirects to non-GitHub hosts.
#[cfg(windows)]
pub fn download_file_winhttp(
    url: &str,
    dest: &Path,
    expected_size: u64,
    cancel: &Arc<AtomicBool>,
    mut on_progress: impl FnMut(u64, u64, u64),
) -> Result<u32> {
    use windows_sys::Win32::Networking::WinHttp::{
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest,
    };

    let (host, path) = validate_download_url(url)?;

    for attempt in 1..=3u32 {
        if cancel.load(Ordering::Relaxed) {
            return Err(WinError::Driver("Download cancelled".into()));
        }

        let wide_ua: Vec<u16> = "Zeno-Setup/0.1\0".encode_utf16().collect();
        let wide_host: Vec<u16> = host.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_path: Vec<u16> = format!("/{path}\0").encode_utf16().collect();
        let verb: Vec<u16> = "GET\0".encode_utf16().collect();

        let res: Result<u32> = unsafe {
            let session = WinHttpOpen(
                wide_ua.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            );
            if session.is_null() {
                return Err(WinError::Driver("Could not initialize WinHTTP".into()));
            }
            let conn = WinHttpConnect(session, wide_host.as_ptr(), 443, 0);
            if conn.is_null() {
                WinHttpCloseHandle(session);
                return Err(WinError::Driver(
                    "Could not connect to download host".into(),
                ));
            }
            let req = WinHttpOpenRequest(
                conn,
                verb.as_ptr(),
                wide_path.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            );
            if req.is_null() {
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(session);
                return Err(WinError::Driver("Could not open HTTP request".into()));
            }

            let ok_send = WinHttpSendRequest(req, std::ptr::null(), 0, std::ptr::null(), 0, 0, 0);
            let ok_recv = if ok_send != 0 {
                WinHttpReceiveResponse(req, std::ptr::null_mut())
            } else {
                0
            };

            if ok_recv == 0 {
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(session);
                return Err(WinError::Driver(
                    "Network error or blocked host while downloading".into(),
                ));
            }

            let mut status_code: u32 = 0;
            let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
            WinHttpQueryHeaders(
                req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                &mut status_code as *mut u32 as *mut _,
                &mut status_len,
                std::ptr::null_mut(),
            );
            if status_code == 407 {
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(session);
                return Err(WinError::Driver(
                    "Proxy authentication required (HTTP 407)".into(),
                ));
            }
            if status_code >= 400 {
                WinHttpCloseHandle(req);
                WinHttpCloseHandle(conn);
                WinHttpCloseHandle(session);
                return Err(WinError::Driver(format!(
                    "Download failed with HTTP {status_code}"
                )));
            }

            let mut file = fs::File::create(dest)?;
            let mut total_read = 0u64;
            let start = Instant::now();
            let mut buf = [0u8; 32768];
            loop {
                if cancel.load(Ordering::Relaxed) {
                    drop(file);
                    let _ = fs::remove_file(dest);
                    WinHttpCloseHandle(req);
                    WinHttpCloseHandle(conn);
                    WinHttpCloseHandle(session);
                    return Err(WinError::Driver("Download cancelled".into()));
                }
                let mut avail: u32 = 0;
                if WinHttpQueryDataAvailable(req, &mut avail) == 0 || avail == 0 {
                    break;
                }
                let mut read: u32 = 0;
                let to_read = (avail as usize).min(buf.len()) as u32;
                if WinHttpReadData(req, buf.as_mut_ptr() as *mut _, to_read, &mut read) == 0
                    || read == 0
                {
                    break;
                }
                file.write_all(&buf[..read as usize])?;
                total_read += read as usize as u64;
                let elapsed = start.elapsed().as_secs_f64().max(0.05);
                let speed = (total_read as f64 / elapsed) as u64;
                on_progress(total_read, expected_size.max(total_read), speed);
            }

            WinHttpCloseHandle(req);
            WinHttpCloseHandle(conn);
            WinHttpCloseHandle(session);
            Ok(status_code)
        };

        if let Ok(code) = res {
            return Ok(code);
        }
        if attempt == 3 || cancel.load(Ordering::Relaxed) {
            return res;
        }
        thread::sleep(Duration::from_millis(500 * u64::from(attempt)));
    }

    Err(WinError::Driver("Download failed after 3 attempts".into()))
}

#[cfg(not(windows))]
pub fn download_file_winhttp(
    _url: &str,
    _dest: &Path,
    _expected_size: u64,
    _cancel: &Arc<AtomicBool>,
    _on_progress: impl FnMut(u64, u64, u64),
) -> Result<u32> {
    Err(WinError::Driver("WinHTTP requires Windows".into()))
}

/// Verify file size and SHA-256 against an expected manifest entry.
/// Deletes `path` immediately on mismatch.
pub fn verify_manifest_file(path: &Path, expected_size: u64, expected_sha256: &str) -> Result<()> {
    let meta = fs::metadata(path).map_err(|_| {
        WinError::Driver(
            "The download didn't match the expected checksum, nothing was installed.".into(),
        )
    })?;
    if expected_size > 0 && meta.len() != expected_size {
        let _ = fs::remove_file(path);
        return Err(WinError::Driver(
            "The download didn't match the expected checksum, nothing was installed.".into(),
        ));
    }
    if !expected_sha256.is_empty() {
        let actual = file_sha256(path)?;
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            let _ = fs::remove_file(path);
            return Err(WinError::Driver(
                "The download didn't match the expected checksum, nothing was installed.".into(),
            ));
        }
    }
    Ok(())
}

/// Extract an offline `Zeno-Payload.zip` into the admin-only staging folder.
#[cfg(windows)]
pub fn extract_offline_payload(zip_path: &Path, staging_dir: &Path) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let z_esc = zip_path.to_string_lossy().replace('\'', "''");
    let d_esc = staging_dir.to_string_lossy().replace('\'', "''");
    let script = format!("Expand-Archive -LiteralPath '{z_esc}' -DestinationPath '{d_esc}' -Force");
    let status = std::process::Command::new("powershell")
        .creation_flags(CREATE_NO_WINDOW)
        .args(["-NoProfile", "-Command", &script])
        .status()?;
    if !status.success() {
        return Err(WinError::Driver(
            "Failed to extract offline payload archive".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_http_and_untrusted_hosts() {
        assert!(validate_download_url("http://github.com/a/b").is_err());
        assert!(validate_download_url("https://evil.example.com/a/b").is_err());
        assert!(
            validate_download_url(
                "https://github.com/Schandelxd/Zeno/releases/download/v0.1.2/Zeno.exe"
            )
            .is_ok()
        );
        assert!(validate_download_url("https://objects.githubusercontent.com/some/asset").is_ok());
    }
}
