//! Windows GoodbyeDPI + WinDivert backend, security/ACL helpers, setup/uninstall,
//! Sidestep-compatible TLS probe + WinHTTP diagnostics, and system tray integration.
//!
//! # Safety
//! All `unsafe` FFI code is isolated in [`backend`], [`driver`], [`ffi`], [`network`],
//! [`security`], and [`speedtest_http`] with `// SAFETY:` comments on every block.

pub mod backend;
pub mod downloader;
pub mod driver;
pub mod error;
pub mod ffi;
pub mod network;
pub mod security;
pub mod setup;
pub mod speedtest_http;
pub mod tray;
pub mod window;

pub use backend::{GoodbyeDpiBackend, KillOnCloseJob, kill_stale_goodbyedpi};
pub use driver::ensure_embedded_vendor_files;
pub use error::WinError;
pub use network::{
    check_dns_for_host, check_poisoned_ip, current_utc_iso, diagnose_site, probe_site_sidestep,
    probe_sites_https_parallel, windows_os_summary,
};
pub use security::{
    SingleInstanceGuard, SingleInstanceIpcServer, close_legacy_unelevated_zeno,
    is_safe_install_path, is_user_admin, relaunch_elevated, signal_existing_instance,
};
pub use setup::{InstallRequest, SetupOps, install_atomic, uninstall_atomic};
pub use speedtest_http::run_https_speed_test;
pub use tray::{TrayEvent, TrayHandle};
pub use window::{
    browse_for_folder, drag_active_window, focus_existing_window, free_disk_space_bytes,
    is_windows_dark_theme, launch_executable,
};
