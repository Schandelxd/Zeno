//! Windows WinDivert backend, security/ACL helpers, setup/uninstall, and WinHttp speed test.
//!
//! # Safety
//! All `unsafe` FFI code is isolated in [`ffi`], [`security`], and [`speedtest_http`]
//! with `// SAFETY:` comments on every block.

pub mod backend;
pub mod downloader;
pub mod driver;
pub mod error;
pub mod ffi;
pub mod packet;
pub mod security;
pub mod setup;
pub mod speedtest_http;
pub mod tray;
pub mod window;

pub use backend::WinDivertBackend;
pub use error::WinError;
pub use security::{SingleInstanceGuard, is_safe_install_path, is_user_admin, relaunch_elevated};
pub use setup::{InstallRequest, SetupOps, install_atomic, uninstall_atomic};
pub use speedtest_http::run_https_speed_test;
pub use tray::{TrayEvent, TrayHandle};
pub use window::{
    browse_for_folder, drag_active_window, focus_existing_window, free_disk_space_bytes,
    is_windows_dark_theme,
};
