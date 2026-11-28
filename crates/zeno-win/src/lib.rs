//! Windows WinDivert backend, security/ACL helpers, setup/uninstall, and WinHttp speed test.
//!
//! # Safety
//! All `unsafe` FFI code is isolated in [`ffi`], [`security`], and [`speedtest_http`]
//! with `// SAFETY:` comments on every block.

pub mod backend;
pub mod driver;
pub mod error;
pub mod ffi;
pub mod packet;
pub mod security;
pub mod setup;
pub mod speedtest_http;

pub use backend::WinDivertBackend;
pub use error::WinError;
pub use security::{SingleInstanceGuard, is_safe_install_path, is_user_admin, relaunch_elevated};
pub use setup::{InstallRequest, SetupOps, install_atomic, uninstall_atomic};
pub use speedtest_http::run_https_speed_test;
