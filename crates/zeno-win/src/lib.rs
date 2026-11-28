//! Windows WinDivert backend for Zeno desync engine.
//!
//! # Safety
//! This crate contains unsafe FFI code isolated in the [`ffi`] module.
//! All unsafe blocks have `// SAFETY:` comments.

pub mod backend;
pub mod driver;
pub mod error;
pub mod ffi;
pub mod packet;

pub use backend::WinDivertBackend;
pub use error::WinError;
