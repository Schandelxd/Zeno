//! Minimal WinDivert FFI bindings.
//!
//! All unsafe code in this crate is concentrated here with `// SAFETY:` comments.
//! The [`WinDivertLib`] struct dynamically loads `WinDivert.dll` at runtime and
//! exposes its functions through typed function pointers.  [`WinDivertHandle`]
//! wraps the raw handle and provides a safe interface for packet capture/inject.

#![allow(unsafe_code)]
#![allow(non_snake_case)]
#![allow(non_camel_case_types)]

use std::ffi::{CString, c_void};
use std::os::raw::c_char;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use crate::error::{Result, WinError};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Opaque handle type matching WinDivert's `HANDLE`.
pub type HANDLE = *mut c_void;

/// Sentinel returned by `WinDivertOpen` on failure.
pub const INVALID_HANDLE: HANDLE = -1isize as HANDLE;

/// Network layer — the only layer Zeno uses.
pub const WINDIVERT_LAYER_NETWORK: u32 = 0;

/// Pass-through flag: copy packets without dropping them.
pub const WINDIVERT_FLAG_SNIFF: u64 = 1;

/// Drop-only flag: silently drop matching packets.
pub const WINDIVERT_FLAG_DROP: u64 = 2;

// ---------------------------------------------------------------------------
// Address structs
// ---------------------------------------------------------------------------

/// Per-packet metadata returned by `WinDivertRecv` (exact 80-byte WinDivert 2.2 ABI).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WINDIVERT_ADDRESS {
    /// High-resolution timestamp.
    pub timestamp: i64,
    /// Packed bitfield: Layer:8 | Event:8 | Sniffed:1 | Outbound:1 | Loopback:1 |
    /// Impostor:1 | IPv6:1 | IPChecksum:1 | TCPChecksum:1 | UDPChecksum:1 | Reserved1:8.
    pub bitfield: u32,
    /// Reserved2.
    pub reserved2: u32,
    /// Union payload (64 bytes in WinDivert 2.x; Network is first 8 bytes).
    pub union_data: [u8; 64],
}

impl Default for WINDIVERT_ADDRESS {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bitfield: 0,
            reserved2: 0,
            union_data: [0u8; 64],
        }
    }
}

impl WINDIVERT_ADDRESS {
    /// Returns `true` when the `Outbound` bit (bit 17) is set.
    #[inline]
    pub fn is_outbound(&self) -> bool {
        (self.bitfield & (1 << 17)) != 0
    }

    /// Set or clear the `Outbound` bit (bit 17).
    #[inline]
    pub fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.bitfield |= 1 << 17;
        } else {
            self.bitfield &= !(1 << 17);
        }
    }

    /// Set or clear the `Impostor` bit (bit 19).
    #[inline]
    pub fn set_impostor(&mut self, impostor: bool) {
        if impostor {
            self.bitfield |= 1 << 19;
        } else {
            self.bitfield &= !(1 << 19);
        }
    }

    /// Clear `IPChecksum` (bit 21) and `TCPChecksum` (bit 22) offload flags so the
    /// NIC transmits our exact software TCP checksum without overwriting it.
    #[inline]
    pub fn clear_tcp_checksum_offload(&mut self) {
        self.bitfield &= !(1 << 22);
    }
}

// ---------------------------------------------------------------------------
// Function-pointer types (resolved at runtime via GetProcAddress)
// ---------------------------------------------------------------------------

pub type WinDivertOpenFn =
    unsafe extern "C" fn(filter: *const c_char, layer: u32, priority: i16, flags: u64) -> HANDLE;

pub type WinDivertCloseFn = unsafe extern "C" fn(handle: HANDLE) -> i32;

pub type WinDivertRecvFn = unsafe extern "C" fn(
    handle: HANDLE,
    packet: *mut u8,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut WINDIVERT_ADDRESS,
) -> i32;

pub type WinDivertSendFn = unsafe extern "C" fn(
    handle: HANDLE,
    packet: *const u8,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const WINDIVERT_ADDRESS,
) -> i32;

pub type WinDivertHelperCalcChecksumsFn = unsafe extern "C" fn(
    packet: *mut u8,
    packet_len: u32,
    addr: *mut WINDIVERT_ADDRESS,
    flags: u64,
) -> i32;

// ---------------------------------------------------------------------------
// WinDivertLib — dynamically loaded DLL
// ---------------------------------------------------------------------------

/// A loaded instance of `WinDivert.dll` with resolved function pointers.
pub struct WinDivertLib {
    /// Keep the module handle alive for the lifetime of this struct.
    _lib: windows_sys::Win32::Foundation::HMODULE,
    /// `WinDivertOpen`
    pub open: WinDivertOpenFn,
    /// `WinDivertClose`
    pub close: WinDivertCloseFn,
    /// `WinDivertRecv`
    pub recv: WinDivertRecvFn,
    /// `WinDivertSend`
    pub send: WinDivertSendFn,
    /// `WinDivertHelperCalcChecksums`
    pub calc_checksums: WinDivertHelperCalcChecksumsFn,
}

// SAFETY: The DLL functions operate on caller-provided buffers and handles;
// they do not use thread-local state. Concurrent access is serialised via the
// WinDivertHandle wrapper (which is !Sync by default through the raw HANDLE).
unsafe impl Send for WinDivertLib {}
unsafe impl Sync for WinDivertLib {}

impl WinDivertLib {
    /// Dynamically load `WinDivert.dll` from `path` and resolve all required
    /// exports.
    ///
    /// # Safety
    ///
    /// The caller **must** verify the DLL's SHA-256 digest before invoking this
    /// function.  Loading an untrusted DLL runs arbitrary code in-process.
    pub unsafe fn load(path: &Path) -> Result<Self> {
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_WITH_ALTERED_SEARCH_PATH,
            LoadLibraryExW, SetDefaultDllDirectories,
        };

        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // SAFETY: Restricts default DLL search to System32 (never CWD or PATH),
        // then loads the SHA-256-verified WinDivert DLL by full path.
        let lib = unsafe {
            let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
            LoadLibraryExW(
                wide_path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            )
        };
        if lib.is_null() {
            return Err(WinError::WinDivert(format!(
                "Failed to load WinDivert.dll: {}",
                std::io::Error::last_os_error()
            )));
        }

        /// Resolve a single exported function by ASCII name.
        ///
        /// # Safety
        ///
        /// The transmuted function pointer must match the ABI of the named
        /// export.  All signatures here are taken from the WinDivert 2.x header.
        macro_rules! load_fn {
            ($lib:expr, $name:literal, $ty:ty) => {{
                let name_bytes: &[u8] = concat!($name, "\0").as_bytes();
                // SAFETY: `lib` is a valid module handle from `LoadLibraryW` and
                // `name_bytes` is a null-terminated ASCII string.
                let ptr = unsafe { GetProcAddress($lib, name_bytes.as_ptr()) };
                match ptr {
                    Some(f) => {
                        // SAFETY: The function-pointer type matches the documented
                        // WinDivert C ABI for the named export.
                        unsafe {
                            std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f)
                        }
                    }
                    None => {
                        return Err(WinError::WinDivert(format!("Missing function: {}", $name,)));
                    }
                }
            }};
        }

        Ok(WinDivertLib {
            _lib: lib,
            open: load_fn!(lib, "WinDivertOpen", WinDivertOpenFn),
            close: load_fn!(lib, "WinDivertClose", WinDivertCloseFn),
            recv: load_fn!(lib, "WinDivertRecv", WinDivertRecvFn),
            send: load_fn!(lib, "WinDivertSend", WinDivertSendFn),
            calc_checksums: load_fn!(
                lib,
                "WinDivertHelperCalcChecksums",
                WinDivertHelperCalcChecksumsFn
            ),
        })
    }
}

// ---------------------------------------------------------------------------
// WinDivertHandle — safe wrapper around a raw WinDivert handle
// ---------------------------------------------------------------------------

/// A captured WinDivert session.
///
/// Closing is automatic on [`Drop`].
pub struct WinDivertHandle<'a> {
    handle: HANDLE,
    lib: &'a WinDivertLib,
}

// The raw HANDLE is not safe to share across threads, but it is safe to move
// (the kernel object is refcounted).
unsafe impl Send for WinDivertHandle<'_> {}

impl<'a> WinDivertHandle<'a> {
    /// Open a new WinDivert capture session on the network layer.
    ///
    /// `filter` is a WinDivert filter expression (e.g. `"outbound and tcp.DstPort == 443"`).
    /// `priority` controls the relative ordering of multiple WinDivert handles.
    pub fn open(lib: &'a WinDivertLib, filter: &str, priority: i16) -> Result<Self> {
        let filter_c = CString::new(filter)
            .map_err(|_| WinError::WinDivert("Filter string contains NUL byte".into()))?;

        // SAFETY: `filter_c` is a valid C string.  We use the network layer
        // with no special flags, which is the documented default mode.
        let handle = unsafe {
            (lib.open)(
                filter_c.as_ptr(),
                WINDIVERT_LAYER_NETWORK,
                priority,
                0, // flags — 0 = intercept (not sniff/drop)
            )
        };
        if handle == INVALID_HANDLE {
            return Err(WinError::WinDivert(format!(
                "WinDivertOpen failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        tracing::debug!("WinDivert handle opened (filter={filter:?}, priority={priority})");
        Ok(WinDivertHandle { handle, lib })
    }

    /// Open a drop-only WinDivert handle (`WINDIVERT_FLAG_DROP`) that silently discards
    /// matching packets in the kernel (used for blocking QUIC / UDP 443).
    pub fn open_drop(lib: &'a WinDivertLib, filter: &str, priority: i16) -> Result<Self> {
        let filter_c = CString::new(filter)
            .map_err(|_| WinError::WinDivert("Filter string contains NUL byte".into()))?;

        // SAFETY: `filter_c` is a valid C string; `WINDIVERT_FLAG_DROP` drops matching packets without recv/send.
        let handle = unsafe {
            (lib.open)(
                filter_c.as_ptr(),
                WINDIVERT_LAYER_NETWORK,
                priority,
                WINDIVERT_FLAG_DROP,
            )
        };
        if handle == INVALID_HANDLE {
            return Err(WinError::WinDivert(format!(
                "WinDivertOpen(DROP) failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        tracing::debug!("WinDivert drop handle opened (filter={filter:?}, priority={priority})");
        Ok(WinDivertHandle { handle, lib })
    }

    /// Block until a matching packet arrives.
    ///
    /// Returns `(bytes_written, address)`.  The caller must provide a buffer
    /// large enough for the largest expected IP packet (typically 65535 bytes).
    pub fn recv(&self, buf: &mut [u8]) -> Result<(usize, WINDIVERT_ADDRESS)> {
        let mut recv_len: u32 = 0;
        let mut addr = WINDIVERT_ADDRESS::default();

        // SAFETY: `buf` is a valid, writable slice; `recv_len` and `addr` are
        // stack-allocated and valid for writes.
        let ok = unsafe {
            (self.lib.recv)(
                self.handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            return Err(WinError::WinDivert(format!(
                "WinDivertRecv failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok((recv_len as usize, addr))
    }

    /// (Re-)inject a packet into the network stack.
    ///
    /// Returns the number of bytes actually sent.
    pub fn send(&self, packet: &[u8], addr: &WINDIVERT_ADDRESS) -> Result<usize> {
        let mut send_len: u32 = 0;

        // SAFETY: `packet` is a valid, readable slice and `addr` is a valid
        // pointer to an initialised WINDIVERT_ADDRESS.
        let ok = unsafe {
            (self.lib.send)(
                self.handle,
                packet.as_ptr(),
                packet.len() as u32,
                &mut send_len,
                addr,
            )
        };
        if ok == 0 {
            return Err(WinError::WinDivert(format!(
                "WinDivertSend failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(send_len as usize)
    }

    /// Recalculate IP/TCP/UDP checksums in `packet` and update offload flags in `addr`.
    pub fn calc_checksums(&self, packet: &mut [u8], addr: &mut WINDIVERT_ADDRESS) -> Result<()> {
        // SAFETY: `packet` is a valid, mutable buffer and `addr` is a valid
        // mutable pointer.  Flags = 0 recalculates checksums and clears offload bits.
        let ok = unsafe {
            (self.lib.calc_checksums)(
                packet.as_mut_ptr(),
                packet.len() as u32,
                addr as *mut WINDIVERT_ADDRESS,
                0,
            )
        };
        if ok == 0 {
            return Err(WinError::WinDivert("CalcChecksums failed".into()));
        }
        Ok(())
    }
}

impl Drop for WinDivertHandle<'_> {
    fn drop(&mut self) {
        // SAFETY: `self.handle` was obtained from a successful `WinDivertOpen`.
        // `WinDivertClose` is idempotent and thread-safe.
        unsafe {
            (self.lib.close)(self.handle);
        }
        tracing::debug!("WinDivert handle closed");
    }
}
