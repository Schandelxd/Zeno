use crate::driver::{resolve_vendor_files, stop_windivert_service};
use crate::error::{Result, WinError};
use crate::ffi::{WinDivertHandle, WinDivertLib};
use crate::packet::{build_fragment_packet, corrupt_tcp_checksum, get_tcp_payload, set_ttl};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;
use zeno_core::backend::{BackendMetrics, DesyncBackend};
use zeno_core::fragmenter::fragment_hello;
use zeno_core::health::build_probe_client_hello;
use zeno_core::strategy::{DecoyMethod, Strategy};
use zeno_core::tls::{build_decoy_hello, is_client_hello, parse_client_hello};

const FILTER_EXPR: &str = "outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0";

/// Windows WinDivert implementation of [`DesyncBackend`].
pub struct WinDivertBackend {
    running: Arc<AtomicBool>,
    strategy: Arc<RwLock<Strategy>>,
    packets_processed: Arc<AtomicU64>,
    hellos_desynchronized: Arc<AtomicU64>,
    errors: Arc<AtomicU64>,
    started_at: Option<Instant>,
    worker_handle: Option<JoinHandle<()>>,
    vendor_dir: PathBuf,
}

impl WinDivertBackend {
    pub fn new(vendor_dir: PathBuf) -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            strategy: Arc::new(RwLock::new(Strategy::default())),
            packets_processed: Arc::new(AtomicU64::new(0)),
            hellos_desynchronized: Arc::new(AtomicU64::new(0)),
            errors: Arc::new(AtomicU64::new(0)),
            started_at: None,
            worker_handle: None,
            vendor_dir,
        }
    }

    fn process_packet(
        handle: &WinDivertHandle<'_>,
        packet: &[u8],
        addr: &crate::ffi::WINDIVERT_ADDRESS,
        strategy: &Strategy,
    ) -> Result<bool> {
        let Ok((ip, tcp, payload)) = get_tcp_payload(packet) else {
            handle.send(packet, addr)?;
            return Ok(false);
        };

        if !is_client_hello(payload) {
            handle.send(packet, addr)?;
            return Ok(false);
        }

        // Build decoy ClientHello: use exact-structure decoy when full ClientHello fits in one TCP
        // segment, or compact probe decoy when browsers send >1460-byte ML-KEM ClientHellos across segments.
        let decoy_payload = if let Ok(parsed) = parse_client_hello(payload) {
            build_decoy_hello(&parsed, &strategy.decoy_sni)
                .unwrap_or_else(|_| build_probe_client_hello(&strategy.decoy_sni))
        } else {
            build_probe_client_hello(&strategy.decoy_sni)
        };

        // 1. Inject decoy ClientHello with Impostor flag and cleared TCP checksum offload
        if let Ok(mut decoy_pkt) = build_fragment_packet(packet, ip, tcp, &decoy_payload, 0) {
            let mut decoy_addr = *addr;
            decoy_addr.set_impostor(true);
            let _ = handle.calc_checksums(&mut decoy_pkt, &mut decoy_addr);
            match strategy.decoy_method {
                DecoyMethod::WrongChecksum => {
                    let _ = corrupt_tcp_checksum(&mut decoy_pkt, ip.header_len);
                    decoy_addr.clear_tcp_checksum_offload();
                }
                DecoyMethod::LowTtl(ttl) => {
                    let _ = set_ttl(&mut decoy_pkt, ttl);
                    let _ = handle.calc_checksums(&mut decoy_pkt, &mut decoy_addr);
                }
            }
            let _ = handle.send(&decoy_pkt, &decoy_addr);
        }

        // 2. Fragment real ClientHello and inject in strategy order
        let fragments = fragment_hello(payload, strategy)?;
        for frag in fragments {
            let mut frag_pkt =
                build_fragment_packet(packet, ip, tcp, &frag.data, frag.seq_offset as u32)?;
            let mut frag_addr = *addr;
            handle.calc_checksums(&mut frag_pkt, &mut frag_addr)?;
            handle.send(&frag_pkt, &frag_addr)?;
        }

        Ok(true)
    }
}

impl DesyncBackend for WinDivertBackend {
    fn start(&mut self, strategy: &Strategy) -> zeno_core::Result<()> {
        if self.running.load(Ordering::SeqCst) {
            return Ok(());
        }

        {
            let mut guard = self
                .strategy
                .write()
                .map_err(|_| zeno_core::ZenoError::Strategy("Strategy lock poisoned".into()))?;
            *guard = strategy.clone();
        }

        let paths = resolve_vendor_files(&self.vendor_dir)
            .map_err(|e| zeno_core::ZenoError::Strategy(e.to_string()))?;

        // SAFETY: `resolve_vendor_files` verified the DLL's SHA-256 (when pinned) and existence.
        let lib = unsafe { WinDivertLib::load(&paths.dll_path) }
            .map_err(|e| zeno_core::ZenoError::Strategy(e.to_string()))?;

        self.running.store(true, Ordering::SeqCst);
        self.started_at = Some(Instant::now());

        let running = Arc::clone(&self.running);
        let strat_arc = Arc::clone(&self.strategy);
        let pkts_arc = Arc::clone(&self.packets_processed);
        let hellos_arc = Arc::clone(&self.hellos_desynchronized);
        let errs_arc = Arc::clone(&self.errors);

        let handle = thread::Builder::new()
            .name("zeno-windivert".into())
            .spawn(move || {
                let Ok(wd) = WinDivertHandle::open(&lib, FILTER_EXPR, 0) else {
                    tracing::error!("Failed to open WinDivert handle");
                    running.store(false, Ordering::SeqCst);
                    return;
                };

                let mut buf = vec![0u8; 65535];
                while running.load(Ordering::Relaxed) {
                    match wd.recv(&mut buf) {
                        Ok((len, addr)) => {
                            pkts_arc.fetch_add(1, Ordering::Relaxed);
                            let current_strat =
                                strat_arc.read().map(|g| g.clone()).unwrap_or_default();
                            match Self::process_packet(&wd, &buf[..len], &addr, &current_strat) {
                                Ok(true) => {
                                    hellos_arc.fetch_add(1, Ordering::Relaxed);
                                }
                                Ok(false) => {}
                                Err(e) => {
                                    errs_arc.fetch_add(1, Ordering::Relaxed);
                                    tracing::warn!("Packet processing error: {e}");
                                }
                            }
                        }
                        Err(e) => {
                            if running.load(Ordering::Relaxed) {
                                errs_arc.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!("WinDivert recv error: {e}");
                            }
                            break;
                        }
                    }
                }
            })
            .map_err(zeno_core::ZenoError::Io)?;

        self.worker_handle = Some(handle);
        Ok(())
    }

    fn stop(&mut self) -> zeno_core::Result<()> {
        self.running.store(false, Ordering::SeqCst);
        stop_windivert_service();
        if let Some(handle) = self.worker_handle.take() {
            let _ = handle.join();
        }
        self.started_at = None;
        Ok(())
    }

    fn apply(&mut self, strategy: &Strategy) -> zeno_core::Result<()> {
        let mut guard = self
            .strategy
            .write()
            .map_err(|_| zeno_core::ZenoError::Strategy("Strategy lock poisoned".into()))?;
        *guard = strategy.clone();
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    fn metrics(&self) -> BackendMetrics {
        BackendMetrics {
            packets_processed: self.packets_processed.load(Ordering::Relaxed),
            hellos_desynchronized: self.hellos_desynchronized.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            uptime_secs: self.started_at.map(|t| t.elapsed().as_secs()).unwrap_or(0),
        }
    }
}

impl Drop for WinDivertBackend {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

impl From<WinError> for zeno_core::ZenoError {
    fn from(err: WinError) -> Self {
        zeno_core::ZenoError::Strategy(err.to_string())
    }
}
