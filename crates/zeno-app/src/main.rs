#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod mock_backend;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use zeno_core::backend::DesyncBackend;
use zeno_core::config::{InstallMode, Theme as CfgTheme, ZenoConfig, validate_hostname};
use zeno_core::health::{
    DiagnosticsReport, DnsCheckStatus, HealthCheckResult, HealthStatus, SiteDiagnostic,
    SiteDiagnosticComparison, StepOutcome, compute_verdict,
};
use zeno_core::logs::LogBuffer;
use zeno_core::speedtest::{SpeedTestResult, format_mbps};
use zeno_core::state::{AppState, StateManager};
use zeno_core::strategy::{
    BypassPreset, DecoyMethod, SplitPosition, Strategy, format_active_flags,
};
use zeno_core::ttl_search::TtlSearchState;
use zeno_win::driver::stop_windivert_service;
use zeno_win::setup::{SetupOps, WindowsSetupOps, install_atomic, uninstall_atomic};
use zeno_win::{
    GoodbyeDpiBackend, InstallRequest, SingleInstanceGuard, SingleInstanceIpcServer, TrayEvent,
    TrayHandle, close_legacy_unelevated_zeno, current_utc_iso, diagnose_site, drag_active_window,
    ensure_embedded_vendor_files, focus_existing_window, is_user_admin, is_windows_dark_theme,
    kill_stale_goodbyedpi, probe_sites_https_parallel, run_https_speed_test,
    signal_existing_instance, windows_os_summary,
};

slint::include_modules!();

const APP_VERSION: &str = "0.4.2";

static APP_LOG_PATH: OnceLock<Mutex<PathBuf>> = OnceLock::new();

fn init_app_log(cfg: &ZenoConfig) {
    let dir = cfg.data_dir();
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("app.log");
    let lock = APP_LOG_PATH.get_or_init(|| Mutex::new(path.clone()));
    if let Ok(mut guard) = lock.lock() {
        *guard = path;
    }
}

fn log_app(msg: &str) {
    let Some(lock) = APP_LOG_PATH.get() else {
        return;
    };
    let Ok(path) = lock.lock() else {
        return;
    };
    if let Ok(meta) = std::fs::metadata(&*path)
        && meta.len() > 2 * 1024 * 1024
    {
        let mut rotated = path.clone();
        rotated.set_extension("log.1");
        let _ = std::fs::rename(&*path, rotated);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&*path)
    {
        let _ = writeln!(f, "[{}] {}", current_utc_iso(), msg);
    }
}

// Embedded self-contained GoodbyeDPI 0.2.3rc3-2 + WinDivert 2.2 payload (identical to Sidestep)
const EMBEDDED_GOODBYEDPI_EXE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_goodbyedpi_exe.bin"));
const EMBEDDED_WINDIVERT_DLL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_windivert_dll.bin"));
const EMBEDDED_WINDIVERT_SYS: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_windivert_sys.bin"));
const EMBEDDED_LICENSE_GDPI: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_license_gdpi.txt"));
const EMBEDDED_LICENSE_WD: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embedded_license_wd.txt"));
const EMBEDDED_NOTICE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded_notice.txt"));

const PRESET_CHOICES: [BypassPreset; 7] = [
    BypassPreset::Standard,
    BypassPreset::Gaming,
    BypassPreset::FragBySni,
    BypassPreset::Mode9,
    BypassPreset::Mode5,
    BypassPreset::Mode6,
    BypassPreset::PassiveLowTtl(3),
];

fn preset_to_idx(p: BypassPreset) -> i32 {
    match p {
        BypassPreset::Standard => 0,
        BypassPreset::Gaming => 1,
        BypassPreset::FragBySni => 2,
        BypassPreset::Mode9 => 3,
        BypassPreset::Mode5 => 4,
        BypassPreset::Mode6 => 5,
        BypassPreset::PassiveLowTtl(_) => 6,
        _ => 0,
    }
}

fn gaming_port_to_idx(port: Option<u16>) -> i32 {
    match port {
        Some(2099) => 1,
        Some(8443) => 2,
        _ => 0,
    }
}

fn idx_to_gaming_port(idx: i32) -> Option<u16> {
    match idx {
        1 => Some(2099),
        2 => Some(8443),
        _ => Some(5223),
    }
}

fn vendor_dir_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("vendor")))
        .unwrap_or_else(|| PathBuf::from("vendor"))
}

fn ensure_vendor_ready() -> Result<(), String> {
    let dir = vendor_dir_path();
    if let Ok(repaired) = ensure_embedded_vendor_files(
        &dir,
        EMBEDDED_GOODBYEDPI_EXE,
        EMBEDDED_WINDIVERT_DLL,
        EMBEDDED_WINDIVERT_SYS,
    ) {
        if !repaired.is_empty() {
            for (name, bytes) in [
                ("LICENSE-GoodbyeDPI.txt", EMBEDDED_LICENSE_GDPI),
                ("LICENSE-WinDivert.txt", EMBEDDED_LICENSE_WD),
                ("NOTICE.txt", EMBEDDED_NOTICE),
            ] {
                if !bytes.is_empty() {
                    let _ = std::fs::write(dir.join(name), bytes);
                }
            }
        }
        return Ok(());
    }
    zeno_win::driver::resolve_vendor_files(&dir)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn installed_config_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("Zeno").join("config.toml"))
        .unwrap_or_else(|| PathBuf::from("Zeno-data").join("config.toml"))
}

fn portable_config_path() -> PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    exe_dir.join("Zeno-data").join("config.toml")
}

fn load_existing_config() -> (ZenoConfig, bool) {
    let inst_path = installed_config_path();
    if inst_path.exists()
        && let Ok(cfg) = ZenoConfig::load(&inst_path)
    {
        return (cfg, false);
    }
    let port_path = portable_config_path();
    if port_path.exists()
        && let Ok(cfg) = ZenoConfig::load(&port_path)
    {
        return (cfg, false);
    }
    (ZenoConfig::default(), true)
}

fn config_path(cfg: &ZenoConfig) -> PathBuf {
    cfg.data_dir().join("config.toml")
}

fn create_backend() -> Box<dyn DesyncBackend> {
    if cfg!(feature = "preview") {
        Box::new(mock_backend::MockBackend::new())
    } else {
        Box::new(GoodbyeDpiBackend::new(vendor_dir_path()))
    }
}

fn sync_ui(app: &App, mgr: &StateManager, logs: &LogBuffer) {
    let (state_str, status_title, status_sub) = match &mgr.state {
        AppState::Off => (
            "off",
            "Off".to_owned(),
            "Turn on to start the bypass".to_owned(),
        ),
        AppState::Starting => (
            "starting",
            "Starting…".to_owned(),
            "Opening GoodbyeDPI packet filter…".to_owned(),
        ),
        AppState::On => (
            "on",
            "Bypass is on".to_owned(),
            mgr.warning
                .clone()
                .unwrap_or_else(|| "Last checked just now".to_owned()),
        ),
        AppState::Blocked => (
            "blocked",
            "Some sites still blocked".to_owned(),
            mgr.warning.clone().unwrap_or_else(|| {
                "Run diagnostics in Logs or adjust Advanced settings".to_owned()
            }),
        ),
        AppState::Searching => {
            let ttl_sub = match mgr.ttl_search.state() {
                TtlSearchState::Searching { ttl, step, total } => {
                    format!("Testing TTL {ttl} ({step} of {total})…")
                }
                TtlSearchState::SearchingAlt { index, total } => {
                    format!("Testing fallback preset {index} of {total}…")
                }
                _ => "Finding a working TTL…".to_owned(),
            };
            ("tuning", "Finding the best settings…".to_owned(), ttl_sub)
        }
        AppState::Unreachable => (
            "unreachable",
            "Unreachable".to_owned(),
            "Unreachable: blocked by IP/DNS, Zeno can't fix this".to_owned(),
        ),
        AppState::Error(msg) => ("blocked", "Error".to_owned(), msg.clone()),
    };

    app.set_app_state(SharedString::from(state_str));
    app.set_status_title(SharedString::from(status_title));
    app.set_status_sub(SharedString::from(status_sub));

    let site_models: Vec<SiteStatus> = mgr
        .site_statuses()
        .iter()
        .map(|s| {
            let status = match s.status {
                HealthStatus::Passed => "passed",
                HealthStatus::Blocked => "blocked",
                HealthStatus::Unreachable => "unreachable",
                HealthStatus::Unknown => "unknown",
            };
            SiteStatus {
                name: SharedString::from(&s.site),
                status: SharedString::from(status),
            }
        })
        .collect();
    app.set_sites(ModelRc::new(VecModel::from(site_models)));

    let log_rows: Vec<LogRow> = logs
        .entries()
        .iter()
        .map(|e| LogRow {
            timestamp: SharedString::from(&e.timestamp),
            message: SharedString::from(&e.message),
        })
        .collect();
    app.set_logs(ModelRc::new(VecModel::from(log_rows)));

    app.set_preset_label(SharedString::from(mgr.strategy.preset.label()));
    app.set_manual_preset_idx(preset_to_idx(mgr.strategy.preset));
    match mgr.strategy.preset {
        BypassPreset::Standard | BypassPreset::Gaming | BypassPreset::FragBySni => {
            match mgr.strategy.decoy_method {
                DecoyMethod::WrongChecksum => {
                    app.set_ttl_label(SharedString::from("Auto (checksum)"));
                    app.set_fake_label(SharedString::from("Bad checksum"));
                    app.set_manual_ttl(0);
                }
                DecoyMethod::LowTtl(ttl) => {
                    app.set_ttl_label(SharedString::from(format!("TTL {ttl}")));
                    app.set_fake_label(SharedString::from(format!("Bad checksum + TTL {ttl}")));
                    app.set_manual_ttl(i32::from(ttl));
                }
            }
        }
        BypassPreset::Mode9 => {
            app.set_ttl_label(SharedString::from("Preset -9"));
            app.set_fake_label(SharedString::from("Wrong seq + checksum"));
        }
        BypassPreset::Mode5 => {
            app.set_ttl_label(SharedString::from("Auto TTL (-5)"));
            app.set_fake_label(SharedString::from("Auto TTL"));
        }
        BypassPreset::Mode6 => {
            app.set_ttl_label(SharedString::from("Preset -6"));
            app.set_fake_label(SharedString::from("Wrong TCP seq"));
        }
        BypassPreset::PassiveLowTtl(ttl) => {
            app.set_ttl_label(SharedString::from(format!("Passive TTL {ttl}")));
            app.set_fake_label(SharedString::from(format!("Low TTL ({ttl})")));
        }
        BypassPreset::Mode7 => {
            app.set_ttl_label(SharedString::from("Preset -7"));
            app.set_fake_label(SharedString::from("Bad checksum"));
        }
        BypassPreset::WrongSeq => {
            app.set_ttl_label(SharedString::from("Alt (wrong seq)"));
            app.set_fake_label(SharedString::from("Wrong TCP seq"));
        }
        BypassPreset::Mode1 => {
            app.set_ttl_label(SharedString::from("Legacy (-1)"));
            app.set_fake_label(SharedString::from("GoodbyeDPI -1"));
        }
    }
    let frag_desc = if mgr.strategy.gaming_mode || mgr.strategy.preset == BypassPreset::Gaming {
        "Fast native split (gaming / blocked Wi-Fi)"
    } else {
        match mgr.strategy.preset {
            BypassPreset::FragBySni => "Split right before SNI, reverse order",
            _ => match mgr.strategy.split_position {
                SplitPosition::MidSni => "Split right before SNI, reverse order",
                SplitPosition::Offset(n) => {
                    if n == 2 {
                        "Split at 2, reverse order"
                    } else {
                        "Custom split, reverse order"
                    }
                }
            },
        }
    };
    app.set_frag_label(SharedString::from(frag_desc));
    app.set_active_flags(SharedString::from(format_active_flags(&mgr.strategy)));
    app.set_block_quic(mgr.strategy.block_quic);
    app.set_use_public_dns(mgr.strategy.use_public_dns);
    app.set_gaming_mode(mgr.strategy.gaming_mode);
    app.set_gaming_port_idx(gaming_port_to_idx(mgr.strategy.gaming_port));
}

fn probe_sites_real(sites: &[String], timeout: Duration) -> Vec<HealthCheckResult> {
    if cfg!(feature = "preview") {
        return sites
            .iter()
            .map(|s| HealthCheckResult {
                site: s.clone(),
                status: HealthStatus::Passed,
                latency_ms: Some(18),
            })
            .collect();
    }
    probe_sites_https_parallel(sites, timeout)
}

fn diagnose_sites_batch(sites: &[String], timeout: Duration) -> Vec<SiteDiagnostic> {
    if cfg!(feature = "preview") {
        return sites
            .iter()
            .map(|s| SiteDiagnostic {
                site: s.clone(),
                dns: DnsCheckStatus::Ok(vec!["93.184.216.34".into()]),
                tcp_connect: StepOutcome::Passed("14 ms".into()),
                tls_handshake: StepOutcome::Passed("Schannel cert verified".into()),
                http_status: Some(200),
                http_detail: "Preview mock".into(),
                latency_ms: Some(32),
            })
            .collect();
    }
    let handles: Vec<_> = sites
        .iter()
        .map(|s| {
            let site = s.clone();
            std::thread::spawn(move || diagnose_site(&site, timeout))
        })
        .collect();
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

fn apply_theme(app: &App, idx: i32) {
    let dark = match idx {
        1 => false,
        2 => true,
        _ => is_windows_dark_theme(),
    };
    app.global::<Theme>().set_dark_mode(dark);
}

enum DiagMsg {
    OffDone(Vec<SiteDiagnostic>),
    OnDone(Vec<SiteDiagnostic>),
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|a| a == "--uninstall") {
        kill_stale_goodbyedpi();
        let exe = std::env::current_exe()?;
        if let Some(dir) = exe.parent() {
            let mut ops = WindowsSetupOps;
            let _ = uninstall_atomic(&mut ops, dir);
        }
        return Ok(());
    }

    let (cfg, first_run) = if cfg!(feature = "preview") {
        (ZenoConfig::default(), false)
    } else {
        load_existing_config()
    };
    init_app_log(&cfg);

    let start_minimized_arg = std::env::args().any(|a| a == "--minimized");
    log_app(&format!(
        "Launch pid={} admin={} minimized_arg={} start_minimized={} close_to_tray={} install_mode={:?}",
        std::process::id(),
        is_user_admin(),
        start_minimized_arg,
        cfg.start_minimized,
        cfg.close_to_tray,
        cfg.install_mode
    ));

    if !cfg!(feature = "preview") && is_user_admin() {
        let closed_legacy = close_legacy_unelevated_zeno();
        if closed_legacy > 0 {
            log_app(&format!(
                "Closed {closed_legacy} legacy non-elevated Zeno.exe process(es)"
            ));
        }
    }

    let _instance_guard = if !cfg!(feature = "preview") {
        match SingleInstanceGuard::try_acquire() {
            Ok(Some(g)) => {
                log_app("Acquired single-instance mutex");
                Some(g)
            }
            Ok(None) => {
                let signalled = signal_existing_instance();
                if !signalled {
                    let _ = focus_existing_window("Zeno");
                }
                log_app(&format!(
                    "Existing instance detected; signal_ipc={signalled}; exiting second launch"
                ));
                return Ok(());
            }
            Err(e) => {
                log_app(&format!("Single-instance mutex error: {e}"));
                None
            }
        }
    } else {
        None
    };

    if !cfg!(feature = "preview") {
        kill_stale_goodbyedpi();
        stop_windivert_service();
    }

    tracing_subscriber::fmt()
        .with_env_filter("zeno=info")
        .init();

    let start_hidden = !first_run && (start_minimized_arg || cfg.start_minimized);

    let logs_rc = Rc::new(RefCell::new(LogBuffer::default()));
    let last_diag_report: Rc<RefCell<Option<String>>> = Rc::new(RefCell::new(None));
    let state_mgr = Rc::new(RefCell::new(StateManager::new(
        cfg.strategy.clone(),
        cfg.sites.clone(),
        cfg.check_interval_secs,
    )));
    let backend = Rc::new(RefCell::new(create_backend()));
    let config_rc = Rc::new(RefCell::new(cfg.clone()));
    let speed_cancel = Arc::new(AtomicBool::new(false));
    let speed_running = Arc::new(AtomicBool::new(false));
    let window_visible = Rc::new(Cell::new(!start_hidden));

    let app = App::new()?;
    app.set_version_text(SharedString::from(APP_VERSION));
    if first_run {
        app.set_current_page(SharedString::from("firstrun"));
    }

    let is_installed = matches!(cfg.install_mode, InstallMode::Installed { .. });
    app.set_is_installed(is_installed);
    app.set_autostart(cfg.autostart);
    app.set_auto_enable(cfg.auto_enable_on_launch);
    app.set_start_minimized(cfg.start_minimized);
    app.set_close_to_tray(cfg.close_to_tray);
    app.set_show_tray_notice(cfg.show_tray_notice);
    app.set_speed_host(SharedString::from(&cfg.speed_test_host));
    app.set_max_payload(cfg.strategy.max_payload);
    app.set_block_quic(cfg.strategy.block_quic);
    app.set_use_public_dns(cfg.strategy.use_public_dns);
    app.set_gaming_mode(cfg.strategy.gaming_mode);
    app.set_gaming_port_idx(gaming_port_to_idx(cfg.strategy.gaming_port));
    app.set_strategy_mode_idx(if cfg.strategy_auto { 0 } else { 1 });

    let app_idx = match cfg.theme {
        CfgTheme::System => 0,
        CfgTheme::Light => 1,
        CfgTheme::Dark => 2,
    };
    app.set_appearance_idx(app_idx);
    apply_theme(&app, app_idx);

    let int_idx = match cfg.check_interval_secs {
        30 => 0,
        300 => 2,
        _ => 1,
    };
    app.set_interval_idx(int_idx);

    if let Some(ref last) = cfg.last_speed_test {
        app.set_speed_state(SharedString::from("done"));
        app.set_speed_caption(SharedString::from("Last run previously"));
        app.set_speed_down(SharedString::from(format_mbps(last.down_mbps)));
        app.set_speed_up(SharedString::from(format_mbps(last.up_mbps)));
        app.set_speed_ping(SharedString::from(last.ping_ms.to_string()));
    }

    // Automatically write/repair embedded vendor binaries at launch when writable
    if !cfg!(feature = "preview") && ensure_vendor_ready().is_err() {
        app.set_driver_damaged(true);
        state_mgr
            .borrow_mut()
            .on_error("Zeno’s driver files are missing or damaged");
        log_app("Driver/vendor verification failed at startup");
    }

    logs_rc
        .borrow_mut()
        .push(format!("Zeno {APP_VERSION} ready (GoodbyeDPI 0.2.3rc3)"));
    sync_ui(&app, &state_mgr.borrow(), &logs_rc.borrow());

    // Repair driver callback
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let logs = Rc::clone(&logs_rc);
        app.on_repair_driver(move || {
            if !is_user_admin() {
                if let Some(a) = app_weak.upgrade() {
                    a.set_status_sub(SharedString::from(
                        "Restart Zeno as Administrator to repair driver files.",
                    ));
                }
                return;
            }
            match ensure_vendor_ready() {
                Ok(()) => {
                    if let Some(a) = app_weak.upgrade() {
                        a.set_driver_damaged(false);
                        mgr.borrow_mut().stop();
                        logs.borrow_mut()
                            .push("Restored GoodbyeDPI & WinDivert files");
                        sync_ui(&a, &mgr.borrow(), &logs.borrow());
                        log_app("Restored vendor binaries cleanly");
                    }
                }
                Err(e) => {
                    let setup_exe = std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(|d| d.join("Zeno-Setup.exe")))
                        .filter(|p| p.exists());
                    if let Some(exe) = setup_exe {
                        let _ = std::process::Command::new(exe).arg("--repair").spawn();
                        let _ = slint::quit_event_loop();
                    } else if let Some(a) = app_weak.upgrade() {
                        a.set_status_sub(SharedString::from(e));
                    }
                }
            }
        });
    }

    // System tray integration (register BEFORE showing or hiding window)
    let (tray_tx, tray_rx) = std::sync::mpsc::channel::<TrayEvent>();
    let tray_handle = Rc::new(RefCell::new(TrayHandle::spawn(tray_tx.clone())));
    let _ipc_server = if !cfg!(feature = "preview") {
        let tx_ipc = tray_tx;
        SingleInstanceIpcServer::start(move || {
            let _ = tx_ipc.send(TrayEvent::OpenWindow);
        })
    } else {
        None
    };

    let show_window_from_tray = {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let logs = Rc::clone(&logs_rc);
        let vis = Rc::clone(&window_visible);
        move || {
            if let Some(a) = app_weak.upgrade() {
                vis.set(true);
                sync_ui(&a, &mgr.borrow(), &logs.borrow());
                let _ = a.show();
                a.window().set_minimized(false);
                let _ = focus_existing_window("Zeno");
                log_app("Restored window from tray / IPC");
            }
        }
    };

    let hide_window_to_tray = {
        let app_weak = app.as_weak();
        let cfg_rc = Rc::clone(&config_rc);
        let th = Rc::clone(&tray_handle);
        let vis = Rc::clone(&window_visible);
        let be = Rc::clone(&backend);
        move || {
            if let Some(a) = app_weak.upgrade() {
                vis.set(false);
                let _ = a.hide();
                let mut cfg_b = cfg_rc.borrow_mut();
                log_app(&format!(
                    "Window hidden to system tray (bypass_running={})",
                    be.borrow().is_running()
                ));
                if cfg_b.show_tray_notice && !cfg_b.tray_notice_shown {
                    cfg_b.tray_notice_shown = true;
                    let _ = cfg_b.save(&config_path(&cfg_b));
                    th.borrow()
                        .show_notice("Zeno", "Zeno is still running in the tray.");
                    log_app("Shown first-close tray notification");
                }
            }
        }
    };

    let quit_application = {
        let be = Rc::clone(&backend);
        let th = Rc::clone(&tray_handle);
        move |reason: &str| {
            log_app(&format!("Quitting Zeno: {reason}"));
            let _ = be.borrow_mut().stop();
            if !cfg!(feature = "preview") {
                kill_stale_goodbyedpi();
                stop_windivert_service();
            }
            th.borrow_mut().shutdown();
            let _ = slint::quit_event_loop();
        }
    };

    // Window chrome controls
    app.on_drag_window(move || {
        drag_active_window();
    });
    {
        let app_weak = app.as_weak();
        app.on_minimize_window(move || {
            if let Some(a) = app_weak.upgrade() {
                a.window().set_minimized(true);
            }
        });
    }
    {
        let cfg_rc = Rc::clone(&config_rc);
        let hide_fn = hide_window_to_tray.clone();
        let quit_fn = quit_application.clone();
        app.on_close_window(move || {
            if cfg_rc.borrow().close_to_tray {
                hide_fn();
            } else {
                quit_fn("Titlebar close with close_to_tray=false");
            }
        });
    }
    {
        let cfg_rc = Rc::clone(&config_rc);
        let hide_fn = hide_window_to_tray.clone();
        let quit_fn = quit_application.clone();
        app.window().on_close_requested(move || {
            if cfg_rc.borrow().close_to_tray {
                hide_fn();
                slint::CloseRequestResponse::KeepWindowShown
            } else {
                quit_fn("OS window close with close_to_tray=false");
                slint::CloseRequestResponse::HideWindow
            }
        });
    }

    let last_tray_active = Rc::new(Cell::new(None::<bool>));
    let tray_timer = slint::Timer::default();
    {
        let app_weak = app.as_weak();
        let be = Rc::clone(&backend);
        let th = Rc::clone(&tray_handle);
        let last_act = Rc::clone(&last_tray_active);
        let vis = Rc::clone(&window_visible);
        let show_fn = show_window_from_tray.clone();
        let hide_fn = hide_window_to_tray;
        let quit_fn = quit_application.clone();
        tray_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(120),
            move || {
                while let Ok(ev) = tray_rx.try_recv() {
                    match ev {
                        TrayEvent::OpenWindow => show_fn(),
                        TrayEvent::ToggleWindow => {
                            if vis.get() {
                                hide_fn();
                            } else {
                                show_fn();
                            }
                        }
                        TrayEvent::BalloonClicked => {
                            show_fn();
                            if let Some(a) = app_weak.upgrade() {
                                a.set_current_page(SharedString::from("settings"));
                            }
                        }
                        TrayEvent::ToggleBypass => {
                            if let Some(a) = app_weak.upgrade() {
                                a.invoke_toggle_bypass();
                            }
                        }
                        TrayEvent::Quit => {
                            quit_fn("Tray Quit menu item");
                            return;
                        }
                    }
                }
                let now_active = be.borrow().is_running();
                if last_act.get() != Some(now_active) {
                    last_act.set(Some(now_active));
                    th.borrow().set_active(now_active);
                }
            },
        );
    }

    let diag_running = Rc::new(Cell::new(false));
    let initial_probe_dispatched = Rc::new(Cell::new(false));

    // Shared non-blocking health-check result channel
    let health_rx: Rc<RefCell<Option<std::sync::mpsc::Receiver<Vec<HealthCheckResult>>>>> =
        Rc::new(RefCell::new(None));
    let health_poll_timer = slint::Timer::default();
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        let cfg_rc = Rc::clone(&config_rc);
        let h_rx = Rc::clone(&health_rx);
        let d_run = Rc::clone(&diag_running);
        let init_dispatched = Rc::clone(&initial_probe_dispatched);
        let vis = Rc::clone(&window_visible);

        health_poll_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(150),
            move || {
                let Some(app) = app_weak.upgrade() else {
                    return;
                };

                // Always drain stdout/stderr lines from goodbyedpi.exe into Logs
                let mut gdpi_lines = be.borrow().drain_output();
                if !gdpi_lines.is_empty() {
                    let mut logs_b = logs.borrow_mut();
                    for line in gdpi_lines.drain(..) {
                        logs_b.push(line);
                    }
                    if vis.get() {
                        sync_ui(&app, &mgr.borrow(), &logs_b);
                    }
                }

                if d_run.get() {
                    return;
                }

                // Detect unexpected child exit (Sidestep Engine::poll contract)
                if mgr.borrow().state != AppState::Searching
                    && let Some(exit_msg) = be.borrow_mut().poll_exited()
                {
                    *h_rx.borrow_mut() = None;
                    init_dispatched.set(false);
                    let mut mgr_b = mgr.borrow_mut();
                    let mut logs_b = logs.borrow_mut();
                    log_app(&exit_msg);
                    logs_b.push(exit_msg);
                    mgr_b.on_error("GoodbyeDPI stopped unexpectedly. Check Logs.");
                    if vis.get() {
                        sync_ui(&app, &mgr_b, &logs_b);
                    }
                    return;
                }

                // Wait until goodbyedpi.exe confirms "Filter activated" (or 1500 ms) before probing
                if mgr.borrow().state == AppState::Starting
                    && be.borrow().is_confirmed()
                    && !init_dispatched.get()
                {
                    init_dispatched.set(true);
                    mgr.borrow_mut().mark_running();
                    logs.borrow_mut()
                        .push("GoodbyeDPI filter activated; checking test sites…");
                    if vis.get() {
                        sync_ui(&app, &mgr.borrow(), &logs.borrow());
                    }

                    let sites: Vec<String> = mgr
                        .borrow()
                        .health
                        .sites
                        .iter()
                        .map(|s| s.site.clone())
                        .collect();
                    let (tx, rx) = std::sync::mpsc::channel();
                    *h_rx.borrow_mut() = Some(rx);
                    std::thread::spawn(move || {
                        let results = probe_sites_real(&sites, Duration::from_secs(4));
                        let _ = tx.send(results);
                    });
                    return;
                }

                // Consume completed health probe results
                let finished = if let Some(ref rx) = *h_rx.borrow() {
                    rx.try_recv().ok()
                } else {
                    None
                };
                if let Some(results) = finished {
                    *h_rx.borrow_mut() = None;
                    if !be.borrow().is_running() {
                        return;
                    }
                    let mut mgr_b = mgr.borrow_mut();
                    let mut logs_b = logs.borrow_mut();
                    for r in &results {
                        let lat = r
                            .latency_ms
                            .map(|ms| format!(" ({ms} ms)"))
                            .unwrap_or_default();
                        logs_b.push(format!("{} {:?}{lat}", r.site, r.status));
                    }
                    let auto_tune = cfg_rc.borrow().strategy_auto;
                    if auto_tune {
                        if let Some(new_strat) = mgr_b.on_health_results(&results) {
                            logs_b.push(format!(
                                "Site blocked; starting TTL search ({})",
                                format_active_flags(&new_strat)
                            ));
                            let _ = be.borrow_mut().apply(&new_strat);
                        }
                    } else {
                        mgr_b.health.apply_results(&results);
                        match mgr_b.health.overall_status() {
                            HealthStatus::Passed => {
                                mgr_b.warning = None;
                                mgr_b.state = AppState::On;
                            }
                            HealthStatus::Unreachable => {
                                mgr_b.warning = Some(
                                    "Unreachable: blocked by IP/DNS, Zeno can't fix this".into(),
                                );
                                mgr_b.state = AppState::Unreachable;
                            }
                            HealthStatus::Blocked => {
                                mgr_b.warning =
                                    Some("Blocked (Auto-tune is off in Advanced)".into());
                                mgr_b.state = AppState::Blocked;
                            }
                            HealthStatus::Unknown => {}
                        }
                    }
                    if vis.get() {
                        sync_ui(&app, &mgr_b, &logs_b);
                    }
                }
            },
        );
    }

    // Appearance
    {
        let app_weak = app.as_weak();
        app.on_appearance_changed(move |idx| {
            if let Some(a) = app_weak.upgrade() {
                apply_theme(&a, idx);
            }
        });
    }

    // Toggle bypass
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        let h_rx = Rc::clone(&health_rx);
        let init_dispatched = Rc::clone(&initial_probe_dispatched);
        app.on_toggle_bypass(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let mut mgr_b = mgr.borrow_mut();
            let mut be_b = be.borrow_mut();
            let mut logs_b = logs.borrow_mut();

            if be_b.is_running() {
                *h_rx.borrow_mut() = None;
                init_dispatched.set(false);
                if let Err(e) = be_b.stop() {
                    mgr_b.on_error(e.to_string());
                    logs_b.push(format!("Stop failed: {e}"));
                } else {
                    mgr_b.stop();
                    logs_b.push("Bypass stopped");
                }
            } else {
                if !cfg!(feature = "preview") && !is_user_admin() {
                    mgr_b.on_error(
                        "Administrator permission is required. Please relaunch Zeno as Administrator.",
                    );
                    logs_b.push("Bypass blocked: Zeno is not running as Administrator");
                    log_app("Bypass blocked because process is not elevated");
                    sync_ui(&app, &mgr_b, &logs_b);
                    return;
                }
                if !cfg!(feature = "preview")
                    && let Err(e) = ensure_vendor_ready()
                {
                    app.set_driver_damaged(true);
                    mgr_b.on_error(e.clone());
                    logs_b.push(format!("Vendor verify failed: {e}"));
                    sync_ui(&app, &mgr_b, &logs_b);
                    return;
                }
                init_dispatched.set(false);
                mgr_b.start();
                logs_b.push(format!(
                    "Starting goodbyedpi.exe {}",
                    format_active_flags(&mgr_b.strategy)
                ));
                sync_ui(&app, &mgr_b, &logs_b);
                if let Err(e) = be_b.start(&mgr_b.strategy) {
                    mgr_b.on_error(e.to_string());
                    logs_b.push(format!("Start failed: {e}"));
                }
            }
            sync_ui(&app, &mgr_b, &logs_b);
        });
    }

    // Speed test (strictly on-demand when user presses Run test)
    {
        let app_weak = app.as_weak();
        let cfg_rc = Rc::clone(&config_rc);
        let cancel_flag = Arc::clone(&speed_cancel);
        let running_flag = Arc::clone(&speed_running);
        let logs = Rc::clone(&logs_rc);

        app.on_run_speed_test(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            if running_flag.load(Ordering::SeqCst) {
                cancel_flag.store(true, Ordering::SeqCst);
                running_flag.store(false, Ordering::SeqCst);
                app.set_speed_state(SharedString::from("idle"));
                app.set_speed_caption(SharedString::from("Not run yet"));
                app.set_speed_progress(0);
                return;
            }

            cancel_flag.store(false, Ordering::SeqCst);
            running_flag.store(true, Ordering::SeqCst);
            app.set_speed_state(SharedString::from("running"));
            app.set_speed_caption(SharedString::from("Testing ping…"));
            app.set_speed_progress(20);

            let host = cfg_rc.borrow().speed_test_host.clone();
            let app_w = app.as_weak();
            let cancel_c = Arc::clone(&cancel_flag);
            let run_c = Arc::clone(&running_flag);

            if cfg!(feature = "preview") {
                let res = SpeedTestResult {
                    down_mbps: 48.2,
                    up_mbps: 12.1,
                    ping_ms: 23,
                };
                running_flag.store(false, Ordering::SeqCst);
                app.set_speed_state(SharedString::from("done"));
                app.set_speed_caption(SharedString::from("Last run just now (preview)"));
                app.set_speed_down(SharedString::from(format_mbps(res.down_mbps)));
                app.set_speed_up(SharedString::from(format_mbps(res.up_mbps)));
                app.set_speed_ping(SharedString::from(res.ping_ms.to_string()));
                logs.borrow_mut().push("Speed test completed (preview)");
                return;
            }

            std::thread::spawn(move || {
                let res = run_https_speed_test(&host, &cancel_c, |phase, pct| {
                    let phase_s = phase.to_owned();
                    let aw = app_w.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(a) = aw.upgrade() {
                            a.set_speed_caption(SharedString::from(phase_s));
                            a.set_speed_progress(pct as i32);
                        }
                    });
                });

                run_c.store(false, Ordering::SeqCst);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(a) = app_w.upgrade() {
                        match res {
                            Ok(r) => {
                                a.set_speed_state(SharedString::from("done"));
                                a.set_speed_caption(SharedString::from("Last run just now"));
                                a.set_speed_down(SharedString::from(format_mbps(r.down_mbps)));
                                a.set_speed_up(SharedString::from(format_mbps(r.up_mbps)));
                                a.set_speed_ping(SharedString::from(r.ping_ms.to_string()));
                                a.set_speed_progress(100);
                            }
                            Err(_) => {
                                if cancel_c.load(Ordering::Relaxed) {
                                    a.set_speed_state(SharedString::from("idle"));
                                    a.set_speed_caption(SharedString::from("Not run yet"));
                                } else {
                                    a.set_speed_state(SharedString::from("fail"));
                                    a.set_speed_caption(SharedString::from(
                                        "Couldn’t reach the test server",
                                    ));
                                }
                                a.set_speed_progress(0);
                            }
                        }
                    }
                });
            });
        });
    }

    // Add site with strict RFC 1123 validation
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let cfg_rc = Rc::clone(&config_rc);
        let logs = Rc::clone(&logs_rc);
        app.on_add_site(move |site| {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            match validate_hostname(&site) {
                Ok(valid) => {
                    app.set_site_error(SharedString::from(""));
                    let mut cfg_b = cfg_rc.borrow_mut();
                    if cfg_b.sites.len() >= zeno_core::config::MAX_TEST_SITES {
                        app.set_site_error(SharedString::from("Maximum 20 sites allowed"));
                        return;
                    }
                    if !cfg_b.sites.contains(&valid) {
                        cfg_b.sites.push(valid.clone());
                        let _ = cfg_b.save(&config_path(&cfg_b));
                        logs.borrow_mut().push(format!("Added test site {valid}"));
                    }
                    app.set_new_site_input(SharedString::from(""));
                    let mut mgr_b = mgr.borrow_mut();
                    mgr_b.health = zeno_core::health::HealthChecker::new(
                        cfg_b.sites.clone(),
                        cfg_b.check_interval_secs,
                    );
                    sync_ui(&app, &mgr_b, &logs.borrow());
                }
                Err(e) => {
                    app.set_site_error(SharedString::from(e.to_string()));
                }
            }
        });
    }

    // Remove site
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let cfg_rc = Rc::clone(&config_rc);
        let logs = Rc::clone(&logs_rc);
        app.on_remove_site(move |idx| {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let mut cfg_b = cfg_rc.borrow_mut();
            let idx = idx as usize;
            if idx < cfg_b.sites.len() {
                let removed = cfg_b.sites.remove(idx);
                let _ = cfg_b.save(&config_path(&cfg_b));
                logs.borrow_mut()
                    .push(format!("Removed test site {removed}"));
            }
            let mut mgr_b = mgr.borrow_mut();
            mgr_b.health = zeno_core::health::HealthChecker::new(
                cfg_b.sites.clone(),
                cfg_b.check_interval_secs,
            );
            sync_ui(&app, &mgr_b, &logs.borrow());
        });
    }

    // Settings changed
    {
        let app_weak = app.as_weak();
        let cfg_rc = Rc::clone(&config_rc);
        app.on_settings_changed(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let mut cfg_b = cfg_rc.borrow_mut();
            let prev_auto = cfg_b.autostart;
            let installed_path = match &cfg_b.install_mode {
                InstallMode::Installed { path } => Some(PathBuf::from(path)),
                InstallMode::Portable => None,
            };
            cfg_b.autostart = app.get_autostart() && installed_path.is_some();
            cfg_b.auto_enable_on_launch = app.get_auto_enable();
            cfg_b.start_minimized = app.get_start_minimized();
            cfg_b.close_to_tray = app.get_close_to_tray();
            cfg_b.show_tray_notice = app.get_show_tray_notice();
            cfg_b.theme = match app.get_appearance_idx() {
                1 => CfgTheme::Light,
                2 => CfgTheme::Dark,
                _ => CfgTheme::System,
            };
            cfg_b.check_interval_secs = match app.get_interval_idx() {
                0 => 30,
                2 => 300,
                _ => 90,
            };
            if cfg_b.autostart != prev_auto
                && let Some(dir) = installed_path
                && !cfg!(feature = "preview")
            {
                let mut ops = WindowsSetupOps;
                if cfg_b.autostart {
                    let _ = ops.create_autostart_task(&dir.join("Zeno.exe"));
                } else {
                    let _ = ops.remove_autostart_task();
                }
            }
            let _ = cfg_b.save(&config_path(&cfg_b));
            log_app(&format!(
                "Settings saved: close_to_tray={} show_tray_notice={} start_minimized={} autostart={}",
                cfg_b.close_to_tray,
                cfg_b.show_tray_notice,
                cfg_b.start_minimized,
                cfg_b.autostart
            ));
        });
    }

    // Strategy changed / find best / reset
    {
        let app_weak = app.as_weak();
        let cfg_rc = Rc::clone(&config_rc);
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        app.on_strategy_changed(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let mut cfg_b = cfg_rc.borrow_mut();
            cfg_b.strategy_auto = app.get_strategy_mode_idx() == 0;
            cfg_b.strategy.max_payload = app.get_max_payload();
            cfg_b.strategy.block_quic = app.get_block_quic();
            cfg_b.strategy.use_public_dns = app.get_use_public_dns();
            cfg_b.strategy.gaming_mode = app.get_gaming_mode();
            cfg_b.strategy.gaming_port = if cfg_b.strategy.gaming_mode {
                idx_to_gaming_port(app.get_gaming_port_idx())
            } else {
                None
            };
            if cfg_b.strategy_auto && cfg_b.strategy.gaming_mode {
                cfg_b.strategy.preset = BypassPreset::Gaming;
            } else if cfg_b.strategy_auto {
                cfg_b.strategy.preset = BypassPreset::Standard;
            }
            if !cfg_b.strategy_auto {
                let p_idx = (app.get_manual_preset_idx() as usize).min(PRESET_CHOICES.len() - 1);
                cfg_b.strategy.preset = PRESET_CHOICES[p_idx];
                if cfg_b.strategy.preset == BypassPreset::Gaming && !cfg_b.strategy.gaming_mode {
                    cfg_b.strategy.gaming_mode = true;
                    cfg_b.strategy.gaming_port = idx_to_gaming_port(app.get_gaming_port_idx());
                    app.set_gaming_mode(true);
                }
                let ttl_val = app.get_manual_ttl();
                cfg_b.strategy.decoy_method = if ttl_val <= 0 {
                    DecoyMethod::WrongChecksum
                } else {
                    DecoyMethod::LowTtl((ttl_val as u8).clamp(1, 12))
                };
            }
            let _ = cfg_b.save(&config_path(&cfg_b));
            mgr.borrow_mut().strategy = cfg_b.strategy.clone();
            if be.borrow().is_running() {
                let _ = be.borrow_mut().apply(&cfg_b.strategy);
                logs.borrow_mut().push(format!(
                    "Restarted goodbyedpi.exe: {}",
                    format_active_flags(&cfg_b.strategy)
                ));
            }
            sync_ui(&app, &mgr.borrow(), &logs.borrow());
        });
    }
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        app.on_find_best(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            if !be.borrow().is_running() {
                logs.borrow_mut()
                    .push("Turn on bypass first before running Find best settings.");
                sync_ui(&app, &mgr.borrow(), &logs.borrow());
                return;
            }
            let next = {
                let mut mgr_b = mgr.borrow_mut();
                mgr_b.state = AppState::Searching;
                let base = mgr_b.strategy.clone();
                let n = mgr_b.ttl_search.start(base);
                mgr_b.strategy = n.clone();
                n
            };
            let _ = be.borrow_mut().apply(&next);
            logs.borrow_mut().push(format!(
                "Manual TTL search started ({})",
                format_active_flags(&next)
            ));
            sync_ui(&app, &mgr.borrow(), &logs.borrow());
            app.set_current_page(SharedString::from("home"));
        });
    }
    {
        let app_weak = app.as_weak();
        let cfg_rc = Rc::clone(&config_rc);
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        app.on_reset_auto(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let mut cfg_b = cfg_rc.borrow_mut();
            cfg_b.strategy_auto = true;
            cfg_b.strategy = Strategy::default();
            let _ = cfg_b.save(&config_path(&cfg_b));
            app.set_strategy_mode_idx(0);
            app.set_manual_preset_idx(0);
            app.set_max_payload(true);
            app.set_block_quic(true);
            app.set_use_public_dns(false);
            app.set_gaming_mode(false);
            app.set_gaming_port_idx(0);
            app.set_manual_ttl(0);
            mgr.borrow_mut().strategy = cfg_b.strategy.clone();
            if be.borrow().is_running() {
                let _ = be.borrow_mut().apply(&cfg_b.strategy);
            }
            logs.borrow_mut().push("Strategy reset to Auto");
            sync_ui(&app, &mgr.borrow(), &logs.borrow());
        });
    }

    // Run diagnostics (Logs screen)
    let diag_rx: Rc<RefCell<Option<std::sync::mpsc::Receiver<DiagMsg>>>> =
        Rc::new(RefCell::new(None));
    let diag_was_running = Rc::new(Cell::new(false));
    let diag_off_results: Rc<RefCell<Option<Vec<SiteDiagnostic>>>> = Rc::new(RefCell::new(None));
    let diag_poll_timer = slint::Timer::default();
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        let d_rx = Rc::clone(&diag_rx);
        let d_run = Rc::clone(&diag_running);
        let d_was = Rc::clone(&diag_was_running);
        let d_off = Rc::clone(&diag_off_results);
        let d_rep = Rc::clone(&last_diag_report);

        diag_poll_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(100),
            move || {
                let msg = if let Some(ref rx) = *d_rx.borrow() {
                    rx.try_recv().ok()
                } else {
                    None
                };
                let Some(msg) = msg else { return };
                let Some(app) = app_weak.upgrade() else {
                    d_run.set(false);
                    return;
                };

                match msg {
                    DiagMsg::OffDone(off_res) => {
                        *d_off.borrow_mut() = Some(off_res);
                        let strat = mgr.borrow().strategy.clone();
                        let sites: Vec<String> = mgr
                            .borrow()
                            .health
                            .sites
                            .iter()
                            .map(|s| s.site.clone())
                            .collect();

                        if !cfg!(feature = "preview") && !is_user_admin() {
                            let skipped: Vec<SiteDiagnostic> = sites
                                .iter()
                                .map(|s| SiteDiagnostic {
                                    site: s.clone(),
                                    dns: DnsCheckStatus::Failed(
                                        "Skipped (Administrator required)".into(),
                                    ),
                                    tcp_connect: StepOutcome::Skipped("Elevation required".into()),
                                    tls_handshake: StepOutcome::Skipped(
                                        "Elevation required".into(),
                                    ),
                                    http_status: None,
                                    http_detail: "Run Zeno as Administrator to test bypass ON"
                                        .into(),
                                    latency_ms: None,
                                })
                                .collect();
                            let (tx, rx) = std::sync::mpsc::channel();
                            *d_rx.borrow_mut() = Some(rx);
                            let _ = tx.send(DiagMsg::OnDone(skipped));
                            return;
                        }

                        if !cfg!(feature = "preview") {
                            let _ = ensure_vendor_ready();
                        }

                        if let Err(e) = be.borrow_mut().start(&strat) {
                            logs.borrow_mut()
                                .push(format!("Diagnostics failed to start bypass: {e}"));
                            d_run.set(false);
                            app.set_diagnostics_running(false);
                            *d_rx.borrow_mut() = None;
                            sync_ui(&app, &mgr.borrow(), &logs.borrow());
                            return;
                        }

                        let (tx, rx) = std::sync::mpsc::channel();
                        *d_rx.borrow_mut() = Some(rx);
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(1500));
                            let on_res = diagnose_sites_batch(&sites, Duration::from_secs(4));
                            let _ = tx.send(DiagMsg::OnDone(on_res));
                        });
                    }
                    DiagMsg::OnDone(on_res) => {
                        *d_rx.borrow_mut() = None;
                        if !d_was.get() {
                            let _ = be.borrow_mut().stop();
                        }
                        d_run.set(false);
                        app.set_diagnostics_running(false);

                        let off_res = d_off.borrow_mut().take().unwrap_or_default();
                        let mut comparisons = Vec::new();
                        for on in on_res {
                            if let Some(off) = off_res.iter().find(|o| o.site == on.site) {
                                let verdict = compute_verdict(off, &on);
                                comparisons.push(SiteDiagnosticComparison {
                                    site: on.site.clone(),
                                    off: off.clone(),
                                    on,
                                    verdict,
                                });
                            }
                        }

                        let strat = mgr.borrow().strategy.clone();
                        let report = DiagnosticsReport {
                            timestamp_utc: current_utc_iso(),
                            zeno_version: APP_VERSION.to_owned(),
                            os_version: windows_os_summary(),
                            active_flags: format_active_flags(&strat),
                            quic_blocked: strat.block_quic,
                            public_dns_enabled: strat.use_public_dns,
                            sites: comparisons,
                        };
                        let plain = report.format_plain_text();
                        *d_rep.borrow_mut() = Some(plain.clone());

                        {
                            let mut logs_b = logs.borrow_mut();
                            for line in plain.lines().filter(|l| !l.trim().is_empty()) {
                                logs_b.push(line.to_owned());
                            }
                        }
                        app.set_log_feedback(SharedString::from(
                            "Diagnostics complete — use Copy or Export to share report",
                        ));
                        sync_ui(&app, &mgr.borrow(), &logs.borrow());
                    }
                }
            },
        );
    }

    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        let d_rx = Rc::clone(&diag_rx);
        let d_run = Rc::clone(&diag_running);
        let d_was = Rc::clone(&diag_was_running);
        app.on_run_diagnostics(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            if d_run.get() {
                return;
            }
            d_run.set(true);
            app.set_diagnostics_running(true);
            app.set_log_feedback(SharedString::from(
                "Running step-by-step diagnostics (bypass off -> bypass on)…",
            ));

            let was_running = be.borrow().is_running();
            d_was.set(was_running);
            if was_running {
                let _ = be.borrow_mut().stop();
            }

            logs.borrow_mut().push("Running diagnostics…");
            sync_ui(&app, &mgr.borrow(), &logs.borrow());

            let sites: Vec<String> = mgr
                .borrow()
                .health
                .sites
                .iter()
                .map(|s| s.site.clone())
                .collect();
            let (tx, rx) = std::sync::mpsc::channel();
            *d_rx.borrow_mut() = Some(rx);
            std::thread::spawn(move || {
                let off_res = diagnose_sites_batch(&sites, Duration::from_secs(4));
                let _ = tx.send(DiagMsg::OffDone(off_res));
            });
        });
    }

    // Logs copy & export
    let build_export_text = {
        let logs = Rc::clone(&logs_rc);
        let d_rep = Rc::clone(&last_diag_report);
        move || -> String {
            if let Some(ref rep) = *d_rep.borrow() {
                format!("{rep}\n\n--- Event Log ---\n{}", logs.borrow().format_all())
            } else {
                logs.borrow().format_all()
            }
        }
    };

    {
        let app_weak = app.as_weak();
        let cfg_rc = Rc::clone(&config_rc);
        let get_text = build_export_text.clone();
        app.on_export_logs(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let export_path = cfg_rc.borrow().data_dir().join("zeno-logs.txt");
            match std::fs::write(&export_path, get_text()) {
                Ok(()) => app.set_log_feedback(SharedString::from(format!(
                    "Exported to {}",
                    export_path.display()
                ))),
                Err(e) => app.set_log_feedback(SharedString::from(format!("Export failed: {e}"))),
            }
        });
    }
    {
        let app_weak = app.as_weak();
        let get_text = build_export_text;
        app.on_copy_logs(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let text = get_text();
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                let _ = std::process::Command::new("clip")
                    .creation_flags(0x0800_0000)
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                    .and_then(|mut child| {
                        if let Some(mut stdin) = child.stdin.take() {
                            stdin.write_all(text.as_bytes())?;
                        }
                        child.wait()
                    });
            }
            app.set_log_feedback(SharedString::from("Copied report to clipboard"));
        });
    }

    // First-run Setup callbacks
    {
        let app_weak = app.as_weak();
        let cfg_rc = Rc::clone(&config_rc);
        app.on_setup_continue(move || {
            let Some(app) = app_weak.upgrade() else { return };
            if app.get_pick_install() {
                if !cfg!(feature = "preview") && !is_user_admin() {
                    app.set_setup_error(SharedString::from(
                        "Administrator permission is required. Choose Portable or relaunch as Administrator.",
                    ));
                    return;
                }

                let target = PathBuf::from(app.get_install_path().to_string());
                let Ok(exe) = std::env::current_exe() else { return };
                let req = InstallRequest {
                    target_dir: target.clone(),
                    source_exe: exe.clone(),
                    create_desktop_shortcut: true,
                    create_shortcut: app.get_create_shortcut(),
                    enable_autostart: app.get_enable_autostart(),
                    version: APP_VERSION.to_owned(),
                };
                let mut ops = WindowsSetupOps;
                match install_atomic(&mut ops, &req) {
                    Ok(installed_exe) => {
                        let dst_vendor = target.join("vendor");
                        let _ = ensure_embedded_vendor_files(
                            &dst_vendor,
                            EMBEDDED_GOODBYEDPI_EXE,
                            EMBEDDED_WINDIVERT_DLL,
                            EMBEDDED_WINDIVERT_SYS,
                        );
                        for (name, bytes) in [
                            ("LICENSE-GoodbyeDPI.txt", EMBEDDED_LICENSE_GDPI),
                            ("LICENSE-WinDivert.txt", EMBEDDED_LICENSE_WD),
                            ("NOTICE.txt", EMBEDDED_NOTICE),
                        ] {
                            if !bytes.is_empty() {
                                let _ = std::fs::write(dst_vendor.join(name), bytes);
                            }
                        }

                        let mut cfg_b = cfg_rc.borrow_mut();
                        cfg_b.install_mode = InstallMode::Installed {
                            path: target.to_string_lossy().into_owned(),
                        };
                        cfg_b.autostart = app.get_enable_autostart();
                        let _ = cfg_b.save(&config_path(&cfg_b));

                        if installed_exe != exe && !cfg!(feature = "preview") {
                            let _ = std::process::Command::new(&installed_exe).spawn();
                            let _ = slint::quit_event_loop();
                            return;
                        }

                        app.set_is_installed(true);
                        app.set_autostart(cfg_b.autostart);
                        app.set_current_page(SharedString::from("home"));
                    }
                    Err(e) => {
                        app.set_setup_error(SharedString::from(e.to_string()));
                    }
                }
            } else {
                let mut cfg_b = cfg_rc.borrow_mut();
                cfg_b.install_mode = InstallMode::Portable;
                cfg_b.autostart = false;
                let _ = cfg_b.save(&config_path(&cfg_b));
                let _ = ensure_vendor_ready();
                app.set_is_installed(false);
                app.set_autostart(false);
                app.set_current_page(SharedString::from("home"));
            }
        });
    }
    {
        app.on_setup_cancel(move || {
            let _ = slint::quit_event_loop();
        });
    }

    // Auto-tune TTL stepper (exact Sidestep 1500ms settle + verify goodbyedpi stayed alive + probe)
    let ttl_timer = slint::Timer::default();
    let ttl_probe_busy = Rc::new(AtomicBool::new(false));
    let ttl_rx: Rc<RefCell<Option<std::sync::mpsc::Receiver<Vec<HealthCheckResult>>>>> =
        Rc::new(RefCell::new(None));
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        let cfg_rc = Rc::clone(&config_rc);
        let busy = Rc::clone(&ttl_probe_busy);
        let rx_cell = Rc::clone(&ttl_rx);
        let d_run = Rc::clone(&diag_running);
        let vis = Rc::clone(&window_visible);
        ttl_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(150),
            move || {
                let Some(app) = app_weak.upgrade() else {
                    return;
                };
                if d_run.get() || !be.borrow().is_running() {
                    busy.store(false, Ordering::SeqCst);
                    *rx_cell.borrow_mut() = None;
                    return;
                }

                let finished_results = if let Some(ref rx) = *rx_cell.borrow() {
                    rx.try_recv().ok()
                } else {
                    None
                };
                if let Some(results) = finished_results {
                    *rx_cell.borrow_mut() = None;
                    busy.store(false, Ordering::SeqCst);

                    // Verify goodbyedpi stayed alive before trusting the probe result (Sidestep check)
                    if let Some(exit_msg) = be.borrow_mut().poll_exited() {
                        logs.borrow_mut().push(exit_msg);
                    }

                    let mut mgr_b = mgr.borrow_mut();
                    mgr_b.health.apply_results(&results);
                    let overall = mgr_b.health.overall_status();
                    if let Some(next_strat) = mgr_b.on_ttl_result(overall) {
                        if matches!(mgr_b.state, AppState::On) {
                            // Already running the winning strategy — save to config without restarting
                            let mut cfg_b = cfg_rc.borrow_mut();
                            cfg_b.strategy = next_strat.clone();
                            let _ = cfg_b.save(&config_path(&cfg_b));
                        } else {
                            let _ = be.borrow_mut().apply(&next_strat);
                        }
                    }
                    let msg = match mgr_b.state {
                        AppState::On => format!(
                            "Auto-tune passed and saved: {}",
                            format_active_flags(&mgr_b.strategy)
                        ),
                        AppState::Searching => format!(
                            "TTL probe -> {:?}; trying {}",
                            overall,
                            format_active_flags(&mgr_b.strategy)
                        ),
                        _ => mgr_b
                            .warning
                            .clone()
                            .unwrap_or_else(|| format!("State -> {:?}", mgr_b.state)),
                    };
                    logs.borrow_mut().push(msg);
                    if vis.get() {
                        sync_ui(&app, &mgr_b, &logs.borrow());
                    }
                    return;
                }

                if mgr.borrow().state == AppState::Searching && !busy.swap(true, Ordering::SeqCst) {
                    let sites: Vec<String> = mgr
                        .borrow()
                        .health
                        .sites
                        .iter()
                        .map(|s| s.site.clone())
                        .collect();
                    let (tx, rx) = std::sync::mpsc::channel::<Vec<HealthCheckResult>>();
                    *rx_cell.borrow_mut() = Some(rx);
                    std::thread::spawn(move || {
                        // Sidestep tune_worker waits 1500ms after restarting goodbyedpi before probing
                        std::thread::sleep(Duration::from_millis(1500));
                        let res = probe_sites_real(&sites, Duration::from_secs(4));
                        let _ = tx.send(res);
                    });
                }
            },
        );
    }

    // Periodic health check timer (Sidestep default 90s while On; paused mid-match in Gaming mode)
    let timer = slint::Timer::default();
    {
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let h_rx = Rc::clone(&health_rx);
        let d_run = Rc::clone(&diag_running);
        let cfg_rc = Rc::clone(&config_rc);
        let interval = Duration::from_secs(cfg.check_interval_secs.max(15));
        timer.start(slint::TimerMode::Repeated, interval, move || {
            if d_run.get()
                || !be.borrow().is_running()
                || !be.borrow().is_confirmed()
                || mgr.borrow().state == AppState::Searching
                || (cfg_rc.borrow().strategy.gaming_mode && mgr.borrow().state == AppState::On)
            {
                return;
            }
            if h_rx.borrow().is_some() {
                return;
            }
            let sites: Vec<String> = mgr
                .borrow()
                .health
                .sites
                .iter()
                .map(|s| s.site.clone())
                .collect();
            let (tx, rx) = std::sync::mpsc::channel();
            *h_rx.borrow_mut() = Some(rx);
            std::thread::spawn(move || {
                let results = probe_sites_real(&sites, Duration::from_secs(4));
                let _ = tx.send(results);
            });
        });
    }

    // Automatically turn on if auto_enable_on_launch is enabled (already elevated via manifest)
    if cfg.auto_enable_on_launch && !first_run && is_user_admin() && !app.get_driver_damaged() {
        app.invoke_toggle_bypass();
    }

    if start_hidden {
        log_app("Starting hidden in system tray (--minimized / start_minimized)");
    } else {
        app.show()?;
    }

    slint::run_event_loop_until_quit()?;

    log_app("Event loop exited; cleaning up driver, tray, and IPC");
    let _ = backend.borrow_mut().stop();
    if !cfg!(feature = "preview") {
        kill_stale_goodbyedpi();
        stop_windivert_service();
    }
    tray_handle.borrow_mut().shutdown();
    Ok(())
}
