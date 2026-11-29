#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod mock_backend;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use zeno_core::strategy::{BypassPreset, DecoyMethod, Strategy, format_active_flags};
use zeno_win::driver::stop_windivert_service;
use zeno_win::setup::{WindowsSetupOps, install_atomic, uninstall_atomic};
use zeno_win::{
    GoodbyeDpiBackend, InstallRequest, SingleInstanceGuard, TrayEvent, TrayHandle, current_utc_iso,
    diagnose_site, drag_active_window, focus_existing_window, is_user_admin, is_windows_dark_theme,
    kill_stale_goodbyedpi, probe_sites_https_parallel, relaunch_elevated, run_https_speed_test,
    windows_os_summary,
};

slint::include_modules!();

const APP_VERSION: &str = "0.3.0";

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
        let vendor_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("vendor")))
            .unwrap_or_else(|| PathBuf::from("vendor"));
        Box::new(GoodbyeDpiBackend::new(vendor_dir))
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
            "Starting GoodbyeDPI".to_owned(),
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
                zeno_core::ttl_search::TtlSearchState::Searching { ttl } => {
                    format!("Testing TTL {ttl} of 12…")
                }
                zeno_core::ttl_search::TtlSearchState::SearchingAlt { index, total } => {
                    format!("Testing alternative mode {index} of {total}…")
                }
                _ => "Finding a working preset…".to_owned(),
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

    match mgr.strategy.preset {
        BypassPreset::Standard => match mgr.strategy.decoy_method {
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
        },
        BypassPreset::WrongSeq => {
            app.set_ttl_label(SharedString::from("Alt (wrong seq)"));
            app.set_fake_label(SharedString::from("Wrong TCP seq"));
        }
        BypassPreset::Mode5 => {
            app.set_ttl_label(SharedString::from("Auto TTL (-5)"));
            app.set_fake_label(SharedString::from("GoodbyeDPI -5"));
        }
        BypassPreset::Mode6 => {
            app.set_ttl_label(SharedString::from("Wrong seq (-6)"));
            app.set_fake_label(SharedString::from("GoodbyeDPI -6"));
        }
        BypassPreset::PassiveLowTtl(ttl) => {
            app.set_ttl_label(SharedString::from(format!("Passive TTL {ttl}")));
            app.set_fake_label(SharedString::from(format!("Low TTL ({ttl})")));
        }
        BypassPreset::Mode1 => {
            app.set_ttl_label(SharedString::from("Legacy (-1)"));
            app.set_fake_label(SharedString::from("GoodbyeDPI -1"));
        }
    }
    app.set_active_flags(SharedString::from(format_active_flags(&mgr.strategy)));
    app.set_block_quic(mgr.strategy.block_quic);
    app.set_use_public_dns(mgr.strategy.use_public_dns);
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
    // Handle --uninstall CLI flag before UI startup
    if std::env::args().any(|a| a == "--uninstall") {
        kill_stale_goodbyedpi();
        let exe = std::env::current_exe()?;
        if let Some(dir) = exe.parent() {
            let mut ops = WindowsSetupOps;
            let _ = uninstall_atomic(&mut ops, dir);
        }
        return Ok(());
    }

    // Single-instance guard (non-preview): focus existing window if already running
    let _instance_guard = if !cfg!(feature = "preview") {
        match SingleInstanceGuard::try_acquire() {
            Ok(Some(g)) => Some(g),
            Ok(None) => {
                let _ = focus_existing_window("Zeno");
                return Ok(());
            }
            Err(_) => None,
        }
    } else {
        None
    };

    // Clean any orphaned GoodbyeDPI process or WinDivert driver service from an earlier crash
    if !cfg!(feature = "preview") {
        kill_stale_goodbyedpi();
        stop_windivert_service();
    }

    tracing_subscriber::fmt()
        .with_env_filter("zeno=info")
        .init();

    let (cfg, mut first_run) = if cfg!(feature = "preview") {
        (ZenoConfig::default(), false)
    } else {
        load_existing_config()
    };
    if std::env::args().any(|a| a == "--install-prompt") {
        first_run = true;
    }
    let start_minimized_arg = std::env::args().any(|a| a == "--minimized");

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

    let app = App::new()?;
    app.set_version_text(SharedString::from(APP_VERSION));
    if first_run {
        app.set_current_page(SharedString::from("firstrun"));
    } else if start_minimized_arg || cfg.start_minimized {
        app.window().set_minimized(true);
    }

    let is_installed = matches!(cfg.install_mode, InstallMode::Installed { .. });
    app.set_is_installed(is_installed);
    app.set_autostart(cfg.autostart);
    app.set_auto_enable(cfg.auto_enable_on_launch);
    app.set_start_minimized(cfg.start_minimized);
    app.set_close_to_tray(cfg.close_to_tray);
    app.set_speed_host(SharedString::from(&cfg.speed_test_host));
    app.set_max_payload(cfg.strategy.max_payload);
    app.set_block_quic(cfg.strategy.block_quic);
    app.set_use_public_dns(cfg.strategy.use_public_dns);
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

    sync_ui(&app, &state_mgr.borrow(), &logs_rc.borrow());

    // Verify GoodbyeDPI + WinDivert binaries at launch (non-preview)
    if !cfg!(feature = "preview") {
        let vendor_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("vendor")))
            .unwrap_or_else(|| PathBuf::from("vendor"));
        if zeno_win::driver::resolve_vendor_files(&vendor_dir).is_err() {
            app.set_driver_damaged(true);
            state_mgr
                .borrow_mut()
                .on_error("Zeno’s driver files are missing or damaged");
            sync_ui(&app, &state_mgr.borrow(), &logs_rc.borrow());
        }
    }

    // Repair driver callback
    {
        let app_weak = app.as_weak();
        app.on_repair_driver(move || {
            let setup_exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("Zeno-Setup.exe")))
                .filter(|p| p.exists());
            if let Some(exe) = setup_exe {
                let _ = std::process::Command::new(exe).arg("--repair").spawn();
                let _ = slint::quit_event_loop();
            } else if let Some(a) = app_weak.upgrade() {
                a.set_status_sub(SharedString::from(
                    "Run Zeno-Setup.exe --repair to restore missing driver files.",
                ));
            }
        });
    }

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
        let app_weak = app.as_weak();
        let be = Rc::clone(&backend);
        let cfg_rc = Rc::clone(&config_rc);
        app.on_close_window(move || {
            if cfg_rc.borrow().close_to_tray
                && let Some(a) = app_weak.upgrade()
            {
                let _ = a.hide();
                return;
            }
            let _ = be.borrow_mut().stop();
            let _ = slint::quit_event_loop();
        });
    }
    {
        let app_weak = app.as_weak();
        let be = Rc::clone(&backend);
        let cfg_rc = Rc::clone(&config_rc);
        app.window().on_close_requested(move || {
            if cfg_rc.borrow().close_to_tray
                && let Some(a) = app_weak.upgrade()
            {
                let _ = a.hide();
                return slint::CloseRequestResponse::KeepWindowShown;
            }
            let _ = be.borrow_mut().stop();
            slint::CloseRequestResponse::HideWindow
        });
    }

    // System tray integration
    let (tray_tx, tray_rx) = std::sync::mpsc::channel::<TrayEvent>();
    let tray_handle = Rc::new(TrayHandle::spawn(tray_tx));
    let last_tray_active = Rc::new(Cell::new(None::<bool>));
    let tray_timer = slint::Timer::default();
    {
        let app_weak = app.as_weak();
        let be = Rc::clone(&backend);
        let th = Rc::clone(&tray_handle);
        let last_act = Rc::clone(&last_tray_active);
        tray_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(120),
            move || {
                while let Ok(ev) = tray_rx.try_recv() {
                    match ev {
                        TrayEvent::OpenWindow => {
                            if let Some(a) = app_weak.upgrade() {
                                let _ = a.show();
                                a.window().set_minimized(false);
                            }
                        }
                        TrayEvent::ToggleBypass => {
                            if let Some(a) = app_weak.upgrade() {
                                a.invoke_toggle_bypass();
                            }
                        }
                        TrayEvent::Quit => {
                            let _ = be.borrow_mut().stop();
                            let _ = slint::quit_event_loop();
                        }
                    }
                }
                let now_active = be.borrow().is_running();
                if last_act.get() != Some(now_active) {
                    last_act.set(Some(now_active));
                    th.set_active(now_active);
                }
            },
        );
    }

    let diag_running = Rc::new(Cell::new(false));

    // Shared non-blocking health-check result channel
    let health_rx: Rc<RefCell<Option<std::sync::mpsc::Receiver<Vec<HealthCheckResult>>>>> =
        Rc::new(RefCell::new(None));
    let health_poll_timer = slint::Timer::default();
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        let h_rx = Rc::clone(&health_rx);
        let d_run = Rc::clone(&diag_running);
        health_poll_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(80),
            move || {
                if d_run.get() {
                    return;
                }
                let finished = if let Some(ref rx) = *h_rx.borrow() {
                    rx.try_recv().ok()
                } else {
                    None
                };
                if let Some(results) = finished {
                    *h_rx.borrow_mut() = None;
                    let Some(app) = app_weak.upgrade() else {
                        return;
                    };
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
                    if let Some(new_strat) = mgr_b.on_health_results(&results) {
                        logs_b.push(format!(
                            "Auto-tune restarting GoodbyeDPI: {}",
                            format_active_flags(&new_strat)
                        ));
                        let _ = be.borrow_mut().apply(&new_strat);
                    }
                    sync_ui(&app, &mgr_b, &logs_b);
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

    // Toggle bypass (non-blocking: starts GoodbyeDPI + QUIC drop and probes sites via real HTTPS)
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        let h_rx = Rc::clone(&health_rx);
        app.on_toggle_bypass(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let mut mgr_b = mgr.borrow_mut();
            let mut be_b = be.borrow_mut();
            let mut logs_b = logs.borrow_mut();

            if be_b.is_running() {
                *h_rx.borrow_mut() = None;
                if let Err(e) = be_b.stop() {
                    mgr_b.on_error(e.to_string());
                    logs_b.push(format!("Stop failed: {e}"));
                } else {
                    mgr_b.stop();
                    logs_b.push("Bypass stopped");
                }
            } else {
                if !cfg!(feature = "preview") && !is_user_admin() {
                    match relaunch_elevated("") {
                        Ok(true) => {
                            let _ = slint::quit_event_loop();
                            return;
                        }
                        _ => {
                            mgr_b.on_error(
                                "Administrator permission is required for GoodbyeDPI & WinDivert.",
                            );
                            logs_b.push("Elevation declined by user");
                            sync_ui(&app, &mgr_b, &logs_b);
                            return;
                        }
                    }
                }
                mgr_b.start();
                logs_b.push(format!(
                    "Starting GoodbyeDPI ({}, QUIC block={})",
                    format_active_flags(&mgr_b.strategy),
                    if mgr_b.strategy.block_quic {
                        "on"
                    } else {
                        "off"
                    }
                ));
                sync_ui(&app, &mgr_b, &logs_b);
                match be_b.start(&mgr_b.strategy) {
                    Ok(()) => {
                        mgr_b.mark_running();
                        logs_b.push("Bypass started");
                        let sites: Vec<String> =
                            mgr_b.health.sites.iter().map(|s| s.site.clone()).collect();
                        let (tx, rx) = std::sync::mpsc::channel();
                        *h_rx.borrow_mut() = Some(rx);
                        std::thread::spawn(move || {
                            // Brief settling delay so GoodbyeDPI & WinDivert finish opening filters
                            std::thread::sleep(Duration::from_millis(250));
                            let results = probe_sites_real(&sites, Duration::from_secs(4));
                            let _ = tx.send(results);
                        });
                    }
                    Err(e) => {
                        mgr_b.on_error(e.to_string());
                        logs_b.push(format!("Start failed: {e}"));
                    }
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
            cfg_b.autostart =
                app.get_autostart() && matches!(cfg_b.install_mode, InstallMode::Installed { .. });
            cfg_b.auto_enable_on_launch = app.get_auto_enable();
            cfg_b.start_minimized = app.get_start_minimized();
            cfg_b.close_to_tray = app.get_close_to_tray();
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
            let _ = cfg_b.save(&config_path(&cfg_b));
        });
    }

    // Strategy changed / reset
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
            if !cfg_b.strategy_auto {
                cfg_b.strategy.preset = BypassPreset::Standard;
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
                    "Restarted GoodbyeDPI: {}",
                    format_active_flags(&cfg_b.strategy)
                ));
            }
            sync_ui(&app, &mgr.borrow(), &logs.borrow());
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
            app.set_max_payload(true);
            app.set_block_quic(true);
            app.set_use_public_dns(false);
            app.set_manual_ttl(0);
            mgr.borrow_mut().strategy = cfg_b.strategy.clone();
            if be.borrow().is_running() {
                let _ = be.borrow_mut().apply(&cfg_b.strategy);
            }
            logs.borrow_mut().push("Strategy reset to Auto");
            sync_ui(&app, &mgr.borrow(), &logs.borrow());
        });
    }

    // Run diagnostics (Logs screen): step-by-step DNS -> TCP -> TLS -> HTTP with bypass OFF and ON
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
                            // Cannot start GoodbyeDPI without elevation; synthesize skipped ON entries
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
                            std::thread::sleep(Duration::from_millis(350));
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
                            logs_b.push(format!(
                                "Diagnostics finished (flags: {}, QUIC block: {})",
                                report.active_flags, report.quic_blocked
                            ));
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

    // Logs copy & export (includes full DiagnosticsReport when available)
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
                    match relaunch_elevated("--install-prompt") {
                        Ok(true) => {
                            let _ = slint::quit_event_loop();
                            return;
                        }
                        _ => {
                            app.set_setup_error(SharedString::from(
                                "Administrator permission was declined. Choose Portable or try again.",
                            ));
                            return;
                        }
                    }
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
                        if let Some(src_dir) = exe.parent() {
                            let src_vendor = src_dir.join("vendor");
                            let dst_vendor = target.join("vendor");
                            if src_vendor.exists() {
                                let _ = std::fs::create_dir_all(&dst_vendor);
                                for f in [
                                    "goodbyedpi.exe",
                                    "WinDivert.dll",
                                    "WinDivert64.sys",
                                    "LICENSE-GoodbyeDPI.txt",
                                    "LICENSE-WinDivert.txt",
                                    "NOTICE.txt",
                                ] {
                                    let sf = src_vendor.join(f);
                                    if sf.exists() {
                                        let _ = std::fs::copy(&sf, dst_vendor.join(f));
                                    }
                                }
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

    // Auto-tune preset ladder stepper (restarts GoodbyeDPI with next preset until real HTTPS passes)
    let ttl_timer = slint::Timer::default();
    let ttl_probe_busy = Rc::new(AtomicBool::new(false));
    let ttl_rx: Rc<RefCell<Option<std::sync::mpsc::Receiver<Vec<HealthCheckResult>>>>> =
        Rc::new(RefCell::new(None));
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let logs = Rc::clone(&logs_rc);
        let busy = Rc::clone(&ttl_probe_busy);
        let rx_cell = Rc::clone(&ttl_rx);
        let d_run = Rc::clone(&diag_running);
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
                    let mut mgr_b = mgr.borrow_mut();
                    mgr_b.health.apply_results(&results);
                    let overall = mgr_b.health.overall_status();
                    if let Some(next_strat) = mgr_b.on_ttl_result(overall) {
                        let _ = be.borrow_mut().apply(&next_strat);
                    }
                    let msg = match mgr_b.state {
                        AppState::On => format!(
                            "Auto-tune succeeded: {}",
                            format_active_flags(&mgr_b.strategy)
                        ),
                        AppState::Searching => format!(
                            "Preset probe -> {:?}; trying {}",
                            overall,
                            format_active_flags(&mgr_b.strategy)
                        ),
                        _ => mgr_b
                            .warning
                            .clone()
                            .unwrap_or_else(|| format!("State -> {:?}", mgr_b.state)),
                    };
                    logs.borrow_mut().push(msg);
                    sync_ui(&app, &mgr_b, &logs.borrow());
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
                        // Allow restarted goodbyedpi.exe time to initialize WinDivert
                        std::thread::sleep(Duration::from_millis(350));
                        let res = probe_sites_real(&sites, Duration::from_secs(4));
                        let _ = tx.send(res);
                    });
                }
            },
        );
    }

    // Periodic health check timer (non-blocking parallel real HTTPS probes)
    let timer = slint::Timer::default();
    {
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let h_rx = Rc::clone(&health_rx);
        let d_run = Rc::clone(&diag_running);
        let interval = Duration::from_secs(cfg.check_interval_secs.max(10));
        timer.start(slint::TimerMode::Repeated, interval, move || {
            if d_run.get() || !be.borrow().is_running() || mgr.borrow().state == AppState::Searching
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

    app.run()?;

    let _ = backend.borrow_mut().stop();
    if !cfg!(feature = "preview") {
        kill_stale_goodbyedpi();
        stop_windivert_service();
    }
    Ok(())
}
