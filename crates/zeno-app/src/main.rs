#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod mock_backend;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeno_core::backend::DesyncBackend;
use zeno_core::config::{InstallMode, Theme as CfgTheme, ZenoConfig, validate_hostname};
use zeno_core::health::{HealthCheckResult, HealthStatus, build_probe_client_hello};
use zeno_core::logs::LogBuffer;
use zeno_core::speedtest::{SpeedTestResult, format_mbps};
use zeno_core::state::{AppState, StateManager};
use zeno_core::strategy::{DecoyMethod, Strategy};
use zeno_win::driver::stop_windivert_service;
use zeno_win::setup::{WindowsSetupOps, install_atomic, uninstall_atomic};
use zeno_win::{
    InstallRequest, SingleInstanceGuard, TrayEvent, TrayHandle, WinDivertBackend,
    drag_active_window, focus_existing_window, is_user_admin, is_windows_dark_theme,
    relaunch_elevated, run_https_speed_test,
};

slint::include_modules!();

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
        Box::new(WinDivertBackend::new(vendor_dir))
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
            "Starting the bypass".to_owned(),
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
            "Open Advanced to change the strategy".to_owned(),
        ),
        AppState::Searching => {
            let ttl_sub = match mgr.ttl_search.state() {
                zeno_core::ttl_search::TtlSearchState::Searching { ttl } => {
                    format!("Testing TTL {ttl} of 12…")
                }
                _ => "Testing TTL 1 to 12…".to_owned(),
            };
            ("tuning", "Finding the best settings…".to_owned(), ttl_sub)
        }
        AppState::Unreachable => (
            "unreachable",
            "Unreachable".to_owned(),
            "This site is blocked by IP and can’t be fixed here".to_owned(),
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

    match mgr.strategy.decoy_method {
        DecoyMethod::WrongChecksum => {
            app.set_ttl_label(SharedString::from("Auto (checksum)"));
            app.set_fake_label(SharedString::from("Bad checksum"));
        }
        DecoyMethod::LowTtl(ttl) => {
            app.set_ttl_label(SharedString::from(format!("Auto (found: {ttl})")));
            app.set_fake_label(SharedString::from(format!("Low TTL ({ttl})")));
        }
    }
}

fn probe_site(site: &str, timeout: Duration) -> HealthCheckResult {
    if cfg!(feature = "preview") {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Passed,
            latency_ms: Some(18),
        };
    }

    let addr_str = format!("{site}:443");
    let Ok(mut addrs) = addr_str.to_socket_addrs() else {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Unreachable,
            latency_ms: None,
        };
    };

    let Some(addr) = addrs.next() else {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Unreachable,
            latency_ms: None,
        };
    };

    let start = Instant::now();
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Unreachable,
            latency_ms: None,
        };
    };

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let hello = build_probe_client_hello(site);
    if stream.write_all(&hello).is_err() {
        return HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Blocked,
            latency_ms: None,
        };
    }

    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(n) if n > 0 => HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Passed,
            latency_ms: Some(start.elapsed().as_millis() as u64),
        },
        _ => HealthCheckResult {
            site: site.to_owned(),
            status: HealthStatus::Blocked,
            latency_ms: None,
        },
    }
}

fn probe_sites_parallel(sites: &[String], timeout: Duration) -> Vec<HealthCheckResult> {
    let handles: Vec<_> = sites
        .iter()
        .map(|s| {
            let site = s.clone();
            std::thread::spawn(move || probe_site(&site, timeout))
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Handle --uninstall CLI flag before UI startup
    if std::env::args().any(|a| a == "--uninstall") {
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

    // Clean any orphaned driver service from an earlier crash
    if !cfg!(feature = "preview") {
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

    // Verify WinDivert driver files at launch (non-preview)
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

    // System tray integration (updates tray icon only when running state changes)
    let (tray_tx, tray_rx) = std::sync::mpsc::channel::<TrayEvent>();
    let tray_handle = Rc::new(TrayHandle::spawn(tray_tx));
    let last_tray_active = Rc::new(std::cell::Cell::new(None::<bool>));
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
        health_poll_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(80),
            move || {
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
                        logs_b.push(format!("{} {:?}", r.site, r.status));
                    }
                    if let Some(new_strat) = mgr_b.on_health_results(&results) {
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

    // Toggle bypass (non-blocking: starts driver and probes sites on a background thread)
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
                                "Administrator permission is required for the WinDivert driver.",
                            );
                            logs_b.push("Elevation declined by user");
                            sync_ui(&app, &mgr_b, &logs_b);
                            return;
                        }
                    }
                }
                mgr_b.start();
                logs_b.push("Bypass starting");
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
                            let results = probe_sites_parallel(&sites, Duration::from_secs(2));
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
            let cfg_clone = Rc::clone(&cfg_rc);

            if cfg!(feature = "preview") {
                // In preview mode, show sample results safely without network I/O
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
            let _ = cfg_clone;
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
        app.on_strategy_changed(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let mut cfg_b = cfg_rc.borrow_mut();
            cfg_b.strategy_auto = app.get_strategy_mode_idx() == 0;
            cfg_b.strategy.max_payload = app.get_max_payload();
            let _ = cfg_b.save(&config_path(&cfg_b));
            mgr.borrow_mut().strategy = cfg_b.strategy.clone();
            if be.borrow().is_running() {
                let _ = be.borrow_mut().apply(&cfg_b.strategy);
            }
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
            mgr.borrow_mut().strategy = cfg_b.strategy.clone();
            if be.borrow().is_running() {
                let _ = be.borrow_mut().apply(&cfg_b.strategy);
            }
            logs.borrow_mut().push("Strategy reset to Auto");
            sync_ui(&app, &mgr.borrow(), &logs.borrow());
        });
    }

    // Logs copy & export
    {
        let app_weak = app.as_weak();
        let logs = Rc::clone(&logs_rc);
        let cfg_rc = Rc::clone(&config_rc);
        app.on_export_logs(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let export_path = cfg_rc.borrow().data_dir().join("zeno-logs.txt");
            match std::fs::write(&export_path, logs.borrow().format_all()) {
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
        let logs = Rc::clone(&logs_rc);
        app.on_copy_logs(move || {
            let Some(app) = app_weak.upgrade() else {
                return;
            };
            let text = logs.borrow().format_all();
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
            app.set_log_feedback(SharedString::from("Copied to clipboard"));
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
                    version: "0.1.0".to_owned(),
                };
                let mut ops = WindowsSetupOps;
                match install_atomic(&mut ops, &req) {
                    Ok(installed_exe) => {
                        // Copy optional vendor/ files next to the setup exe into the install folder
                        if let Some(src_dir) = exe.parent() {
                            let src_vendor = src_dir.join("vendor");
                            let dst_vendor = target.join("vendor");
                            if src_vendor.exists() {
                                let _ = std::fs::create_dir_all(&dst_vendor);
                                for f in ["WinDivert.dll", "WinDivert64.sys"] {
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

                        // Launch the newly installed Zeno.exe and exit the setup instance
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

    // TTL search background stepper (drives TTL 1..12 when StateManager enters Searching)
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
        ttl_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(150),
            move || {
                let Some(app) = app_weak.upgrade() else {
                    return;
                };
                if !be.borrow().is_running() {
                    busy.store(false, Ordering::SeqCst);
                    *rx_cell.borrow_mut() = None;
                    return;
                }

                // Check if an active probe thread finished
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
                        AppState::On => {
                            if let Some(ref w) = mgr_b.warning {
                                w.clone()
                            } else {
                                format!("TTL search succeeded: {:?}", mgr_b.strategy.decoy_method)
                            }
                        }
                        AppState::Searching => format!("TTL probe -> {:?}, trying next", overall),
                        _ => format!("State -> {:?}", mgr_b.state),
                    };
                    logs.borrow_mut().push(msg);
                    sync_ui(&app, &mgr_b, &logs.borrow());
                    return;
                }

                // Start next probe if Searching and not busy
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
                        let res = probe_sites_parallel(&sites, Duration::from_secs(2));
                        let _ = tx.send(res);
                    });
                }
            },
        );
    }

    // Periodic health check timer (non-blocking parallel probes)
    let timer = slint::Timer::default();
    {
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let h_rx = Rc::clone(&health_rx);
        let interval = Duration::from_secs(cfg.check_interval_secs.max(10));
        timer.start(slint::TimerMode::Repeated, interval, move || {
            if !be.borrow().is_running() || mgr.borrow().state == AppState::Searching {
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
                let results = probe_sites_parallel(&sites, Duration::from_secs(2));
                let _ = tx.send(results);
            });
        });
    }

    app.run()?;

    let _ = backend.borrow_mut().stop();
    if !cfg!(feature = "preview") {
        stop_windivert_service();
    }
    Ok(())
}
