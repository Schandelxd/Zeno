#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod mock_backend;

use slint::{ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};
use zeno_core::backend::DesyncBackend;
use zeno_core::config::{InstallMode, ZenoConfig};
use zeno_core::health::{build_probe_client_hello, HealthCheckResult, HealthStatus};
use zeno_core::state::{AppState, StateManager};
use zeno_core::strategy::{DecoyMethod, SplitPosition, Strategy};
use zeno_win::WinDivertBackend;

slint::include_modules!();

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

fn sync_ui(app: &App, mgr: &StateManager) {
    let (state_str, status_text) = match &mgr.state {
        AppState::Off => ("off", "Bypass is off".to_owned()),
        AppState::Starting => ("starting", "Starting…".to_owned()),
        AppState::On => ("on", "Bypass is on".to_owned()),
        AppState::Blocked => ("blocked", "Blocked".to_owned()),
        AppState::Searching => ("searching", "Blocked, tuning TTL…".to_owned()),
        AppState::Unreachable => ("unreachable", "Unreachable: IP block".to_owned()),
        AppState::Error(msg) => ("error", format!("Error: {msg}")),
    };

    app.set_app_state(SharedString::from(state_str));
    app.set_status_text(SharedString::from(status_text));
    app.set_warning_text(SharedString::from(mgr.warning.as_deref().unwrap_or("")));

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
                latency_ms: s.latency_ms.unwrap_or(0) as i32,
            }
        })
        .collect();

    app.set_sites(ModelRc::new(VecModel::from(site_models)));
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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter("zeno=info")
        .init();

    let default_cfg = ZenoConfig::default();
    let cfg_file = config_path(&default_cfg);
    let cfg = ZenoConfig::load(&cfg_file).unwrap_or(default_cfg);

    let state_mgr = Rc::new(RefCell::new(StateManager::new(
        cfg.strategy.clone(),
        cfg.sites.clone(),
        cfg.check_interval_secs,
    )));
    let backend = Rc::new(RefCell::new(create_backend()));
    let config_rc = Rc::new(RefCell::new(cfg.clone()));

    let app = App::new()?;
    app.set_autostart(cfg.autostart);
    app.set_check_interval(cfg.check_interval_secs as i32);
    app.set_install_mode_text(SharedString::from(match &cfg.install_mode {
        InstallMode::Portable => "Portable",
        InstallMode::Installed { .. } => "Installed",
    }));
    app.set_decoy_sni(SharedString::from(&cfg.strategy.decoy_sni));
    app.set_reverse_frag(cfg.strategy.reverse_frag);
    app.set_max_payload(cfg.strategy.max_payload);
    match cfg.strategy.decoy_method {
        DecoyMethod::WrongChecksum => app.set_decoy_method(SharedString::from("wrong-checksum")),
        DecoyMethod::LowTtl(ttl) => {
            app.set_decoy_method(SharedString::from("low-ttl"));
            app.set_ttl_value(ttl as i32);
        }
    }
    sync_ui(&app, &state_mgr.borrow());

    // Toggle bypass
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        app.on_toggle_bypass(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let mut mgr_b = mgr.borrow_mut();
            let mut be_b = be.borrow_mut();

            if be_b.is_running() {
                if let Err(e) = be_b.stop() {
                    mgr_b.on_error(e.to_string());
                } else {
                    mgr_b.stop();
                }
            } else {
                mgr_b.start();
                sync_ui(&app, &mgr_b);
                match be_b.start(&mgr_b.strategy) {
                    Ok(()) => {
                        mgr_b.mark_running();
                        let results: Vec<HealthCheckResult> = mgr_b
                            .health
                            .sites
                            .iter()
                            .map(|s| probe_site(&s.site, Duration::from_secs(3)))
                            .collect();
                        if let Some(new_strat) = mgr_b.on_health_results(&results) {
                            let _ = be_b.apply(&new_strat);
                        }
                        app.set_last_check_time(SharedString::from("just now"));
                    }
                    Err(e) => {
                        mgr_b.on_error(e.to_string());
                    }
                }
            }
            sync_ui(&app, &mgr_b);
        });
    }

    // Add site
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let cfg_rc = Rc::clone(&config_rc);
        app.on_add_site(move |site| {
            let Some(app) = app_weak.upgrade() else { return };
            let trimmed = site.trim().to_owned();
            if trimmed.is_empty() {
                return;
            }
            let mut cfg_b = cfg_rc.borrow_mut();
            if !cfg_b.sites.contains(&trimmed) {
                cfg_b.sites.push(trimmed.clone());
                let _ = cfg_b.save(&config_path(&cfg_b));
            }
            let mut mgr_b = mgr.borrow_mut();
            mgr_b.health = zeno_core::health::HealthChecker::new(
                cfg_b.sites.clone(),
                cfg_b.check_interval_secs,
            );
            sync_ui(&app, &mgr_b);
        });
    }

    // Remove site
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let cfg_rc = Rc::clone(&config_rc);
        app.on_remove_site(move |idx| {
            let Some(app) = app_weak.upgrade() else { return };
            let mut cfg_b = cfg_rc.borrow_mut();
            let idx = idx as usize;
            if idx < cfg_b.sites.len() {
                cfg_b.sites.remove(idx);
                let _ = cfg_b.save(&config_path(&cfg_b));
            }
            let mut mgr_b = mgr.borrow_mut();
            mgr_b.health = zeno_core::health::HealthChecker::new(
                cfg_b.sites.clone(),
                cfg_b.check_interval_secs,
            );
            sync_ui(&app, &mgr_b);
        });
    }

    // Save strategy
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let cfg_rc = Rc::clone(&config_rc);
        app.on_save_strategy(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let decoy_method = if app.get_decoy_method() == "low-ttl" {
                DecoyMethod::LowTtl(app.get_ttl_value().clamp(1, 12) as u8)
            } else {
                DecoyMethod::WrongChecksum
            };
            let new_strat = Strategy {
                split_position: SplitPosition::Offset(app.get_split_offset().max(1) as usize),
                reverse_frag: app.get_reverse_frag(),
                max_payload: app.get_max_payload(),
                decoy_method,
                decoy_sni: app.get_decoy_sni().to_string(),
            };
            let mut cfg_b = cfg_rc.borrow_mut();
            cfg_b.strategy = new_strat.clone();
            let _ = cfg_b.save(&config_path(&cfg_b));
            mgr.borrow_mut().strategy = new_strat.clone();
            if be.borrow().is_running() {
                let _ = be.borrow_mut().apply(&new_strat);
            }
        });
    }

    // Save settings
    {
        let app_weak = app.as_weak();
        let cfg_rc = Rc::clone(&config_rc);
        app.on_save_settings(move || {
            let Some(app) = app_weak.upgrade() else { return };
            let mut cfg_b = cfg_rc.borrow_mut();
            cfg_b.autostart = app.get_autostart();
            cfg_b.check_interval_secs = app.get_check_interval().max(10) as u64;
            let _ = cfg_b.save(&config_path(&cfg_b));
        });
    }

    // Periodic health check timer
    let timer = slint::Timer::default();
    {
        let app_weak = app.as_weak();
        let mgr = Rc::clone(&state_mgr);
        let be = Rc::clone(&backend);
        let interval = Duration::from_secs(cfg.check_interval_secs.max(10));
        timer.start(slint::TimerMode::Repeated, interval, move || {
            let Some(app) = app_weak.upgrade() else { return };
            if !be.borrow().is_running() {
                return;
            }
            let mut mgr_b = mgr.borrow_mut();
            let results: Vec<HealthCheckResult> = mgr_b
                .health
                .sites
                .iter()
                .map(|s| probe_site(&s.site, Duration::from_secs(3)))
                .collect();
            if let Some(new_strat) = mgr_b.on_health_results(&results) {
                let _ = be.borrow_mut().apply(&new_strat);
            }
            app.set_last_check_time(SharedString::from("just now"));
            sync_ui(&app, &mgr_b);
        });
    }

    app.run()?;

    // Clean shutdown
    let _ = backend.borrow_mut().stop();
    Ok(())
}
