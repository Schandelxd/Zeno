#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use slint::{ComponentHandle, SharedString};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use zeno_core::config::{InstallMode, ZenoConfig};
use zeno_win::downloader::{
    download_file_winhttp, extract_offline_payload, setup_temp_dir, verify_manifest_file,
};
use zeno_win::driver::{
    EXPECTED_DLL_SHA256, EXPECTED_GOODBYEDPI_SHA256, EXPECTED_SYS_SHA256, stop_windivert_service,
};
use zeno_win::kill_stale_goodbyedpi;
use zeno_win::setup::{WindowsSetupOps, install_atomic};
use zeno_win::{
    InstallRequest, browse_for_folder, free_disk_space_bytes, is_safe_install_path, is_user_admin,
    is_windows_dark_theme, relaunch_elevated,
};

slint::include_modules!();

const RELEASE_TAG: &str = "v0.3.0";
const PAYLOAD_EXE_URL: &str =
    "https://github.com/Schandelxd/Zeno/releases/download/v0.3.0/Zeno.exe";
const GOODBYEDPI_ZIP_URL: &str =
    "https://github.com/ValdikSS/GoodbyeDPI/releases/download/0.2.2/goodbyedpi-0.2.2.zip";
const GOODBYEDPI_ZIP_SIZE: u64 = 635_551;
const GOODBYEDPI_ZIP_SHA256: &str =
    "00A2F8B99CD817F8C7FC4C449033015F039D18AF213DE78CB66BF202277C0628";

fn setup_log_path() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(|p| PathBuf::from(p).join("Zeno").join("setup.log"))
        .unwrap_or_else(|| PathBuf::from("setup.log"))
}

fn log_setup(msg: &str) {
    use std::io::Write;
    let path = setup_log_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(f, "{msg}");
    }
}
const MIN_REQUIRED_BYTES: u64 = 25 * 1024 * 1024;

// Build-time manifest hashes and embedded payloads
const PINNED_EXE_SHA256: Option<&str> = option_env!("ZENO_PAYLOAD_SHA256");
const PINNED_EXE_SIZE: Option<&str> = option_env!("ZENO_PAYLOAD_SIZE");
const EMBEDDED_ZENO_EXE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/embedded_zeno.bin"));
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

fn friendly_download_error(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("checksum") {
        "The file didn't match the expected checksum, nothing was installed".into()
    } else if lower.contains("407") || lower.contains("blocked") || lower.contains("403") {
        "The download was blocked by your network or proxy".into()
    } else if lower.contains("space") || lower.contains("disk") {
        "Not enough disk space".into()
    } else {
        "Couldn't reach the download server".into()
    }
}

fn pinned_size() -> u64 {
    PINNED_EXE_SIZE
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn validate_location(raw: &str, pick_install: bool) -> (String, String, bool) {
    let p = Path::new(raw.trim());
    if let Err(e) = is_safe_install_path(p) {
        return (e.to_string(), "Required: ~12 MB".into(), false);
    }

    let free = free_disk_space_bytes(p);
    let space_info = match free {
        Some(bytes) => {
            let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            if bytes < MIN_REQUIRED_BYTES {
                return (
                    "Not enough free disk space (need at least 25 MB)".into(),
                    format!("Required: ~12 MB · Free: {gb:.1} GB"),
                    false,
                );
            }
            format!("Required: ~12 MB · Free: {gb:.1} GB")
        }
        None => "Required: ~12 MB".into(),
    };

    let is_upgrade = pick_install && p.join("Zeno.exe").exists();
    (String::new(), space_info, is_upgrade)
}

#[derive(Clone)]
struct SetupParams {
    pick_install: bool,
    target_dir: PathBuf,
    desktop_shortcut: bool,
    start_menu: bool,
    autostart: bool,
    tray_on_close: bool,
    firewall_rule: bool,
    offline_zip: Option<PathBuf>,
}

fn run_install_worker(
    params: SetupParams,
    cancel: Arc<AtomicBool>,
    mut on_progress: impl FnMut(&str, &str, i32),
) -> Result<PathBuf, (i32, String)> {
    // Stop any running GoodbyeDPI / WinDivert service before replacing files
    kill_stale_goodbyedpi();
    stop_windivert_service();

    on_progress("Preparing staging folder…", "", 10);
    let staging = setup_temp_dir().map_err(|e| (4, e.to_string()))?;
    let staged_exe = staging.join("Zeno.exe");
    let staged_vendor = staging.join("vendor");
    let staged_gdpi = staged_vendor.join("goodbyedpi.exe");
    let staged_dll = staged_vendor.join("WinDivert.dll");
    let staged_sys = staged_vendor.join("WinDivert64.sys");
    let staged_lic_gdpi = staged_vendor.join("LICENSE-GoodbyeDPI.txt");
    let staged_lic_wd = staged_vendor.join("LICENSE-WinDivert.txt");
    let staged_notice = staged_vendor.join("NOTICE.txt");
    let _ = std::fs::create_dir_all(&staged_vendor);

    let expected_sha = PINNED_EXE_SHA256.unwrap_or("");
    let expected_sz = pinned_size();

    if !EMBEDDED_LICENSE_GDPI.is_empty() {
        let _ = std::fs::write(&staged_lic_gdpi, EMBEDDED_LICENSE_GDPI);
    }
    if !EMBEDDED_LICENSE_WD.is_empty() {
        let _ = std::fs::write(&staged_lic_wd, EMBEDDED_LICENSE_WD);
    }
    if !EMBEDDED_NOTICE.is_empty() {
        let _ = std::fs::write(&staged_notice, EMBEDDED_NOTICE);
    }

    if let Some(ref zip_path) = params.offline_zip {
        log_setup(&format!(
            "Extracting offline package: {}",
            zip_path.display()
        ));
        on_progress(
            "Extracting offline package…",
            &zip_path.to_string_lossy(),
            35,
        );
        extract_offline_payload(zip_path, &staging)
            .map_err(|e| (3, friendly_download_error(&e.to_string())))?;
    } else {
        if !EMBEDDED_ZENO_EXE.is_empty() {
            log_setup("Using embedded Zeno.exe payload");
            on_progress("Extracting Zeno…", "Self-contained verified payload", 35);
            std::fs::write(&staged_exe, EMBEDDED_ZENO_EXE).map_err(|e| (4, e.to_string()))?;
        } else {
            on_progress("Downloading Zeno…", "", 20);
            match download_file_winhttp(
                PAYLOAD_EXE_URL,
                &staged_exe,
                expected_sz,
                &cancel,
                |done, total, speed| {
                    let mb_done = done as f64 / (1024.0 * 1024.0);
                    let mb_tot = total as f64 / (1024.0 * 1024.0);
                    let kb_s = speed / 1024;
                    let pct = (done * 45)
                        .checked_div(total)
                        .map(|p| 20 + p as i32)
                        .unwrap_or(40);
                    on_progress(
                        "Downloading Zeno…",
                        &format!("{mb_done:.1} / {mb_tot:.1} MB ({kb_s} KB/s)"),
                        pct.clamp(20, 65),
                    );
                },
            ) {
                Ok(code) => log_setup(&format!("GET {PAYLOAD_EXE_URL} -> HTTP {code}")),
                Err(e) => {
                    log_setup(&format!("GET {PAYLOAD_EXE_URL} -> ERROR: {e}"));
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err((3, friendly_download_error(&e.to_string())));
                }
            }
        }

        // Vendor binaries: use embedded bytes if all 3 are present, else download official GoodbyeDPI 0.2.2 zip
        if !EMBEDDED_GOODBYEDPI_EXE.is_empty()
            && !EMBEDDED_WINDIVERT_DLL.is_empty()
            && !EMBEDDED_WINDIVERT_SYS.is_empty()
        {
            on_progress("Extracting GoodbyeDPI & WinDivert…", "", 70);
            std::fs::write(&staged_gdpi, EMBEDDED_GOODBYEDPI_EXE)
                .map_err(|e| (4, e.to_string()))?;
            std::fs::write(&staged_dll, EMBEDDED_WINDIVERT_DLL).map_err(|e| (4, e.to_string()))?;
            std::fs::write(&staged_sys, EMBEDDED_WINDIVERT_SYS).map_err(|e| (4, e.to_string()))?;
        } else {
            on_progress("Downloading GoodbyeDPI 0.2.2…", "", 70);
            let gdpi_zip = staging.join("goodbyedpi-0.2.2.zip");
            match download_file_winhttp(
                GOODBYEDPI_ZIP_URL,
                &gdpi_zip,
                GOODBYEDPI_ZIP_SIZE,
                &cancel,
                |_, _, _| {},
            ) {
                Ok(code) => log_setup(&format!("GET {GOODBYEDPI_ZIP_URL} -> HTTP {code}")),
                Err(e) => {
                    log_setup(&format!("GET {GOODBYEDPI_ZIP_URL} -> ERROR: {e}"));
                    let _ = std::fs::remove_dir_all(&staging);
                    return Err((3, friendly_download_error(&e.to_string())));
                }
            }
            if let Err(e) =
                verify_manifest_file(&gdpi_zip, GOODBYEDPI_ZIP_SIZE, GOODBYEDPI_ZIP_SHA256)
            {
                log_setup(&format!("Verify GoodbyeDPI zip failed: {e}"));
                let _ = std::fs::remove_dir_all(&staging);
                return Err((
                    3,
                    "The file didn't match the expected checksum, nothing was installed".into(),
                ));
            }
            let gdpi_extract = staging.join("gdpi_extract");
            if let Err(e) = extract_offline_payload(&gdpi_zip, &gdpi_extract) {
                log_setup(&format!("Extract GoodbyeDPI zip failed: {e}"));
                let _ = std::fs::remove_dir_all(&staging);
                return Err((
                    4,
                    "Windows Security blocked GoodbyeDPI or WinDivert files. Review Protection history in Windows Security, then click Retry.".into(),
                ));
            }
            let x64 = gdpi_extract.join("goodbyedpi-0.2.2").join("x86_64");
            let lics = gdpi_extract.join("goodbyedpi-0.2.2").join("licenses");
            if std::fs::copy(x64.join("goodbyedpi.exe"), &staged_gdpi).is_err()
                || std::fs::copy(x64.join("WinDivert.dll"), &staged_dll).is_err()
                || std::fs::copy(x64.join("WinDivert64.sys"), &staged_sys).is_err()
            {
                let _ = std::fs::remove_dir_all(&staging);
                return Err((
                    4,
                    "Windows Security blocked goodbyedpi.exe or WinDivert64.sys. Review Protection history in Windows Security, then click Retry.".into(),
                ));
            }
            let _ = std::fs::copy(lics.join("LICENSE-goodbyedpi.txt"), &staged_lic_gdpi);
            let _ = std::fs::copy(lics.join("LICENSE-windivert.txt"), &staged_lic_wd);
        }
    }

    if cancel.load(Ordering::Relaxed) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err((4, "Installation cancelled".into()));
    }

    on_progress("Verifying SHA-256 checksums…", "", 75);
    if let Err(e) = verify_manifest_file(&staged_exe, expected_sz, expected_sha) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err((3, e.to_string()));
    }
    if !staged_gdpi.exists() || !staged_dll.exists() || !staged_sys.exists() {
        let _ = std::fs::remove_dir_all(&staging);
        return Err((
            3,
            "Required GoodbyeDPI / WinDivert binaries are missing from payload; nothing was installed."
                .into(),
        ));
    }
    if verify_manifest_file(&staged_gdpi, 0, EXPECTED_GOODBYEDPI_SHA256).is_err()
        || verify_manifest_file(&staged_dll, 0, EXPECTED_DLL_SHA256).is_err()
        || verify_manifest_file(&staged_sys, 0, EXPECTED_SYS_SHA256).is_err()
    {
        let _ = std::fs::remove_dir_all(&staging);
        return Err((
            3,
            "The file didn't match the expected checksum, nothing was installed".into(),
        ));
    }

    let copy_vendor_into = |dst_vendor: &Path| -> std::io::Result<()> {
        std::fs::create_dir_all(dst_vendor)?;
        std::fs::copy(&staged_gdpi, dst_vendor.join("goodbyedpi.exe"))?;
        std::fs::copy(&staged_dll, dst_vendor.join("WinDivert.dll"))?;
        std::fs::copy(&staged_sys, dst_vendor.join("WinDivert64.sys"))?;
        for (src, name) in [
            (&staged_lic_gdpi, "LICENSE-GoodbyeDPI.txt"),
            (&staged_lic_wd, "LICENSE-WinDivert.txt"),
            (&staged_notice, "NOTICE.txt"),
        ] {
            if src.exists() {
                let _ = std::fs::copy(src, dst_vendor.join(name));
            }
        }
        Ok(())
    };

    let installed_exe = if params.pick_install {
        on_progress("Installing Zeno and driver…", "", 85);
        let req = InstallRequest {
            target_dir: params.target_dir.clone(),
            source_exe: staged_exe.clone(),
            create_desktop_shortcut: params.desktop_shortcut,
            create_shortcut: params.start_menu,
            enable_autostart: params.autostart,
            version: RELEASE_TAG.trim_start_matches('v').to_owned(),
        };
        let mut ops = WindowsSetupOps;
        let exe = install_atomic(&mut ops, &req).map_err(|e| (4, e.to_string()))?;

        let dst_vendor = params.target_dir.join("vendor");
        if let Err(e) = copy_vendor_into(&dst_vendor) {
            let _ = zeno_win::uninstall_atomic(&mut ops, &params.target_dir);
            let _ = std::fs::remove_dir_all(&staging);
            return Err((
                4,
                format!("Failed to install engine & driver files (rolled back): {e}"),
            ));
        }

        if params.firewall_rule {
            let _ = zeno_win::setup::add_firewall_rule(&exe);
            let _ = zeno_win::setup::add_firewall_rule(&dst_vendor.join("goodbyedpi.exe"));
        }
        let cfg = ZenoConfig {
            install_mode: InstallMode::Installed {
                path: params.target_dir.to_string_lossy().into_owned(),
            },
            autostart: params.autostart,
            close_to_tray: params.tray_on_close,
            ..Default::default()
        };
        let cfg_path = cfg.data_dir().join("config.toml");
        let _ = cfg.save(&cfg_path);
        exe
    } else {
        on_progress("Extracting Portable Zeno…", "", 85);
        std::fs::create_dir_all(&params.target_dir).map_err(|e| (4, e.to_string()))?;
        let dest_exe = params.target_dir.join("Zeno.exe");
        if let Err(e) = (|| -> std::io::Result<()> {
            std::fs::copy(&staged_exe, &dest_exe)?;
            copy_vendor_into(&params.target_dir.join("vendor"))?;
            Ok(())
        })() {
            let _ = std::fs::remove_dir_all(&params.target_dir);
            let _ = std::fs::remove_dir_all(&staging);
            return Err((
                4,
                format!("Failed to extract portable files (rolled back): {e}"),
            ));
        }
        let cfg = ZenoConfig {
            install_mode: InstallMode::Portable,
            autostart: false,
            close_to_tray: params.tray_on_close,
            ..Default::default()
        };
        let _ = cfg.save(&params.target_dir.join("Zeno-data").join("config.toml"));
        dest_exe
    };

    // Post-install verification: confirm every installed binary exists and matches its pinned hash
    on_progress("Verifying installed files…", "", 95);
    let dst_vendor = params.target_dir.join("vendor");
    let installed_gdpi = dst_vendor.join("goodbyedpi.exe");
    let installed_dll = dst_vendor.join("WinDivert.dll");
    let installed_sys = dst_vendor.join("WinDivert64.sys");
    if verify_manifest_file(&installed_exe, expected_sz, expected_sha).is_err()
        || verify_manifest_file(&installed_gdpi, 0, EXPECTED_GOODBYEDPI_SHA256).is_err()
        || verify_manifest_file(&installed_dll, 0, EXPECTED_DLL_SHA256).is_err()
        || verify_manifest_file(&installed_sys, 0, EXPECTED_SYS_SHA256).is_err()
    {
        if params.pick_install {
            let mut ops = WindowsSetupOps;
            let _ = zeno_win::uninstall_atomic(&mut ops, &params.target_dir);
        } else {
            let _ = std::fs::remove_dir_all(&params.target_dir);
        }
        let _ = std::fs::remove_dir_all(&staging);
        return Err((
            3,
            "The file didn't match the expected checksum, nothing was installed".into(),
        ));
    }

    let _ = std::fs::remove_dir_all(&staging);
    on_progress("Finished", "", 100);
    Ok(installed_exe)
}

fn parse_elevated_resume() -> Option<SetupParams> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--repair") {
        return Some(SetupParams {
            pick_install: true,
            target_dir: PathBuf::from(r"C:\Program Files\Zeno"),
            desktop_shortcut: true,
            start_menu: true,
            autostart: false,
            tray_on_close: true,
            firewall_rule: true,
            offline_zip: None,
        });
    }
    if !args.iter().any(|a| a == "--run-install") {
        return None;
    }
    let dir = args
        .iter()
        .find_map(|a| a.strip_prefix("--dir="))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Zeno"));
    Some(SetupParams {
        pick_install: true,
        target_dir: dir,
        desktop_shortcut: args.iter().any(|a| a == "--desktop"),
        start_menu: args.iter().any(|a| a == "--start-menu"),
        autostart: args.iter().any(|a| a == "--autostart"),
        tray_on_close: args.iter().any(|a| a == "--tray"),
        firewall_rule: args.iter().any(|a| a == "--firewall"),
        offline_zip: None,
    })
}

fn try_silent_mode() -> Option<i32> {
    let args: Vec<String> = std::env::args().collect();
    if !args.iter().any(|a| a.eq_ignore_ascii_case("/S")) {
        return None;
    }
    let portable = args.iter().any(|a| a.eq_ignore_ascii_case("/PORTABLE"));
    let nolaunch = args.iter().any(|a| a.eq_ignore_ascii_case("/NOLAUNCH"));
    let target = args
        .iter()
        .find_map(|a| a.strip_prefix("/D=").or_else(|| a.strip_prefix("/d=")))
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if portable {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("Zeno")))
                    .unwrap_or_else(|| PathBuf::from("Zeno"))
            } else {
                PathBuf::from(r"C:\Program Files\Zeno")
            }
        });

    if is_safe_install_path(&target).is_err() {
        return Some(1);
    }
    if !portable && !is_user_admin() {
        return Some(2);
    }

    let local_zip = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("Zeno-Payload.zip")))
        .filter(|p| p.exists());

    let params = SetupParams {
        pick_install: !portable,
        target_dir: target,
        desktop_shortcut: !portable,
        start_menu: !portable,
        autostart: false,
        tray_on_close: true,
        firewall_rule: !portable,
        offline_zip: local_zip,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    match run_install_worker(params, cancel, |_, _, _| {}) {
        Ok(exe) => {
            if !nolaunch {
                let _ = std::process::Command::new(exe).spawn();
            }
            Some(0)
        }
        Err((code, _)) => Some(code),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(exit_code) = try_silent_mode() {
        std::process::exit(exit_code);
    }

    let app = SetupApp::new()?;
    app.global::<Theme>().set_dark_mode(is_windows_dark_theme());

    let (err0, sp0, upg0) = validate_location(&app.get_target_path(), true);
    app.set_path_error(SharedString::from(err0));
    app.set_space_info(SharedString::from(sp0));
    app.set_is_upgrade(upg0);

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let installed_exe_rc = std::rc::Rc::new(std::cell::RefCell::new(None::<PathBuf>));

    {
        let app_weak = app.as_weak();
        app.on_path_edited(move |val| {
            let Some(a) = app_weak.upgrade() else { return };
            let (err, sp, upg) = validate_location(&val, a.get_pick_install());
            a.set_path_error(SharedString::from(err));
            a.set_space_info(SharedString::from(sp));
            a.set_is_upgrade(upg);
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_browse_clicked(move || {
            let Some(a) = app_weak.upgrade() else { return };
            if let Some(chosen) = browse_for_folder(&a.get_target_path()) {
                let s = chosen.to_string_lossy().into_owned();
                a.set_target_path(SharedString::from(&s));
                let (err, sp, upg) = validate_location(&s, a.get_pick_install());
                a.set_path_error(SharedString::from(err));
                a.set_space_info(SharedString::from(sp));
                a.set_is_upgrade(upg);
            }
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_back_clicked(move || {
            let Some(a) = app_weak.upgrade() else { return };
            let cur = a.get_step();
            if cur == 5 && !a.get_pick_install() {
                a.set_step(3);
            } else if cur > 0 {
                a.set_step(cur - 1);
            }
        });
    }

    let start_install = {
        let app_weak = app.as_weak();
        let cancel = Arc::clone(&cancel_flag);
        let exe_cell = std::rc::Rc::clone(&installed_exe_rc);
        move |offline_zip: Option<PathBuf>| {
            let Some(a) = app_weak.upgrade() else { return };
            if a.get_pick_install() && !is_user_admin() {
                let mut args = format!(
                    "--run-install \"--dir={}\"",
                    a.get_target_path().replace('"', "")
                );
                if a.get_opt_desktop_shortcut() {
                    args.push_str(" --desktop");
                }
                if a.get_opt_start_menu() {
                    args.push_str(" --start-menu");
                }
                if a.get_opt_autostart() {
                    args.push_str(" --autostart");
                }
                if a.get_opt_tray() {
                    args.push_str(" --tray");
                }
                if a.get_opt_firewall() {
                    args.push_str(" --firewall");
                }
                match relaunch_elevated(&args) {
                    Ok(true) => {
                        let _ = slint::quit_event_loop();
                        return;
                    }
                    _ => {
                        a.set_error_text(SharedString::from(
                            "Administrator permission was declined. Choose Portable or click Retry.",
                        ));
                        a.set_can_use_offline(false);
                        a.set_step(8);
                        return;
                    }
                }
            }

            cancel.store(false, Ordering::SeqCst);
            a.set_step(6);
            a.set_progress_step(SharedString::from("Preparing…"));
            a.set_progress_detail(SharedString::from(""));
            a.set_progress_pct(5);

            let params = SetupParams {
                pick_install: a.get_pick_install(),
                target_dir: PathBuf::from(a.get_target_path().to_string()),
                desktop_shortcut: a.get_opt_desktop_shortcut(),
                start_menu: a.get_opt_start_menu(),
                autostart: a.get_opt_autostart(),
                tray_on_close: a.get_opt_tray(),
                firewall_rule: a.get_opt_firewall(),
                offline_zip,
            };

            let aw = a.as_weak();
            let cancel_c = Arc::clone(&cancel);
            let _ = exe_cell;
            std::thread::spawn(move || {
                let res = run_install_worker(params, cancel_c, |step_s, det_s, pct| {
                    let s1 = step_s.to_owned();
                    let s2 = det_s.to_owned();
                    let aw2 = aw.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(ui) = aw2.upgrade() {
                            ui.set_progress_step(SharedString::from(s1));
                            ui.set_progress_detail(SharedString::from(s2));
                            ui.set_progress_pct(pct);
                        }
                    });
                });

                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(ui) = aw.upgrade() {
                        match res {
                            Ok(_exe) => {
                                ui.set_step(7);
                            }
                            Err((code, msg)) => {
                                ui.set_error_text(SharedString::from(msg));
                                ui.set_log_path_text(SharedString::from(
                                    setup_log_path().to_string_lossy().as_ref(),
                                ));
                                ui.set_can_use_offline(code == 3);
                                ui.set_step(8);
                            }
                        }
                    }
                });
            });
        }
    };

    {
        let app_weak = app.as_weak();
        let start_fn = start_install.clone();
        app.on_next_clicked(move || {
            let Some(a) = app_weak.upgrade() else { return };
            let cur = a.get_step();
            match cur {
                3 if !a.get_pick_install() => a.set_step(5),
                5 => start_fn(None),
                _ => a.set_step(cur + 1),
            }
        });
    }

    {
        let start_fn = start_install.clone();
        app.on_retry_clicked(move || {
            start_fn(None);
        });
    }

    {
        let app_weak = app.as_weak();
        let start_fn = start_install.clone();
        app.on_offline_package_clicked(move || {
            let candidate = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("Zeno-Payload.zip")))
                .filter(|p| p.exists());
            if let Some(zip) = candidate {
                start_fn(Some(zip));
            } else if let Some(a) = app_weak.upgrade() {
                a.set_error_text(SharedString::from(
                    "Place Zeno-Payload.zip next to Zeno-Setup.exe and try again.",
                ));
            }
        });
    }

    {
        let app_weak = app.as_weak();
        let cancel = Arc::clone(&cancel_flag);
        app.on_cancel_clicked(move || {
            if let Some(a) = app_weak.upgrade()
                && a.get_step() == 6
            {
                cancel.store(true, Ordering::SeqCst);
            }
            let _ = slint::quit_event_loop();
        });
    }

    {
        let app_weak = app.as_weak();
        app.on_finish_clicked(move || {
            if let Some(a) = app_weak.upgrade()
                && a.get_launch_on_finish()
            {
                let exe = PathBuf::from(a.get_target_path().to_string()).join("Zeno.exe");
                let _ = std::process::Command::new(exe).spawn();
            }
            let _ = slint::quit_event_loop();
        });
    }

    if let Some(resume) = parse_elevated_resume() {
        app.set_pick_install(true);
        app.set_target_path(SharedString::from(
            resume.target_dir.to_string_lossy().as_ref(),
        ));
        app.set_opt_desktop_shortcut(resume.desktop_shortcut);
        app.set_opt_start_menu(resume.start_menu);
        app.set_opt_autostart(resume.autostart);
        app.set_opt_tray(resume.tray_on_close);
        start_install(None);
    }

    app.run()?;
    Ok(())
}
