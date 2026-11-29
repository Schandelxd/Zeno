use crate::error::{Result, WinError};
use crate::security::{apply_restricted_acl, is_safe_install_path};
use std::path::{Path, PathBuf};

/// Parameters for installing Zeno onto the local system.
#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub target_dir: PathBuf,
    pub source_exe: PathBuf,
    pub create_desktop_shortcut: bool,
    pub create_shortcut: bool,
    pub enable_autostart: bool,
    pub version: String,
}

/// Abstracted OS operations for atomic install/uninstall testing.
pub trait SetupOps {
    fn create_dir_all(&mut self, path: &Path) -> Result<()>;
    fn copy_file(&mut self, from: &Path, to: &Path) -> Result<()>;
    fn remove_file(&mut self, path: &Path) -> Result<()>;
    fn remove_dir_all(&mut self, path: &Path) -> Result<()>;
    fn apply_acl(&mut self, path: &Path) -> Result<()>;
    fn register_uninstall(&mut self, req: &InstallRequest) -> Result<()>;
    fn unregister_uninstall(&mut self) -> Result<()>;
    fn create_shortcut(&mut self, exe_path: &Path) -> Result<()>;
    fn create_desktop_shortcut(&mut self, exe_path: &Path) -> Result<()>;
    fn remove_shortcut(&mut self) -> Result<()>;
    fn create_autostart_task(&mut self, exe_path: &Path) -> Result<()>;
    fn remove_autostart_task(&mut self) -> Result<()>;
    fn stop_driver_service(&mut self) -> Result<()>;
}

/// Real Windows implementation of [`SetupOps`].
pub struct WindowsSetupOps;

impl SetupOps for WindowsSetupOps {
    fn create_dir_all(&mut self, path: &Path) -> Result<()> {
        std::fs::create_dir_all(path)?;
        Ok(())
    }

    fn copy_file(&mut self, from: &Path, to: &Path) -> Result<()> {
        std::fs::copy(from, to)?;
        Ok(())
    }

    fn remove_file(&mut self, path: &Path) -> Result<()> {
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    fn remove_dir_all(&mut self, path: &Path) -> Result<()> {
        if path.exists() {
            std::fs::remove_dir_all(path)?;
        }
        Ok(())
    }

    fn apply_acl(&mut self, path: &Path) -> Result<()> {
        apply_restricted_acl(path, true)
    }

    fn register_uninstall(&mut self, req: &InstallRequest) -> Result<()> {
        let exe_path = req.target_dir.join("Zeno.exe");
        let uninstall_cmd = format!("\"{}\" --uninstall", exe_path.display());
        let icon_loc = format!("{},0", exe_path.display());
        let key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zeno";
        run_reg(&["add", key, "/v", "DisplayName", "/d", "Zeno", "/f"])?;
        run_reg(&["add", key, "/v", "DisplayVersion", "/d", &req.version, "/f"])?;
        run_reg(&["add", key, "/v", "Publisher", "/d", "Zeno", "/f"])?;
        run_reg(&["add", key, "/v", "DisplayIcon", "/d", &icon_loc, "/f"])?;
        run_reg(&[
            "add",
            key,
            "/v",
            "InstallLocation",
            "/d",
            &req.target_dir.to_string_lossy(),
            "/f",
        ])?;
        run_reg(&[
            "add",
            key,
            "/v",
            "UninstallString",
            "/d",
            &uninstall_cmd,
            "/f",
        ])?;
        run_reg(&[
            "add",
            key,
            "/v",
            "EstimatedSize",
            "/t",
            "REG_DWORD",
            "/d",
            "10000",
            "/f",
        ])?;
        run_reg(&[
            "add",
            key,
            "/v",
            "NoModify",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ])?;
        Ok(())
    }

    fn unregister_uninstall(&mut self) -> Result<()> {
        let _ = run_reg(&[
            "delete",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zeno",
            "/f",
        ]);
        Ok(())
    }

    fn create_shortcut(&mut self, exe_path: &Path) -> Result<()> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let Some(program_data) = std::env::var_os("ProgramData") else {
            return Ok(());
        };
        let lnk_dir = PathBuf::from(program_data)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Zeno");
        std::fs::create_dir_all(&lnk_dir)?;
        let lnk = lnk_dir.join("Zeno.lnk");
        let lnk_esc = lnk.to_string_lossy().replace('\'', "''");
        let exe_esc = exe_path.to_string_lossy().replace('\'', "''");
        // Set shortcut target, icon, and AppUserModelID for Windows Search & taskbar grouping
        let ps = format!(
            "$s=(New-Object -COM WScript.Shell).CreateShortcut('{lnk_esc}');\
             $s.TargetPath='{exe_esc}';$s.IconLocation='{exe_esc},0';$s.Description='Zeno SNI Bypass';$s.Save();"
        );
        let status = std::process::Command::new("powershell")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["-NoProfile", "-Command", &ps])
            .status()?;
        if !status.success() {
            return Err(WinError::Driver(
                "Failed to create Start menu shortcut".into(),
            ));
        }
        Ok(())
    }

    fn create_desktop_shortcut(&mut self, exe_path: &Path) -> Result<()> {
        create_desktop_shortcut_file(exe_path)
    }

    fn remove_shortcut(&mut self) -> Result<()> {
        if let Some(program_data) = std::env::var_os("ProgramData") {
            let lnk_dir = PathBuf::from(program_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("Zeno");
            let _ = std::fs::remove_dir_all(lnk_dir);
        }
        if let Some(public) = std::env::var_os("PUBLIC") {
            let desk = PathBuf::from(public).join("Desktop").join("Zeno.lnk");
            let _ = std::fs::remove_file(desk);
        }
        if let Some(profile) = std::env::var_os("USERPROFILE") {
            let desk = PathBuf::from(profile).join("Desktop").join("Zeno.lnk");
            let _ = std::fs::remove_file(desk);
        }
        Ok(())
    }

    fn create_autostart_task(&mut self, exe_path: &Path) -> Result<()> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let tr = format!("\"{}\" --minimized", exe_path.display());
        let status = std::process::Command::new("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "/Create",
                "/TN",
                "ZenoAutostart",
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/TR",
                &tr,
                "/F",
            ])
            .status()?;
        if !status.success() {
            return Err(WinError::Driver(
                "Failed to create Task Scheduler autostart".into(),
            ));
        }
        Ok(())
    }

    fn remove_autostart_task(&mut self) -> Result<()> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let _ = std::process::Command::new("schtasks")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["/Delete", "/TN", "ZenoAutostart", "/F"])
            .status();
        Ok(())
    }

    fn stop_driver_service(&mut self) -> Result<()> {
        crate::driver::stop_windivert_service();
        Ok(())
    }
}

fn run_reg(args: &[&str]) -> Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let status = std::process::Command::new("reg")
        .creation_flags(CREATE_NO_WINDOW)
        .args(args)
        .status()?;
    if !status.success() {
        return Err(WinError::Driver(format!("reg {:?} failed", args)));
    }
    Ok(())
}

/// Perform an atomic installation with rollback on any error.
pub fn install_atomic(ops: &mut impl SetupOps, req: &InstallRequest) -> Result<PathBuf> {
    is_safe_install_path(&req.target_dir)?;

    let dest_exe = req.target_dir.join("Zeno.exe");
    let mut created_dir = false;
    let mut copied_exe = false;
    let mut reg_added = false;
    let mut shortcut_added = false;

    let step: Result<()> = (|| {
        ops.create_dir_all(&req.target_dir)?;
        created_dir = true;
        ops.apply_acl(&req.target_dir)?;
        ops.copy_file(&req.source_exe, &dest_exe)?;
        copied_exe = true;
        ops.register_uninstall(req)?;
        reg_added = true;
        if req.create_shortcut {
            ops.create_shortcut(&dest_exe)?;
            shortcut_added = true;
        }
        if req.create_desktop_shortcut {
            ops.create_desktop_shortcut(&dest_exe)?;
        }
        if req.enable_autostart {
            ops.create_autostart_task(&dest_exe)?;
        }
        Ok(())
    })();

    if let Err(e) = step {
        // Rollback in reverse order
        if req.enable_autostart {
            let _ = ops.remove_autostart_task();
        }
        if shortcut_added {
            let _ = ops.remove_shortcut();
        }
        if reg_added {
            let _ = ops.unregister_uninstall();
        }
        if copied_exe {
            let _ = ops.remove_file(&dest_exe);
        }
        if created_dir {
            let _ = ops.remove_dir_all(&req.target_dir);
        }
        return Err(e);
    }

    Ok(dest_exe)
}

/// Create a Desktop `Zeno.lnk` shortcut pointing to `exe_path`.
pub fn create_desktop_shortcut_file(exe_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let desk_dir = std::env::var_os("PUBLIC")
            .map(|p| PathBuf::from(p).join("Desktop"))
            .or_else(|| std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Desktop")));
        if let Some(dir) = desk_dir {
            let lnk = dir.join("Zeno.lnk");
            let lnk_esc = lnk.to_string_lossy().replace('\'', "''");
            let exe_esc = exe_path.to_string_lossy().replace('\'', "''");
            let ps = format!(
                "$s=(New-Object -COM WScript.Shell).CreateShortcut('{lnk_esc}');\
                 $s.TargetPath='{exe_esc}';$s.IconLocation='{exe_esc},0';$s.Description='Zeno SNI Bypass';$s.Save()"
            );
            let _ = std::process::Command::new("powershell")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["-NoProfile", "-Command", &ps])
                .status();
        }
    }
    #[cfg(not(windows))]
    let _ = exe_path;
    Ok(())
}

/// Create a Windows Firewall outbound allow rule for `exe_path`.
pub fn add_firewall_rule(exe_path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let prog = format!("program={}", exe_path.display());
        let _ = std::process::Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Zeno",
                "dir=out",
                "action=allow",
                &prog,
                "enable=yes",
            ])
            .status();
    }
    #[cfg(not(windows))]
    let _ = exe_path;
    Ok(())
}

/// Remove the Windows Firewall rule created for Zeno.
pub fn remove_firewall_rule() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("netsh")
            .creation_flags(CREATE_NO_WINDOW)
            .args(["advfirewall", "firewall", "delete", "rule", "name=Zeno"])
            .status();
    }
}

/// Cleanly uninstall Zeno and all system registrations.
pub fn uninstall_atomic(ops: &mut impl SetupOps, install_dir: &Path) -> Result<()> {
    let _ = ops.stop_driver_service();
    remove_firewall_rule();
    let _ = ops.remove_autostart_task();
    let _ = ops.remove_shortcut();
    let _ = ops.unregister_uninstall();
    ops.remove_dir_all(install_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeSetupOps {
        dirs: Vec<PathBuf>,
        files: Vec<PathBuf>,
        reg_present: bool,
        shortcut_present: bool,
        autostart_present: bool,
        fail_on_reg: bool,
    }

    impl SetupOps for FakeSetupOps {
        fn create_dir_all(&mut self, path: &Path) -> Result<()> {
            self.dirs.push(path.to_path_buf());
            Ok(())
        }
        fn copy_file(&mut self, _from: &Path, to: &Path) -> Result<()> {
            self.files.push(to.to_path_buf());
            Ok(())
        }
        fn remove_file(&mut self, path: &Path) -> Result<()> {
            self.files.retain(|p| p != path);
            Ok(())
        }
        fn remove_dir_all(&mut self, path: &Path) -> Result<()> {
            self.dirs.retain(|p| p != path);
            self.files.retain(|p| !p.starts_with(path));
            Ok(())
        }
        fn apply_acl(&mut self, _path: &Path) -> Result<()> {
            Ok(())
        }
        fn register_uninstall(&mut self, _req: &InstallRequest) -> Result<()> {
            if self.fail_on_reg {
                return Err(WinError::Driver("simulated registry failure".into()));
            }
            self.reg_present = true;
            Ok(())
        }
        fn unregister_uninstall(&mut self) -> Result<()> {
            self.reg_present = false;
            Ok(())
        }
        fn create_shortcut(&mut self, _exe_path: &Path) -> Result<()> {
            self.shortcut_present = true;
            Ok(())
        }
        fn create_desktop_shortcut(&mut self, _exe_path: &Path) -> Result<()> {
            Ok(())
        }
        fn remove_shortcut(&mut self) -> Result<()> {
            self.shortcut_present = false;
            Ok(())
        }
        fn create_autostart_task(&mut self, _exe_path: &Path) -> Result<()> {
            self.autostart_present = true;
            Ok(())
        }
        fn remove_autostart_task(&mut self) -> Result<()> {
            self.autostart_present = false;
            Ok(())
        }
        fn stop_driver_service(&mut self) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn install_rolls_back_on_failure() {
        let mut fake = FakeSetupOps {
            fail_on_reg: true,
            ..Default::default()
        };
        let req = InstallRequest {
            target_dir: PathBuf::from(r"C:\Program Files\Zeno"),
            source_exe: PathBuf::from(r"C:\Temp\Zeno-Setup.exe"),
            create_desktop_shortcut: true,
            create_shortcut: true,
            enable_autostart: true,
            version: "0.1.0".into(),
        };
        assert!(install_atomic(&mut fake, &req).is_err());
        assert!(fake.dirs.is_empty());
        assert!(fake.files.is_empty());
        assert!(!fake.reg_present);
        assert!(!fake.shortcut_present);
        assert!(!fake.autostart_present);
    }

    #[test]
    fn install_and_uninstall_leaves_nothing_behind() {
        let mut fake = FakeSetupOps::default();
        let req = InstallRequest {
            target_dir: PathBuf::from(r"C:\Program Files\Zeno"),
            source_exe: PathBuf::from(r"C:\Temp\Zeno-Setup.exe"),
            create_desktop_shortcut: true,
            create_shortcut: true,
            enable_autostart: true,
            version: "0.1.0".into(),
        };
        let exe = install_atomic(&mut fake, &req).unwrap();
        assert_eq!(exe, PathBuf::from(r"C:\Program Files\Zeno\Zeno.exe"));
        assert!(fake.reg_present);
        assert!(fake.shortcut_present);
        assert!(fake.autostart_present);

        uninstall_atomic(&mut fake, &req.target_dir).unwrap();
        assert!(fake.dirs.is_empty());
        assert!(fake.files.is_empty());
        assert!(!fake.reg_present);
        assert!(!fake.shortcut_present);
        assert!(!fake.autostart_present);
    }

    #[test]
    fn acceptance_missing_driver_detected_and_repaired() {
        use sha2::{Digest, Sha256};

        let dir = std::env::temp_dir().join("zeno_repair_acceptance");
        let _ = std::fs::remove_dir_all(&dir);
        let vendor_dir = dir.join("vendor");
        std::fs::create_dir_all(&vendor_dir).unwrap();

        let gdpi_bytes = b"gdpi-bytes";
        let dll_bytes = b"dll-bytes";
        let sys_bytes = b"sys-bytes";
        let h_gdpi = hex::encode(Sha256::digest(gdpi_bytes));
        let h_dll = hex::encode(Sha256::digest(dll_bytes));
        let h_sys = hex::encode(Sha256::digest(sys_bytes));

        std::fs::write(vendor_dir.join("goodbyedpi.exe"), gdpi_bytes).unwrap();
        std::fs::write(vendor_dir.join("WinDivert.dll"), dll_bytes).unwrap();
        std::fs::write(vendor_dir.join("WinDivert64.sys"), sys_bytes).unwrap();
        assert!(
            crate::driver::resolve_vendor_files_with_hashes(&vendor_dir, &h_gdpi, &h_dll, &h_sys)
                .is_ok()
        );

        // Delete WinDivert64.sys and confirm friendly error message
        std::fs::remove_file(vendor_dir.join("WinDivert64.sys")).unwrap();
        let err =
            crate::driver::resolve_vendor_files_with_hashes(&vendor_dir, &h_gdpi, &h_dll, &h_sys)
                .unwrap_err();
        assert_eq!(
            err.to_string(),
            "Driver error: Zeno’s driver files are missing or damaged"
        );

        // Repair restores WinDivert64.sys and verification succeeds
        std::fs::write(vendor_dir.join("WinDivert64.sys"), sys_bytes).unwrap();
        assert!(
            crate::driver::resolve_vendor_files_with_hashes(&vendor_dir, &h_gdpi, &h_dll, &h_sys)
                .is_ok()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
