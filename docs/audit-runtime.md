# Zeno Runtime Audit — Tray Close & Elevation Handoff (`v0.4.0` Root Causes)

**Scope & Environment Note:**
Root-cause analysis below is verified directly against the `v0.4.0` (`6d12a75`) Rust/Slint source code and Windows host inspection (`Windows 11`, `C:\Program Files\Zeno\Zeno.exe`). Clean Windows 10/11 VMs are not available in this build environment, so live interactive VM UAC screenshots were not captured; instead every code path, Win32 API call, and Slint event-loop exit condition was traced directly in source. Note also that `v0.4.0` used `tracing_subscriber::fmt().init()` (stdout only, discarded under `windows_subsystem = "windows"`) and wrote no persistent `%LOCALAPPDATA%\Zeno\app.log`, which is fixed in `v0.4.1`.

---

## BUG 1: Clicking `X` Quits Zeno Completely Instead of Hiding to System Tray

### Diagnostic Checklist
1. **Is the close handler actually wired to hide-to-tray?**
   - **Partially.** In `crates/zeno-app/ui/main.slint`, `TitleBar.close-window` invokes `root.close-window()`, bound in `crates/zeno-app/src/main.rs` (`app.on_close_window`) to `a.hide()` when `cfg_rc.borrow().close_to_tray` is `true`. OS close requests (`Alt+F4` / taskbar Close) are likewise bound via `app.window().on_close_requested` to `a.hide()` + `CloseRequestResponse::KeepWindowShown`.
2. **Is `close_to_tray` read from the config Setup wrote (right path, right key, default `true` when missing)?**
   - **Yes, path and key match; missing defaults to `true`, though invalid type reset the whole file.**
     Setup writes `close_to_tray` into `ZenoConfig::data_dir().join("config.toml")` (`%LOCALAPPDATA%\Zeno\config.toml` in Installed mode) via `setup_main.rs`. `ZenoConfig` (`crates/zeno-core/src/config.rs`) annotates `close_to_tray` with `#[serde(default = "default_true")]` and sets `close_to_tray: true` in `ZenoConfig::default()`.
   - However, if an older or hand-edited `config.toml` had a non-boolean value for `close_to_tray`, `toml::from_str` rejected the whole file (`quarantine_corrupt`) rather than gracefully defaulting the field to `true`.
3. **Does the Slint/winit close request get intercepted and prevented? Why does hiding still quit Zeno?**
   - **Primary Root Cause (`crates/zeno-app/src/main.rs:1546`):** `main()` ran **`app.run()?`**, which in `slint` (`1.19.1`, `i-slint-backend-winit-1.19.1`) enters **`slint::run_event_loop()`** with `quit_on_last_window_closed = true`.
   - Slint only keeps `run_event_loop()` alive automatically when a Slint-owned window or Slint-owned `SystemTrayIcon` remains visible (`slint-1.19.1/lib.rs:254-263`). Because Zeno manages its tray icon via its own Win32 message thread (`TrayHandle` in `crates/zeno-win/src/tray.rs`), calling **`a.hide()`** leaves **zero Slint-visible windows or Slint tray items**.
   - As soon as `a.hide()` completes, `i-slint-backend-winit` detects 0 open/visible windows and **immediately exits `app.run()`**, dropping through to lines 1548–1552 (`backend.borrow_mut().stop()`, `kill_stale_goodbyedpi()`, `stop_windivert_service()`) and terminating the process.
   - **Secondary defects found:**
     - `--minimized` / `cfg.start_minimized` called `app.window().set_minimized(true)` followed by `app.run()` (which unconditionally calls `app.show()`), displaying a taskbar button at startup instead of starting hidden in the tray.
     - `TrayHandle::spawn` (`crates/zeno-win/src/tray.rs:287-292`) sent the tray `HWND` over `hwnd_tx` *before* calling `add_or_modify(hwnd, NIM_ADD, false)`, creating a race where the window could hide before `NIM_ADD` completed.
     - Left-clicking the tray icon only sent `OpenWindow` rather than toggling show/hide, and restoring via `a.show()` did not call `SetForegroundWindow` on Zeno's window.
     - No one-time Windows notification (`"Zeno is still running in the tray."`) existed on first close-to-tray, and `TrayHandle` did not purge orphaned/stale icons with `NIM_DELETE` before `NIM_ADD`.
     - Updating `"Start with Windows"` in **Settings** (`on_settings_changed`) only saved `config.toml` and did not update the `ZenoAutostart` Task Scheduler task.

---

## BUG 2: Launching Zeno After Setup Closes Forever After Clicking "Yes" on UAC

### Diagnostic Checklist
1. **Does Zeno start non-elevated and self-relaunch elevated on connect?**
   - **Yes.** `crates/zeno-app/assets/icons/app.rc` only embedded `1 ICON "zeno.ico"` with **no `RT_MANIFEST`** on GNU builds, and the MSVC `winresource` block in `crates/zeno-app/build.rs` omitted `<requestedExecutionLevel level="requireAdministrator" .../>`.
   - Consequently, launching `Zeno.exe` from the Desktop shortcut or Windows Search started **Process A non-elevated** (`is_user_admin() == false`).
2. **Does the old process exit while the new one is blocked by the single-instance mutex?**
   - **Exact Root Cause (`crates/zeno-app/src/main.rs:353-364, 750-764`):**
     1. Process A (non-elevated) acquires `Local\ZenoSingleInstanceMutex` at startup (`main.rs:354`).
     2. When the user clicks the Power button, `on_toggle_bypass` checks `!is_user_admin()` and calls `relaunch_elevated("--turn-on")` (`ShellExecuteW(..., "runas", ...)` in `crates/zeno-win/src/security.rs:106`).
     3. The user clicks **Yes** at the UAC prompt. `ShellExecuteW` launches elevated **Process B** (`Zeno.exe --turn-on`) and returns `> 32` to Process A.
     4. Process A calls `slint::quit_event_loop()` *after* `ShellExecuteW` returns, so Process A has **not yet exited `app.run()` or dropped `_instance_guard`** when Process B reaches `main.rs:354`.
     5. Process B calls `SingleInstanceGuard::try_acquire()` (`security.rs:189`) on `Local\ZenoSingleInstanceMutex` in the same logon session, receives `ERROR_ALREADY_EXISTS`, calls `focus_existing_window("Zeno")`, and **returns `Ok(())` — Process B exits immediately**.
     6. Milliseconds later, Process A processes `slint::quit_event_loop()` and **Process A also exits**. Neither process remains running.
   - **Why Setup → "Launch Zeno" worked:** `Zeno-Setup.exe` was already running elevated when `Finish` spawned `Zeno.exe`, so `Zeno.exe` inherited the Administrator token (`is_user_admin() == true`) and never triggered `relaunch_elevated("--turn-on")`.
3. **Is working directory, config path, or driver path different in the elevated copy?**
   - Under split-token UAC on the same interactive user account, `%LOCALAPPDATA%` resolves to the same user profile directory and `vendor_dir_path()` uses `current_exe().parent()/vendor`, so paths match under normal split-token UAC (though they would diverge if authenticating as a separate admin user). In practice Process B exited on the mutex race before config or driver loading even executed.

---

## Resolution Implemented in `v0.4.1`
1. **Elevate once at launch (`requireAdministrator`):** Separate manifests embedded per binary via `build.rs` (GNU `windres` and MSVC `winresource`): `zeno.exe` requires Administrator on launch (`zeno.manifest`); `zeno-setup.exe` stays `asInvoker` (`setup.manifest`) so Portable setup never prompts unnecessarily. Remove `relaunch_elevated` / `--turn-on` self-relaunch from `zeno.exe`.
2. **Restrictive Mutex + Admin-Only Named Pipe IPC + Legacy Cleanup:** On startup, an elevated `Zeno.exe` detects any lingering non-elevated `Zeno.exe` from an older install and closes it cleanly (`WM_CLOSE`, short wait, fallback terminate). `SingleInstanceGuard` creates `Local\ZenoSingleInstanceMutex` with an admin/SYSTEM DACL (`D:(A;;GA;;;SY)(A;;GA;;;BA)` when elevated), and `Zeno.exe` serves `\\.\pipe\ZenoSingleInstanceIpc` (admin/SYSTEM DACL). A second launch connects, sends `SHOW`, brings the existing (including tray-hidden) window to the foreground, and exits cleanly.
3. **Proper Tray Event Loop (`run_event_loop_until_quit`):** `Zeno.exe` registers its tray icon synchronously before showing or hiding the main window, runs `slint::run_event_loop_until_quit()`, intercepts both custom titlebar `X` and `on_close_requested`, starts truly hidden under `--minimized` / `start_minimized`, shows a one-time `"Zeno is still running in the tray."` notification with a Settings opt-out, skips Slint redraws/UI updates while hidden, and logs lifecycle milestones to `%LOCALAPPDATA%\Zeno\app.log` (or `Zeno-data\app.log` in Portable).
