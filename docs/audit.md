# Zeno Setup & Runtime Audit

**Environment note:** Audited via static code inspection and local Windows 11 x64 host builds (`stable-x86_64-pc-windows-gnu`). Clean Windows 10 and Windows 11 VM runs were not available in this environment.

---

## Defects Found

### 1. Setup is a single-page screen inside `Zeno.exe`, not a standard Windows Setup Wizard
- **Steps to reproduce:** Run `Zeno-Setup.exe` (`v0.1.2`) on a fresh machine.
- **Expected:** A `560 × 420` multi-step Windows Setup Wizard (Welcome → License & Notices → Setup Type → Location with Browse & live validation → Options → Ready → Installing with progress → Finished) plus `/S` silent mode.
- **Actual:** Opens a `420 × 640` single-page `FirstRunScreen` embedded inside `Zeno.exe` with no License acceptance page, no native Browse folder dialog, no free-space/system-folder validation, no Options page, and no silent CLI flags.
- **Root cause:** `Zeno-Setup.exe` was just a copy of `zeno.exe` (`crates/zeno-app/src/main.rs`).
- **Fix:** Build a dedicated `zeno-setup` binary (`Zeno-Setup.exe`) with `ui/setup.slint` implementing all 8 wizard pages and `/S /D=... /PORTABLE /NOLAUNCH` silent mode.

### 2. No online downloader or `Zeno-Payload.zip` offline package verification
- **Steps to reproduce:** Inspect `crates/zeno-win/src/setup.rs`.
- **Expected:** Setup stub downloads `Zeno-Payload.zip` / payload files over HTTPS from fixed GitHub Release URLs into an admin-only `%ProgramData%\Zeno\setup-tmp` folder, verifies size + SHA-256 twice, and falls back to a user-selected `Zeno-Payload.zip` offline package.
- **Actual:** `install_atomic` only copies `current_exe()`. No WinHTTP downloader, no embedded manifest, and no `Zeno-Payload.zip` verification exist.
- **Root cause:** Online stub architecture was not yet implemented.
- **Fix:** Add `zeno-win/src/downloader.rs` with WinHTTP HTTPS download (host-locked to `github.com` / `objects.githubusercontent.com`, 3 retries, progress callback, `%ProgramData%\Zeno\setup-tmp` ACL) and manifest SHA-256 verification.

### 3. Missing Desktop shortcut, `Programs\Zeno\Zeno.lnk`, `AppUserModelID`, and Uninstall metadata
- **Steps to reproduce:** Inspect `WindowsSetupOps::create_shortcut` and `register_uninstall` in `crates/zeno-win/src/setup.rs`.
- **Expected:** Desktop `Zeno.lnk`, Start Menu `Programs\Zeno\Zeno.lnk` with explicit `AppUserModelID`, and `DisplayIcon` / `NoModify` / `NoRepair` in `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Zeno`.
- **Actual:** Only creates `Programs\Zeno.lnk` (no Desktop shortcut, no `Programs\Zeno` folder, no `AppUserModelID`, no `DisplayIcon`).
- **Root cause:** Minimal shortcut/registry implementation in `setup.rs`.
- **Fix:** Update `WindowsSetupOps` to create Desktop `Zeno.lnk`, `Programs\Zeno\Zeno.lnk` with `AppUserModelID` (`Zeno.App`), icon location, and full Uninstall registry values.

### 4. System tray icon and close-to-tray are not implemented
- **Steps to reproduce:** Click the `✕` close button in `Zeno.exe` (`crates/zeno-app/src/main.rs`).
- **Expected:** Window hides to the Windows system tray when `tray_on_close` is enabled; tray icon supports left-click to restore, right-click menu (`Turn on/off`, `Open Zeno`, `Quit`), and `TaskbarCreated` recovery after `explorer.exe` restart.
- **Actual:** `on_close_window` immediately stops the backend and quits the Slint event loop. No `Shell_NotifyIconW` tray icon exists.
- **Root cause:** Tray module was not yet wired.
- **Fix:** Implement `zeno-win/src/tray.rs` using `Shell_NotifyIconW`, `TaskbarCreated` registration, popup menu, and wire `tray_on_close` in Settings and `main.rs`.

### 5. Custom title bar drag and System theme detection are not wired
- **Steps to reproduce:** Drag the custom `TitleBar` in `Zeno.exe`, or switch Windows between Light and Dark themes with `Appearance = System`.
- **Expected:** Dragging moves the window; `Appearance = System` follows Windows `AppsUseLightTheme`.
- **Actual:** `on_drag_window` had no Rust handler; `apply_theme` hardcoded `System` to light mode.
- **Root cause:** Handlers were omitted in `main.rs`.
- **Fix:** Wire `on_drag_window` via Win32 `ReleaseCapture` + `SendMessageW(WM_NCLBUTTONDOWN, HTCAPTION)` and read `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme`.

### 6. Single-instance launch exits silently instead of focusing the existing window
- **Steps to reproduce:** Launch `Zeno.exe` twice.
- **Expected:** Second instance focuses/restores the existing window (even if hidden in tray).
- **Actual:** Second instance sees `SingleInstanceGuard::try_acquire() == Ok(None)` and exits silently.
- **Root cause:** No window lookup / restore message on duplicate launch.
- **Fix:** Find existing Zeno window (`FindWindowW`) and post a custom restore message / `ShowWindow` + `SetForegroundWindow`.

### 7. Verified OK areas
- **TLS ClientHello parser & fragmenter (`zeno-core`):** Verified OK via 31 unit tests + `proptest` + `mock_middlebox` integration test (`cargo test --workspace`).
- **Path safety & atomic rollback (`zeno-win`):** Verified OK via 5 unit tests (`rejects_unc_and_relative_paths`, `accepts_program_files_and_unicode_paths`, `install_rolls_back_on_failure`, `install_and_uninstall_leaves_nothing_behind`).
- **Clippy & preview build:** Verified OK (`cargo clippy --all-targets --all-features -- -D warnings` passed with 0 warnings).
