# Changelog

## v0.2.9 (2026-11-29) — Repair Update
- Fixed `WINDIVERT_ADDRESS` C ABI layout (`80` bytes matching WinDivert 2.2.2 instead of `32` bytes) and explicitly cleared `TCPChecksum` offload + set `Impostor` on decoy packets so hardware NICs do not overwrite corrupted decoy checksums.
- Added full IPv6 TCP/443 desync support alongside IPv4, and added handling for >1460-byte multi-segment TLS 1.3 post-quantum (`ML-KEM`) ClientHellos used by Firefox/Zen/Chrome.
- Moved all health-check probes off the UI thread (parallel probes) and deduplicated tray `NIM_MODIFY` calls for instant, stutter-free UI responsiveness and smoother hover transitions.
- Updated `README.md` with complete installation, repair, and troubleshooting steps.

## v0.2.8 (2026-11-28)
- Wired `on_close_requested` so closing via Alt+F4 or Taskbar also hides Zeno to the Windows system tray when `close_to_tray` is enabled, keeping the bypass running in the background.
- Added `#[serde(default)]` backwards-compatible config migration and guarded the 90s health timer during active TTL searches.

## v0.2.7 (2026-11-28)
- Fixed TTL search getting stuck on "Finding the best settings... Testing TTL 1 to 12" by driving `on_ttl_result` across TTL 1–12 on a non-blocking background probe loop.
- Replaced Unicode close/minimize glyphs in the custom titlebar and site rows with crisp SVG paths so no missing-glyph box renders.

## v0.2.6 (2026-11-28)
- Added automatic WinHTTP download + SHA-256 verification of the official WinDivert 2.2.2 release (`WinDivert-2.2.2-A.zip`) when driver files are not embedded at build time.
- Added `.github/workflows/release.yml` to build and publish `Zeno-Setup.exe` and `Zeno-Setup-Offline.exe` with `WinDivert.dll` and `WinDivert64.sys` embedded on `windows-latest`.
- Added Sidestep inspiration attribution to `README.md`.

## v0.2.5 (2026-11-28)
- Embedded WinDivert driver handling directly in `build.rs` and `setup_main.rs` (no download URL dependency for the driver) with LGPLv3 source-offer documentation in `vendor/README.md`.
- Added post-install hash verification of all installed files before showing Finished, plus plain user-facing error messages (exact URLs/HTTP codes logged only to `%LOCALAPPDATA%\Zeno\setup.log`).
- Added `Zeno-Setup-Offline.exe` build alongside online `Zeno-Setup.exe`, and updated `scripts/verify-release.ps1` to verify `HTTP 200` + SHA-256.

## v0.2.4 (2026-11-28)
- Added dedicated 8-page Windows Setup Wizard (`Zeno-Setup.exe`) with Welcome, License & Notices, Install vs Portable, Location + Browse + live drive/space/upgrade validation, Options, Ready, Installing (progress + cancel rollback + offline `Zeno-Payload.zip` fallback), and Finished/Error pages.
- Added `/S /D=<path> [/PORTABLE] [/NOLAUNCH]` silent setup mode with exit codes.
- Added WinHTTP HTTPS downloader (`zeno-win/src/downloader.rs`) anchored to `github.com` / `objects.githubusercontent.com` with `%ProgramData%\Zeno\setup-tmp` admin-only staging and double SHA-256 verification.
- Added real Win32 system tray (`Shell_NotifyIconW`) with left-click restore, right-click menu (`Turn on/off`, `Open Zeno`, `Quit`), `TaskbarCreated` recovery, and `close_to_tray` setting.
- Wired custom title bar drag, live Windows `AppsUseLightTheme` detection, single-instance window focus, Desktop shortcut, Start Menu `Programs\Zeno\Zeno.lnk`, and `DisplayIcon` / `NoModify` / `NoRepair` Uninstall metadata.
- Added `docs/audit.md` and `docs/qa.md`.

## v0.1.2 (2026-11-28)
- Embedded multi-size `zeno.ico` (`16`, `32`, `48`, `64`, `256px`) into `Zeno.exe` and `Zeno-Setup.exe`.

## v0.1.0 (2026-11-28)
- Initial release: `zeno-core`, `zeno-win`, and Slint UI (`zeno-app`).
