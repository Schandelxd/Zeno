# Changelog

## v0.2.0 (2026-11-28)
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
