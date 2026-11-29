# Changelog

## v0.4.2 (2026-11-29) — Security Fixes, Tray/Elevation Glitches & Gaming Mode
- **Gaming optimization (Valorant / blocked Wi-Fi):** Added **Gaming optimization** toggle + `Gaming (Low Latency)` preset in **Advanced** (`--native-frag`, `--max-payload`, strictly allowlisted game launcher/chat TLS ports `5223`/`2099`/`8443`, and pausing periodic 90s probes once connected to avoid mid-match jitter).
- **Updated security fixes & runtime glitches (carried cleanly into v0.4.2):** Restrictive DACL on single-instance mutex + admin-only named-pipe IPC (`BringToFront`), `requireAdministrator` manifest once at launch, `run_event_loop_until_quit` tray close persistence + one-time notification, Settings Task Scheduler autostart sync, legacy non-elevated cleanup, and `%LOCALAPPDATA%\Zeno\app.log` tracing.

## v0.4.1 (2026-11-29) — Runtime Fix (Elevate Once & Close to Tray)
- **Elevate once at launch:** Embedded `requireAdministrator` manifest directly in `Zeno.exe` (keeping `Zeno-Setup.exe` `asInvoker`) and removed on-demand self-elevation/relaunch that raced with `SingleInstanceGuard` and exited both processes.
- **Close to tray:** Replaced `app.run()` with `slint::run_event_loop_until_quit()` after registering the tray icon synchronously, fixed `--minimized` / `start_minimized` startup visibility, paused hidden UI redraws, survived `TaskbarCreated` without duplicate icons, added stale-icon cleanup on startup, added left-click show/hide toggle, added one-time `"Zeno is still running in the tray."` notification with Settings toggle, and synced Settings autostart edits with Task Scheduler.
- **Single-instance ACL & IPC:** Added restrictive DACL (`SYSTEM` + `Administrators`) on `Local\ZenoSingleInstanceMutex` and `\\.\pipe\ZenoSingleInstanceIpc` so a second launch brings the running (including tray-hidden) window forward, plus startup cleanup of lingering non-elevated `Zeno.exe` processes and persistent `%LOCALAPPDATA%\Zeno\app.log` tracing.
- **Release assets:** Publishes `Zeno-Setup.exe`, `Zeno-Setup-Offline.exe`, and their `.sha256` checksums.

## v0.4.0 (2026-11-29) — Sidestep-Aligned Rebuild & Clean Release
- **Upgraded GoodbyeDPI engine & WinDivert to `v0.2.3rc3-2` (`x86_64`)** (exact binary set used by Sidestep, with WinDivert 2.2 and native `-q` QUIC blocking — eliminating the WinDivert 1.4/2.x conflict and Windows Security block on `0.2.2`).
- **Self-contained embedding inside both `Zeno.exe` and `Zeno-Setup.exe`:** `Zeno.exe` now embeds `goodbyedpi.exe`, `WinDivert.dll`, `WinDivert64.sys`, and notices directly and auto-repairs `vendor/` on launch; `Zeno-Setup.exe` embeds `Zeno.exe` directly for seamless online & offline installation.
- **Exact Sidestep Supervision, Probe & TTL Search Algorithm:**
  - Streams `goodbyedpi.exe` `stdout`/`stderr` (`gdpi| ...`) into **Logs**, confirms `"Filter activated"` (or 1.5s survival) before running probes, and detects unexpected exits immediately.
  - Uses Sidestep's IPv4 full TLS 1.3 `ClientHello` probe (`TCP_NODELAY`) through `goodbyedpi.exe` for health checks & tuning, plus direct `WINHTTP_ACCESS_TYPE_NO_PROXY` HTTPS verification in **Logs → Run diagnostics**.
  - Runs Sidestep's nearest-first `--set-ttl 1..12` search (1.5s settle + child liveness check per candidate), saves winning strategies automatically, and adds **Find best settings** + preset switcher in **Advanced**.
  - Added `--turn-on` seamless UAC elevation handoff so clicking the power button starts the bypass immediately after UAC without requiring a second click.
- **Clean Release Assets:** Removed `Zeno-Setup-Offline.exe` and extra uncrowded release assets; releases publish only `Zeno-Setup.exe` and `Zeno-Setup.exe.sha256`.

## v0.3.0 (2026-11-29) — Repair Update (GoodbyeDPI Engine + Real HTTPS + QUIC Drop)
- Switched underlying DPI bypass engine to supervised GoodbyeDPI, added Job Object (`KILL_ON_JOB_CLOSE`), DNS poisoning checks, and **Run diagnostics** plain-text report.

## v0.2.9 (2026-11-29) — Repair Update
- Fixed `WINDIVERT_ADDRESS` C ABI layout (`80` bytes), added IPv6/multi-segment handling, moved probes off the UI thread, and updated README.

## v0.2.8 (2026-11-28)
- Wired `on_close_requested` close-to-tray behavior and backwards-compatible config migration.

## v0.2.7 (2026-11-28)
- Fixed non-blocking TTL search UI stepper and replaced missing glyph icons with SVG paths.

## v0.2.6 (2026-11-28)
- Added GitHub Actions release workflow and Sidestep inspiration attribution.

## v0.2.5 (2026-11-28)
- Added post-install hash verification, rollback, and `vendor/README.md` LGPLv3 notice.

## v0.2.4 (2026-11-28)
- Added 8-page Setup Wizard (`Zeno-Setup.exe`), Win32 system tray, shortcuts, and Uninstall metadata.

## v0.1.2 (2026-11-28)
- Embedded multi-size `zeno.ico` into `Zeno.exe` and `Zeno-Setup.exe`.

## v0.1.0 (2026-11-28)
- Initial release: `zeno-core`, `zeno-win`, and Slint UI (`zeno-app`).
