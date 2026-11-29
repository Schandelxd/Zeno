# Zeno QA & Verification Report (`v0.4.2`)

## Automated Checks Run & Observed in This Environment

| Check | Command / Tool | Result |
|-------|----------------|--------|
| Format check | `cargo +stable-x86_64-pc-windows-gnu fmt --all -- --check` | **Passed** (0 diffs) |
| Lint | `cargo +stable-x86_64-pc-windows-gnu clippy --all-targets --all-features --offline -- -D warnings` | **Passed** (0 warnings, 0 errors) |
| Workspace tests | `cargo +stable-x86_64-pc-windows-gnu test --workspace --offline` | **Passed** (`zeno-core` 40 passed, `mock_middlebox` 1 passed, `zeno-win` 12 passed; 53/53 total, 0 failed) |
| Preview UI build | `cargo +stable-x86_64-pc-windows-gnu build -p zeno-app --features preview --offline` | **Passed** |
| Single-instance ACL & IPC | `restricted_single_instance_mutex_excludes_and_releases_on_drop` & `named_pipe_ipc_signals_running_instance_to_show` (`crates/zeno-win/src/security.rs`) | **Passed** |
| Gaming mode allowlist & flags | `gaming_mode_uses_native_frag_max_payload_and_allowlisted_port` & `rejects_disallowed_gaming_port` (`crates/zeno-core/src/strategy.rs`) | **Passed** |
| Resilient config defaults | `missing_or_invalid_close_to_tray_defaults_true` (`crates/zeno-core/src/config.rs`) | **Passed** |
| Local release build (`Zeno.exe`) | `cargo +stable-x86_64-pc-windows-gnu build --release --offline -p zeno-app --bin zeno` | **Passed** (`SHA256: B4A014BFC068281C7500F888888F2ECC96A2E7CDADB6F64C8D9D2CBB237CFCEF`) |
| Local release build (`Zeno-Setup.exe` & `Zeno-Setup-Offline.exe`) | `cargo +stable-x86_64-pc-windows-gnu build --release --offline -p zeno-app --bin zeno-setup` | **Passed** (`SHA256: 72C931335AD1C695AE715282EC2A4ACCEF5D535148FC2CE73609B3E9238E3D0B`) |
| Embedded manifests (`RT_MANIFEST`) | `FindResourceW(1, RT_MANIFEST)` on local `0.4.2` release binaries | **Passed** (`Zeno.exe` -> `requireAdministrator`; `Zeno-Setup.exe` -> `asInvoker`) |

## Remaining Checks Requiring Clean Windows 10 & 11 VMs / Censored Network (Not Run Here)
Clean Windows 10/11 VMs (`vmrun`, `VBoxManage`, `qemu`, Hyper-V) and interactive UAC desktop sessions are unavailable in this automated environment, so screenshots and manual GUI/game steps below could not be executed here:
1. Fresh Setup (`Launch Zeno` checked): window opens with tray icon present.
2. Click `X` on window: hides to tray, one-time `"Zeno is still running in the tray."` notification appears, bypass continues working in browser; left-click tray icon toggles window back.
3. Tray → **Quit**: `Zeno.exe` and `goodbyedpi.exe` exit cleanly and tray icon is removed.
4. Launch from Desktop shortcut & Windows Search: single UAC prompt at launch, zero second UAC or relaunch on clicking power.
5. Second launch while first is hidden in tray: existing window returns via admin-only named-pipe IPC with no duplicate process.
6. Decline UAC prompt: Windows blocks startup cleanly with zero leftover process.
7. Disable **Keep running in the system tray when I close the window** in Settings: `X` quits completely.
8. Reboot with **Start with Windows** enabled: launches `--minimized` straight to tray with no UAC prompt.
9. Kill `Zeno.exe` from Task Manager (plus `explorer.exe` restart test) and relaunch: no ghost tray icon or stale WinDivert driver.
10. Live Valorant / Riot Client on restricted/blocked Wi-Fi with **Gaming optimization** (and **Use a public DNS resolver** if DNS-filtered).
11. Local `cargo audit` and `cargo deny` were not run offline because those subcommands are not installed on this host (`CI` runs `cargo audit` on GitHub Actions).
