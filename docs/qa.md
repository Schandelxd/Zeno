# Zeno QA & Verification Report

## Automated Checks (Run & Verified)

| Check | Command | Result |
|-------|---------|--------|
| Lint | `cargo clippy --all-targets --all-features --offline -- -D warnings` | **Passed** (0 warnings, 0 errors) |
| Core Unit Tests + `proptest` | `cargo test -p zeno-core --lib --offline` | **Passed** (31 passed, 0 failed) |
| Windows Backend Unit Tests | `cargo test -p zeno-win --lib --offline` | **Passed** (6 passed, 0 failed) |
| Mock Middlebox Integration | `cargo test -p zeno-core --test mock_middlebox --offline` | **Passed** (1 passed, 0 failed) |
| Release Build (`Zeno.exe`) | `cargo build --release -p zeno-app --bin zeno --offline` | **Passed** (`9,987,072` bytes) |
| Release Build (`Zeno-Setup.exe`) | `cargo build --release -p zeno-app --bin zeno-setup --offline` | **Passed** (`9,052,672` bytes) |
| Embedded Icon Extraction | `[System.Drawing.Icon]::ExtractAssociatedIcon(...)` | **Passed** (`32x32` icon extracted) |

## Artifacts & SHA-256 (`v0.2.0`)
- `Zeno.exe`: `6106BEC45CF2F0C6343687C2F0B647DE9D4E3EB59ED9C15B6382DC389605D1B4`
- `Zeno-Setup.exe`: `6B6711AADC73708E9DEA17C53657296AB9B8714C9E10C243F69D0C8D8CCD392C`
- `Zeno-Payload.zip`: `25D5013CBB57192F84CAABC256A350C6338FD3483FA606B429D95907E21ED4FB`

## Not Verified in This Environment (Requires Clean Windows 10/11 VMs)
- Live interactive VM acceptance matrix (Steps 1–12 in the prompt: Windows Search indexing screenshot, UAC prompt + decline flow, `explorer.exe` kill/restart tray recovery, multi-monitor 100%/150%/200% DPI drag, offline network disconnect + tampered payload UI test, and live `WinDivert64.sys` packet interception — Windows Defender on this host blocked `WinDivert64.sys` extraction).
- `cargo audit` and `cargo deny` were not run offline in this environment.
