# Zeno

A tiny, fast, self-contained Windows x64 application written in Rust that gets HTTPS sites (Steam, Reddit, Instagram, GOG, Epic, etc.) past networks that filter by site name (**SNI**). It runs **GoodbyeDPI (v0.2.2, Apache-2.0)** underneath under strict process supervision, blocks **QUIC (UDP/443)** so browsers fall back to TCP, checks site reachability through real Windows HTTPS requests, and tunes itself automatically.

Direct inspiration: [Cosmic-Infinity/Sidestep](https://github.com/Cosmic-Infinity/Sidestep).

> [!NOTE]
> Zeno is **not** a VPN. It does not route your traffic through external servers, add encryption, or hide destination IP addresses. It only prevents network middleboxes from acting on the plaintext SNI field, and it cannot bypass IP-level blocks. Use only where lawful.

---

## How it works

1. **The Problem (SNI Filtering & QUIC):**  
   At the start of an HTTPS connection, the browser sends a TLS `ClientHello` containing the site name (**SNI**) in plaintext. Firewalls inspect that packet and reset blocklisted sites. Modern browsers also race HTTP/3 over **QUIC (UDP/443)**, which bypasses TCP desync.

2. **The Bypass (GoodbyeDPI Engine + QUIC Drop):**  
   - **Engine:** Zeno supervises the official `goodbyedpi.exe` (`v0.2.2`, `x86_64`) and matching `WinDivert` driver (`WinDivert1.4`, SHA-256 verified before every launch) inside a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so it can never linger if Zeno closes or crashes.
   - **Default flags:** `-e 2 --reverse-frag --max-payload --wrong-chksum` (matching Sidestep).
   - **QUIC blocking (default On):** Zeno drops outbound `UDP/443` via WinDivert (`WINDIVERT_FLAG_DROP`) so browsers immediately fall back to TCP/443.
   - **Public DNS option (default Off):** Optional toggle in **Advanced** redirects UDP/53 DNS to `1.1.1.1` / `2606:4700:4700::1111` (note: browser DNS-over-HTTPS settings override OS UDP DNS).

3. **Real HTTPS Health Checks & Preset Auto-Tune:**  
   Every **90 seconds** (configurable: `30 s`, `90 s`, `5 min`), Zeno tests your configured sites using fresh Windows **WinHTTP** HTTPS requests (real OS Schannel TLS handshake + certificate validation + HTTP status):
   - **Passed:** Real HTTPS request succeeded.
   - **Blocked:** TCP connected, but TLS/HTTP was reset or timed out → Auto-tune restarts GoodbyeDPI across `--set-ttl 1..12` and alternative modes (`--wrong-seq`, `-5`, `-6`, `-p --set-ttl 3/5`, `-1`) until real HTTPS passes.
   - **Unreachable:** DNS failed/poisoned or TCP could not connect → Honest status: *"Unreachable: blocked by IP/DNS, Zeno can't fix this"*.

4. **Step-by-Step Diagnostics, System Tray & Speed Test:**  
   - **Logs → Run diagnostics:** Tests DNS, TCP connect, TLS handshake, and HTTP status for every site with bypass **OFF** and bypass **ON**, and lets you **Copy** or **Export** a secret-free plain-text report.
   - **Background Tray:** Closing Zeno keeps it running in the Windows system tray (configurable in Settings).
   - **Speed test:** Runs strictly on demand against `speed.cloudflare.com`.

---

## Installation Guide

1. Download **[`Zeno-Setup.exe`](https://github.com/Schandelxd/Zeno/releases/latest)** (or [`Zeno-Setup-Offline.exe`](https://github.com/Schandelxd/Zeno/releases/latest) for offline/restricted networks).
2. Run `Zeno-Setup.exe` and follow the Setup Wizard:
   - Accept the license and third-party notices (Apache-2.0 for GoodbyeDPI, LGPLv3 for WinDivert).
   - Choose **Install** (`C:\Program Files\Zeno`, Desktop + Start Menu shortcuts, optional Windows Firewall rules, Settings > Apps uninstall entry) or **Portable** (`Zeno-data/`).
   - Accept the UAC prompt so Zeno can install to `Program Files` and load the WinDivert driver.
3. Click **Finish** with **Launch Zeno** checked, then press the circular power button to start the bypass.

> [!IMPORTANT]
> - If **Windows SmartScreen** warns ("Unknown publisher"), verify the published `.sha256` hash (`Get-FileHash Zeno-Setup.exe -Algorithm SHA256`) before running.
> - If **Windows Security** flags `goodbyedpi.exe` or `WinDivert64.sys`, open **Windows Security → Protection history**, allow it, and click **Retry** (or **Repair** inside Zeno).
> - To uninstall an installed copy, open **Windows Settings → Apps → Installed apps → Zeno → Uninstall** (or run `Zeno.exe --uninstall`).

---

## Architecture

```text
zeno/
  crates/
    zeno-core/   # Platform-independent allowlisted GoodbyeDPI flag builder, preset ladder,
                 # health/diagnostics models, config migration, mock middlebox (#![forbid(unsafe_code)])
    zeno-win/    # Supervised GoodbyeDpiBackend (Job Object KILL_ON_JOB_CLOSE), WinDivert UDP/443 QUIC drop,
                 # WinHTTP HTTPS probes, DNS poisoning check, ACL/setup/tray
    zeno-app/    # Slint UI (Zeno.exe) + 8-page Setup Wizard (Zeno-Setup.exe)
  vendor/        # GoodbyeDPI 0.2.2 (Apache-2.0) & WinDivert (LGPLv3) licenses, NOTICE.txt, README.md
  docs/          # Bypass audit (docs/bypass-audit.md) and security/QA docs
```

---

## Build & Test

```sh
cargo test --workspace --locked                # Unit + mock-middlebox + Job Object tests
cargo build -p zeno-app --features preview     # UI-only build (no admin, no network)
cargo build --release --locked -p zeno-app --bin zeno
```

---

## Security & Privacy

- **100% On-Device:** No accounts, no telemetry, no analytics, no auto-update pings.
- **Pinned Binaries & Allowlisted Flags:** `goodbyedpi.exe`, `WinDivert.dll`, and `WinDivert64.sys` are SHA-256 verified before install and before every launch; CLI flags are built strictly from a typed allowlist without a shell.
- **See:** [docs/bypass-audit.md](docs/bypass-audit.md), [SECURITY.md](SECURITY.md), [vendor/NOTICE.txt](vendor/NOTICE.txt), and [DEPENDENCIES.md](DEPENDENCIES.md).
