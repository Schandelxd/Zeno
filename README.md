# Zeno

A tiny, fast, self-contained Windows x64 application written in Rust that gets HTTPS sites (Steam, Reddit, Instagram, GOG, Epic, etc.) past networks that filter by site name (**SNI**) in the TLS ClientHello.

Direct inspiration: [Cosmic-Infinity/Sidestep](https://github.com/Cosmic-Infinity/Sidestep). Zeno is a clean-room Rust implementation built from the Sidestep behavior specification, GoodbyeDPI desync techniques, and WinDivert.

> [!NOTE]
> Zeno is **not** a VPN. It does not route your traffic through external servers, add encryption, or hide destination IP addresses. It only prevents network middleboxes from acting on the plaintext SNI field, and it cannot bypass IP-level blocks. Use only where lawful.

---

## How it works

1. **The Problem (SNI Filtering):**  
   At the start of an HTTPS connection, the browser sends a TLS `ClientHello` containing the site name (**SNI**) in plaintext. Campus and ISP firewalls read that packet and inject a TCP `RST` when the hostname is blocklisted.

2. **The Bypass (Decoy + Fragmentation over IPv4 & IPv6):**  
   Zeno intercepts outbound `TCP/443` `ClientHello` packets (including large multi-segment TLS 1.3 post-quantum `ClientHello`s used by modern browsers) via WinDivert and:
   - Injects a **decoy `ClientHello`** carrying a harmless SNI (`www.google.com`) marked so the destination server discards it — either via a **corrupted TCP checksum** (`--wrong-chksum`, with hardware checksum offload disabled on the decoy) or a **low IP TTL / Hop Limit** (`1–12`) that expires after passing the firewall.
   - Splits the **real `ClientHello`** into fragments (`SplitPosition::Offset(2)`), sent in **reverse order** (`--reverse-frag`).
   - The firewall inspects the decoy and allows the connection; the server discards the decoy and reassembles the real `ClientHello`.

   Default strategy: `-e 2 --reverse-frag --max-payload --wrong-chksum`.

3. **Automatic Health Check & TTL Tuning:**  
   Every **90 seconds** (configurable: `30 s`, `90 s`, `5 min`), Zeno probes your configured test sites (`steampowered.com`, `reddit.com`, `instagram.com` by default) in parallel:
   - **Passed:** Server replied with a TLS response.
   - **Blocked:** Reset or timeout → Zeno runs a non-blocking **TTL search (1 to 12)** and keeps the first TTL that passes (or restores the previous strategy with a warning if none pass).
   - **Unreachable:** TCP connection failed completely (IP block — TTL search cannot fix this).

4. **Background Tray & On-Demand Speed Test:**  
   - Closing Zeno keeps it running in the Windows system tray (configurable in Settings). Left-click restores the window; right-click opens **Turn on/off**, **Open Zeno**, and **Quit**.
   - **Speed test** in Home runs strictly on demand when you click **Run test** against `speed.cloudflare.com` (`/__down`, `/__up`).

---

## Installation Guide

1. Download **[`Zeno-Setup.exe`](https://github.com/Schandelxd/Zeno/releases/latest)** (or [`Zeno-Setup-Offline.exe`](https://github.com/Schandelxd/Zeno/releases/latest) for offline/restricted networks).
2. Run `Zeno-Setup.exe` and follow the Setup Wizard:
   - Accept the license and third-party notices.
   - Choose **Install** (`C:\Program Files\Zeno`, Desktop + Start Menu shortcuts, optional Windows Firewall rule, Settings > Apps uninstall entry) or **Portable** (runs from any folder you choose with `Zeno-data/`).
   - Accept the UAC prompt when installing or starting the WinDivert driver.
3. Click **Finish** with **Launch Zeno** checked, then press the circular power button to start the bypass.

> [!IMPORTANT]
> - If **Windows SmartScreen** warns ("Unknown publisher"), verify the published `.sha256` hash (`Get-FileHash Zeno-Setup.exe -Algorithm SHA256`) before running.
> - If **Windows Security** flags `WinDivert64.sys`, open **Windows Security → Protection history**, allow it, and click **Retry** (or **Repair** inside Zeno).
> - To uninstall an installed copy, open **Windows Settings → Apps → Installed apps → Zeno → Uninstall** (or run `Zeno.exe --uninstall`).

---

## Architecture

```text
zeno/
  crates/
    zeno-core/   # Platform-independent TLS ClientHello parser, decoy builder,
                 # fragmenter, strategy, health check, TTL search, config (#![forbid(unsafe_code)])
    zeno-win/    # WinDivert 2.2.2 80-byte ABI FFI, IPv4/IPv6 packet desync,
                 # ACL/path validation, atomic Setup/Uninstall, Win32 tray, WinHTTP
    zeno-app/    # Slint UI (Zeno.exe) + 8-page Setup Wizard (Zeno-Setup.exe)
  vendor/        # WinDivert LGPLv3 & GoodbyeDPI Apache-2.0 licenses + README.md
```

---

## Build & Test

```sh
cargo test --lib --workspace                   # Unit tests (no admin required)
cargo test -p zeno-core --test mock_middlebox  # Local mock-middlebox integration test
cargo build -p zeno-app --features preview     # UI-only build (no admin, no network)
cargo build --release --locked -p zeno-app --bin zeno
```

---

## Security & Privacy

- **100% On-Device:** No accounts, no telemetry, no analytics, no auto-update pings.
- **Privacy-Safe Logs:** Bounded 500-entry log buffer containing only timestamps, test site hostnames, and bypass states — never user traffic, URLs, or IPs.
- See [SECURITY.md](SECURITY.md), [NOTICE](NOTICE), and [DEPENDENCIES.md](DEPENDENCIES.md).
