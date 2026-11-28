# Zeno

A tiny, fast, self-contained Windows x64 application written in Rust that gets HTTPS sites (Steam, Reddit, Instagram, GOG, Epic, etc.) past networks that filter by site name (**SNI**) in the TLS ClientHello.

Direct inspiration: [Cosmic-Infinity/Sidestep](https://github.com/Cosmic-Infinity/Sidestep). Zeno is a clean-room Rust implementation built from the Sidestep behavior specification, GoodbyeDPI techniques, and WinDivert.

> [!NOTE]
> Zeno is **not** a VPN. It does not route your traffic through external servers, add encryption, or hide destination IP addresses. It only prevents network middleboxes from acting on the plaintext SNI field, and it cannot bypass IP-level blocks. Use only where lawful.

---

## How it works

1. **The Problem (SNI Filtering):**  
   Even over HTTPS, the first packet of a TLS connection (`ClientHello`) contains the destination hostname in plaintext inside the **Server Name Indication (SNI)** extension. Campus and ISP middleboxes inspect this packet and inject a TCP `RST` (or drop it) when the hostname is blocklisted.

2. **The Bypass (Decoy + Fragmentation):**  
   When Zeno intercepts an outbound `TCP/443` `ClientHello` via WinDivert, it:
   - Injects a **decoy `ClientHello`** carrying a harmless SNI (default: `www.google.com`) that is intentionally discarded before reaching the destination server — either via a **bad TCP checksum** (`--wrong-chksum`) or a **low IP TTL** (`1–12`) that expires after passing the firewall.
   - Splits the **real `ClientHello`** into fragments (`SplitPosition::Offset(2)`), optionally sent in **reverse order** (`--reverse-frag`).
   - The middlebox judges the connection by the decoy and lets the fragments pass; the destination server ignores the invalid decoy and reassembles the real `ClientHello`.

   Default strategy: `-e 2 --reverse-frag --max-payload --wrong-chksum`.

3. **Automatic Health Check & TTL Tuning:**  
   Every **90 seconds** (configurable: `30 s`, `90 s`, `5 min`), Zeno sends a real TLS `ClientHello` probe to your configured test sites (`steampowered.com`, `reddit.com`, `instagram.com` by default) and classifies each site:
   - **Passed:** Server replied with a TLS response.
   - **Blocked:** Connection was reset or timed out → Zeno automatically searches TTL values **1 to 12** and adopts the first TTL that passes (or restores the previous strategy with a warning if none pass).
   - **Unreachable:** TCP connection failed completely (IP block or offline — TTL search cannot fix this).

4. **On-Demand Speed Test:**  
   In the Home screen, pressing **Run test** measures ping, download, and upload against `speed.cloudflare.com` (`/__down` and `/__up`) over HTTPS using Windows WinHTTP (OS certificate validation always on, bounded to 15 s / 100 MB, cancellable). It **never** runs automatically or in the background.

---

## Setup & Modes

Download `zeno.exe` from the [Releases](https://github.com/Schandelxd/Zeno/releases) page and verify its SHA-256 hash.

On first launch, choose how Zeno runs on your PC:
- **Install:** Installs to `C:\Program Files\Zeno` (customizable) with a restrictive ACL (`SYSTEM` and `Administrators` Full Control, `Users` Read & Execute only), optional Start menu shortcut, optional Task Scheduler autostart (`Zeno.exe --minimized`), and an uninstall entry in **Settings > Apps** (`Zeno.exe --uninstall`).
- **Portable:** Writes only to a `Zeno-data` folder beside the executable. No registry entries, no Start menu shortcut, no scheduled task, and stops the WinDivert driver service on exit.

> [!IMPORTANT]
> Zeno requires **WinDivert** (`WinDivert.dll` and `WinDivert64.sys`, LGPLv3) in the `vendor/` folder beside `zeno.exe` for live packet interception.
> Because release binaries are unsigned, **Windows SmartScreen** may show an "Unknown publisher" warning on first run — always verify the published SHA-256 checksum before running.

---

## Architecture

```text
zeno/
  crates/
    zeno-core/   # Platform-independent TLS ClientHello parser, decoy builder,
                 # fragmenter, strategy, health check, TTL search, config (#![forbid(unsafe_code)])
    zeno-win/    # WinDivert FFI, packet manipulation, ACL/path validation,
                 # atomic Install/Uninstall, WinHTTP speed test
    zeno-app/    # Slint UI (light & dark themes), Setup flow, preview mode
  vendor/        # WinDivert licenses & runtime binaries
```

---

## Build & Test

```sh
cargo test --lib --workspace                   # Unit tests (no admin required)
cargo test -p zeno-core --test mock_middlebox  # Local mock-middlebox integration test
cargo build -p zeno-app --features preview     # UI-only build (no admin, no network)
cargo build --release --locked                 # Release binary: target/release/zeno.exe
```

Verify the release hash:

```powershell
Get-FileHash target\release\zeno.exe -Algorithm SHA256
```

---

## Security & Privacy

- **100% On-Device:** No accounts, no telemetry, no analytics, no auto-update pings.
- **Privacy-Safe Logs:** Bounded 500-entry log buffer containing only timestamps, test site hostnames, and bypass states — never user traffic, URLs, or IPs.
- See [SECURITY.md](SECURITY.md) for the full threat model and [DEPENDENCIES.md](DEPENDENCIES.md) for all audited crates.

---

## Licenses

- **Zeno:** [MIT License](LICENSE)
- **GoodbyeDPI techniques:** Apache-2.0 ([vendor/LICENSE-GoodbyeDPI.txt](vendor/LICENSE-GoodbyeDPI.txt))
- **WinDivert:** LGPLv3 ([vendor/LICENSE-WinDivert.txt](vendor/LICENSE-WinDivert.txt))
- Full attributions: [NOTICE](NOTICE)
