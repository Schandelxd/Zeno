# Zeno

A fast, self-contained Windows x64 application written in Rust that gets HTTPS sites (Steam, Reddit, Instagram, GOG, Epic, etc.) past networks that filter by site name (**SNI**). Zeno runs **GoodbyeDPI (`v0.2.3rc3-2`, Apache-2.0)** and **WinDivert 2.2 (`LGPLv3`)** underneath using the exact Sidestep supervision, block-detection, and TTL-tuning workflow, wrapped in a clean modern desktop UI with system tray, on-demand speed test, and step-by-step diagnostics.

Direct inspiration: [Cosmic-Infinity/Sidestep](https://github.com/Cosmic-Infinity/Sidestep).

> [!NOTE]
> Zeno is **not** a VPN. It does not route your traffic through external servers, add encryption, or hide destination IP addresses. It only prevents network middleboxes from acting on the plaintext SNI field, and it cannot bypass IP-level blocks. Use only where lawful.

---

## How it works

1. **The Problem (SNI Filtering & QUIC):**  
   At the start of an HTTPS connection, the browser sends a TLS `ClientHello` containing the site name (**SNI**) in plaintext. Firewalls read that packet and reset blocklisted sites. Modern browsers also race HTTP/3 over **QUIC (`UDP/443`)**, which bypasses TCP-level circumvention.

2. **The Bypass (GoodbyeDPI `0.2.3rc3-2` + Job Object Supervision):**  
   - **Self-contained binaries:** `goodbyedpi.exe`, `WinDivert.dll`, and `WinDivert64.sys` are embedded directly inside `Zeno.exe` and `Zeno-Setup.exe` with pinned SHA-256 verification before install and before every launch.
   - **Default flags:** `-e 2 --reverse-frag --max-payload --wrong-chksum -q` (Sidestep default + `-q` QUIC blocking so browsers fall back to TCP/443).
   - **Process safety:** `goodbyedpi.exe` runs hidden inside a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) — if Zeno exits, crashes, or is terminated, Windows kills `goodbyedpi.exe` immediately.
   - **Public DNS option (default Off):** Optional toggle in **Advanced** redirects UDP/53 DNS via `--dns-addr 1.1.1.1 --dns-port 53` (note: browser DNS-over-HTTPS overrides OS UDP DNS).

3. **Block Check & Auto-Tune TTL Search (`1–12`):**  
   - Once `goodbyedpi.exe` reports `"Filter activated"`, Zeno checks your test sites (`steampowered.com`, `reddit.com`, `instagram.com` by default) every **90 seconds** using a full TLS 1.3 `ClientHello` sent through the active bypass over IPv4:
     - **Passed:** TLS `ServerHello` or alert received from origin.
     - **Blocked:** Reset, close, or timeout → Zeno runs **TTL search (`--set-ttl 1..12`**, nearest-to-previous first, plus verified fallback presets if needed), waiting 1.5s per restart and saving the winning strategy automatically.
     - **Unreachable:** DNS failure/sinkhole or TCP unreachable → *"Unreachable: blocked by IP/DNS, Zeno can't fix this"*.

4. **System Tray, On-Demand Speed Test & Step-by-Step Diagnostics:**  
   - **Background Tray:** Closing Zeno keeps it running in the Windows system tray (configurable in Settings). Left-click toggles the window; right-click offers Turn on/off, Open Zeno, and Quit. Launching Zeno a second time brings the existing window forward instead of opening a duplicate.
   - **Elevate Once at Launch:** `Zeno.exe` embeds a `requireAdministrator` manifest so Windows prompts once on launch (no mid-session relaunch). Scheduled logon startup runs elevated without a prompt in Installed mode (`--minimized` straight to tray).
   - **Gaming Optimization (Valorant / Restricted Wi-Fi):** Toggle in **Advanced** uses fast `--native-frag` (no TCP window shrinking), enforces `--max-payload`, pauses background periodic probes once connected, and covers allowlisted Riot/Valorant/lobby TLS ports (`5223`, `2099`, `8443`) while leaving match UDP traffic untouched. Pair with **Use a public DNS resolver** on DNS-filtered campus/public Wi-Fi. Pure IP or UDP-port blocks cannot be bypassed by an SNI tool.
   - **Speed test:** Runs strictly on demand when you click **Run test** (`speed.cloudflare.com`).
   - **Logs → Run diagnostics:** Tests DNS → TCP → TLS → WinHTTP HTTPS step-by-step with bypass **OFF** and **ON**, and lets you **Copy** or **Export** a plain-text report with no secrets.

---

## Install

1. Download **`Zeno-Setup.exe`** (or **`Zeno-Setup-Offline.exe`**) from the [latest release](https://github.com/Schandelxd/Zeno/releases/latest).
2. Run `Zeno-Setup.exe`:
   - Accept the license and third-party notices (Apache-2.0 for GoodbyeDPI, LGPLv3 for WinDivert).
   - Choose **Install** (`C:\Program Files\Zeno`, Desktop + Start Menu shortcuts, optional Windows Firewall allow rule, Settings > Apps uninstall entry) or **Portable** (`Zeno-data/`).
3. Launch Zeno from the Desktop shortcut or Windows Search and accept the UAC prompt once so `goodbyedpi.exe` can load WinDivert.

> [!IMPORTANT]
> - Windows SmartScreen may show a warning for unsigned builds; verify the hash before running (`Get-FileHash Zeno-Setup.exe -Algorithm SHA256` against `Zeno-Setup.exe.sha256`).
> - To uninstall an installed copy: **Windows Settings → Apps → Installed apps → Zeno → Uninstall** (or `Zeno.exe --uninstall`).

---

## Architecture

```text
zeno/
  crates/
    zeno-core/   # Allowlisted GoodbyeDPI flag builder, TTL search ladder, TLS 1.3 ClientHello
                 # probe builder, config migration, mock middlebox (#![forbid(unsafe_code)])
    zeno-win/    # Supervised GoodbyeDpiBackend (Job Object KILL_ON_JOB_CLOSE + live stdout/stderr),
                 # Sidestep TLS probe, WinHTTP diagnostics, DNS sinkhole check, ACL/setup/tray
    zeno-app/    # Slint UI (Zeno.exe) + self-contained Setup Wizard (Zeno-Setup.exe)
  vendor/        # GoodbyeDPI 0.2.3rc3 (Apache-2.0) & WinDivert 2.2 (LGPLv3) licenses + notices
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
- **Pinned Binaries & Allowlisted Flags:** `goodbyedpi.exe`, `WinDivert.dll`, and `WinDivert64.sys` are embedded and SHA-256 verified before install and launch; flags are built strictly from a typed allowlist without a shell.
- **See:** [docs/audit-runtime.md](docs/audit-runtime.md), [docs/bypass-audit.md](docs/bypass-audit.md), [docs/qa.md](docs/qa.md), [SECURITY.md](SECURITY.md), [vendor/NOTICE.txt](vendor/NOTICE.txt), and [DEPENDENCIES.md](DEPENDENCIES.md).
