# Security Policy

## Threat Model

### What Zeno does
Zeno intercepts outbound TCP packets to port 443 on the local machine using the WinDivert driver. When it detects a TLS ClientHello, it applies a desync strategy (decoy hello + fragmentation) to prevent SNI-based filtering.

### What runs elevated and why
- Zeno runs elevated (`requireAdministrator` in the release manifest) **only** so it can load and manage the signed WinDivert kernel driver and write to `C:\Program Files\Zeno` during installation.
- **Remaining risk of a single elevated process:** Currently the Slint UI and packet engine share one elevated process. To minimize attack surface, Zeno opens no listening sockets, embeds no webview/browser/scripting engine, and enforces strict input validation on all config/hostname/packet bytes. The codebase is structured (`zeno-core` + `zeno-win` backend trait vs `zeno-app` UI) so the UI and privileged engine can be split into two separate processes in a future release.

### Privilege-escalation hygiene
- **Install mode:** Target directory receives an explicit ACL (`SYSTEM` and `Administrators` Full Control, `Users` Read & Execute only). UNC paths, network drives, removable drives, and reparse points/junctions are rejected.
- **Portable mode:** "Start with Windows" is disabled ("Available with Install") so an elevated scheduled task can never point to a user-writable path.

### Driver and DLL loading
1. WinDivert binaries (`WinDivert.dll` and `WinDivert64.sys`) are SHA-256 verified before loading.
2. DLL loading restricts default search directories via `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` and loads by full path via `LoadLibraryExW(..., LOAD_WITH_ALTERED_SEARCH_PATH)` — never searching the current working directory or `PATH`.
3. On exit, crash cleanup, or `--uninstall`, the `WinDivert` driver service is stopped.

### What is logged
- Logs are stored in a bounded in-memory buffer (max 500 entries) and exported only when the user clicks **Export**.
- Logs contain **only** timestamps, test site hostnames, bypass states, and probe results.
- Zeno **never** logs user browsing traffic, URLs, destination IP addresses, or packet payloads.

### Outbound network traffic
1. User's own traffic (desynchronized locally on-device).
2. Periodic TLS ClientHello health checks to the user's configured test sites (default: `steampowered.com`, `reddit.com`, `instagram.com`).
3. **On-demand speed test only:** Runs strictly when the user clicks **Run test** (never in the background or at startup). Uses Windows WinHTTP over HTTPS with OS certificate validation always enabled against `speed.cloudflare.com` (`/__down`, `/__up`). Bounded to 15 seconds / 100 MB, with no cookies or identifiers.

## Reporting a Vulnerability
1. **Do not** open a public issue.
2. Contact the maintainer privately with reproduction details.
3. Allow reasonable time for a fix before public disclosure.
