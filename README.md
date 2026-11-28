# Zeno

A tiny, fast, self-contained Windows x64 application written in Rust that gets HTTPS sites past networks that block by site name (SNI) in the TLS ClientHello.

> [!NOTE]
> Zeno is **not** a VPN. It doesn't route your traffic through another server or add encryption. Your network still sees which servers you connect to, and Zeno does not bypass IP blocks. Use only where lawful.

---

## How it works

1. Firewalls inspect the plaintext SNI field in the first TLS ClientHello and reset blocked hostnames.
2. Zeno sends a **decoy ClientHello** with a harmless SNI (`www.google.com`) that is discarded before reaching the server (via a **bad TCP checksum** or a **low TTL**), followed by the **real ClientHello in fragments** on the same connection.
3. Default strategy matches GoodbyeDPI `-e 2 --reverse-frag --max-payload --wrong-chksum`.
4. **Health check** every 90s (configurable `30 s` / `90 s` / `5 min`) probes your test sites (`steampowered.com`, `reddit.com`, `instagram.com` by default) and classifies each as **Passed**, **Blocked**, or **Unreachable** (IP block).
5. On **Blocked**, Zeno searches TTL `1–12` and keeps the first that passes, or restores the previous strategy with a warning.
6. **On-demand speed test** uses `speed.cloudflare.com` (`/__down` and `/__up`) over HTTPS only when you press **Run test**.

---

## Setup & Modes

- **Install:** Default `C:\Program Files\Zeno` with restrictive ACL (`SYSTEM`/`Administrators` full control, `Users` read/execute), optional Start menu shortcut, optional Task Scheduler autostart, and `Settings > Apps` uninstall entry (`Zeno.exe --uninstall`).
- **Portable:** Writes only to `Zeno-data/` beside the exe. No registry entries, no Start menu shortcut, no autostart task.

---

## Build & Test

```sh
cargo test --lib --workspace       # unit tests (no admin needed)
cargo test -p zeno-core --test mock_middlebox
cargo build -p zeno-app --features preview   # UI-only build, no admin, no network
cargo build --release --locked     # target/release/zeno.exe
```

### Code Signing & SmartScreen
If the release executable is not signed with an Authenticode certificate, Windows SmartScreen will show an "Unknown publisher" warning on first launch. Always verify the published SHA-256 checksum before running:

```powershell
Get-FileHash zeno.exe -Algorithm SHA256
```

---

## Licenses

- Zeno: [MIT](LICENSE)
- GoodbyeDPI techniques: Apache-2.0 ([vendor/LICENSE-GoodbyeDPI.txt](vendor/LICENSE-GoodbyeDPI.txt))
- WinDivert: LGPLv3 ([vendor/LICENSE-WinDivert.txt](vendor/LICENSE-WinDivert.txt))
- Full third-party attributions: [NOTICE](NOTICE) and [DEPENDENCIES.md](DEPENDENCIES.md)
