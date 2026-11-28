# Zeno

A tiny, fast, fully self-contained Windows application that gets HTTPS sites (Steam, GOG, Epic, etc.) past networks that block by site name (SNI) in the TLS ClientHello.

![Zeno](docs/images/placeholder.png)

The app is ~1–3 MB and written in Rust. It can run installed or portable and supports autostart. Vendor binaries are embedded, so the application is fully self-contained. Everything happens **on your device** — no account, no servers, no telemetry.

---

## How it works

The firewall reads the site name (SNI) in the first packet of every HTTPS connection and resets the ones on its blocklist.

Zeno sends a **decoy hello** with a harmless name first, then the **real hello in parts**, all on the same connection. The firewall judges the connection by the decoy. The server discards the decoy and joins the real parts.

The decoy is made to be discarded — a **bad checksum**, or a **TTL** short enough that it expires after the firewall but before the server. The right TTL depends on where the firewall sits on your network, so Zeno measures it.

Every 90 seconds (configurable), Zeno sends a real hello for each of the test sites through the bypass:

- reply → **Passed**
- reset or silence → **Blocked**
- no connection at all → **Unreachable** (IP block; TTL search can't fix it)

On a block, TTL search tries values 1–12 and keeps the first that passes. If none do, it restores previous settings along with a warning.

Default strategy: `-e 2 --reverse-frag --max-payload --wrong-chksum` (equivalent to GoodbyeDPI defaults).

---

## Use it

Download from the [latest release](https://github.com/user/zeno/releases/latest).

**First run** asks where to put things:

- **Install** — copies the app to a folder you pick, with an optional Start menu shortcut and an uninstall entry in _Settings > Apps_.
- **Portable** — writes only to `Zeno-data` next to the exe.

---

## Build it

[Rust toolchain](https://rust-lang.github.io/rustup/installation/windows-msvc.html) for `x86_64-pc-windows-msvc`:

```sh
cargo build --release            # target/release/zeno.exe
```

The release build produces `target/release/zeno.exe`. That single binary is the whole app.

For testing:

```sh
cargo test --lib                 # no admin needed
cargo build --features preview   # UI-only build, no admin, never touches the network
```

---

## Limitations

- **Name filtering only.** If a server's IP address is blocked, Zeno has no effect.
- **Can break.** A firewall update can stop a working setup; the periodic check and TTL search are there to recover from that.
- Currently **Windows x64 only.**

---

> [!NOTE]
> Zeno is **not** a VPN. It doesn't route your traffic through another server or add additional encryption. Your network still sees which servers you connect to. Zeno only keeps the firewall from acting on the site name — it does not bypass IP blocks. Use only where lawful.

---

## External Resources

- [GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI) (ValdikSS): Apache-2.0, see `vendor/LICENSE-GoodbyeDPI.txt`
- [WinDivert](https://github.com/basil00/WinDivert) (basil00): LGPLv3, see `vendor/LICENSE-WinDivert.txt`
- [Slint](https://slint.dev/) UI toolkit

---

## License

Zeno is released under the [MIT License](LICENSE).
