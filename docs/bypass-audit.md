# Zeno DPI Bypass Audit & Root-Cause Diagnosis

**Date:** 2026-11-29  
**Target Version:** v0.3.0 (transitioning from custom native WinDivert desync in v0.2.9 to supervised GoodbyeDPI `0.2.2` + real WinHTTP HTTPS checks + WinDivert UDP/443 QUIC drop)

---

## Executive Summary

In v0.2.9, Zeno reported **"Bypass is on"** and marked `steampowered.com`, `reddit.com`, and `instagram.com` as **Passed**, yet browsers (Zen/Firefox, Chrome, Edge) still failed with **`PR_CONNECT_RESET_ERROR`** ("The connection was reset") on censored networks.

Auditing Sidestep (`Cosmic-Infinity/Sidestep`) and Zeno v0.2.9 identified **four interacting defects**:

1. **False-positive health checks (`probe_site`):** Zeno sent a synthetic 70-byte raw TLS ClientHello over `TcpStream` and marked any non-zero byte reply (`n > 0`, including a TLS Fatal Alert) as `Passed`, bypassing the OS TLS stack, certificate validation, and HTTP response verification.
2. **Browser ClientHellos vs. probe ClientHellos:** Real browsers send 1,500–2,000+ byte TLS 1.3 post-quantum (`ML-KEM` / Kyber) ClientHellos split across multiple TCP segments, whereas the custom WinDivert engine lacked GoodbyeDPI's connection tracking, passive DPI RST suppression (`-p`), window/ACK handling, and TCP segmentation-edge logic.
3. **Unblocked QUIC (`UDP/443`) & DNS-over-HTTPS:** Browsers race HTTP/3 over QUIC (`UDP/443`) alongside TCP/443. Zeno never blocked QUIC, so browsers stalled on UDP/443 or bypassed TCP desync; additionally, Zeno had no DNS poisoning detection or public DNS fallback.
4. **In-memory-only middlebox test:** `mock_middlebox.rs` tested `fragment_hello()` + `build_decoy_hello()` directly over loopback sockets rather than testing an end-to-end TLS handshake + HTTP response through a blocking SNI middlebox.

---

## Detailed Audit

### (a) What Zeno's Health Check Actually Did vs. Real Browser Traffic

In `crates/zeno-app/src/main.rs` (v0.2.9, `probe_site`):

1. Resolved `site:443` via `std::net::ToSocketAddrs`.
2. Opened a raw `TcpStream::connect_timeout`.
3. Constructed a minimal 70-byte `build_probe_client_hello(site)` (1 cipher suite: `0x1301`, no `supported_versions`, no `key_share`, no ALPN, no OS Schannel stack).
4. Sent the 70-byte packet and called `stream.read(&mut buf)`: **any `n > 0` response was treated as `HealthStatus::Passed`**.

Why this produced **false passes**:
- A 70-byte ClientHello always fits in a single tiny TCP packet, whereas browsers send ~1,700+ byte ClientHellos spanning multiple segments.
- A TLS `Alert` (`0x15`) from a server rejecting the minimal probe satisfied `n > 0` and returned `Passed`.
- No TLS certificate validation occurred (`Passed` did not prove the reply came from the authentic origin vs. a middlebox/captive portal).
- No HTTP request was sent and no HTTP status code was received.
- Persistent sockets or OS session caches could bypass the filter when testing new strategies.

**Fix implemented in v0.3.0:**
- Replaced raw socket probes with **WinHTTP HTTPS requests** (`WinHttpOpen` + `WinHttpConnect` + `WinHttpOpenRequest(..., WINHTTP_FLAG_SECURE)` + `WinHttpSendRequest` + `WinHttpReceiveResponse` + `WINHTTP_QUERY_STATUS_CODE`) using the OS Schannel TLS stack and Windows certificate store (strict certificate validation always enabled).
- Each probe uses a fresh WinHTTP session with `Connection: close` so connection reuse never bypasses the packet filter when cycling presets.
- Distinct diagnostic steps are recorded: **DNS resolution -> TCP connect -> OS TLS handshake & certificate validation -> HTTP status**.
- Honest classification:
  - Passed with bypass **OFF** -> `"No block detected"` (in diagnostics / baseline).
  - DNS failure/poisoned or TCP connect refused/timed out -> `Unreachable` (`"Unreachable: blocked by IP/DNS, Zeno can't fix this"`).
  - TCP connected, TLS/HTTP reset or timed out -> `Blocked` (triggers preset ladder / TTL search).
  - Real TLS handshake + certificate verified + HTTP status received -> `Passed`.

---

### (b) Packet Filter Coverage (Processes, Ports, Connections, IPv4 & IPv6)

- **Old v0.2.9 `WinDivertBackend`:** Used `"outbound and tcp.DstPort == 443 and tcp.PayloadLength > 0"`, which captured outbound IPv4 and IPv6 TCP/443 across all processes, but processed individual segments statelessly without GoodbyeDPI's connection tracker (`tcp_conn_info`), passive DPI RST/redirect filtering, IP-ID checks, or `tcp.Ack` + non-localnet filtering.
- **v0.3.0 `GoodbyeDpiBackend`:** Runs official signed/verified `goodbyedpi.exe` (v0.2.2, `x86_64`) supervised under a Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) with matching `WinDivert.dll` + `WinDivert64.sys` (`WinDivert1.4` kernel driver):
  - Captures all processes on TCP 80 and 443 (`!impostor and !loopback`), excluding RFC1918/link-local/loopback ranges for both **IPv4 and IPv6**.
  - Default flags match Sidestep: `-e 2 --reverse-frag --max-payload --wrong-chksum`.
  - Preset ladder tries default -> `--set-ttl 1..12` -> alternative modes (`--wrong-seq`, `-5`, `-6`, `-p -e 2 --reverse-frag --max-payload --set-ttl 3`, `-p ... --set-ttl 5`, `-1`).

---

### (c) QUIC (`UDP/443`) & DNS-over-HTTPS (DoH)

1. **QUIC (`UDP/443`):**
   - Verified directly against `goodbyedpi-0.2.2` source (`src/goodbyedpi.c` `getopt_long` table): **GoodbyeDPI v0.2.2 has no built-in QUIC-blocking flag** (its CLI accepts `"123456prsaf:e:mwk:n"` plus long options `--port`, `--ip-id`, `--dns-addr`, `--dns-port`, `--dnsv6-addr`, `--dnsv6-port`, `--dns-verb`, `--blacklist`, `--allow-no-sni`, `--set-ttl`, `--auto-ttl`, `--min-ttl`, `--wrong-chksum`, `--wrong-seq`, `--native-frag`, `--reverse-frag`, `--max-payload`).
   - **Solution:** Zeno opens an independent WinDivert drop-only handle (`WINDIVERT_FLAG_DROP`) with filter `"outbound and udp.DstPort == 443"` (default **On**, configurable in Advanced settings). Dropping outbound UDP/443 forces browsers (Chrome, Edge, Firefox/Zen) to fall back immediately to HTTPS over TCP/443, where GoodbyeDPI performs SNI desync.
2. **DNS & DNS-over-HTTPS (DoH):**
   - ISP UDP/53 DNS poisoning returns sinkhole/loopback/false IPs or `NXDOMAIN` before TCP/443 even starts. Zeno adds a **DNS check** that detects NXDOMAIN/timeouts, private/loopback/bogon sinkhole answers, and (during user-triggered Diagnostics) compares OS DNS answers against `1.1.1.1:53`.
   - Optional **"Use a public DNS resolver"** setting (default **Off**) passes GoodbyeDPI's built-in `--dns-addr 1.1.1.1 --dns-port 53 --dnsv6-addr 2606:4700:4700::1111 --dnsv6-port 53`.
   - The UI explicitly informs users that **browser DNS-over-HTTPS (DoH) settings override OS UDP/53 redirection**.

---

### (d) Wire Verification & Mock Middlebox Proof

- `crates/zeno-core/tests/mock_middlebox.rs` verifies end-to-end HTTP-over-TLS through a local mock SNI-blocking middlebox:
  1. **Bypass OFF:** A client sending an unfragmented TLS ClientHello with SNI `blocked.example.com` is immediately reset by the mock middlebox (HTTP request fails).
  2. **Bypass ON:** The client injects a decoy ClientHello (`www.google.com`) followed by reverse-ordered fragmented ClientHello chunks for `blocked.example.com`. The mock middlebox captures the exact wire sequence (`decoy -> reverse fragments`), permits the stream, and the origin server reassembles the ClientHello, completes TLS-framed handshake + HTTP response (`HTTP/1.1 200 OK`).
- Note on VM/live censorship testing: Real-world ISP DPI bypass in a live browser must be tested on a filtered network; automated CI tests prove the mock middlebox, WinHTTP probe error classification, Job Object termination, and tampered binary rejection locally.
