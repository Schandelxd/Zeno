# Dependencies

Every dependency is listed here with its purpose and license. No telemetry or analytics crates are used.

## Runtime Dependencies

| Crate | Version | License | Purpose |
|-------|---------|---------|---------|
| `serde` | 1.x | MIT/Apache-2.0 | Serialization for config and state |
| `toml` | 0.8.x | MIT/Apache-2.0 | TOML config file parsing |
| `tracing` | 0.1.x | MIT | Structured logging |
| `tracing-subscriber` | 0.3.x | MIT | Log output formatting |
| `thiserror` | 2.x | MIT/Apache-2.0 | Ergonomic error types |
| `tokio` | 1.x | MIT | Async runtime for health checks and timers |
| `sha2` | 0.10.x | MIT/Apache-2.0 | SHA-256 hash verification for vendor binaries |
| `hex` | 0.4.x | MIT/Apache-2.0 | Hex encoding for hash display |
| `slint` | 1.x | Royalty-free/GPL | UI framework |
| `serde_json` | 1.x | MIT/Apache-2.0 | JSON serialization (UI state) |
| `windows-sys` | 0.59.x | MIT/Apache-2.0 | Windows API bindings (WinDivert loading, services) |

## Build Dependencies

| Crate | Version | License | Purpose |
|-------|---------|---------|---------|
| `slint-build` | 1.x | Royalty-free/GPL | Slint UI compilation |
| `winresource` | 0.1.x | MIT | Embed Windows manifest and icon |

## Dev Dependencies

| Crate | Version | License | Purpose |
|-------|---------|---------|---------|
| `proptest` | 1.x | MIT/Apache-2.0 | Property-based testing for fragmenter |

## Vendor Binaries

| Binary | License | Purpose |
|--------|---------|---------|
| WinDivert.dll | LGPLv3 | Packet capture/injection library |
| WinDivert64.sys | LGPLv3 | Windows kernel driver for packet interception |

## Policy

- No crate that phones home, collects analytics, or requires network access at build time (beyond downloading itself)
- All crates are from crates.io with verified checksums via Cargo.lock
- `cargo audit` and `cargo deny` are run in CI
