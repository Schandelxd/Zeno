# Security Policy

## Threat Model

### What Zeno does
Zeno intercepts outbound TCP packets to port 443 on the local machine using the WinDivert driver. When it detects a TLS ClientHello, it applies a desync strategy (decoy hello + fragmentation) to prevent SNI-based filtering.

### What Zeno can see
- **All outbound TCP/443 traffic** while the bypass is active. Zeno inspects the first bytes of each connection to detect TLS ClientHellos. It does NOT inspect, log, or store the payload content beyond identifying the SNI field.
- **TLS SNI field** (the hostname being connected to). This is already visible to the network.

### What Zeno cannot see
- Encrypted traffic content (Zeno operates before the TLS handshake completes)
- Traffic on ports other than 443
- Inbound traffic (the WinDivert filter is outbound-only)

### What Zeno does NOT do
- **Not a VPN**: Does not route traffic through external servers
- **No encryption**: Does not add any encryption layer
- **No IP hiding**: Destination IPs are still visible to the network
- **No IP block bypass**: Only bypasses SNI-based filtering
- **No telemetry**: No data is sent anywhere
- **No accounts**: No authentication or registration
- **No update checks**: No automatic update pings

### Driver loading
1. The WinDivert driver (`WinDivert64.sys`) and DLL (`WinDivert.dll`) are embedded in the binary
2. At runtime, they are extracted to a temporary directory
3. **SHA-256 hashes are verified** against pinned values before loading
4. The driver is loaded via the Windows Service Control Manager (requires admin)
5. On exit (normal, crash via panic handler, sleep/resume, adapter change), the driver service is stopped and handles are closed

### Admin privilege
- Admin is required **only** for loading the WinDivert driver
- The exe manifest requests `requireAdministrator`
- If elevation is declined, the app shows a clear message explaining why admin is needed
- Config files are human-readable TOML with no secrets

### Data storage
- **Portable mode**: All data in `Zeno-data/` beside the exe
- **Installed mode**: Data in the user-chosen installation directory
- Config is a single TOML file, human-readable, no secrets
- Logs are plain text, stored locally, never transmitted

## Reporting a Vulnerability

If you discover a security vulnerability, please report it responsibly:

1. **Do not** open a public issue
2. Email the maintainer with details
3. Allow reasonable time for a fix before disclosure

## Build Verification

Release artifacts include SHA-256 checksums. Verify with:

```powershell
Get-FileHash zeno.exe -Algorithm SHA256
```
