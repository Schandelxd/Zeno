# Vendor Binaries & Third-Party Notices

Zeno embeds the official **GoodbyeDPI v0.2.3rc3 (`x86_64`)** binary and its matching **WinDivert 2.2 (`x64`)** DLL and kernel driver (`WinDivert64.sys`) inside `vendor/`:

| File | Source Release | Size (bytes) | Pinned SHA-256 | License |
| --- | --- | ---: | --- | --- |
| `goodbyedpi.exe` | [ValdikSS/GoodbyeDPI `0.2.3rc3`](https://github.com/ValdikSS/GoodbyeDPI/releases/tag/0.2.3rc3) (`x86_64`) | 101,888 | `8D412B094BB9C137FF25BA9A794D1122ECC84BB776DEBFF6C249723A13CC31CD` | Apache-2.0 |
| `WinDivert.dll` | Bundled in `goodbyedpi-0.2.3rc3-2.zip` (`x86_64`) | 47,104 | `6110BFA44667405179C3E15E12AF1B62037E447ED59B054B19042032995E6C7E` | LGPLv3 |
| `WinDivert64.sys` | Bundled in `goodbyedpi-0.2.3rc3-2.zip` (`x86_64`) | 92,120 | `E69B5BA3F0CD6CFB2983E442636E7F0B342B61B15264B0328317D4559C82CF50` | LGPLv3 |

Archive verification:
- Official archive: `https://github.com/ValdikSS/GoodbyeDPI/releases/download/0.2.3rc3/goodbyedpi-0.2.3rc3-2.zip`
- Archive size: `1,084,060` bytes
- Archive SHA-256: `37F96B32D050DADCC930A639EBA68E1CCD57ED5C04A5F77DFCA908F01905A4C5`

## Licenses & Source Offers
- **GoodbyeDPI** (Apache License 2.0): see [LICENSE-GoodbyeDPI.txt](LICENSE-GoodbyeDPI.txt) and https://github.com/ValdikSS/GoodbyeDPI
- **WinDivert** (LGPLv3): see [LICENSE-WinDivert.txt](LICENSE-WinDivert.txt) and https://github.com/basil00/WinDivert. Users may replace `WinDivert.dll` / `WinDivert64.sys` with a compatible LGPLv3 build if desired; Zeno verifies pinned hashes by default for supply-chain integrity.
- **Additional third-party notices** (`getline`, `uthash`): see [NOTICE.txt](NOTICE.txt), [LICENSE-getline.txt](LICENSE-getline.txt), and [LICENSE-uthash.txt](LICENSE-uthash.txt).

## Build-Time Embedding
Place `goodbyedpi.exe`, `WinDivert.dll`, and `WinDivert64.sys` in `vendor/` before building so they are embedded directly into both `Zeno.exe` and `Zeno-Setup.exe` with SHA-256 verification.
