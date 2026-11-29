# Vendor Binaries & Third-Party Notices

Zeno packages the official signed/release **GoodbyeDPI v0.2.2 (`x86_64`)** binary and its matching **WinDivert (`x64`)** DLL and kernel driver (`WinDivert1.4`) inside `vendor/`:

| File | Source Release | Size (bytes) | Pinned SHA-256 | License |
| --- | --- | ---: | --- | --- |
| `goodbyedpi.exe` | [ValdikSS/GoodbyeDPI `0.2.2`](https://github.com/ValdikSS/GoodbyeDPI/releases/tag/0.2.2) (`x86_64`) | 75,264 | `331AC6C1D22BA5A0A217F3F27D0D823051869CAFC8B8EF7F2002FA2ACCEBC74E` | Apache-2.0 |
| `WinDivert.dll` | Bundled in `goodbyedpi-0.2.2.zip` (`x86_64`) | 23,552 | `A97859785A2DF1D4462E7D48D33CCBD89FEDD40DAC4970F4AFD89E63F59EE1EC` | LGPLv3 |
| `WinDivert64.sys` | Bundled in `goodbyedpi-0.2.2.zip` (`x86_64`) | 50,592 | `53AB28EC00BE6E6F8AEFA9EE76FC2735E94D7F3F9DBC06EB2B7AC8CD3084A6AF` | LGPLv3 |

Archive verification:
- Official archive: `https://github.com/ValdikSS/GoodbyeDPI/releases/download/0.2.2/goodbyedpi-0.2.2.zip`
- Archive size: `635,551` bytes
- Archive SHA-256: `00A2F8B99CD817F8C7FC4C449033015F039D18AF213DE78CB66BF202277C0628`

## Licenses & Source Offers
- **GoodbyeDPI** (Apache License 2.0): see [LICENSE-GoodbyeDPI.txt](LICENSE-GoodbyeDPI.txt) and https://github.com/ValdikSS/GoodbyeDPI
- **WinDivert** (LGPLv3): see [LICENSE-WinDivert.txt](LICENSE-WinDivert.txt) and https://github.com/basil00/WinDivert. Users may replace `WinDivert.dll` / `WinDivert64.sys` with a compatible LGPLv3 build if desired; Zeno checks pinned hashes by default for supply-chain integrity.
- **Additional third-party notices** (`getline`, `uthash`): see [NOTICE.txt](NOTICE.txt), [LICENSE-getline.txt](LICENSE-getline.txt), and [LICENSE-uthash.txt](LICENSE-uthash.txt).

## Build-Time Embedding
Place `goodbyedpi.exe`, `WinDivert.dll`, and `WinDivert64.sys` in `vendor/` before building `zeno-setup` so they are embedded into `Zeno-Setup.exe` and `Zeno-Setup-Offline.exe`. All files are verified against their pinned SHA-256 digests before installation and before every launch.
