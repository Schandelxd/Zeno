# WinDivert Vendor Binaries

Zeno uses the official signed **WinDivert 2.2.2 (`x64`)** binaries (`WinDivert.dll` and `WinDivert64.sys`) from:
- Official release: https://github.com/basil00/WinDivert/releases/tag/v2.2.2 (`WinDivert-2.2.2-A.zip`)
- Documentation: https://reqrypt.org/windivert-doc.html

## License & Source Offer (LGPLv3)
WinDivert is licensed under the GNU Lesser General Public License, Version 3 (see [LICENSE-WinDivert.txt](LICENSE-WinDivert.txt)).
Users may replace the WinDivert binaries with their own compatible build, and the complete WinDivert source code is available at https://github.com/basil00/WinDivert.

## Build-Time Embedding
Place `WinDivert.dll` and `WinDivert64.sys` in this `vendor/` directory before building `zeno-setup` so they are embedded directly into `Zeno-Setup.exe` and `Zeno-Setup-Offline.exe` with SHA-256 verification.
