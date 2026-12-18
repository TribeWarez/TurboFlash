# Third-Party Notices

TurboFlash is original Python source code released under the MIT License (see `LICENSE`).
It does not bundle or redistribute UMT/Ultimate Multi Tool binaries, Hacktivator binaries, Apple
firmware/ramdisk images, vendor Firehose loaders, or the GPL packages embedded in Hacktivator.

## Runtime dependencies (installed separately via pip)

| Package | Purpose | License |
|---|---|---|
| PySide6 / Qt 6 | Desktop UI (Qt Widgets, QtSvg) | LGPL-3.0 (Qt Company); PySide6 LGPL-3.0 |
| pyserial | Samsung modem COM access | BSD-3-Clause |
| paramiko | Apple ramdisk SSH | LGPL-2.1 |
| pyusb | Qualcomm EDL USB access (uses system libusb) | BSD-3-Clause |
| libusb-1.0.dll | USB backend loaded at runtime (not bundled) | LGPL-2.1 |

PySide6/Qt are dynamically linked in the PyInstaller one-folder build; the Qt DLLs remain
replaceable in the application directory. When redistributing binaries built with PySide6, include
the applicable Qt/PySide6 license texts and allow relinking/replacement of the LGPL libraries as
required by their licenses.

## Development / build dependencies (not shipped in runtime app)

| Tool | Purpose | License |
|---|---|---|
| pytest, pytest-qt, pytest-cov | Tests | MIT / MIT / MIT |
| ruff | Linting/formatting | MIT |
| mypy | Static typing | MIT |
| PyInstaller | Packaging | GPL-2.0 with bootloader exception |
| Pillow | Icon generation | MIT-CMU |
| Inno Setup | Windows installer (if used) | Inno Setup License (freeware) |

## User-supplied local tools and formats

TurboFlash interoperates with tools already installed by the user (for example `adb.exe`,
`fastboot.exe`, `irecovery.exe`, `gaster.exe`, `iproxy.exe`, `SetDfuDriver.exe`, `ideviceinfo.exe`,
`imobiledevice.dll`, `libusb-1.0.dll`) and local reference binaries from UMT suites and Hacktivator
during reverse engineering. Those files remain under their own licenses and are not part of this
repository. Their SHA-256 hashes are recorded in `manifests/tool_hashes.toml` for integrity checks
only.

Reverse-engineering evidence files under `reverse-engineering/extracts/` are generated analysis
artifacts and are excluded from source distributions by `.gitignore`; only reports and scripts are
tracked.
