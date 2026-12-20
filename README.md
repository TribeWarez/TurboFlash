# TurboFlash

[![CI](https://github.com/TribeWarez/TurboFlash/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/TribeWarez/TurboFlash/actions/workflows/ci.yml)
[![Release](https://github.com/TribeWarez/TurboFlash/actions/workflows/release.yml/badge.svg)](https://github.com/TribeWarez/TurboFlash/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

TurboFlash is a Windows desktop toolkit for inspecting and servicing mobile devices across
Samsung, Qualcomm, Apple, MediaTek, Unisoc, Xiaomi and Huawei platforms. It combines a
PySide6 (Qt 6) GUI with a JSON-emitting CLI, explicit risk levels, dry-run support,
confirmation tokens and an audit log.

> **Safety and scope:** only service devices you own or are authorized to repair.
> Destructive operations require explicit confirmation and are written to an audit log.
> TurboFlash does not bypass UMT dongle/online-credit checks, Mi Account/Mi Auth, Qualcomm
> SLA, or other vendor authentication, and it does not redistribute vendor binaries or
> firmware. Several operations are experimental and have only been exercised with mocks
> or dry-runs; see the notes below and the reports in [`reverse-engineering/reports/`](reverse-engineering/reports/).

## Features

### Core platforms

| Platform | What TurboFlash provides |
|---|---|
| **Samsung** | Samsung USB/modem/COM and ADB detection; experimental AT info and console; the recovered 7-command AT sequence to enable ADB; ADB info and reboot; UltimateSams fallback launcher and workflow notes. |
| **Qualcomm** | ADB/Fastboot/EDL detection; ADB and Fastboot info; reboot/mode switching including EDL entry attempts; native Sahara + Firehose EDL info; EDL FRP partition lookup, backup, erase, optional read-back verification and reset; QcFire fallback launcher and workflow notes. |
| **Apple** | Normal-mode device info; one-time libusbK DFU driver preparation; checkm8 SSH-ramdisk boot for iPhone 6 and iPad mini 2; ramdisk SSH commands; owner-authorized `mobileactivation_deactivate`; bootra1n ISO verification and verified raw USB writing; Hacktivator fallback launcher. |

### Additional vendor scaffolds

**MediaTek**, **Unisoc**, **Xiaomi** and **Huawei** are intentionally limited to device
detection (ADB properties and Windows PnP/USB IDs), ADB/Fastboot info, safe reboot/mode
switching, workflow notes and launching a locally installed vendor fallback tool. Native
flashing, unlock and authentication bypass are not implemented for these vendors.

### Desktop app

- 11 pages: Dashboard, Samsung, Qualcomm, Apple, MediaTek, Unisoc, Xiaomi, Huawei, Audit Log,
  Help & Safety and Settings.
- Device scan dashboard, platform operation cards with risk/backend badges, progress and
  cancellation, and per-page activity logs.
- Destructive actions are gated by confirmation dialogs and optional dry-runs.
- Per-user settings overlay in `%LOCALAPPDATA%\TurboFlash\settings.json`; manifest defaults
  stay untouched.
- Audit logs in `%LOCALAPPDATA%\TurboFlash\logs\audit-YYYYMMDD.log`.
- SHA-256 helper verification against [`manifests/tool_hashes.toml`](manifests/tool_hashes.toml)
  with `block`/`warn` modes and an opt-in unverified-helper override (off by default).

## Requirements

- Windows 10/11 (64-bit)
- Python 3.11+ for running from source (CI uses Python 3.12)
- Administrator rights for driver operations, checkm8/DFU handling and physical USB writes
  (the packaged executable embeds a `requireAdministrator` manifest)
- Optional locally installed tools/inputs, configured in Settings or
  [`manifests/sources.toml`](manifests/sources.toml):
  - UMT suites (`UltimateSams`, `QcFire`, `UltimateMTK2`, `UltimateHST`, Unisoc modules)
    for fallback launchers
  - `adb.exe` / `fastboot.exe` for ADB and Fastboot operations
  - A vendor Firehose loader (`prog_firehose_ddr.elf`/`.mbn`) and a WinUSB/libusb driver
    bound to a Qualcomm 9008 EDL device
  - Apple helper files (`irecovery.exe`, `gaster.exe`, `iproxy.exe`, `SetDfuDriver.exe`,
    `idevice_id.exe`, `ideviceinfo.exe`, `imobiledevice.dll`) and ramdisk images under
    `C:\UMT\iphone_ramdisk_module` (or overridden paths)
  - `libusb-1.0.dll` (for example from `G:\Hacktivator\win-x64`)
  - The bootra1n ISO (`bootra1n-x86_64-0.10.1-20200408.iso`, pinned SHA-256
    `846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef`)

No UMT, Hacktivator, Apple firmware, vendor loaders or GPL Python packages are included in
this repository.

## Installation

### Download a release

Tagged releases publish Windows artifacts on the
[Releases](https://github.com/TribeWarez/TurboFlash/releases) page:

- `TurboFlash-Setup-<version>.exe` — Inno Setup installer
- `TurboFlash-<version>-portable.zip` — portable one-folder build
- `SHA256SUMS.txt` — SHA-256 checksums for the release artifacts

Verify the checksums before running a downloaded build. Release artifacts are **unsigned**
unless the repository maintainers configure the optional code-signing secrets described
below.

### Run from source

```powershell
git clone https://github.com/TribeWarez/TurboFlash.git
cd TurboFlash
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,build]"
```

Launch the GUI:

```powershell
.\.venv\Scripts\python.exe -m turboflash
```

Useful entry points:

```powershell
.\.venv\Scripts\python.exe -m turboflash --version
.\.venv\Scripts\python.exe -m turboflash --smoke-test
.\.venv\Scripts\python.exe -m turboflash.cli --help
```

After installation, the `turboflash` console script is also available as a CLI shortcut.

## Usage

### CLI

CLI commands print a JSON object with `ok`, `message` and `data`; progress/log lines go to
stderr. The exit code is `0` on success and `1` on failure (`trust verify` exits `1` when a
required helper is missing or blocked).

```powershell
# Version, device detection and helper verification
python -m turboflash.cli --version
python -m turboflash.cli detect all
python -m turboflash.cli trust verify --json

# Samsung
python -m turboflash.cli samsung read-info --port COM9
python -m turboflash.cli samsung enable-adb --port COM9 --confirm CONFIRM --dry-run
python -m turboflash.cli samsung at --port COM9 --command "AT" --confirm CONFIRM --dry-run
python -m turboflash.cli samsung adb-info
python -m turboflash.cli samsung adb-reboot --target recovery --confirm CONFIRM --dry-run
python -m turboflash.cli samsung guide

# Qualcomm
python -m turboflash.cli qualcomm adb-info
python -m turboflash.cli qualcomm fastboot-info
python -m turboflash.cli qualcomm reboot --transport adb --mode bootloader --confirm CONFIRM --dry-run
python -m turboflash.cli qualcomm edl-info --loader "D:\firmware\prog_firehose_ddr.elf" --dry-run
python -m turboflash.cli qualcomm edl-frp-erase --loader "D:\firmware\prog_firehose_ddr.elf" `
  --partition frp --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli qualcomm guide

# Apple
python -m turboflash.cli apple device-info
python -m turboflash.cli apple iso-verify
python -m turboflash.cli apple usb-disks
python -m turboflash.cli apple prepare-driver --confirm CONFIRM --dry-run
python -m turboflash.cli apple ramdisk-boot --product iPhone7,2 --confirm CONFIRM --dry-run
python -m turboflash.cli apple ssh --command id --confirm CONFIRM --dry-run
python -m turboflash.cli apple deactivate --confirm CONFIRM --dry-run
python -m turboflash.cli apple usb-write --disk 2 `
  --iso "D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso" `
  --confirm "ERASE:2" --dry-run

# Additional vendor scaffolds
python -m turboflash.cli mediatek adb-info
python -m turboflash.cli mediatek guide --json
python -m turboflash.cli unisoc fastboot-info
python -m turboflash.cli xiaomi reboot --transport adb --mode recovery --confirm CONFIRM --dry-run
python -m turboflash.cli huawei guide
```

Run `python -m turboflash.cli <group> --help` for the full option list.

### Safety model

- Risky operations accept `--dry-run`; dry-runs do not open device transports.
- Destructive operations require a confirmation token (`--confirm CONFIRM`) and, where
  applicable, a second action token such as `--erase-token ERASE_FRP` or
  `--confirm "ERASE:<disk>"`.
- External helpers are verified against SHA-256/size pins before use. Missing helpers fail;
  `block` helpers fail on mismatch; `warn` helpers log a warning.
- Experimental and hardware-validation status for each workflow is tracked in
  [`PLAN.md`](PLAN.md) and the reverse-engineering reports.

## Configuration and data

- [`manifests/sources.toml`](manifests/sources.toml) holds default local tool paths and the
  pinned bootra1n ISO metadata.
- [`manifests/tool_hashes.toml`](manifests/tool_hashes.toml) holds SHA-256/size pins for
  external helpers.
- User overrides are stored in `%LOCALAPPDATA%\TurboFlash\settings.json`.
- Audit logs are written to `%LOCALAPPDATA%\TurboFlash\logs\`.
- Nothing in the application phones home or requires a dongle or online account.

## Building Windows executables

Builds must run on Windows; PyInstaller cannot cross-compile a Windows executable from
Linux or macOS. From the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build.ps1
```

`packaging/build.ps1` runs the test suite unless `-SkipTests` is passed, regenerates icons
if missing, builds the PyInstaller one-folder application from
`packaging/TurboFlash.spec`, and produces under `dist/`:

- `dist\TurboFlash\TurboFlash.exe` — windowed one-folder app with icon, version metadata and
  `requireAdministrator` manifest
- `dist\TurboFlash-<version>-portable.zip` — portable archive of the one-folder app
- `dist\TurboFlash-Setup-<version>.exe` — Inno Setup installer when `ISCC.exe` is available
- `dist\SHA256SUMS.txt` — SHA-256 checksums for the produced artifacts

Smoke-test the packaged executable:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
$p = Start-Process dist\TurboFlash\TurboFlash.exe -ArgumentList "--smoke-test" -PassThru -Wait
$p.ExitCode
```

### Optional code signing

Artifacts are unsigned by default. To sign locally, configure one of:

- `TURBOFLASH_SIGN_PFX` and `TURBOFLASH_SIGN_PFX_PASSWORD`
- `TURBOFLASH_SIGN_THUMBPRINT`
- `TURBOFLASH_TIMESTAMP_URL` (default `http://timestamp.digicert.com`)

Pass `-RequireSign` to `packaging\build.ps1` to fail when no certificate is configured.
The release workflow supports repository secrets `TURBOFLASH_SIGN_PFX_BASE64` (base64-encoded
PFX) and `TURBOFLASH_SIGN_PFX_PASSWORD`; when absent, it publishes unsigned artifacts.

## Releases and CI

- **CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on pushes to `main`,
  pull requests and manual dispatch on `windows-latest`: installs the package, runs Ruff,
  Mypy, offscreen pytest with coverage, `compileall`, `pip check`, builds the app/ZIP/installer,
  smoke-tests `TurboFlash.exe --smoke-test` and uploads artifacts.
- **Release** ([`.github/workflows/release.yml`](.github/workflows/release.yml)) runs on
  version tags matching `v*.*.*`. It verifies that the tag matches the package version and
  packaging metadata, runs the same checks, builds the Windows artifacts, smoke-tests the
  executable, uploads workflow artifacts and publishes a GitHub Release with the installer,
  portable ZIP and `SHA256SUMS.txt`. Tags containing `-` (for example `v0.3.0-rc.1`) are
  published as pre-releases.

To cut a release, update the version in `src/turboflash/__init__.py`, `pyproject.toml`,
`packaging/installer.iss`, `packaging/version_info.txt` and `packaging/TurboFlash.manifest`,
commit the change, then push an annotated tag:

```powershell
git tag -a v0.2.1 -m "TurboFlash 0.2.1"
git push origin v0.2.1
```

## Development

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
.\.venv\Scripts\python.exe -m compileall -q src
.\.venv\Scripts\python.exe -m pip check
```

The test suite covers parsers, process execution, ISO/USB writer behavior with a fake
device, helper pinning, settings persistence, the recovered Samsung AT sequence, Qualcomm
EDL/Firehose and Fastboot protocol mocks, vendor scaffold detection/guides, CLI smoke tests
and offscreen Qt UI tests.

### Repository layout

```text
src/turboflash/         Application package (CLI, Qt UI, plugins, devices, USB writer)
tests/                  Pytest suite (protocol mocks + offscreen Qt)
packaging/              PyInstaller spec, manifest, version info, Inno Setup script, build/sign scripts
manifests/              Local tool path defaults and SHA-256 helper pins
assets/                 Application icons
scripts/                Icon generation and artifact cleanup helpers
reverse-engineering/    Evidence reports, inventory and analysis scripts (no vendor binaries)
.github/workflows/      CI and tagged release workflows
PLAN.md                 Implementation and hardware-verification tracking
THIRD_PARTY_NOTICES.md  Third-party dependency and licensing notes
```

## Contributing

Issues and pull requests are welcome. Please:

- Keep destructive operations behind confirmation tokens and dry-run support.
- Add or update tests for protocol, parser, trust or UI changes.
- Run the Ruff, Mypy and pytest checks above before opening a pull request.
- Do not commit vendor binaries, firmware/ramdisk images, signing certificates, extracted
  reverse-engineering artifacts or device-specific personal data.
- Respect the scope and safety boundaries in this README and `THIRD_PARTY_NOTICES.md`.

For security-sensitive reports, avoid posting device identifiers, activation records or
other personal data in a public issue.

## License and third-party notices

TurboFlash is released under the [MIT License](LICENSE). See
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for runtime/build dependencies and
third-party licensing notes. User-supplied local tools and vendor software remain under
their own licenses and are not part of this repository.
