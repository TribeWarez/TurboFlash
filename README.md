# TurboFlash

[![CI](https://github.com/TribeWarez/TurboFlash/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/TribeWarez/TurboFlash/actions/workflows/ci.yml)
[![Release](https://github.com/TribeWarez/TurboFlash/actions/workflows/release.yml/badge.svg)](https://github.com/TribeWarez/TurboFlash/actions/workflows/release.yml)
[![Website](https://img.shields.io/badge/website-turboflash.tribewarez.com-a855f7.svg)](https://turboflash.tribewarez.com)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**TurboFlash** is an open-source Windows desktop and CLI toolkit for inspecting and servicing mobile
devices across **Samsung**, **Qualcomm**, **Apple**, **MediaTek**, **Unisoc**, **Xiaomi** and
**Huawei** platforms. It combines a PySide6 (Qt 6) GUI with a JSON-emitting CLI, a native USB
protocol stack, explicit risk levels, dry-run previews, confirmation tokens and a local audit log.

**Website:** [turboflash.tribewarez.com](https://turboflash.tribewarez.com) ·
**Releases:** [github.com/TribeWarez/TurboFlash/releases](https://github.com/TribeWarez/TurboFlash/releases) ·
**Version:** 0.3.0 (MIT, public release December 25, 2026)

![TurboFlash dashboard](docs/screenshots/dashboard.png)

> **Safety and scope:** only service devices you own or are authorized to repair.
> Destructive operations require explicit confirmation and are written to an audit log.
> TurboFlash does not bypass UMT dongle/credit checks, QcFire anti-tool checks, Mi Account/Mi Auth,
> Qualcomm SLA/VIP loaders, vendor unlock codes, fused Huawei `.uhl` validation or other vendor
> authentication, and it does not redistribute vendor binaries, firmware, loaders or ramdisk images.
> Several operations are experimental or hardware-pending and have only been exercised with mocks,
> dry-runs, or a limited set of owner-authorized devices; see the notes below and
> [`PLAN.md`](PLAN.md) plus the reports in [`reverse-engineering/reports/`](reverse-engineering/reports/).

## Screenshots

The screenshots below are generated from the real offscreen Qt application with demo paths and
sample audit entries by [`scripts/capture_screenshots.py`](scripts/capture_screenshots.py). See
[`docs/screenshots/`](docs/screenshots/) for the full set.

| Dashboard | Apple platform page |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Apple](docs/screenshots/apple.png) |

| Guided Apple jailbreak flow | Qualcomm platform page |
|---|---|
| ![Apple guided flow](docs/screenshots/apple-guided-flow.png) | ![Qualcomm](docs/screenshots/qualcomm.png) |

| Settings | Help & Safety |
|---|---|
| ![Settings](docs/screenshots/settings.png) | ![Help & Safety](docs/screenshots/help-safety.png) |

More screenshots: [Samsung](docs/screenshots/samsung.png),
[MediaTek](docs/screenshots/mediatek.png) and
[Audit Log](docs/screenshots/audit-log.png).

## Features

### Platform coverage

| Platform | Status | What TurboFlash provides |
|---|---|---|
| **Samsung** | Core (AT/FRP paths experimental) | Samsung USB/modem/COM and native ADB detection; experimental AT info and console; the recovered 7-command AT sequence to enable ADB; experimental AT-based FRP sequence with optional user-supplied APK/DEX staging; ADB info and reboot; workflow notes. |
| **Qualcomm** | Core (EDL hardware validation pending) | Native USB ADB/Fastboot detection and info; reboot/mode switching with EDL entry candidates; Sahara + Firehose `edl_info`; offline `edl_plan` package discovery/validation; read-only partition backup; raw/sparse partition and firmware-package flashing; multi-LUN FRP erase with read-back verification; Fastboot FRP/flash/unlock; unified `frp_reset` router with explicit `auto_edl` opt-in; workflow notes. |
| **Apple** | Core (several flows hardware-pending) | Native usbmux/lockdown/AFC/diagnostics/installation_proxy/mobileactivation stack; DFU/recovery USB transport; native checkm8; tr4mpass-derived `unlock_status` / `unlock_flow` (Path A for A5–A11 and Path B for A12+), `online_activate` and `probe_albert`; offline Mode B activation, local A4 sliver, local IC-Info/`icloud_fix` backend; activation status, read-only record verification and MobileGestalt patching; Dopamine / Carbon / EverPwnage jailbreak orchestration and guided flow; PlumeSign sideloading; A4/A5/A6 DFU helpers; SSH ramdisk boot/commands; `mobileactivation_deactivate`; bootra1n ISO verification and verified raw USB writing; one-time libusbK DFU driver preparation. |
| **MediaTek** | Experimental (hardware validation pending) | ADB/Fastboot info and guides; native clean-room BROM/PreLoader handshake and security-flag reporting; user-supplied Download Agent upload, XFLASH sync, eMMC/UFS storage and GPT detection; partition backup and write with optional read-back verification; FRP zero-write erase; offline SP Flash Tool scatter parser. Auth/SLA/DAA-protected targets and NAND/NOR/PMT paths are refused. |
| **Unisoc** | Scaffold | ADB/Fastboot info, reboot/mode switching and guides; read-only download-mode USB/COM transport descriptors; explicit not-implemented FDL1/FDL2 placeholders that keep write gates and send no guessed commands. |
| **Xiaomi** | Guides / Info only | Xiaomi/Redmi/POCO ADB and Fastboot info, safe reboot/mode switching and MIUI workflow guidance. No Mi Account/Mi Auth bypass and no vendor unlock-code generation. |
| **Huawei** | Guides / Info + experimental VCOM FRP | Huawei/Honor ADB/Fastboot info, safe reboot/mode switching and EMUI/MagicOS/HarmonyOS guides; experimental `frp_erase_vcom` uploads user-supplied xloader/fastboot images over the clean-room HiSilicon VCOM protocol, waits for Fastboot and runs `fastboot erase frp`. No `.uhl` support or unlock-code bypass. |

### Desktop app

- **11 pages** grouped in the sidebar: Dashboard, Samsung, Qualcomm, Apple, MediaTek, Unisoc, Xiaomi,
  Huawei, Audit Log, Help & Safety and Settings.
- **Dashboard** with scan-all, connected-device, privilege, source-health and last-activity KPI cards,
  per-platform capability cards, clickable variant counts and an environment diagnostics table.
- **Platform pages** with sticky device/progress header, capability chips, searchable and risk-sortable
  operation cards grouped into Info / Recovery / Flashing / Destructive sections, inline result toasts
  and per-page activity logs with Copy / Save / Clear.
- **Guided Apple jailbreak flow** (`Open guided flow…`) with live device/activation summary,
  workflow checklist, pinned tool inventory, scroll-safe actions, confirmation gates and polling.
- **Interactive dialogs** for Qualcomm package selection (`PackageSelectDialog`), read-only flash plan
  previews (`PlanPreviewDialog`), input forms, USB disk selection and redacted unlock-code handling.
- **Frameless custom title bar** with drag, maximize/restore and edge/corner resize grips; Matrix Mode
  (default orange/purple), Dark and Light themes with live preview and themed controls.
- **Global search** across device types, flash types, processors and phone variants, with completions
  and clickable model pickers.
- **Dockable Audit Log panel** (Ctrl+L) with level filters, search, highlighting and copy/open actions.
- **Per-user settings overlay** in `%LOCALAPPDATA%\TurboFlash\settings.json`; manifest defaults stay
  untouched. Includes optional paths, safety defaults, platform defaults and reset/reload actions.
- **Audit logs** in `%LOCALAPPDATA%\TurboFlash\logs\audit-YYYYMMDD.log`.
- **SHA-256 helper verification** via `manifests/tool_hashes.toml` (optional entries; block/warn modes
  and an opt-in unverified-helper override that is off by default). Runtime-fetched jailbreak/sideload
  artifacts are verified against pinned SHA-256/size metadata in code.

### CLI

- JSON result objects (`ok`, `message`, `data`) with progress/log lines on stderr.
- Exit code `0` on success and `1` on failure (`trust verify` exits `1` when a required helper is
  missing or blocked).
- Mirrors the desktop plugin registry, so every implemented operation is available for scripting.
- `turboflash` console script and `python -m turboflash.cli` entry point.

### Native stack and reproducibility

- **Native USB ADB** over PyUSB with Android-compatible RSA authentication (`~/.android/adbkey`),
  no external `adb.exe` or adb server.
- **Native Fastboot** over PyUSB (`getvar`, `oem`, `flashing`, `erase`, `flash`, slots, EDL candidates,
  `max-download-size` guard), no external `fastboot.exe`.
- **Native Qualcomm EDL** Sahara + Firehose client, GPT parser and package planner.
- **Native MediaTek BROM/PreLoader/DA** clean-room implementation over USB or VCOM serial.
- **Native Apple stack**: usbmux/lockdown/TLS/AFC/diagnostics/installation_proxy/mobileactivation,
  DFU/recovery USB, usbmux SSH tunneling, checkm8 and the Path A/Path B unlock flow.
- Optional external helper binaries are no longer needed for Samsung, Qualcomm, Apple, MediaTek or
  Unisoc core paths; no UMT, QcFire, UltimateMTK, Hacktivator or BobikA5 launchers are invoked.
- Runtime-fetched tools are downloaded only on explicit request into `%LOCALAPPDATA%\TurboFlash\apple_tools`
  (or the Settings override) and verified before use: PlumeSign v2.7.3, primepwn, CydiaWebviewModifier
  deb, EverPwnage and Dopamine v3.0.13 IPA. Nothing is bundled in this repository.

## Requirements

- **Windows 10/11 (64-bit)**. Windows is required for the packaged executable and for WinUSB/raw disk
  operations; PyInstaller cannot cross-compile the Windows executable from Linux or macOS.
- **Python 3.11+** for running from source (CI uses Python 3.12).
- **Administrator rights** for driver operations, libusbK DFU driver preparation, checkm8/DFU handling,
  raw USB image writes and some EDL/MediaTek operations. The packaged executable embeds a
  `requireAdministrator` manifest.
- **Optional locally supplied files/inputs** (configured in Settings or the operation dialogs):
  - Qualcomm Firehose loader (`prog_firehose_ddr.elf`/`.mbn`) and a WinUSB/libusb driver bound to a
    Qualcomm 9008 EDL device
  - Qualcomm rawprogram/patch XML firmware package and image files
  - MediaTek user-supplied Download Agent (DA) + load address and a BROM/PreLoader/DA driver
  - Huawei user-supplied VCOM xloader/fastboot images and signed hashes if desired
  - Apple ramdisk images (`<ProductType>/*.img4`) for the SSH ramdisk flow and, for `unlock_flow`
    Path A, user-supplied iBSS/iBEC/DeviceTree/TrustCache/ramdisk images and a patched
    `mobileactivationd`
  - The bootra1n ISO (`bootra1n-x86_64-0.10.1-20200408.iso`, pinned SHA-256
    `846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef`) for ISO verification and USB
    writing
  - An Apple ID/PlumeSign account if you choose PlumeSign IPA signing
  - For source runs, a local `libusb-1.0.dll` (for example from a WinUSB/libusb installation or a
    configured libusb DLL folder). Frozen one-folder builds include the copy collected by PyInstaller's
    PyUSB hook from the build environment.

No UMT, Hacktivator, Apple firmware/ramdisk images, vendor Firehose/DA loaders, firmware packages or
GPL Python packages are included in this repository.

## Installation

### Download a release

Tagged releases publish Windows artifacts on the
[Releases](https://github.com/TribeWarez/TurboFlash/releases) page:

- `TurboFlash-Setup-<version>.exe` — Inno Setup installer
- `TurboFlash-<version>-portable.zip` — portable one-folder build
- `SHA256SUMS.txt` — SHA-256 checksums for the release artifacts

Verify the checksums before running a downloaded build. Release artifacts are **unsigned** unless the
repository maintainers configure the optional code-signing secrets described below.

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

### GUI quick start

1. Open **Settings** to choose the theme, optional local paths and safety defaults, then save.
2. Go to **Dashboard** and click **Scan all devices** (or open a platform page and click
   **Scan devices**).
3. Read device info first. Operations are grouped by section and show risk, backend and experimental
   badges; risky operations offer **Preview only (dry run)**.
4. Use **Open guided flow…** on the Apple page for the owner-authorized activation → tools →
   jailbreak/untether → OpenSSH → tweak checklist.
5. Review the per-page activity log or the dockable **Audit Log** panel before closing.

Keyboard shortcuts: `F5` refresh current page, `F1` Help & Safety, `Ctrl+,` Settings, `Ctrl+L`
toggle the audit log dock.

### CLI

CLI commands print a JSON object with `ok`, `message` and `data`; progress/log lines go to stderr.
Run `python -m turboflash.cli <group> --help` for the full option list. Representative examples:

```powershell
# Version, device detection and helper verification
python -m turboflash.cli --version
python -m turboflash.cli detect all
python -m turboflash.cli trust verify --json

# Samsung
python -m turboflash.cli samsung read-info --port COM9
python -m turboflash.cli samsung enable-adb --port COM9 --confirm CONFIRM --dry-run
python -m turboflash.cli samsung frp-unlock-at --port COM9 --confirm CONFIRM --frp-token FRP_AT --dry-run
python -m turboflash.cli samsung at --port COM9 --command "AT" --confirm CONFIRM --dry-run
python -m turboflash.cli samsung adb-info
python -m turboflash.cli samsung adb-reboot --target recovery --confirm CONFIRM --dry-run
python -m turboflash.cli samsung guide

# Qualcomm
python -m turboflash.cli qualcomm adb-info
python -m turboflash.cli qualcomm fastboot-info
python -m turboflash.cli qualcomm reboot --transport adb --mode bootloader --confirm CONFIRM --dry-run
python -m turboflash.cli qualcomm edl-info --loader "D:\firmware\prog_firehose_ddr.elf" --dry-run
python -m turboflash.cli qualcomm edl-plan --package "D:\firmware\package"
python -m turboflash.cli qualcomm edl-backup-partition --loader "D:\firmware\prog_firehose_ddr.elf" --partition frp --dry-run
python -m turboflash.cli qualcomm edl-frp-erase --loader "D:\firmware\prog_firehose_ddr.elf" `
  --partition frp --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli qualcomm edl-flash-partition --loader "D:\firmware\prog_firehose_ddr.elf" `
  --partition boot --image "D:\firmware\boot.img" --confirm CONFIRM --flash-token FLASH_BOOT --dry-run
python -m turboflash.cli qualcomm edl-flash-package --package "D:\firmware\package" `
  --confirm CONFIRM --flash-token FLASH_PACKAGE --dry-run
python -m turboflash.cli qualcomm fastboot-frp-erase --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli qualcomm frp-reset --transport auto --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli qualcomm fastboot-unlock --confirm CONFIRM --unlock-token UNLOCK --dry-run
python -m turboflash.cli qualcomm guide

# Apple: info, activation and record tools
python -m turboflash.cli apple device-info
python -m turboflash.cli apple activation-status
python -m turboflash.cli apple activation-bypass --confirm CONFIRM --dry-run
python -m turboflash.cli apple icloud-fix --confirm CONFIRM --dry-run
python -m turboflash.cli apple record-verify --record activation_record.plist --root-cert root.pem
python -m turboflash.cli apple patch-gestalt --input MobileGestalt.plist --output MobileGestalt.patched.plist
python -m turboflash.cli apple prepare-driver --confirm CONFIRM --dry-run
python -m turboflash.cli apple ramdisk-boot --product iPhone7,2 --confirm CONFIRM --dry-run
python -m turboflash.cli apple ssh --command id --confirm CONFIRM --dry-run
python -m turboflash.cli apple deactivate --confirm CONFIRM --dry-run

# Apple: unlock flow (tr4mpass Path A checkm8 / Path B identity + session)
python -m turboflash.cli apple unlock-status --path auto
python -m turboflash.cli apple unlock-flow --path auto --confirm CONFIRM --dry-run
python -m turboflash.cli apple unlock-flow --path a --ibss iBSS.img4 --ibec iBEC.img4 `
  --devicetree DeviceTree.img4 --ramdisk ramdisk.img4 --patched-mad mobileactivationd `
  --confirm CONFIRM
python -m turboflash.cli apple unlock-flow --path b --session-mode offline --confirm CONFIRM
python -m turboflash.cli apple online-activate --confirm CONFIRM --dry-run
python -m turboflash.cli apple probe-albert --dry-run

# Apple: jailbreak, sideload and DFU helpers
python -m turboflash.cli apple fetch-tools --components all --dry-run
python -m turboflash.cli apple sideload-ipa --ipa app.ipa --confirm CONFIRM --dry-run
python -m turboflash.cli apple jailbreak-status
python -m turboflash.cli apple jailbreak-prepare --method auto --confirm CONFIRM --dry-run
python -m turboflash.cli apple dfu-status
python -m turboflash.cli apple dfu-pwn --confirm CONFIRM --dry-run
python -m turboflash.cli apple dfu-send-image --image iBSS.img4 --confirm CONFIRM --dry-run
python -m turboflash.cli apple deb-install --preset cydia-webview --confirm CONFIRM --dry-run

# Apple: bootra1n ISO verification and USB writer
python -m turboflash.cli apple iso-verify
python -m turboflash.cli apple usb-disks
python -m turboflash.cli apple usb-write --disk 2 `
  --iso "D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso" `
  --confirm "ERASE:2" --dry-run

# MediaTek
python -m turboflash.cli mediatek adb-info
python -m turboflash.cli mediatek scatter-info --scatter "D:\firmware\MT6765_Android_scatter.txt"
python -m turboflash.cli mediatek brom-info --dry-run
python -m turboflash.cli mediatek da-info --da "D:\firmware\da.bin" --da-addr 0x40000000 --dry-run
python -m turboflash.cli mediatek backup-partition --partition boot --dry-run
python -m turboflash.cli mediatek write-partition --partition boot --image boot.img --confirm CONFIRM --write-token WRITE_BOOT --dry-run
python -m turboflash.cli mediatek frp-erase --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli mediatek guide

# Huawei / Unisoc / Xiaomi scaffolds
python -m turboflash.cli huawei fastboot-info
python -m turboflash.cli huawei frp-erase-vcom --port COM25 --loader xloader.img --loader-addr 0x100000 --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli huawei guide
python -m turboflash.cli unisoc transport-info --dry-run
python -m turboflash.cli unisoc fdl-info --dry-run
python -m turboflash.cli unisoc guide --json
python -m turboflash.cli xiaomi reboot --transport adb --mode recovery --confirm CONFIRM --dry-run
python -m turboflash.cli xiaomi guide
```

### Safety model

- Risky operations accept `--dry-run`; dry-runs do not open device transports.
- Destructive operations require a confirmation token (`--confirm CONFIRM`) and, where applicable, a
  second action token such as `--erase-token ERASE_FRP`, `--flash-token FLASH_<PARTITION>`,
  `--flash-token FLASH_PACKAGE`, `--write-token WRITE_<PARTITION>`, `--unlock-token UNLOCK`,
  `--frp-token FRP_AT` or `--confirm "ERASE:<disk>"`.
- Fastboot/ADB → EDL fallback in FRP operations only runs when `auto_edl` is explicitly opted in.
- Wipe/erase/format package variants require explicit `--allow-wipe`/checkbox approval.
- External helpers are verified against SHA-256/size pins before use. Missing helpers fail; `block`
  helpers fail on mismatch; `warn` helpers log a warning. Runtime-downloaded Apple tools are verified
  against pinned hashes before extraction or execution.
- Auth/SLA/DAA-protected targets and unsupported storage paths are refused rather than bypassed.
- Hardware-validation status for each workflow is tracked in [`PLAN.md`](PLAN.md) and the
  reverse-engineering reports.

## Configuration and data

- [`manifests/sources.toml`](manifests/sources.toml) holds default optional paths: patched-plist
  override folder and pinned bootra1n ISO metadata.
- [`manifests/tool_hashes.toml`](manifests/tool_hashes.toml) holds optional SHA-256/size pins for
  external helpers (currently no external helper binaries are required or pinned).
- User overrides are stored in `%LOCALAPPDATA%\TurboFlash\settings.json`; delete it or use
  **Reset to manifest defaults** to restore defaults.
- Audit logs are written to `%LOCALAPPDATA%\TurboFlash\logs\audit-YYYYMMDD.log`.
- Apple runtime-fetched tools are stored in `%LOCALAPPDATA%\TurboFlash\apple_tools` (override in
  Settings); user-supplied ramdisk images default to `%LOCALAPPDATA%\TurboFlash\ramdisks`.
- Partition backups default to `backups\edl` / `backups\mtk` in the project folder unless overridden.
- Nothing in the application phones home or requires a dongle or online account. Apple activation
  operations that contact Albert only do so when you explicitly run `online-activate`/`probe-albert`
  (or select online session mode).

## Building Windows executables

Builds must run on Windows; PyInstaller cannot cross-compile a Windows executable from Linux/macOS.

For the full release pipeline (tests, PyInstaller one-folder app, portable ZIP, Inno Setup installer
when `ISCC.exe` is available, optional signing and `SHA256SUMS.txt`):

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build.ps1
```

For the dedicated one-folder executable build with the Tribewarez banner (root `build.ps1` /
`build.cmd`, or `build.sh` in Git Bash/MSYS2/Cygwin/WSL):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1 -SmokeTest
```

`packaging/build.ps1` runs the test suite unless `-SkipTests` is passed, regenerates icons if missing,
builds the PyInstaller one-folder application from `packaging/TurboFlash.spec`, and produces under
`dist/`:

- `dist\TurboFlash\TurboFlash.exe` — windowed one-folder app with icon, version metadata and
  `requireAdministrator` manifest
- `dist\TurboFlash-<version>-portable.zip` — portable archive of the one-folder app
- `dist\TurboFlash-Setup-<version>.exe` — Inno Setup installer when `ISCC.exe` is available
- `dist\SHA256SUMS.txt` — SHA-256 checksums for the portable ZIP and installer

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

Pass `-RequireSign` to `packaging\build.ps1` to fail when no certificate is configured. The release
workflow supports repository secrets `TURBOFLASH_SIGN_PFX_BASE64` (base64-encoded PFX) and
`TURBOFLASH_SIGN_PFX_PASSWORD`; when absent, it publishes unsigned artifacts.

## Releases, CI and website

- **CI** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on pushes to `main`, pull
  requests and manual dispatch on `windows-latest`: installs the package, runs Ruff, Mypy, offscreen
  pytest with coverage, `compileall`, `pip check`, builds the app/ZIP/installer, smoke-tests
  `TurboFlash.exe --smoke-test` and uploads artifacts.
- **Release** ([`.github/workflows/release.yml`](.github/workflows/release.yml)) runs on version tags
  matching `v*.*.*`. It verifies that the tag matches the package version and packaging metadata
  (`src/turboflash/__init__.py`, `pyproject.toml`, `packaging/installer.iss`,
  `packaging/version_info.txt`, `packaging/TurboFlash.manifest`), runs the same checks, builds the
  Windows artifacts, validates the generated `SHA256SUMS.txt`, smoke-tests the executable, uploads
  workflow artifacts and publishes a GitHub Release with the installer, portable ZIP and
  `SHA256SUMS.txt`. PEP 440 pre-release versions (for example `v0.4.0rc1`) are published as
  pre-releases.
- **Website**: the static site lives in [`docs/`](docs/) with [`docs/CNAME`](docs/CNAME) for
  `turboflash.tribewarez.com` and is deployed separately by the maintainers; no Pages deployment
  workflow is included so publishing stays under manual control.

To cut a release, update the version and changelog, then push an annotated tag:

```powershell
# Update version in:
#   src/turboflash/__init__.py
#   pyproject.toml
#   packaging/installer.iss
#   packaging/version_info.txt
#   packaging/TurboFlash.manifest
# Update CHANGELOG.md and commit, then:
git tag -a v0.3.0 -m "TurboFlash 0.3.0"
git push origin v0.3.0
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

Regenerate documentation screenshots after UI changes:

```powershell
.\.venv\Scripts\python.exe scripts\capture_screenshots.py
```

The test suite currently contains **300+ tests** covering parsers, process execution, ISO/USB writer
behavior with a fake device, helper pinning, settings persistence, the recovered Samsung AT
sequences, Qualcomm EDL/Firehose/Fastboot protocol mocks and package flashes, MediaTek BROM/DA and
scatter parsing, Unisoc transport scaffolds, Huawei VCOM frames, native USB ADB/Fastboot, Apple native
protocol helpers, activation/jailbreak/unlock flows with fake transports, CLI smoke tests, offscreen
Qt UI tests and screenshot/site asset checks.

### Repository layout

```text
src/turboflash/         Application package (CLI, Qt UI, plugins, device protocols, USB writer)
tests/                  Pytest suite (protocol mocks + offscreen Qt)
packaging/              PyInstaller spec, manifest, version info, Inno Setup script, build/sign scripts
manifests/              Optional local path defaults and SHA-256 helper pins
assets/                 Application icons, brand marks and bundled MIT-licensed Apple bypass data
scripts/                Icon generation, screenshot capture and artifact cleanup helpers
docs/                   Static website for turboflash.tribewarez.com and documentation screenshots
reverse-engineering/    Evidence reports, inventory and analysis scripts (no vendor binaries)
.github/workflows/      CI and tagged release workflows
PLAN.md                 Implementation tracking, hardware-validation status and planned modules
CHANGELOG.md            Release history
CONTRIBUTING.md         Contribution workflow and checks
SECURITY.md             Security and privacy reporting policy
CODE_OF_CONDUCT.md      Contributor Covenant 2.1
THIRD_PARTY_NOTICES.md  Third-party dependency, license and attribution notes
```

## Planned modules

The detailed roadmap lives in [`PLAN.md`](PLAN.md) and on the website. High-level planned modules:

| Module | Horizon | Summary |
|---|---|---|
| **Hardware validation matrix** | Next | Owner-authorized hardware runs for native ADB/Fastboot, Samsung AT/FRP, Qualcomm EDL read/write, MediaTek BROM/DA, Huawei VCOM, Apple checkm8 Path A/B and USB writer flows, recorded per operation. |
| **Unified device session workbench** | Next | Live device registry, mode-change tracking, multi-device tabs, operation queue/history and exportable diagnostic bundles. |
| **Qualcomm firmware studio** | Planned | Loader matching by chip/type, package diffing, richer GPT/partition explorer and resumable verification. |
| **Apple device lifecycle suite** | Planned | Native ramdisk/payload inventory, blob and activation-record workspace, Sileo/Zebra package management over SSH and guided Path A/B hardware runbooks. |
| **MediaTek DA2 + NAND/NOR** | Planned | User-supplied DA2/XML support, scatter-guided partition selection and validated PMT/legacy storage read paths only after clean-room protocol validation. |
| **Unisoc clean-room FDL** | Exploring | FDL1/FDL2 handshake, storage detection and partition backup/write if a validated clean-room specification becomes available; placeholders remain explicit until then. |
| **Plugin SDK & automation** | Planned | Stable plugin contract, scriptable workflow runner, batch profiles with dry-run previews and versioned CLI JSON schemas. |
| **Release engineering** | Planned | Signed builds when a certificate is available, reproducible packaging checks, documentation versioning and deeper protocol/fuzz/UI coverage in CI. |

Explicitly out of scope: UMT dongle/credit bypasses, QcFire anti-tool bypasses, Mi Account/Mi Auth
bypass, Qualcomm SLA/VIP loader bypass, vendor unlock-code generation, fused Huawei `.uhl` handling,
and redistribution of vendor binaries, firmware, loaders or ramdisk images.

## Contributing

Issues and pull requests are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for setup, checks and
review expectations. In short:

- Keep destructive operations behind confirmation tokens and dry-run support.
- Add or update tests for protocol, parser, trust or UI changes.
- Run the Ruff, Mypy and pytest checks above before opening a pull request.
- Do not commit vendor binaries, firmware/ramdisk images, signing certificates, extracted
  reverse-engineering artifacts or device-specific personal data.
- Respect the scope and safety boundaries in this README, `PLAN.md` and `THIRD_PARTY_NOTICES.md`.

For security-sensitive reports, follow [`SECURITY.md`](SECURITY.md) and avoid posting device
identifiers, activation records or other personal data in a public issue. Community participation is
covered by [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License and third-party notices

TurboFlash is released under the [MIT License](LICENSE). See
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for runtime/build dependencies, third-party
licensing notes and attribution for native ports and bundled MIT-licensed data. User-supplied local
tools, firmware and vendor software remain under their own licenses and are not part of this
repository.
