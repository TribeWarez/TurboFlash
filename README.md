# TurboFlash

TurboFlash is a Windows multi-suite device servicing toolkit built with **Python + PySide6 (Qt 6)**. It is released as open source under the **MIT License** (see `LICENSE`; public release date **December 25, 2026**).

**Core platforms**

- **Samsung** — modem/COM/ADB detection, experimental AT info/console, the recovered 7-command ADB-enable AT sequence, ADB info/reboot, and guidance/fallback for packed UltimateSams FRP workflows.
- **Qualcomm** — ADB/Fastboot/EDL detection, ADB/Fastboot info, reboot/mode switching, **native EDL (Sahara + Firehose) info**, and **FRP partition backup + erase** with optional reset and read-back verification; guidance/fallback for remaining QcFire workflows.
- **Apple** — normal-mode info, a Python port of the verified checkm8 SSH-ramdisk flow (iPhone 6 / iPad mini 2), one-time libusbK DFU driver preparation, owner-authorized `mobileactivation_deactivate`, and a verified raw USB writer for the bootra1n ISO.

**Additional chipset/brand scaffolds (detection, info, guides and external fallback only — no native flashing yet)**

- **MediaTek** — ADB/Fastboot info, `mt*`/`ro.mediatek.platform` and `VID_0E8D` PreLoader/DA device detection, BROM/META notes, UltimateMTK2 fallback launcher.
- **Unisoc** — ADB/Fastboot info, Spreadtrum/Unisoc properties and `VID_1782` download-mode detection, FDL/Unisoc module notes, UMT Unisoc module fallback launcher.
- **Xiaomi** — Xiaomi/Redmi/POCO detection, MIUI/MIUI-version info, Mi Account/anti-relock boundary notes, QcFire fallback launcher.
- **Huawei** — Huawei/Honor detection, EMUI/MagicOS/HarmonyOS property info, `VID_12D1` detection, UltimateHST fallback launcher.

The reverse-engineering evidence behind each core capability lives in `reverse-engineering/reports/`; progress tracking is in `PLAN.md`.

> **Scope and safety:** only service devices you own or are authorized to repair. Destructive operations require explicit confirmation and are written to an audit log. TurboFlash does not bypass UMT dongle/online-credit checks, Mi Account/Mi Auth, SLA, QcFire anti-tool checks, or redistribute vendor binaries. The new vendor plugins are intentionally scaffolds and do not implement flashing, auth bypasses, or unlock exploits.

## Requirements

- Windows 10/11 (64-bit), Python 3.11+ (developed on 3.14.7)
- Administrator rights for driver switching, checkm8 boot, and physical USB writes (the packaged executable embeds a `requireAdministrator` manifest)
- Locally installed user-supplied tools referenced by `manifests/sources.toml`:
  - `C:\UMTOnline\UltimateSams` (Samsung fallback and `adb.exe`)
  - `C:\UMTOnline\QcFire` (`QcFire.exe`, `adb.exe`, `fastboot.exe`, Xiaomi fallback)
  - `C:\UMTOnline\UltimateMTK2` (`UltimateMTK.exe`, optional MediaTek fallback)
  - `C:\UMTOnline\UltimateHST` (`UltimateHST.exe`, optional Huawei fallback)
  - `C:\UmtTeam\unisoc_module` (`unisoc_module.exe`) or `C:\UMT\unisoc_module` (`Ultimate_Unisoc_Module.exe`) for Unisoc fallback
  - A vendor Firehose loader for EDL Sahara mode (e.g. `prog_firehose_ddr.elf` / `prog_firehose_ddr.mbn`) and a WinUSB/libusb-compatible driver bound to the Qualcomm 9008 device; `pyusb` is installed by pip and uses `libusb-1.0.dll` (the copy in `G:\Hacktivator\win-x64` is on the search path when present)
  - `C:\UMT\iphone_ramdisk_module` (`tools\irecovery\irecovery.exe`, `drivers\gaster\win64\gaster.exe`, `Library\iproxy.exe`, `tools\SetDfuDriver.exe`, `ramdisks\...`, `ramdisk.ps1`)
  - `G:\Hacktivator\win-x64` (`idevice_id.exe`, `ideviceinfo.exe`, `imobiledevice.dll`)
  - `D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso` (pinned SHA-256 `846f3c99...1348ef`)

No UMT, Hacktivator, Apple firmware, or GPL Python packages are bundled in this repository. All of the paths above can be overridden per user in **Settings**.

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev,build]"
```

Optional dev tools include `pytest`, `pytest-qt`, `pytest-cov`, `ruff`, `mypy`, `pyinstaller` (dev) and `pillow` (build).

## Run the desktop app

```powershell
.\.venv\Scripts\python.exe -m turboflash
```

Packaged smoke test / version entry points:

```powershell
.\.venv\Scripts\python.exe -m turboflash --version
.\.venv\Scripts\python.exe -m turboflash --smoke-test
```

Pages (11): **Dashboard**, **Samsung**, **Qualcomm**, **Apple**, **MediaTek**, **Unisoc**, **Xiaomi**, **Huawei**, **Audit Log**, **Help & Safety**, and **Settings**.

- **Dashboard** — scan-all button, device/source/privilege stat cards, Core platform cards (Samsung/Qualcomm/Apple) and Additional chipsets & brands cards (MediaTek/Unisoc/Xiaomi/Huawei) with quick Open/Scan actions, environment path health, recent activity, and quick shortcuts.
- **Platform pages** — colored device-mode status, operation cards with risk/backend badges and icons, inline success/error banners, live progress bar with cancel, and an activity log with Copy / Save / Clear.
- **Audit Log** — full-text search, level filter (INFO/ERROR/WARN), copy, and open-folder.
- **Settings** — persisted per-user overlay (`%LOCALAPPDATA%\TurboFlash\settings.json`) for tool/source paths, additional fallback folders, Samsung COM/AT defaults, Qualcomm EDL loader/memory/backup/verify/reset defaults, Apple ISO/SSH/timeout defaults, auto-scan, default dry-run, close confirmation, and the **Trusted helpers** panel (SHA-256 status for all pinned helpers, plus an opt-in `Allow unverified helpers` override that defaults to off). Manifest defaults remain untouched.
- **Help & Safety** — quick start, risk-level legend, Samsung/Qualcomm/Apple checklists, troubleshooting, and privacy/boundary notes.

Risky actions show a confirmation dialog; the USB writer has its own disk/ISO/token dialog.

## Helper integrity and Apple driver preparation

- `manifests/tool_hashes.toml` pins SHA-256 hashes and sizes for external helpers (`irecovery`, `gaster`, `iproxy`, `SetDfuDriver`, `ideviceinfo`, `idevice_id`, `imobiledevice.dll`, `libusb-1.0.dll`, Samsung/Qualcomm `adb.exe`, Qualcomm `fastboot.exe`).
- Apple helper mismatches **block** the checkm8/ramdisk/activation/info flows; `adb`, `fastboot`, and `libusb` mismatches **warn** by default. Missing files always fail. A deliberate `allow_unverified_helpers` setting (off by default) can override block-mode mismatches after showing a warning.
- **Apple → Prepare Apple DFU driver (libusbK)** runs the bundled `ramdisk.ps1 driver` step once: it trusts the bundled libusbK certificate, stages `apple_mobile_device_(dfu_mode).inf`, and makes the handoff between libusbK and Apple WinUSB automatic. `ramdisk_boot` preflights this and refuses to run while the driver is not staged unless it is executed as Administrator for staging.

## CLI examples

```powershell
# Show version and verify helper pins
python -m turboflash.cli --version
python -m turboflash.cli trust verify --json

# Detect devices (all / one plugin)
python -m turboflash.cli detect all
python -m turboflash.cli detect apple
python -m turboflash.cli detect mediatek

# Samsung
python -m turboflash.cli samsung read-info --port COM9
python -m turboflash.cli samsung enable-adb --port COM9 --confirm CONFIRM
python -m turboflash.cli samsung at --port COM9 --command "AT" --confirm CONFIRM
python -m turboflash.cli samsung adb-info
python -m turboflash.cli samsung guide

# Qualcomm
python -m turboflash.cli qualcomm adb-info
python -m turboflash.cli qualcomm fastboot-info
python -m turboflash.cli qualcomm reboot --transport adb --mode bootloader --confirm CONFIRM
python -m turboflash.cli qualcomm edl-info --loader "D:\firmware\prog_firehose_ddr.elf" --memory auto
python -m turboflash.cli qualcomm edl-frp-erase --loader "D:\firmware\prog_firehose_ddr.elf" --partition frp --confirm CONFIRM --erase-token ERASE_FRP
python -m turboflash.cli qualcomm edl-frp-erase --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli qualcomm guide

# Apple
python -m turboflash.cli apple device-info
python -m turboflash.cli apple iso-verify
python -m turboflash.cli apple usb-disks
python -m turboflash.cli apple prepare-driver --confirm CONFIRM
python -m turboflash.cli apple usb-write --disk 2 --iso "D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso" --confirm "ERASE:2" --dry-run
python -m turboflash.cli apple usb-write --disk 2 --iso "D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso" --confirm "ERASE:2"
python -m turboflash.cli apple ramdisk-boot --product iPhone7,2 --confirm CONFIRM
python -m turboflash.cli apple ssh --command id --confirm CONFIRM

# Additional vendor scaffolds
python -m turboflash.cli mediatek adb-info
python -m turboflash.cli mediatek guide --json
python -m turboflash.cli unisoc fastboot-info
python -m turboflash.cli xiaomi reboot --transport adb --mode recovery --confirm CONFIRM --dry-run
python -m turboflash.cli huawei launch --dry-run
```

CLI commands print a JSON object with `ok`, `message`, and `data`; exit code is 0 on success, 1 on failure (`trust verify` exits 1 if any helper is missing or blocking). Progress/log lines go to stderr.

## Operation summary

| Platform | Native operations | Guide / external fallback |
|---|---|---|
| Samsung | `read_info_at` (experimental AT), `enable_adb_at` (recovered 7-command AT sequence, experimental), `at_command` (advanced), `adb_info`, `adb_reboot` | `launch_ultimate`, `frp_guide` |
| Qualcomm | `adb_info`, `fastboot_info`, `reboot` (ADB/Fastboot, multi-candidate EDL), `edl_info` (Sahara loader + Firehose configure/getvar), `edl_frp_erase` (GPT/manual range, backup, erase, read-back verify, optional reset) | `launch_qcfire`, `edl_guide` |
| Apple | `device_info`, `prepare_dfu_driver`, `ramdisk_boot`, `ssh_command`, `activation_deactivate` (owner-authorized), `iso_verify`, `usb_write` | `launch_hacktivator` |
| MediaTek | `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only) | `launch_tool` (UltimateMTK2), `guide` |
| Unisoc | `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only) | `launch_tool` (Unisoc module), `guide` |
| Xiaomi | `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only) | `launch_tool` (QcFire), `guide` |
| Huawei | `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only) | `launch_tool` (UltimateHST), `guide` |

Key limits from the deep dive:

- `UltimateSams.exe` and `QcFire.exe` are commercially packed, but both were **dynamically unpacked** from a late-attach memory dump of the running apps (`reverse-engineering/reports/dynamic-unpacking.md`). The unlocked code yielded the 7-command Samsung AT ADB-enable sequence (`0x72a088`), the Android 16 exploit AT table (`0x72bc24`), and QcFire Fastboot/EDL/sideload/diag command sites. The ADB-enable sequence is implemented as experimental `enable_adb_at`.
- QcFire EDL/Firehose/FRP: `reverse-engineering/reports/qcom-edl-firehose-frp.md` documents the recovered Firehose XML templates (read/erase/program/configure/power/getvar), auth/loader flows, and GPT/FRP handling. TurboFlash implements `edl_info` and `edl_frp_erase` using a clean-room Python Sahara + Firehose client (`device/qcom_edl.py`). **Not implemented:** rawprogram/patch firmware flashing, QcFire EDL auth/SLA bypass (not attempted), or QcFire's MSVCXR QLIB/EFS paths. Hardware testing on a real EDL device with a signed Firehose loader is still required.
- The full Samsung Android 16 exploit (payload staging + `app_process` + FRP block reset) is also not yet reimplemented; those operations remain guide/external-fallback only.
- Hacktivator uses ConfuserEx-style method-body encryption; TurboFlash reimplements the evidenced API path (`mobileactivation_deactivate`) directly in Python via `imobiledevice.dll` and does not call remote activation services.
- bootra1n is written as a raw hybrid image; verification includes source SHA-256, MBR/ISO9660 validation, volume lock/dismount, and read-back SHA-256.
- The MediaTek, Unisoc, Xiaomi, and Huawei plugins are intentionally read-only scaffolds: detection via ADB properties / Windows PnP USB entries, ADB/Fastboot info, reboot/mode switching between system/bootloader/recovery, workflow guides, and launching the locally installed external fallback tool. No flashing, DA/FDL loading, unlock, FRP/auth bypass, or vendor binary redistribution is implemented.

## Packaging (unsigned development artifacts with signing hooks)

```powershell
powershell -ExecutionPolicy Bypass -File packaging\build.ps1
```

This produces (under `dist/`, ignored by Git):

- `dist\TurboFlash\TurboFlash.exe` — PyInstaller one-folder windowed build (no console), custom icon, version metadata, and embedded `requireAdministrator` manifest
- `dist\TurboFlash-0.2.0-portable.zip` — portable archive of the one-folder build
- `dist\TurboFlash-Setup-0.2.0.exe` — Inno Setup installer when `ISCC.exe` is installed (per-machine installer is skipped automatically if Inno Setup is absent)
- `dist\SHA256SUMS.txt` — SHA-256 checksums for the built artifacts

By default artifacts are **unsigned**. Signing hooks are ready for a future Authenticode certificate via `packaging\sign.ps1` and these environment variables:

- `TURBOFLASH_SIGN_PFX` and `TURBOFLASH_SIGN_PFX_PASSWORD` (PFX/P12 file), or `TURBOFLASH_SIGN_THUMBPRINT` (certificate in the Windows store)
- `TURBOFLASH_TIMESTAMP_URL` (default `http://timestamp.digicert.com`)
- Pass `-RequireSign` to `build.ps1`/`sign.ps1` to fail the build when no certificate is configured. Without a certificate the scripts report that and continue producing unsigned dev artifacts.

Icon assets are generated from `assets/turboflash.svg` with `python scripts/build_icon.py` (`assets/turboflash.png`, multi-size `assets/turboflash.ico`).

Smoke-test the packaged executable:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
$p = Start-Process dist\TurboFlash\TurboFlash.exe -ArgumentList "--smoke-test" -PassThru -Wait
$p.ExitCode
```

The build uses `packaging/TurboFlash.spec`, `packaging/TurboFlash.manifest`, `packaging/version_info.txt`, and `packaging/installer.iss`. Bundled resources are discovered through `core/paths.py` (`resource_base`/`resource_path`) so the same code runs from source and from the frozen app; the per-user settings/audit files still live under `%LOCALAPPDATA%\TurboFlash`.

## Tests, lint and CI

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
.\.venv\Scripts\python.exe -m compileall -q src
.\.venv\Scripts\python.exe -m pip check
```

Current suite: **97 passed**. Coverage includes parsers, process execution (including large-output drain), ISO validation, USB writer behavior with a file-backed fake device, Apple helpers, helper hash pinning (`block`/`warn`/missing/override + CLI `trust verify`), `prepare_dfu_driver`, settings pinning + per-user overlay persistence, Samsung AT sequence, Qualcomm Fastboot/EDL protocol mocks, new vendor scaffold detection/info/reboot/launch/guide behavior, CLI smoke, offscreen Qt initialization/settings saving, and pytest-qt UI integration tests (operation runs, banners/logs/audit, dashboard refresh, app `--version`/`--smoke-test`).

GitHub Actions CI (`.github/workflows/ci.yml`) runs on `windows-latest` for pushes to `main`, pull requests, and manual dispatch: installs the package with dev/build extras, runs Ruff, Mypy, offscreen pytest with coverage, `compileall`, `pip check`, builds the app/ZIP/installer with `packaging/build.ps1 -SkipTests`, smoke-tests the packaged `TurboFlash.exe --smoke-test`, and uploads the unsigned artifacts + checksums.

## Hardware verification checklist

Run on owner-authorized devices only:

- [ ] Samsung modem appears on a COM port and `read-info` returns a raw response (AT response format may vary by model).
- [ ] Qualcomm ADB/Fastboot detection and info; test reboot only on a device you can recover.
- [ ] Qualcomm EDL: install a libusb/WinUSB driver for PID 9008, test `edl-info` with the matching vendor Firehose loader, then test `edl-frp-erase` only on an authorized device whose FRP backup you keep.
- [ ] USB image writing with a disposable USB drive; boot on a compatible Mac/PC and confirm read-back hash.
- [ ] Apple DFU detection, one-time `prepare_dfu_driver`, and ramdisk boot (iPhone 6 verified by `README_RAMDISK.md`; iPad mini 2 untested on hardware).
- [ ] Normal-mode Apple info and `mobileactivation_deactivate` on an authorized test device with backups.
- [ ] bootra1n USB write with a disposable USB drive; boot on a compatible Mac/PC and confirm read-back hash.
- [ ] MediaTek/Unisoc/Xiaomi/Huawei detection and info on an authorized device; confirm fallback tool launch only for tools the user has installed under their own license.

## Reverse-engineering artifacts

- `reverse-engineering/inventory.json` — 273 hashed/classified files
- `reverse-engineering/reports/dynamic-unpacking.md` — late-attach unpacking of UltimateSams/QcFire, rebuilt PEs, recovered AT/EDL/sideload sites
- `reverse-engineering/reports/qcom-edl-firehose-frp.md` — QcFire EDL/Firehose/FRP findings and the native Sahara/Firehose implementation
- `reverse-engineering/reports/samsung-deep-dive.md`
- `reverse-engineering/reports/qualcomm-deep-dive.md`
- `reverse-engineering/reports/apple-deep-dive.md`
- `reverse-engineering/reports/capability-matrix.md`
- `reverse-engineering/reports/implementation-spec.md`
- `reverse-engineering/ghidra/` — Ghidra scripts/projects; generated triage exports under `extracts/` are git-ignored
- `reverse-engineering/extracts/` — local string dumps, metadata, ISO files, Ghidra exports and UI preview screenshots; excluded from Git. `scripts/clean_extract_artifacts.ps1` removes the large bootra1n extraction images (and, with `-AllExtracts`, other regenerable extracts while keeping UI previews).

## Licenses and third-party tools

TurboFlash source is released under the MIT License (`LICENSE`). See `THIRD_PARTY_NOTICES.md` for runtime and build dependencies. Runtime dependencies are installed via pip and keep their own licenses (PySide6 — LGPL-3.0; pyserial — BSD; paramiko — LGPL-2.1; pyusb — BSD). UMT binaries, Qualcomm `MSVCXR.dll`/QLIB, Hacktivator binaries, Apple ramdisk images, and GPL packages bundled inside Hacktivator (`pymobiledevice3`, `ipsw-parser`) are not part of this repository and must not be redistributed without checking their terms.
