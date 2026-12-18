# TurboFlash Implementation & Reverse-Engineering Plan

Last updated: 2026-12-18

## Goal

TurboFlash is a PySide6 (Qt 6) multi-suite toolkit for servicing mobile devices, initially covering:

- **Samsung** — UltimateSams workflows (device info, FRP/ADB flow, AT console)
- **Qualcomm** — QcFire workflows (ADB/Fastboot/EDL detection, info, mode switching)
- **Apple** — checkm8/SSH-ramdisk servicing, owner-authorized mobileactivation deactivate, bootra1n USB media writer

Working method: **hybrid** — Python-native reimplementations are the default runtime; existing UMT and Hacktivator executables are analysis references or optional fallbacks, not required backends. Open helper tools (`gaster`, `irecovery`, `iproxy`, `ideviceinfo`, `imobiledevice.dll`) are used through local user-supplied installs after license review.

## Locked Decisions

- Language/UI: Python 3.11+ (developed on 3.14.7) and PySide6 (Qt 6).
- Platform: Windows.
- Decompilation came **before** application implementation (gate passed 2026-12-17).
- Native UMT targets: Ghidra 11.4.2 headless (`E:\Programms\ghidra_11.4.2_PUBLIC`, JDK 22).
- .NET targets: ILSpy (`ilspycmd 9.1.0.7988` via local .NET 8 SDK).
- USB image writing included with SHA-256 verification before and after writing.
- Apple activation/FRP work is scoped to owner-authorized device servicing. UMT dongle/license checks are external boundaries and are not bypassed or redistributed.

## Source Locations

| Source | Path | Notes |
|---|---|---|
| UMT online suites | `C:\UMTOnline` | QcFire, UltimateGSM, UltimateHST, UltimateMTK2, UltimateSams |
| UMT standalone modules | `C:\UMT` | iphone_ramdisk_module, unisoc_module |
| UMT Team module | `C:\UmtTeam` | second unisoc_module build (inventoried, not implemented) |
| Apple tool/reference | `G:\Hacktivator` | .NET Framework 4.8, PDB, embedded Python 3.12 env |
| bootra1n image | `D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso` | hybrid raw ISO, Void Linux + checkra1n 0.10.1 |
| Ghidra | `E:\Programms\ghidra_11.4.2_PUBLIC` | `support\analyzeHeadless.bat` |
| Project workspace | `G:\projects\TurboFlash` | Python package, tests, RE evidence |

## Phase 0 — Environment & Tracking (completed)

- [x] Confirm source folders and initial scope.
- [x] Confirm Ghidra headless can launch (JDK 22).
- [x] Create this tracking plan.
- [x] Create `reverse-engineering/` directory layout.
- [x] Select/install a .NET decompiler (ILSpy `ilspycmd 9.1.0.7988` via local .NET 8 SDK at `C:\Users\Gamma\.dotnet`).
- [x] Confirm ISO extraction/inspection method (`7z` 26.02; ISO -> SquashFS -> ext3fs inspected).
- [x] Create project venv `.venv` with PySide6 6.12.1, pyserial 3.5, paramiko 5.1.0, pytest 9.2.0.

## Phase 1 — Deep-Dive Reverse Engineering (completed; gaps recorded in reports)

### 1.1 Inventory

- [x] Hash and classify all primary UMT executables/DLLs and Hacktivator files.
- [x] Record native vs .NET vs script vs data/asset status.
- [x] Identify packers/protectors and analysis limitations.
- [x] Write `reverse-engineering/inventory.json` (273 entries).

### 1.2 Samsung Deep Dive

- [x] Ghidra import + 120 s timeout-capped analysis of `UltimateSams.exe` (packed Delphi/Borland C++); exported 32 functions / 52 strings / 0 xrefs to `extracts/UltimateSams/`.
- [x] Identified `libcore64.dll` as an encrypted 7z archive (not PE); `libtest.dll` as the LZ4 library; `FRPDATA.IMG` as `UMTBOXSW` container; PIT as standard Samsung PIT.
- [x] Mapped device detection: Samsung modem VID `04E8`/PID `6860`, `SAMSUNG Mobile USB Modem #N` on COMx, ADB, MTK/Exynos families.
- [x] Reconstruct FRP Bypass [Enable ADB] AT command bytes — recovered by dynamic unpacking (function `0x72a088`: `AT+KSTRINGB=0,3`, `AT+DUMPCTRL=1,0`, `AT+DEBUGLVC=0,5`, `AT+SWATD=0`, `AT+ACTIVATE=0,0,0`, `AT+SWATD=1`, `AT+DEBUGLVC=0,5`). Implemented as experimental `enable_adb_at`; hardware test pending.
- [x] Document file formats, config, logs, error/retry states, and operation catalog (172 logs).
- [x] Write `reverse-engineering/reports/samsung-deep-dive.md`.

### 1.3 Qualcomm Deep Dive

- [x] Ghidra import + 120 s timeout-capped analysis of `QcFire.exe` (packed Delphi/Borland C++); exported 5 functions / 60 strings / 0 xrefs to `extracts/QcFire/`.
- [x] Identified `MSVCXR.dll` as Qualcomm QLIB/EFS library (1,818 exports), not the protector.
- [x] Mapped ADB/Fastboot/sideload/EDL log flows, prompts, Fastboot->EDL attempt, credit gate.
- [x] Inspected `.xbp`/`FRPDATA` shared `UMTBOXSW` format, `data.um2` encrypted 7z, `data.umt`, `data.dat`, `fw.bin`.
- [x] Recover unpacked QcFire code via late-attach memory dump (despite usbipd anti-tool warning) — Fastboot/ADB unlock function `0x9a37a8`, EDL candidates (`oem edl`, `reboot-edl`, `oem reboot-edl`, `power reset_to_edl`), sideload-host format, Firehose patterns, diag props, anti-tool strings.
- [ ] Implement EDL/FRP/flash partition operations natively. **Unpacked code and strings recovered; Firehose loaders and credit-gated flows still not reimplemented.**
- [x] Write `reverse-engineering/reports/qualcomm-deep-dive.md`.

### 1.4 Apple Deep Dive

- [x] ILSpy attempt on Hacktivator (ConfuserEx-style method-body encryption blocks decompilation); recovered metadata/API refs/PDB source layout/resources.
- [x] Mapped API path: iMobileDevice lockdown/activation (`mobileactivation_client_start_service`, `mobileactivation_deactivate`), Renci SSH/SCP, remote HttpClient (TLS validation disabled — not replicated).
- [x] Inventoried embedded Python packages and licenses (`pymobiledevice3` GPL-3.0-or-later, `ipsw-parser` GPL, `pyimg4` MIT, etc. — GPL packages not used in TurboFlash).
- [x] Reviewed `ramdisk.ps1` + helper chain for verified iPhone 6 / iPad mini 2 flow.
- [x] Inspected bootra1n ISO: SHA-256 `846f3c99...1348ef`, 430,964,736 bytes, hybrid MBR/EFI, Void Linux + `/usr/bin/checkra1n`.
- [x] Write `reverse-engineering/reports/apple-deep-dive.md`.

### 1.5 Exit Gate

- [x] `reverse-engineering/reports/capability-matrix.md`.
- [x] `reverse-engineering/reports/implementation-spec.md`.
- [x] Record unresolved gaps rather than guessing.
- [x] Gate passed; Phase 2 started only after reports were written.

## Phase 2 — TurboFlash Scaffold & Core (completed)

- [x] `pyproject.toml`, `README.md`, package under `src/turboflash/`, editable install in `.venv`.
- [x] PySide6 shell: dark theme, sidebar navigation, Dashboard, Samsung/Qualcomm/Apple pages, Audit Log, per-operation cards, progress bar, cancellation, log pane.
- [x] Core: models/enums/risk/context, audit logger (memory + daily file), safe subprocess runner (no shell), settings manifest loader (`manifests/sources.toml`).
- [x] Device layer: ADB client/parser, Fastboot client/getvar parser, Windows PnP/COM/DFU helpers, Apple irecovery/ideviceinfo parsers, ctypes activation binding.
- [x] CLI (`python -m turboflash.cli`) covering detect + all plugin operations.
- [x] Tests: parsers, process, settings, Apple helpers, USB writer, CLI, offscreen UI smoke.

## Phase 3 — Platform Plugins (completed for v1 scope)

### Samsung
- [x] `read_info_at` (experimental `AT` + `AT+DEVCONINFO`, raw response always shown).
- [x] `at_command` (advanced, confirmed, logged).
- [x] `adb_info`, `adb_reboot` (system/recovery/download), `launch_ultimate`, `frp_guide`.
- [x] Detect ADB + Samsung PnP/modem COM entries.
- [ ] AT command(s) that enable ADB on locked devices (not recovered; external fallback/guide only).
- [ ] Hardware test on a Samsung modem device.

### Qualcomm
- [x] Detect ADB/recovery/sideload/Fastboot/EDL USB.
- [x] `adb_info`, `fastboot_info`, `reboot` (ADB/Fastboot + multi-candidate Fastboot EDL recovery).
- [x] `edl_info`: PyUSB 9008 transport, Sahara HELLO/READ_DATA/READ_DATA64/END_IMAGE/DONE loader upload, Firehose NOP/configure/getvar; eMMC/UFS auto selection.
- [x] `edl_frp_erase`: GPT lookup for `frp` (or manual start_sector/num_sectors), backup to `backups/edl/`, Firehose erase template, read-back zero/FF verification, optional power reset; CONFIRM + typed `ERASE_FRP` gates.
- [x] `launch_qcfire`, `edl_guide`.
- [ ] Rawprogram/patch XML firmware flashing (`program`, `patch`, sparse images, ZLP/Ack) — not implemented yet.
- [ ] Hardware test on a Qualcomm EDL device with matching signed Firehose loader (auth/SLA not bypassed).
- [ ] Hardware test on a Qualcomm device in ADB/Fastboot/EDL modes.

### Apple
- [x] `device_info` via `idevice_id.exe` / `ideviceinfo.exe`.
- [x] `ramdisk_boot`: Python port of `ramdisk.ps1` (DFU wait, libusbK switch, gaster pwn + PnP PWND polling, Apple WinUSB handoff, irecovery uploads/commands, iproxy, paramiko SSH poll).
- [x] `ssh_command` (root/alpine, shortcuts mount/reboot, iproxy auto-start).
- [x] `activation_deactivate`: ctypes binding to `imobiledevice.dll` `mobileactivation_*` APIs; explicit confirmation; no remote endpoints.
- [x] `iso_verify`, `usb_write`, `launch_hacktivator`.
- [ ] Hardware test: Apple DFU/ramdisk boot (iPhone 6 verified historically via README; iPad mini 2 untested), normal-mode info, activation deactivate.
- [ ] Hacktivator remote/backup workflow (blocked by obfuscation; not implemented).

## Phase 4 — USB Image Writer (implemented; hardware write not performed)

- [x] Enumerate physical USB disks only via CIM/PowerShell; output model/serial/size/bus/volumes/system/boot flags.
- [x] Refuse non-USB, system, boot, and disk 0 targets.
- [x] Pinned source SHA-256 + size verification; custom/unpinned requires explicit opt-in.
- [x] Hybrid image validation (MBR `0x55AA` + valid partition entry + ISO9660 `CD001`).
- [x] Typed confirmation token (`ERASE:<number>` or disk serial / last 6).
- [x] Win32 raw backend: open `\\.\PhysicalDriveN`, lock + dismount volumes (`FSCTL_LOCK_VOLUME`, `FSCTL_DISMOUNT_VOLUME`), 1 MiB chunked `WriteFile`, sector padding, flush, reopen read-only, full read-back SHA-256.
- [x] Dedicated UI dialog (disk/ISO/token/dry-run/unverified opt-in) and CLI `usb-disks` / `usb-write`.
- [x] Unit tests with file-backed fake device (lock/dismount, confirmation, padding, read-back, corruption, unsafe target, capacity, dry-run).
- [x] Real-machine dry run against detected USB disk 5 (`ASMT 2115 USB Device`, 238.47 GiB, G:) — passed; **no bytes were written**.
- [x] Real `bootra1n` ISO verification passed (hash, size, hybrid layout).
- [ ] Real physical USB write test on a disposable drive / compatible boot test (not performed; destructive).

## Phase 5 — Hardening & Release (partially done)

- [x] Error handling for missing tools/devices/serial ports; cancellation checkpoints; JSON audit log.
- [x] Offscreen UI smoke test + real-platform (Windows) screenshot checks (`extracts/ui/dashboard-win.png`, `apple-win.png`).
- [x] `compileall` clean; `pip check` clean; `pytest`: 69 passed (35 initial + 6 Samsung AT-sequence + 4 Qualcomm EDL/reboot + 21 QcFire EDL/Firehose/FRP protocol + 3 settings overlay/UI tests).
- [ ] Extended hardware verification matrix on owner-authorized devices.
- [ ] Packaging (PyInstaller or equivalent) and signed release workflow.
- [ ] Optional: add real read-back flush/cache bypass (e.g., reopen with `FILE_FLAG_NO_BUFFERING`) if hardware testing shows cached reads.

## Phase 6 — Dynamic Unpacking (completed for both targets)

- [x] Launch UltimateSams normally, wait for UI (`Ultimate Multi Tool - Samsung v1.2 (Online)`), late-attach read-only dump (72.7 MB image, unpacked CODE 85.7% nonzero, entropy 6.53, 220,976 strings). Artifacts: `extracts/UltimateSams/dynamic/`.
- [x] Launch QcFire, detect `Forbidden Application Detected: usbipd:USBIP Device Host` warning, freeze threads at the warning, dump already-unpacked image (118.9 MB image, unpacked CODE 86.5% nonzero, entropy 6.61, 389,707 strings). Artifacts: `extracts/QcFire/dynamic/`.
- [x] Rebuild static-analysis PEs (`rebuild_pe.py`): `*_full.exe`, `*_code.exe`, `*_code_ep.exe`, `*_codeonly.exe`.
- [x] Decompile UltimateSams function `0x72a088` with Ghidra — confirms 7-command AT ADB-enable sequence.
- [x] Disassemble/extract Android 16 exploit flow (function `0x72bc24`): AT table at `0x7529c4`, `+CAMEAUTO` payload, `adb.apk`/`classes.dex` staging via `app_process`, ADB wait, `/dev/block/by-name/frp` reset command.
- [x] Extract QcFire unpacked xrefs (`extracts/QcFire/dynamic/xrefs_code.txt`): Fastboot/ADB unlock function `0x9a37a8`, EDL/Firehose/sideload/diag strings, anti-tool check strings.
- [x] Write `reverse-engineering/reports/dynamic-unpacking.md` and add addenda to Samsung/Qualcomm reports.
- [x] Implement experimental native `Samsung → Enable ADB via recovered AT sequence` (`samsung.enable_adb_at`, CLI `samsung enable-adb`) + tests.
- [x] Run Ghidra auto-analysis on `*_codeonly.exe` to completion and export function maps:
  - UltimateSams (`extracts/UltimateSams/unpacked_ghidra2/`): 10,617 functions, 14,812 strings, 4,388 xrefs; key decompilation `decompiled_key.c`.
  - QcFire (`extracts/QcFire/unpacked_ghidra/`): 16,684 functions, 33,783 strings, 11,924 xrefs; key decompilation `decompiled_key.c` (`0x9a37a8` flow and helpers).
- [ ] Hardware-verify `enable_adb_at` on an authorized Samsung device.
- [ ] Decide/implement full Android 16 exploit and QcFire EDL/Firehose flows (documented; not yet native).
- [ ] No bypass of QcFire's usbipd/forbidden-app check was performed; QcFire remains blocked from normal startup on this PC unless the user removes usbipd themselves.

## Phase 7 — QcFire EDL / Firehose / FRP (implemented; hardware + rawprogram flash pending)

- [x] Decompile QcFire Firehose/EDL/GPT/FRP functions from `QcFireUnpacked` project (`decompiled_firehose.c`, `decompiled_transport.c`, `decompiled_key.c`).
- [x] Recover Firehose XML templates (read/erase/program/patch/configure/power/getvar) from pointer table at VA `0x16ece60` and code refs.
- [x] Recover auth/loader messages, loader search patterns, FRP/MISC address/LUN validation (`FUN_009686a8`), fastboot `erase:frp`, and EDL detection (`FUN_0096d354`, `FUN_009cd94c`).
- [x] Write `reverse-engineering/reports/qcom-edl-firehose-frp.md`.
- [x] Implement `src/turboflash/device/qcom_edl.py`: PyUSB 9008 transport, Sahara client (HELLO, READ_DATA, READ_DATA64, END_IMAGE_TX, DONE/DONE_RESP), Firehose client (configure, getvar, nop, read sectors with chunking + mixed XML/raw handling, erase, power), GPT parser (512/4096), `EdlSession`, loader resolution.
- [x] Add plugin operations `edl_info` and `edl_frp_erase`, UI dialogs, CLI `edl-info` / `edl-frp-erase`, tests (`tests/test_qcom_edl.py`, 21 tests).
- [x] Add `pyusb>=1.2` dependency; `libusb-1.0.dll` search path uses `G:\Hacktivator\win-x64`.
- [ ] Real-hardware EDL test + signed Firehose loader + libusb/WinUSB driver binding.
- [ ] Rawprogram/patch XML flashing to `program`/`patch`/sparse images (not yet implemented).
- [ ] SLA/Mi Auth/VIP loaders are intentionally not bypassed.

## Phase 8 — UI/UX Redesign + Advanced Settings (completed)

- [x] Dashboard redesign: scan-all action, stat cards (connected devices, privilege/admin, source health, last activity), platform cards with Open/Scan, environment path health, quick actions, safety callout; scrollable layout.
- [x] Sidebar redesign: inline SVG icons with active/accent highlighting, brand logo, Administrator/Standard-user pill, Owner-authorized footer.
- [x] Platform pages: header icon, device-mode colored status, operation cards with category/risk icons + badges + action labels, inline ToastBanner results, progress/cancel row, activity log panel with Copy / Save / Clear.
- [x] Audit Log: search filter, level filter, Copy, Open folder, count indicator.
- [x] New **Help & Safety** page: quick start, risk-level legend, Samsung/Qualcomm/Apple checklists, EDL auth boundaries, troubleshooting, privacy.
- [x] New **Settings** page with per-user JSON overlay (`load_settings` built-ins ← manifest ← `%LOCALAPPDATA%\TurboFlash\settings.json`):
  - source/tool path pickers with live exists/missing status and Apple helper checks
  - General & safety: auto-scan on page open, default dry-run, confirm-on-close while running
  - Samsung: default COM port, AT wait ms
  - Qualcomm EDL: default loader, memory type, backup folder, verify read-back, reset-after-erase defaults
  - Apple: bootra1n ISO path + pinned hash, default SSH port, DFU wait, boot timeout
  - maintenance: open config folder, reload from disk, reset to manifest defaults
- [x] Advanced defaults wired into plugins: Samsung AT wait/default port; Qualcomm EDL loader folder, memory, backup dir, libusb DLL dir; Apple ports/timeouts; dialog dry-run defaults.
- [x] Custom themed checkbox indicators generated at runtime; improved QSS (scrollbars, tooltips, ghost buttons, focus states, banners, stat/section/platform cards).
- [x] Tests added for user settings overlay save/load/reset, unknown-key filtering, Settings page save/reload validation, MainWindow 7-page navigation; full suite **69 passed**.
- [x] UI screenshots verified: `reverse-engineering/extracts/ui/dashboard-v2.png`, `samsung-v2.png`, `settings-v2c.png`, `settings-bottom-v2.png`, `apple-v2.png`, `help-v2.png`, `audit-v2.png`.

## Phase 9 — Open-source release, packaging, trust pinning, driver automation & new scaffolds (completed)

- [x] **MIT License** (`LICENSE`, TurboFlash Contributors, public release date December 25, 2026), `THIRD_PARTY_NOTICES.md`, and `.gitignore` for venvs, build output, logs, certificates, and generated reverse-engineering extracts.
- [x] **Frozen-app resource handling**: `core/paths.py` (`resource_base`, `resource_path`, `is_frozen`, `user_data_dir`); `settings.py` resolves manifest defaults from the bundle when frozen while keeping the per-user JSON overlay under `%LOCALAPPDATA%\TurboFlash`.
- [x] **Helper hash pinning**: `manifests/tool_hashes.toml` SHA-256/size pins + `core/trust.py` (`load_trust_entries`, `verify_helper`, `verify_all_helpers`, `check_helper`, `allow_unverified_helpers`). Apple helpers block on mismatch (`prepare_dfu_driver`, `device_info`, DFU switching, `activation_deactivate`, `ramdisk_boot`); `adb`/`fastboot`/`libusb` warn; missing files always fail; global override setting defaults to off. CLI: `trust verify [--json]`.
- [x] **Apple DFU driver automation**: `apple.prepare_dfu_driver` runs the bundled `ramdisk.ps1 driver` step (certificate trust + libusbK driver package staging); `ramdisk_boot` preflights driver readiness and requires Administrator/staged driver before proceeding.
- [x] **Settings UI**: Trusted helpers card with per-helper hash status and `Allow unverified helpers` checkbox, Apple DFU driver readiness label, remaining required/optional path health, and new fallback folder pickers (`ultimate_mtk_dir`, `ultimate_hst_dir`, `unisoc_module_dir`, `unisoc_team_dir`).
- [x] **Additional platform scaffolds** (`plugins/generic_adb.py`): `mediatek`, `unisoc`, `xiaomi`, `huawei` — ADB property + Windows PnP detection, `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only), external `launch_tool` fallback (`UltimateMTK.exe`, `unisoc_module.exe`/`Ultimate_Unisoc_Module.exe`, `QcFire.exe`, `UltimateHST.exe`), and `guide`. No flashing/auth/DA/FDL/unlock logic and no vendor binaries. Registered in `plugins/registry.py`; CLI subcommands and detect choices; Dashboard cards; sidebar now 11 pages; modal input branches.
- [x] **Packaging (v0.2.0)**: icon assets from `assets/turboflash.svg` via `scripts/build_icon.py` (PNG + multi-size ICO); `app.py` entry with `--version`, `--smoke-test`, window icon; `packaging/TurboFlash.spec` (one-folder windowed, custom icon, version resource, manifest), `TurboFlash.manifest` (`requireAdministrator`, PerMonitorV2 DPI, longPathAware, Common Controls v6), `installer.iss` (Inno Setup), `build.ps1` (tests, PyInstaller, portable ZIP, installer when `ISCC.exe` present, SHA256SUMS), and `sign.ps1` (unsigned dev builds by default; PFX/thumbprint/timestamp signing hooks, `-RequireSign`). Built and smoke-tested `dist\TurboFlash\TurboFlash.exe --smoke-test` (exit 0), portable ZIP, `TurboFlash-Setup-0.2.0.exe`, and checksums.
- [x] **Tooling/CI**: `pyproject.toml` extras (`dev`: pytest, pytest-qt, pytest-cov, ruff, mypy, pyinstaller; `build`: pillow), Ruff config, Mypy config (UI excluded); `pytest-qt` UI integration tests (`tests/test_ui_integration.py`), vendor scaffold tests, trust/CLI tests; `.github/workflows/ci.yml` (Windows, Ruff, Mypy, offscreen pytest + coverage, compileall, pip check, PyInstaller + installer build, packaged smoke test, artifact upload). Process runner drains stdout/stderr on threads to avoid large-output pipe deadlocks.
- [x] **Repo hygiene**: `git init`; removed 1.2 GB local bootra1n extraction images (`extracts/bootra1n/squashfs.img`, `ext3fs.img`) using new `scripts/clean_extract_artifacts.ps1`; extracts/build outputs remain ignored.
- [x] Final verification: **97 passed**, Ruff clean, Mypy clean, `compileall` clean, `pip check` clean, PyInstaller + Inno Setup build succeeded, packaged smoke test exit 0.

## Current Status

**Active:** Phase 9 complete. Phases 1–8 complete (reverse engineering, Samsung, Qualcomm EDL/FRP, Apple, USB writer, UI redesign + advanced settings). Phase 7 QcFire EDL/Firehose/FRP remains awaiting hardware verification on an authorized EDL device. Repo initialized locally with Git; remote push/CI run pending. Public open-source release date: **December 25, 2026** (MIT).

**Next recommended actions:**
1. Push the repository to GitHub so `.github/workflows/ci.yml` runs and confirm the Windows build artifact upload.
2. Review and approve the generated unsigned dev artifacts; obtain an Authenticode code-signing certificate later and use `packaging/sign.ps1` (`TURBOFLASH_SIGN_PFX`/`TURBOFLASH_SIGN_THUMBPRINT`, `-RequireSign`).
3. Test `edl-info` / `edl-frp-erase` on an authorized Qualcomm 9008 device with a matching signed Firehose loader and WinUSB/libusb driver; verify backup before erase.
4. Review `apple prepare-driver` once on an Administrator Windows machine; verify `ramdisk_boot` on authorized iPhone 6/iPad mini 2 hardware.
5. Connect authorized Samsung/Qualcomm/Apple test devices for `enable_adb_at`, USB writer, and `activation_deactivate` checks.
6. For MediaTek/Unisoc/Xiaomi/Huawei: confirm detection/info/fallback launch on authorized devices; keep native flashing/auth workflows unimplemented unless scope is explicitly expanded with clean-room evidence and no auth bypasses.

## Notes / Findings Log

- `UltimateSams.exe` and `QcFire.exe` are packed Delphi/Borland C++ executables (original sections virtual-only, high-entropy container sections, EP in container). Ghidra 11.4.2 recovered only loader stubs; exact AT/EDL/FRP command bytes are not statically available.
- `UltimateSams\libcore64.dll` is an encrypted 7z archive, not a DLL. `UltimateSams\libtest.dll` is the LZ4 library (82 exports).
- `QcFire\MSVCXR.dll` is Qualcomm QLIB/EFS (1,818 exports), not a protector.
- `.xbp` (QcFire) and `FRPDATA.IMG` (UltimateSams) share the `UMTBOXSW` container; payloads are high-entropy/undecoded.
- Hacktivator uses ConfuserEx-style obfuscation; its PDB is native MSF (not portable managed), and ILSpy cannot decompile encrypted method bodies. Metadata shows `mobileactivation_deactivate`, `idevice_*`, `lockdownd_*`, Renci SSH/SCP, and HTTP calls with TLS validation disabled.
- `G:\Hacktivator\win-x64\imobiledevice.dll` exports `mobileactivation_client_start_service`, `mobileactivation_deactivate`, `mobileactivation_get_activation_state`.
- `G:\Hacktivator\win-x64\ios.exe` is go-ios 1.0.0 (Go binary).
- Hacktivator's embedded `pymobiledevice3 7.0.5` and `ipsw-parser 1.5.0` are GPL; not bundled/used by TurboFlash.
- `C:\UMT\iphone_ramdisk_module\README_RAMDISK.md` documents a hardware-verified iPhone 6 (iOS 12.5.8) checkm8 SSH-ramdisk boot; iPad mini 2 ramdisks built but not hardware-tested.
- bootra1n ISO: SHA-256 `846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef`, 430,964,736 bytes, Void Linux 5.4.30_1 + checkra1n 0.10.1, hybrid MBR (EFI partition type 0xEF) + ISO9660.
- During `detect all` on this machine, an ADB device in `unauthorized` state was detected; no device operation was performed. USB disk 5 (ASMT 2115, G:) was detected; only dry-run validation was run.
- **Dynamic unpacking (2026-12-17):** UltimateSams dumped at ≈19.1 s after launch (`Ultimate Multi Tool - Samsung v1.2 (Online)`); QcFire dumped at ≈13.7 s while its `Forbidden Application Detected: usbipd:USBIP Device Host` warning was visible (threads frozen). Neither `usbipd` nor any QcFire/UMT check was bypassed or modified; the `usbipd` service was restarted after a test stop.
- **UltimateSams recovered ADB-enable AT sequence (`0x72a088`):** `AT+KSTRINGB=0,3` → `AT+DUMPCTRL=1,0` → `AT+DEBUGLVC=0,5` → `AT+SWATD=0` → `AT+ACTIVATE=0,0,0` → `AT+SWATD=1` → `AT+DEBUGLVC=0,5`. Implemented as experimental `samsung.enable_adb_at` / CLI `samsung enable-adb`.
- **UltimateSams recovered Android 16 flow (`0x72bc24`):** `ATE0` then 8 AT commands from table `0x7529c4` (`AT+SWATD=0`, `AT+DEVCONINFO`, `AT+VERSNAME=3,2,3`, `AT+FRPUNLCK=3,0,0` ×2, `AT+SWATD=0`, `AT+ACTIVATE=0,0,0`, `AT+SWATD=1`), checks `UNLOCK`/`UNLOCKED`, sends `+CAMEAUTO:0,OK\r\n\r\nOK\r\n`, then CAMEAUTO payloads staging `/data/log/adb.apk` + `/data/log/classes.dex` and `app_process ... Exploit`, waits for ADB, resets FRP via shell `dd if=/dev/zero of=/dev/block/by-name/frp | nc -lp 8080`. Documented; not yet reimplemented in TurboFlash.
- **QcFire recovered:** Fastboot/ADB unlock function `0x9a37a8` (`reboot bootloader`, `oem unlock`, `flashing unlock`, `oem device-name`, `oem device-imei`, diag props); EDL candidates `oem edl`/`reboot-edl`/`oem reboot-edl`/`power reset_to_edl`; sideload-host format; Firehose patterns; anti-tool check uses `USBIP`/`usbip*` strings.
- **QcFire EDL/Firehose/FRP (Phase 7):** recovered Firehose XML templates (VA table `0x16ece60`: getvar, power reset/reset_to_edl/reset_to_fastboot, erase full/by sector, program, patch, configure, read, nop), auth messages (`only nop and sig`, `validation is enabled`), FRP/MISC address/LUN validation (`FUN_009686a8`), loader discovery patterns, fastboot `erase:frp`. Native implementation added in `device/qcom_edl.py` with `edl_info` + `edl_frp_erase` operations and 21 tests (total 69 passed after Phase 8 UI/settings tests). Not hardware-tested; SLA/Mi Auth not bypassed; rawprogram/patch flashing not yet implemented.
- **New files:** `reverse-engineering/reports/qcom-edl-firehose-frp.md`, `extracts/QcFire/unpacked_ghidra/decompiled_firehose.c`, `decompiled_transport.c`, `device/qcom_edl.py`, `tests/test_qcom_edl.py`, `tests/test_samsung_sequence.py`, `tests/test_qualcomm_fastboot.py`, `scripts/dyn_dump.py`, `scripts/rebuild_pe.py`, `scripts/dynamic_xrefs.py`.
- **Phase 9 (2026-12-18):** MIT `LICENSE` (public release December 25, 2026), `THIRD_PARTY_NOTICES.md`, `.gitignore`; `core/paths.py` frozen resource helper; `manifests/tool_hashes.toml` + `core/trust.py` helper pinning (11 helpers: block/warn/missing/override) + CLI `trust verify`; Apple `prepare_dfu_driver` + driver preflight; 4 new vendor scaffolds (`plugins/generic_adb.py`: MediaTek, Unisoc, Xiaomi, Huawei; registry/UI/CLI/dashboard, 11 pages); v0.2.0 PyInstaller one-folder build with icon/version/`requireAdministrator` manifest; Inno Setup installer + portable ZIP + SHA256SUMS via `packaging/build.ps1`; unsigned dev artifacts with `packaging/sign.ps1` hooks; `pyproject.toml` dev/build extras + Ruff/Mypy config; pytest-qt UI integration tests + scaffold/trust tests (97 passed); `.github/workflows/ci.yml`; `scripts/clean_extract_artifacts.ps1` removed 1.2 GB local bootra1n extraction images; `git init` local repo. Packaged smoke test exit 0; Ruff/Mypy/compileall/pip check clean. Remote push and hardware verification remain open.
