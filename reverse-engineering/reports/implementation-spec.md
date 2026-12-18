# TurboFlash Implementation Specification (v1)

Date: 2026-12-17
Derived from: `samsung-deep-dive.md`, `qualcomm-deep-dive.md`, `apple-deep-dive.md`, `capability-matrix.md`.

## 1. Runtime and dependencies

- Python >= 3.11 (development machine: Python 3.14.7), Windows 10/11.
- Runtime dependencies:
  - `PySide6` — Qt 6 UI (LGPL; dynamic linking).
  - `pyserial` — Samsung modem COM port access.
  - `paramiko` — SSH to booted Apple ramdisk.
- Dev dependencies: `pytest`.
- Standard library only for USB writer (`ctypes` Win32 API, PowerShell/CIM for disk enumeration), subprocess runners, hashing, logging.
- Not bundled: `pymobiledevice3` / `ipsw-parser` (GPL), UMT binaries/DLLs, Hacktivator binaries, Apple ramdisk images.

## 2. Package layout

```text
G:\projects\TurboFlash
├─ pyproject.toml
├─ PLAN.md
├─ README.md
├─ manifests\sources.toml
├─ src\turboflash\
│  ├─ __init__.py
│  ├─ __main__.py
│  ├─ app.py
│  ├─ cli.py
│  ├─ core\
│  │  ├─ models.py        # enums/dataclasses: DeviceMode, DeviceSummary, OperationSpec, OperationResult
│  │  ├─ audit.py         # timestamped file + in-memory audit log
│  │  ├─ process.py       # safe subprocess runner (no shell=True), timeouts, cancellation
│  │  ├─ settings.py      # source paths, tool paths, ISO pin
│  │  └─ workflow.py      # OperationContext, progress/log callbacks, risk/confirmation helpers
│  ├─ device\
│  │  ├─ adb.py           # devices, getprop, reboot
│  │  ├─ fastboot.py      # devices, getvar, reboot / oem edl
│  │  ├─ windows.py       # CIM USB/COM/PnP discovery, admin check, disk queries
│  │  └─ apple.py         # irecovery -q parsing, ideviceinfo fields, ctypes activation binding
│  ├─ plugins\
│  │  ├─ base.py          # Plugin protocol/base class
│  │  ├─ samsung.py
│  │  ├─ qualcomm.py
│  │  ├─ apple.py
│  │  └─ registry.py
│  ├─ usb\
│  │  └─ writer.py        # disk enumeration, ISO validation, lock/dismount, raw write, read-back verify
│  └─ ui\
│     ├─ main_window.py
│     ├─ pages.py         # Dashboard + Samsung + Qualcomm + Apple pages
│     ├─ workers.py       # QThread operation worker + signals
│     └─ dialogs.py       # confirmation, AT input, disk selection
├─ tests\
└─ reverse-engineering\   # evidence and reports (not packaged)
```

## 3. Core contracts

### `OperationSpec`
```python
@dataclass(frozen=True)
class OperationSpec:
    id: str
    title: str
    description: str
    plugin: str
    risk: RiskLevel          # SAFE | CAUTION | DESTRUCTIVE
    backend: BackendKind     # NATIVE | EXTERNAL | GUIDE
    requires_confirmation: bool = False
    experimental: bool = False
```
Every operation is registered by its plugin. UI and CLI call the same `plugin.run(op_id, ctx)`.

### `OperationContext`
- `progress(percent: int, message: str)`
- `log(line: str)`
- `is_cancelled() -> bool`
- `input: dict[str, str]` (e.g., `at_command`, `ssh_command`, `iso_path`, `disk_number`, `confirm_token`)
- `dry_run: bool`

### `OperationResult`
- `ok: bool`, `message: str`, `data: dict`, `evidence: list[str]` (commands run/log paths).

### Safety rules
- Never use `shell=True`; pass argument lists.
- Destructive operations require an explicit confirmation token from UI dialog or CLI `--confirm`; results are refused otherwise.
- All commands, detections, and results are appended to the audit log at `%LOCALAPPDATA%\TurboFlash\logs\audit-YYYYMMDD.log` and shown in the UI.
- No silent elevation; report "requires administrator" when needed.

## 4. Samsung plugin

> **Update after dynamic unpacking (2026-12-17):** `enable_adb_at` is now implemented. It sends the recovered 7-command sequence (`AT+KSTRINGB=0,3`, `AT+DUMPCTRL=1,0`, `AT+DEBUGLVC=0,5`, `AT+SWATD=0`, `AT+ACTIVATE=0,0,0`, `AT+SWATD=1`, `AT+DEBUGLVC=0,5`) with per-command raw logs, confirmation, dry-run, and stop-on-failure; see `dynamic-unpacking.md`.

| Op id | Behavior |
|---|---|
| `detect` | ADB devices + Samsung PnP/COM entries (`VID_04E8`); classify mode (ADB, Normal/Modem, Download/unknown, None). |
| `enable_adb_at` | Input `port` (default first Samsung modem COM) + `confirm=CONFIRM`. Sends the recovered 7-command AT sequence; returns each raw response; stops on transport error. Experimental; hardware test pending. |
| `read_info_at` | Input `port` (default first Samsung modem COM). `serial.Serial(port, 115200, timeout=0.5)`, flush, send `AT\r\n`, then `AT+DEVCONINFO\r\n`, read for ~2 s, parse generic `key: value` tokens, always return/show raw text. Experimental. |
| `at_command` | Input `port`, `command`; prepend `AT` if missing, append `\r\n`, return raw response. Caution. |
| `adb_info` | `adb devices -l`; for each Samsung device `adb -s <serial> shell getprop <key>` for product/manufacturer/model/device/release/fingerprint/CSC. |
| `adb_reboot` | Input `target` in `system|recovery|download`; run `adb -s <serial> reboot [target]`; confirmation. |
| `launch_ultimate` | Start `C:\UMTOnline\UltimateSams\UltimateSams.exe` with cwd; optional fallback only. |
| `frp_guide` | Guide text summarizing observed UltimateSams flow and what requires the external tool; no guessed commands. |

## 5. Qualcomm plugin

| Op id | Behavior |
|---|---|
| `detect` | ADB devices + Fastboot devices + USB PnP matches for Qualcomm/Android (VID `05C6`, `18D1`, `04E8`) and `QDLoader`/`9008` names; classify ADB, SIDELOAD, FASTBOOT, EDL, NONE. |
| `adb_info` | `getprop` subset for device info and bootloader/security patch; parse `adb devices -l`. |
| `fastboot_info` | `fastboot devices`; `getvar all` for selected serial (or first); parse `(bootloader) key: value`; handle stderr-only fastboot output. |
| `reboot` | Input `mode` in `system|bootloader|recovery|edl` and transport `adb|fastboot`; confirmation; `edl` marked experimental. Fastboot EDL tries the recovered candidates `oem edl` → `oem reboot-edl` → `reboot-edl` and logs each attempt. |
| `edl_info` | Input `loader` (file/folder; required for Sahara), `memory` (auto/emmc/ufs). Opens PyUSB 9008 transport, uploads loader via Sahara if HELLO is received, waits for Firehose NOP ACK, configures eMMC→UFS auto, queries getvar `max-download-size`, `max-payload-size`, `serial`; returns memory/sector size/max payload/configure responses. |
| `edl_frp_erase` | Inputs `loader`, `lun` (0–5), `partition` (default frp), `memory`, optional `start_sector`+`num_sectors` manual range, optional `sector_size` 512/4096, `backup_dir`, `reset`, `verify`, `skip_backup`, `confirm=CONFIRM`, `erase_token=ERASE_FRP`. Reads GPT, backs up partition, sends recovered Firehose `<erase .../>`, optional read-back zero/FF check and `<power value="reset"/>`. |
| `launch_qcfire` | Fallback launcher for `QcFire.exe`. |
| `edl_guide` | EDL entry guide from logs; explains loader/credit requirements; no flashing. |

## 6. Apple plugin

| Op id | Behavior |
|---|---|
| `detect` | `irecovery.exe -q` (DFU/recovery) + `idevice_id.exe -l` / `ideviceinfo.exe` for normal mode; merge results. |
| `device_info` | Read normal-mode fields via `ideviceinfo.exe -k`: DeviceName, ProductType, ProductVersion, BuildVersion, SerialNumber, UniqueDeviceID, ActivationState. |
| `ramdisk_boot` | Python port of `ramdisk.ps1` boot: admin check, DFU wait, CPID validation, driver switch libusbK → gaster pwn + PnP PWND poll → Apple WinUSB → irecovery uploads/commands → iproxy → paramiko SSH poll. Inputs: `product`, `skip_pwn`, `ssh_port`, `timeouts`. Returns log path. |
| `ssh_command` | Input `command`, `ssh_port`; connect `root`/`alpine`; shortcuts `mount`, `reboot`; return stdout/stderr/exit status. |
| `activation_deactivate` | Load `imobiledevice.dll` from `G:\Hacktivator\win-x64` with `os.add_dll_directory`; `idevice_new` → `mobileactivation_client_start_service` → `mobileactivation_deactivate` → free. Destructive confirmation; never automatic. |
| `iso_verify` | Validate bootra1n ISO exists, size, SHA-256 vs pinned manifest, hybrid MBR signature; return computed hash. |
| `usb_write` | Verify ISO, enumerate USB disks, require disk selection + confirm token, lock/dismount volumes, raw write, read-back SHA-256, report. |
| `launch_hacktivator` | Optional external fallback launcher; no automation. |

### Apple helper paths (manifest defaults)
- Ramdisk module root: `C:\UMT\iphone_ramdisk_module`
- `irecovery`: `tools\irecovery\irecovery.exe` (fallback `Library\irecovery.exe`)
- `gaster`: `drivers\gaster\win64\gaster.exe`
- `iproxy`: `Library\iproxy.exe`
- `SetDfuDriver`: `tools\SetDfuDriver.exe`
- Hacktivator helpers: `G:\Hacktivator\win-x64` (`ideviceinfo.exe`, `idevice_id.exe`, `imobiledevice.dll`, etc.)
- bootra1n ISO: `D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso`
  - size `430964736`, sha256 `846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef`

## 7. USB writer contract (`turboflash.usb.writer`)

1. `enumerate_usb_disks()` → list of `UsbDisk(number, model, serial, size_bytes, bus_type, is_system, is_boot, volumes)`.
   - Source: PowerShell CIM (`Win32_DiskDrive` where `InterfaceType='USB'`) + `Get-Disk`/`Get-Partition` for system/boot flags and drive letters.
   - Refuse if `number == 0`/system/boot or bus type is not USB.
2. `validate_iso(path, expected_sha256, expected_size)` → `IsoInfo(sha256_ok, size_ok, is_hybrid, size)`.
   - Raw write requires MBR signature `0x55AA` and valid partition entry; if not hybrid, refuse raw write with explanation.
   - If hash mismatch: allow only when caller passes `allow_unverified=True`; UI requires extra checkbox and displays both hashes.
3. `write_iso(iso, disk, confirm_token, progress, verify=True, dry_run=False)`:
   - Confirmation token must equal the target disk serial (or last 6 chars) or explicit `ERASE:<disk_number>` from dialog.
   - Open `\\.\PhysicalDriveN` with `CreateFileW(GENERIC_READ|GENERIC_WRITE, FILE_SHARE_READ|FILE_SHARE_WRITE, OPEN_EXISTING)`.
   - Lock and dismount all volumes with drive letters on the disk via `DeviceIoControl` (`FSCTL_LOCK_VOLUME`, `FSCTL_DISMOUNT_VOLUME`), retrying briefly.
   - Read source in 1 MiB chunks; pad final chunk to 512-byte boundary; `WriteFile` via ctypes; update progress.
   - `FlushFileBuffers`; close and reopen read-only (or reuse handle) to read back `len(iso)` bytes, compute SHA-256; compare to source hash. Close volume handles.
   - Dry-run performs all validation and returns the plan without opening the physical drive.
   - Testability: writer accepts a `RawDevice` abstraction; real implementation `WindowsPhysicalDrive`; tests use `FileRawDevice` backed by a temporary file.

## 8. CLI

```text
python -m turboflash                      # launch PySide6 UI
python -m turboflash detect [samsung|qualcomm|apple|all]
python -m turboflash samsung read-info --port COM9
python -m turboflash qualcomm info [--transport adb|fastboot]
python -m turboflash apple detect
python -m turboflash apple iso-verify [path]
python -m turboflash apple usb-disks
python -m turboflash apple usb-write --disk N --iso PATH --confirm TOKEN [--dry-run]
```

CLI prints JSON for machine-readable `detect`/`info`/`iso-verify` and returns non-zero on failure.

## 9. UI

- Window title: `TurboFlash`.
- Left navigation: Dashboard, Samsung, Qualcomm, Apple, Audit Log, Settings (read-only path display + external fallbacks).
- Each platform page: status card (detect button, structured device summary), operations list (buttons with badges for Experimental / Confirmation), live log/progress area.
- Destructive operations open modal confirmation with typed token; experimental badge visible.
- Long-running operations run in a `QThread` worker; progress/log signals update UI; Cancel supported between steps (best-effort for blocking helper calls).

## 10. Tests

- Unit: models/risk confirmation; process runner argument safety; Samsung AT parser; Qualcomm getprop/getvar parsers; irecovery parser; ISO validation (using synthetic hybrid/non-hybrid files and pin mismatch); USB writer with fake RawDevice (write/lock/dismount/read-back/verify, confirmation failure, non-USB refusal, padding); Apple ctypes binding error paths with mock library; manifest hash check against real ISO if present.
- GUI smoke test under `QT_QPA_PLATFORM=offscreen`.
- Hardware checklist (manual, owner-authorized devices): Samsung modem detection/AT read; Qualcomm ADB/Fastboot info; Apple DFU detection + ramdisk boot (iPhone 6), normal info; USB writer with a disposable USB drive.
