# TurboFlash Implementation Specification (v1)

Date: 2026-12-17 (updated 2026-12-18 for standalone native ADB/Fastboot and removal of external fallback launchers)
Derived from: `samsung-deep-dive.md`, `qualcomm-deep-dive.md`, `apple-deep-dive.md`, `capability-matrix.md`.

> **Standalone update:** ADB and Fastboot are implemented natively over USB with PyUSB (`device/adb.py`, `device/fastboot.py`); no external `adb.exe`/`fastboot.exe` or UMT/Hacktivator fallback launchers are used. The `launch_*` operations and manifest path settings described below were removed. Remaining local helpers are Apple helper modules (`irecovery`, `gaster`, `iproxy`, `SetDfuDriver`, `ideviceinfo`, `idevice_id`, `imobiledevice.dll`, `ideviceinstaller.exe`), BobikA5 runtime helpers, and a local/source `libusb-1.0.dll`. The PyInstaller one-folder build intentionally bundles `libusb-1.0.dll` (LGPL-2.1, license at `packaging/libusb-1.0.COPYING` / packaged `_internal/licenses/`) collected by PyUSB's PyInstaller hook; source runs load the local copy from `Settings.usb_dll_dirs()`.

## 1. Runtime and dependencies

- Python >= 3.11 (development machine: Python 3.14.7), Windows 10/11.
- Runtime dependencies:
  - `PySide6` — Qt 6 UI (LGPL; dynamic linking).
  - `pyserial` — Samsung modem COM port access.
  - `paramiko` — SSH to booted Apple ramdisk.
  - `pyusb` — native USB ADB/Fastboot, Qualcomm EDL, MediaTek BROM/DA and Unisoc transport access (requires `libusb-1.0.dll` and a WinUSB/libusb-compatible interface driver; frozen builds bundle libusb from the build environment, source runs use local configured DLL dirs).
  - `cryptography` — Android-compatible ADB RSA key generation/signing (`~/.android/adbkey`).
- Dev dependencies: `pytest`.
- Standard library only for USB writer (`ctypes` Win32 API, PowerShell/CIM for disk enumeration), hashing, logging; Apple helper binaries and product-specific USB drivers run via subprocess/ctypes helpers where noted.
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
│  │  ├─ adb.py           # native USB ADB (RSA auth), getprop, shell, reboot
│  │  ├─ fastboot.py      # native USB Fastboot, getvar, flash/erase, reboot / oem edl
│  │  ├─ qcom_edl.py      # Qualcomm Sahara/Firehose EDL
│  │  ├─ qcom_package.py  # rawprogram/patch/sparse firmware package planner
│  │  ├─ mtk_brom.py      # MediaTek BROM/PreLoader/DA scaffold
│  │  ├─ mtk_scatter.py   # offline scatter parser
│  │  ├─ sprd_fdl.py      # Unisoc transport-only descriptor scaffold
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
| `adb_info` | Native USB ADB (`AdbClient`): list devices and read `getprop` keys for product/manufacturer/model/device/release/fingerprint/CSC via `shell:`. |
| `adb_reboot` | Input `target` in `system|recovery|download`; native USB ADB `reboot:<target>` service; confirmation. |
| `frp_guide` | Guide text summarizing observed UltimateSams flow and unsupported methods (external launcher removed); no guessed commands. |

## 5. Qualcomm plugin

| Op id | Behavior |
|---|---|
| `detect` | ADB devices + Fastboot devices + USB PnP matches for Qualcomm/Android (VID `05C6`, `18D1`, `04E8`) and `QDLoader`/`9008` names; classify ADB, SIDELOAD, FASTBOOT, EDL, NONE. |
| `adb_info` | Native USB ADB `getprop` subset for device info and bootloader/security patch; parse device banner/serial. |
| `fastboot_info` | Native USB Fastboot device list; `getvar:all` for selected serial (or first); parse `(bootloader) key: value`. |
| `reboot` | Input `mode` in `system|bootloader|recovery|edl` and transport `adb|fastboot`; confirmation; `edl` marked experimental. Fastboot EDL tries the recovered candidates `oem edl` → `oem reboot-edl` → `reboot-edl` and logs each attempt. |
| `edl_info` | Input `loader` (file/folder; required for Sahara), `memory` (auto/emmc/ufs). Opens PyUSB 9008 transport, uploads loader via Sahara if HELLO is received, waits for Firehose NOP ACK, configures eMMC→UFS auto, queries getvar `max-download-size`, `max-payload-size`, `serial`; returns memory/sector size/max payload/configure responses. |
| `edl_frp_erase` | Inputs `loader`, `lun` (0–5), `partition` (default frp), `memory`, optional `start_sector`+`num_sectors` manual range, optional `sector_size` 512/4096, `backup_dir`, `reset`, `verify`, `skip_backup`, `confirm=CONFIRM`, `erase_token=ERASE_FRP`. Reads GPT, backs up partition, sends recovered Firehose `<erase .../>`, optional read-back zero/FF check and `<power value="reset"/>`. |
| `edl_plan` | Auto-discover/select package candidates; offline rawprogram/patch/sparse/overlap/GPT validation; wipe-named candidates require `allow_wipe` (CLI `--allow-wipe`). |
| `edl_backup_partition` | Read-only GPT/manual-range partition backup with SHA-256. |
| `edl_flash_partition` | Back up and flash a raw or Android sparse image with GPT bounds/size checks, `CONFIRM` + `FLASH_<PARTITION>`, and streamed read-back verification (no 64 MiB skip). |
| `edl_flash_package` | Select a rawprogram/patch package, validate against live GPT, back up GPT/plan, program/patch/erase with streamed verification (`CONFIRM` + `FLASH_PACKAGE`). |
| `fastboot_frp_erase` / `fastboot_flash_partition` / `fastboot_unlock` | Native Fastboot FRP erase (`ERASE_FRP`), slot-aware partition flash (`FLASH_<PARTITION>`), and generic OEM/flashing unlock flow (`UNLOCK`) with unlock codes redacted; no code generation/bypass. |
| `edl_guide` | EDL entry guide from logs; explains loader/authentication boundaries and dropped QcFire flows (external launcher removed). |

## 6. Apple plugin

| Op id | Behavior |
|---|---|
| `detect` | `irecovery.exe -q` (DFU/recovery) + `idevice_id.exe -l` / `ideviceinfo.exe` for normal mode; merge results. |
| `device_info` | Read normal-mode fields via `ideviceinfo.exe -k`: DeviceName, ProductType, ProductVersion, BuildVersion, SerialNumber, UniqueDeviceID, ActivationState. |
| `prepare_dfu_driver` | Run `ramdisk.ps1 driver` to trust/stage the libusbK DFU driver package and save Apple WinUSB INF; requires Administrator. |
| `ramdisk_boot` | Python port of `ramdisk.ps1` boot: admin check, DFU wait, CPID validation, driver switch libusbK → gaster pwn + PnP PWND poll → Apple WinUSB → irecovery uploads/commands → iproxy → paramiko SSH poll. Inputs: `product`, `skip_pwn`, `ssh_port`, `timeouts`. Returns log path. |
| `ssh_command` | Input `command`, `ssh_port`; connect `root`/`alpine`; shortcuts `mount`, `reboot`; return stdout/stderr/exit status. |
| `activation_deactivate` | Load `imobiledevice.dll` from `G:\Hacktivator\win-x64` with `os.add_dll_directory`; `idevice_new` → `mobileactivation_client_start_service` → `mobileactivation_deactivate` → free. Destructive confirmation; never automatic. |
| `activation_bypass` | Offline A5 / local A4 sliver. A4 iOS 6.0–7.1.2: starts built-in `LocalSliverServer` on `127.0.0.1:<ephemeral>/sliver.php` (or uses explicit `service_url`), runs `A4Tethered\ideviceactivation.exe activate -s <url> -d`, then `ideviceactivation.exe state` (`Activated`/`FactoryActivated`). A5 iOS 8.0–10.2.1: build `downloads.28.sqlitedb` locally from bundled `assets/apple_bypass/hacktiv8_payload.sql` with `TARGET_PATH=/private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist`, load `patched.plist` by `ProductType/BuildVersion` from bundled 238-file zip or `patched_plist_dir` override, rm sidecars only for 10.3, `afcclient put patched.plist /Downloads/patched.plist` + `put downloads.28.sqlitedb /Downloads/downloads.28.sqlitedb`, verify `ls /Downloads` lists both, `idevicediagnostics.exe restart` ×2. iOS 10.3–10.3.4: same with container-path target and rm `-shm`/`-wal` before put, restart ×1. Poll `mobilegestalt ShouldHactivate` (`true`/`<true/>`; quick check + 45 s wait + 5×15 s retries). Optional opt-in `icloud_fix` (`fix_icloud=1`/`--fix-icloud`). `CONFIRM` + dry-run plan; missing `patched.plist` fails before device writes. |
| `icloud_fix` | Opt-in iCloud record fix. Read `UniqueChipID`/`UniqueDeviceID`; by default start `LocalICInfoServer` (`device/apple_icinfo.py`) on `0.0.0.0:18080` serving `/checkm8wifi.php?ucid=..&udid=..` with a 1140-byte `IC-Info.sisv` derived from `--ic-info-file`/`apple_ic_info_file` (`activation_record.plist`, raw `IC-Info.sisv`, or JSON record) or bundled `assets/apple_bypass/sliver_record.json`; build service base `http://<LAN-IP>:<port>/` (or use explicit `service_url` override); render `payload.sql` (`BACKEND_URL`/`TARGET_PATH` → `.../iTunes_Control/iTunes/IC-Info.sisv`), create temp SQLite `downloads.28.sqlitedb`, push via AFC, rm `-shm`/`-wal`, restart with `--udid`, wait `apple_reboot_wait` (90 s), optional final reboot + 2 s; record/report `ic_info_requests` and fail if 0 requests. `CONFIRM` + dry-run; temp DB deleted after push. |
| `activation_status` | Read-only: `ideviceinfo -k` ProductType/ProductVersion/BuildVersion/SerialNumber/UniqueDeviceID/UniqueChipID/ActivationState/IMEI + `idevicediagnostics mobilegestalt ShouldHactivate`; effective_activated = ActivationState==Activated or ShouldHactivate; optional `record_path` runs `verify_activation_record` against device UDID/serial. |
| `activation_record_verify` | Read-only validation of a user-supplied `activation_record.plist`: required keys, `AccountTokenSignature` RSA PKCS#1 v1.5/SHA-1 over `AccountToken` with `AccountTokenCertificate`, UDID/serial match, certificate expiry/not-before, X.509 chain anchored to a supplied trusted root (`root_cert`; without it `valid=false`/`root_anchored=false`), and `FairPlayKeyData` -> 1140-byte `IC-Info.sisv`; optional `export_ic_info` writes the derived file for `icloud_fix`. Cannot sign/install records. |
| `mobilegestalt_patch` | Mode B local transform: load MobileGestalt plist, set `CacheExtra["a6vjPkzcRjrsXmniFsm0dg"]=true` (ShouldHactivate), preserve CacheData/CacheVersion, write binary plist; backup `.bak` when input == output. |
| `fetch_tools` | Download pinned artifacts into `apple_tools_dir` with streaming SHA-256/size verification: PlumeSign v2.7.3 (`plumesign.exe`), primepwn Windows release (`primepwn_windows.zip` -> verified `primepwn/` extraction), CydiaWebviewModifier deb. Dry-run lists URLs/hashes/destinations; nothing bundled. |
| `sideload_ipa` | Inspect `.ipa` (Info.plist/bundle ID/version/Mach-O arch/signature flags), optionally sign with `plumesign sign --apple-id --udid <udid>` after `account devices` / `register-device`, then install via `ideviceinstaller -u <udid> -i <ipa>`. `sign=auto|none|plumesign`; confirm + dry-run. |
| `jailbreak_status` | Read-only: read ProductType/ProductVersion/BuildVersion/ActivationState/UDID; `plan_jailbreak` recommends Carbon web for 32-bit iOS 8.0-9.3.6 (EverPwnage primary for iOS 7.x; Aquila/g1lbertJB for iOS 5/6; Socket/MeridianFix for iOS 10; p0insettia plus for iPhone5 10.3.4); optional USB-SSH artifact check for untether/Cydia/Melder/dpkg/sshd/tar plus `ideviceinstaller -l` Cydia/Melder/EverPwnage app detection. |
| `jailbreak_prepare` | Confirm-gated: `method=auto|carbon|everpwnage`. Carbon (auto for 32-bit iOS 8.0-9.3.6): require activated state, return Safari steps for `http://carbon.sep.lol/` (tap Run, retry, Cydia appears, install `iocaste untether`, add OpenSSH/Zebra). EverPwnage (auto iOS 7.x or explicit): use local `ipa_path` or fetch/verify pinned EverPwnage IPA, validate bundle ID `com.lukezgd.everpwnage`, then sign/sideload; iOS 9 includes MIS/verification warning. |
| `dfu_status` | Read-only: probe DFU/recovery via irecovery, classify CPID/family/PWND, plan method (A4-era primepwn; A5/A5X/A6 external checkm8-a5 hardware; A7+ gaster/checkm8), report primepwn availability. |
| `dfu_pwn` | Confirm-gated: already-pwned success; A5/A6 refusal with external checkm8-a5 hardware guidance (RP2040/Pico, Arduino+USB Host Shield, Wii a5mate) and kDFU alternative; A7+ directs to `ramdisk_boot --pwn-only`; A4-era switches to libusbK and runs pinned `primepwn.exe` then verifies PWND. |
| `dfu_send_image` | Confirm-gated: validate local image + pwned DFU `PWND`, run pinned `primepwn.exe <image>` (A5/A6 unpacked boot_ibss sequence/boot_iboot handled by primepwn); log output and report family. |
| `deb_install` | Confirm-gated: inspect local `.deb` (ar/control fields) or fetch preset `cydia-webview` pinned deb; connect/upload over SSH root@127.0.0.1 (USB iproxy if needed) to `/tmp/tf-<pkg>.deb`, run `dpkg -i`, optional `killall -9 SpringBoard`, clean up file. |
| `iso_verify` | Validate bootra1n ISO exists, size, SHA-256 vs pinned manifest, hybrid MBR signature; return computed hash. |
| `usb_write` | Verify ISO, enumerate USB disks, require disk selection + confirm token, lock/dismount volumes, raw write, read-back SHA-256, report. |

**Apple DFU/jailbreak limits:** `ramdisk_boot` supports only `iPhone7,2`, `iPad4,4`, `iPad4,5`, `iPad4,6` with local ramdisk images. `jailbreak_prepare` implements Carbon web guidance (32-bit iOS 8.0-9.3.6) and EverPwnage sideload (explicit method/iOS 7.x); iOS 5/6/10/64-bit plans, p0insettia, and iocaste untether installation remain guide-only/manual. `dfu_pwn`/`dfu_send_image`: A4 uses primepwn; A5/A5X/A6 require external checkm8-a5 hardware; A7+ is routed to `ramdisk_boot --pwn-only`. Hardware validation for A4/A5/A6 DFU and iocaste/SSH remains pending. Mode A activation-record installation is not offered.

### Apple helper paths (manifest defaults)
- Ramdisk module root: `C:\UMT\iphone_ramdisk_module`
- `irecovery`: `tools\irecovery\irecovery.exe` (fallback `Library\irecovery.exe`)
- `gaster`: `drivers\gaster\win64\gaster.exe`
- `iproxy`: `Library\iproxy.exe`
- `SetDfuDriver`: `tools\SetDfuDriver.exe`
- Hacktivator helpers: `G:\Hacktivator\win-x64` (`ideviceinfo.exe`, `idevice_id.exe`, `imobiledevice.dll`, etc.)
- BobikA5 activation runtime: `E:\net48\net48\win-x64` (`afcclient.exe`, `idevicediagnostics.exe`, `ideviceinfo.exe`, `idevice_id.exe`, `ideviceactivation.exe`, `A4Tethered\ideviceactivation.exe`, `payload.sql` for the optional iCloud fix); `apple_activation_server = https://bobik.muror.qzz.io/`, `apple_reboot_wait = 90`; optional `patched_plist_dir` override. `manifests/tool_hashes.toml` pins 17 local helper files total (8 core incl. local/source `libusb-1.0.dll`, 7 BobikA5 files, 2 `ideviceinstaller.exe` copies). Optional IC-Info backend defaults are editable in Settings: `apple_ic_info_file = ""` (blank = bundled static record), `apple_ic_info_port = 18080`.
- Bundled offline assets: `assets/apple_bypass/hacktiv8_payload.sql`, `patched_plists.zip` (238 files / 38 ProductTypes, MIT hacktiv8), `HACKTIV8_LICENSE.txt`, `sliver_record.json` (gothrave/sliver static record). Bundled via `packaging/TurboFlash.spec`.
- bootra1n ISO: `D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso`
  - size `430964736`, sha256 `846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef`

## 6a. MediaTek / Unisoc operations

| Op id | Behavior |
|---|---|
| `mtk_scatter_info` | Offline SP Flash Tool scatter parser (CLI `mediatek scatter-info --scatter FILE`, UI file picker); reports partition entries; no device access. |
| `mtk_brom_info` / `mtk_da_info` / `mtk_backup_partition` / `mtk_write_partition` | Experimental BROM/PreLoader handshake, user-supplied DA upload/jump, XFLASH storage detection, eMMC/UFS GPT read, backup, and write with streamed read-back verification (no 64 MiB cap). Auth/SLA/DAA targets refused; NAND/NOR PMT partition tables are explicitly unsupported. |
| `sprd_transport_info` | Read-only Unisoc USB/COM descriptor reporting; no FDL commands sent. |
| `sprd_fdl_info` / `sprd_backup_partition` / `sprd_write_partition` | Explicit unsupported placeholders (CLI `unisoc fdl-info|backup-partition|write-partition`, UI dialogs); FDL1/FDL2 upload/storage/partition/flash protocol is not implemented; write enforces `CONFIRM` + `WRITE_<PARTITION>` first. |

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
python -m turboflash.cli detect all
python -m turboflash.cli detect apple
python -m turboflash.cli samsung read-info --port COM9
python -m turboflash.cli qualcomm adb-info
python -m turboflash.cli qualcomm fastboot-info
python -m turboflash.cli qualcomm edl-plan --package D:\firmware\package --select 1 --allow-wipe --dry-run
python -m turboflash.cli mediatek scatter-info --scatter D:\mtk\scatter.txt
python -m turboflash.cli unisoc fdl-info --dry-run
python -m turboflash.cli unisoc write-partition --partition boot --confirm CONFIRM --write-token WRITE_BOOT --dry-run
python -m turboflash.cli apple iso-verify
python -m turboflash.cli apple usb-disks
python -m turboflash.cli apple usb-write --disk N --iso PATH --confirm TOKEN --dry-run
python -m turboflash.cli apple activation-bypass --ios-version 10.3.4 --product-type iPhone5,1 --build-version 14G61 --confirm CONFIRM --dry-run
python -m turboflash.cli apple icloud-fix --confirm CONFIRM --dry-run
python -m turboflash.cli apple activation-status --root-cert D:\backup\AppleRootCA.pem
python -m turboflash.cli apple record-verify --record D:\backup\activation_record.plist --root-cert D:\backup\AppleRootCA.pem --export-ic-info IC-Info.sisv
python -m turboflash apple patch-gestalt --input MobileGestalt.plist --output MobileGestalt.patched.plist
python -m turboflash apple fetch-tools --dry-run
python -m turboflash apple sideload-ipa --ipa app.ipa --sign auto --confirm CONFIRM --dry-run
python -m turboflash apple jailbreak-status
python -m turboflash apple jailbreak-prepare --ipa EverPwnage-v2.0.3.ipa --confirm CONFIRM --dry-run
python -m turboflash apple dfu-status
python -m turboflash apple dfu-pwn --confirm CONFIRM --dry-run
python -m turboflash apple dfu-send-image --image pwnediBSS --confirm CONFIRM --dry-run
python -m turboflash apple deb-install --preset cydia-webview --confirm CONFIRM --dry-run
```

CLI prints JSON for machine-readable `detect`/`info`/`iso-verify` and returns non-zero on failure. Current CLI adds native ADB/Fastboot-backed operations, Qualcomm EDL/Fastboot flash/FRP/unlock, MediaTek BROM/DA, Unisoc transport scaffold and vendor guides; external fallback launch subcommands (`samsung launch-ultimate`, `qualcomm launch-qcfire`, `apple launch-hacktivator`, vendor `launch`) were removed.

## 9. UI

- Window title: `TurboFlash`.
- Left navigation (11 pages): Dashboard, Samsung, Qualcomm, Apple, MediaTek, Unisoc, Xiaomi, Huawei, Audit Log, Help & Safety, Settings. Settings exposes remaining helper paths, optional EDL/MediaTek/Unisoc libusb DLL folders, EDL/MediaTek defaults, Apple IC-Info file/port defaults, and Trusted helpers status; no external fallback launchers.
- Each platform page: status card (detect button, structured device summary), operations list (buttons with badges for Experimental / Confirmation), live log/progress area.
- Destructive operations open modal confirmation with typed token; experimental badge visible.
- Long-running operations run in a `QThread` worker; progress/log signals update UI; Cancel supported between steps (best-effort for blocking helper calls).

## 10. Tests

- Unit: models/risk confirmation; process runner argument safety; Samsung AT parser; Qualcomm getprop/getvar parsers; irecovery parser; ISO validation (using synthetic hybrid/non-hybrid files and pin mismatch); USB writer with fake RawDevice (write/lock/dismount/read-back/verify, confirmation failure, non-USB refusal, padding); Apple ctypes binding error paths with mock library; manifest hash check against real ISO if present; native USB fake-transport hardening (ADB/Fastboot/EDL/MediaTek); Unisoc placeholder CLI/UI; MediaTek scatter-info offline parser/wiring; Qualcomm `--allow-wipe` and multi-chunk streamed read-back verification; Apple activation-record root-chain/expiry validation; libusb bundle notice/license consistency.
- GUI smoke test under `QT_QPA_PLATFORM=offscreen` including new Settings fields (Unisoc libusb folder, IC-Info file/port).
- Hardware checklist (manual, owner-authorized devices): Samsung modem detection/AT read; Qualcomm ADB/Fastboot info; Apple DFU detection + ramdisk boot (iPhone 6), normal info; USB writer with a disposable USB drive.
