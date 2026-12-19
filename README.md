# TurboFlash

TurboFlash is a Windows multi-suite device servicing toolkit built with **Python + PySide6 (Qt 6)**. It is released as open source under the **MIT License** (see `LICENSE`; public release date **December 25, 2026**).

**Core platforms**

- **Samsung** — modem/COM detection, **native USB ADB**, experimental AT info/console, the recovered 7-command ADB-enable AT sequence, ADB info/reboot, and guides for observed UltimateSams FRP workflows.
- **Qualcomm** — **native USB ADB and Fastboot** (PyUSB, with RSA ADB authentication; no external `adb.exe`/`fastboot.exe`), Fastboot/EDL detection, info and mode switching, **native EDL (Sahara + Firehose) info**, **package planning/discovery**, **rawprogram/patch package flashing (with Android sparse images)**, **single-partition backup/flash**, **multi-LUN FRP backup + erase**, plus **Fastboot partition flash, FRP erase, and generic Fastboot OEM unlock**; guides for unsupported QcFire-specific flows.
- **Apple** - **native normal-mode access** over usbmux/lockdown (device info, AFC file transfer, diagnostics relay, installation_proxy IPA install, mobileactivation deactivate/activation), **native DFU/recovery USB transport** (PyUSB: DFU status/CRC uploads, recovery bulk uploads, iBoot commands) and a **native usbmux SSH tunnel** for the checkm8 SSH-ramdisk flow (iPhone 6 / iPad mini 2 with user-supplied ramdisk images), an offline A5 activation-lock payload flow with a built-in localhost `sliver.php` server for A4 (`activation_bypass`), an opt-in `icloud_fix` with a built-in LAN `checkm8wifi.php` backend serving `IC-Info.sisv`, post-activation jailbreak/root support (`fetch_tools`, `sideload_ipa` via native installation_proxy, `jailbreak_status`, `jailbreak_prepare` with **Dopamine v3.0.13 pinned IPA** rootless semi-untethered flow for supported iOS 15+ devices plus Carbon web flow for 32-bit iOS 8.0-9.3.6 and EverPwnage IPA fallback, `dfu_status`/`dfu_pwn`/`dfu_send_image` for A4/A5/A6 DFU handling, and optional `deb_install` for Cydia tweaks over SSH) with a **guided GUI jailbreak flow** on the Apple page, and a verified raw USB writer for the bootra1n ISO.

**Additional chipset/brand scaffolds**

- **MediaTek** — native ADB/Fastboot info, `mt*`/`ro.mediatek.platform` and `VID_0E8D` PreLoader/DA device detection, **experimental native BROM/PreLoader handshake + info**, **user-supplied DA upload (mtkclient-style SEND_DA/JUMP_DA + XFLASH sync)**, **storage-type detection (eMMC/UFS/NAND/NOR)**, **GPT partition backup/read/write via DA**, **offline SP Flash Tool scatter parser**; auth/SLA/DAA-protected targets are refused; BROM/META notes.
- **Unisoc** — native ADB/Fastboot info, Spreadtrum/Unisoc properties and `VID_1782` download-mode detection, **transport-only download-mode descriptor scaffold** (`sprd_transport_info`); FDL info/backup/write are explicit “not implemented” placeholders until a clean-room validated FDL specification exists; FDL/download-mode notes.
- **Xiaomi** — Xiaomi/Redmi/POCO detection, MIUI/MIUI-version info and Mi Account/anti-relock boundary notes.
- **Huawei** — Huawei/Honor detection, EMUI/MagicOS/HarmonyOS property info, `VID_12D1` detection and workflow bounds.

The reverse-engineering evidence behind each core capability lives in `reverse-engineering/reports/`; progress tracking is in `PLAN.md`.

> **Scope and safety:** only service devices you own or are authorized to repair. Destructive operations require explicit confirmation and are written to an audit log. TurboFlash does not bypass UMT dongle/online-credit checks, Mi Account/Mi Auth, SLA/DAA, QcFire anti-tool checks, or redistribute vendor binaries. Apple normal-mode, DFU/recovery, AFC, diagnostics, installation_proxy, mobileactivation and SSH-tunnel operations are implemented natively in Python; no external UMT/Hacktivator/BobikA5 helper folders or DLLs are required or launched. The Unisoc/Xiaomi/Huawei plugins remain detection/info/guide scaffolds; the MediaTek BROM/PreLoader/DA path is an experimental clean-room scaffold that refuses auth/SLA/DAA-protected targets and never bundles vendor DA binaries. Native ADB/Fastboot/DFU require a WinUSB/libusb-compatible driver bound to the device's USB interface.

## Requirements

- Windows 10/11 (64-bit), Python 3.11+ (developed on 3.14.7)
- Administrator rights for driver switching, checkm8 boot, and physical USB writes (the packaged executable embeds a `requireAdministrator` manifest)
- User-supplied inputs and optional local paths (all configured in Settings / `manifests/sources.toml`):
  - **Native ADB / Fastboot (PyUSB)**: a WinUSB/libusb-compatible driver bound to the device's ADB interface (`class 0xFF / subclass 0x42 / protocol 0x01`) or Fastboot interface (`0xFF / 0x42 / 0x03`). No external `adb.exe` or `fastboot.exe` is required. An Android-compatible RSA key is loaded from (or created at) `~/.android/adbkey`; accept the USB-debugging prompt on the device when first authorizing.
  - **Qualcomm EDL**: a user-supplied vendor Firehose loader for EDL Sahara mode (e.g. `prog_firehose_ddr.elf` / `prog_firehose_ddr.mbn`) and a WinUSB/libusb-compatible driver bound to the Qualcomm 9008 device. `pyusb` is installed by pip; source runs use `libusb-1.0.dll` from a system/optional configured DLL folder. The PyInstaller one-folder build bundles `libusb-1.0.dll` (LGPL-2.1; license copied to `_internal/licenses/libusb-1.0.COPYING`) from the build environment via PyUSB's hook.
  - **MediaTek BROM/PreLoader/DA scaffold** (optional, experimental): a user-supplied Download Agent file + load address (configured in Settings/CLI, not bundled), and a WinUSB/libusb driver for `VID_0E8D` BROM/DA USB devices or a COM port for PreLoader VCOM.
  - **Unisoc download-mode scaffold** (optional, experimental): a WinUSB/libusb driver for `VID_1782` USB download mode or a COM port; no FDL binary is required or bundled.
  - **Apple normal mode**: a paired device and the Windows Apple Mobile Device Service (installed with Apple Devices/iTunes) listening on `127.0.0.1:27015`, plus its existing pairing records in `%ProgramData%\Apple\Lockdown`. TurboFlash speaks usbmux, lockdown, AFC, diagnostics relay, installation_proxy and mobileactivation natively; no `idevice*`, `afcclient`, `imobiledevice.dll`, Hacktivator, UMT or BobikA5 helper files are needed.
  - **Apple DFU/recovery**: a WinUSB/libusb-compatible driver bound to the Apple DFU/recovery USB interface for native PyUSB control/bulk transfers. No `irecovery.exe`, `gaster.exe`, `SetDfuDriver.exe`, `iproxy.exe` or `ramdisk.ps1` helper script is required. Some checkm8 pwn stages require asynchronous libusb cancellation timing; use an externally pwned DFU device (`SkipPwn`) and reconnect it for native upload if native pwn reports that limitation.
  - **Apple ramdisk images (optional)**: user-supplied iOS 12 SSH-ramdisk image set (`iBSS.img4`, `iBEC.img4`, `devicetree.img4`, `ramdisk.img4`, `trustcache.img4`, `kernelcache.img4`, `logo.img4`) under `%LOCALAPPDATA%\TurboFlash\ramdisks\<ProductType>\` (or a custom `apple_ramdisk_dir`). Apple firmware/ramdisk images are never bundled or downloaded.
  - `%LOCALAPPDATA%\TurboFlash\apple_tools` (optional runtime-downloaded Apple jailbreak/sideload tools folder; can be overridden in Settings). `apple fetch-tools` downloads SHA-256/size-verified PlumeSign v2.7.3 (MIT), primepwn Windows release (GPL-3.0), the CydiaWebviewModifier deb (MIT), and Dopamine v3.0.13 IPA (MIT, rootless semi-untethered iOS 15+ jailbreak) only when you explicitly request it. PlumeSign signing requires an existing PlumeSign/PlumeImpactor account login; EverPwnage v2.0.3 (GPL-3.0) and Dopamine v3.0.13 IPA are cached here by `jailbreak-prepare`.
  - Bundled offline activation assets under `assets\apple_bypass\`: MIT-licensed hacktiv8 `hacktiv8_payload.sql` template + `patched_plists.zip` (238 per-ProductType/BuildVersion `patched.plist` files), the iCloud-fix SQL template derived from the same MIT hacktiv8 schema (`icloud_fix_payload.sql`), and the localhost sliver activation-record data (`sliver_record.json`). An optional Settings folder can override the plist corpus (`<ProductType>/<BuildVersion>/patched.plist`).
  - `D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso` (pinned SHA-256 `846f3c99...1348ef`)

No UMT, Hacktivator, BobikA5, Apple firmware, vendor loaders/DA/FDL binaries, or GPL Python packages are stored in this source repository. The frozen PyInstaller build bundles `libusb-1.0.dll` (LGPL-2.1) from the build environment as documented in `THIRD_PARTY_NOTICES.md`; source runs load a system/configured copy. All of the optional paths above can be overridden per user in **Settings**.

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

- **Dashboard** — single primary `Scan all devices` CTA, KPI strip (Connected devices, USB/EDL write capability, clickable Source health, Last activity with relative time), compact Core/Additional platform cards (capability status badge, short summary, capability chips, clickable documented-model count, scan status footer with secondary Open/ghost Scan), compact owner-authorization banner, and a full-width structured Environment table with status badges plus Copy/Open Folder icon actions.
- **Sidebar navigation** — grouped into Overview, Core Platforms, Additional Chipsets & Brands, and System sections with subtle dividers, active left-accent indicator, and hover states; the live Administrator status pill stays in the sidebar footer.
- **Platform pages** — colored device-mode status, operation cards with risk/backend badges and icons, inline success/error banners, live progress bar with cancel, and an activity log with Copy / Save / Clear. The application shell is a frameless window with a custom drag title bar, minimize/maximize/close controls, edge resizing, and the `assets/icon_purple.webp` sidebar logo. The default theme is the orange/purple Matrix Mode (dark and light themes remain selectable). The **Apple** page also includes **Open guided flow…** — a checklist-driven jailbreak dialog (activation → verified tools → Dopamine rootless IPA prepare for supported iOS 15+ devices, or Carbon web/EverPwnage IPA for legacy 32-bit devices → Cydia/Sileo/untether → OpenSSH → optional tweak) with live status refresh and confirmation-gated steps.
- **Audit Log** — full-text search, level filter (INFO/ERROR/WARN), copy, and open-folder.
- **Settings** - persisted per-user overlay (`%LOCALAPPDATA%\TurboFlash\settings.json`) for optional user paths (Apple ramdisk images folder, Apple tools folder for runtime-fetched PlumeSign/primepwn/Dopamine, optional patched-plist override folder, optional libusb DLL folders for EDL/MediaTek/Unisoc), Samsung COM/AT defaults, Qualcomm EDL loader/memory/backup/verify/reset defaults, MediaTek DA path/address/backup defaults, Apple ISO/SSH/timeout/activation-service/reboot-wait/IC-Info file/backend-port defaults, auto-scan, default dry-run, close confirmation, color theme (Matrix Mode default, Dark, Light), and the **Trusted helpers** panel (optional user-supplied pin entries; the Apple native backend needs no external helper pins, while runtime-fetched tools are verified against pinned SHA-256/size values in `device/apple_jailbreak.py`). Manifest defaults remain untouched; removed legacy path settings are ignored.
- **Help & Safety** — quick start, risk-level legend, Samsung/Qualcomm/Apple checklists, troubleshooting, and privacy/boundary notes.

Risky actions show a confirmation dialog; the USB writer has its own disk/ISO/token dialog.

## Native Apple backend and helper integrity

- Apple normal-mode operations use native Python usbmux/lockdown/AFC/diagnostics/installation_proxy/mobileactivation implementations (`device/apple_mux.py`), DFU/recovery uses native PyUSB descriptors/transfers (`device/apple_usb.py`), and the SSH tunnel is a native usbmux port forwarder (`device/apple_tunnel.py`). No Hacktivator/UMT/BobikA5 helper folders, DLLs, launchers or `ramdisk.ps1` scripts are referenced or executed.
- `manifests/tool_hashes.toml` contains no pinned external Apple helper binaries. Runtime-fetched jailbreak/sideload artifacts (PlumeSign, primepwn, EverPwnage, Dopamine, CydiaWebviewModifier) are SHA-256/size verified by metadata in `device/apple_jailbreak.py` when downloaded; optional user-supplied pin entries can still be added to the manifest and inspected in Settings or `trust verify`.
- **Apple -> Check Apple DFU USB access (`prepare_dfu_driver`)** verifies the native PyUSB/libUSB backend and reports the Windows DFU driver binding. No bundled certificate, driver staging script or external helper executable is used. `ramdisk_boot` then uses the native USB transport and native usbmux SSH tunnel; it requires Administrator rights for USB reset/boot handling and user-supplied ramdisk images.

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
python -m turboflash.cli samsung frp-unlock-at --port COM9 --confirm CONFIRM --frp-token FRP_AT --dry-run
python -m turboflash.cli samsung frp-unlock-at --port COM9 --confirm CONFIRM --frp-token FRP_AT --payload helper.dex --payload-kind dex --payload-sha256 <sha256>
python -m turboflash.cli samsung at --port COM9 --command "AT" --confirm CONFIRM
python -m turboflash.cli samsung adb-info
python -m turboflash.cli samsung guide

# Qualcomm
python -m turboflash.cli qualcomm adb-info
python -m turboflash.cli qualcomm fastboot-info
python -m turboflash.cli qualcomm reboot --transport adb --mode bootloader --confirm CONFIRM
python -m turboflash.cli qualcomm edl-info --loader "D:\firmware\prog_firehose_ddr.elf" --memory auto
python -m turboflash.cli qualcomm edl-plan --package "D:\firmware\package" --select 1
python -m turboflash.cli qualcomm edl-plan --package "D:\firmware\package" --select 1 --allow-wipe --dry-run
python -m turboflash.cli qualcomm edl-backup-partition --loader "D:\firmware\prog_firehose_ddr.elf" --partition frp --lun auto
python -m turboflash.cli qualcomm edl-flash-partition --loader "D:\firmware\prog_firehose_ddr.elf" --partition boot --image boot.img --confirm CONFIRM --flash-token FLASH_BOOT --dry-run
python -m turboflash.cli qualcomm edl-flash-package --package "D:\firmware\package" --select 1 --confirm CONFIRM --flash-token FLASH_PACKAGE --dry-run
python -m turboflash.cli qualcomm edl-frp-erase --loader "D:\firmware\prog_firehose_ddr.elf" --partition frp --confirm CONFIRM --erase-token ERASE_FRP
python -m turboflash.cli qualcomm edl-frp-erase --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli qualcomm fastboot-frp-erase --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli qualcomm fastboot-flash --partition boot --image boot.img --confirm CONFIRM --flash-token FLASH_BOOT --dry-run
python -m turboflash.cli qualcomm fastboot-unlock --method auto --confirm CONFIRM --unlock-token UNLOCK --dry-run
python -m turboflash.cli qualcomm frp-reset --transport auto --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli qualcomm frp-reset --transport auto --auto-edl --loader "D:\firmware\prog_firehose_ddr.elf" --confirm CONFIRM --erase-token ERASE_FRP --dry-run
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
python -m turboflash.cli apple activation-bypass --ios-version 10.3.4 --product-type iPhone5,1 --build-version 14G61 --confirm CONFIRM --dry-run
python -m turboflash.cli apple activation-bypass --ios-version 7.1.2 --confirm CONFIRM --dry-run
python -m turboflash.cli apple icloud-fix --confirm CONFIRM --dry-run
python -m turboflash.cli apple icloud-fix --ic-info-file "D:\backup\activation_record.plist" --local-port 18080 --confirm CONFIRM --dry-run
python -m turboflash.cli apple activation-status
python -m turboflash.cli apple record-verify --record "D:\backup\activation_record.plist" --root-cert "D:\backup\AppleRootCA.pem" --export-ic-info IC-Info.sisv
python -m turboflash.cli apple patch-gestalt --input MobileGestalt.plist --output MobileGestalt.patched.plist
python -m turboflash.cli apple fetch-tools --dry-run
python -m turboflash.cli apple fetch-tools --components dopamine
python -m turboflash.cli apple sideload-ipa --ipa "D:\ipa\app.ipa" --sign auto --confirm CONFIRM --dry-run
python -m turboflash.cli apple jailbreak-status
python -m turboflash.cli apple jailbreak-prepare --method dopamine --dry-run
python -m turboflash.cli apple jailbreak-prepare --ipa "D:\ipa\EverPwnage-v2.0.3.ipa" --confirm CONFIRM --dry-run
python -m turboflash.cli apple dfu-status
python -m turboflash.cli apple dfu-pwn --confirm CONFIRM --dry-run
python -m turboflash.cli apple dfu-send-image --image pwnediBSS --confirm CONFIRM --dry-run
python -m turboflash.cli apple deb-install --preset cydia-webview --confirm CONFIRM --dry-run

# Additional vendor scaffolds
python -m turboflash.cli mediatek adb-info
python -m turboflash.cli mediatek scatter-info --scatter "D:\mtk\MT6765_Android_scatter.txt"
python -m turboflash.cli mediatek brom-info --dry-run
python -m turboflash.cli mediatek brom-info
python -m turboflash.cli mediatek da-info --da "D:\mtk\da.bin" --da-addr 0x40000000 --dry-run
python -m turboflash.cli mediatek backup-partition --da "D:\mtk\da.bin" --da-addr 0x40000000 --partition frp --dry-run
python -m turboflash.cli mediatek write-partition --da "D:\mtk\da.bin" --da-addr 0x40000000 --partition boot --image boot.img --confirm CONFIRM --write-token WRITE_BOOT --dry-run
python -m turboflash.cli mediatek frp-erase --da "D:\mtk\da.bin" --da-addr 0x40000000 --partition frp --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli mediatek guide --json
python -m turboflash.cli unisoc fastboot-info
python -m turboflash.cli unisoc transport-info --dry-run
python -m turboflash.cli unisoc fdl-info --dry-run
python -m turboflash.cli unisoc backup-partition --partition frp --dry-run
python -m turboflash.cli unisoc write-partition --partition boot --confirm CONFIRM --write-token WRITE_BOOT --dry-run
python -m turboflash.cli xiaomi reboot --transport adb --mode recovery --confirm CONFIRM --dry-run
python -m turboflash.cli xiaomi guide
python -m turboflash.cli huawei frp-erase-vcom --port COM25 --loader xloader.img --loader-addr 0xF9800800 --fastboot-image fastboot.img --fastboot-addr 0x06800000 --confirm CONFIRM --erase-token ERASE_FRP --dry-run
python -m turboflash.cli huawei guide
```

CLI commands print a JSON object with `ok`, `message`, and `data`; exit code is 0 on success, 1 on failure (`trust verify` exits 1 if any helper is missing or blocking). Progress/log lines go to stderr.

## Operation summary

| Platform | Native operations | Guide |
|---|---|---|
| Samsung | `read_info_at` (experimental AT), `enable_adb_at` (recovered 7-command AT sequence, experimental), `frp_unlock_at` (CONFIRM + `FRP_AT`; persistent ATE0 + 8-command FRP table, token classification, optional local SHA-256 APK/DEX staging), `at_command` (advanced), `adb_info` (native USB ADB), `adb_reboot` (native USB ADB) | `frp_guide` |
| Qualcomm | `adb_info`, `fastboot_info`, `reboot` (native USB ADB/Fastboot, multi-candidate EDL), `edl_info` (Sahara + Firehose), `edl_plan` (package auto-discovery/selection + offline validation), `edl_backup_partition`, `edl_flash_partition` (raw/sparse, backup, verify), `edl_flash_package` (rawprogram/patch/sparse, live GPT validation, GPT backup), `edl_frp_erase` (LUN 0-5 scan or manual range, non-GPT errors), `fastboot_frp_erase`, `frp_reset` (unified router; explicit `auto_edl=1` opt-in), `fastboot_flash_partition`, `fastboot_unlock` (generic OEM/flashing flow) | `edl_guide` |
| Apple | `device_info`, `prepare_dfu_driver`, `ramdisk_boot`, `ssh_command`, `activation_deactivate` (owner-authorized), `activation_bypass` (Mode B: offline A5 payload / local A4 sliver, owner-authorized), `icloud_fix` (payload.sql + local checkm8wifi.php/IC-Info.sisv backend, owner-authorized), `activation_status` (Mode B ActivationState + ShouldHactivate), `activation_record_verify` (read-only record validation + IC-Info.sisv export; certificate expiry checked and chain must anchor to user-supplied `root_cert`), `mobilegestalt_patch` (Mode B plist helper), `fetch_tools` (pinned PlumeSign/primepwn/CydiaWebviewModifier/Dopamine IPA download), `sideload_ipa` (sign + install), `jailbreak_status` (plan + rootless/legacy artifacts/apps), `jailbreak_prepare` (Dopamine pinned IPA sideload for iOS 15+ / Carbon web iOS 8-9.3.6 / EverPwnage IPA sideload orchestration), `dfu_status`, `dfu_pwn`, `dfu_send_image` (A4/A5/A6 DFU handling), `deb_install` (Cydia tweak over SSH), `iso_verify`, `usb_write` | — |
| MediaTek | `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only), `mtk_scatter_info` (offline SP Flash Tool scatter parser, CLI/UI wired; no device access), `mtk_brom_info` (handshake + target/security flags), `mtk_da_info` (user-supplied DA upload/jump + XFLASH sync, storage type, eMMC/UFS GPT; NAND/NOR PMT explicitly unsupported), `mtk_backup_partition` (read-only, GPT), `mtk_write_partition` (experimental DA write, GPT bounds, `CONFIRM` + `WRITE_<PARTITION>`, streamed read-back verification with no size cap), `mtk_frp_erase` (user-supplied DA; GPT `frp` backup + streamed zero-fill + optional zero read-back; `CONFIRM` + `ERASE_FRP`; auth/SLA/DAA refused) | `guide` |
| Unisoc | `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only), `sprd_transport_info` (transport descriptors only), `sprd_fdl_info`/`sprd_backup_partition`/`sprd_write_partition` (explicit not-implemented placeholders wired to CLI/UI; write requires `CONFIRM` + `WRITE_<PARTITION>`; FDL1/FDL2 protocol unsupported) | `guide` |
| Xiaomi | `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only) | `guide` |
| Huawei | `adb_info`, `fastboot_info`, `reboot` (system/bootloader/recovery only), `frp_erase_vcom` (experimental user-supplied xloader/fastboot VCOM frame/CRC/ACK upload then Fastboot `erase frp`; `CONFIRM` + `ERASE_FRP`; no bundled loader/.uhl) | `guide` |

External fallback launch operations and CLI subcommands (`launch_ultimate`, `launch_qcfire`, `launch_hacktivator`, `launch_tool` / `* launch`) were removed in the standalone native-USB update.

Key limits from the deep dive:

- `UltimateSams.exe` and `QcFire.exe` are commercially packed, but both were **dynamically unpacked** from a late-attach memory dump of the running apps (`reverse-engineering/reports/dynamic-unpacking.md`). The unlocked code yielded the 7-command Samsung AT ADB-enable sequence (`0x72a088`), the Android 16 exploit AT table (`0x72bc24`), and QcFire Fastboot/EDL/sideload/diag command sites. The ADB-enable sequence is implemented as experimental `enable_adb_at`.
- QcFire EDL/Firehose/FRP: `reverse-engineering/reports/qcom-edl-firehose-frp.md` documents the recovered Firehose XML templates (read/erase/program/patch/configure/power/getvar), auth/loader flows, and GPT/FRP handling. TurboFlash implements a clean-room Python Sahara + Firehose client (`device/qcom_edl.py`), a package planner/sparse expander (`device/qcom_package.py`), and all EDL/Fastboot operations in the table above. **Not implemented:** QcFire EDL auth/SLA/Mi Auth bypass (not attempted), vendor unlock-code/token bypass, or QcFire's MSVCXR QLIB/EFS paths. **Hardware status:** EDL write/dump paths are protocol/mock-tested only and await validation on a Qualcomm EDL device with a signed Firehose loader; the Fastboot half was exercised on a locked Huawei P8 Lite ALE-L21 (negative/read-only paths only — Kirin 620 has no Qualcomm EDL).
- **Native ADB/Fastboot over USB** (`device/adb.py`, `device/fastboot.py`): implemented directly on PyUSB without `adb.exe`/`fastboot.exe`. Fastboot discovers interfaces `0xFF/0x42/0x03`, sends ASCII commands without NUL, parses `OKAY`/`FAIL`/`INFO`/`TEXT`/`DATA`, downloads/flashes partition images (with slot resolution and `max-download-size` rejection for oversized images), erases, runs `oem`/`flashing`/`reboot` commands, and tries `oem edl` → `oem reboot-edl` → `reboot-edl`. ADB discovers `0xFF/0x42/0x01`, frames 24-byte headers with checksums/magic, performs `A_CNXN`/`A_AUTH` token→signature→public-key authentication using `~/.android/adbkey` (generated with `cryptography` if missing), and runs `shell:`/`getprop`/`reboot:` services. Both are mock-transport tested only until validated on hardware with a WinUSB/libusb driver and an accepted ADB authorization prompt; `A_STLS` (wireless/TLS ADB) is not supported. Transport hardening includes shared PyUSB timeout detection (`device/usb_common.py`), interface-claim error/cleanup handling, Fastboot 64-byte command and preflight file-size checks with post-download timeout budgets, ADB framing/timeout/key-error handling, Firehose non-XML prefix/incomplete-response buffering and range validation, and MediaTek auth-status refusal plus XFLASH frame-size bounds; all are covered by fake-transport tests.
- The full Samsung Android 16 exploit (payload staging + `app_process` + FRP block reset) is not reimplemented; unsupported Samsung FRP methods remain guide-only.
- Hacktivator uses ConfuserEx-style method-body encryption; TurboFlash implements the evidenced `mobileactivation_deactivate`/activation API path natively over usbmux/lockdown/mobileactivation and does not use or bundle `imobiledevice.dll`, Hacktivator, UMT or BobikA5 helper files.
The offline A5/A4 activation-lock workflow was reconstructed from behavior analysis of a locally installed reference tool; `activation_bypass` now runs natively (AFC, diagnostics relay, native A4 activation exchange). **Verified on hardware:** iPad 2 (`iPad2,2`, iOS 9.3.5 build `13G36`, ECID `0x0000038b001a7d4e`) was activated on 2026-12-18 with the offline A5 flow (`ShouldHactivate=true`, `ActivationState=Activated` after reboot). iOS 8.0-10.2.1 uses 2 restarts; iOS 10.3-10.3.4 removes `-shm`/`-wal` and uses 1 restart; iOS 6.0-7.1.2 uses the native A4 activation exchange against the built-in localhost `sliver.php` server (or an explicit `service_url`). **iCloud fix** (`icloud_fix`) is opt-in and defaults to a built-in LAN HTTP backend exposing `/checkm8wifi.php?ucid=..&udid=..`: it derives a 1140-byte `IC-Info.sisv` from a user-supplied `activation_record.plist`/`IC-Info.sisv` file or the bundled static sliver record (`assets/apple_bypass/sliver_record.json`), serves it over TCP port 18080, pushes the rendered `downloads.28.sqlitedb` via native AFC, reboots and reports how many times the device fetched the endpoint. Apple's activation server returned an `FMIPLockChallenge` for the test Apple-ID-bound iPad, so a device-specific Apple-issued record cannot be fetched without an Apple ID/GSX unlock; the bundled static record is intended for iCloud-login repair testing and may need a working `activation_record.plist`/`IC-Info.sisv` override for a particular device. **Chosen activation path: Mode B** (offline A5 payload + MobileGestalt `ShouldHactivate=true`; local `mobilegestalt_patch` helper for local plist transforms). Mode A activation-record installation is not offered; `record-verify` remains a read-only validation/IC-Info.sisv export helper. hacktiv8/sliver data is attributed in `THIRD_PARTY_NOTICES.md`.
- bootra1n is written as a raw hybrid image; verification includes source SHA-256, MBR/ISO9660 validation, volume lock/dismount, and read-back SHA-256.
- **Post-activation jailbreak/root support (2026-12-18):** `device/apple_jailbreak.py` provides clean-room IPA inspection (Info.plist/bundle ID/Mach-O arch/signature flags), `.deb` ar/control metadata parsing, SHA-256 verified tool downloads/extraction, jailbreak/untether planning (EverPwnage for 32-bit iOS 7.0-9.3.6 with `aquila_7`/`everuntether`/`iocaste` untether selection, Aquila/g1lbertJB for iOS 5/6, Socket/MeridianFix for iOS 10, p0insettia plus for iPhone 5 10.3.4, iOS 9.1-9.3.4 JBMe4/Carbon notes), and DFU CPID planning. New Apple operations: `fetch_tools` (pinned PlumeSign v2.7.3 MIT, primepwn GPL-3.0 Windows release, CydiaWebviewModifier MIT deb, and Dopamine v3.0.13 IPA MIT into `apple_tools_dir`), `sideload_ipa` (PlumeSign sign with device registration + native AFC/installation_proxy install; dry-run/confirm), `jailbreak_status` (read-only plan + USB-SSH artifact and installed Cydia/Melder/EverPwnage/Dopamine app checks plus rootless `/var/jb` markers), `jailbreak_prepare` (Dopamine v3.0.13 IPA verify/sign/sideload for supported iOS 15+ devices - rootless semi-untethered with Sileo/Zebra under `/var/jb`, re-open Dopamine after each reboot; auto also guides Carbon web jailbreak at `http://carbon.sep.lol/` for 32-bit iOS 8.0-9.3.6 - run in device Safari, then install `iocaste untether` from Cydia on 9.3.5/9.3.6; explicit `method=everpwnage` still fetches/verifies/sideloads EverPwnage v2.0.3 IPA, with an iOS 9 verification warning), `dfu_status`/`dfu_pwn` (A4 primepwn from PC; A5/A5X/A6 external checkm8-a5 hardware detection/guidance; A7+ routes to native checkm8), `dfu_send_image` (primepwn A5/A6/A4 image upload to pwned DFU), and `deb_install` (SSH SFTP upload + `dpkg -i`, preset cydia-webview, optional respring). Tools are fetched at runtime, never bundled; GPL components remain external. **Real-device finding (iPad2,2 iOS 9.3.5):** PlumeSign login/device registration/signing succeeded, but installd rejected the signed EverPwnage IPA at 40% with `ApplicationVerificationFailed` (`0xe800800d`); syslog showed `online-auth-agent: MIS: Could not find device identity (-25300)` / `MIS: Auth agent contact failure`, matching the known iOS 9 sideload-verification limitation. Installing a WWDR G3 certificate profile and retrying did not help; Carbon web (Safari, no sideload) is therefore the preferred iOS 9 path.
- **Apple DFU/jailbreak limits:** `ramdisk_boot` only supports `iPhone7,2`, `iPad4,4`, `iPad4,5`, `iPad4,6` with local ramdisk images. `jailbreak_prepare` implements Dopamine v3.0.13 IPA verify/sign/sideload for supported iOS 15+ devices (arm64e iOS 15.0-17.3.1; A12/A13 up to 18.7.1 and 26.0-26.0.1; legacy arm64 up to 18.7.1), Carbon web guidance (32-bit iOS 8.0-9.3.6), and EverPwnage sideload (explicit method or iOS 7.x); iOS 5/6/10 plans, p0insettia, and iocaste untether installation remain guide-only/manual. Dopamine is semi-untethered and rootless: use Sileo/Zebra rootless packages instead of the legacy rootful Cydia tweak preset, and re-open Dopamine after every reboot. `dfu_pwn`/`dfu_send_image`: A4 uses primepwn; A5/A5X/A6 require external checkm8-a5 hardware; A7+ routes to `ramdisk_boot --pwn-only`. A4/A5/A6 DFU hardware validation and iocaste/SSH re-verification remain pending. `activation_record_verify` now requires a supplied trusted root CA (`--root-cert` / UI field) and checks certificate expiry/not-before; without a root the record is reported invalid/unanchored. Mode A activation-record install is not offered.
- **Apple guided jailbreak flow (GUI, 2026-12-19):** the Apple page now has an **Open guided flow…** dialog (`ui/apple_flow.py`, checklist helper `build_jailbreak_flow_steps`/`jailbreak_tools_inventory` in `device/apple_jailbreak.py`) that verifies activation (`activation_status`; Mode B only applies to the legacy 32-bit Apple flow), checks/fetches SHA-256-pinned tools, runs `jailbreak_prepare` (Dopamine v3.0.13 signing/sideload + on-device Jailbreak guidance for supported iOS 15+, Carbon web URL copy + Safari instructions for iOS 8-9.3.6, or EverPwnage v2.0.3 signing/sideload), polls `jailbreak_status` (Cydia/Melder/Dopamine/Sileo rootless app markers, SSH artifact paths incl. `/usr/bin/iocaste` and `/var/jb`, untether/rootless detection, OpenSSH, dpkg package `com.lukezgd.cydiawebviewmodifier`), guides iocaste/OpenSSH Cydia installs or Sileo/Zebra rootless OpenSSH, and installs the pinned CydiaWebviewModifier deb with optional respring for legacy rootful flows. Confirmation gates are preserved for every device-changing operation. `paramiko>=3.4,<4` is pinned because iOS 9 OpenSSH 6.7 only offers legacy `ssh-rsa` host keys (Paramiko 5.x refuses them). **Real iPad2,2 iOS 9.3.5 result:** Carbon web exploit ran in Safari after retries, Cydia appeared, OpenSSH was installed and SSH verified (`root`/`alpine`), and `iocaste untether` was installed by the user; live `jailbreak-status` verification/untether artifact check and optional tweak install remain pending when the device is reconnected.
- The Xiaomi plugin remains a read-only scaffold: detection via native USB ADB/Fastboot, Windows PnP USB entries and ADB properties, info, reboot/mode switching between system/bootloader/recovery, and workflow guides (including explicit Mi Auth/unlock-code boundary notes). Huawei adds an experimental native `frp_erase_vcom` path using **user-supplied local xloader/fastboot images** over the clean-room VCOM frame/CRC/0xAA-ACK protocol followed by Fastboot `erase frp`; fused `Kirin_*.uhl` loaders are unsupported and no vendor binary is bundled or downloaded. Their former external fallback launchers (QcFire / UltimateHST) were removed; unsupported vendor-specific flows remain unimplemented. No vendor binary redistribution is implemented.
- Unisoc/Spreadtrum has a **transport-only download-mode scaffold** (`sprd_fdl.py`, `plugins/unisoc.py`): PyUSB `VID 0x1782` / pyserial COM transport descriptor reporting via `sprd_transport_info`, and explicit "not implemented in this scaffold" placeholders for FDL info/backup/write wired to CLI (`unisoc fdl-info|backup-partition|write-partition`) and UI dialogs (write still enforces `CONFIRM` + `WRITE_<PARTITION>`). No guessed FDL1/FDL2 protocol commands are sent; no secure-boot/authentication bypass or vendor FDL binaries. The FDL protocol is explicitly unsupported.
- MediaTek has an **experimental clean-room BROM/PreLoader/DA scaffold** (`device/mtk_brom.py`, `device/mtk_scatter.py`, `plugins/mediatek.py`): public handshake `A0 0A 50 05` with complement/same-byte echo, BROM identification (`GET_HW_CODE`, `GET_BL_VER`, `GET_VERSION`, `GET_TARGET_CONFIG`), security-flag gate, DA upload (`SEND_DA`/`JUMP_DA`), XFLASH DA sync/storage detection (eMMC/UFS/NAND/NOR), eMMC/UFS GPT read, and DA `READ_DATA`/`WRITE_DATA` partition operations with streamed read-back verification for any size; offline SP Flash Tool scatter parser is wired to `mediatek scatter-info` CLI/UI (`mtk_scatter_info`); interactive package selection + destructive plan preview dialogs and Settings fields for DA path/address/backup/DLL dir. It is mock/protocol-tested only (hardware validation pending), requires a user-supplied DA file + load address, and deliberately refuses SLA/DAA/CERT/MEM-auth-protected targets (`0x1D0D` etc.) with no authentication bypass, exploit, or vendor DA redistribution. NAND/NOR PMT partition-table parsing and operations are explicitly unsupported; legacy DA, XML DA2, actual erase/FRP/format, scatter flashing, META, and preloader exploits are not implemented.
- Qualcomm/MediaTek UI offers interactive firmware-package candidate selection (`PackageSelectDialog`) backed by `discover_packages` instead of numeric selection, plus a read-only plan preview dialog shown before destructive confirmations. CLI `qualcomm edl-plan --allow-wipe` supports selecting wipe-named packages. Qualcomm read-back verification streams expected source vs read-back in chunks with no 64 MiB skip; `evaluate_patch_value` exists as a tested offline helper (plan validation remains strict), and additional rawprogram/patch tests cover validation.
- Documentation: `reverse-engineering/reports/mediatek-brom-da.md` and `reverse-engineering/reports/unisoc-fdl-scaffold.md` describe the scaffolds, protocol facts, auth refusal boundaries and pending hardware validation.

## Packaging (unsigned development artifacts with signing hooks)

**Dedicated executable build (Git Bash / MSYS2 / Cygwin / WSL on Windows):**

```bash
bash build.sh
bash build.sh --skip-tests --smoke-test
```

`build.sh` builds only the PyInstaller one-folder executable at `dist/TurboFlash/TurboFlash.exe`
(+ `dist/TurboFlash/_internal`) using `.venv/Scripts/python.exe` when present (or `--python PATH`),
runs the test suite first unless `--skip-tests` is given, regenerates icons when missing, and can run
the packaged `--smoke-test`. It requires a Windows Python interpreter (PyInstaller cannot cross-compile
a Windows `.exe` from Linux/macOS).

**PowerShell / cmd build script with the Tribewarez ASCII banner:**

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
powershell -ExecutionPolicy Bypass -File build.ps1 -SkipTests -SmokeTest
.\build.ps1 -SkipTests
build.cmd -SkipTests -SmokeTest
```

`build.ps1` (root) prints the Tribewarez ASCII art banner in the terminal (suppress with `-NoBanner`)
and performs the same dedicated exe build as `build.sh`: resolves `.venv\Scripts\python.exe` or
`-Python PATH`, verifies Windows Python + PyInstaller, runs tests unless `-SkipTests`, regenerates
icons if missing, cleans `dist\TurboFlash`/`build\TurboFlash`, runs PyInstaller on
`packaging\TurboFlash.spec`, prints the built `dist\TurboFlash\TurboFlash.exe` path + SHA-256, and
optionally runs `-SmokeTest`. `build.cmd` is a thin cmd.exe wrapper that invokes `build.ps1` with the
same arguments. All build scripts handle a temporarily locked `dist\TurboFlash` folder
(for example an open Explorer window or running helper/antivirus scan): they clear its
contents, build to a staging folder, and mirror the new files back instead of failing on
`Remove-Item`. For the full release pipeline (portable ZIP, Inno Setup installer, signing hooks,
`SHA256SUMS.txt`) use `packaging/build.ps1`:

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

Window/sidebar branding uses `assets/icon_purple.webp`. Legacy packaging icons are generated from `assets/turboflash.svg` with `python scripts/build_icon.py` (`assets/turboflash.png`, multi-size `assets/turboflash.ico`).

Smoke-test the packaged executable:

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
$p = Start-Process dist\TurboFlash\TurboFlash.exe -ArgumentList "--smoke-test" -PassThru -Wait
$p.ExitCode
```

The build uses `packaging/TurboFlash.spec`, `packaging/TurboFlash.manifest`, `packaging/version_info.txt`, and `packaging/installer.iss`. Bundled resources are discovered through `core/paths.py` (`resource_base`/`resource_path`) so the same code runs from source and from the frozen app; the per-user settings/audit files still live under `%LOCALAPPDATA%\TurboFlash`. The PyInstaller build also bundles `libusb-1.0.dll` (LGPL-2.1) discovered from the build environment and copies `packaging/libusb-1.0.COPYING` to `_internal/licenses/`.

## Tests, lint and CI

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
.\.venv\Scripts\python.exe -m compileall -q src
.\.venv\Scripts\python.exe -m pip check
```

Current suite: **244 passed** (includes native USB ADB/Fastboot fake-transport protocol and hardening tests: RSA key generation/signature/public blob, ADB auth token/signature/RSAPUBLICKEY flow, shell/getprop/reboot/wait, unauthorized/empty-device paths and Fastboot getvar/all/download/flash/slot/erase/EDL-candidate/error paths; Qualcomm Firehose program/patch/sparse/package planning/plugin flow tests with a fake EDL device, Fastboot flash/erase/unlock orchestration tests, MediaTek BROM/PreLoader handshake + DA upload/storage/GPT/read-write/scatter/fragmented-frame scaffold tests, Unisoc transport-only scaffold/placeholder tests, and UI dialog/settings tests for package selection, plan preview, and MediaTek defaults; Apple activation/Mode B/iCloud tests plus IPA/DEB inspection, verified download, primepwn extraction, sideload signing/install, jailbreak plan/untether status/prepare, A4/A5/A6 DFU planning/pwn/image upload and SSH .deb install tests; Unisoc placeholder CLI/UI/settings tests; MediaTek scatter-info CLI/plugin tests; Qualcomm --allow-wipe and multi-chunk streamed verification tests; Apple activation-record root-chain/expiry and libusb bundle notice/license tests). Coverage includes parsers, process execution (including large-output drain), ISO validation, USB writer behavior with a file-backed fake device, Apple helpers, helper hash pinning (`block`/`warn`/missing/override + CLI `trust verify`, 17 pinned helpers), `prepare_dfu_driver`, settings pinning + per-user overlay persistence, Samsung AT sequence, Qualcomm Fastboot/EDL protocol mocks, vendor scaffold detection/info/reboot/guide behavior (launch removal asserted in plugins and CLI parser), CLI smoke, offscreen Qt initialization/settings saving, and pytest-qt UI integration tests (operation runs, banners/logs/audit, dashboard refresh, app `--version`/`--smoke-test`).

GitHub Actions CI (`.github/workflows/ci.yml`) runs on `windows-latest` for pushes to `main`, pull requests, and manual dispatch: installs the package with dev/build extras, runs Ruff, Mypy, offscreen pytest with coverage, `compileall`, `pip check`, builds the app/ZIP/installer with `packaging/build.ps1 -SkipTests`, smoke-tests the packaged `TurboFlash.exe --smoke-test`, and uploads the unsigned artifacts + checksums.

## Hardware verification checklist

Run on owner-authorized devices only:

- [ ] Samsung modem appears on a COM port and `read-info` returns a raw response (AT response format may vary by model).
- [ ] Native USB ADB/Fastboot on authorized devices: bind a WinUSB/libusb driver to the ADB/Fastboot interface, verify `adb-info`/`fastboot-info`, accept the USB-debugging prompt (or pre-authorize `~/.android/adbkey`), and test reboot only on a device you can recover. Fastboot reads/flashes on a locked device should fail cleanly; repeat write tests only on unlocked/authorized hardware.
- [ ] Qualcomm EDL (requires a Qualcomm test device, e.g. P8 Lite ALE-L04 with a matching signed loader/package): install a libusb/WinUSB driver for PID 9008, test `edl-info`, `edl-plan`, `edl-backup-partition`, then `edl-frp-erase` / `edl-flash-partition` / `edl-flash-package` only on an authorized device with backups. Huawei P8 Lite ALE-L21 (Kirin 620) has no Qualcomm EDL mode.
- [ ] Qualcomm Fastboot: on a locked Huawei P8 Lite ALE-L21 confirm read-only info, dry-runs, and rejection/failure reporting for `fastboot-flash`, `fastboot-frp-erase`, `fastboot-unlock`; repeat success paths only on an unlocked/authorized device.
- [ ] USB image writing with a disposable USB drive; boot on a compatible Mac/PC and confirm read-back hash.
- [ ] Apple DFU detection, one-time `prepare_dfu_driver`, and ramdisk boot (iPhone 6 verified by `README_RAMDISK.md`; iPad mini 2 untested on hardware).
- [ ] Normal-mode Apple info and `mobileactivation_deactivate` on an authorized test device with backups.
- [ ] bootra1n USB write with a disposable USB drive; boot on a compatible Mac/PC and confirm read-back hash.
- [ ] MediaTek scaffold on an authorized MediaTek device (BROM test point/volume keys or PreLoader): WinUSB/libusb or VCOM driver, user-supplied matching DA + load address; start with `mediatek brom-info` (read-only security flags) → `da-info` → `backup-partition` → `write-partition` only after backups. Expect auth/SLA/DAA-protected targets to be refused.
- [ ] Unisoc transport-only scaffold: `unisoc transport-info --dry-run` and real descriptor reporting on an authorized device in download mode; FDL info/backup/write placeholders should report not-implemented without sending protocol bytes. Xiaomi/Huawei detection/info/guides only; no external fallback launcher, native flashing or unlock.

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

TurboFlash source is released under the MIT License (`LICENSE`). See `THIRD_PARTY_NOTICES.md` for runtime and build dependencies. Runtime dependencies are installed via pip and keep their own licenses (PySide6 — LGPL-3.0; pyserial — BSD; paramiko — LGPL-2.1; pyusb — BSD; cryptography — Apache-2.0/BSD). UMT binaries, Qualcomm `MSVCXR.dll`/QLIB, Hacktivator binaries, Apple ramdisk images, vendor Firehose/DA/FDL binaries, and GPL packages bundled inside Hacktivator (`pymobiledevice3`, `ipsw-parser`) are not part of this repository and must not be redistributed without checking their terms.
