# TurboFlash Capability Matrix (post-deep-dive)

Date: 2026-12-17 (updated after dynamic unpacking — see `dynamic-unpacking.md`)
Gate: Phase 1 exit artifact; capabilities updated from the unpacked images of UltimateSams.exe and QcFire.exe.

Risk legend: **Safe** = read-only/local; **Caution** = changes device or helper state; **Destructive** = wipes/alters device data or removable media, explicit confirmation required.
Confidence: based on decompilation, metadata, logs, and hardware notes in the three deep-dive reports.

## Samsung (`C:\UMTOnline\UltimateSams`)

| Operation | Backend | Transport | Prerequisites | Risk | Confidence |
|---|---|---|---|---|---|
| Detect Samsung devices | native | ADB, USB PnP, COM | bundled/system `adb`; PowerShell CIM | Safe | High (VID/PID/COM observed in logs) |
| List Samsung modem / PnP entries | native | USB PnP | none | Safe | High |
| Read info (AT, experimental; raw response shown) | native | COM (`pyserial`) | modem COM port; inferred `AT+DEVCONINFO` | Safe | Medium (AT command inferred; raw output preserved) |
| Enable ADB via recovered AT sequence (`enable_adb_at`) | native | COM | Samsung modem; explicit confirmation; experimental | Caution | Medium (sequence recovered verbatim from unpacked function `0x72a088`; hardware test pending) |
| AT console | native | COM | user-entered AT line | Caution | High transport, user-controlled payload |
| ADB devices / properties | native | ADB | USB debugging enabled | Safe | High |
| ADB reboot (system/recovery/download) | native | ADB | ADB authorized | Caution | High for system/recovery; medium for download |
| Android 16 exploit (AT table at `0x7529c4`, `+CAMEAUTO` payloads, `adb.apk`/`classes.dex` staging, `app_process`, `/dev/block/by-name/frp` reset) | documented, not implemented | Samsung modem COM + ADB | decoded code in `dynamic-unpacking.md`; hardware test required | Destructive | Medium (code recovered by dynamic unpacking; not yet ported) |
| 2024 USA, Open YouTube, Custom Link, Exynos/MTK/UART FRP, CSC, MDM, rooted boot, combination-firmware bypass | external/guided only | UltimateSams GUI | licensed UMT install; dongle/network as required | Destructive | Low–medium (not reimplemented) |
| Decode `FRPDATA.IMG` / `.xbp` / `libcore64.dll` | not supported | — | — | — | Unknown (encrypted containers) |

## Qualcomm (`C:\UMTOnline\QcFire`)

| Operation | Backend | Transport | Prerequisites | Risk | Confidence |
|---|---|---|---|---|---|
| Detect Qualcomm/Android devices | native | ADB, Fastboot, USB PnP | bundled/system `adb`, `fastboot` | Safe | High |
| Read info via ADB (`getprop` subset) | native | ADB | USB debugging enabled | Safe | High |
| Read info via Fastboot (`getvar all`) | native | Fastboot | bootloader/fastboot mode | Safe | High |
| Reboot (system/bootloader/recovery) | native | ADB or Fastboot | matching mode | Caution | High |
| Reboot to EDL (ADB `reboot edl`; Fastboot tries `oem edl` → `oem reboot-edl` → `reboot-edl`) | native (experimental) | ADB/Fastboot | device support | Destructive | Medium (candidate commands recovered from unpacked QcFire strings; per-device support unverified) |
| Detect sideload state | native | ADB | recovery sideload mode | Safe | High for state; sideload property reading not implemented |
| EDL info via Sahara + Firehose (`edl_info`) | native | USB 9008 (PyUSB) + vendor Firehose loader | WinUSB/libusb driver; signed loader for Sahara; SLA/Mi Auth not bypassed | Caution | Medium (protocol + recovered XML templates; mock-tested; hardware test pending) |
| Erase FRP partition via Firehose (`edl_frp_erase`) | native | USB 9008 + Firehose | loader/driver; GPT `frp` or manual sector range; CONFIRM + typed `ERASE_FRP`; backup first | Destructive | Medium (QcFire erase/read templates recovered; mock-tested; hardware test pending) |
| Rawprogram/patch firmware flashing, Samsung Reset FRP (EDL), Forensic, Disable Locks, Mi Anti Relock, Enable Diag (NO ROOT), Read Firmware | external/guided only | QcFire GUI / EDL | vendor Firehose loader + XML firmware, QcFire credits/online | Destructive | Low–medium (flashing not yet native) |
| Decode `.xbp`, `data.um*` | not supported | — | — | — | Unknown |

## Apple

| Operation | Backend | Transport | Prerequisites | Risk | Confidence |
|---|---|---|---|---|---|
| Detect DFU/recovery device | native | USB via `irecovery.exe -q` | libirecovery helper + driver | Safe | High (verified chain in README) |
| Detect normal-mode device / read info | native | USB via `ideviceinfo.exe -k` | libimobiledevice helper; trusted pairing | Safe | High |
| Read activation state | native | USB via `ideviceinfo.exe -k ActivationState` | trusted pairing | Safe | Medium (lockdown key standard; device untested here) |
| Boot checkm8 SSH ramdisk | native (Python port of verified `ramdisk.ps1`) | USB DFU + libusbK/WinUSB + irecovery + iproxy | Administrator, supported product, ramdisks present, helpers present | Caution | High for iPhone 6 per README; medium for iPad mini 2 (not hardware-tested) |
| SSH command on ramdisk | native | TCP 127.0.0.1 via `iproxy` + `paramiko` | ramdisk booted | Caution | High transport; hardware test needed |
| Reboot ramdisk/device | native | SSH `/sbin/reboot` | ramdisk booted | Caution | High transport |
| Deactivate activation (owner-authorized) | native | USB via `ctypes` → `imobiledevice.dll` (`mobileactivation_client_start_service`, `mobileactivation_deactivate`) | normal mode, trusted pair, explicit confirmation | Destructive | Medium (API path observed in Hacktivator metadata; not hardware-tested; no remote endpoints) |
| Hacktivator remote activation/backup workflow | not implemented | — | — | — | Unknown (method bodies encrypted, remote endpoints unknown) |
| Verify bootra1n ISO hash/format | native | local file | ISO at configured path | Safe | High (hash/MBR inspected) |
| Write bootra1n ISO to USB + read-back verify | native | raw physical disk I/O | Administrator, removable USB disk, typed confirmation | Destructive | High logic; mocked I/O tests; hardware write untested |

## Explicit non-goals / boundaries

- No bypassing UMT smart-card/dongle checks, UMT online credits, or Hacktivator obfuscation/anti-tamper.
- No redistribution of UMT binaries, `MSVCXR.dll`, Hacktivator binaries, bundled Python GPL packages, or Apple firmware/ramdisk images.
- No remote activation endpoints or TLS-validation-disabled HTTP calls.
- Apple activation and all FRP operations are restricted to devices the user owns or is authorized to service; destructive actions require confirmation and are logged.
- No flashing/wiping of user data until a verified protocol spec exists; v1 focuses on detection, info, mode control, verified Apple ramdisk flow, and USB media writing.
