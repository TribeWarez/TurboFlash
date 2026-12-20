# TurboFlash Capability Matrix (post-deep-dive)

Date: 2026-12-18 (updated for standalone native USB ADB/Fastboot, Qualcomm real flashability, MediaTek/Unisoc scaffolds and fallback-launcher removal — see `dynamic-unpacking.md`, `qcom-edl-firehose-frp.md`, `mediatek-brom-da.md`, `unisoc-fdl-scaffold.md`)
Gate: Phase 1 exit artifact; capabilities updated from the unpacked images of UltimateSams.exe and QcFire.exe.

Risk legend: **Safe** = read-only/local; **Caution** = changes device or helper state; **Destructive** = wipes/alters device data or removable media, explicit confirmation required.
Confidence: based on decompilation, metadata, logs, and hardware notes in the three deep-dive reports.

## Samsung (`C:\UMTOnline\UltimateSams` recovery reference; no external launcher)

| Operation | Backend | Transport | Prerequisites | Risk | Confidence |
|---|---|---|---|---|---|
| Detect Samsung devices | native | **native USB ADB (PyUSB)**, USB PnP, COM | WinUSB/libusb driver for ADB interface; PowerShell CIM | Safe | High (VID/PID/COM observed in logs) |
| List Samsung modem / PnP entries | native | USB PnP | none | Safe | High |
| Read info (AT, experimental; raw response shown) | native | COM (`pyserial`) | modem COM port; inferred `AT+DEVCONINFO` | Safe | Medium (AT command inferred; raw output preserved) |
| Enable ADB via recovered AT sequence (`enable_adb_at`) | native | COM | Samsung modem; explicit confirmation; experimental | Caution | Medium (sequence recovered verbatim from unpacked function `0x72a088`; hardware test pending) |
| AT console | native | COM | user-entered AT line | Caution | High transport, user-controlled payload |
| ADB devices / properties | native | **native USB ADB (PyUSB + RSA auth)** | USB debugging enabled; authorization prompt accepted | Safe | High (mock-transport tested; hardware pending) |
| ADB reboot (system/recovery/download) | native | **native USB ADB (PyUSB + RSA auth)** | ADB authorized | Caution | High for system/recovery; medium for download |
| Android 16 exploit (AT table at `0x7529c4`, `+CAMEAUTO` payloads, `adb.apk`/`classes.dex` staging, `app_process`, `/dev/block/by-name/frp` reset) | documented, not implemented | Samsung modem COM + ADB | decoded code in `dynamic-unpacking.md`; hardware test required | Destructive | Medium (code recovered by dynamic unpacking; not yet ported) |
| 2024 USA, Open YouTube, Custom Link, Exynos/MTK/UART FRP, CSC, MDM, rooted boot, combination-firmware bypass, UltimateSams launcher | not implemented (guide only) | — | — | Destructive | Low–medium (not reimplemented; external launcher removed) |
| Decode `FRPDATA.IMG` / `.xbp` / `libcore64.dll` | not supported | — | — | — | Unknown (encrypted containers) |

## Qualcomm (`C:\UMTOnline\QcFire` recovery reference; no external launcher)

| Operation | Backend | Transport | Prerequisites | Risk | Confidence |
|---|---|---|---|---|---|
| Detect Qualcomm/Android devices | native | **native USB ADB/Fastboot (PyUSB)**, USB PnP | WinUSB/libusb driver for ADB `0xFF/0x42/0x01` / Fastboot `0xFF/0x42/0x03` interfaces | Safe | High (mock-transport tested; hardware pending) |
| Read info via ADB (`getprop` subset) | native | **native USB ADB (PyUSB + RSA auth)** | USB debugging enabled; authorization accepted | Safe | High (mock-transport tested; hardware pending) |
| Read info via Fastboot (`getvar all`) | native | **native USB Fastboot (PyUSB)** | bootloader/fastboot mode | Safe | High (mock-transport tested; hardware pending) |
| Reboot (system/bootloader/recovery) | native | **native USB ADB or Fastboot** | matching mode | Caution | High |
| Reboot to EDL (ADB `reboot edl`; Fastboot tries `oem edl` → `oem reboot-edl` → `reboot-edl`) | native (experimental) | **native USB ADB/Fastboot** | device support | Destructive | Medium (candidate commands recovered from unpacked QcFire strings; per-device support unverified) |
| Detect sideload state | native | **native USB ADB** | recovery sideload mode | Safe | High for state; sideload property reading not implemented |
| EDL info via Sahara + Firehose (`edl_info`) | native | USB 9008 (PyUSB) + vendor Firehose loader | WinUSB/libusb driver; signed loader for Sahara; SLA/Mi Auth not bypassed | Caution | Medium (protocol + recovered XML templates; mock-tested; hardware test pending) |
| Plan/discover firmware package (`edl_plan`) | native | local files only | package folder; multiple candidates require explicit `select`; wipe-named variants need `allow_wipe` | Safe | High logic; mock-tested (XML/sparse/path/overlap/GPT rules) |
| Back up partition over EDL (`edl_backup_partition`) | native | USB 9008 + Firehose | loader/driver; GPT name (LUN 0–5 auto) or manual range | Safe (read-only) | Medium (protocol mock-tested; hardware pending) |
| Flash one partition over EDL (`edl_flash_partition`) | native (experimental) | USB 9008 + Firehose | raw or Android sparse image; GPT bounds + size checks; backup first; `CONFIRM` + `FLASH_<PARTITION>` | Destructive | Medium (program/patch/sparse protocol mock-tested; hardware pending on Qualcomm device) |
| Flash rawprogram/patch package over EDL (`edl_flash_package`) | native (experimental) | USB 9008 + Firehose | selected rawprogram/patch XML set; multi-LUN live GPT validation; sector-size check; sparse RAW/FILL expansion; GPT+plan backup; `CONFIRM` + `FLASH_PACKAGE` | Destructive | Medium (recovered program/patch templates + mock tests; hardware pending) |
| Erase FRP partition via Firehose (`edl_frp_erase`) | native (experimental) | USB 9008 + Firehose | loader/driver; GPT `frp` scanning LUN 0–5 (`lun=auto`) or manual sector range; CONFIRM + typed `ERASE_FRP`; backup first; never auto-erases persist/misc | Destructive | Medium (QcFire erase/read templates recovered; mock-tested incl. multi-LUN; hardware pending) |
| Erase FRP via Fastboot (`fastboot_frp_erase`) | native (experimental) | Fastboot | unlocked/permissive bootloader for success; `CONFIRM` + `ERASE_FRP`; formats `OKAY`/`FAILED (remote: ...)` | Destructive | High transport; ALE-L21 locked negative path testable only |
| Flash partition via Fastboot (`fastboot_flash_partition`) | native (experimental) | Fastboot | unlocked bootloader; slot a/b/all optional; `CONFIRM` + `FLASH_<PARTITION>` | Destructive | High transport; locked-device rejection path only until unlocked device |
| Unlock bootloader with generic Fastboot flow (`fastboot_unlock`) | native (experimental) | Fastboot (ADB→bootloader reboot option) | `CONFIRM` + typed `UNLOCK`; captures `unlocked`/`secure`/`get_unlock_ability`; tries `flashing unlock`, then legacy `oem unlock [code]` (code optional user-supplied); waits for device prompt; rechecks `unlocked`; never generates/bypasses codes | Destructive | Medium: generic/vendor-authorized only; no EDL unlock framework; QcFire Xiaomi `data.um3`/efisp path not reimplemented |
| Samsung Reset FRP (EDL), Forensic, Disable Locks, Mi Anti Relock, Enable Diag (NO ROOT), Read Firmware, SLA/Mi Auth/VIP loader bypass, QcFire launcher | not implemented (guide only) | — | — | Destructive | Low–medium (not clean-room native or auth-gated; external launcher removed) |
| Decode `.xbp`, `data.um*` | not supported | — | — | — | Unknown |

## MediaTek (native experimental BROM/PreLoader/DA scaffold; mock/protocol-tested, hardware pending)

| Operation | Backend | Transport | Prerequisites | Risk | Confidence |
|---|---|---|---|---|---|
| Detect MediaTek devices / ADB & Fastboot info / reboot | native | **native USB ADB/Fastboot (PyUSB)**, USB PnP | WinUSB/libusb driver for ADB/Fastboot interfaces | Safe/Caution | High (existing scaffold; native USB mock-tested) |
| BROM/PreLoader handshake + target/security info (`mtk_brom_info`) | native (experimental) | USB bulk VID `0x0E8D` (PyUSB/libusb) or PreLoader VCOM COM (pyserial) | BROM/PreLoader mode; driver; read-only | Safe | Medium (public handshake `A0 0A 50 05`, complement/same-byte echo; mock-tested; hardware pending) |
| DA upload/jump + XFLASH sync + storage type + GPT (`mtk_da_info`) | native (experimental) | USB/COM BROM → DA re-enumeration | user-supplied matching DA file + load address; refuses SLA/DAA/CERT/MEM-auth targets; no vendor DA bundled | Caution | Medium (SEND_DA/JUMP_DA, XFLASH framing `0xFEEEEEEF`/sync `0x434E5953`, GET_*_INFO, GPT via READ_DATA; mock-tested; hardware pending) |
| Back up MediaTek partition (`mtk_backup_partition`) | native (experimental) | DA XFLASH `READ_DATA` | same as DA info; eMMC/UFS GPT partition | Safe (read-only) | Medium (mock-tested; hardware pending) |
| Write MediaTek partition (`mtk_write_partition`) | native (experimental) | DA XFLASH `WRITE_DATA` | same as DA info; GPT bounds/size validation; backup first; optional read-back verify; `CONFIRM` + `WRITE_<PARTITION>` | Destructive | Medium (mock-tested; hardware pending; auth/SLA/DAA targets refused) |
| Offline SP Flash Tool scatter parsing (`mtk_scatter_info`, CLI `mediatek scatter-info`, UI picker) | native | local file | scatter text file | Safe | High parser logic; wired offline op; no flashing/device access |
| Legacy DA, XML/DA2 protocol, NAND/NOR PMT parsing, scatter flashing, actual erase/FRP/format, META, preloader exploits, SLA/DAA auth bypass, UltimateMTK launcher | not implemented / explicitly unsupported (guide only) | - | - | - | Out of scope; external fallback launcher removed; NAND/NOR PMT explicitly marked unsupported in UI/CLI/guide |

## Unisoc / Spreadtrum (transport-only scaffold; FDL protocol not implemented)

| Operation | Backend | Transport | Prerequisites | Risk | Confidence |
|---|---|---|---|---|---|
| Detect Unisoc devices / ADB & Fastboot info / reboot | native | **native USB ADB/Fastboot (PyUSB)**, USB PnP | WinUSB/libusb driver for ADB/Fastboot interfaces | Safe/Caution | High (existing scaffold; native USB mock-tested) |
| Download-mode transport descriptor info (`sprd_transport_info`) | native (experimental) | USB VID `0x1782` (PyUSB/libusb) or COM (pyserial) | download mode/COM port; WinUSB/libusb driver; read-only descriptors only, no protocol bytes sent | Safe | Medium (transport mock-tested; hardware pending) |
| FDL info/backup/write (`sprd_fdl_info`, `sprd_backup_partition`, `sprd_write_partition`; CLI `unisoc fdl-info|backup-partition|write-partition` + UI dialogs) | scaffold placeholders | - | write enforces `CONFIRM` + `WRITE_<PARTITION>` before returning explicit not-implemented error | Caution/Destructive | Explicitly unsupported until clean-room validated FDL1/FDL2 spec; no auth bypass/vendor FDL; Unisoc module launcher removed |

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
| Activation-lock bypass (`activation_bypass`, Mode B: offline A5 + local A4 sliver, owner-authorized) | native orchestration + local BobikA5 helpers + bundled hacktiv8/sliver data | USB normal mode via `afcclient.exe`, `idevicediagnostics.exe`, `ideviceactivation.exe`/`A4Tethered`; built-in localhost `sliver.php` for A4 | `bobik_win` pinned helpers; bundled `assets/apple_bypass`; `CONFIRM`; iOS 6.0–10.3.4; no remote payload server | Destructive | High for iPad2,2 iOS 9.3.5 offline A5 flow (hardware-verified twice: `ShouldHactivate=true`, `ActivationState=Activated`); A4 local sliver and other iOS versions mock-tested only |
| iCloud record fix (`icloud_fix`, opt-in owner-authorized) | native orchestration + local BobikA5 helpers + built-in LAN `checkm8wifi.php` backend (`device/apple_icinfo.py`) | USB normal mode via `afcclient.exe` + `idevicediagnostics.exe`; LAN HTTP from device to PC:18080 | `bobik_win` `payload.sql`; `CONFIRM`; UCID/UDID; 1140-byte `IC-Info.sisv` from activation_record.plist/raw file/bundled static sliver record; device on same LAN + firewall inbound port; or external `--service-url` | Destructive | Medium-High: local backend served IC-Info once to real iPad2,2 and rebooted; iCloud login UI confirmation pending; Apple-ID-locked device cannot fetch fresh Apple-issued record (Albert returned FMIPLockChallenge) |
| Activation status (`activation_status`) | native (read-only) | USB normal mode via `ideviceinfo.exe` + `idevicediagnostics.exe` | `bobik_win` pinned helpers | Safe | High (hardware-tested on iPad2,2 iOS 9.3.5) |
| Activation record verify / IC-Info export (`activation_record_verify`, read-only helper) | native local validation | local file | `activation_record.plist` (XML/binary) + user-supplied trusted root CA (`root_cert`) | Safe | High (synthetic signed records + chain/expiry tests; requires supplied root, no Apple root bundled; not an activation path) |
| MobileGestalt plist patch (`mobilegestalt_patch`, Mode B) | native local helper | local file | MobileGestalt cache plist | Safe | High (unit-tested; deployment via A5 offline payload hardware-verified) |
| Fetch jailbreak/sideload tools (`fetch_tools`) | native downloader + SHA-256 verification | HTTPS to GitHub releases + local tools dir | `apple_tools_dir`, pinned hashes/sizes | Caution | High (unit/mock tested; downloads verified at runtime; nothing bundled) |
| IPA sideload/signing (`sideload_ipa`) | native orchestration (PlumeSign sign + `ideviceinstaller`) | USB normal mode + PlumeSign/Apple ID account online | signed/unsigned IPA, `CONFIRM`, PlumeSign account login + ideviceinstaller helper | Destructive | High logic (mock-tested; hardware sideload pending) |
| Jailbreak/untether status & prepare (`jailbreak_status`, `jailbreak_prepare`) + guided GUI flow (`ui/apple_flow.py`) | native planning + USB-SSH artifact/package check + installed-app detection + Carbon web guidance / pinned IPA sideload; Qt guided dialog orchestrating status/prepare/fetch/deb | normal mode USB + Safari (Carbon) + optional USB SSH (`iproxy` root/alpine) | activated 32-bit iOS 8.0–9.3.6 (Carbon web, no sideload); iOS 7.x or optional EverPwnage sideload with PlumeSign/ideviceinstaller, `CONFIRM` | Destructive | High: real iPad2,2 iOS 9.3.5 ran Carbon → Cydia → OpenSSH (SSH verified) → `iocaste` untether installed; GUI flow unit-tested; hardware re-verify/tweak install pending reconnect |
| A4/A5/A6 DFU handling (`dfu_status`, `dfu_pwn`, `dfu_send_image`) | native planning + primepwn orchestration + external-hardware PWND check | USB DFU (libusbK driver switch) + primepwn | A4 via primepwn; A5/A5X/A6 requires external checkm8-a5 hardware; pwned DFU image file; `CONFIRM` | Caution | Medium (protocol/unit mocked; A4/A5/A6 hardware validation pending) |
| Cydia tweak install (`deb_install`) | native SSH SFTP + `dpkg -i` | USB/Wi-Fi SSH root@127.0.0.1 port via iproxy (root/alpine) | jailbroken device with OpenSSH, `.deb` or cydia-webview preset, `CONFIRM` | Destructive | Medium (mock SSH tests; hardware pending) |
| Hacktivator remote activation/backup workflow | not implemented | — | — | — | Unknown (method bodies encrypted, remote endpoints unknown) |
| Verify bootra1n ISO hash/format | native | local file | ISO at configured path | Safe | High (hash/MBR inspected) |
| Write bootra1n ISO to USB + read-back verify | native | raw physical disk I/O | Administrator, removable USB disk, typed confirmation | Destructive | High logic; mocked I/O tests; hardware write untested |

## Explicit non-goals / boundaries

- No bypassing UMT smart-card/dongle checks, UMT online credits, Hacktivator obfuscation/anti-tamper, Qualcomm SLA/Mi Auth/VIP loader authentication, MediaTek SLA/DAA/CERT/MEM-auth protections or BROM exploits, Unisoc secure-boot/authentication, or vendor bootloader unlock codes/tokens; no device-specific EDL unlock blob deployment (e.g. QcFire's Xiaomi `data.um3`/efisp flow). No vendor MediaTek DA/preloader or Unisoc FDL binaries are bundled or redistributed.
- No redistribution of UMT binaries, `MSVCXR.dll`, Hacktivator binaries, bundled Python GPL packages, Apple firmware/ramdisk images, or vendor Firehose/DA/FDL binaries. External fallback launchers (`UltimateSams.exe`, `QcFire.exe`, `UltimateMTK.exe`, `UltimateHST.exe`, Unisoc module executables, `Hackt1vator.exe`) were removed and are never invoked; Xiaomi/Huawei and dropped vendor-specific flows remain guide-only/not implemented.
- ADB and Fastboot are native PyUSB implementations (RSA ADB authentication via an Android-compatible `~/.android/adbkey`); they do not bypass device authorization prompts, SLA/DAA/secure-boot authentication, or bootloader locks.
- The `activation_deactivate` binding uses no remote endpoints. `activation_bypass` A5 builds its payload DB locally from the bundled hacktiv8 template + `patched_plist` corpus and pushes both via AFC; A4 runs against the built-in localhost `sliver.php` server (or an explicit `service_url` override). `icloud_fix` defaults to a built-in LAN HTTP backend (`0.0.0.0:18080/checkm8wifi.php`) serving a locally-derived 1140-byte `IC-Info.sisv`; only an explicit external `service_url` or explicit external A4 sliver override contacts a remote service. TurboFlash implements no TLS-validation bypass.
- Apple activation and all FRP operations are restricted to devices the user owns or is authorized to service; destructive actions require confirmation and are logged.
- Flashing/writing is limited to explicitly experimental, confirmation/token-gated native paths (Qualcomm EDL/Fastboot, MediaTek BROM/DA scaffold, Apple USB media writer); unverified protocols, protected/authenticated targets, and vendor-binary redistribution remain out of scope.
