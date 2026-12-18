# Qualcomm / QcFire Deep-Dive

Date: 2026-12-17
Scope: `C:\UMTOnline\QcFire` (QcFire v14.5 per logs)
Method: PE triage, string/import extraction, asset-format inspection, log analysis, Ghidra headless.

## Artifact inventory

| Artifact | Size | SHA-256 | Notes |
|---|---:|---|---|
| `QcFire.exe` | 62,375,936 | `57a9f418bf0aabc106a77847d08e00c3a6f39c757ef70bd2d54578389ff680a6` | x86 PE, timestamp 2026-12-04, packed/protected |
| `MSVCXR.dll` | 7,459,840 | `858d9faa2d410567d6dc455060c49983a7457674d96668d6c90b9da2c8220570` | x86 PE, 1,818 exports, Qualcomm QLIB/EFS library |
| `XiaomiBootPatch\Redmi_Y3.xbp` | 37,144 | `acb0570a24b176a591a8f28d74d2e782b39f9d7f6c010081c321a090d3d5ae8f` | `UMTBOXSW` container |
| `data\data.um2` | 42,834,276 | see `inventory.json` | Password-protected 7z archive (empty password rejected) |
| `data\data.umt` | 81,087 | see `inventory.json` | Magic `@UMTLDR` |
| `data\data.dat` | 29,347 | see `inventory.json` | ZIP containing `dummy.dat` |
| `adb.exe`, `fastboot.exe` | 5,937,152 / 1,630,208 | see `inventory.json` | Bundled Android platform helpers |

Full hashes/metadata for all 273 collected files: `reverse-engineering/inventory.json`.

## Binary triage

### `QcFire.exe`

- PE32 (x86), image base `0x400000`, entry point RVA `0x361b9a2`, size of image `0x7160000`.
- Imports include `kernel32`, `user32`, `advapi32`, `shell32`, `setupapi`, `gdiplus`, `winhttp`, `MSVCXR.DLL`.
- Section layout is characteristic of a commercial packer/protector:
  - `CODE`, `DATA`, `BSS`, `.idata`, `.tls`, `.rdata`, and `.TC:` have `SizeOfRawData = 0` (virtual-only).
  - `.TC:` is a 35,524,128-byte virtual executable region with no file bytes.
  - `.kb%` holds 512 raw bytes; `.1~~` is a 62,002,176-byte raw, high-entropy (7.926) executable section containing the entry point.
- The packer stub contains readable Win32 API names, but application strings such as `Reset FRP`, operation prompts, etc. are not present in cleartext. A raw ASCII/UTF-16 string sweep found 213,882 mostly packed/random strings and no product-level UI strings.
- **Assessment (inferred):** the original application code is compressed/encrypted inside `.1~~` and/or virtualized in `.TC:`. Ghidra can import the file and analyze the unpacking stub/imports, but cannot recover high-level workflow logic from the packed image alone.

### `MSVCXR.dll`

Despite the generic name, this is **not** the protector. It is a large Qualcomm library:

- PE32 (x86), imports only standard Win32/CRT DLLs.
- 1,818 named exports with `QLIB_*` and `QEMMCLib_*` prefixes, including:
  - `QEMMCLib_ReadEmmcImage`, `QEMMCLib_UploadEmmcImage`
  - `QLIB_BackupNVFromMobileToQCN`, `QLIB_BackupCEFS_Legacy`, `QLIB_BackupCEFS_Alternate`
  - `QLIB_AbortEFS_Operation`, `QLIB_AbortSW_DownloadOperation`
- String references include Qualcomm diagnostics (e.g. `Parse_XO_FACTORY_Cal_Log`) and compressed-resource helpers.
- **Assessment (observed):** QcFire uses Qualcomm's QLIB/EFS API surface for EFS/NV/QCN backup and EDL-related operations. The exact call sites are hidden by QcFire's packing. QLIB/`MSVCXR.dll` is proprietary and must not be redistributed by TurboFlash.

## Asset and container formats

### `UMTBOXSW` container (`.xbp`, `FRPDATA.IMG`)

Both QcFire `.xbp` files and UltimateSams `FRPDATA.IMG` share the same header:

```text
0x000  "UMTBOXSW"                         (8 bytes)
0x008  fe ff ff ff ff ff ff 7f           (8 bytes, sentinel / max value)
0x010..0x117  zero padding
0x118  "@UMTBOX@"                         (8 bytes marker)
0x120  4 bytes   likely CRC32/seed/ID (unique per file)
0x124  4 bytes   constant 40 26 66 66 = 0x66662640
0x128  4 bytes   constant 00 10 00 00 = 0x1000
0x12c  4 bytes   constant 08 00 00 00 = 0x0008
0x130  4 x u32   constant 1,1,1,1
0x140  u32       type/version (4 in FRPDATA.IMG, 4 in Redmi_Y3.xbp)
0x144  u32       entry count (2 in FRPDATA.IMG, 1 in Redmi_Y3.xbp)
0x148  u32       table/record count (0x31 in FRPDATA.IMG, 0x09 in Redmi_Y3.xbp)
0x14c..         high-entropy bytes (hashes/keys/indexes)
0x4000..        high-entropy payload region
```

- `FRPDATA.IMG` is 200,984 bytes: header/padding up to `0x4000`, followed by dense high-entropy data with zero gaps at `0x5000` and `0x11000`-`0x12000`, then one 20,000-byte block around `0x2b000`.
- `Redmi_Y3.xbp` is 37,144 bytes: header/padding up to `0x4000`, then ~7,400 bytes of high-entropy payload.
- **Inferred:** the file stores encrypted/compressed device-specific patches or FRP/firmware descriptors. The exact cipher/compression is not established; `libtest.dll` in UltimateSams is an LZ4 library, so LZ4 may be involved in that suite, but no decoder key/algorithm has been recovered.
- **Implementation consequence:** TurboFlash should treat `.xbp` / `FRPDATA.IMG` as opaque vendor assets unless a format decoder is recovered. Do not fabricate payloads.

### Other QcFire assets

- `data\data.um2`: 7z container with encryption enabled (listed as "Cannot open encrypted archive. Wrong password?" when using an empty password).
- `data\data.umt`: magic `40 55 4d 54 4c 44 52` = `@UMTLDR`, followed by high-entropy bytes.
- `data\data.dat`: ZIP with one member `dummy.dat` (27,812,432 bytes uncompressed).
- `data\data.bin` (10,844,064), `data\data.img` (4,833,488), `data\data.um3` (40,960), `data\persist.dat` (1,052,952): opaque binary assets, not decoded.
- `data\fw.bin`: 466-byte plaintext list starting with `DRIVER`, `LOGO`, `aboot`, `aboot...`.
- `TempBL\Readme.txt`: TempBL pack is not bundled; users are told to download it from the UMT Support Area.
- `XiaomiBootPatch\*.xbp`: 14 files (Redmi Y2/Y3/6 Pro/7/Note3/Note5 Pro/Note7/Note8/Note 5A/S2, Mi 8 Lite/9SE/Max2, Poco F1), sizes 37 KB to 28.7 MB, all using the `UMTBOXSW` container.

## Behavior observed in runtime logs

Source: 63 logs in `C:\UMTOnline\QcFire\Logs` (device serials/IDs omitted here). Log footer identifies **QcFire Ver. 14.5**.

### Operation catalog seen in logs

| Operation | Log count |
|---|---:|
| Read Information | 10 |
| Reset FRP | 8 |
| Reset FRP (Sideload) | 8 |
| Enable Diag (NO ROOT) | 8 |
| Read Firmware | 5 |
| Samsung Reset FRP | 4 |
| Mi Anti Relock | 3 |
| Forensic | 2 |
| Fix 9008 Port | 2 |
| Disable Screen Locks | 2 |
| Disable Locks | 1 |
| Reset Mi Account (New) | 1 |
| Enable Diag | 1 |

### Observed flow patterns

1. **EDL/QDL-class operations** (`Reset FRP`, `Forensic`, `Fix 9008 Port`, `Disable Screen Locks`, etc.)
   - `Checking for existing devices...Not Found`
   - Prompts to power off and enter EDL: hold Vol UP + Vol DOWN while inserting USB; some phones need a special boot cable/test point.
   - SAMSUNG-specific prompt: hold EDL cable button while inserting, then press Vol Down + Power (or Vol Up + Down for "SAMSUNG (NEW)") three or more times rapidly.
   - OPPO/REALME prompt: Vol Down + Power to recovery, select language, connect cable, tap version three times, confirm.
   - `User Aborted!` appears when the user cancels waiting; `Operation Finished.`
   - `Forensic` additionally logs `Checking for Available Credits....Connection Error!`, evidence of an online/credit/licensing gate.

2. **ADB operations** (`Enable Diag (NO ROOT)`, `Mi Anti Relock`, `Read Information`)
   - `Searching for Device in ADB Mode...Not Found!`
   - `Please check if USB Debugging is Enabled and drivers are installed.`
   - `Checking for device in ADB mode...Not Found`
   - `Operation Failed.`

3. **Sideload/recovery operations** (`Reset FRP (Sideload)`, parts of `Read Information`)
   - `Searching for phone in sideload mode...Device not found!`
   - Successful sample:
     ```text
     Searching for phone in sideload mode...Found
     Device Id : <codename>_eea_global
     Version   : OS2.0.204.0.VGTEUXM
     Code Base : 15
     Serial    : <hex>
     Ext Info  : DE, de, F, 2, 2
     Model     : lake
     Operation Finished.
     ```
   - **Inferred:** recovery/sideload-mode property discovery (build fingerprint, codename, region, serial) is used to identify Xiaomi devices; exact transport (ADB sideload vs. recovery property files) is not visible from logs.

4. **Fastboot / mode switching**
   - `Connecting to Fastboot device...Done`
   - `Switching to EDL Mode...OK` (or `...Failed`)
   - **Inferred:** fastboot OEM/EDL transition command (such as `fastboot oem edl` or vendor-specific equivalent), not confirmed by static analysis.

5. **Firmware/partition operations**
   - `Reading Partition Table...Failed`
   - `Unsupported Device/Firmware/Security.`
   - `Read Firmware` prompts for EDL mode; no successful read appeared in the supplied logs.

### Log format

```text
Device    : <brand model (codename) ...>
Operation : <operation name>
...step lines...
Operation Finished.
QcFire Ver. 14.5
```

ADB/sideload logs omit the `Device :` header; EDL logs include it.

## Ghidra analysis results

Run: Ghidra 11.4.2 headless, project `reverse-engineering/ghidra/projects/QcFire`, import `QcFire.exe`, `-analysisTimeoutPerFile 120`, post-script `ExportAnalysis.java`.

Outcome (`extracts/QcFire/ghidra-console.log`):

- Ghidra imports the PE32 as `x86:LE:32:default`, compiler spec **`borlandcpp`** (Delphi/C++Builder), image base `0x400000`, entry `0x03a1b9a2` — confirming the app is packed/protected Delphi code.
- Analysis hit the 120-second timeout during **Create Function** (38.5 s) and **Disassemble Entry Points** (85.8 s) on the 62 MB high-entropy `.1~~` section (total 127 s), with a function-creation error at `0x047404d1` due to a referring thunk.
- Export completed with only **5 functions** (1 thunk), **60 defined strings**, and **0 string xrefs**:
  - `0x03a1b9a2 entry` (size 299)
  - `0x03a0c0f4` (size 382,773), `0x064eead9` (size 44,968), `0x064fac7a` (size 5,099,711) — packer/loader regions, not application logic
  - `0x039f3a21 thunk_FUN_064eead9`
- Visible strings are DLL/API names (`user32.dll`, `SetupDiDestroyDeviceInfoList`, `winhttp.dll`, `ShellExecuteA`, `RegNotifyChangeKeyValue`, etc.); no QcFire UI/operation strings are reachable.
- Evidence files: `extracts/QcFire/program.tsv`, `sections.tsv`, `functions.tsv`, `imports.tsv`, `strings_xrefs.tsv`, `ghidra-console.log`.

**Gap:** the original code is inside a commercial protector/packer. Ghidra cannot reconstruct the workflow logic without dynamic unpacking, which is out of scope for this pass. This report therefore distinguishes observed log behavior from inferred protocol steps and does not claim command-level certainty that the evidence does not support.

## Python implementation spec (v1)

### Feasible without further RE

- **Device detection**
  - ADB: `adb devices -l` (bundled path `C:\UMTOnline\QcFire\adb.exe` or system `adb`); parse serial, state (`device`, `recovery`, `sideload`, `unauthorized`, `offline`), model/product/transport info.
  - Fastboot: `fastboot devices`; parse serial and state.
  - USB: enumerate Qualcomm-class USB devices (VID `05C6`, Samsung VID `04E8`, Google/Android `18D1`) and COM ports; identify EDL by PnP name/VID-PID (e.g. `QDLoader 9008`/PID `9008`).
- **Read information**
  - ADB mode: `getprop` subset (`ro.product.manufacturer`, `ro.product.model`, `ro.product.device`, `ro.build.version.release`, `ro.build.version.incremental`, `ro.build.fingerprint`, `ro.bootloader`, `ro.boot.serialno`) via `adb -s <serial> shell getprop <key>`.
  - Fastboot mode: `fastboot -s <serial> getvar all` (parse `(bootloader) key: value`).
  - Report mode, serial, model, firmware/security patch when available.
- **Mode switching / reboot**
  - `adb reboot`, `adb reboot bootloader`, `adb reboot recovery`, `adb reboot edl` (only when user explicitly confirms; `edl` is device-dependent).
  - `fastboot reboot`, `fastboot reboot bootloader`, `fastboot reboot fastboot`.
  - `fastboot oem edl` only as an explicit experimental action with warning; QcFire's exact command is unconfirmed.
- **Qualified external fallback**
  - Optional manifest entry to launch `C:\UMTOnline\QcFire\QcFire.exe` with working directory `C:\UMTOnline\QcFire`; no automation of license/credit flows, no command-line injection.
- **Log capture**
  - Capture helper stdout/stderr and QcFire log tails from `Logs\` when the user asks to attach a log; redact serial/IMEI-like values in displayed summaries if desired.

### Deferred / unverified

- EDL/Sahara/Firehose flashing and partition operations require a matching vendor loader/firehose programmer and are credit-gated in QcFire; no loader is bundled in `TempBL`. Not implemented in v1.
- QcFire FRP / Mi Anti Relock / Forensic flows stay behind the external-tool fallback or explicit guide until protocol details are confirmed.
- Decoding `.xbp` / `data.um*` is deferred; treat as opaque assets.
- Native QLIB/EFS operations (via `MSVCXR.dll`) are not reimplemented in v1.

## Evidence map

| Claim | Evidence |
|---|---|
| QcFire is packed/protected; entry in `.1~~` | PE section table (`inventory.json`); `extracts/QcFire/strings.txt` lacks product UI strings |
| MSVCXR is Qualcomm QLIB library | PE export table (1,818 exports incl. `QEMMCLib_ReadEmmcImage`, `QLIB_BackupNVFromMobileToQCN`) |
| `.xbp` / `FRPDATA.IMG` share `UMTBOXSW` header | hex dump at `0x0`/`0x118`; high-entropy payload from `0x4000` |
| QcFire version 14.5 | log footer, e.g. `LOG_261215_071523.log` |
| Operation names and prompts | aggregated logs in `C:\UMTOnline\QcFire\Logs` |
| Online credit gate | `LOG_261215_072354.log`: `Checking for Available Credits....Connection Error!` |
| Sideload property reading | `LOG_261215_153551.log` |
| Fastboot -> EDL attempt | `LOG_261215_151259.log` |

## Addendum — Dynamic unpacking (2026-12-17)

The packed-only limitation was resolved by late-attach memory dumping of the running process. Full details and evidence: `reverse-engineering/reports/dynamic-unpacking.md`; dump at `extracts/QcFire/dynamic/`.

- **Dump:** QcFire displays an anti-tool warning (`Forbidden Application Detected: usbipd:USBIP Device Host`) at ≈13.5 s and exits quickly in this environment. `dyn_dump.py --trigger-title Warning --freeze` suspended the 10 target threads, dumped the already-unpacked image, then terminated the process. Main form `Ultimate Multi Tool - QcFire v14.5` (`TForm1`) was already created. `usbipd` was not removed and the check was not bypassed; stopping only the service did not avoid the warning and it was restarted.
- **Dump hashes:** `image_dump.bin` SHA-256 `9a4d2a0b1a04a28bc811a280bbe89e17e3a635b03c76e1d646537dd1157965f7`; rebuilt `QcFire_full.exe` `4478bf96...c466c2d`, `QcFire_codeonly.exe`.
- **Unpacked `CODE`:** RVA `0x1000`, nonzero 86.5%, entropy 6.61, Delphi RTTI + code; **389,707** strings visible (vs 213,882 packed). Full string→xref map: `extracts/QcFire/dynamic/xrefs_code.txt`.
- **Fastboot/ADB unlock function `0x9a37a8` (EP of analysis variant):** logs `Connecting to Fastboot device...`, sends `reboot bootloader`, polls Fastboot/ADB, logs `Waiting for ADB Device to appear...` and executes bootloader unlock helpers using `oem unlock`, `flashing unlock`, `oem device-name`, `oem device-imei`, `oem set-gpu-preemption-value 0 androidboot.selinux=permissive`.
- **Fastboot EDL candidates in unpacked strings:** `oem edl` (`0x972c50`), `reboot-edl` (`0x972f30`), `oem reboot-edl` (`0x98d5a4`); `power reset_to_edl` XML (`0x9cd1c0`).
- **Diag path:** `sys.usb.config=diag` (`0x9a88f8`) and `persist.sys.usb.config=diag` (`0x9a8940`) refs at `0x9a8782`/`0x9a87a9`.
- **Sideload/Fastboot helpers:** `sideload-host:%d:%d:%s:1` (`0x9b12a0`, ref `0x9b0c14`); `fastboot %* flash`/`fastboot %* erase` command templates (`0x99c798+`); Firehose loader patterns (`*firehose*.elf`, `*firehose*.mbn`, `prog*firehose*ddr*.elf`, `*program*.xml`, `patch*.xml`); `_9008`/`&pid_9008` matching; `Device in Firehose Mode Detected!` (`0x9c3418`).
- **Anti-tool strings:** `USBIP` (`0x922d9c`), `usbip*` (`0x922dac`), `Forbidden Application Detected:` (`0x975b70`), `Remove this application and restart your PC.` (`0x975ba8`).
- **Still not implemented natively:** EDL/Sahara/Firehose operations, `xbp` decoding, FRP/EFS/Mi flows, and bootloader unlock actions. These remain documented/external-fallback only and require vendor Firehose loaders plus authorized hardware tests.
