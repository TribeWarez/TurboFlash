# Samsung / UltimateSams Deep-Dive

Date: 2026-12-17
Scope: `C:\UMTOnline\UltimateSams` (UltimateSams v1.2 per logs)
Method: PE triage, string/import extraction, archive inspection, log analysis, Ghidra 11.4.2 headless.

## Artifact inventory

| Artifact | Size | SHA-256 | Notes |
|---|---:|---|---|
| `UltimateSams.exe` | 39,900,160 | `a10c04503bbd15ac998244c7937d3980ad6435b9334305288c2962ce5920d079` | x86 PE, timestamp 2026-12-04, Delphi/Borland C++, packed/protected |
| `libcore64.dll` | 7,569,921 | `4196a14f3f51b219360a0fdc36417422ade204fe95b7437b9a3e17c144b60d70` | **Not a PE file** — 7z archive with magic `37 7a bc af 27 1c`; password-protected |
| `libtest.dll` | 134,656 | `731d61ee37bc723530a91e767d39fb7f5bacd57355d9c547e72201aecd7d8540` | x86 PE; LZ4 compression library |
| `Data\FRPDATA.IMG` | 200,984 | `359297e92e5838d216c2acf83c6dbd3d73d16e86c5349b72d2a95efc31b54988` | `UMTBOXSW` container |
| `PIT\SAMS_SM-A725F_A725FXXSBFYC1.pit` | 16,000 | see `inventory.json` | Samsung PIT; magic `0x12349876`, entry count 90, first entry `COM_TAR2SM8350` |
| `adb.exe` / `AdbWinApi.dll` / `AdbWinUsbApi.dll` | 1.54 MB / 98 KB / 63 KB | see `inventory.json` | Standard Android platform-tools |

Full hashes/metadata: `reverse-engineering/inventory.json`.

## Binary triage

### `UltimateSams.exe`

- PE32 (x86), image base `0x400000`, entry point RVA `0x25116c0`, size of image `0x455a000`.
- Ghidra identifies compiler spec **`borlandcpp`** (Delphi/C++Builder-style binary).
- Embedded application manifest (`0x4959778`):
  - assembly identity `UMTSamsung`, version `0.0.0.0`, x86
  - `requestedExecutionLevel level="requireAdministrator"`
  - Common Controls v6 dependency.
- Imports include `libusb0.dll`, `libtest.dll`, `winhttp.dll`, `setupapi`-class device APIs, `shell32`, `gdiplus`.
- Packed/protected section layout:
  - Original `CODE` (3,398,412 bytes), `DATA` (5,783,808), `BSS`, `.idata`, `.tls`, `.rdata` are virtual-only (`SizeOfRawData = 0`).
  - `.DsX` is a 23,556,516-byte virtual executable section with no file bytes.
  - `.ckb` is a 39,526,400-byte raw high-entropy (7.916) executable section holding the entry point.
  - `.JcU` holds 512 raw bytes.
- Raw strings are mostly packed/random (131,801 extracted); product UI strings (`FRP Bypass [Enable ADB]`, `Operation`, `Searching for Phone`, etc.) are **not** present in cleartext.

### `libcore64.dll`

- First bytes: `37 7a bc af 27 1c 00 04` — a **7z archive** disguised with a `.dll` extension.
- `7z x` prompts for a password; it is encrypted and was not extracted. This is likely the protected core/runtime resource archive used by the suite. Cracking it is out of scope.

### `libtest.dll`

- Exports 82 LZ4 functions (`LZ4_compress*`, `LZ4_decompress*`, `LZ4F_*`).
- Imports only `KERNEL32.dll` and `msvcrt.dll`.
- **Observed:** this is the standard LZ4 library, presumably used to decompress suite payloads/assets (e.g., `UMTBOXSW` content). It contains no device protocol logic.

## Ghidra results

Run: Ghidra 11.4.2 headless, project `reverse-engineering/ghidra/projects/UltimateSams`, import `UltimateSams.exe`, `-analysisTimeoutPerFile 120`, post-script `ExportAnalysis.java`.

Outcome (`extracts/UltimateSams/ghidra-console.log`):

- Imports resolved from the unpacking stub; Ghidra reports 0 additional files.
- Auto-analysis hit the 120-second timeout during **Create Function** (60.9 s) and **Disassemble Entry Points** (57.5 s) on the 39 MB high-entropy container section.
- Export still completed: **32 functions** (12 thunks), **52 defined strings**, **0 string xrefs**.
- The largest "functions" are multi-megabyte regions inside the packed section (e.g., `0x02aad116` size 308,721; `0x03f44cff` size 1,051,872; `0x0429fa2d` size 1,620,151) — packer/loader code, not decompilable application logic.
- Defined strings are almost entirely DLL/API names (`libusb0.dll`, `libtest.dll`, `WinHttpCloseHandle`, `OpenSCManagerA`, `GetOpenFileNameA`, LZ4 APIs, `usb_control_msg`) and the embedded manifest.
- A first run without the 120-second cap was terminated after roughly 9 minutes of CPU time with no completion; the capped run is the retained evidence.

Evidence files:

- `extracts/UltimateSams/program.tsv` (compiler `borlandcpp`, SHA-256, image base)
- `extracts/UltimateSams/sections.tsv` (virtual-only original sections, high-entropy `.ckb`)
- `extracts/UltimateSams/functions.tsv`, `imports.tsv`, `strings_xrefs.tsv`
- `extracts/UltimateSams/ghidra-console.log`

**Gap:** application logic is inside a commercial packer/protector (original sections have no file backing; container section is high entropy). Static Ghidra analysis cannot recover the original event handlers or AT command bytes without dynamic unpacking, which was not performed.

## File-format findings

### `UMTBOXSW` container

`FRPDATA.IMG` has the same header family as QcFire `.xbp` files:

```text
0x000  "UMTBOXSW"
0x008  fe ff ff ff ff ff ff 7f
0x010..0x117  zero padding
0x118  "@UMTBOX@"
0x120  u32  per-file ID/checksum
0x124  u32  constant 0x66662640
0x128  u32  constant 0x00001000
0x12c  u32  constant 0x00000008
0x130  4 x u32 constant 1,1,1,1
0x140  u32  version/type = 4
0x144  u32  entry count = 2
0x148  u32  table count = 0x31
0x14c..  high-entropy index/key data
0x4000.. high-entropy payload
```

`FRPDATA.IMG` (200,984 bytes) has dense entropy (~7.95/8) from `0x4000` through ~`0x2a000`, with short zero gaps and a zero tail. **Inferred:** encrypted/compressed FRP support data; format undecoded.

### PIT file

- First 8 bytes: `76 98 34 12 5a 00 00 00` → magic `0x12349876`, 90 entries.
- First entry name at `0x8`: `COM_TAR2SM8350`.
- This is Samsung's standard PIT (partition information table) container, used for Odin/download-mode flashing. TurboFlash does not write PIT in v1.

### `libcore64.dll` 7z

- 7z archive; encrypted; members unknown.

## Behavior observed in runtime logs

Source: 172 logs in `C:\UMTOnline\UltimateSams\Logs` (device serials/IMEIs omitted here). Footer: **`[UltimateSams v1.2]`**.

### Operation catalog seen in logs

| Operation | Log count |
|---|---:|
| FRP Bypass [Enable ADB] | 27 |
| FRP Reset (Format UD) | 21 |
| FRP Bypass [Android 16 (2025)] | 18 |
| FRP Reset (MTK) 2026 | 15 |
| FRP Bypass [Open YouTube] | 13 |
| Remove Android Locks | 12 |
| Reset FRP (Exynos) | 11 |
| Reset FRP [ADB] | 9 |
| Enable ADB (Exynos) | 8 |
| Create Bypass Firmware | 7 |
| FRP Bypass [2024 USA Models] | 7 |
| FRP Bypass [Custom Link] | 7 |
| FRP Bypass [2023 Method] | 4 |
| FRP Bypass [2023 New Method] | 4 |
| FRP Bypass [Change CSC] | 4 |
| All MediaTek 2023 | 2 |
| Flash Rooted Boot Image | 1 |
| Reset FRP (UART) | 1 |
| Remove MDM Lock | 1 |

### Device detection and info

Observed lines from real runs (values normalized/omitted):

```text
Searching for Phone...Found
Hw ID  : USB\VID_04E8&PID_6860&REV_0400&Modem
Port:  : COM9 : SAMSUNG Mobile USB Modem #9
Checking for Device...Found [Normal Mode]
Reading Phone Information...OK
Model    : <model>
IMEI     : <imei>
Software : <pda>/<csc>/<phone>/<sw>
Product  : <csc>
```

- The modem interface appears as Samsung VID `04E8`, PID `6860`, enumerated as `SAMSUNG Mobile USB Modem #N` on `COMx`.
- Other logs show REV `0C00` on the same VID/PID, and separate MTK (`MT6878/MT6789`) and Exynos (`Exynos1280`, `All Exynos 2026`) operation families.

### Observed per-operation traces

1. **FRP Bypass [Enable ADB]** (27 logs)
   ```text
   Searching for Phone...Found
   Hw ID  : USB\VID_04E8&PID_6860&REV_0400&Modem
   Port:  : COM9 : SAMSUNG Mobile USB Modem #9
   Checking for Device...Found [Normal Mode]
   Reading Phone Information...OK
   Model: <model>
   IMEI:  : EVCONINFO
   Enabling ADB...OK
   Searching for Device...Not Found!
   ```
   - `Enabling ADB...OK` is printed without any visible failure; subsequent ADB discovery failed in the supplied logs.
   - **Inferred:** after opening the modem COM port, the tool sends Samsung modem AT commands (the `EVCONINFO` text is consistent with a `DEVCONINFO`-style response). The exact command used to enable ADB is not visible in logs or static strings.

2. **FRP Bypass [Android 16 (2025)]** (18 logs)
   ```text
   Checking for Device...Found [Normal Mode]
   Connecting to device...OK
   Model / Version / Country / Serial / IMEI / Uniq ID
   Sending Exploit...Done
   Waiting for ADB device to appear for 30s
   Searching for Device...Not Found! (repeated)
   Reconnect and try again, or Erase userdata/cache from recovery.
   ```
   - **Inferred:** an MTP/normal-mode exploit is pushed, then the tool polls for an ADB device. The exploit payload is not visible.

3. **FRP Bypass [2024 USA Models]** (7 logs)
   ```text
   Checking for Device...Found [Normal Mode]
   Reading Phone Information...OK
   Model / IMEI / Software / Product
   Step 1...Done
   Step 2...Done
   Make sure Wifi is turned Off and then Skip Setup Wizard.
   ```
   - **Observed:** two-step on-device manipulation followed by a manual setup-wizard instruction.

4. **FRP Bypass [Open YouTube]**
   ```text
   Checking for Device...Not Found
   Could not check, ignoring!
   Installing Filter Driver...Done
   Please unplug USB cable and replug and repeat operation.
   ```
   - Tool can install/replace a USB filter driver as part of the flow (bundled driver helpers exist under `Drivers\`).

5. **FRP Bypass [Custom Link]**
   ```text
   Reading Phone Information...OK
   Model / IMEI / Software / Product
   Open link on phone and continue bypass.
   ```

6. **Create Bypass Firmware**
   ```text
   Model : Samsung Universal
   Operation : Create Bypass Firmware
   Checking Combination Firmware...Done
   Preparing Firmware File...
   ```
   - Requires a user-supplied combination firmware file; no firmware modification logic is visible.

7. **Exynos / MTK / UART families**
   - `Opening Port...OK`, `Port : COM15 : SAMSUNG Mobile USB Modem #5`, `No Response from Device.`, `Odin Hanshake Failed!` (typo in tool), `Step N...Done`, `Model : Exynos1280`, `Model : MT6878/MT6789`.
   - Confirms separate download-mode/Odin and UART paths not exercised by the normal-mode logs.

### Log format

Tab-separated `Key\t: Value` header, followed by human-readable steps, `Elapsed Time MM:SS`, and `[UltimateSams v1.2]`. File naming: `YYMMDD_HHMMSS.log`.

## Assessment

| Area | Status | Evidence |
|---|---|---|
| Detection via Samsung modem VID/PID + COM | Observed | Logs show `VID_04E8&PID_6860`, `SAMSUNG Mobile USB Modem`, `COMx` |
| AT/modem info parsing | Inferred | `Reading Phone Information...OK`, `EVCONINFO` in IMEI field, `AT`-style modem port |
| Enable ADB command bytes | Unknown | Not in logs; packed executable; not in cleartext strings |
| Android 16 exploit payload | Unknown | Only `Sending Exploit...Done` visible |
| UMTBOXSW / FRPDATA.IMG encoding | Unknown | High entropy payload; no decoder recovered |
| Core DLL archive | Blocked | Encrypted 7z (`libcore64.dll`) |
| Download-mode/Odin details | Mostly unknown | Only prompts/failure lines in logs |

## Python implementation spec (v1)

### Implemented native capabilities

- **Detect Samsung devices**
  - ADB devices via bundled `adb.exe` (`C:\UMTOnline\UltimateSams\adb.exe` or system `adb`); parse state/model/product.
  - Samsung modem/USB devices via PowerShell CIM (`Win32_PnPEntity` where `PNPDeviceID` matches `USB\VID_04E8`), read friendly name and COM port (`COM\d+`).
  - Report `Normal Mode` when a modem COM port is present; expose raw PnP entries for unknown modes.
- **Read information (experimental AT)**
  - Open the selected COM port at 115200 8N1 with `pyserial`, send `AT` then Samsung `AT+DEVCONINFO` (inferred from observed `EVCONINFO` output), collect raw response for 2 s, parse key/value tokens heuristically; **always show raw response** and mark fields whose source is inferred.
  - Never claim success unless a non-error response is received.
- **AT console (advanced)**
  - Send a user-entered AT line to the selected Samsung modem COM port; show echo and raw response; log everything.
  - Guard: destructive/sensitive commands require explicit confirmation; no hidden defaults.
- **ADB tools**
  - List ADB devices, read properties (`ro.product.*`, `ro.build.version.*`, `ro.csc.country_code`, etc.), `adb reboot` / `adb reboot recovery` / `adb reboot download` (confirmation required), and a user-visible log.
- **FRP workflow status page**
  - Display observed UltimateSams flow, allow device info detection, and explain which steps require the external licensed tool; no guessed exploit commands.
- **External fallback (hybrid)**
  - Launch installed `UltimateSams.exe` (working directory `C:\UMTOnline\UltimateSams`) with admin warning; never automate its license/auth UI.

### Deferred / not implemented

- AT sequence to enable ADB on locked devices (command bytes not recovered).
- Android 16 / 2024 USA / Open YouTube / Custom Link bypass payloads.
- Exynos/MTK download-mode FRP, UART reset, MDM unlock, rooted boot, combination-firmware bypass generation.
- Parsing/decrypting `FRPDATA.IMG` or `libcore64.dll`.

## Evidence map

| Claim | Evidence |
|---|---|
| Packed PE with virtual-only original sections; EP in `.ckb` | PE headers; `extracts/UltimateSams/sections.tsv` |
| Compiler `borlandcpp`, image base `0x400000` | `extracts/UltimateSams/program.tsv` |
| Manifest `UMTSamsung`, `requireAdministrator` | `extracts/UltimateSams/strings_xrefs.tsv` at `0x4959778` |
| `libcore64.dll` is encrypted 7z | file magic `37 7a bc af 27 1c`; `7z x` password prompt |
| `libtest.dll` is LZ4 | PE export table; `extracts/UltimateSams/libtest_strings.txt` |
| `FRPDATA.IMG` is `UMTBOXSW` container | hex dump at `0x0`, `0x118`, `0x140`; `extracts/UltimateSams` notes |
| Operation catalog and prompts | `C:\UMTOnline\UltimateSams\Logs\*.log` (e.g. `261215_062418.log`, `261215_062553.log`, `261215_062144.log`) |
| Ghidra timeout/limited recovery | `extracts/UltimateSams/ghidra-console.log` |

## Addendum — Dynamic unpacking (2026-12-17)

The packed-only limitation was resolved by late-attach memory dumping of the running application after its UI initialized. Full details and evidence: `reverse-engineering/reports/dynamic-unpacking.md`; dump at `extracts/UltimateSams/dynamic/`.

- **Dump:** launched normally, window `Ultimate Multi Tool - Samsung v1.2 (Online)` visible at ≈10.9 s, image dumped at ≈19.1 s (`image_dump.bin`, SHA-256 `c22889950d272f66650b73e523f9675dc4c4707f54a7e51f3052575033718b27`).
- **Unpacked `CODE`:** RVA `0x1000`, nonzero 85.7%, entropy 6.53, Delphi RTTI + code; `220,976` strings now visible (vs 131,801 packed). Rebuilt files: `UltimateSams_full.exe`, `UltimateSams_code.exe`, `UltimateSams_codeonly.exe`, `UltimateSams_code_ep.exe`.
- **ADB-enabling AT sequence (function `0x72a088`, RVA `0x32a088`):** sends, in order, `AT+KSTRINGB=0,3`, `AT+DUMPCTRL=1,0`, `AT+DEBUGLVC=0,5`, `AT+SWATD=0`, `AT+ACTIVATE=0,0,0`, `AT+SWATD=1`, `AT+DEBUGLVC=0,5`; each via helper `0x7370e8` → `0x72b1fc`. Ghidra decompilation saved at `extracts/UltimateSams/unpacked_ghidra/decompiled_targets.c`. This is now implemented in TurboFlash as experimental `samsung.enable_adb_at` / CLI `samsung enable-adb`.
- **Android 16 exploit flow (function `0x72bc24`, RVA `0x32bc24`):** sends `ATE0`; iterates 8-entry command table at VA `0x7529c4` (`AT+SWATD=0`, `AT+DEVCONINFO`, `AT+VERSNAME=3,2,3`, `AT+FRPUNLCK=3,0,0` twice, `AT+SWATD=0`, `AT+ACTIVATE=0,0,0`, `AT+SWATD=1`), checks `UNLOCK`/`UNLOCKED`, sends `+CAMEAUTO:0,OK\r\n\r\nOK\r\n`, then payloads that stage `/data/log/adb.apk` and `/data/log/classes.dex`, runs `app_process ... Exploit`, waits for ADB, and resets FRP via `/dev/block/by-name/frp` (`dd` piped to `nc -lp 8080`). Documented only; full exploit is not yet reimplemented in TurboFlash.
- **Other recovered strings:** `AT+FRPUNLCK=3,0,0` (VA `0x72bbe0`), `Sending Exploit...` (`0x72c6a8`), `Removing FRP Lock...` (`0x735ce4`), `AT+CFUN=1`/`AT+SWATD=2`/`AT+PRECONFG=2,VZW|ATT` sequences, auto-update URL `https://ultimatemultitool.com/autoupdate/downloadupdate.php` (`0x73dae0`, not used by TurboFlash).
- **Still not reversed:** full AT send parser internals (`0x72b1fc`), classes.dex payload extraction logic, FRP Reset (Format UD)/Exynos/MTK paths. Hardware testing of the 7-command ADB sequence is pending.
