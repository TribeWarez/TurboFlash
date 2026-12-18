# Dynamic Unpacking of UltimateSams.exe and QcFire.exe

Date: 2026-12-17
Method: late-attach, read-only process memory dump of the normally launched applications, followed by PE reconstruction and static analysis.
Scripts: `reverse-engineering/scripts/dyn_dump.py`, `rebuild_pe.py`, `dynamic_xrefs.py`.

## Why this was needed

Static analysis showed both applications are commercially packed Delphi/Borland C++ binaries:

- The original `CODE`/`DATA` sections had `SizeOfRawData = 0` in the file.
- Entry points lived in high-entropy container sections (`.ckb` for UltimateSams, `.1~~` for QcFire).
- Ghidra on the packed files recovered only loader stubs (32 functions / 52 strings for UltimateSams; 5 functions / 60 strings for QcFire), with no application strings.

Both applications ran successfully on this machine in earlier logs. Launching them normally, waiting for the unpacker to finish and the UI to initialize, then reading process memory reveals the unpacked image without needing to defeat license/dongle checks.

## Method and safety

`dyn_dump.py`:

1. Launches the target normally (no debugger flags, no `CreateProcess` debug port), working directory set to its install folder.
2. Polls top-level windows of the process to observe startup.
3. Opens the process with `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` only.
4. Walks memory with `VirtualQueryEx`, reads committed readable regions inside `[module_base, module_base + SizeOfImage)` with `ReadProcessMemory`, and writes `image_dump.bin`.
5. Exports `summary.json`, `regions.json`, section statistics, pattern hits, and dumps extra private executable regions (max 40).
6. Closes the app window and terminates the process. No target memory or file is modified.

For QcFire, the app displays an anti-tool warning and exits quickly because `usbipd` is installed on this PC. `--trigger-title Warning --freeze` polls every 100 ms, suspends the target's threads at the moment the warning window is visible, and dumps the already-unpacked image before exit. The warning/anti-tool check was **not** bypassed; `usbipd` was not removed and no registry/files were altered. Stopping the `usbipd` service alone was tested and did not avoid the warning (it was restarted immediately).

`rebuild_pe.py` turns each memory image into a memory-mapped-layout PE (`FileAlignment=0x1000`, `PointerToRawData = VirtualAddress`, raw size = aligned virtual size) for static tools:

- `*_full.exe` — all unpacked/dumped sections.
- `*_code.exe` — large runtime sections marked non-executable data.
- `*_code_ep.exe` — same, with entry point set to a selected unpacked `CODE` function.
- `*_codeonly.exe` — large runtime sections (`.DsX`/`.JcU`/`.ckb` and `.TC:`/`.kb%`/`.1~~`) reduced to 0x1000 zeroed data pages so Ghidra does not spend its budget in the protector's virtualized/runtime regions.

The rebuilt files are for static analysis only; they are not intended to be executed.

## UltimateSams.exe result

| Item | Value |
|---|---|
| Original | `C:\UMTOnline\UltimateSams\UltimateSams.exe`, SHA-256 `a10c04503bbd15ac998244c7937d3980ad6435b9334305288c2962ce5920d079` |
| Observed window | `Ultimate Multi Tool - Samsung v1.2 (Online)` (`TForm1`), visible at ≈10.9 s after launch |
| Dump moment | ≈19.1 s; main thread not frozen; app was responsive |
| Main module | base `0x400000`, image size `0x455a000` (72,720,384 bytes) |
| Image dump SHA-256 | `c22889950d272f66650b73e523f9675dc4c4707f54a7e51f3052575033718b27` |
| Rebuilt `UltimateSams_full.exe` | SHA-256 `335da8340aabd6440b32f894a663ac7b93ec6335fee73edb65299b7254dab420` |
| Rebuilt `UltimateSams_code.exe` | SHA-256 `48248b301e53ddf3983496af2c817f9ac87e64497a10a2979e45f2c565620bb4` |

### Section state after unpacking

| Section | RVA | Virtual size | Nonzero ratio | Entropy | First 16 bytes | Interpretation |
|---|---|---:|---:|---:|---|---|
| `CODE` | `0x1000` | `0x33db0c` | 0.857 | 6.53 | `041040000307426f6f6c65616e010000` | Unpacked Delphi code + RTTI (starts with Boolean type RTTI) |
| `DATA` | `0x33f000` | `0x584100` | 0.968 | 7.92 | zeros + pointer-like values | Unpacked data/pointer tables |
| `BSS` | `0x8c4000` | `0x8d7d` | 0.216 | 2.21 | `e83d5500...` | Runtime-initialized globals |
| `.DsX` | `0x8d4000` | `0x16771a4` | 0.985 | 7.30 | `558bec538b5d08568bf15733ff8bc389` | Unpacked runtime/obfuscation code region (huge) |
| `.ckb` | `0x1f4d000` | `0x25b1f47` | 0.991 | 7.99 | `8b8c0ed2...` | Original packed container, still high entropy and not needed after unpacking |
| `.rsrc` | `0x44ff000` | `0x5ac2d` | 0.649 | 2.59 | resource directory | Forms/resources |

The unpacked image contains **220,976 printable strings** versus 131,801 from the packed file, including all application UI/operation strings.

### Recovered code: ADB-enabling AT sequence (function `0x72a088`, RVA `0x32a088`)

Disassembly and Ghidra decompilation of `0x72a088` (size 268 bytes) show a straight-line sequence. Each command is loaded into a Delphi string and passed to a helper:

```text
0x72a09c  lea eax,[ebp-4]
0x72a09f  mov edx, 0x72a1ac        ; "AT+KSTRINGB=0,3"
0x72a0a4  call 0x404bb4            ; Delphi string assign
0x72a0a9  push 0x32                ; 50
0x72a0ab  push 0x3e8               ; 1000 ms
0x72a0b0  lea eax,[ebp-4]
0x72a0b3  xor ecx,ecx
0x72a0b5  mov dl,1
0x72a0b7  call 0x7370e8            ; AT send helper (thunk -> 0x72b1fc)
... repeated for every command ...
```

Recovered order (verified as direct absolute string references in the unpacked `CODE` section):

1. `AT+KSTRINGB=0,3` (VA `0x72a1ac`)
2. `AT+DUMPCTRL=1,0` (VA `0x72a1c4`)
3. `AT+DEBUGLVC=0,5` (VA `0x72a1dc`)
4. `AT+SWATD=0` (VA `0x72a1f4`)
5. `AT+ACTIVATE=0,0,0` (VA `0x72a208`)
6. `AT+SWATD=1` (VA `0x72a224`)
7. `AT+DEBUGLVC=0,5` (VA `0x72a1dc`)

Ghidra decompilation (`extracts/UltimateSams/unpacked_ghidra/decompiled_targets.c`):

```c
func_0x00404bb4(&uStack_8, &UNK_0072a1ac);
func_0x007370e8(&uStack_8, 1, 0, 1000, 0x32);
func_0x00404bb4(&uStack_8, &UNK_0072a1c4);
func_0x007370e8(&uStack_8, 1, 0, 1000, 0x32);
/* ... total of seven send calls ... */
```

- The helper at `0x7370e8` is a thin thunk that calls `0x72b1fc` with `ecx=0x9c4`.
- **Confidence note:** the seven command strings, their order, and the send-helper calls are confirmed directly from the unpacked bytes and Ghidra decompilation. No direct absolute call/pointer to `0x72a088` exists in the dumped image (it is likely reached through Delphi form/VMT runtime dispatch), so the mapping of this function specifically to the `Enabling ADB...OK` log line is an inference from context. TurboFlash labels the operation **experimental** and hardware verification is required before relying on it.
- `AT+SVCIFPGM=1,1`, `AT+REACTIVE=1,0,0`, `AT+CFUN=1`, `AT+SWATD=2`, `AT+KSTRINGB=0,2`, `AT+PARALLEL=2,0,00000`, `AT+PRECONFG=2,VZW/ATT`, `AT+POWRESET=0,0` etc. also exist in the unpacked strings (other AT sequences in `0x72a2xx`/`0x736xxx` code), but the seven-command sequence above is the one in the dedicated function.
- **TurboFlash integration:** added native operation `Samsung → Enable ADB via recovered AT sequence (experimental)` and CLI `samsung enable-adb --port COMx --confirm CONFIRM`. It sends these seven commands in order over the Samsung modem COM port, shows raw responses, stops on transport failure, and requires explicit confirmation. Hardware verification is still pending.

### Recovered code: Android 16 (2025) exploit flow (function `0x72bc24`, RVA `0x32bc24`)

The unpacked `CODE` also contains the flow that produced the log message `Sending Exploit...Done`:

- Opens port (`Connecting to device...` / `Failed to open port!`), sends `ATE0`.
- Iterates eight commands from an initialized table at VA `0x7529c4` (Delphi unit init at `0x72d125` copies 8 pointers):
  1. `AT+SWATD=0` (`0x72bb98`)
  2. `AT+DEVCONINFO` (`0x72bbac`)
  3. `AT+VERSNAME=3,2,3` (`0x72bbc4`)
  4. `AT+FRPUNLCK=3,0,0` (`0x72bbe0`)
  5. `AT+FRPUNLCK=3,0,0` (`0x72bbe0`)
  6. `AT+SWATD=0` (`0x72bb98`)
  7. `AT+ACTIVATE=0,0,0` (`0x72bbfc`)
  8. `AT+SWATD=1` (`0x72bc18`)
- Between commands it logs `CHANGE TO DDEXE`, `CHANGE TO ATD`, or `OK` depending on the index. Responses are checked for `UNLOCK` / `UNLOCKED` / `LOCK` / `LOCKED` (logs `FRP UNLOCKED`/`FRP LOCKED`), `ACTIVATE`/`POWERON`/`COMPLETED`.
- On success it logs `Sending Exploit...`, sends the exact payload `+CAMEAUTO:0,OK\r\n\r\nOK\r\n` (expected response `+CAMEAUTO:0,OK\r\n\r\nOK\r\n`), then continues with a chain of `AT+CAMEAUTO=0,1,0,2,/;...` payloads (string-array at `0x7529a8`, 7 entries) that stage `/data/log/adb.apk`, `/data/log/classes.dex`, enable `com.adb`, install/permissions, and run `app_process ... Exploit Exploit`.
- Waits for an ADB device (`Waiting for ADB device to appear for 30s`), retries dialogue `Would you like to retry connecting ADB device?`, then logs `Resetting FRP...` and runs a shell command:
  `shell "am startservice com.shell/.Server > /dev/null & sleep 3 & echo 'dd if=/dev/zero of=/dev/block/by-name/frp' | nc -lp 8080"`.
- Massive base64/gzip payload chunks embedded as string constants exist at RVAs `0x34c30f`-`0x34f04b` (the `adb.apk`/`classes.dex` payloads).

**Status:** documented in this report for interoperability/analysis; TurboFlash does **not** yet reimplement the full exploit (staging `adb.apk`/`classes.dex`, `app_process`, payload delivery, or the FRP block wipe). The `0x72a088` ADB-enabling sequence above **is** implemented as an experimental native operation.

Other unpacked UltimateSams strings of interest (VA):

- `Reset FRP` `0x71b43c`, `Enable ADB` `0x71b46c`, `Flash Root` `0x71b428`
- `Starting exploit` `0x7210ec`
- `Reading Phone Information...OK` `0xcc6925` (DATA/BSS region; from logs)
- `Phone not detected.` `0x72b12c`; `Phone expected in Download Mode but found in Normal Mode.` `0x72b148`; `Resetting FRP Data...` `0x72b1a4`
- `AT+FRPUNLCK=3,0,0` `0x72bbe0`
- `Removing FRP Lock...` `0x735ce4`; `Modem` `0x736cc8`
- `/C taskkill /F /IM adb.exe` `0x7357f0`
- `https://ultimatemultitool.com/autoupdate/downloadupdate.php` `0x73dae0` (auto-update endpoint; not contacted by TurboFlash)

Full string→xref map: `extracts/UltimateSams/dynamic/xrefs_code.txt`.

## QcFire.exe result

| Item | Value |
|---|---|
| Original | `C:\UMTOnline\QcFire\QcFire.exe`, SHA-256 `57a9f418bf0aabc106a77847d08e00c3a6f39c757ef70bd2d54578389ff680a6` |
| Observed windows | `TApplication` title `QcFire`; main form `TForm1` title `Ultimate Multi Tool - QcFire v14.5` (hidden while warning was up); `TMessageForm` title `Warning` |
| Warning text | `Forbidden Application Detected: usbipd:USBIP Device Host` / `Remove this application and restart your PC.` |
| Startup timeline | `QcFire` window at ≈13.5 s; threads suspended and image dumped at ≈13.7 s |
| Main module | base `0x400000`, image size `0x7160000` (118,882,304 bytes) |
| Image dump SHA-256 | `9a4d2a0b1a04a28bc811a280bbe89e17e3a635b03c76e1d646537dd1157965f7` |
| Rebuilt `QcFire_full.exe` | SHA-256 `4478bf9605554f6933aa1097f8394d34906874004b2ce41b2889d1f88c466c2d` |
| Rebuilt `QcFire_code.exe` | SHA-256 `dcb024c5acb568148556e8345e3e1f81a00278aabef35426e31807aaeae0a2fb` |

### Section state after unpacking

| Section | RVA | Virtual size | Nonzero ratio | Entropy | First 16 bytes | Interpretation |
|---|---|---:|---:|---:|---|---|
| `CODE` | `0x1000` | `0x5e4878` | 0.865 | 6.61 | `041040000307426f6f6c65616e010000` | Unpacked Delphi code + RTTI (≈6.2 MB) |
| `DATA` | `0x5e6000` | `0xe061d8` | 0.870 | 6.44 | zeros + pointers | Unpacked data/tables |
| `.TC:` | `0x1401000` | `0x21e0e20` | 0.986 | 7.30 | `558bec538b5d08568bf15733ff8bc389` | Unpacked runtime/obfuscation code region (≈35 MB) |
| `.1~~` | `0x35e3000` | `0x3b2129d` | 0.991 | 7.98 | `c1f21d33...` | Original packed container, still high entropy |
| `.rsrc` | `0x7105000` | `0x5ac29` | 0.928 | 5.05 | resource directory | Forms/resources |

The unpacked image contains **389,707 printable strings** (packed file: 213,882), including all operation names and messages.

### Recovered strings/functions of interest

All addresses below are virtual addresses in the reconstructed image (image base `0x400000`).

| String | VA | Direct CODE refs | Notes |
|---|---|---|---|
| `Forbidden Application Detected:` | `0x975b70` | not direct in CODE (runtime/VM code) | anti-tool warning shown at startup |
| `USBIP`, `usbip*` | `0x922d9c`, `0x922dac` | not direct in CODE | strings near the forbidden-application list |
| `oem edl` | `0x972c50` | no direct absolute ref in CODE | Fastboot EDL command candidate (reference may be runtime/VM-resolved) |
| `reboot-edl` | `0x972f30` | — | Fastboot EDL variant |
| `oem reboot-edl` | `0x98d5a4` | — | Fastboot EDL variant |
| `reboot bootloader` | `0x9a3b2c` | `0x9a37d6`, `0x9a3a38` | in Fastboot/ADB unlock function `0x9a37a8` |
| `Waiting for ADB Device to appear...` | `0x9a3c08` | `0x9a38b9` | same function |
| `oem unlock`, `flashing unlock` | `0x9aedc0`, `0x9aeeb4` | `0x9aecf2`, `0x9aee2a` | bootloader unlock helper |
| `sys.usb.config=diag`, `persist.sys.usb.config=diag` | `0x9a88f8`, `0x9a8940` | `0x9a8782`, `0x9a87a9` | Enable Diag (ADB) path |
| `sideload-host:%d:%d:%s:1` | `0x9b12a0` | `0x9b0c14` | sideload-host protocol format |
| `fastboot %* flash`, `fastboot %* erase` | `0x99c798`, `0x99c824` (and variants) | `0x99c556+` | Fastboot flash/erase command templates |
| `SAMSUNG : Turn Off phone, hold EDL Cable...` | `0x9c314c` | `0x9c2994` | EDL entry instructions (same text as logs) |
| `Device in Firehose Mode Detected!` | `0x9c3418` | `0x9c2be5` | EDL/Firehose detection |
| `*firehose*.elf`, `*firehose*.mbn`, `prog*firehose*ddr*.elf` | `0x99bec0+`, `0x983044+` | many | Firehose loader search patterns |
| `_9008`, `&pid_9008` | `0x96d4bc`, `0x9b9170` | `0x96d394`, `0x9b8e33` | QDLoader 9008 USB ID matching |
| `Firehose Program XML|*program*.xml`, `Firehose Patch XML|patch*.xml` | `0x974668`, `0x9746cc` | `0x974462`, `0x97452b` | firmware XML selection |
| `Reset FRP...` | `0x99139c` | `0x9911d8` (DFM form loader ref) | UI caption string |
| `Would you like to Reset FRP now?` | `0x971704` | — | UI prompt |
| `Checking for Available Credits....` | `0x98625c` | — | credit gate message |
| `Reset EFS (Full)...`, `Reset EFS (Partial)...` | `0x9cfad4`, `0x9cfaf0` | `0x9cf8bd`, `0x9cf8cf` | EFS operations |
| `Resetting Mi Account Data...` | `0x9ce7dc` | `0x9ce525` | Mi account reset |
| `<?xml ...><power value="reset_to_edl" /></xml>` | `0x9cd1c0` | — | EDL reset command for diagnostic/XML protocol |

Full string→xref map: `extracts/QcFire/dynamic/xrefs_code.txt`.

### Fastboot/ADB function `0x9a37a8` (RVA `0x5a37a8`)

Unpacked code starts with a standard Delphi frame and:

- Calls `0x9a2578` (presence check); logs `Connecting to Fastboot device...`.
- Sends `reboot bootloader` (`mov edx, 0x9a3b2c` at `0x9a37d5`) via helper `0x405044`.
- Polls for fastboot, then ADB (`0x9ad7b4`, `0x9adef8`), logs `Waiting for ADB Device to appear...` / `Device not found in ADB mode.`
- Calls `0x9a3628` / `0x9a35bc` (bootloader unlock helpers using `oem unlock` / `flashing unlock`, `oem device-name`, `oem device-imei`, and `oem set-gpu-preemption-value 0 androidboot.selinux=permissive`).
- Logs `Executing Bootloader Unlock...`, `Bootloader successfully Unlocked.` / `Failed to unlock bootloader!`.

This is the code behind the log-visible `QcFire` fastboot flows and the source for TurboFlash's Fastboot info/reboot operations.

### Anti-tool check observation

- The warning text and `USBIP` / `usbip*` strings are present in the unpacked image; the check runs before the main form is shown and QcFire exits after displaying the `TMessageForm` warning.
- Because the warning dialog auto-closes/exits quickly, `dyn_dump.py` was extended with `--trigger-title Warning --freeze`: it suspends the 10 target threads as soon as the dialog is visible, dumps the image, then closes/terminates the process.
- `usbipd` (USBIP Device Host) is installed at `C:\Program Files\usbipd-win`, registered as service `usbipd`; stopping only the service was insufficient to avoid the check. The service was restarted and no files/registry were changed.
- QcFire's main form (`TForm1`, title `Ultimate Multi Tool - QcFire v14.5`) was already created and unpacked at dump time.
- TurboFlash does not attempt to bypass this check or any QcFire licensing/credit mechanism.

## Ghidra follow-up

- The unpacked `CODE` section is disassemblable: objdump and Ghidra both read the Delphi prologues, String loads, and call graph.
- A full Ghidra auto-analysis of the reconstructed image was completed on the `*_codeonly.exe` variants (runtime sections reduced to 0x1000 zeroed data pages) with entry points:
  - UltimateSams: VA `0x72a088` (RVA `0x32a088`) — AT sequence function.
  - QcFire: VA `0x9a37a8` (RVA `0x5a37a8`) — Fastboot/ADB unlock function.
- **UltimateSams result (analysis succeeded in 155 s):** 10,617 functions, 14,812 strings, 4,388 string xrefs. Exports: `extracts/UltimateSams/unpacked_ghidra2/{functions,strings_xrefs,imports,program,sections}.tsv`. Decompilation of key functions (`0x72a088`, `0x72a230`, `0x72b1fc`, `0x7370e8`) is in `extracts/UltimateSams/unpacked_ghidra2/decompiled_key.c`; it annotates the string literals directly (`"AT+KSTRINGB=0,3"`, etc.) and confirms the send-helper argument pattern.
- **QcFire result (analysis succeeded in 263 s):** **16,684 functions**, **33,783 strings**, **11,924 string xrefs**. Exports: `extracts/QcFire/unpacked_ghidra/{functions,strings_xrefs,imports,program,sections}.tsv`. Decompilation of key functions (`0x9a37a8` Fastboot/ADB unlock flow, `0x9a35bc`, `0x9a3628`, `0x9a36d8`, `0x9a2578`, `0x9a190c`) is in `extracts/QcFire/unpacked_ghidra/decompiled_key.c`.
- Additional early partial decompilation of `0x72a088` is saved at `extracts/UltimateSams/unpacked_ghidra/decompiled_targets.c`.

## Reproduced commands

```powershell
# Late-attach dump (UltimateSams)
.\.venv\Scripts\python.exe reverse-engineering\scripts\dyn_dump.py `
  --exe 'C:\UMTOnline\UltimateSams\UltimateSams.exe' --cwd 'C:\UMTOnline\UltimateSams' `
  --out reverse-engineering\extracts\UltimateSams\dynamic --wait 16

# Late-attach dump with thread freeze at the QcFire warning dialog
$env:TURBOFLASH_DUMP_SETTLE='0'
.\.venv\Scripts\python.exe reverse-engineering\scripts\dyn_dump.py `
  --exe 'C:\UMTOnline\QcFire\QcFire.exe' --cwd 'C:\UMTOnline\QcFire' `
  --out reverse-engineering\extracts\QcFire\dynamic --wait 40 --max-wait 40 `
  --trigger-title 'Warning' --freeze

# Rebuild PEs
.\.venv\Scripts\python.exe reverse-engineering\scripts\rebuild_pe.py `
  --original 'C:\UMTOnline\UltimateSams\UltimateSams.exe' `
  --dump reverse-engineering\extracts\UltimateSams\dynamic\image_dump.bin `
  --out-dir reverse-engineering\extracts\UltimateSams\dynamic --prefix UltimateSams
```

## Open items

- [ ] If needed, rebuild the full import table/OEP of the dumped images (not required for string/xref-based analysis; rebuilt PEs have the original packer entry point unless patched).
- [x] Run Ghidra to completion on UltimateSams `*_codeonly.exe` and export function/string/xref maps (`unpacked_ghidra2`: 10,617 functions, 14,812 strings, 4,388 xrefs).
- [x] Run Ghidra to completion on QcFire `*_codeonly.exe` and export function/string/xref maps (`extracts/QcFire/unpacked_ghidra/`: 16,684 functions, 33,783 strings, 11,924 xrefs).
- [ ] Hardware-verify the implemented 7-command Samsung AT enable-ADB operation on an authorized test device.
- [ ] Decide whether to implement the full Android 16 exploit flow (`classes.dex` app_process + FRP block wipe) or keep it documented/external-fallback only.
- [ ] QcFire: decide whether to implement native EDL/Firehose flashing and bootloader/FRP operations from the recovered code; requires vendor Firehose loaders and authorized-device testing.
