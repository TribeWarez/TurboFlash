# QcFire EDL / Firehose / FRP Deep-Dive and Native Implementation

Date: 2026-12-17
Sources: dynamically unpacked `QcFire.exe` v14.5 (`extracts/QcFire/dynamic/`, `unpacked_ghidra/`) plus the Firehose/Sahara implementation in `src/turboflash/device/qcom_edl.py`.

## 1. Recovered QcFire evidence

### 1.1 Firehose XML templates (pointer table at VA `0x16ece60`)

The unit initializer around `0x9d3f00` stores pointers to Firehose XML format strings. Recovered table:

| Slot VA | String VA | Template / purpose |
|---|---|---|
| `0x16ece60` | `0x9ccf8c` | `<?xml version="1.0" encoding="UTF-8" ?><data><getvar value="%s" /></data>` |
| `0x16ece68` | `0x9cd100` | `<data><power value="reset_to_fastboot" /></data>` |
| `0x16ece70` | `0x9cef4c` | `<erase SECTOR_SIZE_IN_BYTES="%d" start_sector="0" sector_count="NUM_DISK_SECTORS" physical_partition_number="%d" StorageDrive="%d" />` |
| `0x16ece74` | `0x9d0704` | `<erase physical_partition_number="%s" start_sector="%s" num_partition_sectors="%s" SECTOR_SIZE_IN_BYTES="%d"  />` |
| `0x16ece78` | `0x9d09a8` | `<erase physical_partition_number="%d" start_sector="%d" num_partition_sectors="%d" SECTOR_SIZE_IN_BYTES="%d"  />` |
| `0x16ece88` | `0x9d0ffc` | `<program SECTOR_SIZE_IN_BYTES="%d" num_partition_sectors="%d" start_sector="%d" physical_partition_number="%d" />` |
| `0x16ece90` | `0x9d1c1c` | `<patch SECTOR_SIZE_IN_BYTES="%d" byte_offset="%d" ...` |
| `0x16ece98` | `0x9d21fc` | `<patch ...>` variant |
| `0x16ecea0` | `0x9d2b54` | `<patch ...>` variant |

Other recovered templates:

- `0x9cd01c`: sends `<power value="reset" />`; `0x9cd100` is reset_to_fastboot; `0x9cd1c0` is `<power value="reset_to_edl" />`.
- `0x9be558` / `0x9be804`: `<read SECTOR_SIZE_IN_BYTES="%d" num_partition_sectors="%d" physical_partition_number="%d" start_sector="%d" %s/>` (integer and string start_sector variants; `%s` carries `label=... filename=...`).
- `0x9be5ec`: read PrimaryGPT with `label="PrimaryGPT" filename="gpt_main0.bin"`.
- `0x9c103c` / `0x9c152c`: program backup GPT with `label=BackupGPT filename=gpt_backup0.bin`.
- `0x9b49a0` etc.: configure XML variants for eMMC/UFS: `MemoryName="emmc"|"ufs"|"eMMC"|"UFS"`, `Verbose="0"`, `AlwaysValidate="0"`, `ZlpAwareHost="1"`, `SkipStorageInit="0"`, optional `MaxPayloadSizeToTargetInBytes="%d"`.
- `0x9cdc48`: `<nop value="Hello"/>`; `0x9cd570`/`0x9cd5a8`: `physical_partition_number="%s"` / `"0"`.

### 1.2 Recovered functions (Ghidra project `QcFireUnpacked`)

Ghidra analysis of `QcFire_codeonly.exe` completed: 16,684 functions, 33,783 strings, 11,924 string xrefs. Decompilations are stored in:

- `extracts/QcFire/unpacked_ghidra/decompiled_firehose.c`
- `extracts/QcFire/unpacked_ghidra/decompiled_transport.c`
- `extracts/QcFire/unpacked_ghidra/decompiled_key.c`
- `extracts/QcFire/unpacked_ghidra/strings_xrefs.tsv`

Selected functions:

| Function | Role / evidence |
|---|---|
| `FUN_0096d354` | EDL USB detection: PnP ID contains `_05c6` + `_9008`, or `_1004` + `_61f1` (Qualcomm diagnostic/EDL IDs); stores device handle and UI mode. |
| `FUN_009cd94c` | "Checking for existing devices..." → searches `&pid_9008`; opens port; sends initial probe and `<nop value="Hello"/>`; checks `<?xml version` response or 4-byte status. Mirrors QcFire's Firehose handshake. |
| `FUN_009cd01c` | Sends `<power value="reset" />` (or `reset_to_edl` in sibling code) and waits up to 500 ms; logs success flag. |
| `FUN_009b4968` | Firehose configure/init flow: sends a 4-byte initial probe `(0, 0xffff?, 3000ms)` then configure eMMC/UFS XML, parses `memoryname="emmc"|"ufs"`, detects auth restrictions. Logs `Auth Enabled Device! You need Mi Auth Account to service!` when loader response contains `only nop and sig`, and `VIP/Auth Enabled Device! Not supported at the moment!` for `validation is enabled`. Also logs `Detecting Chip Type...`, `Failed [1]`. |
| `FUN_009b9b5c` | Sahara image info/request helper: sends a 0x30-byte packet (cmd=2/HELLO_RESP), reads 0x14+ bytes, handles response byte `0x03` (READ_DATA: fields at +0xc/+0x10) and `0x12` (READ_DATA64: fields at +0x10/+0x18); logs `Sahara Image Request Error!` / `Sahara Image Info Error!`. |
| `FUN_009be5ec` / `FUN_009be898` | Firehose read helpers using `<read ...>`; write PrimaryGPT (`gpt_main0.bin`). |
| `FUN_009beec0` / `FUN_009bf564` | "Reading Partition Table..." flows: read GPT via the helpers above, parse partitions, save/collect GPT/MSM data; errors `Read Error!`, `Failed to Read!`. |
| `FUN_009c103c` / `FUN_009c152c` | Program BackupGPT (`gpt_backup0.bin`) from rawprogram-style XML; log `Port Read Error!`. |
| `FUN_009c8f3c` | rawprogram XML flashing loop: parses `program` entries (`sector_size_in_bytes`, `file_sector_offset`, `num_partition_sectors`, `physical_partition_number`, `start_sector`); warns `WARNING! File %s is missing from program.` |
| `FUN_009cd204` / `FUN_009cd5c8` | Builds `physical_partition_number="%s"` fragments and scans a list for partition/LUN context (patch/erase helpers). |
| `FUN_0096ec68` | GPT / LUN dump flow: `Reading Dump [LUN%d]...`, `RAW_DUMP_LUN%d.BIN`, reads `gpt_main` / `gpt_back`; warns about USERDATA size/encryption. |
| `FUN_009686a8` | Custom FRP/MISC address/LUN UI validation: requires FRP address, FRP LUN, MISC address, MISC LUN; rejects zero addresses (`Address can not be 0.`) and LUN > 5 (`LUN can not be more than 5`). |
| `FUN_00982dc8` | XML/loader folder picker: requires `rawprogram*.xml` and finds loader by patterns `prog*firehose*ddr*.elf`, `prog*firehose*ddr*.mbn`, `prog*firehose*.elf`, `prog*firehose*.mbn`; errors `Loader not found in location.` / `Please select loader manually.` |
| `FUN_0099a31c` | Firmware flash preparation: scans `*.xml`, `*firehose*.elf`, `*firehose*.mbn`; references `SizeInSectorInSrc`, `Sahara`, `program`. |
| `FUN_009b2810` | Reads `rawprogram?.xml` selection into global config. |
| `FUN_009622b4` | HTTP/response parsing helper, not Firehose-specific. |

Transport helpers `FUN_009d89bc`, `FUN_009d8508`, `FUN_009d8d98` are partially obfuscated/indirect but show the expected shape:

- `0x9d8d98` enumerates COM/serial ports (registry + SetupAPI strings) for the Qualcomm diagnostic port.
- `0x9d89bc` performs write/read on the selected handle with timeout and retry parameters; used both for Sahara packets and Firehose XML/raw.
- `0x9d96c0` accumulates Firehose responses until `response value="` and `</data>` appear, with timeout.
- `0x9d9f74` is obfuscated/incomplete in Ghidra (bad instruction data); used as delay in QcFire (called with milliseconds like 0x32/500).

### 1.3 Recovered FRP / EDL UI strings

| String | VA (RVA + 0x400000) | Notes |
|---|---|---|
| `Init EDL Auth...` | `0x9b3a44` | Auth phase label |
| `Not Found` / `Found` after `Checking for existing devices...` | `0x9cd...` | 9008 detection |
| `Device in Firehose Mode Detected!` | `0x9c3418` | EDL/Firehose mode confirmation |
| `Would you like to Reset FRP now?` | `0x971704`, `0x988ef4`, `0x98aebc` | FRP confirmation prompts in different flows |
| `Reset FRP (Fastboot)` | `0x98dcfc` | Fastboot path (use `erase:frp` at `0x98dda0` / `0x98e1a4`) |
| `Reset FRP (Sideload)` | `0x98eec4` | Sideload path |
| `Resetting FRP Data...` | `0x98dd30` | Fastboot FRP reset log |
| `Resetting FRP...` | `0x98f01c` | Sideload FRP reset log |
| `Erasing FRP Data...` | `0x98a7fc` | EDL/Firehose FRP erase log |
| `FRP data not found!` / `FRP Data not found, Skipped!` / `Could not locate FRP data.` | `0x98a7e0` / `0x983594` / `0x988050` | Missing FRP partition/backup handling |
| `Resetting FRP Lock...` | `0x97e7fc` | FRP lock reset flow |
| `Please enter correct FRP Address` / `FRP LUN` / `MISC LUN` / `LUN can not be more than 5` | `0x968a0c` / `0x968a64` / `0x968a8c` / `0x968ad4` | Custom FRP/MISC address/LUN validation (`FUN_009686a8`) |
| `Select Folder with XML files, like: rawprogram.xml, patch0.xml etc.` | `0x982f70` | Flash folder prompt |
| `Firehose Loaders|prog*.efl;prog*.mbn;*.ulf|All Files|*.*` | `0x9836e4` | Loader file dialog |
| `*firehose*.elf`, `*firehose*.mbn`, `prog*firehose*ddr*.elf/.mbn` | many | Loader discovery |
| `Firehose Program XML|*program*.xml`, `Firehose Patch XML|patch*.xml` | `0x974668`, `0x9746cc` | XML selection |
| `_9008`, `&pid_9008` | `0x96d4bc`, `0x9b9170` | EDL USB matching |
| `Auth Enabled Device! You need Mi Auth Account to service!` / `VIP/Auth Enabled Device! Not supported at the moment!` | in `FUN_009b4968` | Auth/SLA restriction; not bypassed |

### 1.4 Fastboot EDL entry

Unpacked strings: `oem edl` (`0x972c50`), `reboot-edl` (`0x972f30`), `oem reboot-edl` (`0x98d5a4`). TurboFlash's Fastboot EDL reboot tries these in order (`FastbootClient.try_edl`).

## 2. Native implementation (`src/turboflash/device/qcom_edl.py`)

Implemented clean-room Python protocol code, cross-checked against the recovered QcFire templates and public Qualcomm Sahara/Firehose conventions. No QcFire/MSVCXR code is linked.

### 2.1 Transports

- `PyUsbEdlTransport` — `pyusb` bulk transport for VID `05C6`, PID `9008`; supports DLL directory registration (uses `G:\Hacktivator\win-x64\libusb-1.0.dll` when present), interface claim, bulk IN/OUT, re-enumeration after Sahara loader upload, cleanup.
- `EdlTransport` protocol allows mock/file transports for tests and future COM/QDL transports.
- Requires a WinUSB/libusb-compatible driver bound to the EDL interface. If libusb cannot enumerate or open the device, errors explain the likely driver issue.

### 2.2 Sahara loader upload

`SaharaClient` implements:

1. Read `HELLO` (0x01, 0x30 bytes): version/compatible/max_cmd_len/mode.
2. Send `HELLO_RESP` (0x02, 0x30 bytes): version 2, compatible 1, mode 0, reserved 1..6 (matches QcFire layout and public client behavior).
3. Handle `READ_DATA` (0x03: image_id, offset, length) and `READ_DATA_64` (0x12: 64-bit offset/length) by writing the requested loader slice.
4. Handle `END_IMAGE_TX` (0x04): check status 0; send `DONE` (0x05, 8 bytes); wait for `DONE_RESP` (0x06) / `CMD_READY` (0x0b).
5. Progress/log callbacks and cancellation checks.

### 2.3 Firehose XML client

`FirehoseClient` + `parse_firehose_response`:

- Builds recovered-template XML:
  - `configure`: `MemoryName="emmc|ufs"`, `Verbose="0"`, `AlwaysValidate="0"`, `ZlpAwareHost="1"`, `SkipStorageInit="0"` (+ optional `MaxPayloadSizeToTargetInBytes`).
  - `getvar`: `<getvar value="..."/>`.
  - `read`: `<read SECTOR_SIZE_IN_BYTES="..." num_partition_sectors="..." physical_partition_number="..." start_sector="..." />`.
  - `erase`: `<erase physical_partition_number="..." start_sector="..." num_partition_sectors="..." SECTOR_SIZE_IN_BYTES="..."  />` (exact QcFire formatting).
  - `power`: `<power value="reset|reset_to_edl|reset_to_fastboot"/>`; `nop`: `<nop value="Hello"/>`.
- Parses `<response value="ACK|NAK" ...>` attributes, `<log>` messages, and `<data key/value>` pairs.
- Handles mixed XML+raw responses for `<read>` (`rawmode="true"` ACK followed by raw bytes, including leftover-buffer handling), raw-only reads, chunking by `MaxPayloadSizeToTargetInBytes`, timeouts, cancellation, and NAK exceptions.
- Handles `<log>` preceding ACK/NAK and multi-packet XML assembly up to `</data>`.
- Read chunking keeps each request/response within the negotiated payload size (max 16 MiB per chunk; default 4 MiB if payload unknown).

### 2.4 GPT parser and session

`parse_gpt(data, sector_size, lun)`:

- Accepts LBA0-based buffers (protective MBR + GPT header at `sector_size`) or a buffer starting directly at the GPT header.
- Validates `EFI PART`, entry LBA, entry count/size bounds; parses type GUID, first/last LBA, attributes, UTF-16LE name; works for 512-byte (eMMC) and 4096-byte (UFS) sectors.

`EdlSession`:

- `open(loader_path)`:
  - Reads the first 0x30 bytes with a short timeout.
  - If `HELLO` (0x01) → Sahara mode; requires a loader file (file or folder resolved via `prog*firehose*.elf/.mbn` patterns); uploads it; calls `transport.reopen(12s)`; polls Firehose `<nop value="Hello"/>` until ACK (15 s).
  - If XML greeting or no unsolicited packet → assumes Firehose is already running; sends NOP and waits for ACK.
- `configure("auto"|"emmc"|"ufs")`: tries eMMC then UFS when `auto`; sets memory name, sector size (512 eMMC / 4096 UFS, override allowed), max payload from response.
- `getvar`, `read_sectors`, `read_gpt`, `erase_sectors`, `power`, `close`.

### 2.5 TurboFlash operations

| Operation | UI | CLI | Behaviour |
|---|---|---|---|
| `edl_info` | Qualcomm → EDL info (Sahara + Firehose) | `qualcomm edl-info --loader <file|dir> [--memory auto|emmc|ufs] [--dry-run]` | Opens EDL, uploads loader if Sahara, configures storage, queries `max-download-size`, `max-payload-size`, `serial` getvars (optional/NAK tolerated), returns memory name/sector size/max payload/Sahara hello/configure response. Read-only, CAUTION/experimental. |
| `edl_frp_erase` | Qualcomm → Erase FRP partition (EDL/Firehose) | `qualcomm edl-frp-erase --loader ... --confirm CONFIRM --erase-token ERASE_FRP [--lun 0] [--partition frp] [--start-sector N --num-sectors N] [--sector-size 512|4096] [--backup-dir DIR] [--reset] [--no-verify] [--dry-run]` | DESTRUCTIVE; requires `CONFIRM` + typed `ERASE_FRP`. Finds partition by name in GPT (default `frp`) or uses manual range (mirrors QcFire custom FRP Address/LUN). Reads partition to backup file (`backups/edl/frp_backup_<timestamp>_LUN<n>_<name>.bin`, SHA-256 logged) unless skipped; sends Firehose erase template; optionally reads back and reports all-zero/all-FF; optionally sends `<power value="reset"/>`. |

`max_payload`, GPT bounds, and partition name searches are validated; if `frp` is absent, the error lists partitions containing `frp`, `persist`, or `misc` and suggests `--partition` or explicit sector range.

## 3. Tests (`tests/test_qcom_edl.py`, 21 tests)

Protocol/unit coverage with a mock EDL transport (no hardware required):

- XML templates match recovered QcFire templates.
- Firehose response parsing (ACK/NAK/logs/data/rawmode).
- HELLO_RESP packet encoding.
- GPT parsing for 512-byte and 4096-byte sectors, truncated/invalid GPT errors.
- `FirehoseClient`: nop/configure/getvar/read/erase/power; mixed ACK+raw read; raw-only read; NAK exception.
- `SaharaClient`: HELLO → READ_DATA chunks → END_IMAGE_TX → DONE → DONE_RESP; invalid chunk rejection.
- `EdlSession`: already-Firehose connection; Sahara + loader upload + re-enumeration + NOP; auto configure eMMC→UFS fallback and sector-size selection; Sahara-without-loader error.
- Plugin: `edl_info` dry-run (no transport use), Firehose info, Sahara loader file/folder resolution, loader upload; `edl_frp_erase` confirmation/typed-token gates, backup + erase + read-back verify, manual sector range + reset, partition-not-found handling, dry-run no transport access.

Full suite after this work: **66 passed**.

## 4. Limitations / not yet done

- **No physical EDL device was available for hardware testing.** All Firehose/Sahara flows are validated only with protocol mocks; real-device verification on an authorized Qualcomm device with a matching signed Firehose loader is still required.
- **Drivers:** EDL transport requires libusb/WinUSB access to the 9008 device; QcFire's driver installation is not automated.
- **Authentication:** SLA / Mi Auth / VIP auth loaders are not bypassed. Loaders that only permit `nop`/`sig` or require tokens will fail configure/erase with the Firehose NAK or auth message; use a properly authorized loader/device.
- **Firmware flashing:** rawprogram/patch XML flashing (`program`, `patch` templates recovered from QcFire) is not implemented yet; only read/erase/info/FRP erase are native. Full flash support would need chunked `<program>` writes with ZLP/Ack handling, sparse image support, rawprogram/patch XML parsing, and extensive recovery safeguards.
- **NAND/other storage modes**, Firehose `getstorageinfo`, `getsha256digest`, peek/poke, and QcFire's `MSVCXR.dll` QLIB/EFS paths are not implemented.
- **No USBC/TCP transport**; only PyUSB bulk transport and test mocks.
- QcFire's anti-tool (`usbipd`) startup check is not bypassed.

## 5. Evidence map

| Claim | Evidence |
|---|---|
| QcFire erase/read/program/configure XML templates | `extracts/QcFire/unpacked_ghidra/strings_xrefs.tsv`; table at VA `0x16ece60`; `dynamic/xrefs_code.txt` |
| `FUN_009b4968` auth/configure flow | `extracts/QcFire/unpacked_ghidra/decompiled_firehose.c` |
| `FUN_009686a8` FRP/MISC address/LUN validation | `decompiled_firehose.c`; strings `Please enter correct FRP Address/LUN` |
| Firehose transport/response behavior | `decompiled_transport.c` (`FUN_009d96c0`, `FUN_009d89bc`, etc.) |
| Fastboot EDL candidates | `dynamic/strings_dump.txt`: `oem edl`, `reboot-edl`, `oem reboot-edl`; implemented in `FastbootClient.try_edl` |
| Fastboot FRP `erase:frp` | unpacked strings VA `0x98dda0`, `0x98e1a4` |
| Implemented Python protocol | `src/turboflash/device/qcom_edl.py`; `tests/test_qcom_edl.py` |

## 6. Real-flashability implementation (2026-12-18)

### 6.1 Firehose write engine (`device/qcom_edl.py`)

- Recovered templates added as `xml_program` (`0x9d0ffc`) and `xml_patch` (`0x9cc2d0` / `0x9d1308`), with XML attribute escaping and optional `filename`/`slot`.
- `FirehoseClient.program_sectors()`: sends `<program>` XML and requires setup ACK, streams sector-aligned chunks bounded by the negotiated payload size (bytes-like, file-like, or callable sources), optionally emits a zero-length USB packet (`PyUsbEdlTransport.write_zlp`) when `ZlpAwareHost` is active and the chunk is a multiple of the max packet size, supports progress/cancel, then waits for a final ACK (default 120 s timeout) and raises `FirehoseNak` on NAK.
- `FirehoseClient.patch()`: sends `<patch filename="DISK" .../>` and waits for ACK/NAK.
- Response handling hardened: `_recv_response` accumulates log-only `<data>` documents until an ACK/NAK arrives (and fails fast on malformed XML); `<read>` uses `_recv_read_response` with the same tolerance.
- `EdlSession.configure()` parses all payload-size response attribute variants and clamps to 1 sector..16 MiB, tracks `ZlpAwareHost`, and maps auth-restricted loader responses (`only nop and sig`, `validation is enabled`, etc.) to an explicit “authenticated loader required; TurboFlash does not bypass loader authentication” error.
- Geometry/partition helpers: `DiskGeometry` / `parse_gpt_geometry`, `EdlSession.read_geometry()`, `scan_partitions(luns)` (default LUN 0–5, skipping unreadable LUNs), `find_partition(name, luns)`, session `program_sectors()` / `patch()`.

### 6.2 Package planner (`device/qcom_package.py`)

- `discover_packages(folder)` recursively finds `rawprogram*.xml`, pairs `patch*.xml` by index or single patch in the same folder, resolves a matching Firehose loader near the XML/root, and flags risk candidates (`wipe_variant` for name hints `wipe/erase/format/clean`; `gpt_replace` when entries replace `PrimaryGPT`/`BackupGPT` or reference `gpt_main`/`gpt_backup`).
- `build_flash_plan()` parses `<program>`, `<erase>` and `<patch>` entries with:
  - safe package-relative file resolution (rejects absolute paths and traversal outside the package folder);
  - `NUM_DISK_SECTORS` expression evaluation (handles trailing-dot literals, defers to live device geometry when needed);
  - Android sparse image parsing/expansion (`0xED26FF3A`, RAW `0xCAC1`, FILL `0xCAC2`, skipping DONT_CARE/CRC32, validating chunk geometry and expanded size equals declared sectors);
  - patch validation (`filename="DISK"` only, sector offsets/sizes, safe expression characters for values such as `CRC32(...)`/`NUM_DISK_SECTORS-...`);
  - image size checks, LUN 0–5 and sector-size (512/4096) checks, overlap rejection within a LUN, and GPT replacement tracking;
  - serialisable `FlashPlan.to_dict()` with ops/program/patch/erase counts, total bytes, risks/warnings and `needs_geometry`.
- `validate_plan_against_gpt(plan, gpt_by_lun)` checks sector size, that non-GPT labels exist on the declared LUN, and that write ranges stay inside the live partition bounds.
- `FileRegionSource` / `FillSource` / `make_program_source` / `read_expected_bytes` provide streaming sources (including zero padding for short single-partition images) and bounded read-back verification data.

### 6.3 New operations (plugin / CLI / UI)

| Operation | Gates | Notes |
|---|---|---|
| `edl_plan` — CLI `qualcomm edl-plan` | safe, no device access | Auto-discovery; ambiguous candidates require `select=<n>` or explicit `rawprogram`; wipe variants require `allow_wipe=1`; returns full plan JSON. |
| `edl_backup_partition` — `qualcomm edl-backup-partition` | safe read-only | GPT name scan across LUNs (`--lun auto`) or manual range; saves SHA-256-verified backup under `backups/edl/`. |
| `edl_flash_partition` — `qualcomm edl-flash-partition` | destructive/experimental: `CONFIRM` + `FLASH_<PARTITION>` | Raw or sparse image; partition bounds/size validation; backs up existing partition (unless skipped); programs; optional read-back verify; optional reset. |
| `edl_flash_package` — `qualcomm edl-flash-package` | destructive/experimental: `CONFIRM` + `FLASH_PACKAGE` | Re-plans with live disk geometry, validates sector size + live GPT before any write, backs up GPT + plan JSON, executes program/patch/erase ops in order with progress, optional critical/all read-back verify, optional reset; failure reports partial completed ops. |
| `edl_frp_erase` (hardened) — `qualcomm edl-frp-erase` | destructive/experimental: `CONFIRM` + `ERASE_FRP` | `--lun auto` scans LUN 0–5 for `frp` case-insensitively; backup, erase, read-back blank check, optional reset; never auto-selects `persist`/`misc`. |
| `fastboot_frp_erase` — `qualcomm fastboot-frp-erase` | destructive/experimental: `CONFIRM` + `ERASE_FRP` | `fastboot erase frp`; reports locked-bootloader rejection and remote error text. |
| `fastboot_flash_partition` — `qualcomm fastboot-flash` | destructive/experimental: `CONFIRM` + `FLASH_<PARTITION>` | `fastboot [--slot=a|b|all] flash <partition> <image>`; reports locked-bootloader rejection. |
| `fastboot_unlock` — `qualcomm fastboot-unlock` | destructive/experimental: `CONFIRM` + `UNLOCK` | Generic vendor-authorized flow: optional ADB→bootloader reboot, reads `unlocked`/`secure`/`flashing get_unlock_ability`, tries `flashing unlock` then legacy `oem unlock [code]` (120 s device-prompt wait), rechecks `unlocked`, reboots; unlock codes are redacted from logs/results/UI confirmation summary. No code/token generation or bypass. |

`device/fastboot.py` gained `getvar(key)`, `oem`, `flashing`, `erase`, `flash`, `wait_for_device`, `run_ok` and `parse_fastboot_status` (`OKAY`/`FAILED`). `device/adb.py` gained `wait_for_device`. UI `InputDialog` gained `folder`/`file` picker fields, and dialogs were added for every new operation.

### 6.4 Test and hardware status

- `tests/test_qcom_flash.py` (new) + extended `tests/test_qcom_edl.py` + CLI/UI smoke tests cover: recovered program/patch XML, chunking/ZLP/NAK/truncation, log-only XML tolerance, patch application, expression evaluation, discovery/ambiguity/wipe gating, path traversal, sparse expansion/mismatch, overlap, geometry/GPT validation, fake-device full package flash (program + sparse + patch + GPT/plan backup + read-back verify + reset), sector mismatch block, single-partition raw/pad/too-large/token gates, multi-LUN FRP erase, Fastboot wrappers, Fastboot FRP/flash rejection/success, and generic unlock flows including locked Huawei ALE-L21 failure reporting and unlock-code redaction.
- **Hardware verification is still pending for every EDL write/backup path**; they are marked experimental and require explicit confirmation + typed tokens. The authorized device on hand is a **Huawei P8 Lite ALE-L21 (Kirin 620, locked bootloader)**, which has no Qualcomm 9008/Sahara/Firehose mode and can only exercise Fastboot read-only/dry-run/rejection paths. A Qualcomm device (e.g. P8 Lite **ALE-L04**, Snapdragon 615) with matching signed loader + rawprogram/patch package and WinUSB/libusb driver is required for hardware validation, starting with read-only `edl-info` and `edl_backup_partition`.
- **Not implemented / out of scope:** SLA/Mi Auth/VIP loader authentication bypass, vendor unlock-code/token generation, QcFire's recovered Xiaomi `data.um3` → `/dev/block/by-name/efisp` via MIUI `miui.mqsas.IMQSNative` unlock path (proprietary blob + device-specific exploit), QcFire `MSVCXR.dll` QLIB/EFS, sideload/exploit FRP flows, Kirin test-point/Factory-mode tools.
