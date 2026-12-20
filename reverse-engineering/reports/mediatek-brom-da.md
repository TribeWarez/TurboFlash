# MediaTek BROM / PreLoader / Download Agent Scaffold

Date: 2026-12-18
Status: clean-room implementation, mock/protocol-tested only; hardware validation pending.
Files: `src/turboflash/device/mtk_brom.py`, `src/turboflash/device/mtk_scatter.py`, `src/turboflash/plugins/mediatek.py`, `tests/test_mtk_brom.py`.

## Scope

The MediaTek scaffold implements public interoperability behavior for BROM/PreLoader discovery and a modern XFLASH-style Download Agent (DA) session:

- USB transport for `VID 0x0E8D` (common BROM/PreLoader/DA PIDs) via PyUSB/libusb and pyserial transport for PreLoader VCOM COM ports.
- Handshake sequence `A0 0A 50 05` sent byte-by-byte, accepting complement echo (UART/BROM convention) or same-byte echo (some USB command-mode BROMs).
- BROM identification: `GET_BL_VER 0xFE` (returns `0xFE` in BROM, PreLoader version otherwise), `GET_HW_CODE 0xFD`, `GET_VERSION 0xFF`, `GET_HW_SW_VER 0xFC`, `GET_TARGET_CONFIG 0xD8` (big-endian u32 config + u16 status).
- Target-config flags: `SBC 0x1`, `SLA 0x2`, `DAA 0x4`, `SWJTAG 0x8`, `EPP 0x10`, `CERT 0x20`, `MEMREAD 0x40`, `MEMWRITE 0x80`, `CMDC8 0x100`.
- DA upload: `SEND_DA 0xD7` with echo fields (address, data length, signature length), status u16, XOR-16 checksum over little-endian words, chunked upload with ZLP boundaries, checksum/status check; `JUMP_DA 0xD5`.
- DA XFLASH framing: magic `0xFEEEEEEF`, protocol-flow datatype `1`, sync signal `0x434E5953`; `DEVICE_CTRL 0x010009` with `GET_EMMC_INFO 0x040001`, `GET_NAND_INFO 0x040002`, `GET_NOR_INFO 0x040003`, `GET_UFS_INFO 0x040004`, `GET_DA_VERSION 0x040005`, `GET_PACKET_LENGTH 0x040007`, `GET_PARTITION_TBL_CATA 0x040009`, `SLA_ENABLED_STATUS 0x040016`; `READ_DATA 0x010005` / `WRITE_DATA 0x010004` with the 56-byte storage/parttype/offset/length + NandExtension parameter block.
- Storage detection: probes eMMC/UFS/NAND/NOR info responses, parses capacities/sector sizes and chooses the DA storage/partition codes (`EMMC=0x1/part 8`, `UFS=0x30/part 3`, `NAND=0x10`, `NOR=0x20`).
- eMMC/UFS partition table: reads 0x8000 bytes at offset 0 via `READ_DATA` and parses GPT with the shared GPT parser; NAND/NOR/PMT paths return explicit “not implemented in the scaffold” errors.

## Authentication / safety boundaries

- `assert_not_auth_protected()` refuses targets when `SLA`, `DAA`, `CERT`, `MEMREAD`, or `MEMWRITE` flags are set.
- `SEND_DA` status `0x1D0D` (and mapped auth statuses) raises `MtkAuthRequired` before any data upload.
- DA `SLA_ENABLED_STATUS` returning non-zero raises `MtkAuthRequired` after sync.
- No SLA challenge/response, DAA/certificate authorization, memory-auth bypass, BROM exploit, vendor DA/preloader redistribution, legacy DA or XML/DA2 protocol support. DA files and their load address are user-supplied.

## Offline scaffold

`mtk_scatter.py` parses SP Flash Tool scatter text into partition records (`ScatterPartition`) without touching a device: index, name, file name, size, linear/physical start address, region, storage, flags and operation type. It is intended for future package validation/scatter workflows; it performs no flashing.

## Plugin operations / UI / CLI

- `mtk_brom_info` (SAFE, experimental): handshake + identify + security flags; read-only.
- `mtk_da_info` (CAUTION, experimental): security gate, DA upload/jump, XFLASH sync, storage detection, GPT list.
- `mtk_backup_partition` (SAFE read-only, experimental): GPT lookup, DA read, SHA-256 backup.
- `mtk_write_partition` (DESTRUCTIVE, experimental, `CONFIRM` + `WRITE_<PARTITION>`): GPT bounds/image validation, backup unless skipped, zero-padded write, optional read-back verify.
- CLI: `mediatek brom-info`, `da-info`, `backup-partition`, `write-partition`; UI dialogs with folder/file pickers, PackageSelectDialog/PlanPreviewDialog for destructive plan review, and Settings fields for DA path/address/backup dir/DLL dir.
- Guide text documents auth refusal and unimplemented areas.

## Tests

`tests/test_mtk_brom.py` (20 tests) uses a fake BROM/DA transport: checksum/flags, DA resolve validation, BROM/PreLoader handshake + failure, auth flags and `0x1D0D` refusal, DA upload/jump/sync, storage detection for eMMC/UFS/NAND/NOR, SLA-enabled refusal, GPT read/write, NAND unsupported error, fragmented frame delivery, malformed magic, scatter parsing, plugin info/auth gate/DA info/backup/write/oversize/unknown partition, CLI dry-runs. Hardware validation pending.
