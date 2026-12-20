# Unisoc / Spreadtrum Download-Mode & FDL Scaffold

Date: 2026-12-18
Status: transport/descriptor-only scaffold; FDL protocol operations explicitly not implemented.
Files: `src/turboflash/device/sprd_fdl.py`, `src/turboflash/plugins/unisoc.py`, `tests/test_sprd_scaffold.py`.

## What is implemented

- `PyUsbSprdTransport` for Unisoc/Spreadtrum USB devices (`VID 0x1782`, common download PIDs `0x4D00`, `0x4D01`, `0x5D01`, `0x1000`, configurable PID/serial), using PyUSB/libusb DLL dirs; descriptor reporting (VID/PID/serial/product/manufacturer).
- `SerialSprdTransport` for COM-port download/VCOM links via pyserial; descriptor reporting (port/baudrate).
- `SprdFdlClient` interface scaffold whose FDL operations (`upload_fdl1`, `upload_fdl2`, `storage_info`, `read_partition_table`, `read_flash`, `write_flash`) raise `SprdUnsupportedError` with an explicit explanation; no guessed binary protocol bytes are sent.
- Plugin operations:
  - `sprd_transport_info` (SAFE, experimental): dry-run or open the selected transport and return descriptors only; no FDL commands are sent.
  - `sprd_fdl_info`, `sprd_backup_partition`: explicit “not implemented in this scaffold” placeholders.
  - `sprd_write_partition`: enforces `CONFIRM` + typed `WRITE_<PARTITION>` gates before returning the explicit not-implemented error.
- CLI: `unisoc transport-info [--port --vid --pid --dry-run]`; UI dialog for transport info and placeholder gates; guide text updated with boundaries.
- Registry uses the extended `UnisocPlugin` subclass; the base scaffold remains importable from `plugins/generic_adb.py` for existing tests.

## Why FDL is not implemented

No clean-room, publicly validated specification for the FDL1/FDL2 upload and flash-read/write binary commands was available for this scaffold. Rather than guessing commands, the transport/descriptor layer and explicit unsupported placeholders were implemented. No secure-boot/authentication bypass is attempted and no vendor FDL binaries are bundled.

## Tests

`tests/test_sprd_scaffold.py` covers transport-info dry-run/real/failure/close, placeholder unsupported errors and confirmation/token gates, `SprdFdlClient` unsupported methods, CLI dry-run, and Xiaomi/Huawei guide boundary notes.
