"""Native Apple DFU / Recovery USB transport (libirecovery replacement).

Implements the Apple BootROM DFU and iBoot recovery USB protocol over
PyUSB/libusb: device discovery by VID/PID, serial-string identity parsing,
DFU status/state handling, DFU CRC-terminated image uploads, recovery bulk
uploads, and iBoot control commands. No irecovery/gaster helper executables
are required.
"""
from __future__ import annotations

import os
import re
import struct
import time
from collections.abc import Callable, Iterable
from typing import Any

APPLE_VID = 0x05AC
MODE_WTF = 0x1222
MODE_DFU = 0x1227
MODE_PORT_DFU = 0xF014
MODE_RECOVERY_1 = 0x1280
MODE_RECOVERY_2 = 0x1281
MODE_RECOVERY_3 = 0x1282
MODE_RECOVERY_4 = 0x1283
MODE_KIS = 0x1881
APPLE_USB_PIDS = {MODE_WTF, MODE_DFU, MODE_PORT_DFU, MODE_RECOVERY_1, MODE_RECOVERY_2,
                  MODE_RECOVERY_3, MODE_RECOVERY_4}
DFU_PIDS = {MODE_DFU, MODE_PORT_DFU, MODE_WTF}
RECOVERY_PIDS = {MODE_RECOVERY_1, MODE_RECOVERY_2, MODE_RECOVERY_3, MODE_RECOVERY_4}

DFU_DNLOAD = 1
DFU_UPLOAD = 2
DFU_GETSTATUS = 3
DFU_CLRSTATUS = 4
DFU_GETSTATE = 5
DFU_ABORT = 6

DFU_STATE_IDLE = 2
DFU_STATE_MANIFEST_SYNC = 6
DFU_STATE_MANIFEST = 7
DFU_STATE_MANIFEST_WAIT_RESET = 8
DFU_STATE_ERROR = 10

DFU_PACKET_SIZE = 0x800
RECOVERY_PACKET_SIZE = 0x8000
EP0_PACKET_SIZE = 0x40
USB_TIMEOUT_MS = 5000

# Supported ramdisk targets (board id, chip id) -> product/model.
_BOARD_PRODUCTS: dict[tuple[int, int], tuple[str, str]] = {
    (0x06, 0x7000): ("iPhone7,2", "n61ap"),
    (0x0A, 0x8960): ("iPad4,4", "j85ap"),
    (0x0C, 0x8960): ("iPad4,5", "j86ap"),
    (0x0E, 0x8960): ("iPad4,6", "j87ap"),
}

_FIELD_RE = {
    "CPID": re.compile(r"CPID:([0-9A-Fa-f]+)"),
    "CPRV": re.compile(r"CPRV:([0-9A-Fa-f]+)"),
    "CPFM": re.compile(r"CPFM:([0-9A-Fa-f]+)"),
    "SCEP": re.compile(r"SCEP:([0-9A-Fa-f]+)"),
    "BDID": re.compile(r"BDID:([0-9A-Fa-f]+)"),
    "ECID": re.compile(r"ECID:([0-9A-Fa-f]+)"),
    "IBFL": re.compile(r"IBFL:([0-9A-Fa-f]+)"),
    "SRTG": re.compile(r"SRTG:\[([^\]]*)\]"),
    "SRNM": re.compile(r"SRNM:\[([^\]]*)\]"),
    "IMEI": re.compile(r"IMEI:\[([^\]]*)\]"),
    "PWND": re.compile(r"PWND:\[([^\]]*)\]"),
}


class AppleUsbError(RuntimeError):
    pass


class AppleUsbUnavailable(AppleUsbError):
    pass


def normalize_hex(value: str, width: int = 4) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    try:
        return f"0x{int(text, 16):0{width}x}"
    except ValueError:
        return text


def mode_for_pid(pid: int) -> str:
    if pid in DFU_PIDS:
        return "WTF" if pid == MODE_WTF else "DFU"
    if pid in RECOVERY_PIDS:
        return "RECOVERY"
    return "UNKNOWN"


def parse_recovery_serial(serial: str, pid: int | None = None) -> dict[str, str]:
    """Parse an Apple DFU/recovery USB serial-number string into device fields."""
    text = serial or ""
    if not text:
        return {}
    out: dict[str, str] = {}
    raw_values: dict[str, int] = {}
    for key, pattern in _FIELD_RE.items():
        match = pattern.search(text)
        if not match:
            continue
        raw = match.group(1).strip()
        if key == "SRTG":
            out[key] = raw
            continue
        if key == "SRNM":
            out["SERIAL"] = raw
            continue
        if key == "PWND":
            out[key] = raw
            continue
        try:
            number = int(raw, 16)
        except ValueError:
            continue
        raw_values[key] = number
        if key in {"CPID", "CPRV", "CPFM", "SCEP", "BDID"}:
            out[key] = f"0x{number:04x}"
        elif key == "ECID":
            out[key] = f"0x{number:x}"
        else:
            out[key] = f"0x{number:x}"
    cpid = raw_values.get("CPID")
    bdid = raw_values.get("BDID")
    if cpid is not None and bdid is not None and (bdid, cpid) in _BOARD_PRODUCTS:
        product, model = _BOARD_PRODUCTS[(bdid, cpid)]
        out.setdefault("PRODUCT", product)
        out.setdefault("MODEL", model)
    elif cpid == 0x7000:
        out.setdefault("PRODUCT", "iPhone7,2")
        out.setdefault("MODEL", "n61ap")
    mode = mode_for_pid(pid) if pid is not None else "DFU"
    out["MODE"] = mode
    if text and not any(k in out for k in ("CPID", "PRODUCT", "MODEL", "ECID", "MODE")):
        return {}
    return out


def format_recovery_info(info: dict[str, str]) -> str:
    """Render an ``irecovery -q`` style summary for logs and compatibility."""
    order = ("PRODUCT", "MODEL", "CPID", "CPRV", "BDID", "ECID", "PWND", "MODE", "SRTG", "SERIAL")
    return "\n".join(f"{key}: {info[key]}" for key in order if info.get(key))


def _crc32_init() -> list[int]:
    table: list[int] = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (0xEDB88320 ^ (c >> 1)) if (c & 1) else (c >> 1)
        table.append(c & 0xFFFFFFFF)
    return table


_CRC_TABLE = _crc32_init()


def dfu_crc32(data: bytes, seed: int = 0xFFFFFFFF) -> int:
    crc = seed
    for byte in data:
        crc = _CRC_TABLE[(crc & 0xFF) ^ byte] ^ (crc >> 8)
    return crc & 0xFFFFFFFF


def _prepare_pyusb(dll_dirs: Iterable[str] | None = None):
    for directory in dll_dirs or []:
        if not directory or not os.path.isdir(directory):
            continue
        try:
            if os.name == "nt" and hasattr(os, "add_dll_directory"):
                os.add_dll_directory(directory)
        except OSError:
            pass
        path = os.environ.get("PATH", "")
        if directory.lower() not in path.lower():
            os.environ["PATH"] = directory + os.pathsep + path
    try:
        import usb.core  # type: ignore
        import usb.util  # type: ignore
    except Exception as exc:  # pragma: no cover - optional dependency
        raise AppleUsbUnavailable(f"pyusb is not available: {exc}") from exc
    return usb


class NativeAppleUsb:
    """One opened Apple DFU/recovery device talk over USB control/bulk endpoints."""

    def __init__(self, device: Any = None, *, pid: int = MODE_DFU,
                 usb_module: Any = None, dll_dirs: Iterable[str] | None = None,
                 timeout_ms: int = USB_TIMEOUT_MS):
        self.dev = device
        self.pid = pid
        self.mode = mode_for_pid(pid)
        self.usb = usb_module
        self.dll_dirs = list(dll_dirs or [])
        self.timeout_ms = timeout_ms
        self.serial = ""
        self.info: dict[str, str] = {}

    @classmethod
    def open(cls, *, pid: int | None = None, dll_dirs: Iterable[str] | None = None,
             timeout_ms: int = USB_TIMEOUT_MS, device: Any = None) -> NativeAppleUsb:
        usb = None
        if device is None:
            usb = _prepare_pyusb(dll_dirs)
            candidates: list[Any] = []
            if pid is not None:
                try:
                    found = usb.core.find(idVendor=APPLE_VID, idProduct=pid)
                    if found is not None:
                        candidates.append(found)
                except Exception as exc:
                    raise AppleUsbUnavailable(f"USB discovery failed: {exc}") from exc
            else:
                for candidate_pid in (MODE_PORT_DFU, MODE_DFU, MODE_WTF, MODE_RECOVERY_1,
                                      MODE_RECOVERY_2, MODE_RECOVERY_3, MODE_RECOVERY_4):
                    try:
                        found = usb.core.find(idVendor=APPLE_VID, idProduct=candidate_pid)
                    except Exception:
                        found = None
                    if found is not None:
                        candidates.append(found)
                        break
            if not candidates:
                raise AppleUsbError("No Apple DFU or recovery USB device found.")
            device = candidates[0]
            try:
                pid = int(device.idProduct)
            except Exception:
                pid = pid or MODE_DFU
        instance = cls(device, pid=int(pid or MODE_DFU), usb_module=usb, timeout_ms=timeout_ms)
        instance._open_device()
        return instance

    def _open_device(self) -> None:
        dev = self.dev
        try:
            dev.set_configuration(1)
        except Exception:
            try:
                dev.set_configuration()
            except Exception:
                pass
        if self.mode == "DFU":
            try:
                dev.set_interface_altsetting(interface=0, alternate_setting=0)
            except Exception:
                try:
                    dev.ctrl_transfer(0x00, 0x0B, 0, 0, None, self.timeout_ms)
                except Exception:
                    pass
        else:
            try:
                dev.set_interface_altsetting(interface=0, alternate_setting=0)
            except Exception:
                pass
            if self.pid in (MODE_RECOVERY_3, MODE_RECOVERY_4):
                try:
                    dev.set_interface_altsetting(interface=1, alternate_setting=1)
                except Exception:
                    pass
        self.serial = self._read_serial()
        self.info = parse_recovery_serial(self.serial, self.pid)

    def _read_serial(self) -> str:
        dev = self.dev
        try:
            serial = getattr(dev, "serial_number", None)
            if serial:
                return str(serial)
        except Exception:
            pass
        # Read the device descriptor to discover iSerialNumber, then read that string descriptor.
        index = 0
        try:
            descriptor = bytes(dev.ctrl_transfer(0x80, 0x06, 0x0100, 0, 18, self.timeout_ms))
            if len(descriptor) >= 17:
                index = int(descriptor[16])
        except Exception:
            try:
                index = int(getattr(dev, "iSerialNumber", 0) or 0)
            except Exception:
                index = 0
        for langid in (0x0409, 0):
            try:
                data = dev.ctrl_transfer(0x80, 0x06, 0x0300 | index, langid, 255, self.timeout_ms)
                raw = bytes(data)
                if len(raw) >= 2 and raw[1] == 0x03:
                    length = min(len(raw), raw[0])
                    return raw[2:length].decode("utf-16-le", errors="ignore").rstrip("\x00")
            except Exception:
                continue
        return ""

    def close(self) -> None:
        if self.dev is None:
            return
        if self.usb is not None:
            try:
                self.usb.util.dispose_resources(self.dev)
            except Exception:
                pass
        self.dev = None

    def __enter__(self) -> NativeAppleUsb:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def query_info(self) -> dict[str, str]:
        return dict(self.info)

    # ------------------------------------------------------------ USB primitives
    def _ctrl_out(self, request_type: int, request: int, value: int, index: int,
                  data: bytes, timeout_ms: int | None = None) -> int:
        if self.dev is None:
            raise AppleUsbError("USB device is not open.")
        try:
            result = self.dev.ctrl_transfer(
                request_type, request, value, index, bytes(data),
                timeout_ms if timeout_ms is not None else self.timeout_ms)
        except Exception as exc:
            raise AppleUsbError(f"USB control OUT failed: {exc}") from exc
        return int(result) if result is not None else len(data)

    def _ctrl_in(self, request_type: int, request: int, value: int, index: int,
                 length: int, timeout_ms: int | None = None) -> bytes:
        if self.dev is None:
            raise AppleUsbError("USB device is not open.")
        try:
            result = self.dev.ctrl_transfer(
                request_type, request, value, index, length,
                timeout_ms if timeout_ms is not None else self.timeout_ms)
        except Exception as exc:
            raise AppleUsbError(f"USB control IN failed: {exc}") from exc
        return bytes(result)

    def dfu_state(self) -> int:
        data = self._ctrl_in(0xA1, DFU_GETSTATE, 0, 0, 1)
        if not data:
            raise AppleUsbError("DFU GETSTATE returned no data.")
        return int(data[0])

    def dfu_status(self) -> tuple[int, int]:
        """Return (bStatus, bState) from DFU GETSTATUS."""
        data = self._ctrl_in(0xA1, DFU_GETSTATUS, 0, 0, 6)
        if len(data) < 6:
            raise AppleUsbError("DFU GETSTATUS returned a short response.")
        return int(data[0]), int(data[4])

    def _recovery_upload(self, data: bytes, progress: Callable[[float], None],
                         timeout_ms: int) -> None:
        try:
            self._ctrl_out(0x41, 0, 0, 0, b"", timeout_ms)
        except AppleUsbError:
            pass
        total = len(data)
        done = 0
        while done < total:
            chunk = data[done:done + RECOVERY_PACKET_SIZE]
            try:
                written = self.dev.write(0x04, chunk, timeout_ms)
            except Exception as exc:
                raise AppleUsbError(f"Recovery bulk write failed: {exc}") from exc
            if written is not None and int(written) != len(chunk):
                raise AppleUsbError(f"Recovery short write: {written}/{len(chunk)} bytes.")
            done += len(chunk)
            progress(done * 100.0 / total if total else 100.0)
        if total and total % 512 == 0:
            try:
                self.dev.write(0x04, b"", timeout_ms)
            except Exception:
                pass

    def _dfu_upload(self, data: bytes, progress: Callable[[float], None],
                    timeout_ms: int) -> None:
        state = self.dfu_state()
        if state == DFU_STATE_ERROR:
            raise AppleUsbError("DFU device is in error state; aborting upload.")
        if state != DFU_STATE_IDLE:
            raise AppleUsbError(f"DFU device is not idle (state {state}); re-enter DFU and retry.")
        total = len(data)
        packets = max(1, (total + DFU_PACKET_SIZE - 1) // DFU_PACKET_SIZE)
        crc = 0xFFFFFFFF
        suffix_prefix = bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xAC, 0x05, 0x00, 0x01,
                               0x55, 0x46, 0x44, 0x10])
        for index in range(packets):
            start = index * DFU_PACKET_SIZE
            chunk = data[start:start + DFU_PACKET_SIZE]
            crc = dfu_crc32(chunk, crc)
            final = index == packets - 1
            if final:
                crc = dfu_crc32(suffix_prefix, crc)
                suffix = suffix_prefix + struct.pack("<I", crc & 0xFFFFFFFF)
                if len(chunk) + 16 > DFU_PACKET_SIZE:
                    self._ctrl_out(0x21, DFU_DNLOAD, index, 0, chunk, timeout_ms)
                    chunk = b""
                chunk = chunk + suffix
            written = self._ctrl_out(0x21, DFU_DNLOAD, index, 0, chunk, timeout_ms)
            if written != len(chunk):
                raise AppleUsbError(f"DFU short control write: {written}/{len(chunk)} bytes.")
            _status, state = self.dfu_status()
            attempts = 0
            while state != 5 and attempts < 20:
                time.sleep(0.05 if self.usb is None else 0.2)
                _status, state = self.dfu_status()
                attempts += 1
            if state != 5:
                raise AppleUsbError(f"DFU did not return to idle after packet {index} (state {state}).")
            progress((index + 1) * 100.0 / packets)

    def send_buffer(self, data: bytes, progress_cb: Callable[[float], None] | None = None,
                    timeout_ms: int | None = None) -> None:
        progress = progress_cb or (lambda _pct: None)
        timeout = timeout_ms if timeout_ms is not None else self.timeout_ms
        if self.mode == "DFU":
            self._dfu_upload(data, progress, timeout)
        else:
            self._recovery_upload(data, progress, timeout)

    def send_file(self, path: str, progress_cb: Callable[[float], None] | None = None,
                  timeout_ms: int | None = None) -> None:
        with open(path, "rb") as fh:
            data = fh.read()
        if not data:
            raise AppleUsbError(f"Image file is empty: {path}")
        self.send_buffer(data, progress_cb=progress_cb, timeout_ms=timeout_ms)

    def recv_buffer(self, length: int, timeout_ms: int | None = None) -> bytes:
        timeout = timeout_ms if timeout_ms is not None else self.timeout_ms
        if self.mode == "DFU":
            out = bytearray()
            remaining = length
            while remaining > 0:
                chunk_size = min(remaining, DFU_PACKET_SIZE)
                chunk = self._ctrl_in(0xA1, DFU_UPLOAD, 0, 0, chunk_size, timeout)
                if len(chunk) != chunk_size:
                    raise AppleUsbError(f"DFU upload short read: {len(chunk)}/{chunk_size} bytes.")
                out.extend(chunk)
                remaining -= chunk_size
            return bytes(out)
        out = bytearray()
        remaining = length
        while remaining > 0:
            chunk_size = min(remaining, RECOVERY_PACKET_SIZE)
            try:
                chunk = bytes(self.dev.read(0x81, chunk_size, timeout))
            except Exception as exc:
                raise AppleUsbError(f"Recovery bulk read failed: {exc}") from exc
            if not chunk:
                raise AppleUsbError("Recovery bulk read returned no data.")
            out.extend(chunk)
            remaining -= len(chunk)
        return bytes(out)

    def send_command(self, command: str, timeout_ms: int | None = None) -> None:
        if not command:
            raise AppleUsbError("Empty recovery command.")
        payload = command.encode("ascii", errors="strict") + b"\0"
        self._ctrl_out(0x40, 0, 0, 0, payload,
                       timeout_ms if timeout_ms is not None else self.timeout_ms)

    def reset(self) -> None:
        if self.dev is None:
            return
        try:
            self.dev.reset()
        except Exception as exc:
            raise AppleUsbError(f"USB reset failed: {exc}") from exc

    def pwn(self, progress_cb: Callable[[str], None] | None = None) -> bool:
        """Run native checkm8 against this DFU device."""
        from turboflash.device.apple_checkm8 import checkm8_pwn
        return checkm8_pwn(self, progress_cb=progress_cb)


def find_first_device(*, dll_dirs: Iterable[str] | None = None,
                      timeout_ms: int = USB_TIMEOUT_MS) -> NativeAppleUsb | None:
    try:
        return NativeAppleUsb.open(dll_dirs=dll_dirs, timeout_ms=timeout_ms)
    except AppleUsbError:
        return None


def get_usb_info(*, dll_dirs: Iterable[str] | None = None,
                 timeout: float = 8.0) -> dict[str, str]:
    device = None
    try:
        device = NativeAppleUsb.open(dll_dirs=dll_dirs, timeout_ms=int(timeout * 1000))
        return device.query_info()
    except Exception:
        return {}
    finally:
        if device is not None:
            device.close()


def upload_usb_file(path: str, *, dll_dirs: Iterable[str] | None = None,
                    progress_cb: Callable[[float], None] | None = None,
                    timeout: float = 60.0) -> None:
    device = NativeAppleUsb.open(dll_dirs=dll_dirs, timeout_ms=int(timeout * 1000))
    try:
        device.send_file(path, progress_cb=progress_cb, timeout_ms=int(timeout * 1000))
    finally:
        device.close()


def send_usb_command(command: str, *, dll_dirs: Iterable[str] | None = None,
                     timeout: float = 20.0) -> None:
    device = NativeAppleUsb.open(dll_dirs=dll_dirs, timeout_ms=int(timeout * 1000))
    try:
        device.send_command(command, timeout_ms=int(timeout * 1000))
    finally:
        device.close()
