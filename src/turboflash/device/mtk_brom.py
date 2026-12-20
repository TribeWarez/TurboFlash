"""Clean-room MediaTek BROM / PreLoader / Download Agent (XFLASH) scaffold.

Implements the publicly documented MediaTek BROM/PreLoader handshake, target
identification, security-flag inspection, DA upload (SEND_DA/JUMP_DA), and a
minimal XFLASH-style DA client for storage-type detection, GPT partition-table
reading and partition read/write.

Authentication/SLA-protected targets are deliberately refused: this module never
performs SLA challenge/response, DAA/certificate authorization, memory-auth
bypasses, or BROM exploits. Vendor DA/preloader binaries are supplied by the
user and are not bundled.
"""
from __future__ import annotations

import hashlib
import os
import struct
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from turboflash.device.qcom_edl import GptPartition, parse_gpt
from turboflash.device.usb_common import is_usb_timeout

# ---------------------------------------------------------------------------
# Constants (public MediaTek BROM / XFLASH protocol values)
# ---------------------------------------------------------------------------

MTK_VID = 0x0E8D
MTK_BROM_PIDS = (0x0003, 0x2000, 0x2001, 0xF200, 0xD1E9, 0xD1E2, 0xD1EC, 0xD1DD)

BROM_HANDSHAKE = b"\xa0\x0a\x50\x05"
BROM_ACK = 0x5A
BROM_NACK = 0xA5

CMD_READ16_32 = 0xD0
CMD_READ32 = 0xD1
CMD_WRITE16 = 0xD2
CMD_WRITE32 = 0xD4
CMD_JUMP_DA = 0xD5
CMD_SEND_DA = 0xD7
CMD_GET_TARGET_CONFIG = 0xD8
CMD_JUMP_DA64 = 0xDE
CMD_SEND_CERT = 0xE0
CMD_GET_ME_ID = 0xE1
CMD_SEND_AUTH = 0xE2
CMD_SLA = 0xE3
CMD_GET_SOC_ID = 0xE7
CMD_GET_HW_SW_VER = 0xFC
CMD_GET_HW_CODE = 0xFD
CMD_GET_BL_VER = 0xFE
CMD_GET_VERSION = 0xFF

# BROM/DA status codes that indicate the target requires authentication.
AUTH_STATUS_CODES = {
    0x1D0D: "SLA authentication required",
    0x1D0E: "DA authentication required",
}
BROM_AUTH_STATUSES = set(AUTH_STATUS_CODES)

# Target-config flags (GET_TARGET_CONFIG, big-endian u32).
TARGET_SBC = 1 << 0
TARGET_SLA = 1 << 1
TARGET_DAA = 1 << 2
TARGET_SWJTAG = 1 << 3
TARGET_EPP = 1 << 4
TARGET_CERT = 1 << 5
TARGET_MEMREAD = 1 << 6
TARGET_MEMWRITE = 1 << 7
TARGET_CMDC8 = 1 << 8

# XFLASH protocol constants.
XFLASH_MAGIC = 0xFEEEEEEF
XFLASH_SYNC = 0x434E5953
DT_PROTOCOL_FLOW = 1

CMD_READ_DATA = 0x010005
CMD_WRITE_DATA = 0x010004
CMD_DEVICE_CTRL = 0x010009
CMD_SETUP_ENVIRONMENT = 0x010100
CMD_SETUP_HW_INIT_PARAMS = 0x010101
CMD_GET_EMMC_INFO = 0x040001
CMD_GET_NAND_INFO = 0x040002
CMD_GET_NOR_INFO = 0x040003
CMD_GET_UFS_INFO = 0x040004
CMD_GET_DA_VERSION = 0x040005
CMD_GET_PACKET_LENGTH = 0x040007
CMD_GET_PARTITION_TBL_CATA = 0x040009
CMD_SLA_ENABLED_STATUS = 0x040016

# DA storage / partition type values.
DA_STORAGE_EMMC = 0x01
DA_STORAGE_UFS = 0x30
DA_STORAGE_NAND = 0x10
DA_STORAGE_NOR = 0x20
EMMC_PART_USER = 8
UFS_PART_USER = 3
NAND_NOR_PART_USER = EMMC_PART_USER

XFLASH_DEFAULT_PACKET = 0x100000


class MtkError(RuntimeError):
    pass


class MtkHandshakeError(MtkError):
    pass


class MtkProtocolError(MtkError):
    pass


class MtkAuthRequired(MtkError):
    """Target is protected by SLA/DAA/auth flags; the scaffold refuses to continue."""


# ---------------------------------------------------------------------------
# Transports
# ---------------------------------------------------------------------------

class MtkTransport(Protocol):
    def read(self, size: int, timeout_ms: int = 1000) -> bytes: ...
    def write(self, data: bytes, timeout_ms: int = 5000) -> None: ...
    def reopen(self, timeout: float = 12.0) -> None: ...
    def close(self) -> None: ...


class PyUsbMtkTransport:
    """PyUSB bulk transport for MediaTek BROM / PreLoader / DA USB devices."""

    def __init__(self, dll_dirs: list[str] | None = None, vid: int = MTK_VID,
                 pid: int | None = None, serial: str | None = None,
                 interface: int | None = None):
        self.dll_dirs = [d for d in (dll_dirs or []) if d]
        self.vid = vid
        self.pid = pid
        self.serial = serial
        self.interface = interface
        self.max_packet_size = 512
        self._dll_handles: list[Any] = []
        self._device = None
        self._ep_in = None
        self._ep_out = None
        self._claimed_if: int | None = None

    def _prepare_usb(self):
        for d in self.dll_dirs:
            if not os.path.isdir(d):
                continue
            try:
                if os.name == "nt" and hasattr(os, "add_dll_directory"):
                    self._dll_handles.append(os.add_dll_directory(d))
            except OSError:
                pass
            path = os.environ.get("PATH", "")
            if d.lower() not in path.lower():
                os.environ["PATH"] = d + os.pathsep + path
        try:
            import usb.core  # type: ignore
            import usb.util  # type: ignore
        except Exception as exc:  # pragma: no cover - optional dependency
            raise MtkError(f"pyusb is not available: {exc}") from exc
        return usb

    def _find_device(self, usb):
        try:
            if self.pid is not None:
                devices = list(usb.core.find(find_all=True, idVendor=self.vid, idProduct=self.pid))
            else:
                all_devs = list(usb.core.find(find_all=True, idVendor=self.vid))
                order = {pid: idx for idx, pid in enumerate(MTK_BROM_PIDS)}
                devices = sorted(all_devs, key=lambda d: order.get(int(getattr(d, "idProduct", 0)), 999))
        except Exception as exc:
            raise MtkError(f"Could not enumerate MediaTek USB devices (libusb backend error): {exc}") from exc
        if not devices:
            wanted = f"{self.vid:04x}:{self.pid:04x}" if self.pid is not None else f"{self.vid:04x}:*"
            raise MtkError(
                f"No MediaTek BROM/PreLoader/DA USB device found ({wanted}). "
                "Power off the phone and connect it in BROM/PreLoader mode with a WinUSB/libusb driver installed.")
        if self.serial:
            for dev in devices:
                try:
                    if dev.serial_number == self.serial:
                        return dev
                except Exception:
                    continue
            raise MtkError(f"MediaTek USB device with serial {self.serial!r} not found.")
        return devices[0]

    def _open(self) -> None:
        usb = self._prepare_usb()
        try:
            dev = self._find_device(usb)
            self._device = dev
            try:
                dev.set_configuration()
            except Exception:
                pass
            try:
                cfg = dev.get_active_configuration()
                interfaces: list[Any] = list(cfg)
            except Exception as exc:
                raise MtkError(f"Could not read MediaTek USB configuration: {exc}") from exc
            chosen_if = None
            ep_in = None
            ep_out = None
            if self.interface is not None:
                interfaces = [i for i in interfaces if int(getattr(i, "bInterfaceNumber", -1)) == int(self.interface)]
            for intf in interfaces:
                cur_in = None
                cur_out = None
                for ep in intf:
                    if (int(ep.bmAttributes) & 0x03) != 2:
                        continue
                    if int(ep.bEndpointAddress) & 0x80:
                        cur_in = cur_in or ep
                    else:
                        cur_out = cur_out or ep
                if cur_in is not None and cur_out is not None:
                    chosen_if = int(getattr(intf, "bInterfaceNumber", 0))
                    ep_in, ep_out = cur_in, cur_out
                    break
            if chosen_if is None or ep_in is None or ep_out is None:
                raise MtkError("MediaTek USB device has no interface with bulk IN/OUT endpoints.")
            try:
                usb.util.claim_interface(dev, chosen_if)
                self._claimed_if = chosen_if
            except Exception as exc:
                raise MtkError(
                    f"Could not claim MediaTek USB interface {chosen_if} "
                    f"(is another program using the device?): {exc}") from exc
            try:
                self.max_packet_size = int(getattr(ep_out, "wMaxPacketSize", 512) or 512)
            except (TypeError, ValueError):
                self.max_packet_size = 512
            self._ep_in = ep_in
            self._ep_out = ep_out
        except Exception:
            self._dispose()
            raise

    def open(self) -> None:
        if self._ep_in is None:
            self._open()

    def _dispose(self) -> None:
        try:
            if self._device is not None and self._claimed_if is not None:
                import usb.util  # type: ignore
                usb.util.release_interface(self._device, self._claimed_if)
        except Exception:
            pass
        try:
            if self._device is not None:
                import usb.util  # type: ignore
                usb.util.dispose_resources(self._device)
        except Exception:
            pass
        self._device = None
        self._ep_in = None
        self._ep_out = None
        self._claimed_if = None

    def read(self, size: int, timeout_ms: int = 1000) -> bytes:
        if self._ep_in is None:
            self._open()
        ep = self._ep_in
        if ep is None:
            raise MtkError("MediaTek USB device is not open for reading.")
        try:
            data = ep.read(size, timeout=max(1, int(timeout_ms)))
            return bytes(data)
        except Exception as exc:
            if is_usb_timeout(exc):
                return b""
            raise MtkError(f"MediaTek USB bulk read failed: {exc}") from exc

    def write(self, data: bytes, timeout_ms: int = 5000) -> None:
        if not data:
            return
        if self._ep_out is None:
            self._open()
        ep = self._ep_out
        if ep is None:
            raise MtkError("MediaTek USB device is not open for writing.")
        try:
            sent = 0
            while sent < len(data):
                n = ep.write(data[sent:], timeout=max(1, int(timeout_ms)))
                if n is None:
                    n = len(data) - sent
                if n <= 0:
                    raise MtkError("MediaTek USB bulk write made no progress")
                sent += int(n)
        except MtkError:
            raise
        except Exception as exc:
            raise MtkError(f"MediaTek USB bulk write failed: {exc}") from exc

    def write_zlp(self, timeout_ms: int = 1000) -> None:
        if self._ep_out is None:
            return
        try:
            self._ep_out.write(b"", timeout=max(1, int(timeout_ms)))
        except Exception:
            pass

    def reopen(self, timeout: float = 12.0) -> None:
        self._dispose()
        deadline = time.monotonic() + timeout
        last_exc: Exception | None = None
        while time.monotonic() < deadline:
            try:
                self._open()
                return
            except Exception as exc:
                last_exc = exc
                time.sleep(0.4)
        raise MtkError(f"MediaTek USB device did not re-enumerate within {timeout:.0f}s: {last_exc}")

    def close(self) -> None:
        self._dispose()
        for handle in self._dll_handles:
            try:
                handle.close()
            except Exception:
                pass
        self._dll_handles = []


class SerialMtkTransport:
    """pyserial transport for MediaTek PreLoader USB VCOM COM ports."""

    def __init__(self, port: str, baudrate: int = 921600):
        self.port = port
        self.baudrate = int(baudrate)
        self.max_packet_size = 512
        self._ser = None

    def open(self) -> None:
        if self._ser is not None:
            return
        try:
            import serial  # type: ignore
        except Exception as exc:  # pragma: no cover - optional dependency
            raise MtkError(f"pyserial is not available: {exc}") from exc
        try:
            self._ser = serial.Serial(self.port, self.baudrate, timeout=1.0, write_timeout=5.0)
        except Exception as exc:
            raise MtkError(f"Could not open MediaTek serial port {self.port}: {exc}") from exc

    def read(self, size: int, timeout_ms: int = 1000) -> bytes:
        if self._ser is None:
            self.open()
        ser = self._ser
        if ser is None:
            raise MtkError(f"MediaTek serial port {self.port} is not open for reading.")
        try:
            ser.timeout = max(0.001, timeout_ms / 1000.0)
            data = ser.read(size)
            return bytes(data or b"")
        except Exception as exc:
            raise MtkError(f"MediaTek serial read failed on {self.port}: {exc}") from exc

    def write(self, data: bytes, timeout_ms: int = 5000) -> None:
        if not data:
            return
        if self._ser is None:
            self.open()
        ser = self._ser
        if ser is None:
            raise MtkError(f"MediaTek serial port {self.port} is not open for writing.")
        try:
            ser.write_timeout = max(0.001, timeout_ms / 1000.0)
            ser.write(data)
            ser.flush()
        except Exception as exc:
            raise MtkError(f"MediaTek serial write failed on {self.port}: {exc}") from exc

    def reopen(self, timeout: float = 12.0) -> None:
        self.close()
        deadline = time.monotonic() + timeout
        last_exc: Exception | None = None
        while time.monotonic() < deadline:
            try:
                self.open()
                return
            except Exception as exc:
                last_exc = exc
                time.sleep(0.4)
        raise MtkError(f"MediaTek serial port {self.port} did not reopen: {last_exc}")

    def close(self) -> None:
        try:
            if self._ser is not None:
                self._ser.close()
        except Exception:
            pass
        self._ser = None


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class MtkTargetInfo:
    mode: str = "unknown"  # "brom" | "preloader"
    hw_code: int = 0
    hw_version: int = 0
    hw_sub_code: int = 0
    sw_version: int = 0
    bl_version: int = 0
    brom_version: int = 0
    config_raw: int = 0
    sbc: bool = False
    sla: bool = False
    daa: bool = False
    swjtag: bool = False
    epp: bool = False
    cert: bool = False
    memread: bool = False
    memwrite: bool = False
    cmd_c8: bool = False

    @property
    def auth_protected(self) -> bool:
        return any((self.sla, self.daa, self.cert, self.memread, self.memwrite))

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode, "hw_code": f"0x{self.hw_code:04x}", "hw_version": f"0x{self.hw_version:04x}",
            "hw_sub_code": f"0x{self.hw_sub_code:04x}", "sw_version": f"0x{self.sw_version:04x}",
            "bl_version": self.bl_version, "brom_version": self.brom_version,
            "config_raw": f"0x{self.config_raw:x}",
            "flags": {"sbc": self.sbc, "sla": self.sla, "daa": self.daa, "swjtag": self.swjtag,
                      "epp": self.epp, "cert": self.cert, "memread": self.memread,
                      "memwrite": self.memwrite, "cmd_c8": self.cmd_c8},
            "auth_protected": self.auth_protected,
        }


@dataclass
class MtkStorageInfo:
    storage_type: str  # emmc | ufs | nand | nor
    storage_code: int
    parttype: int
    sector_size: int
    capacity_bytes: int
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "storage_type": self.storage_type, "storage_code": f"0x{self.storage_code:x}",
            "parttype": self.parttype, "sector_size": self.sector_size,
            "capacity_bytes": self.capacity_bytes, "capacity_gib": round(self.capacity_bytes / (1024 ** 3), 3),
            "details": self.details,
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def compute_da_checksum(data: bytes) -> int:
    """16-bit XOR checksum over little-endian 16-bit words (zero-padded if odd)."""
    buf = bytes(data)
    if len(buf) % 2:
        buf += b"\x00"
    checksum = 0
    for i in range(0, len(buf), 2):
        checksum ^= struct.unpack_from("<H", buf, i)[0]
    return checksum & 0xFFFF


def resolve_da(da_path: str | os.PathLike, da_addr: int | str | None = None) -> tuple[bytes, int]:
    p = Path(da_path).expanduser()
    if not p.is_file():
        raise MtkError(f"Download Agent (DA) file not found: {da_path}")
    try:
        data = p.read_bytes()
    except OSError as exc:
        raise MtkError(f"Could not read Download Agent (DA) file {da_path}: {exc}") from exc
    if not data:
        raise MtkError(f"Download Agent (DA) file is empty: {da_path}")
    if da_addr is None or str(da_addr).strip() == "":
        raise MtkError(
            "Download Agent load address is required (da_addr=0x...). "
            "The scaffold does not parse vendor DA headers; provide the documented address.")
    try:
        addr = int(da_addr, 0) if isinstance(da_addr, str) else int(da_addr)
    except (TypeError, ValueError) as exc:
        raise MtkError(f"Invalid DA load address: {da_addr!r}") from exc
    if addr < 0 or addr > 0xFFFFFFFF:
        raise MtkError(f"DA load address out of range: {addr}")
    return data, addr


def parse_target_config(config_raw: int) -> dict[str, bool]:
    return {
        "sbc": bool(config_raw & TARGET_SBC),
        "sla": bool(config_raw & TARGET_SLA),
        "daa": bool(config_raw & TARGET_DAA),
        "swjtag": bool(config_raw & TARGET_SWJTAG),
        "epp": bool(config_raw & TARGET_EPP),
        "cert": bool(config_raw & TARGET_CERT),
        "memread": bool(config_raw & TARGET_MEMREAD),
        "memwrite": bool(config_raw & TARGET_MEMWRITE),
        "cmd_c8": bool(config_raw & TARGET_CMDC8),
    }


def _describe_status(status: int) -> str:
    if status in AUTH_STATUS_CODES:
        return f"status 0x{status:04X} ({AUTH_STATUS_CODES[status]})"
    return f"status 0x{status:08X}"


# ---------------------------------------------------------------------------
# BROM / PreLoader client
# ---------------------------------------------------------------------------

class MtkBromClient:
    def __init__(self, transport: MtkTransport, log: Callable[[str], None] | None = None,
                 progress: Callable[[int, str], None] | None = None,
                 cancel: Callable[[], bool] | None = None):
        self.transport = transport
        self.log = log or (lambda _m: None)
        self.progress = progress or (lambda _p, _m: None)
        self.cancel = cancel or (lambda: False)

    # ------------------------------------------------------------- low level
    def _write(self, data: bytes, timeout_ms: int = 5000) -> None:
        self.transport.write(data, timeout_ms=timeout_ms)

    def _read_exact(self, n: int, timeout_ms: int = 2000) -> bytes:
        out = bytearray()
        deadline = time.monotonic() + timeout_ms / 1000.0
        while len(out) < n:
            if self.cancel():
                raise MtkError("Cancelled during MediaTek transfer.")
            remaining = int((deadline - time.monotonic()) * 1000)
            if remaining <= 0:
                raise MtkProtocolError(f"Timed out waiting for {n} bytes (got {len(out)}).")
            chunk = self.transport.read(n - len(out), timeout_ms=max(1, min(remaining, 1000)))
            if chunk:
                out.extend(chunk)
        return bytes(out)

    def _write_zlp(self) -> None:
        fn = getattr(self.transport, "write_zlp", None)
        if callable(fn):
            fn()

    def _echo_byte(self, cmd: int) -> bool:
        self._write(bytes([cmd]))
        resp = self._read_exact(1)
        if resp[0] == cmd:
            return True
        if resp[0] == BROM_NACK:
            raise MtkProtocolError(f"BROM/PreLoader NACK for command 0x{cmd:02X}")
        return False

    def _echo_field(self, data: bytes) -> None:
        for byte in data:
            self._write(bytes([byte]))
            resp = self._read_exact(1)
            if resp[0] != byte:
                raise MtkProtocolError(
                    f"Echo mismatch for field byte 0x{byte:02X} (got {resp.hex()}).")

    def _sendcmd(self, cmd: int, read_len: int) -> bytes:
        self._write(bytes([cmd]))
        echo = self._read_exact(1)
        if echo[0] != cmd:
            raise MtkProtocolError(f"Command 0x{cmd:02X} not acknowledged (got {echo.hex()}).")
        return self._read_exact(read_len) if read_len else b""

    # ------------------------------------------------------------- handshake
    def handshake(self, attempts: int = 5, timeout_ms: int = 500) -> bool:
        self.log("MediaTek handshake: power off phone; for BROM hold volume/testpoint, "
                 "for PreLoader connect without buttons.")
        for attempt in range(max(1, int(attempts))):
            if self.cancel():
                raise MtkError("Cancelled during MediaTek handshake.")
            try:
                matched = 0
                for byte in BROM_HANDSHAKE:
                    self._write(bytes([byte]), timeout_ms=max(200, timeout_ms))
                    resp = self.transport.read(1, timeout_ms=max(50, timeout_ms))
                    if resp and resp[0] in ((~byte) & 0xFF, byte):
                        matched += 1
                    else:
                        break
                if matched == len(BROM_HANDSHAKE):
                    self.log("MediaTek handshake completed.")
                    return True
            except Exception as exc:
                self.log(f"Handshake attempt {attempt + 1} failed: {exc}")
            time.sleep(0.02)
        raise MtkHandshakeError(
            f"MediaTek handshake failed after {attempts} attempts. Check BROM/PreLoader mode and driver.")
        # unreachable

    # ------------------------------------------------------------- info
    def get_bl_version(self) -> tuple[str, int]:
        self._write(bytes([CMD_GET_BL_VER]))
        resp = self._read_exact(1)
        if resp[0] == BROM_NACK:
            raise MtkProtocolError("GET_BL_VER (0xFE) was NACKed by the target.")
        if resp[0] == CMD_GET_BL_VER:
            return "brom", int(resp[0])
        return "preloader", int(resp[0])

    def get_brom_version(self) -> int:
        self._write(bytes([CMD_GET_VERSION]))
        resp = self._read_exact(1)
        if resp[0] == BROM_NACK:
            raise MtkProtocolError("GET_VERSION (0xFF) was NACKed by the target.")
        return int(resp[0])

    def get_hw_code(self) -> tuple[int, int]:
        data = self._sendcmd(CMD_GET_HW_CODE, 4)
        hw_code, hw_version = struct.unpack(">HH", data)
        return int(hw_code), int(hw_version)

    def get_hw_sw_ver(self) -> tuple[int, int, int]:
        data = self._sendcmd(CMD_GET_HW_SW_VER, 8)
        hw_sub, hw_ver, sw_ver, _reserved = struct.unpack(">HHHH", data)
        return int(hw_sub), int(hw_ver), int(sw_ver)

    def get_target_config(self) -> dict[str, Any]:
        if not self._echo_byte(CMD_GET_TARGET_CONFIG):
            raise MtkProtocolError("GET_TARGET_CONFIG (0xD8) not supported by target.")
        data = self._read_exact(6)
        config_raw, status = struct.unpack(">IH", data)
        if status in BROM_AUTH_STATUSES:
            raise MtkAuthRequired(
                f"GET_TARGET_CONFIG refused by target: {_describe_status(status)}. "
                "SLA/DAA authentication is not implemented or bypassed by TurboFlash.")
        if status > 0xFF:
            raise MtkProtocolError(f"GET_TARGET_CONFIG failed: {_describe_status(status)}")
        flags = parse_target_config(int(config_raw))
        return {"config_raw": int(config_raw), **flags}

    def identify(self) -> MtkTargetInfo:
        info = MtkTargetInfo()
        try:
            mode, blver = self.get_bl_version()
            info.mode = mode
            info.bl_version = blver
        except MtkAuthRequired:
            raise
        except Exception as exc:
            self.log(f"GET_BL_VER failed: {exc}")
        try:
            info.hw_code, info.hw_version = self.get_hw_code()
        except MtkAuthRequired:
            raise
        except Exception as exc:
            self.log(f"GET_HW_CODE failed: {exc}")
        try:
            info.brom_version = self.get_brom_version()
        except MtkAuthRequired:
            raise
        except Exception as exc:
            self.log(f"GET_VERSION failed: {exc}")
        try:
            sub, hwver, swver = self.get_hw_sw_ver()
            info.hw_sub_code = sub
            if hwver:
                info.hw_version = hwver
            info.sw_version = swver
        except MtkAuthRequired:
            raise
        except Exception as exc:
            self.log(f"GET_HW_SW_VER not available: {exc}")
        try:
            cfg = self.get_target_config()
            info.config_raw = int(cfg["config_raw"])
            info.sbc = bool(cfg["sbc"])
            info.sla = bool(cfg["sla"])
            info.daa = bool(cfg["daa"])
            info.swjtag = bool(cfg["swjtag"])
            info.epp = bool(cfg["epp"])
            info.cert = bool(cfg["cert"])
            info.memread = bool(cfg["memread"])
            info.memwrite = bool(cfg["memwrite"])
            info.cmd_c8 = bool(cfg["cmd_c8"])
        except MtkAuthRequired:
            raise
        except Exception as exc:
            self.log(f"GET_TARGET_CONFIG not available: {exc}")
        self.log(f"MediaTek target: mode={info.mode} hw_code=0x{info.hw_code:04x} "
                 f"hw_ver=0x{info.hw_version:04x} auth_protected={info.auth_protected}")
        return info

    @staticmethod
    def assert_not_auth_protected(info: MtkTargetInfo) -> None:
        if info.auth_protected:
            flags = [name for name in ("sla", "daa", "cert", "memread", "memwrite") if getattr(info, name)]
            raise MtkAuthRequired(
                "MediaTek target is authentication/SLA-protected (" + ", ".join(flags)
                + "). TurboFlash does not perform SLA/DAA authentication, certificate "
                "authorization, memory-auth bypasses, or BROM exploits.")

    # ------------------------------------------------------------- DA upload
    def send_da(self, da_data: bytes, load_addr: int, sig_len: int = 0,
                chunk_size: int | None = None) -> dict[str, Any]:
        if not da_data:
            raise MtkError("DA image is empty.")
        try:
            addr = int(load_addr)
        except (TypeError, ValueError) as exc:
            raise MtkError(f"Invalid DA load address: {load_addr!r}") from exc
        if addr < 0 or addr > 0xFFFFFFFF:
            raise MtkError(f"DA load address out of range: {addr}")
        if sig_len < 0 or sig_len > len(da_data):
            raise MtkError(f"Invalid DA signature length {sig_len} for {len(da_data)} bytes.")
        data = bytes(da_data)
        if len(data) % 2:
            data += b"\x00"
        if not self._echo_byte(CMD_SEND_DA):
            raise MtkProtocolError("SEND_DA (0xD7) not acknowledged.")
        self._echo_field(struct.pack(">I", addr))
        self._echo_field(struct.pack(">I", len(data)))
        self._echo_field(struct.pack(">I", int(sig_len)))
        status = struct.unpack(">H", self._read_exact(2))[0]
        if status in BROM_AUTH_STATUSES:
            raise MtkAuthRequired(
                f"DA upload refused by target: {_describe_status(status)}. "
                "SLA/DAA authentication is not implemented or bypassed by TurboFlash.")
        if status > 0xFF:
            raise MtkProtocolError(f"SEND_DA setup failed: {_describe_status(status)}")
        checksum = compute_da_checksum(data)
        if chunk_size is None:
            pkt = int(getattr(self.transport, "max_packet_size", 512) or 512)
            chunk_size = max(64, min(pkt, 4096))
        chunk_size = max(1, int(chunk_size))
        pos = 0
        while pos < len(data):
            if self.cancel():
                raise MtkError("Cancelled during DA upload.")
            chunk = data[pos:pos + chunk_size]
            self._write(chunk)
            pos += len(chunk)
            if pos % 0x2000 == 0:
                self._write_zlp()
            self.progress(min(95, int(pos * 100 / max(len(data), 1))),
                          f"Uploading DA {pos}/{len(data)} bytes")
        self._write_zlp()
        resp_checksum, resp_status = struct.unpack(">HH", self._read_exact(4))
        if resp_status in BROM_AUTH_STATUSES:
            raise MtkAuthRequired(
                f"DA upload refused by target: {_describe_status(resp_status)}. "
                "SLA/DAA authentication is not implemented or bypassed by TurboFlash.")
        if resp_status > 0xFF:
            raise MtkProtocolError(f"DA upload failed: {_describe_status(resp_status)}")
        if resp_checksum not in (0, checksum):
            self.log(f"Warning: DA upload checksum mismatch (device 0x{resp_checksum:04X}, expected 0x{checksum:04X})")
        self.progress(100, "DA upload complete")
        return {"bytes": len(data), "address": int(load_addr), "sig_len": int(sig_len),
                "checksum": f"0x{checksum:04X}", "device_checksum": f"0x{resp_checksum:04X}"}

    def jump_da(self, load_addr: int) -> bool:
        if not self._echo_byte(CMD_JUMP_DA):
            raise MtkProtocolError("JUMP_DA (0xD5) not acknowledged.")
        addr = int(load_addr) & 0xFFFFFFFF
        self._write(struct.pack(">I", addr))
        resp_addr = struct.unpack(">I", self._read_exact(4))[0]
        status = struct.unpack(">H", self._read_exact(2))[0]
        if status > 0xFF:
            if status in BROM_AUTH_STATUSES:
                raise MtkAuthRequired(f"JUMP_DA refused: {_describe_status(status)}")
            raise MtkProtocolError(f"JUMP_DA failed: {_describe_status(status)}")
        if resp_addr != addr:
            raise MtkProtocolError(f"JUMP_DA address mismatch: sent 0x{addr:08X}, device echoed 0x{resp_addr:08X}")
        self.log(f"Jumped to DA at 0x{addr:08X}.")
        return True


# ---------------------------------------------------------------------------
# XFLASH-style DA client
# ---------------------------------------------------------------------------

class MtkDaClient:
    """Minimal clean-room XFLASH DA protocol client (storage info, GPT, read/write)."""

    def __init__(self, transport: MtkTransport, log: Callable[[str], None] | None = None,
                 progress: Callable[[int, str], None] | None = None,
                 cancel: Callable[[], bool] | None = None):
        self.transport = transport
        self.log = log or (lambda _m: None)
        self.progress = progress or (lambda _p, _m: None)
        self.cancel = cancel or (lambda: False)
        self.storage_info: MtkStorageInfo | None = None
        self._write_packet_len: int | None = None
        self._read_packet_len: int | None = None

    # ------------------------------------------------------------- framing
    def _write(self, data: bytes, timeout_ms: int = 5000) -> None:
        self.transport.write(data, timeout_ms=timeout_ms)

    def _read_exact(self, n: int, timeout_ms: int = 5000) -> bytes:
        out = bytearray()
        deadline = time.monotonic() + timeout_ms / 1000.0
        while len(out) < n:
            if self.cancel():
                raise MtkError("Cancelled during MediaTek DA transfer.")
            remaining = int((deadline - time.monotonic()) * 1000)
            if remaining <= 0:
                raise MtkProtocolError(f"Timed out reading DA data ({len(out)}/{n} bytes).")
            chunk = self.transport.read(n - len(out), timeout_ms=max(1, min(remaining, 1000)))
            if chunk:
                out.extend(chunk)
        return bytes(out)

    def _write_frame(self, payload: bytes, timeout_ms: int = 5000) -> None:
        self._write(struct.pack("<III", XFLASH_MAGIC, DT_PROTOCOL_FLOW, len(payload)) + payload,
                    timeout_ms=timeout_ms)

    def xsend(self, cmd_or_data: int | bytes) -> None:
        payload = struct.pack("<I", int(cmd_or_data)) if isinstance(cmd_or_data, int) else bytes(cmd_or_data)
        self._write_frame(payload)

    def xread(self, timeout_ms: int = 5000) -> bytes:
        header = self._read_exact(12, timeout_ms=timeout_ms)
        magic, _dtype, length = struct.unpack("<III", header)
        if magic != XFLASH_MAGIC:
            raise MtkProtocolError(f"Invalid XFLASH frame magic 0x{magic:08X}.")
        if length > 64 * 1024 * 1024:
            raise MtkProtocolError(f"Unreasonable XFLASH payload length {length}.")
        return self._read_exact(length, timeout_ms=timeout_ms) if length else b""

    def status(self, timeout_ms: int = 5000) -> int:
        header = self._read_exact(12, timeout_ms=timeout_ms)
        magic, _dtype, length = struct.unpack("<III", header)
        if magic != XFLASH_MAGIC:
            raise MtkProtocolError(f"Invalid XFLASH status frame magic 0x{magic:08X}.")
        if length > 64 * 1024 * 1024:
            raise MtkProtocolError(f"Unreasonable XFLASH status payload length {length}.")
        payload = self._read_exact(length, timeout_ms=timeout_ms) if length else b""
        if length == 2:
            return struct.unpack("<H", payload)[0]
        if length == 4:
            val = struct.unpack("<I", payload)[0]
            return 0 if val == XFLASH_MAGIC else int(val)
        if length >= 4:
            return struct.unpack_from("<I", payload, 0)[0]
        return -1

    def _expect_status(self, what: str, timeout_ms: int = 10000) -> None:
        st = self.status(timeout_ms=timeout_ms)
        if st == 0:
            return
        if st in AUTH_STATUS_CODES:
            raise MtkAuthRequired(f"{what} refused: {_describe_status(st)}")
        raise MtkProtocolError(f"{what} failed: {_describe_status(st)}")

    def _xcmd_checked(self, cmd: int, what: str) -> None:
        self.xsend(cmd)
        self._expect_status(what)

    def send_param(self, params: bytes | Iterable[bytes]) -> None:
        if isinstance(params, (bytes, bytearray, memoryview)):
            items = [bytes(params)]
        else:
            items = [bytes(p) for p in params]
        for item in items:
            self._write_frame(item)
        self._expect_status("send_param")

    def send_devctrl(self, code: int, param: bytes | None = None) -> bytes:
        self._xcmd_checked(CMD_DEVICE_CTRL, "DEVICE_CTRL")
        self._xcmd_checked(code, f"device control 0x{code:08X}")
        if param is None:
            return self.xread()
        self.send_param(param)
        return b""

    # ------------------------------------------------------------- connect/sync
    def connect(self) -> None:
        first = self._read_exact(1, timeout_ms=3000)
        if first != b"\xc0":
            raise MtkProtocolError(f"Unexpected DA sync byte {first.hex()} (expected c0).")
        self.xsend(XFLASH_SYNC)
        self._xcmd_checked(CMD_SETUP_ENVIRONMENT, "SETUP_ENVIRONMENT")
        self.send_param(struct.pack("<IIIII", 0, 2, 1, 0, 0))
        self._xcmd_checked(CMD_SETUP_HW_INIT_PARAMS, "SETUP_HW_INIT_PARAMS")
        self.send_param(struct.pack("<I", 0))
        res = self.xread(timeout_ms=5000)
        if res != struct.pack("<I", XFLASH_SYNC):
            raise MtkProtocolError(f"DA sync failed (got {res.hex()}).")
        self.log("MediaTek DA XFLASH sync completed.")
        self._check_sla_status()

    def _check_sla_status(self) -> None:
        try:
            resp = self.send_devctrl(CMD_SLA_ENABLED_STATUS)
            st = self.status()
            if st != 0:
                if st in AUTH_STATUS_CODES:
                    raise MtkAuthRequired(f"SLA status query refused: {_describe_status(st)}")
                self.log(f"SLA status query returned {_describe_status(st)}; continuing with target-config gate only.")
                return
            val = struct.unpack("<I", resp[:4])[0] if len(resp) >= 4 else 0
            if val:
                raise MtkAuthRequired(
                    "DA reports SLA enabled on this target. TurboFlash does not perform SLA authentication; stopping.")
        except MtkAuthRequired:
            raise
        except Exception as exc:
            self.log(f"SLA status query not available: {exc}")

    # ------------------------------------------------------------- info
    def get_da_version(self) -> str:
        try:
            resp = self.send_devctrl(CMD_GET_DA_VERSION)
            st = self.status()
            if st != 0:
                return ""
            return resp.decode("utf-8", errors="replace").strip("\x00 ")
        except Exception as exc:
            self.log(f"GET_DA_VERSION not available: {exc}")
            return ""

    def get_packet_length(self) -> tuple[int, int]:
        if self._write_packet_len and self._read_packet_len:
            return self._write_packet_len, self._read_packet_len
        try:
            resp = self.send_devctrl(CMD_GET_PACKET_LENGTH)
            st = self.status()
            if st == 0 and len(resp) >= 8:
                wlen, rlen = struct.unpack_from("<II", resp, 0)
                if wlen > 0 and rlen > 0:
                    self._write_packet_len = min(max(int(wlen), 512), 16 * 1024 * 1024)
                    self._read_packet_len = min(max(int(rlen), 512), 16 * 1024 * 1024)
                    return self._write_packet_len, self._read_packet_len
        except Exception as exc:
            self.log(f"GET_PACKET_LENGTH not available, using default: {exc}")
        self._write_packet_len = XFLASH_DEFAULT_PACKET
        self._read_packet_len = XFLASH_DEFAULT_PACKET
        return self._write_packet_len, self._read_packet_len

    def _probe_devctrl(self, code: int) -> bytes | None:
        try:
            resp = self.send_devctrl(code)
            st = self.status()
            if st != 0:
                if st in AUTH_STATUS_CODES:
                    raise MtkAuthRequired(f"Info query 0x{code:08X} refused: {_describe_status(st)}")
                return None
            return resp
        except MtkAuthRequired:
            raise
        except Exception as exc:
            self.log(f"DA info query 0x{code:08X} failed: {exc}")
            return None

    def get_storage_info(self) -> MtkStorageInfo:
        resp = self._probe_devctrl(CMD_GET_EMMC_INFO)
        if resp and len(resp) >= 72:
            _typ, block_size = struct.unpack_from("<II", resp, 0)
            (boot1, boot2, rpmb, gp1, gp2, gp3, gp4, user_size) = struct.unpack_from("<QQQQQQQQ", resp, 8)
            if block_size and user_size:
                info = MtkStorageInfo(
                    storage_type="emmc", storage_code=DA_STORAGE_EMMC, parttype=EMMC_PART_USER,
                    sector_size=int(block_size), capacity_bytes=int(user_size),
                    details={"boot1_size": boot1, "boot2_size": boot2, "rpmb_size": rpmb,
                             "gp1_size": gp1, "gp2_size": gp2, "gp3_size": gp3, "gp4_size": gp4})
                self.storage_info = info
                return info
        resp = self._probe_devctrl(CMD_GET_UFS_INFO)
        if resp and len(resp) >= 32:
            _typ, block_size, lu2, lu1, lu0 = struct.unpack_from("<IIQQQ", resp, 0)
            if block_size and max(lu0, lu1, lu2) > 0:
                info = MtkStorageInfo(
                    storage_type="ufs", storage_code=DA_STORAGE_UFS, parttype=UFS_PART_USER,
                    sector_size=int(block_size), capacity_bytes=int(max(lu0, lu1, lu2)),
                    details={"lu0_size": lu0, "lu1_size": lu1, "lu2_size": lu2})
                self.storage_info = info
                return info
        resp = self._probe_devctrl(CMD_GET_NAND_INFO)
        if resp and len(resp) >= 32:
            _typ, page_size, _block_size, spare = struct.unpack_from("<IIII", resp, 0)
            total_size, avail = struct.unpack_from("<QQ", resp, 16)
            if page_size and total_size:
                info = MtkStorageInfo(
                    storage_type="nand", storage_code=DA_STORAGE_NAND, parttype=NAND_NOR_PART_USER,
                    sector_size=int(page_size), capacity_bytes=int(total_size),
                    details={"page_size": page_size, "spare_size": spare, "available_size": avail})
                self.storage_info = info
                return info
        resp = self._probe_devctrl(CMD_GET_NOR_INFO)
        if resp and len(resp) >= 16:
            _typ, page_size, avail = struct.unpack_from("<IIQ", resp, 0)
            if page_size and avail:
                info = MtkStorageInfo(
                    storage_type="nor", storage_code=DA_STORAGE_NOR, parttype=NAND_NOR_PART_USER,
                    sector_size=int(page_size), capacity_bytes=int(avail),
                    details={"page_size": page_size})
                self.storage_info = info
                return info
        raise MtkProtocolError("Could not detect MediaTek storage type (eMMC/UFS/NAND/NOR queries failed).")

    def _require_storage(self) -> MtkStorageInfo:
        if self.storage_info is not None:
            return self.storage_info
        return self.get_storage_info()

    # ------------------------------------------------------------- partition table
    def get_partition_table_category(self) -> str:
        try:
            resp = self.send_devctrl(CMD_GET_PARTITION_TBL_CATA)
            st = self.status()
            if st == 0 and len(resp) >= 4:
                val = struct.unpack_from("<I", resp, 0)[0]
                if val == 0x64:
                    return "GPT"
                if val == 0x65:
                    return "PMT"
        except MtkAuthRequired:
            raise
        except Exception as exc:
            self.log(f"GET_PARTITION_TBL_CATA not available: {exc}")
        return ""

    def read_partition_table(self) -> list[GptPartition]:
        storage = self._require_storage()
        if storage.storage_type not in ("emmc", "ufs"):
            raise MtkProtocolError(
                f"Partition-table parsing for MediaTek {storage.storage_type.upper()} is not implemented in the scaffold.")
        category = self.get_partition_table_category()
        if category == "PMT":
            raise MtkProtocolError("PMT partition tables (NAND) are not implemented in the scaffold.")
        raw = self.read_flash(0, 0x8000, parttype=storage.parttype)
        return parse_gpt(raw, storage.sector_size, lun=0)

    @staticmethod
    def find_partition(name: str, partitions: list[GptPartition]) -> GptPartition | None:
        want = (name or "").strip().lower()
        for part in partitions:
            if part.name.lower() == want:
                return part
        return None

    # ------------------------------------------------------------- raw read/write
    def _data_param(self, storage: MtkStorageInfo, parttype: int, offset: int, length: int) -> bytes:
        # <IIQQ storage, parttype, addr, size + NandExtension (8 x u32 zeros)
        return struct.pack("<IIQQ", int(storage.storage_code), int(parttype), int(offset), int(length)) + b"\x00" * 32

    def _send_ack_frame(self) -> None:
        self._write(struct.pack("<III", XFLASH_MAGIC, DT_PROTOCOL_FLOW, 4) + struct.pack("<I", 0))

    def _cmd_read_data(self, storage: MtkStorageInfo, parttype: int, offset: int, length: int) -> None:
        self._xcmd_checked(CMD_READ_DATA, "READ_DATA")
        self.send_param(self._data_param(storage, parttype, offset, length))

    def _receive_read_data(self, expected: int) -> bytes:
        out = bytearray()
        while True:
            if self.cancel():
                raise MtkError("Cancelled during MediaTek flash read.")
            header = self._read_exact(12, timeout_ms=15000)
            magic, _dtype, length = struct.unpack("<III", header)
            if magic != XFLASH_MAGIC:
                raise MtkProtocolError(f"Invalid data frame magic 0x{magic:08X} during flash read.")
            payload = self._read_exact(length, timeout_ms=15000) if length else b""
            if length > 4:
                need = max(0, expected - len(out))
                out.extend(payload[:need])
                self._send_ack_frame()
                continue
            flag = struct.unpack("<I", payload[:4])[0] if len(payload) >= 4 else 1
            if flag != 0:
                if flag in AUTH_STATUS_CODES:
                    raise MtkAuthRequired(f"Flash read refused: {_describe_status(flag)}")
                raise MtkProtocolError(f"Flash read completed with error: {_describe_status(flag)}")
            break
        # Optional trailing status frame (tolerate devices that omit it).
        try:
            header = self._read_exact(12, timeout_ms=1500)
            magic, _dtype, length = struct.unpack("<III", header)
            if magic == XFLASH_MAGIC:
                payload = self._read_exact(length, timeout_ms=1500) if length else b""
                if length >= 4:
                    flag = struct.unpack_from("<I", payload, 0)[0]
                    if flag != 0:
                        raise MtkProtocolError(f"Flash read status error: {_describe_status(flag)}")
        except MtkError as exc:
            if not str(exc).startswith("Timed out reading DA data"):
                raise
        return bytes(out[:expected])

    def _cmd_write_data(self, storage: MtkStorageInfo, parttype: int, offset: int, length: int) -> None:
        self._xcmd_checked(CMD_WRITE_DATA, "WRITE_DATA")
        self.send_param(self._data_param(storage, parttype, offset, length))

    @staticmethod
    def _read_source_chunk(source: Any, n: int) -> bytes:
        if isinstance(source, (bytes, bytearray, memoryview)):
            return bytes(source[:n])
        if hasattr(source, "read"):
            return bytes(source.read(n) or b"")
        if callable(source):
            return bytes(source(n) or b"")
        raise MtkError("Unsupported flash write source (expected bytes, file-like, or callable).")

    def read_flash(self, offset: int, length: int, parttype: int | None = None,
                   progress: Callable[[int, int], None] | None = None) -> bytes:
        if length <= 0:
            return b""
        storage = self._require_storage()
        pt = storage.parttype if parttype is None else int(parttype)
        _wlen, rlen = self.get_packet_length()
        chunk = max(storage.sector_size, (min(rlen, 1024 * 1024) // storage.sector_size) * storage.sector_size)
        out = bytearray()
        done = 0
        while done < length:
            if self.cancel():
                raise MtkError("Cancelled during MediaTek flash read.")
            n = min(chunk, length - done)
            self._cmd_read_data(storage, pt, offset + done, n)
            data = self._receive_read_data(n)
            if not data:
                raise MtkProtocolError(f"MediaTek DA returned no data at offset 0x{offset + done:X}.")
            out.extend(data)
            done += len(data)
            if progress:
                progress(done, length)
            self.progress(min(99, int(done * 100 / max(length, 1))), f"Reading flash {done}/{length} bytes")
        return bytes(out)

    def write_flash(self, offset: int, length: int, source: Any, parttype: int | None = None,
                    progress: Callable[[int, int], None] | None = None) -> None:
        if length <= 0:
            raise MtkError("Flash write length must be positive.")
        storage = self._require_storage()
        pt = storage.parttype if parttype is None else int(parttype)
        if length % storage.sector_size:
            raise MtkError(f"Flash write length {length} is not a multiple of sector size {storage.sector_size}.")
        wlen, _rlen = self.get_packet_length()
        chunk_size = max(storage.sector_size, (min(wlen, 1024 * 1024) // storage.sector_size) * storage.sector_size)
        if isinstance(source, (bytes, bytearray, memoryview)):
            if len(source) < length:
                raise MtkError(f"Write source has {len(source)} bytes, need {length}.")
            buf = memoryview(source)
        else:
            buf = None
        self._cmd_write_data(storage, pt, offset, length)
        done = 0
        while done < length:
            if self.cancel():
                raise MtkError("Cancelled during MediaTek flash write.")
            n = min(chunk_size, length - done)
            if buf is not None:
                chunk = bytes(buf[done:done + n])
            else:
                parts = bytearray()
                while len(parts) < n:
                    part = self._read_source_chunk(source, n - len(parts))
                    if not part:
                        raise MtkError(f"Write source ended early at {done + len(parts)}/{length} bytes.")
                    parts.extend(part)
                chunk = bytes(parts[:n])
            checksum = sum(chunk) & 0xFFFF
            self.send_param([struct.pack("<I", 0), struct.pack("<I", checksum), chunk])
            done += len(chunk)
            if progress:
                progress(done, length)
            self.progress(min(99, int(done * 100 / max(length, 1))), f"Writing flash {done}/{length} bytes")
        self._expect_status("write flash completion", timeout_ms=30000)
        self.progress(100, f"Wrote {length} bytes")


def sha256_file(path: str | os.PathLike) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()
