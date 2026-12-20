"""Unisoc / Spreadtrum download-mode transport and FDL scaffold.

Only transport discovery/descriptor reporting is implemented here. The FDL1/FDL2
upload and flash read/write protocol commands are intentionally NOT implemented
in this scaffold because no clean-room, publicly validated protocol specification
was available; operations return explicit unsupported errors instead of guessing.
No vendor FDL/loader binaries are bundled, and no secure-boot/authentication
bypass is attempted.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Protocol

SPRD_VID = 0x1782
SPRD_DOWNLOAD_PIDS = (0x4D00, 0x4D01, 0x5D01, 0x1000)


class SprdError(RuntimeError):
    pass


class SprdUnsupportedError(SprdError):
    """Raised for Unisoc FDL operations not implemented in this scaffold."""


class SprdTransport(Protocol):
    def open(self) -> None: ...
    def close(self) -> None: ...
    def describe(self) -> dict[str, Any]: ...


@dataclass
class SprdTransportInfo:
    transport: str
    vid: str = ""
    pid: str = ""
    serial: str = ""
    product: str = ""
    manufacturer: str = ""
    port: str = ""
    baudrate: int = 0
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "transport": self.transport, "vid": self.vid, "pid": self.pid,
            "serial": self.serial, "product": self.product,
            "manufacturer": self.manufacturer, "port": self.port,
            "baudrate": self.baudrate, "extra": self.extra,
        }


class PyUsbSprdTransport:
    """PyUSB descriptor/transport scaffold for Unisoc/Spreadtrum USB devices."""

    def __init__(self, dll_dirs: list[str] | None = None, vid: int = SPRD_VID,
                 pid: int | None = None, serial: str | None = None):
        self.dll_dirs = [d for d in (dll_dirs or []) if d]
        self.vid = vid
        self.pid = pid
        self.serial = serial
        self._dll_handles: list[Any] = []
        self._device = None
        self._info: SprdTransportInfo | None = None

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
            raise SprdError(f"pyusb is not available: {exc}") from exc
        return usb

    def _find_device(self, usb):
        try:
            if self.pid is not None:
                devices = list(usb.core.find(find_all=True, idVendor=self.vid, idProduct=self.pid))
            else:
                devices = list(usb.core.find(find_all=True, idVendor=self.vid))
        except Exception as exc:
            raise SprdError(f"Could not enumerate Unisoc USB devices (libusb backend error): {exc}") from exc
        if not devices:
            wanted = f"{self.vid:04x}:{self.pid:04x}" if self.pid is not None else f"{self.vid:04x}:*"
            raise SprdError(
                f"No Unisoc/Spreadtrum USB device found ({wanted}). Connect the device in download mode "
                "with a WinUSB/libusb-compatible driver installed.")
        if self.serial:
            for dev in devices:
                try:
                    if dev.serial_number == self.serial:
                        return dev
                except Exception:
                    continue
            raise SprdError(f"Unisoc USB device with serial {self.serial!r} not found.")
        return devices[0]

    def open(self) -> None:
        if self._info is not None:
            return
        usb = self._prepare_usb()
        dev = self._find_device(usb)
        self._device = dev

        def _safe(label: str) -> str:
            try:
                return str(getattr(dev, label) or "")
            except Exception:
                return ""

        self._info = SprdTransportInfo(
            transport="usb", vid=f"0x{int(dev.idVendor):04x}", pid=f"0x{int(dev.idProduct):04x}",
            serial=_safe("serial_number"), product=_safe("product"),
            manufacturer=_safe("manufacturer"),
        )

    def describe(self) -> dict[str, Any]:
        if self._info is None:
            self.open()
        assert self._info is not None
        return self._info.to_dict()

    def close(self) -> None:
        self._device = None
        self._info = None
        for handle in self._dll_handles:
            try:
                handle.close()
            except Exception:
                pass
        self._dll_handles = []


class SerialSprdTransport:
    """pyserial descriptor/transport scaffold for Unisoc download COM ports."""

    def __init__(self, port: str, baudrate: int = 115200):
        self.port = port
        self.baudrate = int(baudrate)
        self._ser = None
        self._info: SprdTransportInfo | None = None

    def open(self) -> None:
        if self._ser is not None:
            return
        try:
            import serial  # type: ignore
        except Exception as exc:  # pragma: no cover - optional dependency
            raise SprdError(f"pyserial is not available: {exc}") from exc
        try:
            self._ser = serial.Serial(self.port, self.baudrate, timeout=1.0, write_timeout=5.0)
        except Exception as exc:
            raise SprdError(f"Could not open Unisoc serial port {self.port}: {exc}") from exc
        self._info = SprdTransportInfo(transport="serial", port=self.port, baudrate=self.baudrate)

    def describe(self) -> dict[str, Any]:
        if self._info is None:
            self.open()
        assert self._info is not None
        return self._info.to_dict()

    def close(self) -> None:
        try:
            if self._ser is not None:
                self._ser.close()
        except Exception:
            pass
        self._ser = None
        self._info = None


class SprdFdlClient:
    """Interface scaffold for future Unisoc FDL1/FDL2 protocol work.

    All FDL operations raise SprdUnsupportedError until a clean-room protocol
    specification is validated. No partial/guessed binary protocol is sent.
    """

    def __init__(self, transport: SprdTransport, log=None, progress=None, cancel=None):
        self.transport = transport
        self.log = log or (lambda _m: None)
        self.progress = progress or (lambda _p, _m: None)
        self.cancel = cancel or (lambda: False)

    @staticmethod
    def _unsupported(operation: str) -> SprdUnsupportedError:
        return SprdUnsupportedError(
            f"Unisoc FDL operation '{operation}' is not implemented in this scaffold. "
            "Only transport descriptor reporting is available; FDL1/FDL2 upload, partition-table "
            "parsing and flash read/write require a clean-room validated protocol specification. "
            "No secure-boot/authentication bypass is attempted; use an authorized external tool.")

    def upload_fdl1(self, *args, **kwargs):
        raise self._unsupported("upload_fdl1")

    def upload_fdl2(self, *args, **kwargs):
        raise self._unsupported("upload_fdl2")

    def storage_info(self, *args, **kwargs):
        raise self._unsupported("storage_info")

    def read_partition_table(self, *args, **kwargs):
        raise self._unsupported("read_partition_table")

    def read_flash(self, *args, **kwargs):
        raise self._unsupported("read_flash")

    def write_flash(self, *args, **kwargs):
        raise self._unsupported("write_flash")
