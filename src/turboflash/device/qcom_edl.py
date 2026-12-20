"""Qualcomm EDL (Sahara + Firehose) protocol client.

Implements the standard Qualcomm Sahara loader upload and Firehose XML command set
used for EDL read/erase/info flows, following the command templates recovered from
the unpacked QcFire.exe v14.5 image (see reverse-engineering/reports/qcom-edl-firehose-frp.md).

This module does not bypass EDL authentication (SLA / Mi Auth); devices that require
signed Firehose loaders or authenticated commands must be serviced with an appropriate
vendor loader and authorization. Only use on devices you own or are authorized to repair.
"""
from __future__ import annotations

import hashlib
import os
import struct
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from turboflash.device.usb_common import is_usb_timeout

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SAHARA_HELLO = 0x01
SAHARA_HELLO_RESP = 0x02
SAHARA_READ_DATA = 0x03
SAHARA_END_IMAGE_TX = 0x04
SAHARA_DONE = 0x05
SAHARA_DONE_RESP = 0x06
SAHARA_RESET = 0x07
SAHARA_RESET_RESP = 0x08
SAHARA_CMD_READY = 0x0B
SAHARA_READ_DATA_64 = 0x12

QUALCOMM_VID = 0x05C6
EDL_PID = 0x9008

LOADER_PATTERNS = [
    "prog*firehose*ddr*.elf",
    "prog*firehose*ddr*.mbn",
    "prog*firehose*.elf",
    "prog*firehose*.mbn",
    "*firehose*.elf",
    "*firehose*.mbn",
]

XML_HEADER = '<?xml version="1.0" encoding="UTF-8" ?>'

AUTH_HINTS = (
    "only nop and sig", "validation is enabled", "auth enabled", "authentication",
    "mi auth", "vip/auth", "failed to authenticate", "signed loader required",
    "signed firehose", "loader auth", "not authorized", "unauthorized loader",
    "authentication required", "secure boot", "signature verification failed",
)


def xml_escape_attr(value: Any) -> str:
    """Escape a value for use inside a double-quoted XML attribute."""
    text = str(value)
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;").replace("'", "&apos;"))


class EdlError(RuntimeError):
    pass


class SaharaError(EdlError):
    pass


class FirehoseError(EdlError):
    pass


class FirehoseNak(FirehoseError):
    def __init__(self, response: FirehoseResponse):
        self.response = response
        super().__init__(response.describe())


# ---------------------------------------------------------------------------
# Transport protocol + PyUSB implementation
# ---------------------------------------------------------------------------

class EdlTransport(Protocol):
    def read(self, size: int, timeout_ms: int = 1000) -> bytes: ...
    def write(self, data: bytes, timeout_ms: int = 5000) -> None: ...
    def reopen(self, timeout: float = 12.0) -> None: ...
    def close(self) -> None: ...


class PyUsbEdlTransport:
    """USB bulk transport for Qualcomm EDL devices (VID 05C6, PID 9008).

    Requires the `pyusb` package and a libusb-1.0.dll accessible to the process
    (for example a locally installed libusb DLL folder or a vendor driver folder)
    plus a WinUSB/libusb-compatible driver bound to the EDL interface.
    """

    def __init__(self, dll_dirs: list[str] | None = None, vid: int = QUALCOMM_VID,
                 pid: int = EDL_PID, serial: str | None = None,
                 interface: int = 0):
        self.dll_dirs = [d for d in (dll_dirs or []) if d]
        self.vid = vid
        self.pid = pid
        self.serial = serial
        self.interface = interface
        self._dll_handles: list[Any] = []
        self._device = None
        self._ep_in = None
        self._ep_out = None
        self._claimed = False
        self.max_packet_size = 512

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
            raise EdlError(f"pyusb is not available: {exc}") from exc
        return usb

    def _find_device(self, usb):
        try:
            devices = list(usb.core.find(find_all=True, idVendor=self.vid, idProduct=self.pid))
        except Exception as exc:
            raise EdlError(f"Could not enumerate USB devices (libusb backend error): {exc}") from exc
        if not devices:
            raise EdlError(f"No Qualcomm EDL device found (VID {self.vid:04x}:{self.pid:04x}). "
                           "Put the phone in EDL/9008 mode and install a WinUSB/libusb driver.")
        if self.serial:
            for dev in devices:
                try:
                    if dev.serial_number == self.serial:
                        return dev
                except Exception:
                    continue
            raise EdlError(f"EDL device with serial {self.serial!r} not found.")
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
                intf = cfg[(self.interface, 0)]
            except Exception as exc:
                raise EdlError(
                    f"Could not read EDL configuration/interface {self.interface}: {exc}") from exc
            try:
                usb.util.claim_interface(dev, self.interface)
                self._claimed = True
            except Exception as exc:
                raise EdlError(
                    f"Could not claim EDL USB interface {self.interface} "
                    f"(is another program using the device?): {exc}") from exc
            ep_in = None
            ep_out = None
            for ep in intf:
                if (ep.bmAttributes & 0x03) != 2:  # bulk
                    continue
                if ep.bEndpointAddress & 0x80:
                    ep_in = ep if ep_in is None else ep_in
                else:
                    ep_out = ep if ep_out is None else ep_out
            if ep_in is None or ep_out is None:
                raise EdlError("EDL device has no bulk IN/OUT endpoints in the selected interface.")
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

    def read(self, size: int, timeout_ms: int = 1000) -> bytes:
        if self._ep_in is None:
            self._open()
        ep_in = self._ep_in
        if ep_in is None:
            raise EdlError("EDL USB bulk-IN endpoint is not available.")
        try:
            data = ep_in.read(size, timeout=max(1, int(timeout_ms)))
            return bytes(data)
        except Exception as exc:
            if is_usb_timeout(exc):
                return b""
            raise EdlError(f"USB bulk read failed: {exc}") from exc

    def write(self, data: bytes, timeout_ms: int = 5000) -> None:
        if self._ep_out is None:
            self._open()
        ep_out = self._ep_out
        if ep_out is None:
            raise EdlError("EDL USB bulk-OUT endpoint is not available.")
        if not data:
            return
        try:
            sent = 0
            while sent < len(data):
                n = ep_out.write(data[sent:], timeout=max(1, int(timeout_ms)))
                if n is None:
                    n = len(data) - sent
                if n <= 0:
                    raise EdlError("USB bulk write made no progress")
                sent += int(n)
        except EdlError:
            raise
        except Exception as exc:
            raise EdlError(f"USB bulk write failed: {exc}") from exc

    def write_zlp(self, timeout_ms: int = 1000) -> None:
        """Send a zero-length USB packet (used when ZlpAwareHost is enabled)."""
        if self._ep_out is None:
            self._open()
        ep = self._ep_out
        if ep is None:
            raise EdlError("EDL device has no bulk OUT endpoint for zero-length packet.")
        try:
            ep.write(b"", timeout=max(1, int(timeout_ms)))
        except Exception as exc:
            raise EdlError(f"USB zero-length packet write failed: {exc}") from exc

    def _dispose(self) -> None:
        try:
            if self._device is not None and self._claimed:
                import usb.util  # type: ignore
                usb.util.release_interface(self._device, self.interface)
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
        self._claimed = False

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
        raise EdlError(f"EDL device did not re-enumerate for Firehose within {timeout:.0f}s: {last_exc}")

    def close(self) -> None:
        self._dispose()
        for h in self._dll_handles:
            try:
                h.close()
            except Exception:
                pass
        self._dll_handles = []


# ---------------------------------------------------------------------------
# Sahara protocol
# ---------------------------------------------------------------------------

@dataclass
class SaharaHello:
    version: int
    compatible: int
    max_cmd_len: int
    mode: int
    raw: bytes = b""


def build_hello_resp(hello: SaharaHello | None = None) -> bytes:
    """Build a standard Sahara HELLO_RESP packet (0x30 bytes).

    Matches the field layout used by QcFire (cmd=0x02, len=0x30, version=2,
    compatible=1, max_cmd_len=0, mode=0, reserved sequence 1..6).
    """
    version = 2
    if hello is not None and 0 < hello.version < 2:
        version = hello.version
    return struct.pack("<12I", SAHARA_HELLO_RESP, 0x30, version, 1, 0, 0, 1, 2, 3, 4, 5, 6)


class SaharaClient:
    def __init__(self, transport: EdlTransport, log: Callable[[str], None] | None = None,
                 progress: Callable[[int, str], None] | None = None,
                 cancel: Callable[[], bool] | None = None, initial: bytes = b""):
        self.transport = transport
        self.log = log or (lambda _m: None)
        self.progress = progress or (lambda _p, _m: None)
        self.cancel = cancel or (lambda: False)
        self._buf = bytearray(initial or b"")
        self.hello: SaharaHello | None = None

    def _read_exact(self, n: int, timeout_ms: int = 5000) -> bytes:
        deadline = time.monotonic() + timeout_ms / 1000.0
        while len(self._buf) < n:
            if self.cancel():
                raise SaharaError("Cancelled during Sahara transfer.")
            remaining_ms = int(max(50, (deadline - time.monotonic()) * 1000))
            if remaining_ms <= 50 and time.monotonic() > deadline:
                raise SaharaError(f"Sahara timeout waiting for {n} bytes (got {len(self._buf)}).")
            chunk = self.transport.read(max(512, n - len(self._buf)), timeout_ms=min(remaining_ms, 1000))
            if chunk:
                self._buf.extend(chunk)
            elif time.monotonic() > deadline:
                raise SaharaError(f"Sahara timeout waiting for {n} bytes (got {len(self._buf)}).")
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_packet(self, timeout_ms: int = 8000) -> tuple[int, bytes, bytes]:
        header = self._read_exact(8, timeout_ms)
        cmd, length = struct.unpack_from("<II", header, 0)
        if length < 8 or length > 4 * 1024 * 1024:
            raise SaharaError(f"Invalid Sahara packet length {length} for cmd 0x{cmd:x}.")
        body = self._read_exact(length - 8, timeout_ms)
        return cmd, body, header + body

    def handshake(self, timeout_ms: int = 8000) -> SaharaHello:
        cmd, body, raw = self._read_packet(timeout_ms)
        if cmd != SAHARA_HELLO:
            raise SaharaError(f"Expected Sahara HELLO (0x01), got 0x{cmd:x}.")
        if len(body) < 32:
            raise SaharaError(f"Short Sahara HELLO packet ({len(raw)} bytes).")
        version, compatible, max_cmd_len, mode = struct.unpack_from("<4I", body, 0)
        hello = SaharaHello(version, compatible, max_cmd_len, mode, raw)
        self.log(f"Sahara HELLO: version={version}, compatible={compatible}, "
                 f"max_cmd_len={max_cmd_len}, mode={mode}")
        self.transport.write(build_hello_resp(hello))
        self.hello = hello
        return hello

    def upload_loader(self, loader: bytes) -> int:
        if not loader:
            raise SaharaError("Empty Firehose loader.")
        if self.hello is None:
            self.handshake()
        sent_total = 0
        chunks = 0
        first_hint_logged = False
        deadline = time.monotonic() + 180.0
        while True:
            if self.cancel():
                raise SaharaError("Cancelled during Sahara loader upload.")
            if time.monotonic() > deadline:
                raise SaharaError("Sahara loader upload timed out.")
            cmd, body, raw = self._read_packet(15000)
            if cmd == SAHARA_READ_DATA:
                if len(body) < 12:
                    raise SaharaError("Short Sahara READ_DATA packet.")
                image_id, offset, length = struct.unpack_from("<III", body, 0)
                if length == 0 or offset + length > len(loader):
                    raise SaharaError(f"Sahara requested invalid chunk image={image_id} offset=0x{offset:x} len=0x{length:x} "
                                      f"for loader size 0x{len(loader):x}.")
                chunk = loader[offset:offset + length]
                self.transport.write(chunk)
                sent_total += len(chunk)
                chunks += 1
                pct = min(95, int(offset * 100 / max(len(loader), 1)))
                self.progress(pct, f"Uploading loader {offset + len(chunk)}/{len(loader)} bytes")
                if not first_hint_logged:
                    self.log(f"Sahara READ_DATA: image_id={image_id}, first offset=0x{offset:x}, chunk=0x{length:x}")
                    first_hint_logged = True
            elif cmd == SAHARA_READ_DATA_64:
                if len(body) >= 24:
                    image_id, _pad, offset, length = struct.unpack_from("<IIQQ", body, 0)
                elif len(body) >= 16:
                    image_id, offset, length = struct.unpack_from("<III", body, 0)
                else:
                    raise SaharaError("Short Sahara READ_DATA64 packet.")
                if length == 0 or offset + length > len(loader):
                    raise SaharaError(f"Sahara requested invalid 64-bit chunk image={image_id} offset=0x{offset:x} len=0x{length:x}.")
                chunk = loader[offset:offset + length]
                self.transport.write(chunk)
                sent_total += len(chunk)
                chunks += 1
                pct = min(95, int(offset * 100 / max(len(loader), 1)))
                self.progress(pct, f"Uploading loader {offset + len(chunk)}/{len(loader)} bytes")
            elif cmd == SAHARA_END_IMAGE_TX:
                if len(body) < 8:
                    raise SaharaError("Short Sahara END_IMAGE_TX packet.")
                image_id, status = struct.unpack_from("<II", body, 0)
                if status != 0:
                    raise SaharaError(f"Sahara image transfer failed for image {image_id} (status {status}).")
                self.log(f"Sahara END_IMAGE_TX: image_id={image_id}, status={status}")
                self.transport.write(struct.pack("<II", SAHARA_DONE, 8))
                # Wait for DONE_RESP (0x06) or CMD_READY (0x0b).
                for _ in range(4):
                    try:
                        rcmd, rbody, _rraw = self._read_packet(8000)
                    except SaharaError:
                        break
                    if rcmd == SAHARA_DONE_RESP:
                        self.log("Sahara DONE_RESP received; target is leaving Sahara.")
                        self.progress(100, "Sahara loader upload complete")
                        return sent_total
                    if rcmd == SAHARA_CMD_READY:
                        self.log("Sahara CMD_READY received.")
                        self.progress(100, "Sahara loader upload complete")
                        return sent_total
                    if rcmd == SAHARA_END_IMAGE_TX:
                        # Target may send another end-of-image for the same single image; acknowledge again.
                        self.transport.write(struct.pack("<II", SAHARA_DONE, 8))
                        continue
                    self.log(f"Ignoring unexpected Sahara packet 0x{rcmd:x} while waiting for DONE_RESP.")
                self.progress(100, "Sahara loader upload complete")
                return sent_total
            elif cmd in (SAHARA_DONE_RESP, SAHARA_CMD_READY):
                self.progress(100, "Sahara loader upload complete")
                return sent_total
            else:
                raise SaharaError(f"Unexpected Sahara command 0x{cmd:x} during loader upload.")


# ---------------------------------------------------------------------------
# Firehose protocol
# ---------------------------------------------------------------------------

@dataclass
class FirehoseResponse:
    raw: str
    response: str = ""
    attrs: dict[str, str] = field(default_factory=dict)
    logs: list[str] = field(default_factory=list)
    data: dict[str, str] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.response.upper() == "ACK"

    def describe(self) -> str:
        parts = [f"response={self.response or 'none'}"]
        if self.logs:
            parts.append("logs=" + " | ".join(self.logs[-3:]))
        if self.attrs:
            keys = ("value", "MemoryName", "MaxPayloadSizeToTargetInBytes", "rawmode", "TargetName")
            picked = ", ".join(f"{k}={self.attrs[k]}" for k in keys if k in self.attrs)
            if picked:
                parts.append(picked)
        if self.data:
            parts.append("data=" + ", ".join(f"{k}={v}" for k, v in list(self.data.items())[:6]))
        return "; ".join(parts)


def parse_firehose_response(text: str) -> FirehoseResponse:
    cleaned = (text or "").replace("\x00", "").strip()
    start = cleaned.find("<data")
    if start < 0:
        return FirehoseResponse(raw=cleaned, response="")
    end = cleaned.find("</data>", start)
    body = cleaned[start:end + len("</data>")] if end >= 0 else cleaned[start:]
    resp = FirehoseResponse(raw=cleaned)
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        resp.logs.append(f"XML parse error: {exc}")
        return resp
    for child in list(root):
        tag = child.tag.split("}")[-1].lower() if isinstance(child.tag, str) else ""
        if tag == "response":
            attrs = {str(k): str(v) for k, v in child.attrib.items()}
            value = attrs.get("value", "")
            if value:
                resp.response = value.upper()
                resp.attrs.update(attrs)
        elif tag == "log":
            val = child.attrib.get("value")
            if val:
                resp.logs.append(str(val))
        elif tag == "data":
            key = child.attrib.get("key")
            val = child.attrib.get("value")
            if key is not None and val is not None:
                resp.data[str(key)] = str(val)
    return resp


def xml_doc(body: str) -> str:
    return f"{XML_HEADER}<data>{body}</data>"


def xml_configure(memory: str = "emmc", max_payload: int | None = None) -> str:
    extra = ""
    if max_payload:
        extra += f' MaxPayloadSizeToTargetInBytes="{int(max_payload)}"'
    return xml_doc(
        f'<configure MemoryName="{memory}" Verbose="0" AlwaysValidate="0" ZlpAwareHost="1" '
        f'SkipStorageInit="0"{extra} />'
    )


def xml_getvar(name: str) -> str:
    return xml_doc(f'<getvar value="{name}" />')


def xml_read(lun: int, start_sector: int, sectors: int, sector_size: int) -> str:
    # Template recovered from unpacked QcFire.exe (VA 0x9be558).
    return xml_doc(
        f'<read SECTOR_SIZE_IN_BYTES="{int(sector_size)}" num_partition_sectors="{int(sectors)}" '
        f'physical_partition_number="{int(lun)}" start_sector="{int(start_sector)}" />'
    )


def xml_erase(lun: int, start_sector: int, sectors: int, sector_size: int) -> str:
    # Template recovered from unpacked QcFire.exe (VA 0x9d09a8).
    return xml_doc(
        f'<erase physical_partition_number="{int(lun)}" start_sector="{int(start_sector)}" '
        f'num_partition_sectors="{int(sectors)}" SECTOR_SIZE_IN_BYTES="{int(sector_size)}"  />'
    )


def xml_power(value: str = "reset") -> str:
    return xml_doc(f'<power value="{value}" />')


def xml_program(lun: int, start_sector: int | str, sectors: int, sector_size: int,
                filename: str = "", slot: int | None = None) -> str:
    # Base template recovered from unpacked QcFire.exe (VA 0x9d0ffc); filename/slot
    # are optional Firehose attributes (filename is for device-side logging only).
    attrs = [
        f'SECTOR_SIZE_IN_BYTES="{int(sector_size)}"',
        f'num_partition_sectors="{int(sectors)}"',
        f'start_sector="{xml_escape_attr(start_sector)}"',
        f'physical_partition_number="{int(lun)}"',
    ]
    if filename:
        attrs.append(f'filename="{xml_escape_attr(Path(str(filename)).name)}"')
    if slot is not None:
        attrs.append(f'slot="{int(slot)}"')
    return xml_doc("<program " + " ".join(attrs) + " />")


def xml_patch(lun: int, start_sector: int | str, byte_offset: int | str,
              size_in_bytes: int | str, value: int | str, sector_size: int,
              filename: str = "DISK", what: str = "") -> str:
    # Template recovered from unpacked QcFire.exe (VA 0x9cc2d0 / 0x9d1308).
    return xml_doc(
        f'<patch SECTOR_SIZE_IN_BYTES="{int(sector_size)}" byte_offset="{xml_escape_attr(byte_offset)}" '
        f'filename="{xml_escape_attr(filename)}" physical_partition_number="{int(lun)}" '
        f'size_in_bytes="{xml_escape_attr(size_in_bytes)}" start_sector="{xml_escape_attr(start_sector)}" '
        f'value="{xml_escape_attr(value)}" what="{xml_escape_attr(what)}"/>'
    )


class FirehoseClient:
    def __init__(self, transport: EdlTransport, log: Callable[[str], None] | None = None,
                 progress: Callable[[int, str], None] | None = None,
                 cancel: Callable[[], bool] | None = None, initial: bytes = b""):
        self.transport = transport
        self.log = log or (lambda _m: None)
        self.progress = progress or (lambda _p, _m: None)
        self.cancel = cancel or (lambda: False)
        self._buf = bytearray(initial or b"")
        self.max_payload: int | None = None
        self.zlp_aware = False
        try:
            self.max_packet_size = int(getattr(transport, "max_packet_size", 512) or 512)
        except (TypeError, ValueError):
            self.max_packet_size = 512

    # ------------------------------------------------------------- low level
    def _take_buffered(self) -> bytes:
        data = bytes(self._buf)
        self._buf.clear()
        return data

    def take_buffered(self) -> bytes:
        """Return and clear any unread bytes buffered from earlier reads."""
        return self._take_buffered()

    def _recv_xml(self, timeout_ms: int = 5000, allow_binary: bool = False
                  ) -> tuple[FirehoseResponse | None, bytes]:
        """Read one XML document. Returns (response, binary_prefix)."""
        data = bytearray(self._take_buffered())
        deadline = time.monotonic() + timeout_ms / 1000.0
        while True:
            if data:
                stripped = bytes(data).lstrip()
                if stripped and not stripped.startswith(b"<"):
                    if allow_binary:
                        return None, bytes(data)
                    # Drop leading non-XML noise (e.g. boot messages) and keep
                    # scanning for the '<' that starts the response document.
                    idx = data.find(b"<")
                    if idx > 0:
                        del data[:idx]
                    elif idx < 0 and len(data) > 4096:
                        # Bound memory while preserving a small timeout snippet.
                        del data[:-200]
            end = data.find(b"</data>")
            if end >= 0:
                xml_bytes = bytes(data[:end + len(b"</data>")])
                rest = bytes(data[end + len(b"</data>"):])
                if rest:
                    self._buf.extend(rest)
                text = xml_bytes.decode("utf-8", errors="replace").strip()
                return parse_firehose_response(text), b""
            if self.cancel():
                raise FirehoseError("Cancelled while waiting for Firehose response.")
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                if allow_binary and data:
                    return None, bytes(data)
                # Preserve an incomplete response across retry attempts instead
                # of dropping bytes that may be the start of the XML greeting.
                if data:
                    self._buf[:0] = bytes(data)
                snippet = bytes(data[:200]).decode("utf-8", errors="replace")
                raise FirehoseError(f"Timed out waiting for Firehose XML response (got {len(data)} bytes: {snippet!r}).")
            if self._buf:
                data.extend(self._take_buffered())
                continue
            chunk = self.transport.read(65536, timeout_ms=min(max(remaining_ms, 50), 1000))
            if chunk:
                data.extend(chunk)

    def _recv_response(self, timeout_ms: int = 5000) -> FirehoseResponse:
        """Read XML documents until one carries an ACK/NAK response.

        Some loaders send log-only <data> documents before/after the real response;
        those are accumulated rather than treated as unparseable responses.
        """
        deadline = time.monotonic() + timeout_ms / 1000.0
        logs: list[str] = []
        raw_parts: list[str] = []
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                snippet = "\n".join(raw_parts)[:300]
                if snippet:
                    raise FirehoseError(f"Unparseable or incomplete Firehose response: {snippet!r}")
                raise FirehoseError("Timed out waiting for a Firehose ACK/NAK response.")
            resp, binary_prefix = self._recv_xml(timeout_ms=remaining_ms, allow_binary=False)
            if binary_prefix:
                self._buf.extend(binary_prefix)
            if resp is None:
                raise FirehoseError("No Firehose response received.")
            raw_parts.append(resp.raw)
            if any(str(line).startswith("XML parse error") for line in resp.logs):
                raise FirehoseError(f"Malformed Firehose XML response: {resp.raw[:300]!r}")
            logs.extend(resp.logs)
            if resp.response:
                resp.logs = logs
                if not resp.raw:
                    resp.raw = "\n".join(raw_parts)
                return resp
            if time.monotonic() >= deadline:
                snippet = "\n".join(raw_parts)[:300]
                if snippet:
                    raise FirehoseError(f"Unparseable or incomplete Firehose response: {snippet!r}")
                raise FirehoseError("Timed out waiting for a Firehose ACK/NAK response.")

    def _recv_read_response(self, timeout_ms: int = 8000) -> tuple[FirehoseResponse | None, bytes]:
        """Wait for the ACK/NAK preceding a <read> raw stream (tolerating log-only docs)."""
        deadline = time.monotonic() + timeout_ms / 1000.0
        logs: list[str] = []
        while True:
            remaining_ms = max(50, int((deadline - time.monotonic()) * 1000))
            resp, binary_prefix = self._recv_xml(timeout_ms=remaining_ms, allow_binary=True)
            if resp is None:
                return None, binary_prefix
            logs.extend(resp.logs)
            if resp.response:
                resp.logs = logs
                return resp, binary_prefix
            if time.monotonic() >= deadline:
                raise FirehoseError(f"Unparseable or incomplete Firehose read response: {resp.raw[:300]!r}")

    def _send_command(self, xml: str, timeout_ms: int = 5000, allow_nak: bool = False) -> FirehoseResponse:
        payload = xml.encode("utf-8") if isinstance(xml, str) else bytes(xml)
        self.transport.write(payload)
        resp = self._recv_response(timeout_ms=timeout_ms)
        if resp.logs:
            for line in resp.logs[-4:]:
                self.log(f"firehose log: {line}")
        if not resp.response:
            raise FirehoseError(f"Unparseable Firehose response: {resp.raw[:300]!r}")
        if resp.response.upper() == "NAK" and not allow_nak:
            raise FirehoseNak(resp)
        return resp

    def _recv_exact(self, length: int, timeout_ms: int = 60000) -> bytes:
        out = bytearray()
        deadline = time.monotonic() + timeout_ms / 1000.0
        while len(out) < length:
            if self.cancel():
                raise FirehoseError("Cancelled while reading Firehose data.")
            if self._buf:
                take = min(len(self._buf), length - len(out))
                out.extend(self._buf[:take])
                del self._buf[:take]
                continue
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise FirehoseError(f"Timed out reading raw Firehose data ({len(out)}/{length} bytes).")
            chunk = self.transport.read(min(1024 * 1024, length - len(out)),
                                        timeout_ms=min(max(remaining_ms, 100), 2000))
            if chunk:
                out.extend(chunk)
        return bytes(out)

    # ------------------------------------------------------------- commands
    def nop(self, value: str = "Hello", timeout_ms: int = 3000) -> FirehoseResponse:
        return self._send_command(xml_doc(f'<nop value="{value}" />'), timeout_ms=timeout_ms)

    def configure(self, memory: str = "emmc", max_payload: int | None = None,
                  timeout_ms: int = 5000) -> FirehoseResponse:
        return self._send_command(xml_configure(memory, max_payload), timeout_ms=timeout_ms)

    def getvar(self, name: str, timeout_ms: int = 5000) -> FirehoseResponse:
        return self._send_command(xml_getvar(name), timeout_ms=timeout_ms)

    def power(self, value: str = "reset", timeout_ms: int = 2500) -> FirehoseResponse:
        payload = xml_power(value).encode("utf-8")
        self.transport.write(payload)
        try:
            resp, _prefix = self._recv_xml(timeout_ms=timeout_ms, allow_binary=True)
            if resp is None:
                return FirehoseResponse(raw="", response="ACK", logs=["no XML response (device resetting)"])
            return resp
        except FirehoseError as exc:
            if "Cancelled" in str(exc):
                raise
            return FirehoseResponse(raw="", response="ACK", logs=["no XML response (device resetting)"])

    def read_sectors(self, lun: int, start_sector: int, sectors: int, sector_size: int,
                     progress: Callable[[int, int], None] | None = None,
                     chunk_bytes: int | None = None) -> bytes:
        if sectors <= 0:
            return b""
        if sector_size <= 0:
            raise FirehoseError(f"Sector size must be positive (got {sector_size}).")
        if int(lun) < 0 or int(start_sector) < 0:
            raise FirehoseError(f"Invalid read range: lun={lun}, start_sector={start_sector}.")
        total = sectors * sector_size
        chunk_bytes = int(chunk_bytes or (4 * 1024 * 1024))
        chunk_bytes = max(sector_size, (chunk_bytes // sector_size) * sector_size)
        out = bytearray()
        done = 0
        while done < total:
            if self.cancel():
                raise FirehoseError("Cancelled during Firehose read.")
            this_len = min(chunk_bytes, total - done)
            this_sectors = this_len // sector_size
            this_start = start_sector + done // sector_size
            xml = xml_read(lun, this_start, this_sectors, sector_size)
            self.transport.write(xml.encode("utf-8"))
            resp, binary_prefix = self._recv_read_response(timeout_ms=8000)
            if resp is not None:
                for line in resp.logs[-3:]:
                    self.log(f"firehose log: {line}")
                if not resp.ok:
                    raise FirehoseNak(resp)
                raw = self._recv_exact(this_len, timeout_ms=max(30000, int(this_len / 1024)))
            else:
                # Target sent raw data before/without an XML ACK.
                self._buf.extend(binary_prefix)
                raw = self._recv_exact(this_len, timeout_ms=max(30000, int(this_len / 1024)))
            out.extend(raw)
            done += len(raw)
            if progress:
                progress(done, total)
            self.progress(min(99, int(done * 100 / max(total, 1))), f"Reading {done}/{total} bytes")
        return bytes(out)

    def erase_sectors(self, lun: int, start_sector: int, sectors: int, sector_size: int,
                      timeout_ms: int = 15000) -> FirehoseResponse:
        if sectors <= 0:
            raise FirehoseError("Number of sectors to erase must be positive.")
        if int(sector_size) <= 0:
            raise FirehoseError(f"Sector size must be positive (got {sector_size}).")
        return self._send_command(xml_erase(lun, start_sector, sectors, sector_size), timeout_ms=timeout_ms)

    @staticmethod
    def _read_source_chunk(source: Any, n: int) -> bytes:
        if hasattr(source, "read"):
            data = source.read(n)
        elif callable(source):
            data = source(n)
        else:
            raise FirehoseError("Unsupported Firehose program source (expected bytes, file-like, or callable).")
        if isinstance(data, str):
            raise FirehoseError("Firehose program source returned text instead of bytes.")
        return bytes(data or b"")

    def program_sectors(self, lun: int, start_sector: int | str, sectors: int, sector_size: int,
                        source: Any, filename: str = "",
                        progress: Callable[[int, int], None] | None = None,
                        chunk_bytes: int | None = None,
                        timeout_ms: int = 120000, setup_timeout_ms: int = 10000,
                        zlp: bool | None = None, slot: int | None = None) -> FirehoseResponse:
        """Write binary data to storage using the Firehose <program> protocol.

        `source` may be bytes-like, a binary file-like object with read(n), or a
        callable taking n and returning bytes. It must supply at least
        sectors * sector_size bytes.
        """
        if sectors <= 0:
            raise FirehoseError("Number of sectors to program must be positive.")
        if int(sector_size) <= 0:
            raise FirehoseError(f"Sector size must be positive (got {sector_size}).")
        if int(lun) < 0:
            raise FirehoseError(f"Invalid LUN: {lun}.")
        total = int(sectors) * int(sector_size)
        max_chunk = int(chunk_bytes or self.max_payload or (1024 * 1024))
        max_chunk = max(int(sector_size), (max_chunk // int(sector_size)) * int(sector_size))
        data_bytes: memoryview | None = None
        if isinstance(source, (bytes, bytearray, memoryview)):
            data_bytes = memoryview(source)
            if len(data_bytes) < total:
                raise FirehoseError(
                    f"Program source has {len(data_bytes)} bytes, need {total} bytes "
                    f"({sectors} sectors x {sector_size}).")
        xml = xml_program(lun, start_sector, sectors, sector_size, filename=filename, slot=slot)
        setup = self._send_command(xml, timeout_ms=setup_timeout_ms)
        if not setup.ok:
            raise FirehoseNak(setup)
        zlp_enabled = self.zlp_aware if zlp is None else bool(zlp)
        zlp_fn = getattr(self.transport, "write_zlp", None)
        done = 0
        while done < total:
            if self.cancel():
                raise FirehoseError("Cancelled during Firehose program.")
            n = min(max_chunk, total - done)
            if data_bytes is not None:
                chunk = bytes(data_bytes[done:done + n])
            else:
                buf = bytearray()
                while len(buf) < n:
                    part = self._read_source_chunk(source, n - len(buf))
                    if not part:
                        raise FirehoseError(
                            f"Program source ended early at {done + len(buf)}/{total} bytes.")
                    buf.extend(part)
                chunk = bytes(buf[:n])
            self.transport.write(chunk, timeout_ms=max(5000, int(len(chunk) / 256) + 5000))
            if zlp_enabled and callable(zlp_fn) and (len(chunk) % max(1, self.max_packet_size) == 0):
                zlp_fn()
            done += n
            if progress:
                progress(done, total)
            self.progress(min(99, int(done * 100 / max(total, 1))), f"Writing {done}/{total} bytes")
        final = self._recv_response(timeout_ms=timeout_ms)
        for line in final.logs[-4:]:
            self.log(f"firehose log: {line}")
        if not final.response:
            raise FirehoseError(f"Unparseable Firehose program response: {final.raw[:300]!r}")
        if final.response.upper() == "NAK":
            raise FirehoseNak(final)
        self.progress(100, f"Wrote {total} bytes")
        return final

    def patch(self, lun: int, start_sector: int | str, byte_offset: int | str,
              size_in_bytes: int | str, value: int | str, sector_size: int,
              filename: str = "DISK", what: str = "", timeout_ms: int = 10000) -> FirehoseResponse:
        if int(lun) < 0:
            raise FirehoseError(f"Invalid LUN: {lun}.")
        if int(sector_size) <= 0:
            raise FirehoseError(f"Sector size must be positive (got {sector_size}).")
        xml = xml_patch(lun, start_sector, byte_offset, size_in_bytes, value,
                        sector_size, filename=filename, what=what)
        return self._send_command(xml, timeout_ms=timeout_ms)


# ---------------------------------------------------------------------------
# GPT parsing
# ---------------------------------------------------------------------------

@dataclass
class GptPartition:
    lun: int
    name: str
    type_guid: str
    start_sector: int
    end_sector: int
    num_sectors: int
    sector_size: int
    attributes: int = 0


def guid_str(raw: bytes) -> str:
    if len(raw) != 16:
        return ""
    try:
        return str(uuid.UUID(bytes_le=raw))
    except Exception:
        return raw.hex()


@dataclass
class DiskGeometry:
    lun: int
    sector_size: int
    total_sectors: int
    first_usable_lba: int = 0
    last_usable_lba: int = 0
    alternate_lba: int = 0
    disk_guid: str = ""


def parse_gpt_geometry(data: bytes, sector_size: int, lun: int = 0) -> DiskGeometry:
    """Extract disk geometry from the GPT header (accepts LBA0 or LBA1 buffers)."""
    if sector_size not in (512, 4096):
        raise EdlError(f"Unsupported sector size: {sector_size}")
    if len(data) < sector_size * 2:
        raise EdlError("GPT geometry data too short.")
    if data[0:8] == b"EFI PART":
        hdr_off = 0
    else:
        hdr_off = sector_size
        if len(data) < hdr_off + 92 or data[hdr_off:hdr_off + 8] != b"EFI PART":
            raise EdlError("GPT header signature 'EFI PART' not found.")
    alternate = struct.unpack_from("<Q", data, hdr_off + 32)[0]
    first_usable, last_usable = struct.unpack_from("<QQ", data, hdr_off + 40)
    total = int(alternate) + 1
    if total <= 0:
        raise EdlError(f"Invalid GPT alternate LBA: {alternate}")
    return DiskGeometry(
        lun=lun, sector_size=sector_size, total_sectors=total,
        first_usable_lba=int(first_usable), last_usable_lba=int(last_usable),
        alternate_lba=int(alternate), disk_guid=guid_str(data[hdr_off + 56:hdr_off + 72]),
    )


def parse_gpt(data: bytes, sector_size: int, lun: int = 0) -> list[GptPartition]:
    if sector_size not in (512, 4096):
        raise EdlError(f"Unsupported sector size: {sector_size}")
    if len(data) < sector_size * 2:
        raise EdlError("GPT data too short.")
    # The read normally starts at LBA0 (protective MBR). Also accept a buffer starting at the GPT header (LBA1).
    if data[0:8] == b"EFI PART":
        hdr_off = 0
    else:
        hdr_off = sector_size
        if len(data) < hdr_off + 92 or data[hdr_off:hdr_off + 8] != b"EFI PART":
            raise EdlError("GPT header signature 'EFI PART' not found at LBA1.")
    entry_lba = struct.unpack_from("<Q", data, hdr_off + 72)[0]
    num_entries = struct.unpack_from("<I", data, hdr_off + 80)[0]
    entry_size = struct.unpack_from("<I", data, hdr_off + 84)[0]
    if num_entries <= 0 or num_entries > 4096 or entry_size < 128 or entry_size > 4096:
        raise EdlError(f"Invalid GPT geometry: entries={num_entries}, entry_size={entry_size}")
    entries_off = entry_lba * sector_size
    needed = entries_off + num_entries * entry_size
    if entries_off <= 0 or needed > len(data):
        raise EdlError(f"GPT partition entries are truncated (need {needed} bytes, have {len(data)}).")
    parts: list[GptPartition] = []
    for i in range(num_entries):
        off = entries_off + i * entry_size
        entry = data[off:off + entry_size]
        if len(entry) < 128 or entry[0:16] == b"\x00" * 16:
            continue
        first_lba, last_lba, attrs = struct.unpack_from("<QQQ", entry, 32)
        name_raw = entry[56:128]
        name = name_raw.decode("utf-16le", errors="ignore").split("\x00", 1)[0]
        if last_lba < first_lba or first_lba == 0:
            continue
        parts.append(GptPartition(
            lun=lun, name=name or f"partition_{i}", type_guid=guid_str(entry[0:16]),
            start_sector=int(first_lba), end_sector=int(last_lba),
            num_sectors=int(last_lba - first_lba + 1), sector_size=sector_size,
            attributes=int(attrs)))
    if not parts:
        raise EdlError("GPT contains no usable partition entries.")
    return parts


# ---------------------------------------------------------------------------
# High-level EDL session
# ---------------------------------------------------------------------------

class EdlSession:
    """Connect (Sahara if needed), configure Firehose, and run read/erase operations."""

    def __init__(self, transport: EdlTransport, log: Callable[[str], None] | None = None,
                 progress: Callable[[int, str], None] | None = None,
                 cancel: Callable[[], bool] | None = None):
        self.transport = transport
        self.log = log or (lambda _m: None)
        self.progress = progress or (lambda _p, _m: None)
        self.cancel = cancel or (lambda: False)
        self.firehose: FirehoseClient | None = None
        self.memory_name: str = ""
        self.sector_size: int = 512
        self.max_payload: int = 1024 * 1024
        self.configure_response: FirehoseResponse | None = None
        self.hello: SaharaHello | None = None
        self.loader_uploaded = False

    def _wait_firehose_ready(self, timeout: float = 15.0, initial: bytes = b"") -> FirehoseClient:
        deadline = time.monotonic() + timeout
        last_exc: Exception | None = None
        pending = bytes(initial or b"")
        while time.monotonic() < deadline:
            if self.cancel():
                raise EdlError("Cancelled while waiting for Firehose.")
            fh = FirehoseClient(self.transport, self.log, self.progress, self.cancel,
                                initial=pending)
            pending = b""
            try:
                resp = fh.nop(timeout_ms=1500)
                if resp.ok:
                    return fh
                last_exc = FirehoseError(resp.describe())
            except Exception as exc:
                last_exc = exc
                # Keep any bytes read after a partial response so a delayed
                # XML greeting/log from the loader is not lost on retry.
                try:
                    pending = fh.take_buffered()
                except Exception:
                    pending = b""
                # The nop may have been sent before the loader was ready; retry.
            time.sleep(0.4)
        raise EdlError(f"Firehose did not respond to NOP within {timeout:.0f}s: {last_exc}")

    def open(self, loader_path: str | os.PathLike | None = None, first_timeout_ms: int = 2500,
             ready_timeout: float = 15.0) -> EdlSession:
        try:
            opener = getattr(self.transport, "open", None)
            if callable(opener):
                opener()
        except EdlError:
            raise
        except Exception as exc:
            raise EdlError(f"Could not open EDL transport: {exc}") from exc
        try:
            first = self.transport.read(0x30, timeout_ms=first_timeout_ms)
        except EdlError:
            raise
        except Exception as exc:
            raise EdlError(f"Could not read initial EDL greeting: {exc}") from exc
        if first and first[0:1] == b"<":
            self.firehose = self._wait_firehose_ready(timeout=min(ready_timeout, 5.0), initial=first)
            self.log("Device already in Firehose mode (XML greeting received).")
            return self
        if first and len(first) >= 8 and struct.unpack_from("<I", first, 0)[0] == SAHARA_HELLO:
            self.log("Device is in Sahara/EDL mode.")
            if not loader_path:
                raise EdlError("Device is in Sahara mode. A Firehose loader file is required "
                               "(e.g. prog_firehose_ddr.elf / prog_firehose_ddr.mbn).")
            p = Path(loader_path)
            if not p.is_file():
                raise EdlError(f"Firehose loader file not found: {p}")
            loader = p.read_bytes()
            if len(loader) < 0x100:
                raise EdlError(f"Loader file is unexpectedly small: {p}")
            sahara = SaharaClient(self.transport, self.log, self.progress, self.cancel, initial=first)
            self.log(f"Uploading Firehose loader {p.name} ({len(loader)} bytes)...")
            sent = sahara.upload_loader(loader)
            self.hello = sahara.hello
            self.loader_uploaded = True
            self.log(f"Sahara loader upload finished ({sent} bytes sent).")
            # The target usually re-enumerates after the loader starts. Try reopen, then poll NOP.
            try:
                reopener = getattr(self.transport, "reopen", None)
                if callable(reopener):
                    reopener(12.0)
                    self.log("EDL device re-enumerated; waiting for Firehose.")
            except Exception as exc:
                self.log(f"Reopen warning: {exc}")
            self.firehose = self._wait_firehose_ready(timeout=ready_timeout)
            return self
        # No unsolicited Sahara HELLO: assume the device is already running Firehose.
        self.firehose = self._wait_firehose_ready(timeout=min(ready_timeout, 6.0))
        self.log("Device is already in Firehose mode.")
        return self

    def configure(self, memory: str = "auto", sector_size: int | None = None,
                  max_payload: int | None = None) -> FirehoseResponse:
        if self.firehose is None:
            raise EdlError("EDL session is not open.")
        candidates = ["emmc", "ufs"] if memory in ("", "auto") else [memory]
        errors: list[str] = []
        for cand in candidates:
            try:
                resp = self.firehose.configure(cand, max_payload=max_payload)
                if resp.ok:
                    self.configure_response = resp
                    mem_attr = ""
                    for k, v in resp.attrs.items():
                        if k.lower() == "memoryname":
                            mem_attr = v
                            break
                    self.memory_name = mem_attr or cand
                    mem_low = self.memory_name.lower()
                    if sector_size:
                        self.sector_size = int(sector_size)
                    else:
                        self.sector_size = 4096 if ("ufs" in mem_low or cand == "ufs") else 512
                    payload_candidates: list[int] = []
                    for key, val in resp.attrs.items():
                        if key.lower() in ("maxpayloadsizetotargetinbytes",
                                            "maxpayloadsizetotargetinbytessupported",
                                            "maxpayloadsizefromtargetinbytes"):
                            try:
                                n = int(val)
                                if n > 0:
                                    payload_candidates.append(n)
                            except (TypeError, ValueError):
                                pass
                    if payload_candidates:
                        self.max_payload = min(payload_candidates)
                    else:
                        self.max_payload = max_payload or 1024 * 1024
                    # Clamp to sane bounds; never negotiate more than 16 MiB per chunk.
                    self.max_payload = max(self.sector_size, min(self.max_payload, 16 * 1024 * 1024))
                    self.firehose.max_payload = self.max_payload
                    self.firehose.zlp_aware = str(resp.attrs.get("ZlpAwareHost", "1")).lower() not in ("0", "false")
                    self.log(f"Firehose configured: memory={self.memory_name}, sector_size={self.sector_size}, "
                             f"max_payload={self.max_payload}")
                    return resp
                errors.append(f"{cand}: {resp.describe()}")
            except Exception as exc:
                errors.append(f"{cand}: {exc}")
        joined = " | ".join(errors)
        low = joined.lower()
        if any(hint in low for hint in AUTH_HINTS):
            raise EdlError("Firehose loader is authentication-restricted (SLA/VIP/Mi Auth). "
                           "Use an appropriately signed/authorized loader for this device; "
                           "TurboFlash does not bypass loader authentication. Details: " + joined)
        raise EdlError("Firehose configure failed for both eMMC and UFS: " + joined)

    def getvar(self, name: str) -> FirehoseResponse:
        if self.firehose is None:
            raise EdlError("EDL session is not open.")
        return self.firehose.getvar(name)

    def read_sectors(self, lun: int, start_sector: int, sectors: int,
                     progress: Callable[[int, int], None] | None = None) -> bytes:
        if self.firehose is None:
            raise EdlError("EDL session is not open.")
        max_chunk = max(self.sector_size, (min(self.max_payload, 16 * 1024 * 1024) // self.sector_size) * self.sector_size)
        return self.firehose.read_sectors(lun, start_sector, sectors, self.sector_size,
                                          progress=progress, chunk_bytes=max_chunk)

    def erase_sectors(self, lun: int, start_sector: int, sectors: int) -> FirehoseResponse:
        if self.firehose is None:
            raise EdlError("EDL session is not open.")
        return self.firehose.erase_sectors(lun, start_sector, sectors, self.sector_size)

    def program_sectors(self, lun: int, start_sector: int | str, sectors: int, source: Any,
                        filename: str = "",
                        progress: Callable[[int, int], None] | None = None,
                        slot: int | None = None) -> FirehoseResponse:
        if self.firehose is None:
            raise EdlError("EDL session is not open.")
        if sectors <= 0:
            raise EdlError("Number of sectors to program must be positive.")
        max_chunk = max(self.sector_size,
                        (min(self.max_payload, 16 * 1024 * 1024) // self.sector_size) * self.sector_size)
        return self.firehose.program_sectors(
            lun, start_sector, sectors, self.sector_size, source, filename=filename,
            progress=progress, chunk_bytes=max_chunk, slot=slot)

    def patch(self, lun: int, start_sector: int | str, byte_offset: int | str,
              size_in_bytes: int | str, value: int | str, filename: str = "DISK",
              what: str = "") -> FirehoseResponse:
        if self.firehose is None:
            raise EdlError("EDL session is not open.")
        return self.firehose.patch(lun, start_sector, byte_offset, size_in_bytes, value,
                                   self.sector_size, filename=filename, what=what)

    def read_gpt(self, lun: int = 0) -> list[GptPartition]:
        want = 0x8000
        sectors = (want + self.sector_size - 1) // self.sector_size
        data = self.read_sectors(lun, 0, sectors)
        return parse_gpt(data, self.sector_size, lun)

    def read_geometry(self, lun: int = 0) -> DiskGeometry:
        sectors = max(2, (2 * self.sector_size + self.sector_size - 1) // self.sector_size)
        data = self.read_sectors(lun, 0, sectors)
        return parse_gpt_geometry(data, self.sector_size, lun)

    def scan_partitions(self, luns: Iterable[int] | None = None) -> dict[int, list[GptPartition]]:
        """Read GPTs from the given LUNs (default 0..5), skipping unreadable LUNs."""
        out: dict[int, list[GptPartition]] = {}
        for lun in (list(range(6)) if luns is None else list(luns)):
            try:
                out[int(lun)] = self.read_gpt(int(lun))
            except Exception as exc:
                self.log(f"GPT LUN{lun} not readable: {exc}")
        return out

    def find_partition(self, name: str, luns: Iterable[int] | None = None) -> GptPartition | None:
        want = (name or "").strip().lower()
        if not want:
            return None
        for parts in self.scan_partitions(luns).values():
            for part in parts:
                if part.name.lower() == want:
                    return part
        return None

    def power(self, value: str = "reset") -> FirehoseResponse:
        if self.firehose is None:
            raise EdlError("EDL session is not open.")
        return self.firehose.power(value)

    def close(self) -> None:
        try:
            self.transport.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Loader / backup helpers
# ---------------------------------------------------------------------------

def find_firehose_loader(folder: str | os.PathLike) -> str | None:
    root = Path(folder)
    if not root.is_dir():
        return None
    found: list[Path] = []
    for pattern in LOADER_PATTERNS:
        for p in sorted(root.rglob(pattern)):
            if p.is_file() and p not in found:
                found.append(p)
        if found:
            break
    return str(found[0]) if found else None


def resolve_loader(value: str) -> str | None:
    """Accept a loader file path or a directory containing a Firehose loader."""
    text = (value or "").strip().strip('"')
    if not text:
        return None
    p = Path(text)
    if p.is_file():
        return str(p)
    if p.is_dir():
        return find_firehose_loader(p)
    return None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
