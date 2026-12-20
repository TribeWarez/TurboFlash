"""Clean-room HiSilicon/Kirin VCOM image uploader with user-supplied files only.

The protocol uses 115200-baud COM frames (head/data/tail), a two-zero-padded
CRC and an 0xAA ACK byte per frame. No vendor loader/bootloader binaries are
bundled or downloaded; callers provide local files and load addresses.
"""
from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

BAUDRATE = 115200
MAX_DATA_LEN = 0x400
HEAD_FRAME = b"\xFE\x00\xFF\x01"
DATA_MARKER = b"\xDA"
TAIL_MARKER = b"\xED"
ACK_BYTE = 0xAA
DEFAULT_ACK_TIMEOUT = 1.0


class HisiVcomError(RuntimeError):
    pass


def _make_crc_table() -> tuple[int, ...]:
    table: list[int] = []
    for i in range(256):
        crc = (i << 8) & 0xFFFF
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
        table.append(crc)
    return tuple(table)


_CRC_TABLE = _make_crc_table()


def vcom_crc(data: bytes) -> int:
    """CRC used by the VCOM loader frames (two zero bytes appended)."""
    crc = 0
    for octet in data:
        crc = (((crc << 8) | octet) ^ _CRC_TABLE[(crc >> 8) & 0xFF]) & 0xFFFF
    for _ in range(2):
        crc = ((crc << 8) ^ _CRC_TABLE[(crc >> 8) & 0xFF]) & 0xFFFF
    return crc & 0xFFFF


def frame_with_crc(payload: bytes) -> bytes:
    crc = vcom_crc(payload)
    return bytes(payload) + crc.to_bytes(2, "big")


def build_head_frame(length: int, address: int) -> bytes:
    if length < 0 or address < 0 or length > 0xFFFFFFFF or address > 0xFFFFFFFF:
        raise HisiVcomError("Head frame length/address out of 32-bit range.")
    body = HEAD_FRAME + int(length).to_bytes(4, "big") + int(address).to_bytes(4, "big")
    return frame_with_crc(body)


def build_data_frame(sequence: int, data: bytes) -> bytes:
    if not data or len(data) > MAX_DATA_LEN:
        raise HisiVcomError(f"Data frame chunk must be 1..{MAX_DATA_LEN} bytes.")
    seq = int(sequence) & 0xFF
    body = DATA_MARKER + bytes((seq, (~seq) & 0xFF)) + bytes(data)
    return frame_with_crc(body)


def build_tail_frame(sequence: int) -> bytes:
    seq = int(sequence) & 0xFF
    return frame_with_crc(TAIL_MARKER + bytes((seq, (~seq) & 0xFF)))


class HisiVcomTransport(Protocol):
    def open(self) -> None: ...
    def close(self) -> None: ...
    def write(self, data: bytes) -> None: ...
    def read_byte(self, timeout: float = DEFAULT_ACK_TIMEOUT) -> int: ...


class SerialHisiVcomTransport:
    """pyserial transport for HiSilicon VCOM COM ports."""

    def __init__(self, port: str, baudrate: int = BAUDRATE):
        self.port = (port or "").strip()
        self.baudrate = int(baudrate)
        self._ser: Any = None

    def open(self) -> None:
        if self._ser is not None:
            return
        if not self.port:
            raise HisiVcomError("A COM port is required for the HiSilicon VCOM loader.")
        try:
            import serial  # type: ignore
            self._ser = serial.Serial(
                port=self.port, baudrate=self.baudrate, bytesize=8, parity="N",
                stopbits=1, timeout=DEFAULT_ACK_TIMEOUT, write_timeout=5.0,
                dtr=True, rts=True,
            )
        except Exception as exc:
            raise HisiVcomError(f"Could not open VCOM port {self.port}: {exc}") from exc

    def close(self) -> None:
        if self._ser is not None:
            try:
                self._ser.close()
            except Exception:
                pass
            self._ser = None

    def write(self, data: bytes) -> None:
        if self._ser is None:
            raise HisiVcomError("VCOM serial transport is not open.")
        try:
            self._ser.write(data)
            flush = getattr(self._ser, "flush", None)
            if callable(flush):
                flush()
        except Exception as exc:
            raise HisiVcomError(f"VCOM serial write failed on {self.port}: {exc}") from exc

    def read_byte(self, timeout: float = DEFAULT_ACK_TIMEOUT) -> int:
        if self._ser is None:
            raise HisiVcomError("VCOM serial transport is not open.")
        try:
            deadline = time.monotonic() + max(0.05, float(timeout))
            while time.monotonic() < deadline:
                data = self._ser.read(1)
                if data:
                    return int(data[0])
            raise HisiVcomError(f"VCOM ACK timeout on {self.port} after {timeout:.2f}s")
        except HisiVcomError:
            raise
        except Exception as exc:
            raise HisiVcomError(f"VCOM serial read failed on {self.port}: {exc}") from exc


@dataclass
class VcomImageInfo:
    path: str
    address: int
    bytes: int
    sha256: str
    frames: int
    role: str = "loader"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path, "address": f"0x{self.address:08X}",
            "bytes": self.bytes, "sha256": self.sha256,
            "frames": self.frames, "role": self.role,
        }


class HisiVcomUploader:
    """Uploads one or more local images via the VCOM frame protocol."""

    def __init__(self, transport: HisiVcomTransport,
                 log: Callable[[str], None] | None = None,
                 progress: Callable[[int, str], None] | None = None,
                 cancel: Callable[[], bool] | None = None,
                 ack_timeout: float = DEFAULT_ACK_TIMEOUT):
        self.transport = transport
        self.log = log or (lambda _msg: None)
        self.progress = progress or (lambda _pct, _msg: None)
        self.cancel = cancel or (lambda: False)
        self.ack_timeout = float(ack_timeout)
        self.frames_sent = 0

    def _send_frame(self, frame: bytes) -> None:
        if self.cancel():
            raise HisiVcomError("Cancelled during HiSilicon VCOM upload.")
        self.transport.write(frame)
        ack = self.transport.read_byte(timeout=self.ack_timeout)
        self.frames_sent += 1
        if ack != ACK_BYTE:
            raise HisiVcomError(f"Invalid VCOM ACK: got 0x{ack:02X}, expected 0xAA")

    def upload_image(self, path: str | Path, address: int, role: str = "loader",
                     expected_sha256: str = "") -> VcomImageInfo:
        image_path = Path(path).expanduser()
        if not image_path.is_file():
            raise HisiVcomError(f"VCOM image file not found: {path}")
        data = image_path.read_bytes()
        if not data:
            raise HisiVcomError(f"VCOM image file is empty: {path}")
        address = int(address)
        if address < 0 or address > 0xFFFFFFFF:
            raise HisiVcomError(f"Invalid VCOM load address: 0x{address:X}")
        actual_sha = hashlib.sha256(data).hexdigest()
        expected = (expected_sha256 or "").strip().lower()
        if expected and actual_sha != expected:
            raise HisiVcomError(
                f"VCOM image SHA-256 mismatch for {image_path.name}: expected {expected}, got {actual_sha}.")
        self.log(f"Uploading {role} {image_path.name} ({len(data)} bytes) to 0x{address:08X}...")
        self._send_frame(build_head_frame(len(data), address))
        offset = 0
        sequence = 1
        total = len(data)
        while offset < total:
            chunk = data[offset:offset + MAX_DATA_LEN]
            self._send_frame(build_data_frame(sequence, chunk))
            offset += len(chunk)
            self.progress(min(99, int(offset * 100 / total)),
                          f"Uploading {image_path.name} {offset}/{total} bytes")
            sequence += 1
        self._send_frame(build_tail_frame(sequence))
        self.progress(100, f"Uploaded {image_path.name}")
        frames = 1 + (sequence - 1) + 1
        return VcomImageInfo(
            path=str(image_path), address=address, bytes=total, sha256=actual_sha,
            frames=frames, role=role)
