"""Raw USB image writer with SHA-256 verification.

Safety model:
- only physical disks whose interface/bus is USB are accepted;
- system/boot/disk-0 targets are always refused;
- ISO must validate as a hybrid image (MBR signature + ISO9660 CD001);
- confirmation token must be `ERASE:<disk_number>` or the target disk serial;
- volumes on the target disk are locked and dismounted before writing;
- written bytes are read back and compared by SHA-256.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from turboflash.core.process import run_process, which

CHUNK_SIZE = 1024 * 1024
SECTOR_SIZE = 512
ProgressFn = Callable[[int, str], None]

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class UsbDisk:
    number: int
    model: str
    serial: str
    size_bytes: int
    bus_type: str = "USB"
    is_system: bool = False
    is_boot: bool = False
    volumes: list[str] = field(default_factory=list)
    pnp_device_id: str = ""
    interface_type: str = "USB"

    @property
    def expected_confirm_token(self) -> str:
        return f"ERASE:{self.number}"

    def display_name(self) -> str:
        return f"Disk {self.number}: {self.model} ({self.size_bytes / (1024 ** 3):.2f} GiB) serial={self.serial or 'n/a'}"


@dataclass
class IsoInfo:
    path: str
    size: int
    sha256: str
    expected_sha256: str
    expected_size: int | None
    sha256_ok: bool
    size_ok: bool
    is_hybrid: bool
    mbr_signature: str
    iso9660: bool
    issues: list[str] = field(default_factory=list)

    @property
    def writable_raw(self) -> bool:
        return self.is_hybrid and self.size_ok and self.size > 0


class UsbWriteError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Hashing / ISO validation
# ---------------------------------------------------------------------------

def sha256_file(path: str | os.PathLike, limit: int | None = None,
                progress: Callable[[int], None] | None = None) -> str:
    h = hashlib.sha256()
    done = 0
    with open(path, "rb") as fh:
        while True:
            if limit is not None and done >= limit:
                break
            want = CHUNK_SIZE if limit is None else min(CHUNK_SIZE, limit - done)
            chunk = fh.read(want)
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            if progress:
                progress(done)
    return h.hexdigest()


def validate_iso(path: str | os.PathLike, expected_sha256: str = "",
                 expected_size: int | None = None) -> IsoInfo:
    p = Path(path)
    issues: list[str] = []
    if not p.is_file():
        return IsoInfo(str(p), 0, "", expected_sha256.lower(), expected_size, False,
                       False, False, "", False, [f"ISO not found: {p}"])
    size = p.stat().st_size
    sha = sha256_file(p)
    expect_sha = (expected_sha256 or "").strip().lower()
    sha_ok = (not expect_sha) or (sha == expect_sha)
    if not sha_ok:
        issues.append("SHA-256 does not match the pinned value")
    size_ok = expected_size is None or int(size) == int(expected_size)
    if not size_ok:
        issues.append(f"Size mismatch: expected {expected_size}, got {size}")

    head = p.read_bytes()[: 0x8006 + 8]
    mbr_sig = head[510:512].hex() if len(head) >= 512 else ""
    mbr_ok = mbr_sig == "55aa"
    has_partition = False
    if len(head) >= 512:
        for i in range(4):
            entry = head[446 + i * 16: 446 + (i + 1) * 16]
            if len(entry) < 16:
                continue
            ptype = entry[4]
            lba_start = int.from_bytes(entry[8:12], "little")
            sectors = int.from_bytes(entry[12:16], "little")
            if ptype != 0 and sectors > 0 and lba_start > 0:
                has_partition = True
                break
    cd001 = len(head) >= 0x8006 and head[0x8001:0x8006] == b"CD001"
    is_hybrid = mbr_ok and has_partition and cd001
    if not mbr_ok:
        issues.append("Missing MBR boot signature 0x55AA")
    if not has_partition:
        issues.append("No valid MBR partition entry (not a hybrid image)")
    if not cd001:
        issues.append("ISO9660 CD001 signature not found at 0x8001")
    return IsoInfo(str(p), size, sha, expect_sha, expected_size, sha_ok, size_ok,
                   is_hybrid, mbr_sig, cd001, issues)


# ---------------------------------------------------------------------------
# USB disk enumeration (Windows)
# ---------------------------------------------------------------------------

POWERSHELL = which("powershell.exe") or which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"

_DISK_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$out = @()
$disks = Get-CimInstance Win32_DiskDrive | Where-Object { $_.InterfaceType -eq 'USB' -or $_.PNPDeviceID -match '^USB\\' }
foreach ($d in $disks) {
  $num = [int]$d.Index
  $gd = Get-Disk -Number $num -ErrorAction SilentlyContinue
  $vols = @()
  $parts = Get-Partition -DiskNumber $num -ErrorAction SilentlyContinue
  foreach ($p in $parts) {
    if ($p.DriveLetter) { $vols += ([string]$p.DriveLetter + ':') }
  }
  $out += [pscustomobject]@{
    number = $num
    model = [string]$d.Model
    serial = [string]$d.SerialNumber
    size_bytes = [int64]$d.Size
    bus_type = if ($gd) { [string]$gd.BusType } else { 'USB' }
    is_system = if ($gd) { [bool]$gd.IsSystem } else { $false }
    is_boot = if ($gd) { [bool]$gd.IsBoot } else { $false }
    volumes = $vols
    pnp_device_id = [string]$d.PNPDeviceID
    interface_type = [string]$d.InterfaceType
  }
}
ConvertTo-Json -InputObject @($out) -Compress -Depth 4
"""


def parse_usb_disks_json(text: str) -> list[UsbDisk]:
    text = (text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        data = [data]
    disks: list[UsbDisk] = []
    for row in data or []:
        if not isinstance(row, dict):
            continue
        try:
            disks.append(UsbDisk(
                number=int(row.get("number", -1)),
                model=str(row.get("model") or "").strip(),
                serial=str(row.get("serial") or "").strip(),
                size_bytes=int(row.get("size_bytes") or 0),
                bus_type=str(row.get("bus_type") or ""),
                is_system=bool(row.get("is_system")),
                is_boot=bool(row.get("is_boot")),
                volumes=[str(v) for v in (row.get("volumes") or []) if v],
                pnp_device_id=str(row.get("pnp_device_id") or ""),
                interface_type=str(row.get("interface_type") or ""),
            ))
        except (TypeError, ValueError):
            continue
    return disks


def enumerate_usb_disks() -> list[UsbDisk]:
    args = [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + _DISK_SCRIPT]
    res = run_process(args, timeout=30)
    if res.error or res.timed_out:
        return []
    return parse_usb_disks_json(res.stdout)


def validate_target_disk(disk: UsbDisk) -> list[str]:
    issues: list[str] = []
    is_usb = ("USB" in (disk.interface_type or "").upper()) or ("USB" in (disk.bus_type or "").upper()) or (
        (disk.pnp_device_id or "").upper().startswith("USB\\"))
    if not is_usb:
        issues.append("Target is not a USB disk")
    if disk.bus_type and disk.bus_type.upper() != "USB":
        issues.append(f"Disk bus type is {disk.bus_type}, not USB")
    if disk.number <= 0:
        issues.append("Disk 0 (or invalid disk number) is refused")
    if disk.is_system:
        issues.append("Target is marked as the system disk")
    if disk.is_boot:
        issues.append("Target is marked as the boot disk")
    return issues


# ---------------------------------------------------------------------------
# Raw device implementations
# ---------------------------------------------------------------------------

class FileRawDevice:
    """Test/development backend that writes to a regular file."""

    def __init__(self, path: str | os.PathLike, volumes: list[str] | None = None):
        self.path = str(path)
        self.volumes = list(volumes or [])
        self.locked_volumes: list[str] = []
        self.dismounted_volumes: list[str] = []
        self._fh: BinaryIO | None = None
        self._read_fh: BinaryIO | None = None
        self.prepared = False

    def prepare(self) -> None:
        self.prepared = True
        self.locked_volumes = list(self.volumes)
        self.dismounted_volumes = list(self.volumes)
        self._fh = open(self.path, "w+b")

    def write(self, data: bytes) -> None:
        if self._fh is None:
            raise UsbWriteError("Device is not prepared")
        self._fh.write(data)

    def flush(self) -> None:
        if self._fh is None:
            raise UsbWriteError("Device is not prepared")
        self._fh.flush()
        os.fsync(self._fh.fileno())

    def reopen_readonly(self) -> None:
        if self._fh is not None:
            self._fh.flush()
            self._fh.close()
            self._fh = None
        self._read_fh = open(self.path, "rb")

    def read_prefix_hash(self, length: int, progress: Callable[[int, int], None] | None = None) -> tuple[str, int]:
        if self._read_fh is None:
            raise UsbWriteError("Device is not open for read-back")
        h = hashlib.sha256()
        done = 0
        while done < length:
            chunk = self._read_fh.read(min(CHUNK_SIZE, length - done))
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            if progress:
                progress(done, length)
        return h.hexdigest(), done

    def close(self) -> None:
        for fh in (self._fh, self._read_fh):
            if fh is not None:
                try:
                    fh.close()
                except OSError:
                    pass
        self._fh = None
        self._read_fh = None
        self.locked_volumes = []
        self.dismounted_volumes = []


if os.name == "nt":
    from ctypes import wintypes

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _CreateFileW = _k32.CreateFileW
    _CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                             wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _CreateFileW.restype = ctypes.c_void_p
    _WriteFile = _k32.WriteFile
    _WriteFile.argtypes = [ctypes.c_void_p, wintypes.LPCVOID, wintypes.DWORD,
                           ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    _WriteFile.restype = wintypes.BOOL
    _ReadFile = _k32.ReadFile
    _ReadFile.argtypes = [ctypes.c_void_p, wintypes.LPVOID, wintypes.DWORD,
                          ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    _ReadFile.restype = wintypes.BOOL
    _DeviceIoControl = _k32.DeviceIoControl
    _DeviceIoControl.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                                 wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID]
    _DeviceIoControl.restype = wintypes.BOOL
    _FlushFileBuffers = _k32.FlushFileBuffers
    _FlushFileBuffers.argtypes = [ctypes.c_void_p]
    _FlushFileBuffers.restype = wintypes.BOOL
    _CloseHandle = _k32.CloseHandle
    _CloseHandle.argtypes = [ctypes.c_void_p]
    _CloseHandle.restype = wintypes.BOOL
    _SetFilePointerEx = _k32.SetFilePointerEx
    _SetFilePointerEx.argtypes = [ctypes.c_void_p, ctypes.c_longlong, ctypes.POINTER(ctypes.c_longlong), wintypes.DWORD]
    _SetFilePointerEx.restype = wintypes.BOOL
    _INVALID_HANDLE = ctypes.c_void_p(-1).value
else:  # pragma: no cover
    _INVALID_HANDLE = None

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 3
FSCTL_LOCK_VOLUME = 0x00090018
FSCTL_DISMOUNT_VOLUME = 0x00090020
FSCTL_ALLOW_EXTENDED_DASD_IO = 0x00090083
INVALID_SET_FILE_POINTER = 0xFFFFFFFF


def _win_error(prefix: str) -> UsbWriteError:
    err = ctypes.get_last_error()
    return UsbWriteError(f"{prefix}: {ctypes.WinError(err)} (WinError {err})")


class WindowsPhysicalDrive:
    """Raw physical disk backend using Win32 file/volume APIs."""

    def __init__(self, number: int, volumes: list[str] | None = None):
        if os.name != "nt":
            raise UsbWriteError("WindowsPhysicalDrive is only available on Windows.")
        self.number = int(number)
        self.path = rf"\\.\PhysicalDrive{self.number}"
        self.volumes = list(volumes or [])
        self._handle: int | None = None
        self._volume_handles: list[tuple[str, int]] = []
        self._prepared = False

    def _open(self, path: str, access: int) -> int:
        handle = _CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, None,
                              OPEN_EXISTING, 0, None)
        if handle is None or handle == _INVALID_HANDLE:
            raise _win_error(f"CreateFileW failed for {path}")
        return int(handle)

    def _close_handle(self, handle: int | None) -> None:
        if handle is not None and handle != _INVALID_HANDLE:
            try:
                _CloseHandle(handle)
            except Exception:
                pass

    def prepare(self) -> None:
        if self._prepared:
            return
        # Lock and dismount every mounted volume on the target disk first.
        for letter in self.volumes:
            vpath = rf"\\.\{letter}"
            vh = self._open(vpath, GENERIC_READ | GENERIC_WRITE)
            locked = False
            last_err = 0
            for _ in range(12):
                returned = wintypes.DWORD(0)
                ok = _DeviceIoControl(vh, FSCTL_LOCK_VOLUME, None, 0, None, 0, ctypes.byref(returned), None)
                if ok:
                    locked = True
                    break
                last_err = ctypes.get_last_error()
                time.sleep(0.5)
            if not locked:
                self._close_handle(vh)
                self._close_volume_handles()
                err = ctypes.WinError(last_err)
                hint = " (run TurboFlash as Administrator)" if last_err == 5 else ""
                raise UsbWriteError(f"Could not lock volume {letter}: {err}{hint}")
            returned = wintypes.DWORD(0)
            if not _DeviceIoControl(vh, FSCTL_DISMOUNT_VOLUME, None, 0, None, 0, ctypes.byref(returned), None):
                err_code = ctypes.get_last_error()
                self._close_handle(vh)
                self._close_volume_handles()
                raise UsbWriteError(f"Could not dismount volume {letter}: {ctypes.WinError(err_code)}")
            self._volume_handles.append((letter, vh))
        try:
            self._handle = self._open(self.path, GENERIC_READ | GENERIC_WRITE)
        except Exception:
            self._close_volume_handles()
            raise
        returned = wintypes.DWORD(0)
        _DeviceIoControl(self._handle, FSCTL_ALLOW_EXTENDED_DASD_IO, None, 0, None, 0,
                         ctypes.byref(returned), None)
        self._prepared = True

    def _close_volume_handles(self) -> None:
        for _, vh in reversed(self._volume_handles):
            self._close_handle(vh)
        self._volume_handles = []

    def write(self, data: bytes) -> None:
        if self._handle is None:
            raise UsbWriteError("Physical drive is not open")
        buf = (ctypes.c_char * len(data)).from_buffer_copy(data)
        written = wintypes.DWORD(0)
        ok = _WriteFile(self._handle, ctypes.cast(buf, ctypes.c_void_p), len(data), ctypes.byref(written), None)
        if not ok:
            raise _win_error("WriteFile failed")
        if written.value != len(data):
            raise UsbWriteError(f"Short write: {written.value} of {len(data)} bytes")

    def flush(self) -> None:
        if self._handle is None:
            raise UsbWriteError("Physical drive is not open")
        if not _FlushFileBuffers(self._handle):
            raise _win_error("FlushFileBuffers failed")

    def reopen_readonly(self) -> None:
        if self._handle is not None:
            self._close_handle(self._handle)
            self._handle = None
        self._handle = self._open(self.path, GENERIC_READ)
        pos = ctypes.c_longlong(0)
        if not _SetFilePointerEx(self._handle, 0, ctypes.byref(pos), 0):
            raise _win_error("SetFilePointerEx failed")

    def read_prefix_hash(self, length: int, progress: Callable[[int, int], None] | None = None) -> tuple[str, int]:
        if self._handle is None:
            raise UsbWriteError("Physical drive is not open")
        h = hashlib.sha256()
        done = 0
        while done < length:
            want = min(CHUNK_SIZE, length - done)
            buf = (ctypes.c_char * want)()
            got = wintypes.DWORD(0)
            ok = _ReadFile(self._handle, ctypes.cast(buf, ctypes.c_void_p), want, ctypes.byref(got), None)
            if not ok:
                raise _win_error("ReadFile failed during read-back")
            if got.value == 0:
                raise UsbWriteError(f"Unexpected end of device during read-back at byte {done}")
            h.update(buf.raw[: got.value])
            done += got.value
            if progress:
                progress(done, length)
        return h.hexdigest(), done

    def close(self) -> None:
        self._close_handle(self._handle)
        self._handle = None
        self._close_volume_handles()
        self._prepared = False


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------

def _write_and_verify(device: Any, iso_path: str, size: int, source_sha256: str,
                      verify: bool, progress: ProgressFn) -> tuple[bool, str, str, int]:
    """Write ISO bytes to device; optionally read back and verify. Returns (ok, msg, readback_sha, written)."""
    device.prepare()
    written = 0
    try:
        progress(2, "Target locked; writing image")
        with open(iso_path, "rb") as fh:
            while True:
                chunk = fh.read(CHUNK_SIZE)
                if not chunk:
                    break
                to_write = chunk
                if len(chunk) % SECTOR_SIZE != 0:
                    to_write = chunk + b"\x00" * (SECTOR_SIZE - (len(chunk) % SECTOR_SIZE))
                device.write(to_write)
                written += len(chunk)
                pct = 2 + int((written / max(size, 1)) * 65)
                progress(min(pct, 67), f"Writing {written / (1024 * 1024):.1f} / {size / (1024 * 1024):.1f} MiB")
        device.flush()
        if verify:
            progress(68, "Write flushed; starting read-back verification")
            device.reopen_readonly()

            def on_read(done: int, total: int) -> None:
                pct = 68 + int((done / max(total, 1)) * 30)
                progress(min(pct, 98), f"Verifying {done / (1024 * 1024):.1f} / {total / (1024 * 1024):.1f} MiB")

            readback_sha, read_len = device.read_prefix_hash(size, on_read)
            if read_len != size:
                return False, f"Read-back length mismatch: {read_len} != {size}", readback_sha, written
            if readback_sha.lower() != source_sha256.lower():
                return False, "Read-back SHA-256 does not match source ISO", readback_sha, written
            return True, "Write and read-back verification succeeded", readback_sha, written
        return True, "Write completed (read-back verification skipped)", "", written
    finally:
        device.close()


def write_iso(
    iso_path: str | os.PathLike,
    disk: UsbDisk,
    confirm_token: str = "",
    progress: ProgressFn | None = None,
    verify: bool = True,
    dry_run: bool = False,
    allow_unverified: bool = False,
    expected_sha256: str = "",
    expected_size: int | None = None,
    device_factory: Callable[[UsbDisk], Any] | None = None,
) -> dict[str, Any]:
    """Validate and (unless dry_run) raw-write an ISO to a USB disk.

    Returns a dictionary suitable for OperationResult.data.
    """
    def emit(pct: int, msg: str) -> None:
        if progress:
            progress(pct, msg)

    emit(0, "Validating ISO")
    info = validate_iso(iso_path, expected_sha256=expected_sha256, expected_size=expected_size)
    errors: list[str] = []
    if not Path(info.path).is_file():
        errors.extend(info.issues or ["ISO not found"])
        return {"ok": False, "message": "; ".join(errors), "iso": info.__dict__, "errors": errors}
    if not info.size_ok:
        errors.append("ISO size does not match pinned value")
    if not info.sha256_ok and not allow_unverified:
        errors.append("ISO SHA-256 does not match pinned value (use allow_unverified to override explicitly)")
    if not info.is_hybrid:
        errors.extend([i for i in info.issues if "signature" in i or "partition" in i or "CD001" in i] or ["ISO is not a raw/hybrid image"])
    disk_issues = validate_target_disk(disk)
    errors.extend(disk_issues)
    if disk.size_bytes and disk.size_bytes < info.size:
        errors.append(f"Target disk too small: {disk.size_bytes} < {info.size}")

    expected_tokens = {disk.expected_confirm_token}
    if disk.serial:
        expected_tokens.add(disk.serial)
        if len(disk.serial) >= 6:
            expected_tokens.add(disk.serial[-6:])
    if not dry_run and confirm_token not in expected_tokens:
        errors.append(f"Confirmation token mismatch (type {disk.expected_confirm_token} or the disk serial)")

    if errors:
        emit(100, "Validation failed")
        return {
            "ok": False,
            "message": "; ".join(errors),
            "iso": info.__dict__,
            "disk": disk.__dict__,
            "errors": errors,
            "dry_run": dry_run,
        }

    plan = {
        "iso": info.__dict__,
        "disk": disk.__dict__,
        "bytes_to_write": info.size,
        "padded_bytes": ((info.size + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE,
        "verify": bool(verify),
        "dry_run": bool(dry_run),
    }
    if dry_run:
        combined = list(info.issues)
        combined.append("Dry run only: no bytes were written")
        emit(100, "Dry run complete")
        return {"ok": True, "message": "Dry run passed; target would be overwritten", "data": plan,
                "warnings": combined, "errors": []}

    factory = device_factory or (lambda d: WindowsPhysicalDrive(d.number, d.volumes))
    device = factory(disk)
    try:
        ok, message, readback_sha, written = _write_and_verify(
            device, info.path, info.size, info.sha256, bool(verify), emit)
    except UsbWriteError as exc:
        emit(100, "Write failed")
        return {"ok": False, "message": str(exc), "data": plan, "errors": [str(exc)]}
    except OSError as exc:
        emit(100, "Write failed")
        return {"ok": False, "message": f"I/O error: {exc}", "data": plan, "errors": [str(exc)]}

    plan.update({
        "bytes_written": written,
        "readback_sha256": readback_sha,
        "source_sha256": info.sha256,
        "verified": bool(ok and verify),
    })
    if ok:
        emit(100, "Done")
    return {"ok": ok, "message": message, "data": plan, "errors": [] if ok else [message]}
