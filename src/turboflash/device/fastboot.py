"""Native Fastboot client over USB (PyUSB) plus output parsers.

Implements the public Fastboot USB protocol (interface class 0xFF/subclass 0x42/
protocol 0x03) directly, without requiring external ``fastboot.exe``:

- ASCII command packets, OKAY/FAIL/INFO/TEXT/DATA responses
- getvar / getvar:all, oem/flashing commands, erase, reboot
- download:<size> + raw data phase + flash:<partition>
- slot resolution via getvar:has-slot / slot-count

Large images exceeding the device's max-download-size are rejected with a clear
error (multi-piece sparse splitting is not implemented here).
"""
from __future__ import annotations

import os
import re
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, Protocol

from turboflash.core.process import ProcessResult
from turboflash.device.usb_common import is_usb_timeout

FASTBOOT_INTERFACE_CLASS = 0xFF
FASTBOOT_INTERFACE_SUBCLASS = 0x42
FASTBOOT_INTERFACE_PROTOCOL = 0x03

# Response prefixes
FB_OKAY = b"OKAY"
FB_FAIL = b"FAIL"
FB_DATA = b"DATA"
FB_INFO = b"INFO"
FB_TEXT = b"TEXT"
FB_MDATA = b"MDATA"

DEFAULT_TIMEOUT = 20.0
MAX_COMMAND_BYTES = 64
DEFAULT_DOWNLOAD_CHUNK = 64 * 1024


class FastbootError(RuntimeError):
    pass


def parse_fastboot_status(text: str) -> tuple[bool, str]:
    """Interpret fastboot's OKAY/FAILED lines (they may be on stdout or stderr)."""
    okay = False
    failed = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        upper = line.upper()
        if upper.startswith("OKAY"):
            okay = True
        elif upper.startswith("FAILED"):
            failed = line
    if failed:
        return False, failed
    if okay:
        return True, ""
    return False, ""


def parse_fastboot_devices(text: str) -> list[str]:
    serials: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("<") or line.lower().startswith("list of devices"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].lower() in {"fastboot", "fastbootd"}:
            serials.append(parts[0])
    return serials


_GETVAR_RE = re.compile(r"^\s*(?:\(bootloader\)\s*)?([A-Za-z0-9_.\-:]+)\s*:\s*(.*?)\s*$")
_IGNORE_KEYS = {"finished", "execution time", "all", "fetch", "download", "sending", "writing", "okay"}


def parse_fastboot_getvar(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("Finished") or line.startswith("Execution time"):
            continue
        m = _GETVAR_RE.match(line)
        if not m:
            continue
        key = m.group(1).strip()
        value = m.group(2).strip()
        if key.lower() in _IGNORE_KEYS:
            continue
        if value == "" and key.lower() == "all":
            continue
        if key.lower() in {"finished", "total time"}:
            continue
        values[key] = value
    return values


# ---------------------------------------------------------------------------
# USB transport
# ---------------------------------------------------------------------------

class FastbootTransport(Protocol):
    serial: str

    def open(self) -> None: ...
    def read(self, size: int, timeout_ms: int = 1000) -> bytes: ...
    def write(self, data: bytes, timeout_ms: int = 5000) -> None: ...
    def close(self) -> None: ...


def _prepare_pyusb(dll_dirs: list[str] | None = None):
    for d in dll_dirs or []:
        if not d or not os.path.isdir(d):
            continue
        try:
            if os.name == "nt" and hasattr(os, "add_dll_directory"):
                os.add_dll_directory(d)
        except OSError:
            pass
        path = os.environ.get("PATH", "")
        if d.lower() not in path.lower():
            os.environ["PATH"] = d + os.pathsep + path
    try:
        import usb.core  # type: ignore
        import usb.util  # type: ignore
    except Exception as exc:  # pragma: no cover - optional dependency
        raise FastbootError(f"pyusb is not available: {exc}") from exc
    return usb


def _find_interface(dev, usb) -> tuple[Any, Any, int] | None:
    try:
        cfg = dev.get_active_configuration()
    except Exception:
        try:
            dev.set_configuration()
            cfg = dev.get_active_configuration()
        except Exception:
            return None
    for intf in cfg:
        try:
            cls = int(getattr(intf, "bInterfaceClass", 0) or 0)
            sub = int(getattr(intf, "bInterfaceSubClass", 0) or 0)
            prot = int(getattr(intf, "bInterfaceProtocol", 0) or 0)
        except Exception:
            continue
        if (cls, sub, prot) != (FASTBOOT_INTERFACE_CLASS, FASTBOOT_INTERFACE_SUBCLASS,
                                 FASTBOOT_INTERFACE_PROTOCOL):
            continue
        ep_in = None
        ep_out = None
        for ep in intf:
            if (int(ep.bmAttributes) & 0x03) != 2:
                continue
            if int(ep.bEndpointAddress) & 0x80:
                ep_in = ep_in or ep
            else:
                ep_out = ep_out or ep
        if ep_in is not None and ep_out is not None:
            return intf, ep_in, ep_out
    return None


class PyUsbFastbootTransport:
    """PyUSB bulk transport for Fastboot USB interfaces."""

    def __init__(self, dev: Any, usb: Any, intf: Any, ep_in: Any, ep_out: Any,
                 serial: str = "", dll_dirs: list[str] | None = None):
        self._dev = dev
        self._usb = usb
        self._intf = intf
        self._iface_no = int(getattr(intf, "bInterfaceNumber", 0))
        self._ep_in = ep_in
        self._ep_out = ep_out
        self.serial = serial
        self.dll_dirs = dll_dirs or []
        self._claimed = False

    @classmethod
    def discover(cls, dll_dirs: list[str] | None = None, vid: int | None = None,
                 pid: int | None = None, serial: str | None = None) -> list[PyUsbFastbootTransport]:
        usb = _prepare_pyusb(dll_dirs)
        kwargs: dict[str, Any] = {"find_all": True}
        if vid is not None:
            kwargs["idVendor"] = vid
        if pid is not None:
            kwargs["idProduct"] = pid
        try:
            devices = list(usb.core.find(**kwargs))
        except Exception as exc:
            raise FastbootError(f"Could not enumerate USB devices: {exc}") from exc
        out: list[PyUsbFastbootTransport] = []
        for dev in devices:
            match = _find_interface(dev, usb)
            if match is None:
                continue
            intf, ep_in, ep_out = match
            try:
                dev_serial = str(getattr(dev, "serial_number", "") or "")
            except Exception:
                dev_serial = ""
            if serial and dev_serial and dev_serial != serial:
                continue
            out.append(cls(dev, usb, intf, ep_in, ep_out, serial=dev_serial, dll_dirs=dll_dirs))
        return out

    def open(self) -> None:
        if self._claimed:
            return
        try:
            self._dev.set_configuration()
        except Exception:
            pass
        try:
            self._usb.util.claim_interface(self._dev, self._iface_no)
            self._claimed = True
        except Exception as exc:
            raise FastbootError(f"Could not claim Fastboot USB interface {self._iface_no}: {exc}") from exc

    def read(self, size: int, timeout_ms: int = 1000) -> bytes:
        try:
            data = self._ep_in.read(size, timeout=max(1, int(timeout_ms)))
            return bytes(data)
        except Exception as exc:
            if is_usb_timeout(exc):
                return b""
            raise FastbootError(f"Fastboot USB read failed: {exc}") from exc

    def write(self, data: bytes, timeout_ms: int = 5000) -> None:
        if not data:
            return
        try:
            sent = 0
            while sent < len(data):
                n = self._ep_out.write(data[sent:], timeout=max(1, int(timeout_ms)))
                if n is None:
                    n = len(data) - sent
                if n <= 0:
                    raise FastbootError("Fastboot USB write made no progress")
                sent += int(n)
        except FastbootError:
            raise
        except Exception as exc:
            raise FastbootError(f"Fastboot USB write failed: {exc}") from exc

    def close(self) -> None:
        try:
            if self._claimed:
                self._usb.util.release_interface(self._dev, self._iface_no)
        except Exception:
            pass
        try:
            self._usb.util.dispose_resources(self._dev)
        except Exception:
            pass
        self._claimed = False


# ---------------------------------------------------------------------------
# Native Fastboot client
# ---------------------------------------------------------------------------

class FastbootClient:
    """Native Fastboot-over-USB client.

    The optional first argument is kept for backwards compatibility with older
    call sites (an external fastboot path); it is ignored because the client is
    purely native. Use ``transport_factory`` for tests/mocks.
    """

    def __init__(self, fastboot_path: str | None = None, dll_dirs: list[str] | None = None,
                 transport_factory: Callable[[], Iterable[FastbootTransport]] | None = None):
        del fastboot_path
        self.path = "native-usb"
        self.backend = "native-usb"
        self.dll_dirs = [d for d in (dll_dirs or []) if d]
        self.transport_factory = transport_factory
        try:
            import usb  # noqa: F401  # type: ignore
            self._pyusb = True
        except Exception:
            self._pyusb = transport_factory is not None

    @property
    def available(self) -> bool:
        return bool(self.transport_factory is not None or self._pyusb)

    def _discover_transports(self) -> list[FastbootTransport]:
        if self.transport_factory is not None:
            return list(self.transport_factory())
        return list(PyUsbFastbootTransport.discover(dll_dirs=self.dll_dirs))

    @staticmethod
    def _read_response(conn: FastbootConnection, timeout_ms: int) -> bytes:
        deadline = time.monotonic() + timeout_ms / 1000.0
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise FastbootError("Timed out waiting for Fastboot response.")
            packet = conn.transport.read(4096, timeout_ms=min(max(remaining_ms, 50), 1000))
            if packet:
                return packet

    def _open(self, serial: str = "", timeout: float = DEFAULT_TIMEOUT) -> FastbootConnection:
        transports = self._discover_transports()
        if not transports:
            raise FastbootError("No Fastboot USB devices found. Connect the device in Fastboot mode "
                                "with a WinUSB/libusb-compatible driver installed.")
        last_err: Exception | None = None
        for transport in transports:
            t_serial = str(getattr(transport, "serial", "") or "")
            if serial and t_serial and t_serial != serial:
                continue
            try:
                transport.open()
            except Exception as exc:
                last_err = exc
                try:
                    transport.close()
                except Exception:
                    pass
                continue
            conn = FastbootConnection(transport, log=getattr(self, "log", None))
            try:
                if serial and not t_serial:
                    found = conn.getvar("serialno", timeout=min(timeout, 5.0))
                    if found != serial:
                        transport.close()
                        continue
                conn.serial = serial or t_serial or conn.getvar("serialno", timeout=min(timeout, 5.0))
                return conn
            except Exception as exc:
                last_err = exc
                try:
                    transport.close()
                except Exception:
                    pass
        if last_err is not None:
            raise FastbootError(f"Could not open Fastboot device {serial or ''}: {last_err}") from last_err
        raise FastbootError(f"Fastboot device not found: {serial or '(any)'}")

    @staticmethod
    def _result(cmd: list[str], conn_cmd: str, ok: bool, infos: list[str], value: str = "",
                error: str = "", timed_out: bool = False) -> ProcessResult:
        lines = [f"(bootloader) {line}" for line in infos if line]
        if ok:
            if value:
                lines.append(value)
            lines.append("OKAY [native]")
            return ProcessResult(cmd, 0, "\n".join(lines), "")
        msg = error or "unknown error"
        lines.append(f"FAILED (remote: '{msg}')")
        return ProcessResult(cmd, 1, "", "\n".join(lines), timed_out=timed_out)

    def _run(self, serial: str, *args: str, timeout: float = 20.0) -> ProcessResult:
        """Execute one fastboot-style command on a device and return a ProcessResult."""
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, *args]
        try:
            conn = self._open(serial, timeout=timeout)
            text = " ".join(args)
            if args and args[0] in {"flash", "erase"}:
                return self._run_high_level(conn, serial, list(args), timeout=timeout)
            result = conn.execute(text, timeout=timeout)
            return self._result(cmd_list, text, result.ok, result.infos, result.value,
                                result.error, result.timed_out)
        except FastbootError as exc:
            return ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                 timed_out="Timed out" in str(exc))
        finally:
            if conn is not None:
                conn.close()

    def _run_high_level(self, conn: FastbootConnection, serial: str, args: list[str],
                        timeout: float = 20.0) -> ProcessResult:
        cmd_list = ["fastboot-native", "-s", serial, *args]
        op = args[0]
        if op == "erase" and len(args) >= 2:
            partition = args[1]
            slot = args[2] if len(args) >= 3 and args[2] in {"a", "b", "all"} else ""
            parts = self._resolve_slot_partitions(conn, partition, slot)
            return self._erase_partitions(conn, cmd_list, parts, timeout)
        if op == "flash" and len(args) >= 4:
            partition = args[1]
            image = args[2]
            slot = args[3] if len(args) >= 4 and args[3] in {"a", "b", "all"} else ""
            parts = self._resolve_slot_partitions(conn, partition, slot)
            return self._flash_partitions(conn, cmd_list, parts, image, timeout)
        return self._result(cmd_list, " ".join(args), False, [], error=f"Unsupported command: {' '.join(args)}")

    @staticmethod
    def _resolve_slot_partitions(conn: FastbootConnection, partition: str, slot: str) -> list[str]:
        if not slot:
            return [partition]
        try:
            has_slot = conn.getvar(f"has-slot:{partition}", timeout=5.0).strip().lower()
        except Exception:
            has_slot = ""
        if has_slot not in {"yes", "true", "1"}:
            return [partition]
        if slot in {"a", "b"}:
            return [f"{partition}_{slot}"]
        if slot == "all":
            try:
                count_raw = conn.getvar("slot-count", timeout=5.0)
                count = int(count_raw, 0)
            except Exception:
                count = 2
            if count >= 2:
                return [f"{partition}_a", f"{partition}_b"]
            return [f"{partition}_a"]
        return [partition]

    def _erase_partitions(self, conn: FastbootConnection, cmd_list: list[str], partitions: list[str],
                          timeout: float) -> ProcessResult:
        all_infos: list[str] = []
        for part in partitions:
            res = conn.execute(f"erase:{part}", timeout=timeout)
            all_infos.extend(res.infos)
            if not res.ok:
                return self._result(cmd_list, f"erase:{part}", False, all_infos, error=res.error,
                                    timed_out=res.timed_out)
        return self._result(cmd_list, " ".join(f"erase:{p}" for p in partitions), True, all_infos)

    def _flash_partitions(self, conn: FastbootConnection, cmd_list: list[str], partitions: list[str],
                          image: str, timeout: float) -> ProcessResult:
        path = Path(image)
        if not path.is_file():
            return self._result(cmd_list, f"flash:{image}", False, [], error=f"Image not found: {image}")
        try:
            size = path.stat().st_size
        except OSError as exc:
            return self._result(cmd_list, f"flash:{image}", False, [], error=f"Could not stat image: {exc}")
        if size <= 0:
            return self._result(cmd_list, f"flash:{image}", False, [], error=f"Image is empty: {image}")
        max_dl: int | None = None
        try:
            raw_max = conn.getvar("max-download-size", timeout=min(timeout, 5.0))
            if raw_max:
                max_dl = int(raw_max, 0)
        except Exception:
            max_dl = None
        if max_dl is not None and max_dl > 0 and size > max_dl:
            return self._result(
                cmd_list, f"flash:{partitions[0]}", False, [],
                error=(f"image size {size} exceeds max-download-size {max_dl}; "
                       "split/sparse multi-piece flashing is not implemented in the native Fastboot client"))
        try:
            data = path.read_bytes()
        except OSError as exc:
            return self._result(cmd_list, f"flash:{image}", False, [], error=f"Could not read image: {exc}")
        if len(data) != size:
            return self._result(cmd_list, f"flash:{image}", False, [],
                                error=f"Image size changed while reading ({size} -> {len(data)} bytes).")
        all_infos: list[str] = []
        for part in partitions:
            dl = conn.download(data, timeout=timeout)
            all_infos.extend(dl.infos)
            if not dl.ok:
                return self._result(cmd_list, f"download:{len(data):08x}", False, all_infos,
                                    error=dl.error, timed_out=dl.timed_out)
            res = conn.execute(f"flash:{part}", timeout=timeout)
            all_infos.extend(res.infos)
            if not res.ok:
                return self._result(cmd_list, f"flash:{part}", False, all_infos,
                                    error=res.error, timed_out=res.timed_out)
        return self._result(cmd_list, " ".join(f"flash:{p}" for p in partitions), True, all_infos)

    # ------------------------------------------------------------- public API
    def devices(self, timeout: float = 10.0) -> list[str]:
        if not self.available:
            return []
        serials: list[str] = []
        try:
            transports = self._discover_transports()
        except Exception:
            return []
        for transport in transports:
            serial = str(getattr(transport, "serial", "") or "")
            try:
                if not serial:
                    transport.open()
                    conn = FastbootConnection(transport)
                    try:
                        serial = conn.getvar("serialno", timeout=min(timeout, 3.0))
                    finally:
                        transport.close()
                if serial and serial not in serials:
                    serials.append(serial)
            except Exception:
                try:
                    transport.close()
                except Exception:
                    pass
                if serial and serial not in serials:
                    serials.append(serial)
        return serials

    def getvar_all(self, serial: str, timeout: float = 20.0) -> tuple[dict[str, str], str, ProcessResult]:
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, "getvar", "all"]
        try:
            conn = self._open(serial, timeout=timeout)
            result = conn.execute("getvar:all", timeout=timeout)
            lines = [line for line in result.infos if line]
            if result.value:
                lines.extend(result.value.splitlines())
            raw = "\n".join(lines)
            parsed = parse_fastboot_getvar(raw)
            res = self._result(cmd_list, "getvar:all", result.ok, lines, result.value,
                               result.error, result.timed_out)
            return parsed, raw, res
        except FastbootError as exc:
            res = ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                timed_out="Timed out" in str(exc))
            return {}, res.output, res
        finally:
            if conn is not None:
                conn.close()

    def getvar(self, serial: str, key: str, timeout: float = 15.0) -> tuple[str, ProcessResult]:
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, "getvar", key]
        try:
            conn = self._open(serial, timeout=timeout)
            result = conn.execute(f"getvar:{key}", timeout=timeout)
            value = result.value
            if not value:
                parsed = parse_fastboot_getvar("\n".join(result.infos))
                value = parsed.get(key, "")
            res = self._result(cmd_list, f"getvar:{key}", result.ok, result.infos, value,
                               result.error, result.timed_out)
            return value, res
        except FastbootError as exc:
            res = ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                timed_out="Timed out" in str(exc))
            return "", res
        finally:
            if conn is not None:
                conn.close()

    def oem(self, serial: str, *args: str, timeout: float = 60.0) -> ProcessResult:
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, "oem", *args]
        try:
            conn = self._open(serial, timeout=timeout)
            result = conn.execute("oem " + " ".join(args), timeout=timeout)
            return self._result(cmd_list, " ".join(args), result.ok, result.infos, result.value,
                                result.error, result.timed_out)
        except FastbootError as exc:
            return ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                 timed_out="Timed out" in str(exc))
        finally:
            if conn is not None:
                conn.close()

    def flashing(self, serial: str, *args: str, timeout: float = 60.0) -> ProcessResult:
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, "flashing", *args]
        try:
            conn = self._open(serial, timeout=timeout)
            result = conn.execute("flashing " + " ".join(args), timeout=timeout)
            return self._result(cmd_list, " ".join(args), result.ok, result.infos, result.value,
                                result.error, result.timed_out)
        except FastbootError as exc:
            return ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                 timed_out="Timed out" in str(exc))
        finally:
            if conn is not None:
                conn.close()

    def erase(self, serial: str, partition: str, slot: str = "", timeout: float = 90.0) -> ProcessResult:
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, "erase", partition] + ([slot] if slot else [])
        try:
            conn = self._open(serial, timeout=timeout)
            parts = self._resolve_slot_partitions(conn, partition, slot)
            return self._erase_partitions(conn, cmd_list, parts, timeout)
        except FastbootError as exc:
            return ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                 timed_out="Timed out" in str(exc))
        finally:
            if conn is not None:
                conn.close()

    def flash(self, serial: str, partition: str, image: str, slot: str = "",
              timeout: float = 900.0) -> ProcessResult:
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, "flash", partition, str(image)]
        try:
            conn = self._open(serial, timeout=timeout)
            parts = self._resolve_slot_partitions(conn, partition, slot)
            return self._flash_partitions(conn, cmd_list, parts, str(image), timeout)
        except FastbootError as exc:
            return ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                 timed_out="Timed out" in str(exc))
        finally:
            if conn is not None:
                conn.close()

    def reboot(self, serial: str, target: str = "") -> ProcessResult:
        mapping = {
            "": "reboot",
            "system": "reboot",
            "bootloader": "reboot-bootloader",
            "fastboot": "reboot-fastboot",
            "recovery": "reboot-recovery",
        }
        command = mapping.get((target or "").strip().lower(), f"reboot {(target or '').strip()}".strip())
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, command]
        try:
            conn = self._open(serial, timeout=15.0)
            result = conn.execute(command, timeout=15.0)
            return self._result(cmd_list, command, result.ok, result.infos, result.value,
                                result.error, result.timed_out)
        except FastbootError as exc:
            return ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                 timed_out="Timed out" in str(exc))
        finally:
            if conn is not None:
                conn.close()

    @staticmethod
    def run_ok(res: ProcessResult) -> tuple[bool, str]:
        """Combined returncode + OKAY/FAILED interpretation."""
        status_ok, failed = parse_fastboot_status(res.output)
        err_text = res.stderr.strip() if isinstance(res.stderr, str) else ""
        if res.error:
            return False, res.error
        if res.timed_out:
            return False, "fastboot command timed out"
        if res.cancelled:
            return False, "fastboot command cancelled"
        combined_fail = failed or (next((ln for ln in err_text.splitlines() if ln.strip().upper().startswith("FAILED")), ""))
        if combined_fail:
            return False, combined_fail
        if not res.ok:
            msg = (res.output or err_text).strip().splitlines()
            return False, (msg[-1] if msg else f"exit code {res.returncode}")
        if status_ok or res.ok:
            return True, ""
        return False, res.output.strip()

    def wait_for_device(self, serial: str = "", timeout: float = 30.0, poll: float = 0.5) -> str:
        """Wait until a Fastboot device (optionally matching serial) appears; return its serial."""
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            serials = self.devices(timeout=5.0)
            if serial:
                if serial in serials:
                    return serial
            elif serials:
                return serials[0]
            if time.monotonic() >= deadline:
                return ""
            time.sleep(max(0.05, poll))

    def oem_edl(self, serial: str) -> ProcessResult:
        return self.oem(serial, "edl", timeout=15)

    def _raw_command(self, serial: str, command: str, timeout: float = 15.0) -> ProcessResult:
        conn: FastbootConnection | None = None
        cmd_list = ["fastboot-native", "-s", serial, command]
        try:
            conn = self._open(serial, timeout=timeout)
            result = conn.execute(command, timeout=timeout)
            return self._result(cmd_list, command, result.ok, result.infos, result.value,
                                result.error, result.timed_out)
        except FastbootError as exc:
            return ProcessResult(cmd_list, 1, "", f"FAILED (remote: '{exc}')", error=str(exc),
                                 timed_out="Timed out" in str(exc))
        finally:
            if conn is not None:
                conn.close()

    def try_edl(self, serial: str) -> tuple[ProcessResult, list[dict[str, object]]]:
        """Try Fastboot->EDL candidate commands in recovered QcFire order."""
        attempts: list[dict[str, object]] = []
        result: ProcessResult | None = None
        commands = (("oem", "oem edl"), ("oem", "oem reboot-edl"), ("raw", "reboot-edl"))
        for kind, command in commands:
            if kind == "oem":
                result = self.oem(serial, *command.split()[1:], timeout=15)
            else:
                result = self._raw_command(serial, command, timeout=15)
            attempts.append({
                "command": f"fastboot {command}",
                "returncode": result.returncode,
                "timed_out": result.timed_out,
                "output": result.output[:500],
                "ok": result.ok,
            })
            if result.ok:
                return result, attempts
        assert result is not None
        return result, attempts


# ---------------------------------------------------------------------------
# Connection/protocol framing
# ---------------------------------------------------------------------------

class FastbootResult:
    def __init__(self, ok: bool, cmd: str, infos: list[str], value: str = "",
                 error: str = "", timed_out: bool = False):
        self.ok = ok
        self.cmd = cmd
        self.infos = infos
        self.value = value
        self.error = error
        self.timed_out = timed_out


class FastbootConnection:
    """One Fastboot protocol connection over a transport."""

    def __init__(self, transport: FastbootTransport, log: Callable[[str], None] | None = None):
        self.transport = transport
        self.log = log or (lambda _m: None)
        self.serial = str(getattr(transport, "serial", "") or "")

    def close(self) -> None:
        try:
            self.transport.close()
        except Exception:
            pass

    def _read_packet(self, timeout_ms: int) -> bytes:
        deadline = time.monotonic() + timeout_ms / 1000.0
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise FastbootError("Timed out waiting for Fastboot response.")
            packet = self.transport.read(4096, timeout_ms=min(max(remaining_ms, 50), 1000))
            if packet:
                return bytes(packet)

    def _send(self, cmd: str, timeout: float = DEFAULT_TIMEOUT) -> None:
        try:
            raw = cmd.encode("ascii")
        except UnicodeEncodeError as exc:
            raise FastbootError(f"Fastboot command must be ASCII: {cmd!r}") from exc
        if not raw:
            raise FastbootError("Fastboot command is empty.")
        if len(raw) > MAX_COMMAND_BYTES:
            raise FastbootError(
                f"Fastboot command too long ({len(raw)} > {MAX_COMMAND_BYTES} bytes): {cmd!r}")
        self.transport.write(raw, timeout_ms=max(1000, int(timeout * 1000)))

    @staticmethod
    def _decode_text(payload: bytes) -> str:
        return payload.rstrip(b"\x00").decode("utf-8", errors="replace").strip()

    def execute(self, cmd: str, timeout: float = DEFAULT_TIMEOUT) -> FastbootResult:
        self._send(cmd, timeout=timeout)
        infos: list[str] = []
        deadline = time.monotonic() + timeout
        while True:
            remaining_ms = max(50, int((deadline - time.monotonic()) * 1000))
            try:
                packet = self._read_packet(remaining_ms)
            except FastbootError as exc:
                return FastbootResult(False, cmd, infos, error=str(exc),
                                      timed_out="Timed out" in str(exc))
            prefix = packet[:4]
            payload = packet[4:]
            if prefix in (FB_INFO, FB_TEXT):
                line = self._decode_text(payload)
                if line:
                    infos.append(line)
                    self.log(f"fastboot: {line}")
                if time.monotonic() >= deadline:
                    return FastbootResult(False, cmd, infos, error="Timed out after INFO response.", timed_out=True)
                continue
            if prefix == FB_OKAY:
                return FastbootResult(True, cmd, infos, value=self._decode_text(payload))
            if prefix == FB_FAIL:
                return FastbootResult(False, cmd, infos, error=self._decode_text(payload) or "FAIL")
            if prefix == FB_DATA:
                # A data phase with no host data means the caller should use download().
                return FastbootResult(False, cmd, infos,
                                      error=f"Unexpected DATA response for command {cmd!r}")
            return FastbootResult(False, cmd, infos, error=f"Unexpected Fastboot response: {packet[:64]!r}")

    def getvar(self, key: str, timeout: float = 10.0) -> str:
        res = self.execute(f"getvar:{key}", timeout=timeout)
        if not res.ok:
            raise FastbootError(res.error or f"getvar:{key} failed")
        if res.value:
            return res.value
        parsed = parse_fastboot_getvar("\n".join(res.infos))
        return parsed.get(key, "")

    def download(self, data: bytes, timeout: float = 120.0) -> FastbootResult:
        cmd = f"download:{len(data):08x}"
        self._send(cmd, timeout=timeout)
        infos: list[str] = []
        deadline = time.monotonic() + timeout
        expected: int | None = None
        while expected is None:
            remaining_ms = max(50, int((deadline - time.monotonic()) * 1000))
            try:
                packet = self._read_packet(remaining_ms)
            except FastbootError as exc:
                return FastbootResult(False, cmd, infos, error=str(exc),
                                      timed_out="Timed out" in str(exc))
            prefix = packet[:4]
            payload = packet[4:]
            if prefix in (FB_INFO, FB_TEXT):
                line = self._decode_text(payload)
                if line:
                    infos.append(line)
                continue
            if prefix == FB_FAIL:
                return FastbootResult(False, cmd, infos, error=self._decode_text(payload) or "FAIL")
            if prefix in (FB_DATA, FB_MDATA):
                text = self._decode_text(payload)
                try:
                    expected = int(text, 16)
                except ValueError:
                    return FastbootResult(False, cmd, infos, error=f"Invalid DATA size: {text!r}")
                continue
            if prefix == FB_OKAY:
                return FastbootResult(True, cmd, infos, value=self._decode_text(payload))
            return FastbootResult(False, cmd, infos, error=f"Unexpected Fastboot response: {packet[:64]!r}")
        if expected < len(data):
            return FastbootResult(False, cmd, infos,
                                  error=f"Device download buffer too small ({expected} < {len(data)})")
        try:
            chunk = DEFAULT_DOWNLOAD_CHUNK
            pos = 0
            while pos < len(data):
                part = data[pos:pos + chunk]
                self.transport.write(part, timeout_ms=max(5000, int(timeout * 1000)))
                pos += len(part)
        except FastbootError as exc:
            return FastbootResult(False, cmd, infos, error=str(exc))
        # Device acknowledges the data phase with OKAY/FAIL/INFO. Give the
        # final acknowledgement its own timeout budget (writing a large image
        # can take nearly the whole download timeout).
        deadline = time.monotonic() + timeout
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                return FastbootResult(False, cmd, infos, error="Timed out after download data.", timed_out=True)
            try:
                packet = self._read_packet(min(remaining_ms, 120000))
            except FastbootError as exc:
                return FastbootResult(False, cmd, infos, error=str(exc),
                                      timed_out="Timed out" in str(exc))
            prefix = packet[:4]
            payload = packet[4:]
            if prefix in (FB_INFO, FB_TEXT):
                line = self._decode_text(payload)
                if line:
                    infos.append(line)
                continue
            if prefix == FB_OKAY:
                return FastbootResult(True, cmd, infos, value=self._decode_text(payload))
            if prefix == FB_FAIL:
                return FastbootResult(False, cmd, infos, error=self._decode_text(payload) or "FAIL")
            return FastbootResult(False, cmd, infos, error=f"Unexpected Fastboot response: {packet[:64]!r}")
