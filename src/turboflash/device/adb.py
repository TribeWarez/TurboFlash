"""Native ADB-over-USB client (with RSA authentication) and ADB output parsers.

Implements the public ADB wire protocol directly over USB bulk endpoints
(interface class 0xFF / subclass 0x42 / protocol 0x01):

- 24-byte little-endian message header + payload framing
- A_CNXN handshake and A_AUTH token/signature/RSAPUBLICKEY authentication
- A_OPEN / A_OKAY / A_WRTE / A_CLSE service streams
- shell service for getprop/commands and reboot:<target> service
- Android-compatible RSA key at ~/.android/adbkey (created if missing)

No external adb.exe/adb server is required. A WinUSB/libusb-compatible driver
must be bound to the device's ADB USB interface.
"""
from __future__ import annotations

import base64
import os
import struct
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from turboflash.core.process import ProcessResult
from turboflash.device.usb_common import is_usb_timeout

ADB_INTERFACE_CLASS = 0xFF
ADB_INTERFACE_SUBCLASS = 0x42
ADB_INTERFACE_PROTOCOL = 0x01

A_SYNC = 0x434E5953
A_CNXN = 0x4E584E43
A_OPEN = 0x4E45504F
A_OKAY = 0x59414B4F
A_CLSE = 0x45534C43
A_WRTE = 0x45545257
A_AUTH = 0x48545541
A_STLS = 0x534C5453

ADB_AUTH_TOKEN = 1
ADB_AUTH_SIGNATURE = 2
ADB_AUTH_RSAPUBLICKEY = 3

A_VERSION = 0x01000001
MAX_PAYLOAD = 256 * 1024
TOKEN_SIZE = 20
HOST_BANNER = b"host::features=cmd,stat_v2,ls_v2\x00"

# ASN.1 DigestInfo prefix for SHA-1 (adbd treats the 20-byte AUTH token as a digest).
SHA1_DIGESTINFO = bytes([
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E,
    0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
])


class AdbError(RuntimeError):
    pass


class AdbTimeout(AdbError):
    pass


class AdbFramingError(AdbError):
    pass


class AdbUnauthorized(AdbError):
    pass


@dataclass
class AdbDevice:
    serial: str
    state: str
    attributes: dict[str, str] = field(default_factory=dict)

    @property
    def model(self) -> str:
        return self.attributes.get("model", "")

    @property
    def product(self) -> str:
        return self.attributes.get("product", "")

    @property
    def transport_id(self) -> str:
        return self.attributes.get("transport_id", "")


def parse_adb_devices(text: str) -> list[AdbDevice]:
    devices: list[AdbDevice] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("*") or line.startswith("List of devices") or line.startswith("adb server"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        attrs: dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                k, v = token.split(":", 1)
                attrs[k] = v
        devices.append(AdbDevice(serial=serial, state=state, attributes=attrs))
    return devices


def parse_adb_devices_file(path: str | Path) -> list[AdbDevice]:
    return parse_adb_devices(Path(path).read_text(encoding="utf-8", errors="replace"))


# ---------------------------------------------------------------------------
# RSA key handling (Android adbkey format)
# ---------------------------------------------------------------------------

@dataclass
class AdbKey:
    n: int
    e: int
    d: int
    bits: int

    @classmethod
    def load_or_create(cls, path: str | os.PathLike | None = None) -> AdbKey:
        key_path = Path(path).expanduser() if path else Path.home() / ".android" / "adbkey"
        if key_path.is_file():
            try:
                return cls.from_pem(key_path.read_bytes())
            except Exception as exc:
                raise AdbError(f"Could not load ADB private key {key_path}: {exc}") from exc
        key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import rsa
        except Exception as exc:  # pragma: no cover - dependency
            raise AdbError(f"cryptography is required for native ADB key handling: {exc}") from exc
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        key_path.write_bytes(pem)
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        key = cls.from_numbers(priv)
        try:
            (key_path.parent / (key_path.name + ".pub")).write_text(key.public_key_text(), encoding="ascii")
        except OSError:
            pass
        return key

    @classmethod
    def from_pem(cls, pem: bytes) -> AdbKey:
        from cryptography.hazmat.primitives import serialization
        private_key = serialization.load_pem_private_key(pem, password=None)
        return cls.from_numbers(private_key)

    @classmethod
    def from_numbers(cls, private_key: Any) -> AdbKey:
        priv = private_key.private_numbers()
        pub = priv.public_numbers
        return cls(n=int(pub.n), e=int(pub.e), d=int(priv.d), bits=int(private_key.key_size))

    def sign_token(self, token: bytes) -> bytes:
        if len(token) != TOKEN_SIZE:
            raise AdbError(f"Unexpected AUTH token length {len(token)} (expected {TOKEN_SIZE}).")
        k = (self.bits + 7) // 8
        t = SHA1_DIGESTINFO + token
        if k < len(t) + 11:
            raise AdbError("ADB RSA key is too small for PKCS#1 v1.5 signing.")
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        s = pow(int.from_bytes(em, "big"), self.d, self.n)
        return s.to_bytes(k, "big")

    def public_key_blob(self) -> bytes:
        """Old mincrypt ADB public key struct (len, n0inv, n, rr, exponent)."""
        words = (self.bits + 31) // 32
        r32 = 1 << 32
        n0inv = (-pow(self.n, -1, r32)) & 0xFFFFFFFF
        r = 1 << (32 * words)
        rr = pow(r, 2, self.n)
        out = bytearray()
        out.extend(struct.pack("<II", words, n0inv))
        for i in range(words):
            out.extend(struct.pack("<I", (self.n >> (32 * i)) & 0xFFFFFFFF))
        for i in range(words):
            out.extend(struct.pack("<I", (rr >> (32 * i)) & 0xFFFFFFFF))
        out.extend(struct.pack("<i", self.e))
        return bytes(out)

    def public_key_text(self, comment: str = "turboflash@local") -> str:
        return base64.b64encode(self.public_key_blob()).decode("ascii") + " " + comment

    def public_key_payload(self, comment: str = "turboflash@local") -> bytes:
        return (self.public_key_text(comment) + "\x00").encode("ascii")


# ---------------------------------------------------------------------------
# USB transport
# ---------------------------------------------------------------------------

class AdbTransport(Protocol):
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
        raise AdbError(f"pyusb is not available: {exc}") from exc
    return usb


def _find_adb_interface(dev, usb) -> tuple[Any, Any, Any] | None:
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
        if (cls, sub, prot) != (ADB_INTERFACE_CLASS, ADB_INTERFACE_SUBCLASS, ADB_INTERFACE_PROTOCOL):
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


class PyUsbAdbTransport:
    """PyUSB bulk transport for the ADB USB interface."""

    def __init__(self, dev: Any, usb: Any, intf: Any, ep_in: Any, ep_out: Any,
                 serial: str = "", dll_dirs: list[str] | None = None):
        self._dev = dev
        self._usb = usb
        self._iface_no = int(getattr(intf, "bInterfaceNumber", 0))
        self._ep_in = ep_in
        self._ep_out = ep_out
        self.serial = serial
        self.dll_dirs = dll_dirs or []
        self._claimed = False

    @classmethod
    def discover(cls, dll_dirs: list[str] | None = None, vid: int | None = None,
                 pid: int | None = None) -> list[PyUsbAdbTransport]:
        usb = _prepare_pyusb(dll_dirs)
        kwargs: dict[str, Any] = {"find_all": True}
        if vid is not None:
            kwargs["idVendor"] = vid
        if pid is not None:
            kwargs["idProduct"] = pid
        try:
            devices = list(usb.core.find(**kwargs))
        except Exception as exc:
            raise AdbError(f"Could not enumerate USB devices: {exc}") from exc
        out: list[PyUsbAdbTransport] = []
        for dev in devices:
            match = _find_adb_interface(dev, usb)
            if match is None:
                continue
            intf, ep_in, ep_out = match
            try:
                dev_serial = str(getattr(dev, "serial_number", "") or "")
            except Exception:
                dev_serial = ""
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
            raise AdbError(f"Could not claim ADB USB interface {self._iface_no}: {exc}") from exc

    def read(self, size: int, timeout_ms: int = 1000) -> bytes:
        try:
            data = self._ep_in.read(size, timeout=max(1, int(timeout_ms)))
            return bytes(data)
        except Exception as exc:
            if is_usb_timeout(exc):
                return b""
            raise AdbError(f"ADB USB read failed: {exc}") from exc

    def write(self, data: bytes, timeout_ms: int = 5000) -> None:
        if not data:
            return
        try:
            chunk = 16 * 1024
            pos = 0
            while pos < len(data):
                part = data[pos:pos + chunk]
                sent = 0
                while sent < len(part):
                    n = self._ep_out.write(part[sent:], timeout=max(1, int(timeout_ms)))
                    if n is None:
                        n = len(part) - sent
                    if n <= 0:
                        raise AdbError("ADB USB write made no progress")
                    sent += int(n)
                pos += len(part)
        except AdbError:
            raise
        except Exception as exc:
            raise AdbError(f"ADB USB write failed: {exc}") from exc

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
# ADB protocol connection
# ---------------------------------------------------------------------------

def adb_checksum(payload: bytes) -> int:
    return sum(payload) & 0xFFFFFFFF


def pack_adb_message(command: int, arg0: int, arg1: int, payload: bytes = b"") -> bytes:
    header = struct.pack("<6I", command, arg0, arg1, len(payload),
                         adb_checksum(payload), command ^ 0xFFFFFFFF)
    return header + payload


def parse_adb_banner(payload: bytes) -> tuple[str, str, dict[str, str]]:
    text = payload.rstrip(b"\x00").decode("utf-8", errors="replace")
    systemtype, _, rest = text.partition(":")
    serial, _, banner = rest.partition(":")
    props: dict[str, str] = {}
    for item in banner.split(";"):
        if "=" in item:
            k, v = item.split("=", 1)
            props[k.strip()] = v.strip()
    return systemtype.strip() or "device", serial.strip(), props


class AdbConnection:
    def __init__(self, transport: AdbTransport, key: AdbKey | None = None,
                 log: Callable[[str], None] | None = None):
        self.transport = transport
        self.key = key
        self.log = log or (lambda _m: None)
        self.peer_maxdata = MAX_PAYLOAD
        self.banner_state = "device"
        self.banner_serial = ""
        self.banner_props: dict[str, str] = {}
        self._next_local_id = 1

    def close_transport(self) -> None:
        try:
            self.transport.close()
        except Exception:
            pass

    def _read_exact(self, n: int, timeout_ms: int) -> bytes:
        if n <= 0:
            return b""
        out = bytearray()
        deadline = time.monotonic() + timeout_ms / 1000.0
        while len(out) < n:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise AdbTimeout(f"Timed out waiting for ADB data ({len(out)}/{n} bytes).")
            chunk = self.transport.read(n - len(out), timeout_ms=min(max(remaining_ms, 1), 1000))
            if chunk:
                out.extend(chunk)
        return bytes(out)

    def send(self, command: int, arg0: int, arg1: int, payload: bytes = b"",
             timeout_ms: int = 5000) -> None:
        if len(payload) > max(MAX_PAYLOAD, self.peer_maxdata):
            raise AdbError(f"ADB payload too large ({len(payload)} bytes).")
        self.transport.write(pack_adb_message(command, arg0, arg1, payload), timeout_ms=timeout_ms)

    def recv(self, timeout_ms: int = 5000) -> tuple[int, int, int, bytes]:
        header = self._read_exact(24, timeout_ms)
        command, arg0, arg1, length, _checksum, magic = struct.unpack("<6I", header)
        if magic != (command ^ 0xFFFFFFFF):
            raise AdbFramingError(f"ADB framing error: command=0x{command:08x} magic=0x{magic:08x}")
        if length > max(MAX_PAYLOAD, self.peer_maxdata) * 4:
            raise AdbFramingError(f"Unreasonable ADB payload length {length}.")
        payload = self._read_exact(length, timeout_ms) if length else b""
        return command, arg0, arg1, payload

    def connect(self, offer_key: bool = True, timeout: float = 15.0) -> dict[str, Any]:
        self.send(A_CNXN, A_VERSION, MAX_PAYLOAD, HOST_BANNER)
        deadline = time.monotonic() + timeout
        signed = False
        offered = False
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise AdbTimeout(
                    "ADB handshake timed out. Accept the USB debugging prompt on the device if shown.")
            try:
                cmd, arg0, arg1, payload = self.recv(remaining_ms)
            except AdbTimeout as exc:
                raise AdbTimeout(
                    "ADB handshake timed out. Accept the USB debugging prompt on the device if shown.") from exc
            if cmd == A_CNXN:
                self.peer_maxdata = min(int(arg1) or 4096, MAX_PAYLOAD)
                state, serial, props = parse_adb_banner(payload)
                self.banner_state = state or "device"
                self.banner_serial = serial
                self.banner_props = props
                return {"state": self.banner_state, "serial": serial, "properties": props}
            if cmd == A_AUTH and arg0 == ADB_AUTH_TOKEN:
                if not signed and self.key is not None:
                    sig = self.key.sign_token(payload)
                    self.send(A_AUTH, ADB_AUTH_SIGNATURE, 0, sig)
                    signed = True
                    continue
                if offer_key and not offered and self.key is not None:
                    self.send(A_AUTH, ADB_AUTH_RSAPUBLICKEY, 0, self.key.public_key_payload())
                    offered = True
                    continue
                raise AdbUnauthorized(
                    "ADB device is unauthorized. Accept the 'Allow USB debugging' prompt on the device screen "
                    "and retry.")
            if cmd == A_STLS:
                raise AdbError("ADB device requested TLS (wireless debugging); native USB ADB does not support A_STLS.")
            raise AdbError(f"Unexpected ADB message 0x{cmd:08x} during handshake.")

    def execute_service(self, service: str, timeout: float = 15.0) -> bytes:
        local_id = self._next_local_id
        self._next_local_id += 2
        self.send(A_OPEN, local_id, 0, service.encode("utf-8") + b"\x00")
        remote_id: int | None = None
        accepted = False
        out = bytearray()
        deadline = time.monotonic() + timeout
        while True:
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms <= 0:
                raise AdbTimeout(f"Timed out waiting for ADB service '{service}'.")
            try:
                cmd, arg0, arg1, payload = self.recv(remaining_ms)
            except AdbTimeout as exc:
                raise AdbTimeout(f"Timed out waiting for ADB service '{service}'.") from exc
            except AdbFramingError:
                raise
            except AdbError as exc:
                if accepted:
                    # Device disconnected after accepting the stream (e.g. reboot).
                    self.log(f"ADB stream closed after accept: {exc}")
                    return bytes(out)
                raise AdbError(f"ADB service '{service}' failed: {exc}") from exc
            if cmd == A_OKAY and arg1 == local_id:
                remote_id = arg0
                accepted = True
                continue
            if cmd == A_WRTE and arg1 == local_id:
                out.extend(payload)
                self.send(A_OKAY, local_id, remote_id if remote_id is not None else arg0)
                continue
            if cmd == A_CLSE and (arg1 == local_id or (remote_id is not None and arg0 == remote_id)):
                try:
                    self.send(A_CLSE, local_id, remote_id if remote_id is not None else arg0)
                except Exception:
                    pass
                if not accepted and not out:
                    raise AdbError(f"ADB service '{service}' was refused by the device.")
                return bytes(out)
            if cmd in (A_AUTH, A_STLS):
                raise AdbError(f"ADB authentication/stream error while running service '{service}'.")
            # Ignore unrelated messages/streams.

    def shell(self, command: str, timeout: float = 15.0) -> bytes:
        return self.execute_service("shell:" + command, timeout=timeout)

    def reboot(self, target: str = "", timeout: float = 15.0) -> bytes:
        return self.execute_service("reboot:" + (target or ""), timeout=timeout)


# ---------------------------------------------------------------------------
# Native ADB client
# ---------------------------------------------------------------------------

class AdbClient:
    """Native ADB-over-USB client (no external adb.exe/adb server required)."""

    def __init__(self, adb_path: str | None = None, dll_dirs: list[str] | None = None,
                 key_path: str | os.PathLike | None = None,
                 transport_factory: Callable[[], Iterable[AdbTransport]] | None = None):
        del adb_path  # backwards-compatible ignored argument
        self.path = "native-usb"
        self.backend = "native-usb"
        self.dll_dirs = [d for d in (dll_dirs or []) if d]
        self.key_path = key_path
        self.transport_factory = transport_factory
        self._key: AdbKey | None = None
        self._key_loaded = False
        try:
            import usb  # noqa: F401  # type: ignore
            self._pyusb = True
        except Exception:
            self._pyusb = transport_factory is not None

    @property
    def available(self) -> bool:
        return bool(self.transport_factory is not None or self._pyusb)

    def _get_key(self) -> AdbKey:
        if not self._key_loaded:
            self._key = AdbKey.load_or_create(self.key_path)
            self._key_loaded = True
        assert self._key is not None
        return self._key

    def version(self) -> str:
        return "native-usb ADB (1.0)"

    def _discover_transports(self) -> list[AdbTransport]:
        if self.transport_factory is not None:
            return list(self.transport_factory())
        return list(PyUsbAdbTransport.discover(dll_dirs=self.dll_dirs))

    @staticmethod
    def _device_attributes(state: str, serial: str, props: dict[str, str]) -> dict[str, str]:
        attrs: dict[str, str] = {}
        model = props.get("ro.product.model") or props.get("model") or ""
        product = props.get("ro.product.name") or props.get("product") or ""
        device = props.get("ro.product.device") or props.get("device") or ""
        if model:
            attrs["model"] = model
        if product:
            attrs["product"] = product
        if device:
            attrs["device"] = device
        if props.get("features"):
            attrs["features"] = props["features"]
        if state:
            attrs["state"] = state
        if serial:
            attrs["serial"] = serial
        return attrs

    @staticmethod
    def _resolve_serial(transport: AdbTransport, conn: AdbConnection) -> str:
        return (str(getattr(transport, "serial", "") or "") or conn.banner_serial).strip()

    def _connect_transport(self, transport: AdbTransport, offer_key: bool, timeout: float) -> AdbConnection:
        try:
            transport.open()
        except Exception:
            try:
                transport.close()
            except Exception:
                pass
            raise
        key = None
        key_error: Exception | None = None
        if offer_key:
            try:
                key = self._get_key()
            except Exception as exc:
                # Surface key/backend failures instead of pretending the device
                # simply refused authorization when it asks for a signature.
                key_error = exc
                key = None
        conn = AdbConnection(transport, key=key)
        try:
            conn.connect(offer_key=offer_key, timeout=timeout)
        except AdbUnauthorized as exc:
            try:
                transport.close()
            except Exception:
                pass
            if offer_key and key is None and key_error is not None:
                raise AdbError(f"ADB authorization needs an RSA key, but key setup failed: {key_error}") from key_error
            raise exc
        except Exception:
            try:
                transport.close()
            except Exception:
                pass
            raise
        return conn

    def _with_device(self, serial: str, offer_key: bool, timeout: float,
                     callback: Callable[[AdbTransport, AdbConnection], Any]) -> Any:
        transports = self._discover_transports()
        if not transports:
            raise AdbError("No ADB USB devices found. Connect the device with USB debugging enabled "
                           "and a WinUSB/libusb-compatible driver installed.")
        last_err: Exception | None = None
        for transport in transports:
            t_serial = str(getattr(transport, "serial", "") or "")
            if serial and t_serial and t_serial != serial:
                continue
            try:
                conn = self._connect_transport(transport, offer_key=offer_key, timeout=timeout)
            except Exception as exc:
                last_err = exc
                continue
            try:
                resolved = self._resolve_serial(transport, conn)
                if not resolved and conn.banner_state == "device":
                    try:
                        resolved = conn.shell("getprop ro.serialno", timeout=5.0).decode(
                            "utf-8", errors="replace").strip()
                    except Exception:
                        resolved = ""
                if serial and resolved and resolved != serial:
                    conn.close_transport()
                    continue
                return callback(transport, conn)
            except Exception as exc:
                last_err = exc
            finally:
                conn.close_transport()
        if last_err is not None:
            raise last_err
        raise AdbError(f"ADB device not found: {serial or '(none)'}")

    def devices(self, timeout: float = 15.0) -> list[AdbDevice]:
        if not self.available:
            return []
        try:
            transports = self._discover_transports()
        except Exception:
            return []
        devices: list[AdbDevice] = []
        seen: set[str] = set()
        for transport in transports:
            t_serial = str(getattr(transport, "serial", "") or "")
            try:
                transport.open()
            except Exception:
                try:
                    transport.close()
                except Exception:
                    pass
                continue
            try:
                key = None
                try:
                    key = self._get_key()
                except Exception:
                    key = None
                conn = AdbConnection(transport, key=key)
                try:
                    conn.connect(offer_key=False, timeout=min(timeout, 2.0))
                except AdbUnauthorized:
                    serial = t_serial or "unknown"
                    if serial not in seen:
                        seen.add(serial)
                        devices.append(AdbDevice(serial=serial, state="unauthorized",
                                                attributes={"state": "unauthorized"}))
                    continue
                except Exception:
                    serial = t_serial or "unknown"
                    if serial and t_serial and serial not in seen:
                        seen.add(serial)
                        devices.append(AdbDevice(serial=serial, state="offline", attributes={"state": "offline"}))
                    continue
                state = conn.banner_state if conn.banner_state in {"device", "recovery", "sideload"} else "device"
                serial = self._resolve_serial(transport, conn)
                if not serial and state == "device":
                    try:
                        serial = conn.shell("getprop ro.serialno", timeout=3.0).decode(
                            "utf-8", errors="replace").strip()
                    except Exception:
                        serial = ""
                serial = serial or "unknown"
                if serial in seen:
                    continue
                seen.add(serial)
                attrs = self._device_attributes(state, serial, conn.banner_props)
                devices.append(AdbDevice(serial=serial, state=state, attributes=attrs))
            except Exception:
                continue
            finally:
                try:
                    transport.close()
                except Exception:
                    pass
        return devices

    def shell(self, serial: str, command: str, timeout: float = 15.0) -> ProcessResult:
        cmd_list = ["adb-native", "-s", serial, "shell", command]
        try:
            def _run(_transport: AdbTransport, conn: AdbConnection) -> bytes:
                return conn.shell(command, timeout=timeout)
            out = self._with_device(serial, offer_key=True, timeout=timeout, callback=_run)
            return ProcessResult(cmd_list, 0, out.decode("utf-8", errors="replace"), "")
        except Exception as exc:
            return ProcessResult(cmd_list, 1, "", str(exc), error=str(exc))

    def getprop(self, serial: str, key: str, timeout: float = 10.0) -> str:
        if not key or any(ch.isspace() for ch in key):
            return ""
        res = self.shell(serial, f"getprop {key}", timeout=timeout)
        if res.error or res.timed_out or res.returncode != 0:
            return ""
        return res.stdout.strip()

    def getprops(self, serial: str, keys: list[str]) -> dict[str, str]:
        data: dict[str, str] = {}
        for key in keys:
            value = self.getprop(serial, key)
            if value:
                data[key] = value
        return data

    def reboot(self, serial: str, target: str = "") -> ProcessResult:
        cmd_list = ["adb-native", "-s", serial, "reboot"] + ([target] if target else [])
        try:
            def _run(_transport: AdbTransport, conn: AdbConnection) -> bytes:
                return conn.reboot(target, timeout=15.0)
            out = self._with_device(serial, offer_key=True, timeout=15.0, callback=_run)
            return ProcessResult(cmd_list, 0, out.decode("utf-8", errors="replace"), "")
        except Exception as exc:
            return ProcessResult(cmd_list, 1, "", str(exc), error=str(exc))

    def wait_for_device(self, serial: str = "", states: tuple[str, ...] = ("device",),
                        timeout: float = 30.0, poll: float = 0.5) -> AdbDevice | None:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            for dev in self.devices(timeout=5.0):
                if serial and dev.serial != serial:
                    continue
                if dev.state in states:
                    return dev
            if time.monotonic() >= deadline:
                return None
            time.sleep(max(0.05, poll))


ADB_INFO_KEYS = [
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.product.device",
    "ro.product.name",
    "ro.build.version.release",
    "ro.build.version.incremental",
    "ro.build.version.security_patch",
    "ro.build.fingerprint",
    "ro.bootloader",
    "ro.boot.serialno",
    "ro.csc.country_code",
    "ro.csc.sales_code",
]
