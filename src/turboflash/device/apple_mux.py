"""Native Apple normal-mode access over the Windows Apple Mobile Device Service.

Implements the usbmux (plist) protocol, lockdown framing/TLS, AFC file
transfer, diagnostics relay, installation proxy and mobileactivation services
in pure Python. No external libimobiledevice or other helper binaries are
required.
"""
from __future__ import annotations

import contextlib
import os
import plistlib
import socket
import ssl
import struct
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

USBMUX_DEFAULT_ADDRESS = ("127.0.0.1", 27015)
LOCKDOWN_PORT = 62078
SERVICE_AFP = "com.apple.afc"
SERVICE_AFP2 = "com.apple.afc2"
SERVICE_DIAGNOSTICS = "com.apple.mobile.diagnostics_relay"
SERVICE_INSTALLATION = "com.apple.mobile.installation_proxy"
SERVICE_MOBILEACTIVATION = "com.apple.mobileactivationd"
PUBLIC_STAGING_DIR = "/PublicStaging"
REMOTE_STAGED_IPA = f"{PUBLIC_STAGING_DIR}/turboflash.ipa"


class AppleNativeError(RuntimeError):
    """Native Apple transport/service failure."""


class ApplePairingError(AppleNativeError):
    pass


# ---------------------------------------------------------------------------
# usbmux (plist framing)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MuxDevice:
    device_id: int
    serial: str
    connection_type: str = "USB"

    @property
    def udid(self) -> str:
        return self.serial

    def matches(self, udid: str | None) -> bool:
        if not udid:
            return True
        return self.serial.replace("-", "").lower() == udid.replace("-", "").lower()


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise AppleNativeError("Connection closed while reading data.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _usbmux_send(sock: socket.socket, payload: dict[str, Any], *, tag: int = 1,
                 version: int = 1, message_type: int = 8) -> None:
    body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
    frame = struct.pack("<IIII", 16 + len(body), version, message_type, tag)
    sock.sendall(frame + body)


def _usbmux_recv(sock: socket.socket) -> tuple[int, dict[str, Any]]:
    header = _recv_exact(sock, 16)
    length, _version, message_type, tag = struct.unpack("<IIII", header)
    if length < 16 or length > 16 * 1024 * 1024:
        raise AppleNativeError(f"Invalid usbmux frame length: {length}")
    body = _recv_exact(sock, length - 16) if length > 16 else b""
    if message_type != 8:
        raise AppleNativeError(f"Unsupported usbmux message type {message_type}")
    try:
        payload = plistlib.loads(body)
    except Exception as exc:
        raise AppleNativeError(f"Invalid usbmux plist response: {exc}") from exc
    if not isinstance(payload, dict):
        raise AppleNativeError("usbmux returned a non-dictionary plist.")
    return tag, payload


def _usbmux_address(address: tuple[str, int] | None = None) -> tuple[str, int]:
    if address:
        return address
    env = (os.environ.get("TURBOFLASH_USBMUX_ADDRESS") or "").strip()
    if env:
        if ":" in env:
            host, port = env.rsplit(":", 1)
            try:
                return host or "127.0.0.1", int(port)
            except ValueError:
                pass
        return env, USBMUX_DEFAULT_ADDRESS[1]
    return USBMUX_DEFAULT_ADDRESS


def _open_mux_socket(address: tuple[str, int] | None = None, timeout: float = 6.0) -> socket.socket:
    host, port = _usbmux_address(address)
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError as exc:
        raise AppleNativeError(
            f"Cannot connect to Apple Mobile Device Service at {host}:{port}: {exc}. "
            "Make sure the Apple Mobile Device Service (iTunes/Apple Devices) is running."
        ) from exc
    sock.settimeout(timeout)
    return sock


def list_devices(address: tuple[str, int] | None = None, timeout: float = 6.0) -> list[MuxDevice]:
    sock = _open_mux_socket(address, timeout)
    try:
        _usbmux_send(sock, {"MessageType": "ListDevices", "ClientVersionString": "TurboFlash",
                            "ProgName": "TurboFlash", "kLibUSBMuxVersion": 3})
        _tag, response = _usbmux_recv(sock)
    finally:
        sock.close()
    devices: list[MuxDevice] = []
    for entry in response.get("DeviceList") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("MessageType") != "Attached":
            continue
        props = entry.get("Properties") or {}
        raw_device_id = entry.get("DeviceID")
        if not isinstance(raw_device_id, (int, str)) or isinstance(raw_device_id, bool):
            continue
        try:
            device_id = int(raw_device_id)
        except (TypeError, ValueError):
            continue
        devices.append(MuxDevice(
            device_id=device_id,
            serial=str(props.get("SerialNumber") or ""),
            connection_type=str(props.get("ConnectionType") or "USB"),
        ))
    return devices


def select_device(udid: str | None = None, address: tuple[str, int] | None = None,
                  timeout: float = 6.0) -> MuxDevice:
    devices = list_devices(address, timeout)
    matches = [d for d in devices if d.matches(udid)]
    if not matches:
        raise AppleNativeError("No normal-mode Apple device found." if not udid
                               else f"Apple device {udid} not found.")
    usb = [d for d in matches if d.connection_type.upper() == "USB"]
    return (usb or matches)[0]


def _usbmux_connect(device: MuxDevice, port: int, address: tuple[str, int] | None = None,
                    timeout: float = 6.0) -> socket.socket:
    sock = _open_mux_socket(address, timeout)
    # usbmuxd expects the port number encoded in network byte order in the plist.
    port_value = ((port & 0xFF) << 8) | ((port >> 8) & 0xFF)
    _usbmux_send(sock, {"MessageType": "Connect", "DeviceID": device.device_id,
                        "PortNumber": port_value})
    try:
        _tag, response = _usbmux_recv(sock)
    except Exception:
        sock.close()
        raise
    if response.get("MessageType") != "Result" or int(response.get("Number", -1)) != 0:
        sock.close()
        raise AppleNativeError(f"usbmux connection to port {port} failed: {response}")
    sock.settimeout(timeout)
    return sock


def read_buid(address: tuple[str, int] | None = None, timeout: float = 6.0) -> str:
    sock = _open_mux_socket(address, timeout)
    try:
        _usbmux_send(sock, {"MessageType": "ReadBUID", "ClientVersionString": "TurboFlash",
                            "ProgName": "TurboFlash", "kLibUSBMuxVersion": 3})
        _tag, response = _usbmux_recv(sock)
        return str(response.get("BUID") or "")
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# Pairing records
# ---------------------------------------------------------------------------

def _pair_record_dirs() -> list[Path]:
    dirs: list[Path] = []
    for env_key in ("ProgramData", "ALLUSERSPROFILE"):
        base = os.environ.get(env_key)
        if base:
            dirs.append(Path(base) / "Apple" / "Lockdown")
    appdata = os.environ.get("APPDATA")
    if appdata:
        dirs.append(Path(appdata) / "Apple Computer" / "Lockdown")
    dirs.append(Path.home() / ".config" / "lockdown")
    return dirs


def _load_pair_record_from_files(udid: str) -> dict[str, Any] | None:
    target = udid.replace("-", "").lower()
    for folder in _pair_record_dirs():
        if not folder.is_dir():
            continue
        for candidate in folder.glob("*.plist"):
            if candidate.name.lower() in {"systemconfiguration.plist"}:
                continue
            stem = candidate.stem.replace("-", "").lower()
            if stem not in {target, udid.lower()}:
                continue
            try:
                data = plistlib.loads(candidate.read_bytes())
            except Exception:
                continue
            if isinstance(data, dict) and data.get("HostCertificate") and data.get("HostPrivateKey"):
                return data
    return None


def read_pair_record(udid: str, address: tuple[str, int] | None = None,
                     timeout: float = 6.0) -> dict[str, Any]:
    file_record = _load_pair_record_from_files(udid)
    if file_record is not None:
        return file_record
    # Fall back to usbmuxd's ReadPairRecord command.
    sock = _open_mux_socket(address, timeout)
    try:
        for key in (udid, udid.replace("-", "")):
            _usbmux_send(sock, {"MessageType": "ReadPairRecord", "PairRecordID": key,
                                "ClientVersionString": "TurboFlash", "ProgName": "TurboFlash",
                                "kLibUSBMuxVersion": 3})
            _tag, response = _usbmux_recv(sock)
            raw = response.get("PairRecordData")
            if isinstance(raw, (bytes, bytearray)) and raw:
                try:
                    parsed = plistlib.loads(bytes(raw))
                except Exception:
                    parsed = None
                if isinstance(parsed, dict):
                    return parsed
    finally:
        sock.close()
    raise ApplePairingError(
        f"No pairing record found for {udid}. Connect and trust this computer with the device first."
    )


# ---------------------------------------------------------------------------
# Framed plist service connection (lockdown, diagnostics, installation proxy)
# ---------------------------------------------------------------------------

def _tls_context(pair_record: dict[str, Any], *, min_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2
                 ) -> tuple[ssl.SSLContext, str]:
    cert = pair_record.get("HostCertificate")
    key = pair_record.get("HostPrivateKey")
    if isinstance(cert, str):
        cert = cert.encode("utf-8")
    if isinstance(key, str):
        key = key.encode("utf-8")
    if not isinstance(cert, (bytes, bytearray)) or not isinstance(key, (bytes, bytearray)):
        raise ApplePairingError("Pairing record is missing HostCertificate/HostPrivateKey.")
    tmp = tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False)
    try:
        tmp.write(bytes(cert).rstrip() + b"\n" + bytes(key))
        tmp.close()
    except Exception:
        tmp.close()
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
        raise
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.minimum_version = min_version
    except Exception:
        pass
    try:
        ctx.set_ciphers("ALL:!aNULL:!eNULL:@SECLEVEL=0")
    except ssl.SSLError:
        try:
            ctx.set_ciphers("ALL:!aNULL:!eNULL")
        except ssl.SSLError:
            pass
    # OPENSSL OP_LEGACY_SERVER_CONNECT (needed for older iOS lockdownd service).
    legacy_option = getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    ctx.options |= legacy_option
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.load_cert_chain(tmp.name)
    except Exception as exc:
        try:
            os.unlink(tmp.name)
        except OSError:
            pass
        raise ApplePairingError(f"Could not load host pairing certificate: {exc}") from exc
    return ctx, tmp.name


class ServiceConnection:
    """Length-prefixed plist or raw socket connection to a device service."""

    def __init__(self, sock: socket.socket, *, timeout: float = 10.0):
        self.sock = sock
        self.timeout = timeout
        self.sock.settimeout(timeout)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self) -> ServiceConnection:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def sendall(self, data: bytes) -> None:
        self.sock.sendall(data)

    def recv_exact(self, size: int) -> bytes:
        return _recv_exact(self.sock, size)

    def send_plist(self, payload: dict[str, Any]) -> None:
        body = plistlib.dumps(payload, fmt=plistlib.FMT_XML)
        self.sock.sendall(struct.pack(">I", len(body)) + body)

    def recv_plist(self) -> dict[str, Any]:
        raw = self.recv_exact(4)
        length = struct.unpack(">I", raw)[0]
        if length > 32 * 1024 * 1024:
            raise AppleNativeError(f"Invalid plist message length {length}")
        body = self.recv_exact(length)
        try:
            result = plistlib.loads(body)
        except Exception as exc:
            raise AppleNativeError(f"Invalid plist message: {exc}") from exc
        if not isinstance(result, dict):
            raise AppleNativeError("Service returned a non-dictionary plist.")
        return result

    def send_recv_plist(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.send_plist(payload)
        return self.recv_plist()

    def start_tls(self, pair_record: dict[str, Any], *,
                  min_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2) -> None:
        ctx, cert_path = _tls_context(pair_record, min_version=min_version)
        try:
            self.sock = ctx.wrap_socket(self.sock)
            self.sock.settimeout(self.timeout)
        finally:
            try:
                os.unlink(cert_path)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Lockdown
# ---------------------------------------------------------------------------

def _version_tuple(text: str) -> tuple[int, ...]:
    parts: list[int] = []
    for token in (text or "").split("."):
        digits = "".join(ch for ch in token if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts)


class LockdownClient:
    def __init__(self, udid: str | None = None, *, device: MuxDevice | None = None,
                 label: str = "TurboFlash", timeout: float = 8.0,
                 address: tuple[str, int] | None = None):
        self.label = label
        self.timeout = timeout
        self.address = address
        self.device = device or select_device(udid, address, timeout)
        self.udid = self.device.udid
        self.service = ServiceConnection(
            _usbmux_connect(self.device, LOCKDOWN_PORT, address, timeout), timeout=timeout)
        self.pair_record: dict[str, Any] | None = None
        self.session_id: str | None = None
        self.all_values: dict[str, Any] = {}
        try:
            qtype = self._request("QueryType")
            if qtype.get("Type") != "com.apple.mobile.lockdown":
                raise AppleNativeError(f"Unexpected lockdown service type: {qtype.get('Type')!r}")
            self.all_values = self._get_value_all()
            if not self.all_values:
                raise AppleNativeError("Could not read lockdown values from device.")
            product_version = str(self.all_values.get("ProductVersion") or "1.0")
            pair_udid = str(self.all_values.get("UniqueDeviceID") or self.udid)
            self.pair_record = read_pair_record(pair_udid, address, timeout)
            host_id = str(self.pair_record.get("HostID") or "")
            system_buid = str(self.pair_record.get("SystemBUID") or "")
            if not system_buid:
                try:
                    system_buid = read_buid(address, timeout)
                except AppleNativeError:
                    system_buid = ""
            if _version_tuple(product_version) < (7, 0):
                try:
                    self._request("ValidatePair", {"PairRecord": self.pair_record})
                except AppleNativeError:
                    pass
            session = self._request("StartSession", {"HostID": host_id, "SystemBUID": system_buid})
            self.session_id = str(session.get("SessionID") or "")
            if session.get("EnableSessionSSL"):
                min_tls = ssl.TLSVersion.TLSv1_2
                if _version_tuple(product_version) < (5, 0):
                    min_tls = getattr(ssl.TLSVersion, "TLSv1", ssl.TLSVersion.TLSv1_2)
                self.service.start_tls(self.pair_record, min_version=min_tls)
            # Reload the full value set once the TLS session is established.
            refreshed = self._get_value_all()
            if refreshed:
                self.all_values = refreshed
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        self.service.close()

    def __enter__(self) -> LockdownClient:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _request(self, request: str, options: dict[str, Any] | None = None,
                 *, verify_request: bool = True) -> dict[str, Any]:
        message: dict[str, Any] = {"Label": self.label, "Request": request}
        if options:
            message.update(options)
        response = self.service.send_recv_plist(message)
        if verify_request and response.get("Request") not in (None, request):
            raise AppleNativeError(f"Lockdown returned {response.get('Request')!r} for {request!r}")
        error = response.get("Error")
        if error:
            raise AppleNativeError(f"Lockdown {request} failed: {error}")
        if response.get("Result") == "Failure":
            raise AppleNativeError(f"Lockdown {request} failed.")
        return response

    def _get_value_all(self) -> dict[str, Any]:
        try:
            response = self._request("GetValue", verify_request=False)
        except AppleNativeError:
            return {}
        value = response.get("Value")
        return value if isinstance(value, dict) else {}

    def get_value(self, key: str | None = None, domain: str | None = None) -> Any:
        if not key:
            return dict(self.all_values)
        if key in self.all_values and not domain:
            return self.all_values[key]
        options: dict[str, Any] = {"Key": key}
        if domain:
            options["Domain"] = domain
        try:
            response = self._request("GetValue", options)
        except AppleNativeError:
            return None
        return response.get("Value")

    def set_value(self, value: Any, key: str, domain: str | None = None) -> bool:
        options: dict[str, Any] = {"Key": key, "Value": value}
        if domain:
            options["Domain"] = domain
        try:
            self._request("SetValue", options)
            if not domain:
                self.all_values[key] = value
            return True
        except AppleNativeError:
            return False

    def start_service(self, name: str, *, include_escrow_bag: bool = False,
                      require_tls: bool | None = None) -> ServiceConnection:
        options: dict[str, Any] = {"Service": name}
        if include_escrow_bag and self.pair_record and self.pair_record.get("EscrowBag"):
            options["EscrowBag"] = self.pair_record["EscrowBag"]
        response = self._request("StartService", options)
        raw_port = response.get("Port")
        try:
            if not isinstance(raw_port, (int, str)) or isinstance(raw_port, bool):
                raise TypeError("missing port")
            port = int(raw_port)
        except (TypeError, ValueError) as exc:
            raise AppleNativeError(f"Lockdown StartService {name} returned no port.") from exc
        conn = ServiceConnection(
            _usbmux_connect(self.device, port, self.address, self.timeout), timeout=self.timeout)
        use_tls = bool(response.get("EnableServiceSSL")) if require_tls is None else require_tls
        if use_tls:
            if not self.pair_record:
                conn.close()
                raise ApplePairingError("Pairing record unavailable for TLS service.")
            product_version = str(self.all_values.get("ProductVersion") or "1.0")
            min_tls = ssl.TLSVersion.TLSv1_2
            if _version_tuple(product_version) < (5, 0):
                min_tls = getattr(ssl.TLSVersion, "TLSv1", ssl.TLSVersion.TLSv1_2)
            try:
                conn.start_tls(self.pair_record, min_version=min_tls)
            except Exception:
                conn.close()
                raise
        return conn

    def activate_record(self, record: dict[str, Any]) -> None:
        self._request("Activate", {"ActivationRecord": record})

    def deactivate(self) -> None:
        self._request("Deactivate")


# ---------------------------------------------------------------------------
# AFC (Apple File Connection)
# ---------------------------------------------------------------------------

class AfcError(AppleNativeError):
    pass


class AfcClient:
    MAGIC = b"CFA6LPAA"
    HEADER = struct.Struct("<8sQQQQ")
    OP_STATUS = 0x1
    OP_DATA = 0x2
    OP_READ_DIR = 0x3
    OP_READ_FILE = 0x4
    OP_REMOVE_PATH = 0x8
    OP_MAKE_DIR = 0x9
    OP_GET_FILE_INFO = 0xA
    OP_GET_DEVINFO = 0xB
    OP_FILE_OPEN = 0xD
    OP_WRITE = 0x10
    OP_FILE_CLOSE = 0x14
    OP_RENAME_PATH = 0x18
    ERROR_NOT_FOUND = 8

    def __init__(self, service: ServiceConnection):
        self.service = service
        self.packet_num = 0

    def close(self) -> None:
        self.service.close()

    def __enter__(self) -> AfcClient:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _send(self, operation: int, data: bytes = b"", *, this_length: int = 0) -> None:
        entire_length = self.HEADER.size + len(data)
        header = self.HEADER.pack(self.MAGIC, entire_length, this_length or entire_length,
                                  self.packet_num, operation)
        self.packet_num += 1
        self.service.sendall(header + data)

    def _recv(self) -> tuple[int, bytes]:
        header = self.service.recv_exact(self.HEADER.size)
        magic, entire_length, _this_length, _num, operation = self.HEADER.unpack(header)
        if magic != self.MAGIC:
            raise AfcError(f"Invalid AFC magic: {magic!r}")
        if entire_length < self.HEADER.size:
            raise AfcError(f"Invalid AFC packet length: {entire_length}")
        data = self.service.recv_exact(entire_length - self.HEADER.size)
        if operation == self.OP_STATUS:
            if len(data) < 8:
                raise AfcError("Truncated AFC status packet.")
            return struct.unpack_from("<Q", data, 0)[0], b""
        return 0, data

    def _op_data(self, operation: int, data: bytes = b"") -> bytes:
        self._send(operation, data)
        while True:
            status, body = self._recv()
            if status != 0:
                raise AfcError(f"AFC operation 0x{operation:x} failed with status {status}")
            return body

    def listdir(self, path: str) -> list[str]:
        raw = self._op_data(self.OP_READ_DIR, path.encode("utf-8") + b"\0")
        names = [part.decode("utf-8", errors="replace") for part in raw.split(b"\0") if part]
        return [name for name in names if name not in {".", ".."}]

    def exists(self, path: str) -> bool:
        try:
            self._op_data(self.OP_GET_FILE_INFO, path.encode("utf-8") + b"\0")
            return True
        except AfcError:
            return False

    def remove(self, path: str) -> bool:
        try:
            self._op_data(self.OP_REMOVE_PATH, path.encode("utf-8") + b"\0")
            return True
        except AfcError as exc:
            if "status 8" in str(exc):
                return False
            raise

    def mkdir(self, path: str) -> bool:
        try:
            self._op_data(self.OP_MAKE_DIR, path.encode("utf-8") + b"\0")
            return True
        except AfcError:
            if self.exists(path):
                return False
            raise

    def makedirs(self, path: str) -> None:
        parts = [p for p in path.split("/") if p]
        current = ""
        for part in parts:
            current += "/" + part
            if not self.exists(current):
                self.mkdir(current)

    def fopen(self, path: str, mode: str = "w") -> int:
        modes = {"r": 1, "r+": 2, "w": 3, "w+": 4, "a": 5, "a+": 6}
        if mode not in modes:
            raise AfcError(f"Unsupported AFC open mode: {mode}")
        payload = struct.pack("<Q", modes[mode]) + path.encode("utf-8") + b"\0"
        data = self._op_data(self.OP_FILE_OPEN, payload)
        if len(data) < 8:
            raise AfcError("AFC FILE_OPEN returned no handle.")
        return struct.unpack_from("<Q", data, 0)[0]

    def fwrite(self, handle: int, data: bytes, chunk_size: int = 1024 * 1024) -> None:
        if not data:
            return
        prefix = struct.pack("<Q", handle)
        for offset in range(0, len(data), chunk_size):
            chunk = data[offset:offset + chunk_size]
            self._send(self.OP_WRITE, prefix + chunk, this_length=48)
            status, _ = self._recv()
            if status != 0:
                raise AfcError(f"AFC FILE_WRITE failed with status {status}")

    def fclose(self, handle: int) -> None:
        self._op_data(self.OP_FILE_CLOSE, struct.pack("<Q", handle))

    def rename(self, old_path: str, new_path: str) -> None:
        payload = old_path.encode("utf-8") + b"\0" + new_path.encode("utf-8") + b"\0"
        self._op_data(self.OP_RENAME_PATH, payload)

    def set_file_contents(self, path: str, data: bytes) -> None:
        handle = self.fopen(path, "w")
        try:
            self.fwrite(handle, data)
        finally:
            self.fclose(handle)


# ---------------------------------------------------------------------------
# High-level native services
# ---------------------------------------------------------------------------

def _lockdown(udid: str | None = None, timeout: float = 8.0) -> LockdownClient:
    return LockdownClient(udid, timeout=timeout)


def list_udids(timeout: float = 6.0) -> list[str]:
    return [d.serial for d in list_devices(timeout=timeout) if d.serial]


def read_device_values(keys: Iterable[str], udid: str | None = None,
                       timeout: float = 8.0) -> dict[str, str]:
    wanted = [str(k) for k in keys]
    out: dict[str, str] = {}
    with _lockdown(udid, timeout) as client:
        all_values = client.get_value() or {}
        if not isinstance(all_values, dict):
            all_values = {}
        for key in wanted:
            value = all_values.get(key)
            if value is None:
                value = client.get_value(key)
            if value is not None and not isinstance(value, (dict, list, bytes, bytearray)):
                out[key] = str(value)
    return out


@contextlib.contextmanager
def afc_service(udid: str | None = None, service: str = SERVICE_AFP,
                timeout: float = 8.0) -> Iterator[AfcClient]:
    """Yield an AfcClient bound to an arbitrary AFC service (afc or afc2)."""
    with _lockdown(udid, timeout) as client:
        with client.start_service(service, require_tls=False) as svc:
            with AfcClient(svc) as afc:
                yield afc


def afc_put(udid: str | None, local_path: str, remote_path: str,
            timeout: float = 8.0) -> None:
    payload = Path(local_path).read_bytes()
    with _lockdown(udid, timeout) as client:
        with client.start_service(SERVICE_AFP, require_tls=False) as service:
            with AfcClient(service) as afc:
                if remote_path.startswith(PUBLIC_STAGING_DIR + "/"):
                    afc.makedirs(PUBLIC_STAGING_DIR)
                afc.set_file_contents(remote_path, payload)


def afc_remove(udid: str | None, remote_path: str, timeout: float = 8.0) -> bool:
    with _lockdown(udid, timeout) as client:
        with client.start_service(SERVICE_AFP, require_tls=False) as service:
            with AfcClient(service) as afc:
                return afc.remove(remote_path)


def afc_listdir(udid: str | None, remote_path: str, timeout: float = 8.0) -> list[str]:
    with _lockdown(udid, timeout) as client:
        with client.start_service(SERVICE_AFP, require_tls=False) as service:
            with AfcClient(service) as afc:
                return afc.listdir(remote_path)


def _diagnostics_request(udid: str | None, payload: dict[str, Any],
                         timeout: float = 10.0) -> dict[str, Any]:
    with _lockdown(udid, timeout) as client:
        with client.start_service(SERVICE_DIAGNOSTICS) as service:
            return service.send_recv_plist(payload)


def diagnostics_mobilegestalt(udid: str | None, keys: Iterable[str],
                              timeout: float = 10.0) -> dict[str, Any]:
    key_list = [str(k) for k in keys]
    response = _diagnostics_request(
        udid, {"Request": "MobileGestalt", "MobileGestaltKeys": key_list}, timeout)
    if response.get("Status") not in (None, "Success"):
        raise AppleNativeError(f"Diagnostics MobileGestalt failed: {response.get('Status')}")
    diagnostics = response.get("Diagnostics") or {}
    gestalt = diagnostics.get("MobileGestalt") if isinstance(diagnostics, dict) else None
    if not isinstance(gestalt, dict):
        raise AppleNativeError("Diagnostics response did not include MobileGestalt values.")
    if gestalt.get("Status") not in (None, "Success"):
        raise AppleNativeError(f"Diagnostics MobileGestalt failed: {gestalt.get('Status')}")
    return gestalt


def diagnostics_restart(udid: str | None, timeout: float = 10.0) -> dict[str, Any]:
    response = _diagnostics_request(udid, {"Request": "Restart"}, timeout)
    if response.get("Status") not in (None, "Success"):
        raise AppleNativeError(f"Diagnostics restart failed: {response.get('Status')}")
    return response


def _installer_request(udid: str | None, payload: dict[str, Any],
                       timeout: float = 120.0) -> dict[str, Any]:
    with _lockdown(udid, timeout) as client:
        with client.start_service(SERVICE_INSTALLATION) as service:
            return service.send_recv_plist(payload)


def installed_app_bundle_ids(udid: str | None, timeout: float = 20.0) -> list[str]:
    with _lockdown(udid, timeout) as client:
        with client.start_service(SERVICE_INSTALLATION) as service:
            service.send_plist({"Command": "Lookup", "ClientOptions": {"ApplicationType": "All"}})
            response = service.recv_plist()
            result = response.get("LookupResult")
            if not isinstance(result, dict):
                return []
            return sorted(str(k) for k in result.keys())


def install_ipa(udid: str | None, ipa_path: str,
                progress_cb: Callable[[int, str], None] | None = None,
                timeout: float = 300.0) -> list[dict[str, Any]]:
    ipa_bytes = Path(ipa_path).read_bytes()
    if not ipa_bytes:
        raise AppleNativeError(f"IPA is empty: {ipa_path}")
    with _lockdown(udid, timeout) as client:
        with client.start_service(SERVICE_AFP, require_tls=False) as afc_service:
            with AfcClient(afc_service) as afc:
                afc.makedirs(PUBLIC_STAGING_DIR)
                afc.set_file_contents(REMOTE_STAGED_IPA, ipa_bytes)
        with client.start_service(SERVICE_INSTALLATION) as installer:
            installer.send_plist({"Command": "Install", "ClientOptions": {},
                                  "PackagePath": REMOTE_STAGED_IPA})
            messages: list[dict[str, Any]] = []
            deadline = time.monotonic() + timeout
            while True:
                if time.monotonic() > deadline:
                    raise AppleNativeError("Installation timed out.")
                response = installer.recv_plist()
                messages.append(response)
                error = response.get("Error")
                if error:
                    desc = response.get("ErrorDescription") or response.get("ErrorDetail") or ""
                    raise AppleNativeError(f"{error}: {desc}".strip().rstrip(":"))
                percent = response.get("PercentComplete")
                if percent is not None and progress_cb:
                    try:
                        progress_cb(int(percent), f"Installing {Path(ipa_path).name}")
                    except Exception:
                        pass
                status = response.get("Status")
                if status == "Complete":
                    return messages
                if status in {"Failed", "Cancelled"}:
                    raise AppleNativeError(f"Installation {status}: {response}")


def _plist_data_bytes(value: Any) -> bytes:
    """Serialize a plist value as XML bytes (libimobiledevice plist_data_from_plist)."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return plistlib.dumps(value, fmt=plistlib.FMT_XML)


def _mobileactivation_command(udid: str | None, command: str, value: Any = None,
                              timeout: float = 15.0, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"Command": command}
    if value is not None:
        payload["Value"] = value
    for key, extra_value in extra.items():
        if extra_value is not None:
            payload[key] = extra_value
    with _lockdown(udid, timeout) as client:
        with client.start_service(SERVICE_MOBILEACTIVATION) as service:
            response = service.send_recv_plist(payload)
    if response.get("Error"):
        raise AppleNativeError(f"{command} failed: {response.get('Error')}")
    return response


def activation_state(udid: str | None, timeout: float = 10.0) -> str:
    try:
        response = _mobileactivation_command(udid, "GetActivationStateRequest", timeout=timeout)
        value = response.get("Value")
        if value:
            return str(value)
    except AppleNativeError:
        pass
    with _lockdown(udid, timeout) as client:
        return str(client.get_value("ActivationState") or "")


def deactivate_mobileactivation(udid: str | None, timeout: float = 15.0) -> tuple[bool, str, int]:
    try:
        response = _mobileactivation_command(udid, "DeactivateRequest", timeout=timeout)
    except Exception as exc:
        return False, f"mobileactivation DeactivateRequest failed: {exc}", -1
    result = response.get("Result")
    if result not in (None, "Success", True):
        return False, f"mobileactivation DeactivateRequest returned {result!r}.", 1
    return True, "mobileactivation DeactivateRequest returned SUCCESS.", 0


def create_activation_session_info(udid: str | None) -> Any:
    response = _mobileactivation_command(udid, "CreateTunnel1SessionInfoRequest")
    return response.get("Value")


def create_activation_info_with_session(udid: str | None, handshake_response: Any) -> Any:
    # libimobiledevice serializes the handshake response plist to XML bytes and
    # sends it as Value for CreateTunnel1ActivationInfoRequest.
    value = _plist_data_bytes(handshake_response)
    response = _mobileactivation_command(udid, "CreateTunnel1ActivationInfoRequest", value)
    return response.get("Value")


def handle_activation_record(udid: str | None, record: dict[str, Any]) -> None:
    _mobileactivation_command(udid, "HandleActivationInfoRequest", record)


def activate_with_session(udid: str | None, record: dict[str, Any],
                          handshake_response: Any, timeout: float = 20.0) -> dict[str, Any]:
    """Send HandleActivationInfoWithSessionRequest (libimobiledevice-compatible)."""
    response = _mobileactivation_command(
        udid,
        "HandleActivationInfoWithSessionRequest",
        _plist_data_bytes(record),
        timeout=timeout,
        ActivationResponseHeaders=handshake_response,
    )
    return response


def post_sliver_activation(service_url: str, udid: str, activation_info: dict[str, Any],
                           timeout: float = 30.0) -> dict[str, Any]:
    """POST an activation request to a sliver.php-compatible endpoint.

    Returns the ``activation-record`` dictionary from the ``text/x-apple-plist``
    protocol block in the HTML response.
    """
    import base64
    import urllib.parse
    import urllib.request

    inner = plistlib.dumps(activation_info, fmt=plistlib.FMT_XML)
    outer = plistlib.dumps({"activation-info": inner}, fmt=plistlib.FMT_XML)
    form = urllib.parse.urlencode({"activation-info-base64": base64.b64encode(outer).decode("ascii")})
    req = urllib.request.Request(
        service_url, data=form.encode("ascii"), method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "User-Agent": "iOS Device Activator (MobileActivation-20 built on Jan 15 2012 at 19:07:28)",
                 "Accept": "application/xml"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        html = resp.read().decode("utf-8", errors="replace")
    start = html.find("<plist version=\"1.0\">")
    if start < 0:
        raise AppleNativeError("Activation server response did not contain a protocol plist.")
    end = html.find("</plist>", start)
    if end < 0:
        raise AppleNativeError("Activation server protocol plist is incomplete.")
    protocol = plistlib.loads(html[start:end + len("</plist>")].encode("utf-8"))
    node = None
    if isinstance(protocol, dict):
        node = protocol.get("iphone-activation") or protocol.get("device-activation")
    record = node.get("activation-record") if isinstance(node, dict) else None
    if not isinstance(record, dict):
        raise AppleNativeError("Activation server response did not include an activation record.")
    return record


def activate_a4_tethered(udid: str | None, service_url: str,
                         progress_cb: Callable[[int, str], None] | None = None) -> dict[str, Any]:
    """Native equivalent of the classic ideviceactivation activate flow."""
    if progress_cb:
        progress_cb(25, "Reading device activation info")
    with _lockdown(udid) as client:
        values = dict(client.all_values or {})
        serial = str(values.get("SerialNumber") or client.get_value("SerialNumber") or "")
        udid_value = str(values.get("UniqueDeviceID") or client.udid or "")
        device_class = str(values.get("DeviceClass") or "iPhone")
        product_version = str(values.get("ProductVersion") or "")
        activation_randomness = str(values.get("ActivationRandomness") or
                                    os.urandom(8).hex().upper())
        activation_info: dict[str, Any] = {
            "ActivationRandomness": activation_randomness,
            "DeviceClass": device_class,
            "SerialNumber": serial,
            "UniqueDeviceID": udid_value,
            "ProductVersion": product_version,
        }
        for info_key, value_key in (
            ("InternationalMobileEquipmentIdentity", "InternationalMobileEquipmentIdentity"),
            ("MobileEquipmentIdentifier", "MobileEquipmentIdentifier"),
        ):
            value = values.get(value_key)
            if value and str(value).strip():
                activation_info[info_key] = str(value)
        if progress_cb:
            progress_cb(45, "Sending activation request")
        record = post_sliver_activation(service_url, udid_value, activation_info)
        if progress_cb:
            progress_cb(70, "Installing activation record")
        activated = False
        try:
            client.activate_record(record)
            activated = True
        except AppleNativeError:
            pass
        if not activated:
            try:
                handle_activation_record(udid_value, record)
                activated = True
            except AppleNativeError:
                pass
        if not activated:
            raise AppleNativeError("Device rejected the activation record.")
        client.set_value(True, key="ActivationStateAcknowledged")
        if progress_cb:
            progress_cb(90, "Checking activation state")
        try:
            state = str(client._request("GetValue", {"Key": "ActivationState"}).get("Value") or "")
        except Exception:
            state = ""
    if not state:
        try:
            state = activation_state(udid)
        except Exception:
            state = ""
    return {"aggregate": "Successfully activated device.", "state": state,
            "activation_record_keys": sorted(record.keys())}
