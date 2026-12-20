"""Local ``checkm8wifi.php`` backend that serves a valid 1140-byte ``IC-Info.sisv``.

``IC-Info.sisv`` is extracted from Apple-issued ``FairPlayKeyData`` inside an
activation record (AR2SISV: decode the ``-----BEGIN CONTAINER-----`` bytes,
base64-decode the inner payload, expect 1140 bytes). This module can load:

* a raw 1140-byte ``IC-Info.sisv`` file;
* an ``activation_record.plist`` (XML or binary plist) containing
  ``FairPlayKeyData``;
* the bundled ``assets/apple_bypass/sliver_record.json`` (default when no
  override file is provided).

It then runs a tiny HTTP server on ``0.0.0.0:<port>`` answering
``GET /checkm8wifi.php?ucid=..&udid=..`` with the binary file so the device's
itunesstored download pipeline can fetch it over the local network.
"""
from __future__ import annotations

import base64
import json
import plistlib
import re
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from turboflash.core.paths import resource_path

SLIVER_RECORD_RELATIVE = ("assets", "apple_bypass", "sliver_record.json")
IC_INFO_SIZE = 1140
DEFAULT_IC_INFO_PORT = 18080
IC_INFO_PATH = "/checkm8wifi.php"
_CONTAINER_RE = re.compile(r"-----BEGIN CONTAINER-----(.*?)-----END CONTAINER-----", re.DOTALL)


def extract_ic_info_from_activation_record(record: dict[str, Any] | bytes) -> bytes:
    """Derive the 1140-byte ``IC-Info.sisv`` from an activation-record dict/plist."""
    if isinstance(record, (bytes, bytearray)):
        raw = bytes(record)
        if raw.startswith(b"bplist"):
            record = plistlib.loads(raw)
        else:
            text = raw.decode("utf-8", errors="ignore").lstrip()
            if text.startswith("<dict"):
                raw = b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0">' + raw + b"</plist>"
            record = plistlib.loads(raw)
    if not isinstance(record, dict):
        raise ValueError("activation record is not a plist dictionary.")
    fp = None
    if "FairPlayKeyData" in record:
        fp = record["FairPlayKeyData"]
    else:
        for value in record.values():
            if isinstance(value, dict) and "FairPlayKeyData" in value:
                fp = value["FairPlayKeyData"]
                break
    if fp is None:
        raise ValueError("activation record has no FairPlayKeyData key.")
    if isinstance(fp, str):
        fp_bytes = fp.encode("utf-8")
    elif isinstance(fp, (bytes, bytearray)):
        fp_bytes = bytes(fp)
    else:
        raise ValueError("unsupported FairPlayKeyData type.")
    return _extract_ic_info_from_fairplay(fp_bytes)


def _extract_ic_info_from_fairplay(fp_bytes: bytes) -> bytes:
    """Decode FairPlayKeyData container bytes into the 1140-byte IC-Info.sisv."""
    # Plist <data> values are raw container bytes; JSON stores base64 text.
    text = fp_bytes.decode("latin1", errors="ignore")
    if "-----BEGIN CONTAINER-----" not in text:
        try:
            decoded = base64.b64decode("".join(text.split()), validate=False).decode("latin1")
            if "-----BEGIN CONTAINER-----" in decoded:
                text = decoded
        except Exception:
            pass
    m = _CONTAINER_RE.search(text.replace("\r", ""))
    if m:
        inner_b64 = "".join(m.group(1).split())
    else:
        inner_b64 = "".join(text.split())
    try:
        payload = base64.b64decode(inner_b64, validate=False)
    except Exception as exc:
        raise ValueError(f"could not base64-decode FairPlayKeyData container: {exc}") from exc
    if len(payload) != IC_INFO_SIZE:
        raise ValueError(f"IC-Info.sisv must be {IC_INFO_SIZE} bytes, got {len(payload)}.")
    return payload


def load_ic_info_bytes(path: str | Path | None = None) -> tuple[bytes, str]:
    """Load IC-Info.sisv bytes and return (bytes, source description)."""
    if path:
        source = Path(path)
        data = source.read_bytes()
        if len(data) == IC_INFO_SIZE and not data.lstrip().startswith((b"bplist", b"<", b"{")):
            return data, str(source)
        if source.suffix.lower() == ".json":
            obj = json.loads(data.decode("utf-8"))
            if isinstance(obj, dict) and obj.get("fairplay_key_data_b64"):
                fp = base64.b64decode(str(obj["fairplay_key_data_b64"]))
                return _extract_ic_info_from_fairplay(fp), str(source)
        try:
            return extract_ic_info_from_activation_record(data), str(source)
        except Exception:
            if len(data) == IC_INFO_SIZE:
                return data, str(source)
            raise
    record_path = resource_path(*SLIVER_RECORD_RELATIVE)
    obj = json.loads(record_path.read_text(encoding="utf-8"))
    fp = base64.b64decode(str(obj["fairplay_key_data_b64"]))
    return _extract_ic_info_from_fairplay(fp), f"{record_path} (bundled static record)"


def detect_lan_ip() -> str:
    """Best-effort LAN IPv4 address for a device on the same network."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        try:
            sock.close()
        except Exception:
            pass


class LocalICInfoServer:
    """Context-managed HTTP server exposing ``/checkm8wifi.php``."""

    def __init__(self, ic_info: bytes, host: str = "0.0.0.0", port: int = DEFAULT_IC_INFO_PORT,
                 log_cb=None):
        if len(ic_info) != IC_INFO_SIZE:
            raise ValueError(f"IC-Info.sisv must be {IC_INFO_SIZE} bytes, got {len(ic_info)}.")
        self.ic_info = bytes(ic_info)
        self.host = host
        self.requested_port = int(port)
        self.log_cb = log_cb
        self.port = 0
        self.request_count = 0
        self.requests: list[dict[str, str]] = []
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{IC_INFO_PATH}"

    def service_base(self, advertise_host: str | None = None) -> str:
        host = advertise_host or detect_lan_ip()
        return f"http://{host}:{self.port}/"

    def start(self) -> LocalICInfoServer:
        if self._httpd is not None:
            return self
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):  # noqa: A003 - stdlib signature
                if owner.log_cb:
                    try:
                        owner.log_cb(f"ic-info server: {fmt % args}")
                    except Exception:
                        pass

            def _send(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802 - stdlib naming
                parsed = urllib.parse.urlsplit(self.path)
                if parsed.path != IC_INFO_PATH:
                    self._send(404, b"not found", "text/plain; charset=utf-8")
                    return
                query = urllib.parse.parse_qs(parsed.query)
                record = {k: (v[0] if v else "") for k, v in query.items()}
                owner.request_count += 1
                owner.requests.append(record)
                if owner.log_cb:
                    try:
                        owner.log_cb(
                            f"ic-info server: served {len(owner.ic_info)} bytes to "
                            f"uc={record.get('ucid', '')} udid={record.get('udid', '')}")
                    except Exception:
                        pass
                self._send(200, owner.ic_info, "application/octet-stream")

        try:
            self._httpd = ThreadingHTTPServer((self.host, self.requested_port), Handler)
        except OSError:
            raise
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1},
                                        daemon=True, name="turboflash-icinfo")
        self._thread.start()
        if self.log_cb:
            try:
                self.log_cb(f"IC-Info local backend listening on {self.url} (LAN base {self.service_base()})")
            except Exception:
                pass
        return self

    def stop(self) -> None:
        httpd = self._httpd
        self._httpd = None
        if httpd is not None:
            try:
                httpd.shutdown()
            except Exception:
                pass
            try:
                httpd.server_close()
            except Exception:
                pass
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=2)

    def __enter__(self) -> LocalICInfoServer:
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
