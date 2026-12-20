"""Built-in localhost ``sliver.php`` activation server for A4 tethered devices.

The wire behavior mirrors the public ``gothrave/sliver`` ``sliverPHP/sliver.php``
script: accept the ``activation-info`` / ``activation-info-base64`` POST from
``ideviceactivation``, parse the nested activation request plist, build and
sign the two account-token plists, and return the HTML page containing the
``text/x-apple-plist`` protocol payload with the static activation record.

The static record blobs live in ``assets/apple_bypass/sliver_record.json``.
Only the RSA/SHA-1 signature over the per-request account token is computed at
runtime.
"""
from __future__ import annotations

import base64
import json
import threading
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from turboflash.core.paths import resource_path

SLIVER_RECORD_RELATIVE = ("assets", "apple_bypass", "sliver_record.json")
SLIVER_DEFAULT_HOST = "127.0.0.1"
SLIVER_PATH = "/sliver.php"


def load_sliver_record(record_path: str | Path | None = None) -> dict[str, str]:
    """Load the static activation-record blobs used by the sliver response."""
    path = Path(record_path) if record_path else resource_path(*SLIVER_RECORD_RELATIVE)
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    required = ("rsa_private_key_pem", "fairplay_key_data_b64", "account_token_certificate_b64",
                "device_certificate_b64", "wildcard_ticket_b64")
    missing = [key for key in required if not data.get(key)]
    if missing:
        raise ValueError(f"sliver_record.json missing fields: {', '.join(missing)}")
    return {key: str(data[key]) for key in required}


def _decode_b64_text(text: str) -> bytes:
    return base64.b64decode("".join((text or "").split()), validate=False)


def _first_plist_dict(xml_bytes: bytes) -> ET.Element:
    root = ET.fromstring(xml_bytes)
    for elem in root.iter("dict"):
        return elem
    raise ValueError("no <dict> element found in activation plist")


def _dict_string_values(dict_elem: ET.Element) -> dict[str, str]:
    values: dict[str, str] = {}
    children = list(dict_elem)
    for index in range(0, len(children) - 1, 2):
        key_elem = children[index]
        value_elem = children[index + 1]
        if key_elem.tag != "key":
            continue
        key = key_elem.text or ""
        values[key] = value_elem.text or ""
    return values


def parse_activation_info(raw_request: bytes) -> dict[str, str]:
    """Parse the activation request posted by ``ideviceactivation``.

    The outer plist contains a base64-encoded inner activation request plist in
    a ``<data>`` element; the inner ``<dict>`` supplies ActivationRandomness,
    DeviceClass, SerialNumber, UniqueDeviceID, IMEI/MEID and ProductVersion.
    """
    outer = _first_plist_dict(raw_request)
    encoded = None
    for elem in outer.iter("data"):
        if elem.text and "".join(elem.text.split()):
            encoded = elem.text
            break
    if encoded is None:
        # Be tolerant of clients that post the inner plist directly.
        return _dict_string_values(outer)
    inner_bytes = _decode_b64_text(encoded)
    inner = _first_plist_dict(inner_bytes)
    return _dict_string_values(inner)


def validate_activation_info(info: dict[str, str]) -> str | None:
    """Return sliver's text error for implausible SerialNumber/UDID lengths."""
    serial = info.get("SerialNumber", "")
    udid = info.get("UniqueDeviceID", "")
    if len(serial) > 12:
        return "Hmmm something isn't right don't ya think?"
    if len(serial) < 11:
        return "Hmmm something isn't right dont ya think?"
    if len(udid) < 40:
        return "Hmmm something isn't right don't ya think?"
    if len(udid) > 40:
        return "Hmmm something isn't right don't ya think?"
    return None


def build_account_token(info: dict[str, str], wildcard_ticket: str, *, include_wildcard: bool) -> str:
    """Build the NeXTSTEP-style account token plist text signed by the server."""
    parts = ["{"]
    if "InternationalMobileEquipmentIdentity" in info:
        parts.append(f'\n\t"InternationalMobileEquipmentIdentity" = "{escape(info.get("InternationalMobileEquipmentIdentity", ""))}";')
    if "MobileEquipmentIdentifier" in info:
        parts.append(f'\n\t"MobileEquipmentIdentifier" = "{escape(info.get("MobileEquipmentIdentifier", ""))}";')
    parts += [
        '\n\t"ActivityURL" = "https://albert.apple.com/deviceservices/activity";',
        f'\n\t"ActivationRandomness" = "{escape(info.get("ActivationRandomness", ""))}";',
        f'\n\t"UniqueDeviceID" = "{escape(info.get("UniqueDeviceID", ""))}";',
        f'\n\t"SerialNumber" = "{escape(info.get("SerialNumber", ""))}";',
        '\n\t"CertificateURL" = "https://albert.apple.com/deviceservices/certifyMe";',
    ]
    if include_wildcard:
        parts.append('\n\t"PhoneNumberNotificationURL" = "https://albert.apple.com/deviceservices/phoneHome";')
        parts.append(f'\n\t"WildcardTicket" = "{escape(wildcard_ticket)}";')
    parts.append("\n}\n")
    return "".join(parts)


def sign_account_token(token_text: str, private_key_pem: str) -> str:
    """Sign the account token with RSA PKCS#1 v1.5 / SHA-1 (PHP openssl_sign default)."""
    key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("sliver_record RSA private key is not an RSA key.")
    signature = key.sign(token_text.encode("utf-8"), padding.PKCS1v15(), hashes.SHA1())
    return base64.b64encode(signature).decode("ascii")


def build_sliver_response(info: dict[str, str], record: dict[str, str]) -> bytes:
    """Build the HTML + embedded protocol plist response returned by sliver.php."""
    token_text = build_account_token(info, record["wildcard_ticket_b64"], include_wildcard=True)
    token_b64 = base64.b64encode(token_text.encode("utf-8")).decode("ascii")
    signature_b64 = sign_account_token(token_text, record["rsa_private_key_pem"])
    activation_key = "iphone-activation" if info.get("DeviceClass") == "iPhone" else "device-activation"
    html = (
        '<!DOCTYPE html><html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8" />'
        '<meta name="keywords" content="iTunes Store" /><meta name="description" content="iTunes Store" />'
        '<title>iPhone Activation</title>'
        '<link href="http://static.ips.apple.com/ipa_itunes/stylesheets/shared/common-min.css" charset="utf-8" rel="stylesheet" />'
        '<link href="http://static.ips.apple.com/deviceservices/stylesheets/styles.css" charset="utf-8" rel="stylesheet" />'
        '<link href="http://static.ips.apple.com/ipa_itunes/stylesheets/pages/IPAJingleEndPointErrorPage-min.css" charset="utf-8" rel="stylesheet" />'
        '<link href="resources/auth_styles.css" charset="utf-8" rel="stylesheet" />'
        '<script id="protocol" type="text/x-apple-plist">\n'
        '<plist version="1.0">\n'
        "\t<dict>\n"
        f"\t\t<key>{activation_key}</key>\n"
        "\t\t<dict>\n"
        "\t\t\t<key>activation-record</key>\n"
        "\t\t\t<dict>\n"
        f"\t\t\t\t<key>FairPlayKeyData</key>\n\t\t\t\t<data>{record['fairplay_key_data_b64']}</data>\n"
        f"\t\t\t\t<key>AccountTokenCertificate</key>\n\t\t\t\t<data>{record['account_token_certificate_b64']}</data>\n"
        f"\t\t\t\t<key>DeviceCertificate</key>\n\t\t\t\t<data>{record['device_certificate_b64']}</data>\n"
        f"\t\t\t\t<key>AccountTokenSignature</key>\n\t\t\t\t<data>{signature_b64}</data>\n"
        f"\t\t\t\t<key>AccountToken</key>\n\t\t\t\t<data>{token_b64}</data>\n"
        "\t\t\t</dict>\n"
        "\t\t\t<key>unbrick</key>\n\t\t\t<true/>\n"
        "\t\t\t<key>show-settings</key>\n\t\t\t<true/>\n"
        "\t\t</dict>\n"
        "\t</dict>\n"
        "</plist>\n"
        "</script><script>var protocolElement = document.getElementById(\"protocol\");"
        "var protocolContent = protocolElement.innerText;iTunes.addProtocol(protocolContent);</script></head>\n"
        "</html>"
    )
    return html.encode("utf-8")


def handle_sliver_post(form: dict[str, list[str]], raw_body: bytes = b"",
                       record: dict[str, str] | None = None) -> tuple[int, bytes, str]:
    """Return (status, body, content_type) for a sliver.php POST request."""
    record = record or load_sliver_record()
    raw_xml: bytes | None = None
    values_b64 = form.get("activation-info-base64")
    values_plain = form.get("activation-info")
    try:
        if values_b64 and values_b64[0].strip():
            raw_xml = _decode_b64_text(values_b64[0])
        elif values_plain and values_plain[0].strip():
            raw_xml = values_plain[0].encode("utf-8")
        elif raw_body.strip().startswith(b"<"):
            raw_xml = raw_body
    except Exception:
        raw_xml = None
    if not raw_xml:
        return 200, b"make sure device is connected", "text/plain; charset=utf-8"
    try:
        info = parse_activation_info(raw_xml)
    except Exception:
        return 200, b"make sure device is connected", "text/plain; charset=utf-8"
    error = validate_activation_info(info)
    if error:
        return 200, error.encode("utf-8"), "text/plain; charset=utf-8"
    try:
        response = build_sliver_response(info, record)
    except Exception as exc:  # pragma: no cover - defensive
        return 500, f"sliver error: {exc}".encode(), "text/plain; charset=utf-8"
    return 200, response, "text/html; charset=utf-8"


class LocalSliverServer:
    """Context-managed localhost HTTP server exposing ``/sliver.php``."""

    def __init__(self, host: str = SLIVER_DEFAULT_HOST, port: int = 0,
                 record_path: str | Path | None = None, log_cb=None):
        self.host = host
        self.requested_port = int(port)
        self.record_path = record_path
        self.log_cb = log_cb
        self.record: dict[str, str] | None = None
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0
        self.request_count = 0
        self.last_info: dict[str, str] = {}

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{SLIVER_PATH}"

    def start(self) -> LocalSliverServer:
        if self._httpd is not None:
            return self
        self.record = load_sliver_record(self.record_path)
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):  # noqa: A003 - stdlib signature
                if owner.log_cb:
                    try:
                        owner.log_cb(f"sliver: {fmt % args}")
                    except Exception:
                        pass

            def _send(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):  # noqa: N802 - stdlib naming
                path = urllib.parse.urlsplit(self.path).path
                if path != SLIVER_PATH:
                    self._send(404, b"not found", "text/plain; charset=utf-8")
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    length = 0
                if length < 0 or length > 2 * 1024 * 1024:
                    self._send(413, b"request too large", "text/plain; charset=utf-8")
                    return
                raw_body = self.rfile.read(length) if length else b""
                content_type = (self.headers.get("Content-Type") or "").lower()
                form: dict[str, list[str]] = {}
                if "application/x-www-form-urlencoded" in content_type or not raw_body.strip().startswith(b"<"):
                    try:
                        form = urllib.parse.parse_qs(raw_body.decode("utf-8", errors="replace"),
                                                     keep_blank_values=True)
                    except Exception:
                        form = {}
                owner.request_count += 1
                try:
                    values_b64 = form.get("activation-info-base64")
                    values_plain = form.get("activation-info")
                    if values_b64 and values_b64[0].strip():
                        owner.last_info = parse_activation_info(_decode_b64_text(values_b64[0]))
                    elif values_plain and values_plain[0].strip():
                        owner.last_info = parse_activation_info(values_plain[0].encode("utf-8"))
                    elif raw_body.strip().startswith(b"<"):
                        owner.last_info = parse_activation_info(raw_body)
                    else:
                        owner.last_info = {}
                except Exception:
                    owner.last_info = {}
                status, body, resp_type = handle_sliver_post(form, raw_body, owner.record)
                self._send(status, body, resp_type)

            def do_GET(self):  # noqa: N802 - stdlib naming
                path = urllib.parse.urlsplit(self.path).path
                if path == SLIVER_PATH:
                    self._send(200, b"make sure device is connected", "text/plain; charset=utf-8")
                else:
                    self._send(404, b"not found", "text/plain; charset=utf-8")

        self._httpd = ThreadingHTTPServer((self.host, self.requested_port), Handler)
        self._httpd.daemon_threads = True
        self.port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.1},
                                        daemon=True, name="turboflash-sliver")
        self._thread.start()
        if self.log_cb:
            try:
                self.log_cb(f"Local sliver.php server listening on {self.url}")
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

    def __enter__(self) -> LocalSliverServer:
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
