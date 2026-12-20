import base64
import struct
from collections import deque

import pytest

from turboflash.device.adb import (
    A_AUTH,
    A_CLSE,
    A_CNXN,
    A_OKAY,
    A_OPEN,
    A_STLS,
    A_WRTE,
    ADB_AUTH_RSAPUBLICKEY,
    ADB_AUTH_SIGNATURE,
    ADB_AUTH_TOKEN,
    SHA1_DIGESTINFO,
    AdbClient,
    AdbConnection,
    AdbError,
    AdbFramingError,
    AdbKey,
    AdbTimeout,
    AdbUnauthorized,
    pack_adb_message,
)
from turboflash.device.fastboot import FastbootClient, FastbootConnection, FastbootError, parse_fastboot_status
from turboflash.device.usb_common import is_usb_timeout

# ---------------------------------------------------------------------------
# Fake Fastboot USB device
# ---------------------------------------------------------------------------

class FakeFastbootTransport:
    def __init__(self, serial="FB123", unlocked="no", edl_ok=False, max_download=0x10000000,
                 fail_flash=False, fail_erase=False, fail_oem_first=True):
        self.serial = serial
        self.vars = {
            "unlocked": unlocked, "secure": "yes", "product": "testprod",
            "serialno": serial, "current-slot": "a", "slot-count": "2",
            "max-download-size": hex(max_download), "partition-size:boot": "0x100000",
        }
        self.edl_ok = edl_ok
        self.max_download = max_download
        self.fail_flash = fail_flash
        self.fail_erase = fail_erase
        self.fail_oem_first = fail_oem_first
        self.packets: deque[bytes] = deque()
        self.commands: list[str] = []
        self.partitions: dict[str, bytes] = {}
        self.unlocked = unlocked
        self.download_size = 0
        self.download_data = bytearray()
        self.download_expected = 0
        self.opened = False
        self.closed = False
        self.received: list[bytes] = []

    def open(self):
        self.opened = True

    def close(self):
        self.closed = True

    def _queue(self, prefix: bytes, payload: bytes = b""):
        self.packets.append(prefix + payload)

    def read(self, size, timeout_ms=1000):
        if not self.packets:
            return b""
        pkt = self.packets.popleft()
        if len(pkt) > size:
            self.packets.appendleft(pkt[size:])
            return pkt[:size]
        return pkt

    def write(self, data, timeout_ms=5000):
        data = bytes(data)
        if not data:
            return
        if self.download_expected:
            self.received.append(data)
            self.download_data.extend(data)
            if len(self.download_data) >= self.download_expected:
                self.download_expected = 0
                self._queue(b"OKAY")
            return
        cmd = data.decode("ascii")
        self.commands.append(cmd)
        if cmd.startswith("getvar:"):
            key = cmd.split(":", 1)[1]
            if key == "all":
                for k, v in self.vars.items():
                    self._queue(b"INFO", f"{k}: {v}".encode())
                self._queue(b"OKAY")
            elif key == "has-slot:boot":
                self._queue(b"OKAY", b"yes")
            elif key == "has-slot:frp":
                self._queue(b"OKAY", b"no")
            else:
                self._queue(b"OKAY", self.vars.get(key, "").encode())
        elif cmd.startswith("download:"):
            expected = int(cmd.split(":", 1)[1], 16)
            if expected > self.max_download:
                self._queue(b"FAIL", b"data too large")
                return
            self.download_expected = expected
            self.download_size = expected
            self.download_data = bytearray()
            self._queue(b"DATA", f"{expected:08x}".encode())
        elif cmd.startswith("flash:"):
            part = cmd.split(":", 1)[1]
            if self.fail_flash:
                self._queue(b"FAIL", b"Device is locked. Cannot flash images")
                return
            self._queue(b"INFO", b"Writing partition")
            self.partitions[part] = bytes(self.download_data)
            self._queue(b"OKAY")
        elif cmd.startswith("erase:"):
            part = cmd.split(":", 1)[1]
            if self.fail_erase:
                self._queue(b"FAIL", b"Erase is not allowed")
                return
            self.partitions.pop(part, None)
            self._queue(b"OKAY")
        elif cmd.startswith("oem edl"):
            if not self.edl_ok:
                self._queue(b"FAIL", b"unknown command")
            else:
                self._queue(b"OKAY")
        elif cmd.startswith("oem reboot-edl"):
            if self.edl_ok:
                self._queue(b"OKAY")
            else:
                self._queue(b"FAIL", b"unknown command")
        elif cmd.startswith("oem unlock"):
            self._queue(b"FAIL", b"Command not allowed")
        elif cmd.startswith("oem "):
            self._queue(b"OKAY")
        elif cmd.startswith("flashing get_unlock_ability"):
            self._queue(b"INFO", b"get_unlock_ability: 0")
            self._queue(b"OKAY")
        elif cmd == "flashing unlock":
            self._queue(b"INFO", b"Unlocking bootloader...")
            self._queue(b"FAIL", b"oem unlock is not allowed")
        elif cmd.startswith("flashing "):
            self._queue(b"OKAY")
        elif cmd == "reboot-edl":
            if self.edl_ok:
                self._queue(b"OKAY")
            else:
                self._queue(b"FAIL", b"unknown command")
        elif cmd.startswith("reboot"):
            self._queue(b"OKAY")
        else:
            self._queue(b"FAIL", b"unknown command")


# ---------------------------------------------------------------------------
# Fake ADB USB device
# ---------------------------------------------------------------------------

class FakeAdbTransport:
    def __init__(self, serial="ADB123", accept_signature=True, props=None):
        self.serial = serial
        self.accept_signature = accept_signature
        self.props = {
            "ro.product.model": "TestModel",
            "ro.product.name": "testprod",
            "ro.product.device": "testdev",
            "ro.serialno": serial,
        }
        if props:
            self.props.update(props)
        self.out = bytearray()
        self.inbuf = bytearray()
        self.connected = False
        self.token = b"\x11" * 20
        self.signatures: list[bytes] = []
        self.public_key_payload = b""
        self.services: list[str] = []
        self.opened = False
        self.closed = False
        self.banner = (
            b"device::ro.product.name=testprod;ro.product.model=TestModel;"
            b"ro.product.device=testdev;features=cmd,stat_v2\x00"
        )

    def open(self):
        self.opened = True

    def close(self):
        self.closed = True

    def read(self, size, timeout_ms=1000):
        take = min(size, len(self.out))
        data = bytes(self.out[:take])
        del self.out[:take]
        return data

    def write(self, data, timeout_ms=5000):
        self.inbuf.extend(bytes(data))
        while len(self.inbuf) >= 24:
            command, arg0, arg1, length, _csum, magic = struct.unpack_from("<6I", self.inbuf, 0)
            if len(self.inbuf) < 24 + length:
                return
            payload = bytes(self.inbuf[24:24 + length])
            del self.inbuf[:24 + length]
            self._handle(command, arg0, arg1, payload)

    def _send(self, command, arg0, arg1, payload=b""):
        self.out.extend(pack_adb_message(command, arg0, arg1, payload))

    def _send_connect(self):
        self.connected = True
        self._send(A_CNXN, 0x01000001, 256 * 1024, self.banner)

    def _handle(self, command, arg0, arg1, payload):
        if command == A_CNXN:
            if payload.startswith(b"host::"):
                self._send(A_AUTH, ADB_AUTH_TOKEN, 0, self.token)
        elif command == A_AUTH and arg0 == ADB_AUTH_SIGNATURE:
            self.signatures.append(payload)
            if self.accept_signature:
                self._send_connect()
            else:
                self._send(A_AUTH, ADB_AUTH_TOKEN, 0, self.token)
        elif command == A_AUTH and arg0 == ADB_AUTH_RSAPUBLICKEY:
            self.public_key_payload = payload
            self.accept_signature = True
            self._send_connect()
        elif command == A_OPEN:
            local_id = arg0
            service = payload.rstrip(b"\x00").decode("utf-8", errors="replace")
            self.services.append(service)
            self._handle_service(local_id, service)
        # A_OKAY/A_CLSE from host are flow-control acknowledgements.

    def _handle_service(self, local_id, service):
        remote_id = 7
        if service.startswith("shell:"):
            command = service[len("shell:"):].strip()
            if command.startswith("getprop "):
                key = command.split(" ", 1)[1].strip()
                value = self.props.get(key, "") + "\n"
                output = value.encode()
            elif command == "reboot bootloader":
                output = b""
            else:
                output = (command + "\n").encode()
            self._send(A_OKAY, remote_id, local_id)
            if output:
                self._send(A_WRTE, remote_id, local_id, output)
                # host ACKs with A_OKAY; ignore.
            self._send(A_CLSE, remote_id, local_id)
        elif service.startswith("reboot:"):
            self._send(A_OKAY, remote_id, local_id)
            self._send(A_CLSE, remote_id, local_id)
        else:
            self._send(A_CLSE, 0, local_id)


def make_fastboot(fake: FakeFastbootTransport) -> FastbootClient:
    return FastbootClient(transport_factory=lambda: [fake])


# ---------------------------------------------------------------------------
# Fastboot tests
# ---------------------------------------------------------------------------

def test_native_fastboot_getvar_info_and_commands(tmp_path):
    fake = FakeFastbootTransport(unlocked="no")
    fb = make_fastboot(fake)
    assert fb.devices() == ["FB123"]
    val, res = fb.getvar("FB123", "unlocked")
    assert val == "no" and res.ok
    variables, raw, res_all = fb.getvar_all("FB123")
    assert res_all.ok and variables["product"] == "testprod" and variables["unlocked"] == "no"
    assert "max-download-size" in variables
    assert fb.oem("FB123", "device-info").ok
    assert fb.flashing("FB123", "get_unlock_ability").ok
    assert any("flashing get_unlock_ability" in c for c in fake.commands)


def test_native_fastboot_flash_erase_and_slots(tmp_path):
    fake = FakeFastbootTransport()
    fb = make_fastboot(fake)
    img = tmp_path / "boot.img"
    img.write_bytes(b"\xAA" * 1024)
    res = fb.flash("FB123", "boot", str(img), slot="all")
    assert res.ok, res.output
    assert fake.partitions["boot_a"] == b"\xAA" * 1024
    assert fake.partitions["boot_b"] == b"\xAA" * 1024
    assert "getvar:has-slot:boot" in fake.commands
    res = fb.erase("FB123", "boot", slot="a")
    assert res.ok
    assert "boot_a" not in fake.partitions and "boot_b" in fake.partitions
    res = fb.erase("FB123", "frp")
    assert res.ok and "erase:frp" in fake.commands


def test_native_fastboot_failure_and_large_image_rejection(tmp_path):
    fake = FakeFastbootTransport(fail_flash=True)
    fb = make_fastboot(fake)
    img = tmp_path / "boot.img"
    img.write_bytes(b"\xAA" * 1024)
    res = fb.flash("FB123", "boot", str(img))
    assert not res.ok
    ok, err = fb.run_ok(res)
    assert not ok and "Device is locked" in err

    fake2 = FakeFastbootTransport(max_download=16)
    fb2 = make_fastboot(fake2)
    res2 = fb2.flash("FB123", "boot", str(img))
    assert not res2.ok
    assert "max-download-size" in (res2.error or res2.output)

    fake3 = FakeFastbootTransport(fail_erase=True)
    res3 = make_fastboot(fake3).erase("FB123", "frp")
    assert not res3.ok
    assert "Erase is not allowed" in fb.run_ok(res3)[1]


def test_native_fastboot_try_edl_candidates():
    fake = FakeFastbootTransport(edl_ok=False)
    fb = make_fastboot(fake)
    res, attempts = fb.try_edl("FB123")
    assert not res.ok
    assert [a["command"] for a in attempts] == [
        "fastboot oem edl", "fastboot oem reboot-edl", "fastboot reboot-edl"]
    assert "oem edl" in fake.commands and "oem reboot-edl" in fake.commands and "reboot-edl" in fake.commands

    fake2 = FakeFastbootTransport(edl_ok=True)
    fb2 = make_fastboot(fake2)
    res2, attempts2 = fb2.try_edl("FB123")
    assert res2.ok and [a["command"] for a in attempts2] == ["fastboot oem edl"]

    fake3 = FakeFastbootTransport(edl_ok=True)
    # Make only oem reboot-edl succeed:
    orig_write = fake3.write
    state = {"failed_edl": False}

    def write(data, timeout_ms=5000):
        data = bytes(data)
        if data == b"oem edl" and not state["failed_edl"]:
            state["failed_edl"] = True
            fake3.commands.append("oem edl")
            fake3._queue(b"FAIL", b"unknown command")
            return
        orig_write(data, timeout_ms)

    fake3.write = write  # type: ignore[method-assign]
    res3, attempts3 = make_fastboot(fake3).try_edl("FB123")
    assert res3.ok and [a["command"] for a in attempts3] == [
        "fastboot oem edl", "fastboot oem reboot-edl"]


def test_parse_fastboot_status_still_works():
    assert parse_fastboot_status("OKAY [native]")[0] is True
    ok, msg = parse_fastboot_status("FAILED (remote: 'Command not allowed')")
    assert not ok and "Command not allowed" in msg


# ---------------------------------------------------------------------------
# ADB tests
# ---------------------------------------------------------------------------

def test_adb_key_generation_signature_and_public_blob(tmp_path):
    key_path = tmp_path / "adbkey"
    key = AdbKey.load_or_create(key_path)
    assert key_path.is_file() and (tmp_path / "adbkey.pub").is_file()
    assert key.bits == 2048
    token = bytes(range(20))
    sig = key.sign_token(token)
    assert len(sig) == 256
    em = pow(int.from_bytes(sig, "big"), key.e, key.n).to_bytes(256, "big")
    assert em.startswith(b"\x00\x01\xff")
    assert SHA1_DIGESTINFO + token in em
    blob = key.public_key_blob()
    assert len(blob) == 524
    words, n0inv = struct.unpack_from("<II", blob, 0)
    assert words == 64 and n0inv == (-pow(key.n, -1, 1 << 32)) & 0xFFFFFFFF
    payload = key.public_key_payload()
    assert payload.endswith(b"\x00")
    text = payload[:-1].decode("ascii")
    b64, comment = text.split(" ", 1)
    assert len(base64.b64decode(b64)) == 524 and "turboflash" in comment
    key2 = AdbKey.load_or_create(key_path)
    assert key2.n == key.n and key2.d == key.d
    with pytest.raises(AdbError):
        key.sign_token(b"short")


def test_native_adb_devices_unauthorized_and_authorized(tmp_path):
    key_path = tmp_path / "adbkey"
    fake_unauth = FakeAdbTransport(accept_signature=False)
    client = AdbClient(key_path=key_path, transport_factory=lambda: [fake_unauth])
    devs = client.devices()
    assert len(devs) == 1 and devs[0].state == "unauthorized" and devs[0].serial == "ADB123"

    fake = FakeAdbTransport(accept_signature=True)
    client2 = AdbClient(key_path=key_path, transport_factory=lambda: [fake])
    devs2 = client2.devices()
    assert len(devs2) == 1
    d = devs2[0]
    assert d.serial == "ADB123" and d.state == "device"
    assert d.model == "TestModel" and d.product == "testprod"
    assert fake.signatures and len(fake.signatures[0]) == 256


def test_native_adb_public_key_authorization_flow_and_shell(tmp_path):
    key_path = tmp_path / "adbkey"
    fake = FakeAdbTransport(accept_signature=False)
    client = AdbClient(key_path=key_path, transport_factory=lambda: [fake])
    res = client.shell("ADB123", "getprop ro.product.model")
    assert res.ok, res.output + res.error
    assert res.stdout.strip() == "TestModel"
    assert fake.public_key_payload.endswith(b"\x00")
    assert len(fake.signatures) >= 1
    assert fake.services[-1] == "shell:getprop ro.product.model"
    assert client.getprop("ADB123", "ro.product.device") == "testdev"


def test_native_adb_reboot_and_wait(tmp_path):
    key_path = tmp_path / "adbkey"
    fake = FakeAdbTransport(accept_signature=True)
    client = AdbClient(key_path=key_path, transport_factory=lambda: [fake])
    res = client.reboot("ADB123", "bootloader")
    assert res.ok, res.error
    assert fake.services[-1] == "reboot:bootloader"
    dev = client.wait_for_device("ADB123", timeout=1.0)
    assert dev is not None and dev.state == "device"


def test_native_adb_auth_refusal_without_key_or_device(tmp_path):
    key_path = tmp_path / "adbkey"
    fake = FakeAdbTransport(accept_signature=False)
    client = AdbClient(key_path=key_path, transport_factory=lambda: [fake])
    # Private helper path: handshake without offering public key raises Unauthorized.
    transport = fake
    transport.open()
    from turboflash.device.adb import AdbConnection
    conn = AdbConnection(transport, key=client._get_key())
    with pytest.raises(AdbUnauthorized):
        conn.connect(offer_key=False, timeout=1.0)

    empty = AdbClient(key_path=key_path, transport_factory=lambda: [])
    res = empty.shell("ADB123", "getprop ro.product.model")
    assert not res.ok and "No ADB USB devices" in (res.error or res.output)


# ---------------------------------------------------------------------------
# Hardening tests: command validation, timeouts and malformed peer data
# ---------------------------------------------------------------------------

def _raw_adb_conn(fake: FakeAdbTransport, key: AdbKey) -> AdbConnection:
    fake.open()
    conn = AdbConnection(fake, key=key)
    conn.connect(timeout=1.0)
    return conn


def test_native_fastboot_command_validation(tmp_path):
    fake = FakeFastbootTransport()
    conn = FastbootConnection(fake)
    with pytest.raises(FastbootError):
        conn._send("")
    with pytest.raises(FastbootError):
        conn._send("x" * 65)
    with pytest.raises(FastbootError):
        conn._send("bad\u00e9")
    assert fake.commands == []


def test_native_fastboot_flash_preflight_and_timeout(tmp_path):
    # Oversized images are rejected before reading/downloading the image.
    fake = FakeFastbootTransport(max_download=16)
    fb = make_fastboot(fake)
    big = tmp_path / "big.img"
    big.write_bytes(b"\x00" * 32)
    res = fb.flash("FB123", "boot", str(big))
    assert not res.ok and "exceeds max-download-size" in (res.error or res.output)
    assert not any(c.startswith("download:") for c in fake.commands)

    empty = tmp_path / "empty.img"
    empty.write_bytes(b"")
    res = fb.flash("FB123", "boot", str(empty))
    assert not res.ok and "empty" in (res.error or res.output).lower()

    res = fb.flash("FB123", "boot", str(tmp_path / "missing.img"))
    assert not res.ok and "Image not found" in (res.error or res.output)

    # A device that never sends the final ACK after download data times out.
    f2 = FakeFastbootTransport()
    orig_write = f2.write

    def write_no_ack(data, timeout_ms=5000):
        data = bytes(data)
        if f2.download_expected:
            f2.download_data.extend(data)
            f2.download_expected = 0
            return
        orig_write(data, timeout_ms)

    f2.write = write_no_ack  # type: ignore[method-assign]
    dl = FastbootConnection(f2).download(b"abc", timeout=0.05)
    assert not dl.ok and dl.timed_out


def test_native_fastboot_failures_and_wait():
    fake = FakeFastbootTransport()
    orig = fake.write

    def write_fail(data, timeout_ms=5000):
        if bytes(data) == b"getvar:nope":
            fake.commands.append("getvar:nope")
            fake._queue(b"FAIL", b"unknown variable")
            return
        orig(data, timeout_ms)

    fake.write = write_fail  # type: ignore[method-assign]
    fb = make_fastboot(fake)
    val, res = fb.getvar("FB123", "nope")
    assert val == "" and not res.ok and "unknown variable" in res.output
    assert fb.wait_for_device("FB123", timeout=0) == "FB123"
    assert fb.wait_for_device("OTHER", timeout=0) == ""

    class SilentFastboot(FakeFastbootTransport):
        def write(self, data, timeout_ms=5000):
            self.commands.append(bytes(data).decode("ascii"))

    silent = SilentFastboot()
    silent._queue(b"INFO", b"booting")
    result = FastbootConnection(silent).execute("oem wait", timeout=0.05)
    assert not result.ok and result.timed_out and "booting" in result.infos


def test_native_adb_service_errors_and_partial_output(tmp_path):
    key = AdbKey.load_or_create(tmp_path / "adbkey")

    class Refusing(FakeAdbTransport):
        def _handle_service(self, local_id, service):
            self._send(A_CLSE, 0, local_id)

    conn = _raw_adb_conn(Refusing(), key)
    with pytest.raises(AdbError, match="refused"):
        conn.shell("id")

    class Hanging(FakeAdbTransport):
        def _handle_service(self, local_id, service):
            self._send(A_OKAY, 7, local_id)

    conn = _raw_adb_conn(Hanging(), key)
    with pytest.raises(AdbTimeout):
        conn.shell("id", timeout=0.05)

    class Partial(FakeAdbTransport):
        def _handle_service(self, local_id, service):
            self._send(A_OKAY, 7, local_id)
            self._send(A_WRTE, 7, local_id, b"one")
            self._send(A_WRTE, 7, local_id, b"two")
            self._send(A_CLSE, 7, local_id)

    conn = _raw_adb_conn(Partial(), key)
    assert conn.shell("id") == b"onetwo"

    class BadFraming(FakeAdbTransport):
        def _handle_service(self, local_id, service):
            self._send(A_OKAY, 7, local_id)
            self.out.extend(struct.pack("<6I", A_WRTE, 7, local_id, 0, 0, 0))

    conn = _raw_adb_conn(BadFraming(), key)
    with pytest.raises(AdbFramingError):
        conn.shell("id")

    class DropAfterAccept(FakeAdbTransport):
        def _handle_service(self, local_id, service):
            self._send(A_OKAY, 7, local_id)

        def read(self, size, timeout_ms=1000):
            if self.services and not self.out:
                raise AdbError("USB device disconnected")
            return super().read(size, timeout_ms)

    conn = _raw_adb_conn(DropAfterAccept(), key)
    assert conn.shell("reboot") == b""


def test_native_adb_malformed_frames_tls_and_key_error(tmp_path, monkeypatch):
    # Oversized declared payload is rejected.
    fake = FakeAdbTransport()
    conn = AdbConnection(fake)
    fake.out.extend(struct.pack("<6I", A_WRTE, 0, 0, 10_000_000, 0, A_WRTE ^ 0xFFFFFFFF))
    with pytest.raises(AdbFramingError, match="Unreasonable"):
        conn.recv(timeout_ms=100)

    # Truncated header times out cleanly.
    with pytest.raises(AdbTimeout):
        AdbConnection(FakeAdbTransport()).recv(timeout_ms=10)

    # A TLS request is rejected with an explicit error.
    class TlsOnly(FakeAdbTransport):
        def _handle(self, command, arg0, arg1, payload):
            if command == A_CNXN:
                self._send(A_STLS, 0x01000000, 0, b"")

    tls = TlsOnly()
    with pytest.raises(AdbError, match="TLS"):
        AdbConnection(tls).connect(timeout=1.0)

    # Missing/broken key setup is surfaced instead of a generic unauthorized error.
    def boom(*args, **kwargs):
        raise AdbError("cryptography unavailable")

    monkeypatch.setattr(AdbKey, "load_or_create", boom)
    client = AdbClient(key_path=tmp_path / "adbkey", transport_factory=lambda: [FakeAdbTransport()])
    res = client.shell("ADB123", "getprop ro.product.model")
    assert not res.ok and "key setup failed" in (res.error or res.output)


def test_usb_timeout_helper_detection():
    class USBTimeoutError(Exception):
        pass

    class USBError(Exception):
        errno = 110

    assert is_usb_timeout(USBTimeoutError())
    assert is_usb_timeout(USBError("libusb"))
    assert is_usb_timeout(RuntimeError("operation timed out"))
    assert not is_usb_timeout(RuntimeError("invalid pipe"))
