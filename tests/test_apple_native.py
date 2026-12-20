import socket
import struct
import zlib

from turboflash.device import apple_mux, apple_usb
from turboflash.device.apple_tunnel import LocalUsbmuxProxy


def test_recovery_serial_parser_and_dfu_crc():
    info = apple_usb.parse_recovery_serial(
        "CPID:8960 CPRV:11 BDID:0A ECID:123456789ABCDEF IBFL:1C SRTG:[iBoot-1704.10] PWND:[gaster]",
        0x1227)
    assert info["CPID"] == "0x8960" and info["BDID"] == "0x000a"
    assert info["PRODUCT"] == "iPad4,4" and info["MODEL"] == "j85ap"
    assert info["PWND"] == "gaster" and info["MODE"] == "DFU"
    assert info["SRTG"] == "iBoot-1704.10"
    assert info["ECID"] == "0x123456789abcdef"

    a8 = apple_usb.parse_recovery_serial("CPID:7000 BDID:06 ECID:ABC", 0x1281)
    assert a8["PRODUCT"] == "iPhone7,2" and a8["MODEL"] == "n61ap"
    assert a8["MODE"] == "RECOVERY"
    assert apple_usb.parse_recovery_serial("", 0x1227) == {}
    # CRC uses libirecovery/gaster's un-finalized table step.
    assert apple_usb.dfu_crc32(b"123456789") == 873187033
    assert apple_usb.dfu_crc32(b"123456789") != (zlib.crc32(b"123456789") & 0xFFFFFFFF)


class FakeUsbDevice:
    serial_number = "CPID:7000 BDID:06 ECID:ABC SRTG:[iBoot-1992.0.0.1.19]"

    def __init__(self, state=2):
        self.state = state
        self.ctrl = []
        self.writes = []
        self.resets = 0

    def set_configuration(self, *_a, **_k):
        return None

    def set_interface_altsetting(self, **_k):
        return None

    def ctrl_transfer(self, request_type, request, value, index, data_or_length, timeout=None):
        self.ctrl.append((request_type, request, value, index,
                          bytes(data_or_length) if isinstance(data_or_length, (bytes, bytearray)) else data_or_length))
        if request_type == 0xA1 and request == apple_usb.DFU_GETSTATE:
            return bytes([self.state])
        if request_type == 0xA1 and request == apple_usb.DFU_GETSTATUS:
            return bytes([0, 0, 0, 0, 5, 0])
        if request_type in (0x21, 0x41, 0x40) and isinstance(data_or_length, (bytes, bytearray)):
            return len(data_or_length)
        if request_type == 0x80 and request == 6:
            payload = "CPID:7000 BDID:06 ECID:ABC".encode("utf-16-le")
            return bytes([len(payload) + 2, 3]) + payload
        return b"\x00"

    def write(self, endpoint, data, timeout=None):
        self.writes.append((endpoint, bytes(data)))
        return len(data)

    def read(self, endpoint, size, timeout=None):
        return b"R" * size

    def reset(self):
        self.resets += 1


def test_native_dfu_recovery_upload_and_command():
    fake = FakeUsbDevice()
    dev = apple_usb.NativeAppleUsb(fake, pid=apple_usb.MODE_DFU, timeout_ms=100)
    dev.info = apple_usb.parse_recovery_serial(fake.serial_number, apple_usb.MODE_DFU)
    progress = []
    payload = bytes(range(256)) * 9  # 0x900 bytes -> 3 DFU packets (0x800, 0x800, 0x100)
    dev.send_buffer(payload, progress_cb=progress.append)
    dnloads = [c for c in fake.ctrl if c[0] == 0x21 and c[1] == apple_usb.DFU_DNLOAD]
    assert len(dnloads) == 2
    assert len(dnloads[0][4]) == 0x800
    # final packet carries the 16-byte CRC suffix
    assert len(dnloads[1][4]) == 0x100 + 16
    assert dnloads[1][4][-16:-4] == bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xAC, 0x05, 0x00, 0x01,
                                           0x55, 0x46, 0x44, 0x10])
    assert progress[-1] == 100.0
    dev.close()

    fake2 = FakeUsbDevice()
    dev2 = apple_usb.NativeAppleUsb(fake2, pid=apple_usb.MODE_RECOVERY_2, timeout_ms=100)
    dev2.info = {"MODE": "RECOVERY"}
    dev2.send_buffer(b"A" * 0x8001, progress_cb=progress.append)
    # 0x8000 + 1 byte, plus a ZLP because the length is odd? 0x8001 % 512 == 1 so no ZLP.
    assert [len(w[1]) for w in fake2.writes] == [0x8000, 1]
    dev2.send_command("bootx")
    cmd = [c for c in fake2.ctrl if c[0] == 0x40 and c[1] == 0]
    assert cmd and cmd[-1][4] == b"bootx\x00"
    dev2.reset()
    assert fake2.resets == 1


class FakeAfcService:
    OP_STATUS = 1
    OP_DATA = 2

    def __init__(self):
        self.sent = []
        self.pending = bytearray()
        self.handle = 7

    def _response(self, op, payload=b""):
        header = struct.pack("<8sQQQQ", apple_mux.AfcClient.MAGIC, 40 + len(payload), 40 + len(payload),
                             0, op)
        self.pending.extend(header + payload)

    def sendall(self, data):
        magic, entire, this, pkt, op = struct.unpack_from("<8sQQQQ", data, 0)
        payload = data[40:entire]
        self.sent.append((op, bytes(payload)))
        if op == apple_mux.AfcClient.OP_READ_DIR:
            self._response(self.OP_DATA, b"a.txt\0b.txt\0.\0..\0")
        elif op == apple_mux.AfcClient.OP_MAKE_DIR:
            self._response(self.OP_STATUS, struct.pack("<Q", 0))
        elif op == apple_mux.AfcClient.OP_FILE_OPEN:
            self._response(self.OP_DATA, struct.pack("<Q", self.handle))
        elif op == apple_mux.AfcClient.OP_WRITE:
            assert this == 48
            self._response(self.OP_STATUS, struct.pack("<Q", 0))
        elif op == apple_mux.AfcClient.OP_FILE_CLOSE:
            self._response(self.OP_STATUS, struct.pack("<Q", 0))
        elif op == apple_mux.AfcClient.OP_REMOVE_PATH:
            self._response(self.OP_STATUS, struct.pack("<Q", 0))
        elif op == apple_mux.AfcClient.OP_GET_FILE_INFO:
            self._response(self.OP_DATA, b"st_size\x001\x00")

    def recv_exact(self, size):
        out = bytes(self.pending[:size])
        del self.pending[:size]
        return out

    def close(self):
        pass


def test_afc_protocol_listdir_put_and_remove():
    service = FakeAfcService()
    with apple_mux.AfcClient(service) as afc:
        assert afc.listdir("/Downloads") == ["a.txt", "b.txt"]
        afc.set_file_contents("/Downloads/test.bin", b"hello")
        assert afc.remove("/Downloads/old") is True
        ops = [op for op, _p in service.sent]
        assert ops[:2] == [apple_mux.AfcClient.OP_READ_DIR, apple_mux.AfcClient.OP_FILE_OPEN]
        assert apple_mux.AfcClient.OP_WRITE in ops
        assert ops[-1] == apple_mux.AfcClient.OP_REMOVE_PATH
        open_payload = service.sent[1][1]
        mode = struct.unpack_from("<Q", open_payload, 0)[0]
        assert mode == 3 and open_payload[8:] == b"/Downloads/test.bin\x00"
        write_payload = next(p for op, p in service.sent if op == apple_mux.AfcClient.OP_WRITE)
        assert struct.unpack_from("<Q", write_payload, 0)[0] == 7
        assert write_payload[8:] == b"hello"


def test_usbmux_plist_framing_with_socketpair():
    left, right = socket.socketpair()
    try:
        payload = {"MessageType": "ListDevices", "ClientVersionString": "TurboFlash"}
        apple_mux._usbmux_send(left, payload, tag=9)
        header = apple_mux._recv_exact(right, 16)
        length, version, msg, tag = struct.unpack("<IIII", header)
        assert version == 1 and msg == 8 and tag == 9
        body = apple_mux._recv_exact(right, length - 16)
        import plistlib
        assert plistlib.loads(body) == payload

        # usbmux response framing
        resp = plistlib.dumps({"DeviceList": []}, fmt=plistlib.FMT_XML)
        right.sendall(struct.pack("<IIII", 16 + len(resp), 1, 8, 5) + resp)
        got_tag, got = apple_mux._usbmux_recv(left)
        assert got_tag == 5 and got == {"DeviceList": []}
    finally:
        left.close()
        right.close()


def test_sliver_activation_post_roundtrip():
    from turboflash.device.apple_sliver import LocalSliverServer

    with LocalSliverServer() as server:
        info = {
            "ActivationRandomness": "ABCDEF0123456789",
            "DeviceClass": "iPhone",
            "SerialNumber": "DMPNQVDYG5W",
            "UniqueDeviceID": "1bd539c7ee6adaf2cddc4c369ba703289611aed9",
            "ProductVersion": "7.1.2",
        }
        record = apple_mux.post_sliver_activation(server.url, info["UniqueDeviceID"], info)
        assert record["FairPlayKeyData"]
        assert "AccountTokenSignature" in record and "AccountToken" in record
        assert server.request_count == 1
        assert server.last_info["UniqueDeviceID"] == info["UniqueDeviceID"]


def test_native_usbmux_tunnel_relays_both_directions(monkeypatch):
    srv_side, dev_side = socket.socketpair()
    monkeypatch.setattr("turboflash.device.apple_tunnel.select_device",
                        lambda _udid=None, _addr=None, timeout=6.0: apple_mux.MuxDevice(1, "UDID"))
    monkeypatch.setattr("turboflash.device.apple_tunnel._usbmux_connect",
                        lambda *_a, **_k: srv_side)
    proxy = LocalUsbmuxProxy(0, udid="UDID")
    proxy.start()
    try:
        client = socket.create_connection(("127.0.0.1", proxy.port), timeout=3)
        try:
            client.sendall(b"ping")
            assert dev_side.recv(4) == b"ping"
            dev_side.sendall(b"pong")
            assert client.recv(4) == b"pong"
        finally:
            client.close()
    finally:
        proxy.stop()
        dev_side.close()
