import hashlib

import pytest

from turboflash.core.models import OperationContext
from turboflash.core.process import ProcessResult
from turboflash.core.settings import load_settings
from turboflash.device.hisi_vcom import (
    ACK_BYTE,
    DATA_MARKER,
    HEAD_FRAME,
    MAX_DATA_LEN,
    TAIL_MARKER,
    HisiVcomError,
    HisiVcomUploader,
    build_data_frame,
    build_head_frame,
    build_tail_frame,
    frame_with_crc,
    vcom_crc,
)
from turboflash.plugins.generic_adb import HuaweiPlugin


class FakeVcomTransport:
    def __init__(self, ack_values=None):
        self.opened = False
        self.closed = False
        self.frames = []
        self.ack_values = list(ack_values) if ack_values is not None else []
        self.ack_default = ACK_BYTE

    def open(self):
        self.opened = True

    def close(self):
        self.closed = True

    def write(self, data):
        self.frames.append(bytes(data))

    def read_byte(self, timeout=1.0):
        if self.ack_values:
            return int(self.ack_values.pop(0))
        return self.ack_default


class FakeFastboot:
    def __init__(self, *, present="HW1", unlocked="yes", erase_rc=0, erase_out="OKAY [ 0.001s]"):
        self.present = present
        self.unlocked = unlocked
        self.erase_rc = erase_rc
        self.erase_out = erase_out
        self.erase_calls = []
        self.wait_calls = []

    def wait_for_device(self, serial="", timeout=30.0, poll=0.5):
        self.wait_calls.append((serial, timeout))
        return self.present

    def getvar(self, serial, key, timeout=15.0):
        return (self.unlocked if key == "unlocked" else "yes"), ProcessResult(["fastboot"], 0, "OKAY", "")

    def erase(self, serial, partition, slot="", timeout=90.0):
        self.erase_calls.append((serial, partition))
        return ProcessResult(["fastboot"], self.erase_rc, self.erase_out, "")

    @staticmethod
    def run_ok(res):
        return (res.returncode == 0), ("" if res.returncode == 0 else res.output)


def make_ctx(**inputs):
    return OperationContext(plugin="huawei", operation="frp_erase_vcom",
                            input={k: str(v) for k, v in inputs.items()},
                            settings=load_settings(user_path=""))


def _image(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return p


def test_vcom_frame_format_crc_and_upload_chunking(tmp_path):
    head = build_head_frame(0x500, 0xF9800800)
    assert head[:4] == HEAD_FRAME
    assert head[4:8] == (0x500).to_bytes(4, "big")
    assert head[8:12] == (0xF9800800).to_bytes(4, "big")
    assert head[-2:] == vcom_crc(head[:-2]).to_bytes(2, "big")
    assert frame_with_crc(b"\x01")[-2:] == vcom_crc(b"\x01").to_bytes(2, "big")

    data1 = build_data_frame(1, b"\xAA" * 4)
    assert data1[:3] == DATA_MARKER + b"\x01\xFE"
    assert data1[3:7] == b"\xAA" * 4
    assert data1[-2:] == vcom_crc(data1[:-2]).to_bytes(2, "big")
    tail = build_tail_frame(3)
    assert tail[:3] == TAIL_MARKER + b"\x03\xFC"
    assert tail[-2:] == vcom_crc(tail[:-2]).to_bytes(2, "big")

    img = _image(tmp_path, "loader.img", b"\x55" * (MAX_DATA_LEN + 0x100))
    fake = FakeVcomTransport()
    uploader = HisiVcomUploader(fake)
    info = uploader.upload_image(img, 0xF9800800, role="loader")
    assert info.bytes == MAX_DATA_LEN + 0x100
    assert info.sha256 == hashlib.sha256(img.read_bytes()).hexdigest()
    assert info.frames == 4
    assert len(fake.frames) == 4
    assert fake.frames[0] == build_head_frame(len(img.read_bytes()), 0xF9800800)
    assert fake.frames[1][:3] == DATA_MARKER + b"\x01\xFE"
    assert len(fake.frames[1]) == 3 + MAX_DATA_LEN + 2
    assert fake.frames[2][:3] == DATA_MARKER + b"\x02\xFD"
    assert fake.frames[3] == build_tail_frame(3)


def test_vcom_uploader_bad_ack_and_sha_mismatch(tmp_path):
    img = _image(tmp_path, "loader.img", b"\x11" * 32)
    fake = FakeVcomTransport([ACK_BYTE, 0x55])
    with pytest.raises(HisiVcomError, match="Invalid VCOM ACK"):
        HisiVcomUploader(fake).upload_image(img, 0x1000)
    with pytest.raises(HisiVcomError, match="SHA-256 mismatch"):
        HisiVcomUploader(FakeVcomTransport()).upload_image(
            img, 0x1000, expected_sha256="0" * 64)


def test_huawei_vcom_operation_gates_dry_run_and_success(tmp_path):
    loader = _image(tmp_path, "xloader.img", b"\x22" * 64)
    fastboot = _image(tmp_path, "fastboot.img", b"\x33" * 64)
    loader_sha = hashlib.sha256(loader.read_bytes()).hexdigest()
    vcom = FakeVcomTransport()
    fb = FakeFastboot()
    plugin = HuaweiPlugin(
        load_settings(user_path=""),
        vcom_transport_factory=lambda s: vcom,
        fastboot_factory=lambda s: fb,
    )
    base = dict(port="COM25", loader=str(loader), loader_addr="0xF9800800",
                loader_sha256=loader_sha, fastboot_image=str(fastboot),
                fastboot_addr="0x06800000", fastboot_sha256=hashlib.sha256(fastboot.read_bytes()).hexdigest())

    res = plugin.run("frp_erase_vcom", make_ctx(**base, erase_token="ERASE_FRP"))
    assert not res.ok and "Confirmation required" in res.message and not vcom.opened
    res = plugin.run("frp_erase_vcom", make_ctx(**base, confirm="CONFIRM", erase_token="bad"))
    assert not res.ok and "ERASE_FRP" in res.message and not vcom.opened
    res = plugin.run("frp_erase_vcom", make_ctx(**{**base, "loader_sha256": "0" * 64},
                                                confirm="CONFIRM", erase_token="ERASE_FRP"))
    assert not res.ok and "SHA-256 mismatch" in res.message and not vcom.opened
    res = plugin.run("frp_erase_vcom", make_ctx(**{**base, "loader": str(tmp_path / "missing.bin")},
                                                confirm="CONFIRM", erase_token="ERASE_FRP"))
    assert not res.ok and "not found" in res.message and not vcom.opened

    ctx = make_ctx(**base, confirm="CONFIRM", erase_token="ERASE_FRP")
    ctx.dry_run = True
    res = plugin.run("frp_erase_vcom", ctx)
    assert res.ok and "Dry run" in res.message and not vcom.opened and not fb.erase_calls

    res = plugin.run("frp_erase_vcom", make_ctx(**base, confirm="CONFIRM", erase_token="ERASE_FRP"))
    assert res.ok, res.message
    assert vcom.opened and vcom.closed
    assert len(vcom.frames) == 6  # (head+data+tail) x 2 small images
    assert len(res.data["uploaded"]) == 2 and res.data["uploaded"][0]["sha256"] == loader_sha
    assert fb.erase_calls == [("HW1", "frp")]
    assert res.data["uploaded"][0]["frames"] == 3
    assert res.data["serial"] == "HW1"


def test_huawei_vcom_fastboot_rejection_and_no_device(tmp_path):
    loader = _image(tmp_path, "xloader.img", b"\x44" * 32)
    base = dict(port="COM25", loader=str(loader), loader_addr="0xF9800800",
                confirm="CONFIRM", erase_token="ERASE_FRP")
    vcom = FakeVcomTransport()
    fb = FakeFastboot(unlocked="no", erase_rc=1, erase_out="FAILED (remote: 'Command not allowed')")
    plugin = HuaweiPlugin(load_settings(user_path=""),
                          vcom_transport_factory=lambda s: vcom, fastboot_factory=lambda s: fb)
    res = plugin.run("frp_erase_vcom", make_ctx(**base))
    assert not res.ok and "Bootloader reports unlocked=no" in res.message
    assert vcom.opened and vcom.closed

    vcom2 = FakeVcomTransport()
    fb_none = FakeFastboot(present="")
    plugin2 = HuaweiPlugin(load_settings(user_path=""),
                           vcom_transport_factory=lambda s: vcom2, fastboot_factory=lambda s: fb_none)
    res = plugin2.run("frp_erase_vcom", make_ctx(**base))
    assert not res.ok and "No Fastboot device appeared" in res.message
    assert fb_none.erase_calls == []

    vcom_bad = FakeVcomTransport(ack_values=[0x00])
    plugin3 = HuaweiPlugin(load_settings(user_path=""),
                           vcom_transport_factory=lambda s: vcom_bad, fastboot_factory=lambda s: FakeFastboot())
    res = plugin3.run("frp_erase_vcom", make_ctx(**base))
    assert not res.ok and "Invalid VCOM ACK" in res.message
    assert vcom_bad.closed
