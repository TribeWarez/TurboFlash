import hashlib
import json
import struct
from pathlib import Path

import pytest

from tests.test_qcom_edl import make_gpt_buffer
from turboflash.cli import main as cli_main
from turboflash.core.models import OperationContext
from turboflash.core.settings import load_settings
from turboflash.device.mtk_brom import (
    BROM_HANDSHAKE,
    CMD_DEVICE_CTRL,
    CMD_GET_DA_VERSION,
    CMD_GET_EMMC_INFO,
    CMD_GET_NAND_INFO,
    CMD_GET_NOR_INFO,
    CMD_GET_PACKET_LENGTH,
    CMD_GET_PARTITION_TBL_CATA,
    CMD_GET_UFS_INFO,
    CMD_READ_DATA,
    CMD_SETUP_ENVIRONMENT,
    CMD_SETUP_HW_INIT_PARAMS,
    CMD_SLA_ENABLED_STATUS,
    CMD_WRITE_DATA,
    DT_PROTOCOL_FLOW,
    TARGET_DAA,
    TARGET_SBC,
    TARGET_SLA,
    XFLASH_MAGIC,
    XFLASH_SYNC,
    MtkAuthRequired,
    MtkBromClient,
    MtkDaClient,
    MtkError,
    MtkHandshakeError,
    MtkProtocolError,
    PyUsbMtkTransport,
    compute_da_checksum,
    parse_target_config,
    resolve_da,
)
from turboflash.device.mtk_scatter import ScatterError, parse_scatter, parse_scatter_file
from turboflash.plugins.mediatek import MediaTekPlugin


def _status_frame(value: int = 0) -> bytes:
    return struct.pack("<III", XFLASH_MAGIC, DT_PROTOCOL_FLOW, 4) + struct.pack("<I", value)


def _data_frame(payload: bytes) -> bytes:
    return struct.pack("<III", XFLASH_MAGIC, DT_PROTOCOL_FLOW, len(payload)) + payload


class FakeMtkTransport:
    """Simulates BROM/PreLoader handshake, DA upload and XFLASH DA commands."""

    def __init__(self, *, start_mode: str = "brom", storage_type: str = "emmc",
                 sector_size: int = 512, total_sectors: int = 1024,
                 partitions=(("boot", 100, 8), ("frp", 200, 4), ("system", 300, 16)),
                 target_config: int = 0, target_config_status: int = 0,
                 send_da_status: int = 0, sla_enabled: bool = False,
                 handshake_ok: bool = True, packet_len: int = 512):
        self.mode = start_mode
        self.storage_type = storage_type
        self.sector_size = sector_size
        self.packet_len = packet_len
        self.target_config = target_config
        self.target_config_status = target_config_status
        self.send_da_status = send_da_status
        self.sla_enabled = sla_enabled
        self.handshake_ok = handshake_ok
        self.max_packet_size = 512
        self.out = bytearray()
        self.zlps = 0
        self.closed = False
        self.da_received = b""
        self.da_jumped = False
        self.jump_addr = 0
        self.reads = 0
        self.writes = 0
        self.hs_index = 0
        self.handshake_done = False
        self.state = "idle"
        self.field_name = ""
        self.field_buf = bytearray()
        self.da_fields: dict[str, int] = {}
        self.da_expected = 0
        self.da_buf = bytearray()
        self.jump_buf = bytearray()
        # DA XFLASH state
        self._da_in = bytearray()
        self.da_expect_param = 0
        self.da_after_param = ""
        self.da_ctrl_pending = False
        self.da_write_mode = False
        self.da_write_group = 0
        self.da_write_offset = 0
        self.da_write_length = 0
        self.da_written = 0
        self._pending_params: list[bytes] = []
        self.storage = {0: bytearray(total_sectors * sector_size)}
        if storage_type == "emmc":
            buf = make_gpt_buffer(sector_size, partitions, total_bytes=total_sectors * sector_size)
            self.storage[0][:len(buf)] = buf

    # ------------------------------------------------------------- transport API
    def open(self):
        return None

    def reopen(self, timeout=12.0):
        return None

    def close(self):
        self.closed = True

    def read(self, size, timeout_ms=1000):
        take = min(size, len(self.out))
        data = bytes(self.out[:take])
        del self.out[:take]
        return data

    def write_zlp(self, timeout_ms=1000):
        self.zlps += 1

    def write(self, data, timeout_ms=5000):
        data = bytes(data)
        if self.mode in ("brom", "preloader"):
            self._handle_brom_write(data)
        else:
            self._da_in.extend(data)
            self._process_da_frames()

    # ------------------------------------------------------------- BROM
    def _handle_brom_write(self, data):
        if not self.handshake_done:
            if not self.handshake_ok:
                return
            # Handshake is byte-by-byte.
            if len(data) == 1 and data[0] == BROM_HANDSHAKE[self.hs_index]:
                self.out.extend(bytes([(~data[0]) & 0xFF]))
                self.hs_index += 1
                if self.hs_index == len(BROM_HANDSHAKE):
                    self.handshake_done = True
                    self.state = "idle"
            else:
                self.hs_index = 0
            return
        if self.state == "idle":
            if len(data) != 1:
                return
            cmd = data[0]
            if cmd == 0xFE:
                self.out.extend(b"\xfe" if self.mode == "brom" else b"\x05")
            elif cmd == 0xFF:
                self.out.extend(b"\x01")
            elif cmd == 0xFD:
                self.out.extend(b"\xfd" + struct.pack(">HH", 0x6765, 0x0001))
            elif cmd == 0xFC:
                self.out.extend(b"\xfc" + struct.pack(">HHHH", 0x8A00, 0x0001, 0x0002, 0))
            elif cmd == 0xD8:
                self.out.extend(b"\xd8" + struct.pack(">IH", self.target_config, self.target_config_status))
            elif cmd == 0xD7:
                self.out.extend(b"\xd7")
                self.state = "send_da_field"
                self.field_name = "addr"
                self.field_buf = bytearray()
                self.da_fields = {}
            elif cmd == 0xD5:
                self.out.extend(b"\xd5")
                self.state = "jump_addr"
                self.jump_buf = bytearray()
            else:
                self.out.extend(bytes([cmd]))
        elif self.state == "send_da_field":
            self.out.extend(data)  # echo field bytes
            self.field_buf.extend(data)
            if len(self.field_buf) == 4:
                self.da_fields[self.field_name] = struct.unpack(">I", self.field_buf)[0]
                self.field_buf = bytearray()
                if self.field_name == "addr":
                    self.field_name = "size"
                elif self.field_name == "size":
                    self.field_name = "sig_len"
                else:
                    if self.send_da_status:
                        self.out.extend(struct.pack(">H", self.send_da_status))
                        self.state = "idle"
                    else:
                        self.out.extend(struct.pack(">H", 0))
                        self.state = "send_da_data"
                        self.da_expected = self.da_fields["size"]
                        self.da_buf = bytearray()
        elif self.state == "send_da_data":
            self.da_buf.extend(data)
            if len(self.da_buf) >= self.da_expected:
                payload = bytes(self.da_buf[:self.da_expected])
                self.da_received = payload
                checksum = compute_da_checksum(payload)
                self.out.extend(struct.pack(">HH", checksum, 0))
                self.state = "idle"
        elif self.state == "jump_addr":
            self.jump_buf.extend(data)
            if len(self.jump_buf) >= 4:
                addr = struct.unpack(">I", bytes(self.jump_buf[:4]))[0]
                self.jump_addr = addr
                self.da_jumped = True
                self.out.extend(struct.pack(">I", addr) + struct.pack(">H", 0))
                self.mode = "da"
                self.state = "da"
                self.out.extend(b"\xc0")  # DA sync byte after jump

    # ------------------------------------------------------------- DA XFLASH
    def _handle_ctrl_code(self, code):
        if code == CMD_GET_EMMC_INFO:
            if self.storage_type == "emmc":
                total = len(self.storage[0])
                resp = struct.pack("<II", 1, self.sector_size) + struct.pack(
                    "<QQQQQQQQ", 0, 0, 0, 0, 0, 0, 0, total)
            else:
                resp = b"\x00" * 72
            self.out.extend(_status_frame(0) + _data_frame(resp) + _status_frame(0))
        elif code == CMD_GET_UFS_INFO:
            if self.storage_type == "ufs":
                size = len(self.storage[0])
                resp = struct.pack("<IIQQQ", 1, self.sector_size, 0, 0, size) + b"\x00" * 16
            else:
                resp = b"\x00" * 32
            self.out.extend(_status_frame(0) + _data_frame(resp) + _status_frame(0))
        elif code == CMD_GET_NAND_INFO:
            if self.storage_type == "nand":
                resp = struct.pack("<IIII", 1, 2048, 0x20000, 64) + struct.pack("<QQ", 0x400000, 0x400000) + b"\x00" * 4
            else:
                resp = b"\x00" * 32
            self.out.extend(_status_frame(0) + _data_frame(resp) + _status_frame(0))
        elif code == CMD_GET_NOR_INFO:
            if self.storage_type == "nor":
                resp = struct.pack("<IIQ", 1, 256, 0x100000)
            else:
                resp = b"\x00" * 16
            self.out.extend(_status_frame(0) + _data_frame(resp) + _status_frame(0))
        elif code == CMD_GET_PACKET_LENGTH:
            resp = struct.pack("<II", self.packet_len, self.packet_len)
            self.out.extend(_status_frame(0) + _data_frame(resp) + _status_frame(0))
        elif code == CMD_GET_PARTITION_TBL_CATA:
            self.out.extend(_status_frame(0) + _data_frame(struct.pack("<I", 0x64)) + _status_frame(0))
        elif code == CMD_GET_DA_VERSION:
            self.out.extend(_status_frame(0) + _data_frame(b"scaffold-da") + _status_frame(0))
        elif code == CMD_SLA_ENABLED_STATUS:
            self.out.extend(_status_frame(0) + _data_frame(struct.pack("<I", 1 if self.sla_enabled else 0))
                            + _status_frame(0))
        else:
            self.out.extend(_status_frame(0xC0010004))

    def _queue_read_data(self, payload: bytes):
        chunk = max(8, min(self.packet_len, 512))
        pos = 0
        while pos < len(payload):
            self.out.extend(_data_frame(payload[pos:pos + chunk]))
            pos += chunk
        self.out.extend(_data_frame(struct.pack("<I", 0)))  # completion flag
        self.out.extend(_status_frame(0))  # trailing status

    def _process_da_frames(self):
        while len(self._da_in) >= 12:
            magic, _dtype, length = struct.unpack_from("<III", self._da_in, 0)
            if magic != XFLASH_MAGIC:
                self._da_in.clear()
                return
            if len(self._da_in) < 12 + length:
                return
            payload = bytes(self._da_in[12:12 + length])
            del self._da_in[:12 + length]
            self._handle_da_frame(payload)

    def _handle_da_frame(self, payload):
        if self.da_expect_param > 0:
            self.da_expect_param -= 1
            self._pending_params.append(payload)
            if self.da_expect_param == 0:
                self._finish_param_action()
            return
        if self.da_write_mode:
            if self.da_write_group == 0:
                self.da_write_group = 1
            elif self.da_write_group == 1:
                self.da_write_group = 2
            else:
                store = self.storage[0]
                off = self.da_write_offset + self.da_written
                store[off:off + len(payload)] = payload
                self.da_written += len(payload)
                self.writes += 1
                self.out.extend(_status_frame(0))  # send_param status
                self.da_write_group = 0
                if self.da_written >= self.da_write_length:
                    self.out.extend(_status_frame(0))  # final completion status
                    self.da_write_mode = False
            return
        if self.da_ctrl_pending and len(payload) == 4:
            self.da_ctrl_pending = False
            self._handle_ctrl_code(struct.unpack("<I", payload)[0])
            return
        if len(payload) != 4:
            return
        cmd = struct.unpack("<I", payload)[0]
        if cmd == XFLASH_SYNC:
            return
        if cmd == CMD_SETUP_ENVIRONMENT:
            self.out.extend(_status_frame(0))
            self.da_expect_param = 1
            self.da_after_param = "env"
        elif cmd == CMD_SETUP_HW_INIT_PARAMS:
            self.out.extend(_status_frame(0))
            self.da_expect_param = 1
            self.da_after_param = "hwinit"
        elif cmd == CMD_DEVICE_CTRL:
            self.out.extend(_status_frame(0))
            self.da_ctrl_pending = True
        elif cmd == CMD_READ_DATA:
            self.out.extend(_status_frame(0))
            self.da_expect_param = 1
            self.da_after_param = "read"
        elif cmd == CMD_WRITE_DATA:
            self.out.extend(_status_frame(0))
            self.da_expect_param = 1
            self.da_after_param = "write"
        # zero ack frames arriving while idle are ignored

    def _finish_param_action(self):
        params = list(getattr(self, "_pending_params", []))
        self._pending_params = []
        if self.da_after_param == "env":
            self.out.extend(_status_frame(0))
        elif self.da_after_param == "hwinit":
            self.out.extend(_status_frame(0))
            self.out.extend(_data_frame(struct.pack("<I", XFLASH_SYNC)))
        elif self.da_after_param == "read":
            _storage, _parttype, offset, length = struct.unpack_from("<IIQQ", params[0], 0)
            self.out.extend(_status_frame(0))  # status for send_param
            self.reads += 1
            if self.storage_type != "emmc":
                self._queue_read_data(b"\x00" * length)
            else:
                data = bytes(self.storage[0][offset:offset + length])
                if len(data) < length:
                    data += b"\x00" * (length - len(data))
                self._queue_read_data(data)
        elif self.da_after_param == "write":
            _storage, _parttype, offset, length = struct.unpack_from("<IIQQ", params[0], 0)
            self.out.extend(_status_frame(0))  # status for send_param
            self.da_write_offset = int(offset)
            self.da_write_length = int(length)
            self.da_written = 0
            self.da_write_group = 0
            self.da_write_mode = True
        self.da_after_param = ""

    def enter_da_mode(self):
        """Test helper: skip BROM and put the fake directly into synced-DA state."""
        self.mode = "da"
        self.handshake_done = True
        self.out.extend(b"\xc0")


def make_da_file(tmp_path: Path, size: int = 64) -> Path:
    p = tmp_path / "scaffold_da.bin"
    p.write_bytes(bytes((i * 3) % 256 for i in range(size)))
    return p


def make_ctx(operation: str, **inputs) -> OperationContext:
    return OperationContext(plugin="mediatek", operation=operation,
                            input={k: str(v) for k, v in inputs.items()},
                            settings=load_settings(user_path=""))


# ---------------------------------------------------------------------------
# Protocol/client tests
# ---------------------------------------------------------------------------

def test_serial_mtk_transport_wrapper(monkeypatch):
    import sys
    import types

    class FakeSerial:
        def __init__(self, port, baudrate, timeout=1.0, write_timeout=5.0):
            self.port = port
            self.baudrate = baudrate
            self.written = b""
            self.closed = False

        def read(self, size):
            return b"AB"[:size]

        def write(self, data):
            self.written += bytes(data)
            return len(data)

        def flush(self):
            return None

        def close(self):
            self.closed = True

    monkeypatch.setitem(sys.modules, "serial", types.SimpleNamespace(Serial=FakeSerial))
    from turboflash.device.mtk_brom import SerialMtkTransport
    transport = SerialMtkTransport("COM9")
    transport.open()
    assert transport.read(2, timeout_ms=100) == b"AB"
    transport.write(b"xyz", timeout_ms=100)
    assert transport._ser.written == b"xyz"
    transport.close()
    assert transport._ser is None


def test_mtk_guide_marks_nand_pmt_explicitly_unsupported():
    plugin = MediaTekPlugin(load_settings(user_path=""))
    res = plugin.run("guide", make_ctx("guide"))
    assert res.ok
    assert "NAND/NOR PMT" in res.data["guide"]
    assert "explicitly unsupported" in res.data["guide"]


def test_mtk_scatter_parser_offline(tmp_path):
    scatter_text = """
    # SP Flash Tool scatter sample
    - partition_index: SYS0
      partition_name: preloader
      file_name: preloader.bin
      is_download: true
      type: SV5_BL_BIN
      linear_start_addr: 0x0
      physical_start_addr: 0x0
      partition_size: 0x40000
      region: EMMC_BOOT_1
      storage: HW_STORAGE_EMMC
      boundary_check: true
      is_reserved: false
      operation_type: BOOTLOADERS
    - partition_index: SYS1
      partition_name: boot
      file_name: boot.img
      is_download: true
      type: NORMAL_ROM
      linear_start_addr: 0x100000
      physical_start_addr: 0x100000
      partition_size: 0x200000
      region: EMMC_USER
      storage: HW_STORAGE_EMMC
      boundary_check: true
      is_reserved: false
      operation_type: UPDATE
    """
    parts = parse_scatter(scatter_text)
    assert [p.name for p in parts] == ["preloader", "boot"]
    boot = parts[1]
    assert boot.index == "SYS1" and boot.partition_size == 0x200000
    assert boot.physical_start_addr == 0x100000 and boot.end_addr == 0x300000
    assert boot.is_download is True and boot.region == "EMMC_USER"
    boot_dict = boot.to_dict()
    assert boot_dict["end_addr"] == 0x300000
    assert boot_dict["boundary_check"] is True and boot_dict["is_reserved"] is False

    path = tmp_path / "MT6765_Android_scatter.txt"
    path.write_text(scatter_text, encoding="utf-8")
    assert [p.name for p in parse_scatter_file(path)] == ["preloader", "boot"]
    with pytest.raises(ScatterError):
        parse_scatter("not a scatter file")
    with pytest.raises(ScatterError):
        parse_scatter_file(tmp_path / "missing.txt")


def test_plugin_and_cli_mtk_scatter_info(tmp_path, capsys):
    scatter = tmp_path / "scatter.txt"
    scatter.write_text(
        "- partition_index: SYS0\n"
        "  partition_name: boot\n"
        "  file_name: boot.img\n"
        "  is_download: true\n"
        "  physical_start_addr: 0x100000\n"
        "  partition_size: 0x200000\n"
        "  region: EMMC_USER\n"
        "  boundary_check: true\n"
        "  is_reserved: false\n",
        encoding="utf-8")
    def never(_settings):
        raise AssertionError("scatter parse must not open a device")

    plugin = MediaTekPlugin(load_settings(user_path=""), mtk_transport_factory=never)
    res = plugin.run("mtk_scatter_info", make_ctx("mtk_scatter_info", scatter=str(scatter)))
    assert res.ok, res.message
    assert res.data["partition_count"] == 1
    assert res.data["partitions"][0]["name"] == "boot"
    assert res.data["device_partition_table_support"]["nand_pmt"] is False
    assert res.data["device_partition_table_support"]["nor_pmt"] is False
    res_missing = plugin.run("mtk_scatter_info", make_ctx("mtk_scatter_info", scatter=str(tmp_path / "missing.txt")))
    assert not res_missing.ok and "scatter parse failed" in res_missing.message

    rc = cli_main(["mediatek", "scatter-info", "--scatter", str(scatter)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and out["data"]["partition_count"] == 1


def test_da_fragmented_frame_delivery():
    class FragmentedFake(FakeMtkTransport):
        def read(self, size, timeout_ms=1000):
            return super().read(min(size, 1), timeout_ms=timeout_ms)

    fake = FragmentedFake(packet_len=512)
    fake.enter_da_mode()
    c = MtkDaClient(fake)
    c.connect()
    info = c.get_storage_info()
    assert info.storage_type == "emmc"
    parts = c.read_partition_table()
    assert [p.name for p in parts] == ["boot", "frp", "system"]
    raw = c.read_flash(100 * 512, 16)
    assert raw == bytes(fake.storage[0][100 * 512:100 * 512 + 16])


def test_da_malformed_magic_raises():
    fake = FakeMtkTransport()
    fake.enter_da_mode()
    c = MtkDaClient(fake)
    c.connect()
    fake.out.extend(b"\x00" * 12)
    with pytest.raises(MtkProtocolError):
        c.status()


def test_mtk_checksum_and_target_config():
    data = struct.pack("<HHH", 0x1122, 0x3344, 0x5566)
    assert compute_da_checksum(data) == (0x1122 ^ 0x3344 ^ 0x5566)
    assert compute_da_checksum(b"\x01\x02\x03") == (0x0201 ^ 0x0003)
    flags = parse_target_config(TARGET_SBC | TARGET_SLA | TARGET_DAA)
    assert flags["sbc"] and flags["sla"] and flags["daa"]
    assert not flags["memread"] and not flags["cert"]


def test_resolve_da_requires_existing_file_and_address(tmp_path):
    da = make_da_file(tmp_path)
    data, addr = resolve_da(da, "0x40000000")
    assert len(data) == 64 and addr == 0x40000000
    with pytest.raises(MtkError):
        resolve_da(da, None)
    with pytest.raises(MtkError):
        resolve_da(tmp_path / "missing.bin", "0x40000000")
    with pytest.raises(MtkError):
        resolve_da(da, "not-an-address")


def test_handshake_brom_and_preloader_modes():
    fake = FakeMtkTransport(start_mode="brom")
    client = MtkBromClient(fake)
    assert client.handshake(attempts=1) is True
    info = client.identify()
    assert info.mode == "brom" and info.hw_code == 0x6765 and info.hw_version == 1
    assert info.auth_protected is False

    fake2 = FakeMtkTransport(start_mode="preloader")
    client2 = MtkBromClient(fake2)
    assert client2.handshake(attempts=1) is True
    info2 = client2.identify()
    assert info2.mode == "preloader"


def test_handshake_failure_raises():
    fake = FakeMtkTransport(handshake_ok=False)
    client = MtkBromClient(fake)
    with pytest.raises(MtkHandshakeError):
        client.handshake(attempts=1, timeout_ms=10)


def test_auth_flags_and_send_da_auth_status_are_refused(tmp_path):
    fake = FakeMtkTransport(target_config=TARGET_SBC | TARGET_SLA | TARGET_DAA)
    client = MtkBromClient(fake)
    client.handshake(attempts=1)
    info = client.identify()
    assert info.auth_protected is True and info.sla and info.daa and info.sbc
    with pytest.raises(MtkAuthRequired) as exc:
        client.assert_not_auth_protected(info)
    assert "SLA" in str(exc.value) or "authentication" in str(exc.value).lower()

    # send_da status 0x1D0D (SLA required) is refused before uploading data.
    fake2 = FakeMtkTransport(send_da_status=0x1D0D)
    client2 = MtkBromClient(fake2)
    client2.handshake(attempts=1)
    with pytest.raises(MtkAuthRequired):
        client2.send_da(b"\x11" * 128, 0x40000000)
    assert fake2.da_received == b""


def test_send_da_upload_jump_and_sync(tmp_path):
    da = make_da_file(tmp_path, size=1025)
    data, addr = resolve_da(da, "0x40000000")
    fake = FakeMtkTransport()
    client = MtkBromClient(fake)
    client.handshake(attempts=1)
    info = client.identify()
    client.assert_not_auth_protected(info)
    res = client.send_da(data, addr)
    assert res["bytes"] == 1026  # odd size padded
    assert fake.da_received == data + b"\x00"
    assert fake.zlps > 0
    client.jump_da(addr)
    assert fake.da_jumped and fake.jump_addr == addr and fake.mode == "da"
    assert fake.out[:1] == b"\xc0"
    # Complete DA sync path.
    fake.out.clear()
    fake.out.extend(b"\xc0")
    da_client = MtkDaClient(fake)
    da_client.connect()
    assert da_client.get_da_version() == "scaffold-da"


def test_da_storage_type_detection_all_types():
    for stype, sector in (("emmc", 512), ("ufs", 4096), ("nand", 2048), ("nor", 256)):
        fake = FakeMtkTransport(storage_type=stype, sector_size=sector, total_sectors=16)
        fake.enter_da_mode()
        c = MtkDaClient(fake)
        c.connect()
        info = c.get_storage_info()
        assert info.storage_type == stype
        assert info.sector_size == sector
        assert info.capacity_bytes > 0


def test_da_sla_enabled_status_refused():
    fake = FakeMtkTransport(sla_enabled=True)
    fake.enter_da_mode()
    with pytest.raises(MtkAuthRequired):
        MtkDaClient(fake).connect()


def test_da_gpt_read_partition_and_read_write():
    fake = FakeMtkTransport(packet_len=512)
    fake.enter_da_mode()
    c = MtkDaClient(fake)
    c.connect()
    storage = c.get_storage_info()
    assert storage.storage_type == "emmc" and storage.sector_size == 512
    parts = c.read_partition_table()
    names = [p.name for p in parts]
    assert names == ["boot", "frp", "system"]
    boot = c.find_partition("boot", parts)
    assert boot is not None and boot.start_sector == 100 and boot.num_sectors == 8
    original = c.read_flash(boot.start_sector * 512, boot.num_sectors * 512)
    assert original == bytes(fake.storage[0][100 * 512:108 * 512])
    new_data = bytes((0xA5 ^ (i % 251)) for i in range(2048))
    c.write_flash(boot.start_sector * 512, 2048, new_data)
    assert bytes(fake.storage[0][100 * 512:100 * 512 + 2048]) == new_data
    assert c.read_flash(boot.start_sector * 512, 2048) == new_data


def test_da_nand_partition_table_is_explicitly_unsupported():
    fake = FakeMtkTransport(storage_type="nand", sector_size=2048, total_sectors=16)
    fake.enter_da_mode()
    c = MtkDaClient(fake)
    c.connect()
    assert c.get_storage_info().storage_type == "nand"
    with pytest.raises(MtkProtocolError) as exc:
        c.read_partition_table()
    assert "not implemented in the scaffold" in str(exc.value)


# ---------------------------------------------------------------------------
# Plugin operations
# ---------------------------------------------------------------------------

def test_plugin_brom_info_dry_run_and_real(tmp_path):
    calls = []
    plugin = MediaTekPlugin(load_settings(user_path=""),
                            mtk_transport_factory=lambda s: calls.append(1) or FakeMtkTransport())
    ctx = make_ctx("mtk_brom_info")
    ctx.dry_run = True
    res = plugin.run("mtk_brom_info", ctx)
    assert res.ok and "Dry run" in res.message and calls == []
    res = plugin.run("mtk_brom_info", make_ctx("mtk_brom_info"))
    assert res.ok, res.message
    assert res.data["mode"] == "brom" and res.data["hw_code"] == "0x6765"
    assert res.data["auth_protected"] is False and calls


def test_plugin_auth_protected_target_blocks_da_operations(tmp_path):
    da = make_da_file(tmp_path)
    fake = FakeMtkTransport(target_config=TARGET_SLA | TARGET_DAA)
    plugin = MediaTekPlugin(load_settings(user_path=""), mtk_transport_factory=lambda s: fake)
    # Read-only info still reports the protection flags.
    res = plugin.run("mtk_brom_info", make_ctx("mtk_brom_info"))
    assert res.ok and res.data["auth_protected"] is True
    # DA upload/read/write are refused before any upload.
    res = plugin.run("mtk_da_info", make_ctx("mtk_da_info", da=str(da), da_addr="0x40000000"))
    assert not res.ok and ("SLA" in res.message or "authentication" in res.message.lower())
    assert fake.da_received == b"" and not fake.da_jumped
    img = tmp_path / "boot.bin"
    img.write_bytes(b"\x11" * 512)
    res = plugin.run("mtk_write_partition", make_ctx(
        "mtk_write_partition", da=str(da), da_addr="0x40000000", partition="boot",
        image=str(img), confirm="CONFIRM", write_token="WRITE_BOOT"))
    assert not res.ok and ("SLA" in res.message or "authentication" in res.message.lower())
    assert fake.da_received == b""


def test_plugin_da_info_success(tmp_path):
    da = make_da_file(tmp_path)
    fake = FakeMtkTransport()
    plugin = MediaTekPlugin(load_settings(user_path=""), mtk_transport_factory=lambda s: fake)
    ctx = make_ctx("mtk_da_info", da=str(da), da_addr="0x40000000")
    ctx.dry_run = True
    res = plugin.run("mtk_da_info", ctx)
    assert res.ok and "Dry run" in res.message and fake.da_received == b""
    res = plugin.run("mtk_da_info", make_ctx("mtk_da_info", da=str(da), da_addr="0x40000000"))
    assert res.ok, res.message
    assert res.data["storage"]["storage_type"] == "emmc"
    assert res.data["da_version"] == "scaffold-da"
    names = [p["name"] for p in res.data["partitions"]]
    assert names == ["boot", "frp", "system"]
    assert fake.da_jumped is True


def test_plugin_backup_partition(tmp_path):
    da = make_da_file(tmp_path)
    fake = FakeMtkTransport()
    original = bytes((i * 13) % 256 for i in range(4 * 512))
    fake.storage[0][200 * 512:204 * 512] = original
    plugin = MediaTekPlugin(load_settings(user_path=""), mtk_transport_factory=lambda s: fake)
    ctx = make_ctx("mtk_backup_partition", da=str(da), da_addr="0x40000000",
                   partition="frp", backup_dir=str(tmp_path / "out"))
    res = plugin.run("mtk_backup_partition", ctx)
    assert res.ok, res.message
    bp = Path(res.data["backup"]["path"])
    assert bp.read_bytes() == original
    assert res.data["backup"]["sha256"] == hashlib.sha256(original).hexdigest()
    assert res.data["partition"]["name"] == "frp"


def test_plugin_write_partition_gates_and_success(tmp_path):
    da = make_da_file(tmp_path)
    fake = FakeMtkTransport()
    old = bytes((0x33 + i % 7) for i in range(8 * 512))
    fake.storage[0][100 * 512:108 * 512] = old
    calls = []
    gated = MediaTekPlugin(load_settings(user_path=""),
                           mtk_transport_factory=lambda s: calls.append(1) or fake)
    img = tmp_path / "boot.bin"
    img.write_bytes(bytes((0x5A ^ (i % 31)) for i in range(1000)))  # pads to 1024 bytes

    res = gated.run("mtk_write_partition", make_ctx(
        "mtk_write_partition", da=str(da), da_addr="0x40000000", partition="boot", image=str(img),
        write_token="WRITE_BOOT"))
    assert not res.ok and "Confirmation required" in res.message and calls == []
    res = gated.run("mtk_write_partition", make_ctx(
        "mtk_write_partition", da=str(da), da_addr="0x40000000", partition="boot", image=str(img),
        confirm="CONFIRM", write_token="WRITE_SYSTEM"))
    assert not res.ok and "WRITE_BOOT" in res.message and calls == []
    ctx = make_ctx("mtk_write_partition", da=str(da), da_addr="0x40000000", partition="boot",
                   image=str(img), confirm="CONFIRM", write_token="WRITE_BOOT")
    ctx.dry_run = True
    res = gated.run("mtk_write_partition", ctx)
    assert res.ok and "Dry run" in res.message and calls == []

    plugin = MediaTekPlugin(load_settings(user_path=""), mtk_transport_factory=lambda s: fake)
    res = plugin.run("mtk_write_partition", make_ctx(
        "mtk_write_partition", da=str(da), da_addr="0x40000000", partition="boot", image=str(img),
        backup_dir=str(tmp_path / "b"), confirm="CONFIRM", write_token="WRITE_BOOT", verify="1"))
    assert res.ok, res.message
    assert Path(res.data["backup"]["path"]).read_bytes() == old
    expected = img.read_bytes() + b"\x00" * 24
    assert bytes(fake.storage[0][100 * 512:100 * 512 + 1024]) == expected
    assert res.data["verify"]["ok"] is True
    assert res.data["padded_bytes"] == 1024


def test_plugin_write_partition_rejects_too_large_and_unknown_partition(tmp_path):
    da = make_da_file(tmp_path)
    fake = FakeMtkTransport()
    plugin = MediaTekPlugin(load_settings(user_path=""), mtk_transport_factory=lambda s: fake)
    big = tmp_path / "big.bin"
    big.write_bytes(b"\x99" * (8 * 512 + 1))
    res = plugin.run("mtk_write_partition", make_ctx(
        "mtk_write_partition", da=str(da), da_addr="0x40000000", partition="boot", image=str(big),
        confirm="CONFIRM", write_token="WRITE_BOOT", skip_backup="1"))
    assert not res.ok and "larger than partition" in res.message
    assert fake.writes == 0
    small = tmp_path / "small.bin"
    small.write_bytes(b"\x22" * 512)
    plugin2 = MediaTekPlugin(load_settings(user_path=""), mtk_transport_factory=lambda s: FakeMtkTransport())
    res = plugin2.run("mtk_write_partition", make_ctx(
        "mtk_write_partition", da=str(da), da_addr="0x40000000", partition="nosuch", image=str(small),
        confirm="CONFIRM", write_token="WRITE_NOSUCH", skip_backup="1"))
    assert not res.ok and "not found" in res.message


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_mediatek_brom_and_write_dry_runs(tmp_path, capsys):
    rc = cli_main(["mediatek", "brom-info", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and "Dry run" in out["message"]
    da = make_da_file(tmp_path)
    img = tmp_path / "boot.bin"
    img.write_bytes(b"\x01" * 512)
    rc = cli_main(["mediatek", "write-partition", "--da", str(da), "--da-addr", "0x40000000",
                   "--partition", "boot", "--image", str(img), "--confirm", "CONFIRM",
                   "--write-token", "WRITE_BOOT", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    rc = cli_main(["mediatek", "write-partition", "--da", str(da), "--da-addr", "0x40000000",
                   "--partition", "boot", "--image", str(img), "--confirm", "CONFIRM",
                   "--write-token", "bad", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and "WRITE_BOOT" in out["message"]
    rc = cli_main(["mediatek", "da-info", "--da", str(da), "--da-addr", "0x40000000", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True


# ---------------------------------------------------------------------------
# Protocol/transport hardening
# ---------------------------------------------------------------------------

def test_brom_target_config_auth_status_and_identify_refusal():
    fake = FakeMtkTransport(target_config_status=0x1D0D)
    client = MtkBromClient(fake)
    client.handshake(attempts=1)
    with pytest.raises(MtkAuthRequired):
        client.get_target_config()
    fake2 = FakeMtkTransport(target_config_status=0x1D0D)
    client2 = MtkBromClient(fake2)
    client2.handshake(attempts=1)
    with pytest.raises(MtkAuthRequired):
        client2.identify()


def test_brom_nack_versions_and_send_da_address_validation():
    class NackTransport:
        max_packet_size = 512

        def __init__(self, reply):
            self.reply = reply

        def write(self, data, timeout_ms=5000):
            return None

        def read(self, size, timeout_ms=1000):
            return self.reply

    client = MtkBromClient(NackTransport(b"\xa5"))
    with pytest.raises(MtkProtocolError, match="NACK"):
        client.get_bl_version()
    client = MtkBromClient(NackTransport(b"\xa5"))
    with pytest.raises(MtkProtocolError, match="NACK"):
        client.get_brom_version()

    fake = FakeMtkTransport()
    with pytest.raises(MtkError):
        MtkBromClient(fake).send_da(b"\x11" * 8, -1)
    with pytest.raises(MtkError):
        MtkBromClient(fake).send_da(b"\x11" * 8, 0x100000000)
    assert fake.da_received == b""


def test_da_status_rejects_unreasonable_length_and_resolve_da_io_error(tmp_path, monkeypatch):
    class BigFrameTransport:
        def __init__(self):
            self.buf = bytearray(struct.pack("<III", XFLASH_MAGIC, DT_PROTOCOL_FLOW, 64 * 1024 * 1024 + 1))

        def read(self, size, timeout_ms=1000):
            take = min(size, len(self.buf))
            data = bytes(self.buf[:take])
            del self.buf[:take]
            return data

        def write(self, data, timeout_ms=5000):
            return None

    with pytest.raises(MtkProtocolError, match="Unreasonable"):
        MtkDaClient(BigFrameTransport()).status()

    da = make_da_file(tmp_path)

    def denied(self):
        raise OSError("access denied")

    monkeypatch.setattr(Path, "read_bytes", denied)
    with pytest.raises(MtkError, match="Could not read"):
        resolve_da(da, "0x40000000")


def test_pyusb_mtk_transport_claim_failure_and_timeout(monkeypatch):
    class FakeEp:
        bmAttributes = 2

        def __init__(self, addr):
            self.bEndpointAddress = addr
            self.wMaxPacketSize = 512

    class FakeIntf:
        bInterfaceNumber = 0
        bmAttributes = 0

        def __iter__(self):
            return iter([FakeEp(0x81), FakeEp(0x02)])

    class FakeDev:
        idVendor = 0x0E8D
        idProduct = 0x0003
        serial_number = "MTK123"

        def set_configuration(self):
            return None

        def get_active_configuration(self):
            return [FakeIntf()]

    class FakeUtil:
        @staticmethod
        def claim_interface(dev, iface):
            raise RuntimeError("interface busy")

        @staticmethod
        def release_interface(dev, iface):
            return None

        @staticmethod
        def dispose_resources(dev):
            return None

    class FakeCore:
        @staticmethod
        def find(**kwargs):
            return [FakeDev()]

    class FakeUsb:
        util = FakeUtil
        core = FakeCore

    transport = PyUsbMtkTransport()
    monkeypatch.setattr(transport, "_prepare_usb", lambda: FakeUsb())
    with pytest.raises(MtkError, match="Could not claim"):
        transport.open()
    assert transport._device is None and transport._claimed_if is None and transport._ep_in is None

    class TimeoutEp:
        def read(self, size, timeout=None):
            exc = OSError("timeout from libusb")
            exc.errno = 110
            raise exc

    transport._ep_in = TimeoutEp()
    assert transport.read(16, timeout_ms=10) == b""
