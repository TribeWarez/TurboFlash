import struct
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from turboflash.core.models import OperationContext
from turboflash.core.settings import load_settings
from turboflash.device.qcom_edl import (
    EdlError,
    EdlSession,
    FirehoseClient,
    FirehoseError,
    FirehoseNak,
    PyUsbEdlTransport,
    SaharaClient,
    SaharaError,
    build_hello_resp,
    parse_firehose_response,
    parse_gpt,
    sha256_bytes,
    xml_configure,
    xml_erase,
    xml_getvar,
    xml_power,
    xml_read,
)
from turboflash.plugins.qualcomm import QualcommPlugin


def make_gpt_buffer(sector_size=512, partitions=(("frp", 100, 8), ("persist", 200, 8), ("misc", 300, 4)),
                    total_bytes=None, num_entries=128):
    total_bytes = total_bytes or (-(-(2 * sector_size + num_entries * 128) // sector_size) * sector_size + sector_size * 4)
    buf = bytearray(total_bytes)
    # Protective MBR at LBA0
    buf[446 + 4] = 0xEE
    buf[446 + 8:446 + 12] = (1).to_bytes(4, "little")
    buf[446 + 12:446 + 16] = (min(0xFFFFFFFF, total_bytes // sector_size - 1)).to_bytes(4, "little")
    buf[510:512] = b"\x55\xaa"
    # GPT header at LBA1
    h = sector_size
    buf[h:h + 8] = b"EFI PART"
    struct.pack_into("<I", buf, h + 8, 0x00010000)
    struct.pack_into("<I", buf, h + 12, 92)
    struct.pack_into("<Q", buf, h + 24, 1)
    struct.pack_into("<Q", buf, h + 32, total_bytes // sector_size - 1)
    struct.pack_into("<Q", buf, h + 72, 2)  # entry_lba
    struct.pack_into("<I", buf, h + 80, num_entries)
    struct.pack_into("<I", buf, h + 84, 128)
    eoff = 2 * sector_size
    for i, (name, start, sectors) in enumerate(partitions):
        o = eoff + i * 128
        buf[o:o + 16] = bytes([0x10 + i] * 16)
        buf[o + 16:o + 32] = bytes([0xA0 + i] * 16)
        struct.pack_into("<Q", buf, o + 32, start)
        struct.pack_into("<Q", buf, o + 40, start + sectors - 1)
        struct.pack_into("<Q", buf, o + 48, 0)
        nm = name.encode("utf-16le")[:72]
        buf[o + 56:o + 56 + len(nm)] = nm
    return bytes(buf)


class FakeFirehoseTransport:
    """Simulates a Firehose-only or Sahara->Firehose EDL device."""

    def __init__(self, sector_size=512, partitions=(("frp", 100, 8), ("persist", 200, 8)),
                 total_sectors=1024, sahara_loader=None, memory_type="emmc",
                 raw_without_ack=False, lun_partitions=None, fail_program=False,
                 fail_patch=False):
        self.sector_size = sector_size
        self.total_sectors = total_sectors
        self.storage = {}
        self.out = bytearray()
        self.writes = []
        self.erasures = []
        self.powered = None
        self.closed = False
        self.memory_type = memory_type
        self.raw_without_ack = raw_without_ack
        self.fail_program = fail_program
        self.fail_patch = fail_patch
        self.raw_chunks = []
        self.zlps = 0
        self.programs = []
        self.patches = []
        self._program = None
        self.max_packet_size = 512
        if lun_partitions is None:
            lun_partitions = {0: partitions}
        for lun, parts in lun_partitions.items():
            self.storage[int(lun)] = bytearray(total_sectors * sector_size)
            self._build_gpt(parts, int(lun))
        self.sahara_loader = sahara_loader
        self.sahara_mode = sahara_loader is not None
        self.sahara_stage = "hello" if self.sahara_mode else "firehose"
        self.loader_received = bytearray()
        self.hello_resp = None
        if self.sahara_mode:
            self.out.extend(struct.pack("<12I", 1, 0x30, 2, 1, 0x10000, 0, 0, 0, 0, 0, 0, 0))
        self.configure_calls = []

    def _build_gpt(self, partitions, lun=0):
        buf = make_gpt_buffer(self.sector_size, partitions,
                              total_bytes=self.total_sectors * self.sector_size)
        self.storage[lun][:len(buf)] = buf

    def put(self, start_sector, data, lun=0):
        off = start_sector * self.sector_size
        self.storage[lun][off:off + len(data)] = data

    def get(self, start_sector, length, lun=0):
        off = start_sector * self.sector_size
        return bytes(self.storage[lun][off:off + length])

    def _ack(self, extra=""):
        return f'<?xml version="1.0" encoding="UTF-8" ?><data><response value="ACK" {extra}/></data>'.encode()

    def _nak(self, extra=""):
        return f'<?xml version="1.0" encoding="UTF-8" ?><data><response value="NAK" {extra}/></data>'.encode()

    def _queue_read_data(self):
        off = len(self.loader_received)
        remaining = len(self.sahara_loader) - off
        if remaining <= 0:
            self.out.extend(struct.pack("<4I", 4, 0x10, 1, 0))  # END_IMAGE_TX
            return
        n = min(256, remaining)
        self.out.extend(struct.pack("<5I", 3, 0x14, 1, off, n))  # READ_DATA

    def _handle_sahara_write(self, data):
        if self.sahara_stage == "hello":
            self.hello_resp = data
            assert struct.unpack_from("<I", data, 0)[0] == 2
            self.sahara_stage = "loader"
            self._queue_read_data()
        elif self.sahara_stage == "loader":
            if len(data) >= 8 and struct.unpack_from("<I", data, 0)[0] == 5:
                assert struct.unpack_from("<I", data, 4)[0] == 8
                self.out.extend(struct.pack("<4I", 6, 0x10, 1, 0))  # DONE_RESP
                self.sahara_stage = "firehose"
            else:
                self.loader_received.extend(data)
                self._queue_read_data()

    def _handle_firehose_write(self, data):
        root = ET.fromstring(data.decode("utf-8"))
        child = list(root)[0]
        tag = child.tag.lower()
        if tag == "nop":
            self.out.extend(self._ack())
        elif tag == "configure":
            mem = child.attrib.get("MemoryName", "")
            self.configure_calls.append(mem)
            if mem.lower() == self.memory_type:
                name = "eMMC" if mem.lower() == "emmc" else "UFS"
                self.out.extend(self._ack(f'MemoryName="{name}" MaxPayloadSizeToTargetInBytes="1048576"'))
            else:
                self.out.extend(self._nak())
        elif tag == "getvar":
            key = child.attrib.get("value", "")
            self.out.extend(self._ack()[:-len(b"</data>")] +
                            f'<data key="{key}" value="268435456"/></data>'.encode())
        elif tag == "read":
            ss = int(child.attrib["SECTOR_SIZE_IN_BYTES"])
            n = int(child.attrib["num_partition_sectors"])
            lun = int(child.attrib["physical_partition_number"])
            start = int(child.attrib["start_sector"])
            raw = self.get(start, n * ss, lun)
            if self.raw_without_ack:
                self.out.extend(raw)
            else:
                self.out.extend(self._ack('rawmode="true"') + raw)
        elif tag == "erase":
            ss = int(child.attrib["SECTOR_SIZE_IN_BYTES"])
            n = int(child.attrib["num_partition_sectors"])
            lun = int(child.attrib["physical_partition_number"])
            start = int(child.attrib["start_sector"])
            self.erasures.append((lun, start, n, ss))
            off = start * ss
            self.storage[lun][off:off + n * ss] = b"\x00" * (n * ss)
            self.out.extend(self._ack())
        elif tag == "program":
            ss = int(child.attrib["SECTOR_SIZE_IN_BYTES"])
            n = int(child.attrib["num_partition_sectors"])
            lun = int(child.attrib["physical_partition_number"])
            start = int(child.attrib["start_sector"])
            self.programs.append((lun, start, n, ss))
            self._program = {"lun": lun, "start": start, "sectors": n, "ss": ss,
                             "remaining": n * ss, "buf": bytearray()}
            self.out.extend(self._ack())
        elif tag == "patch":
            ss = int(child.attrib["SECTOR_SIZE_IN_BYTES"])
            lun = int(child.attrib["physical_partition_number"])
            start = int(child.attrib["start_sector"])
            byte_off = int(child.attrib["byte_offset"])
            size = int(child.attrib["size_in_bytes"])
            value = child.attrib["value"]
            self.patches.append((lun, start, byte_off, size, value))
            if self.fail_patch:
                self.out.extend(self._nak())
            else:
                try:
                    raw = int(value, 0).to_bytes(size, "little", signed=False)
                    off = start * ss + byte_off
                    self.storage[lun][off:off + size] = raw
                except Exception:
                    pass
                self.out.extend(self._ack())
        elif tag == "power":
            self.powered = child.attrib.get("value")
            self.out.extend(self._ack())
        else:
            self.out.extend(self._nak())

    def _handle_program_chunk(self, data):
        st = self._program
        if len(data) > st["remaining"]:
            self._program = None
            self.out.extend(self._nak())
            return
        self.raw_chunks.append(len(data))
        st["buf"].extend(data)
        st["remaining"] -= len(data)
        if st["remaining"] == 0:
            lun, start, ss = st["lun"], st["start"], st["ss"]
            off = start * ss
            end = off + len(st["buf"])
            if end > len(self.storage[lun]) or self.fail_program:
                self.out.extend(self._nak())
            else:
                self.storage[lun][off:end] = st["buf"]
                self.out.extend(self._ack())
            self._program = None

    def write_zlp(self, timeout_ms=1000):
        self.zlps += 1

    def read(self, size, timeout_ms=1000):
        take = min(size, len(self.out))
        data = bytes(self.out[:take])
        del self.out[:take]
        return data

    def write(self, data, timeout_ms=5000):
        data = bytes(data)
        self.writes.append(data)
        if self.sahara_stage in ("hello", "loader"):
            self._handle_sahara_write(data)
        elif self._program is not None:
            self._handle_program_chunk(data)
        else:
            self._handle_firehose_write(data)

    def reopen(self, timeout=12.0):
        return None

    def close(self):
        self.closed = True


# ---------------------------------------------------------------------------
# Protocol-level tests
# ---------------------------------------------------------------------------

def test_recovered_firehose_xml_templates():
    assert xml_read(0, 0x100, 8, 512) == (
        '<?xml version="1.0" encoding="UTF-8" ?><data><read SECTOR_SIZE_IN_BYTES="512" '
        'num_partition_sectors="8" physical_partition_number="0" start_sector="256" /></data>')
    assert xml_erase(2, 0x100, 8, 4096) == (
        '<?xml version="1.0" encoding="UTF-8" ?><data><erase physical_partition_number="2" '
        'start_sector="256" num_partition_sectors="8" SECTOR_SIZE_IN_BYTES="4096"  /></data>')
    assert '<power value="reset" />' in xml_power("reset")
    assert '<power value="reset_to_edl" />' in xml_power("reset_to_edl")
    assert '<nop value="Hello" />' in __import__("turboflash.device.qcom_edl", fromlist=["xml_doc"]).xml_doc('<nop value="Hello" />')
    assert 'MemoryName="ufs"' in xml_configure("ufs", 1048576)
    assert '<getvar value="max-download-size" />' in xml_getvar("max-download-size")


def test_parse_firehose_response_ack_logs_and_nak():
    text = ('<data><log value="INFO: hello"/><response value="ACK" MemoryName="eMMC" '
            'MaxPayloadSizeToTargetInBytes="1048576" rawmode="true"/><data key="serial" value="ABC"/></data>')
    r = parse_firehose_response(text)
    assert r.ok and r.response == "ACK"
    assert r.attrs["MemoryName"] == "eMMC"
    assert r.attrs["rawmode"] == "true"
    assert r.logs == ["INFO: hello"]
    assert r.data["serial"] == "ABC"
    n = parse_firehose_response("<data><response value=\"NAK\"/><log value=\"bad\"/></data>")
    assert not n.ok and n.response == "NAK" and n.logs == ["bad"]
    assert parse_firehose_response("garbage").response == ""


def test_build_hello_resp():
    pkt = build_hello_resp()
    assert len(pkt) == 0x30
    vals = struct.unpack("<12I", pkt)
    assert vals[0] == 2 and vals[1] == 0x30 and vals[2] == 2 and vals[3] == 1


def test_parse_gpt_emmc_and_ufs():
    for ss in (512, 4096):
        parts = parse_gpt(make_gpt_buffer(ss), ss, lun=1)
        names = [p.name for p in parts]
        assert names == ["frp", "persist", "misc"]
        frp = parts[0]
        assert frp.lun == 1 and frp.start_sector == 100 and frp.end_sector == 107 and frp.num_sectors == 8
        assert frp.sector_size == ss
    with pytest.raises(EdlError):
        parse_gpt(b"\x00" * 4096, 512)
    with pytest.raises(EdlError):
        parse_gpt(make_gpt_buffer(512)[:600], 512)


def test_firehose_configure_read_getvar_erase():
    dev = FakeFirehoseTransport(sector_size=512)
    dev.put(100, b"FRP-DATA" * 64)
    orig = dev.get(100, 512)
    client = FirehoseClient(dev)
    assert client.nop().ok
    cfg = client.configure("emmc")
    assert cfg.ok and cfg.attrs["MemoryName"] == "eMMC"
    gv = client.getvar("max-download-size")
    assert gv.ok and gv.data["max-download-size"] == "268435456"
    data = client.read_sectors(0, 100, 1, 512)
    assert data == orig
    resp = client.erase_sectors(0, 100, 1, 512)
    assert resp.ok and dev.erasures == [(0, 100, 1, 512)]
    assert dev.get(100, 512) == b"\x00" * 512


def test_firehose_read_without_ack_prefix():
    dev = FakeFirehoseTransport(raw_without_ack=True)
    dev.put(100, b"RAWONLY" * 10)
    client = FirehoseClient(dev)
    data = client.read_sectors(0, 100, 1, 512)
    assert data[:70] == b"RAWONLY" * 10 and len(data) == 512


def test_firehose_nak_raises():
    dev = FakeFirehoseTransport(memory_type="emmc")
    client = FirehoseClient(dev)
    with pytest.raises(FirehoseNak):
        client.configure("ufs")


def test_sahara_client_upload_loader():
    loader = bytes(range(256)) * 5 + b"tail"
    dev = FakeFirehoseTransport(sahara_loader=loader)
    sahara = SaharaClient(dev)
    sent = sahara.upload_loader(loader)
    assert sent == len(loader)
    assert bytes(dev.loader_received) == loader
    assert dev.sahara_stage == "firehose"
    assert dev.hello_resp is not None and struct.unpack_from("<I", dev.hello_resp, 0)[0] == 2


def test_sahara_invalid_chunk_request_raises():
    class BadSahara(FakeFirehoseTransport):
        def _queue_read_data(self):
            self.out.extend(struct.pack("<5I", 3, 0x14, 1, 0, 0xFFFFFF))
    dev = BadSahara(sahara_loader=b"x" * 100)
    sahara = SaharaClient(dev)
    with pytest.raises(SaharaError):
        sahara.upload_loader(b"x" * 100)


def test_session_connect_already_firehose_and_configure_auto_ufs():
    dev = FakeFirehoseTransport(memory_type="ufs", sector_size=4096)
    session = EdlSession(dev)
    session.open()
    assert not session.loader_uploaded
    resp = session.configure("auto")
    assert resp.ok
    assert session.memory_name == "UFS" and session.sector_size == 4096
    assert dev.configure_calls == ["emmc", "ufs"]  # auto fallback
    parts = session.read_gpt(0)
    assert parts[0].name == "frp"
    session.close()
    assert dev.closed


def test_session_connect_sahara_then_firehose(tmp_path):
    loader = bytes(range(1, 200)) * 4
    loader_file = tmp_path / "prog_firehose_ddr.elf"
    loader_file.write_bytes(loader)
    dev = FakeFirehoseTransport(sahara_loader=loader)
    session = EdlSession(dev)
    session.open(str(loader_file))
    assert session.loader_uploaded
    assert session.hello is not None and session.hello.version == 2
    assert bytes(dev.loader_received) == loader
    session.configure("emmc")
    assert session.memory_name == "eMMC"
    session.close()


def test_session_sahara_requires_loader():
    dev = FakeFirehoseTransport(sahara_loader=b"x" * 100)
    session = EdlSession(dev)
    with pytest.raises(EdlError):
        session.open(None)


# ---------------------------------------------------------------------------
# Plugin integration tests
# ---------------------------------------------------------------------------

def make_ctx(operation, **inputs):
    return OperationContext(plugin="qualcomm", operation=operation,
                            input={k: str(v) for k, v in inputs.items()},
                            settings=load_settings())


def test_edl_info_dry_run_does_not_touch_transport(monkeypatch):
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("must not open")))
    ctx = make_ctx("edl_info")
    ctx.dry_run = True
    res = plugin.run("edl_info", ctx)
    assert res.ok and "Dry run" in res.message


def test_plugin_edl_info_firehose():
    dev = FakeFirehoseTransport()
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: dev)
    res = plugin.run("edl_info", make_ctx("edl_info", loader="", memory="auto"))
    assert res.ok, res.message
    assert res.data["memory_name"] == "eMMC" and res.data["sector_size"] == 512
    assert res.data["loader_uploaded"] is False
    assert res.data["getvars"]["max-download-size"]["data"]["max-download-size"] == "268435456"
    assert dev.closed


def test_plugin_edl_info_with_sahara_loader(tmp_path):
    loader = tmp_path / "prog_firehose_ddr.mbn"
    loader.write_bytes(b"L" * 1000)
    dev = FakeFirehoseTransport(sahara_loader=loader.read_bytes())
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: dev)
    res = plugin.run("edl_info", make_ctx("edl_info", loader=str(loader), memory="emmc"))
    assert res.ok, res.message
    assert res.data["loader_uploaded"] is True
    assert res.data["sahara_hello"]["version"] == 2
    assert bytes(dev.loader_received) == loader.read_bytes()


def test_plugin_edl_info_resolves_loader_folder(tmp_path):
    loader = bytes(range(256)) * 3
    (tmp_path / "prog_firehose_ddr.elf").write_bytes(loader)
    dev = FakeFirehoseTransport(sahara_loader=loader)
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: dev)
    res = plugin.run("edl_info", make_ctx("edl_info", loader=str(tmp_path), memory="emmc"))
    assert res.ok, res.message
    assert res.data["loader_uploaded"] is True
    assert Path(res.data["loader"]).name == "prog_firehose_ddr.elf"


def test_plugin_edl_frp_erase_backup_and_verify(tmp_path):
    dev = FakeFirehoseTransport(partitions=(("frp", 100, 8), ("persist", 200, 8)))
    original = (b"FRP-BACKUP-ME-" * 600)[: 8 * 512]
    dev.put(100, original)
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: dev)
    backup_dir = tmp_path / "backups"
    ctx = make_ctx("edl_frp_erase", loader="", lun=0, partition="frp", memory="auto",
                   backup_dir=str(backup_dir), verify="1", reset="0", confirm="CONFIRM",
                   erase_token="ERASE_FRP")
    res = plugin.run("edl_frp_erase", ctx)
    assert res.ok, res.message
    backup_path = Path(res.data["backup"]["path"])
    assert backup_path.is_file() and backup_path.read_bytes() == original
    assert res.data["backup"]["sha256"] == sha256_bytes(original)
    assert dev.erasures == [(0, 100, 8, 512)]
    assert dev.get(100, 8 * 512) == b"\x00" * (8 * 512)
    assert res.data["readback"]["blank_ok"] is True
    assert "Read-back blank: yes" in res.message
    assert dev.powered is None
    assert dev.closed


def test_plugin_edl_frp_erase_manual_range(tmp_path):
    dev = FakeFirehoseTransport(partitions=())
    dev.put(300, b"MANUAL" * 100)
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: dev)
    ctx = make_ctx("edl_frp_erase", loader="", lun=0, partition="custom", start_sector=300, num_sectors=2,
                   backup_dir=str(tmp_path / "b"), confirm="CONFIRM", erase_token="ERASE_FRP", reset="1")
    res = plugin.run("edl_frp_erase", ctx)
    assert res.ok, res.message
    assert res.data["partition"]["source"] == "manual"
    assert dev.erasures == [(0, 300, 2, 512)]
    assert dev.powered == "reset"
    assert dev.get(300, 1024) == b"\x00" * 1024


def test_plugin_edl_frp_erase_requires_tokens_and_confirmation(tmp_path):
    calls = []
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: calls.append(1) or FakeFirehoseTransport())
    res = plugin.run("edl_frp_erase", make_ctx("edl_frp_erase", erase_token="ERASE_FRP"))
    assert not res.ok and "Confirmation required" in res.message and calls == []
    res = plugin.run("edl_frp_erase", make_ctx("edl_frp_erase", confirm="CONFIRM", erase_token="nope"))
    assert not res.ok and "ERASE_FRP" in res.message and calls == []


def test_plugin_edl_frp_erase_partition_not_found(tmp_path):
    dev = FakeFirehoseTransport(partitions=(("system", 100, 8), ("persist", 200, 8)))
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: dev)
    ctx = make_ctx("edl_frp_erase", confirm="CONFIRM", erase_token="ERASE_FRP", backup_dir=str(tmp_path))
    res = plugin.run("edl_frp_erase", ctx)
    assert not res.ok and "was not found in GPT" in res.message
    assert res.data["available_frp_like"] and "persist" in res.data["available_frp_like"][0]
    assert dev.erasures == []


def test_plugin_edl_frp_erase_dry_run_does_not_open_transport():
    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("must not open")))
    ctx = make_ctx("edl_frp_erase", confirm="CONFIRM", erase_token="ERASE_FRP", partition="frp")
    ctx.dry_run = True
    res = plugin.run("edl_frp_erase", ctx)
    assert res.ok and "Dry run" in res.message
    assert res.data["erase_token_ok"] is True


# ---------------------------------------------------------------------------
# Transport/protocol hardening
# ---------------------------------------------------------------------------

def test_firehose_skips_non_xml_prefix_and_buffers_rest():
    dev = FakeFirehoseTransport()
    client = FirehoseClient(dev, initial=b"boot log noise\r\n")
    resp = client.nop()
    assert resp.ok


def test_firehose_take_buffered_and_cancel_and_validation():
    dev = FakeFirehoseTransport()
    client = FirehoseClient(dev, initial=b"leftover")
    assert client.take_buffered() == b"leftover"
    assert client.take_buffered() == b""

    class PartialXmlTransport:
        def __init__(self):
            self.out = bytearray(b"<data><response")

        def read(self, size, timeout_ms=1000):
            data = bytes(self.out[:size])
            del self.out[:len(data)]
            return data

        def write(self, data, timeout_ms=5000):
            return None

    partial = FirehoseClient(PartialXmlTransport())
    with pytest.raises(FirehoseError, match="Timed out"):
        partial._recv_xml(timeout_ms=20)
    assert partial.take_buffered() == b"<data><response"

    cancelled = FirehoseClient(FakeFirehoseTransport(), cancel=lambda: True)
    with pytest.raises(FirehoseError, match="Cancelled"):
        cancelled.power(timeout_ms=50)

    normal = FirehoseClient(FakeFirehoseTransport())
    with pytest.raises(FirehoseError):
        normal.read_sectors(0, 0, 1, 0)
    with pytest.raises(FirehoseError):
        normal.read_sectors(-1, 0, 1, 512)
    with pytest.raises(FirehoseError):
        normal.erase_sectors(0, 0, 1, 0)
    with pytest.raises(FirehoseError):
        normal.program_sectors(0, 0, 1, 0, b"x")


def test_edl_session_read_error_wrap_and_cancel():
    class BadReadTransport:
        def open(self):
            return None

        def read(self, size, timeout_ms=1000):
            raise ValueError("usb boom")

        def write(self, data, timeout_ms=5000):
            return None

        def reopen(self, timeout=12.0):
            return None

        def close(self):
            return None

    with pytest.raises(EdlError, match="initial EDL greeting"):
        EdlSession(BadReadTransport()).open()

    class SilentTransport(BadReadTransport):
        def read(self, size, timeout_ms=1000):
            return b""

    session = EdlSession(SilentTransport(), cancel=lambda: True)
    with pytest.raises(EdlError, match="Cancelled"):
        session._wait_firehose_ready(timeout=1.0)


def test_pyusb_edl_transport_claim_failure_cleanup_and_timeout(monkeypatch):
    class FakeDev:
        serial_number = "EDL123"

        def set_configuration(self):
            return None

        def get_active_configuration(self):
            return {(0, 0): object()}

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

    transport = PyUsbEdlTransport()
    monkeypatch.setattr(transport, "_prepare_usb", lambda: FakeUsb())
    with pytest.raises(EdlError, match="Could not claim"):
        transport.open()
    assert transport._device is None and transport._ep_in is None and transport._claimed is False

    class TimeoutEp:
        def read(self, size, timeout=None):
            exc = OSError("wrapped timeout")
            exc.errno = 110
            raise exc

    transport._ep_in = TimeoutEp()
    assert transport.read(16, timeout_ms=10) == b""
