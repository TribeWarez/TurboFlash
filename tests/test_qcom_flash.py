import json
import struct
from pathlib import Path

import pytest

from tests.test_qcom_edl import FakeFirehoseTransport, make_gpt_buffer
from turboflash.core.models import OperationContext
from turboflash.core.process import ProcessResult
from turboflash.core.settings import load_settings
from turboflash.device.fastboot import FastbootClient, parse_fastboot_status
from turboflash.device.qcom_edl import (
    FirehoseClient,
    FirehoseError,
    FirehoseNak,
    parse_gpt,
    xml_patch,
    xml_program,
)
from turboflash.device.qcom_package import (
    CHUNK_TYPE_DONT_CARE,
    CHUNK_TYPE_FILL,
    CHUNK_TYPE_RAW,
    PackageError,
    build_flash_plan,
    discover_packages,
    evaluate_patch_value,
    evaluate_sector_expr,
    validate_patch_value,
    validate_plan_against_gpt,
)
from turboflash.plugins.qualcomm import QualcommPlugin

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def make_sparse_image(path: Path, block_size: int, chunks: list[tuple]) -> Path:
    """chunks: ('raw', bytes) | ('fill', u32, blocks) | ('dontcare', blocks)."""
    out = bytearray()
    out.extend(struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, block_size, 0, len(chunks), 0))
    # Placeholder header, rewritten after total_blocks is known.
    total_blocks = 0
    body = bytearray()
    for chunk in chunks:
        if chunk[0] == "raw":
            data = bytes(chunk[1])
            assert len(data) % block_size == 0
            blocks = len(data) // block_size
            body.extend(struct.pack("<HHII", CHUNK_TYPE_RAW, 0, blocks, 12 + len(data)))
            body.extend(data)
        elif chunk[0] == "fill":
            _, value, blocks = chunk
            body.extend(struct.pack("<HHII", CHUNK_TYPE_FILL, 0, blocks, 16))
            body.extend(struct.pack("<I", value))
        elif chunk[0] == "dontcare":
            blocks = chunk[1]
            body.extend(struct.pack("<HHII", CHUNK_TYPE_DONT_CARE, 0, blocks, 12))
        else:
            raise ValueError(chunk[0])
        total_blocks += blocks
    out[4:28] = struct.pack("<HHHHIIII", 1, 0, 28, 12, block_size, total_blocks, len(chunks), 0)
    out.extend(body)
    path.write_bytes(bytes(out))
    return path


def make_package(tmp_path: Path, *, with_sparse: bool = True, wipe_variant: bool = False,
                 bad_path: bool = False, extra_file: bool = False) -> Path:
    pkg = tmp_path / ("pkg_wipe" if wipe_variant else "pkg")
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "prog_firehose_ddr.elf").write_bytes(b"LOADER" * 200)
    boot = bytes((i * 7) % 256 for i in range(4096))
    (pkg / "boot.bin").write_bytes(boot)
    # Sparse system: one RAW block, one FILL block, one DONT_CARE? DONT_CARE would leave
    # gaps in the declared partition range; keep contiguous RAW+FILL for the valid package.
    make_sparse_image(pkg / "system.bin", 4096, [
        ("raw", bytes((0x40 + i % 16) for i in range(4096))),
        ("fill", 0x11223344, 1),
    ])
    entries = [
        '<program SECTOR_SIZE_IN_BYTES="512" file_sector_offset="0" filename="boot.bin" label="boot" '
        'num_partition_sectors="8" physical_partition_number="0" readbackverify="true" sparse="false" start_sector="100" />',
    ]
    if with_sparse:
        entries.append(
            '<program SECTOR_SIZE_IN_BYTES="512" file_sector_offset="0" filename="system.bin" label="system" '
            'num_partition_sectors="16" physical_partition_number="0" readbackverify="false" sparse="true" start_sector="300" />')
    if bad_path:
        (tmp_path / "outside.bin").write_bytes(b"X" * 512)
        entries.append(
            '<program SECTOR_SIZE_IN_BYTES="512" filename="../outside.bin" label="boot" '
            'num_partition_sectors="1" physical_partition_number="0" sparse="false" start_sector="100" />')
    raw_text = ('<?xml version="1.0" ?><data>' + "".join(entries) + '</data>')
    (pkg / "rawprogram0.xml").write_text(raw_text, encoding="utf-8")
    patch_text = (
        '<?xml version="1.0" ?><data>'
        '<patch SECTOR_SIZE_IN_BYTES="512" byte_offset="8" filename="DISK" physical_partition_number="0" '
        'size_in_bytes="4" start_sector="100" value="305419896" what="boot patch"/></data>')
    (pkg / "patch0.xml").write_text(patch_text, encoding="utf-8")
    if extra_file:
        (pkg / "rawprogram1_extra.xml").write_text(
            '<?xml version="1.0" ?><data>'
            '<program SECTOR_SIZE_IN_BYTES="512" file_sector_offset="0" filename="boot.bin" label="boot" '
            'num_partition_sectors="8" physical_partition_number="0" sparse="false" start_sector="100" />'
            '</data>', encoding="utf-8")
    return pkg


def make_ctx(operation: str, **inputs) -> OperationContext:
    return OperationContext(plugin="qualcomm", operation=operation,
                            input={k: str(v) for k, v in inputs.items()},
                            settings=load_settings(user_path=""))


def make_plugin(dev, backup_dir: Path | None = None) -> QualcommPlugin:
    settings = load_settings(user_path="")
    if backup_dir is not None:
        settings.set_adv("edl_backup_dir", str(backup_dir))
    return QualcommPlugin(settings, edl_transport_factory=lambda s: dev)


# ---------------------------------------------------------------------------
# Firehose program/patch protocol
# ---------------------------------------------------------------------------

def test_recovered_program_and_patch_xml_templates():
    assert xml_program(0, 0x100, 8, 512) == (
        '<?xml version="1.0" encoding="UTF-8" ?><data><program SECTOR_SIZE_IN_BYTES="512" '
        'num_partition_sectors="8" start_sector="256" physical_partition_number="0" /></data>')
    assert xml_program(1, 16, 2, 4096, filename="boot.img") == (
        '<?xml version="1.0" encoding="UTF-8" ?><data><program SECTOR_SIZE_IN_BYTES="4096" '
        'num_partition_sectors="2" start_sector="16" physical_partition_number="1" filename="boot.img" /></data>')
    assert xml_patch(0, 256, 8, 4, "1234", 512, what="x&y") == (
        '<?xml version="1.0" encoding="UTF-8" ?><data><patch SECTOR_SIZE_IN_BYTES="512" byte_offset="8" '
        'filename="DISK" physical_partition_number="0" size_in_bytes="4" start_sector="256" '
        'value="1234" what="x&amp;y"/></data>')


def test_firehose_program_chunking_zlp_and_storage():
    dev = FakeFirehoseTransport(partitions=(("boot", 100, 8),))
    data = bytes((i % 251) for i in range(4096))
    client = FirehoseClient(dev)
    client.zlp_aware = True
    client.max_packet_size = 512
    resp = client.program_sectors(0, 100, 8, 512, data, filename="boot.bin", chunk_bytes=1024)
    assert resp.ok
    assert dev.raw_chunks == [1024, 1024, 1024, 1024]
    assert dev.zlps == 4
    assert dev.get(100, 4096) == data
    assert dev.programs == [(0, 100, 8, 512)]


def test_firehose_program_source_truncated_and_nak():
    dev = FakeFirehoseTransport(partitions=(("boot", 100, 8),))
    client = FirehoseClient(dev)
    with pytest.raises(FirehoseError):
        client.program_sectors(0, 100, 8, 512, b"short")
    assert dev.programs == []  # rejected before sending a <program> command
    dev2 = FakeFirehoseTransport(partitions=(("boot", 100, 8),), fail_program=True)
    client2 = FirehoseClient(dev2)
    with pytest.raises(FirehoseNak):
        client2.program_sectors(0, 100, 2, 512, b"A" * 1024)
    # A callable source is also supported.
    dev3 = FakeFirehoseTransport(partitions=(("boot", 100, 8),))
    chunks = iter([b"B" * 512, b"C" * 512])
    client3 = FirehoseClient(dev3)
    resp = client3.program_sectors(0, 100, 2, 512, lambda n: next(chunks, b""))
    assert resp.ok and dev3.get(100, 1024) == b"B" * 512 + b"C" * 512


def test_firehose_patch_applies_bytes_and_nak():
    dev = FakeFirehoseTransport(partitions=(("boot", 100, 8),))
    client = FirehoseClient(dev)
    resp = client.patch(0, 100, 16, 4, "305419896", 512, what="test")
    assert resp.ok and dev.patches == [(0, 100, 16, 4, "305419896")]
    assert dev.get(100, 20)[16:20] == struct.pack("<I", 0x12345678)
    dev2 = FakeFirehoseTransport(partitions=(("boot", 100, 8),), fail_patch=True)
    with pytest.raises(FirehoseNak):
        FirehoseClient(dev2).patch(0, 100, 0, 4, "1", 512)


def test_firehose_log_only_document_before_ack_tolerated():
    class LogThenAck(FakeFirehoseTransport):
        def _handle_firehose_write(self, data):
            self.out.extend(b'<?xml version="1.0"?><data><log value="INFO: hello"/></data>')
            super()._handle_firehose_write(data)

    dev = LogThenAck()
    client = FirehoseClient(dev)
    assert client.nop().ok


# ---------------------------------------------------------------------------
# Package discovery / parsing / sparse / validation
# ---------------------------------------------------------------------------

def test_sector_expression_eval():
    assert evaluate_sector_expr("123") == 123
    assert evaluate_sector_expr("NUM_DISK_SECTORS-33.", 1024) == 991
    assert evaluate_sector_expr("(512*NUM_DISK_SECTORS)-16896.", 100) == 51200 - 16896
    assert evaluate_sector_expr("NUM_DISK_SECTORS-1.", None) is None
    with pytest.raises(PackageError):
        evaluate_sector_expr("__import__('os')")


def test_patch_value_validation_and_best_effort_evaluation():
    assert evaluate_patch_value("305419896") == 305419896
    assert evaluate_patch_value("0x10 + 4") == 0x14
    assert evaluate_patch_value("NUM_DISK_SECTORS-34.", 1024) == 990
    assert evaluate_patch_value("CRC32(2,4096)") is None
    assert evaluate_patch_value("CRC32(NUM_DISK_SECTORS-33., 4096)") is None
    assert validate_patch_value("CRC32(2,4096)") == "CRC32(2,4096)"
    with pytest.raises(PackageError):
        validate_patch_value("1; rm -rf /")
    with pytest.raises(PackageError):
        validate_patch_value("CRC32(2,4096")
    with pytest.raises(PackageError):
        evaluate_patch_value("CRC32(2,4096")


def test_plan_supports_erase_entries_and_slot_attribute(tmp_path):
    pkg = make_package(tmp_path, with_sparse=False)
    (pkg / "rawprogram_erase.xml").write_text(
        '<?xml version="1.0" ?><data>'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="boot.bin" label="boot" num_partition_sectors="8" '
        'physical_partition_number="0" sparse="false" slot="2" start_sector="100" />'
        '<erase SECTOR_SIZE_IN_BYTES="512" physical_partition_number="0" start_sector="300" num_partition_sectors="4" label="wipe" />'
        '</data>', encoding="utf-8")
    plan = build_flash_plan(pkg / "rawprogram_erase.xml", package_root=pkg)
    kinds = [(op.kind, op.label, op.slot) for op in plan.ops]
    assert ("program", "boot", 2) in kinds
    assert ("erase", "wipe", 0) in kinds
    assert plan.erase_count == 1
    assert xml_program(0, 0, 1, 512, slot=2).endswith('slot="2" /></data>')


def test_plan_rejects_patch_entry_in_rawprogram_and_bad_patch_source(tmp_path):
    pkg = make_package(tmp_path, with_sparse=False)
    (pkg / "rawprogram_bad.xml").write_text(
        '<?xml version="1.0" ?><data>'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="boot.bin" label="boot" num_partition_sectors="8" '
        'physical_partition_number="0" sparse="false" start_sector="100" />'
        '<patch SECTOR_SIZE_IN_BYTES="512" byte_offset="0" filename="DISK" size_in_bytes="4" '
        'start_sector="100" value="1" /></data>', encoding="utf-8")
    with pytest.raises(PackageError) as exc:
        build_flash_plan(pkg / "rawprogram_bad.xml", package_root=pkg)
    assert "patch*.xml" in str(exc.value)
    (pkg / "patch_badsource.xml").write_text(
        '<?xml version="1.0" ?><data>'
        '<patch SECTOR_SIZE_IN_BYTES="512" byte_offset="0" filename="other.bin" physical_partition_number="0" '
        'size_in_bytes="4" start_sector="100" value="1" /></data>', encoding="utf-8")
    with pytest.raises(PackageError) as exc:
        build_flash_plan(pkg / "rawprogram0.xml", pkg / "patch_badsource.xml", package_root=pkg)
    assert "only filename" in str(exc.value)


def test_discover_and_parse_package_with_sparse(tmp_path):
    pkg = make_package(tmp_path)
    candidates = discover_packages(pkg)
    assert len(candidates) == 1
    cand = candidates[0]
    assert Path(cand.rawprogram).name == "rawprogram0.xml"
    assert Path(cand.patch).name == "patch0.xml"
    assert Path(cand.loader).name == "prog_firehose_ddr.elf"
    assert cand.program_count == 2 and cand.patch_count == 1

    plan = build_flash_plan(cand.rawprogram, cand.patch, package_root=pkg)
    assert plan.program_count == 3  # boot + sparse RAW + sparse FILL
    assert plan.patch_count == 1
    assert plan.total_bytes == 8 * 512 + 8 * 512 + 8 * 512
    ops = plan.ops
    assert ops[0].kind == "program" and ops[0].label == "boot" and ops[0].start_sector_int == 100
    assert ops[0].readbackverify is True
    assert ops[1].kind == "program" and ops[1].label == "system" and ops[1].start_sector_int == 300
    assert ops[1].file_offset > 0 and ops[1].sparse is True
    assert ops[2].kind == "program" and ops[2].start_sector_int == 308
    assert ops[2].fill_value == 0x11223344
    assert ops[3].kind == "patch" and ops[3].byte_offset == 8 and ops[3].value == "305419896"


def test_plan_rejects_path_traversal(tmp_path):
    pkg = make_package(tmp_path, bad_path=True)
    (tmp_path / "outside.bin").write_bytes(b"X" * 512)
    cand = discover_packages(pkg)[0]
    with pytest.raises(PackageError) as exc:
        build_flash_plan(cand.rawprogram, cand.patch, package_root=pkg)
    assert "escapes" in str(exc.value) or "not allowed" in str(exc.value)


def test_plan_sparse_size_mismatch_and_overlap(tmp_path):
    pkg = make_package(tmp_path, with_sparse=False)
    # Overlapping program range.
    (pkg / "rawprogram_overlap.xml").write_text(
        '<?xml version="1.0" ?><data>'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="boot.bin" label="boot" num_partition_sectors="8" physical_partition_number="0" sparse="false" start_sector="100" />'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="boot.bin" label="boot" num_partition_sectors="8" physical_partition_number="0" sparse="false" start_sector="104" />'
        '</data>', encoding="utf-8")
    with pytest.raises(PackageError) as exc:
        build_flash_plan(pkg / "rawprogram_overlap.xml", package_root=pkg)
    assert "Overlapping" in str(exc.value)
    # Sparse expansion does not match declared sectors.
    (pkg / "rawprogram_sparsebad.xml").write_text(
        '<?xml version="1.0" ?><data>'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="system.bin" label="system" num_partition_sectors="8" physical_partition_number="0" sparse="true" start_sector="300" />'
        '</data>', encoding="utf-8")
    with pytest.raises(PackageError) as exc:
        build_flash_plan(pkg / "rawprogram_sparsebad.xml", package_root=pkg)
    assert "sparse image expands" in str(exc.value)


def test_plan_with_geometry_resolves_expressions_and_validates_gpt(tmp_path):
    pkg = make_package(tmp_path, with_sparse=False)
    (pkg / "rawprogram_expr.xml").write_text(
        '<?xml version="1.0" ?><data>'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="boot.bin" label="boot" num_partition_sectors="8" physical_partition_number="0" sparse="false" start_sector="108" />'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="boot.bin" label="PrimaryGPT" num_partition_sectors="1" physical_partition_number="0" sparse="false" start_sector="NUM_DISK_SECTORS-1." />'
        '</data>', encoding="utf-8")
    offline = build_flash_plan(pkg / "rawprogram_expr.xml", package_root=pkg)
    assert offline.needs_geometry is True
    assert offline.ops[1].start_sector_int is None
    plan = build_flash_plan(pkg / "rawprogram_expr.xml", package_root=pkg, geometry={0: 1024})
    assert plan.ops[1].start_sector_int == 1023
    gpt = parse_gpt(make_gpt_buffer(512, (("boot", 100, 16), ("system", 300, 16)), total_bytes=1024 * 512), 512, 0)
    validate_plan_against_gpt(plan, {0: gpt})
    # Wrong label / outside partition fails validation.
    bad = make_package(tmp_path / "b", with_sparse=False)
    (bad / "rawprogram_badlabel.xml").write_text(
        '<?xml version="1.0" ?><data>'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="boot.bin" label="nosuch" num_partition_sectors="8" physical_partition_number="0" sparse="false" start_sector="100" />'
        '</data>', encoding="utf-8")
    p2 = build_flash_plan(bad / "rawprogram_badlabel.xml", package_root=bad)
    with pytest.raises(PackageError) as exc:
        validate_plan_against_gpt(p2, {0: gpt})
    assert "nosuch" in str(exc.value)
    (bad / "rawprogram_outside.xml").write_text(
        '<?xml version="1.0" ?><data>'
        '<program SECTOR_SIZE_IN_BYTES="512" filename="boot.bin" label="boot" num_partition_sectors="8" physical_partition_number="0" sparse="false" start_sector="110" />'
        '</data>', encoding="utf-8")
    p3 = build_flash_plan(bad / "rawprogram_outside.xml", package_root=bad)
    with pytest.raises(PackageError) as exc:
        validate_plan_against_gpt(p3, {0: gpt})
    assert "outside the partition" in str(exc.value)


def test_plugin_edl_plan_ambiguous_selection_and_wipe_gate(tmp_path):
    pkg = make_package(tmp_path, with_sparse=False, extra_file=True)
    wipe = pkg / "rawprogram0_WIPE_PARTITIONS.xml"
    wipe.write_text((pkg / "rawprogram0.xml").read_text(encoding="utf-8"), encoding="utf-8")
    plugin = QualcommPlugin(load_settings(user_path=""),
                            edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("must not open")))
    res = plugin.run("edl_plan", make_ctx("edl_plan", package=str(pkg)))
    assert not res.ok and "Multiple firmware packages" in res.message
    res = plugin.run("edl_plan", make_ctx("edl_plan", package=str(pkg), select="1"))
    assert res.ok, res.message
    assert res.data["program_count"] == 1
    # Find the wipe candidate index and ensure it is blocked without allow_wipe.
    cands = discover_packages(pkg)
    wipe_idx = next(c.index for c in cands if "wipe_variant" in c.risk_flags)
    res = plugin.run("edl_plan", make_ctx("edl_plan", package=str(pkg), select=str(wipe_idx)))
    assert not res.ok and "wipe/erase/format" in res.message
    res = plugin.run("edl_plan", make_ctx("edl_plan", package=str(pkg), select=str(wipe_idx), allow_wipe="1"))
    assert res.ok, res.message


# ---------------------------------------------------------------------------
# Plugin EDL flash operations with fake device
# ---------------------------------------------------------------------------

def test_plugin_edl_flash_package_full_flow(tmp_path):
    pkg = make_package(tmp_path)
    dev = FakeFirehoseTransport(partitions=(("boot", 100, 8), ("system", 300, 16), ("frp", 500, 4)))
    backup_dir = tmp_path / "backups"
    plugin = make_plugin(dev, backup_dir)
    # Token gates first: no transport access on failure.
    calls = []
    gated_plugin = QualcommPlugin(load_settings(user_path=""),
                                  edl_transport_factory=lambda s: calls.append(1) or dev)
    res = gated_plugin.run("edl_flash_package", make_ctx("edl_flash_package", package=str(pkg), flash_token="FLASH_PACKAGE"))
    assert not res.ok and "Confirmation required" in res.message and calls == []
    res = gated_plugin.run("edl_flash_package", make_ctx("edl_flash_package", package=str(pkg), confirm="CONFIRM", flash_token="nope"))
    assert not res.ok and "FLASH_PACKAGE" in res.message and calls == []
    # Dry run does not open transport (dry_run is an OperationContext flag).
    ctx = make_ctx("edl_flash_package", package=str(pkg), confirm="CONFIRM", flash_token="FLASH_PACKAGE")
    ctx.dry_run = True
    res = gated_plugin.run("edl_flash_package", ctx)
    assert res.ok and "Dry run" in res.message and calls == []

    ctx = make_ctx("edl_flash_package", package=str(pkg), confirm="CONFIRM", flash_token="FLASH_PACKAGE",
                   backup_gpt="1", verify="critical", reset="1")
    res = plugin.run("edl_flash_package", ctx)
    assert res.ok, res.message
    # boot data was programmed, then patched at offset 8.
    expected_boot = bytearray((pkg / "boot.bin").read_bytes())
    expected_boot[8:12] = struct.pack("<I", 0x12345678)
    assert dev.get(100, 4096) == bytes(expected_boot)
    # sparse system: RAW chunk + FILL chunk expanded.
    raw_block = bytes((0x40 + i % 16) for i in range(4096))
    fill_block = struct.pack("<I", 0x11223344) * 1024
    assert dev.get(300, 8192) == raw_block + fill_block
    assert dev.patches == [(0, 100, 8, 4, "305419896")]
    assert dev.powered == "reset"
    assert res.data["verifications"]
    assert all(v.get("ok", True) for v in res.data["verifications"])
    # Backup dir contains plan.json and gpt_LUN0.bin.
    backup_root = Path(res.data["backup"]["dir"])
    assert (backup_root / "plan.json").is_file()
    assert (backup_root / "gpt_LUN0.bin").is_file()
    saved_plan = json.loads((backup_root / "plan.json").read_text(encoding="utf-8"))
    assert saved_plan["op_count"] == 4
    assert dev.closed


def test_plugin_edl_flash_package_sector_mismatch_and_gpt_validation_fail(tmp_path):
    pkg = make_package(tmp_path, with_sparse=False)
    # Device GPT has no 'boot' partition -> validation must block before any write.
    dev = FakeFirehoseTransport(partitions=(("system", 300, 16),))
    plugin = make_plugin(dev, tmp_path / "b")
    ctx = make_ctx("edl_flash_package", package=str(pkg), confirm="CONFIRM", flash_token="FLASH_PACKAGE")
    res = plugin.run("edl_flash_package", ctx)
    assert not res.ok and "boot" in res.message
    assert dev.programs == []
    # Sector-size mismatch (UFS 4096 device vs 512 XML) blocks.
    dev2 = FakeFirehoseTransport(sector_size=4096, memory_type="ufs",
                                 partitions=(("boot", 100, 4),))
    plugin2 = make_plugin(dev2, tmp_path / "b2")
    res = plugin2.run("edl_flash_package", make_ctx("edl_flash_package", package=str(pkg),
                                                    confirm="CONFIRM", flash_token="FLASH_PACKAGE"))
    assert not res.ok and "Sector size mismatch" in res.message
    assert dev2.programs == []


def test_plugin_edl_backup_partition(tmp_path):
    dev = FakeFirehoseTransport(partitions=(("frp", 100, 4),))
    original = b"FRPDATA!" * 256  # 2048 bytes = 4 sectors
    dev.put(100, original)
    plugin = make_plugin(dev, tmp_path / "backups")
    ctx = make_ctx("edl_backup_partition", partition="frp", lun="auto", backup_dir=str(tmp_path / "out"))
    res = plugin.run("edl_backup_partition", ctx)
    assert res.ok, res.message
    bp = Path(res.data["backup"]["path"])
    assert bp.read_bytes() == original
    assert res.data["partition"]["lun"] == 0
    assert res.data["backup"]["sha256"] == res.data["backup"]["sha256"]


def test_plugin_edl_flash_partition_raw_and_backup(tmp_path):
    pkg = make_package(tmp_path, with_sparse=False)
    image = pkg / "boot.bin"
    dev = FakeFirehoseTransport(partitions=(("boot", 100, 8),))
    dev.put(100, b"OLD" * (4096 // 3) + b"O" * (4096 % 3))
    old = dev.get(100, 4096)
    plugin = make_plugin(dev, tmp_path / "backups")
    calls = []
    gated = QualcommPlugin(load_settings(user_path=""),
                           edl_transport_factory=lambda s: calls.append(1) or dev)
    # wrong token
    res = gated.run("edl_flash_partition", make_ctx("edl_flash_partition", partition="boot",
                                                    image=str(image), confirm="CONFIRM", flash_token="FLASH_SYSTEM"))
    assert not res.ok and "FLASH_BOOT" in res.message and calls == []
    # dry-run
    ctx = make_ctx("edl_flash_partition", partition="boot", image=str(image),
                   confirm="CONFIRM", flash_token="FLASH_BOOT")
    ctx.dry_run = True
    res = gated.run("edl_flash_partition", ctx)
    assert res.ok and "Dry run" in res.message and calls == []
    # real (fake) run
    ctx = make_ctx("edl_flash_partition", partition="boot", image=str(image),
                   confirm="CONFIRM", flash_token="FLASH_BOOT", verify="1", reset="1",
                   backup_dir=str(tmp_path / "b"))
    res = plugin.run("edl_flash_partition", ctx)
    assert res.ok, res.message
    assert dev.get(100, 4096) == image.read_bytes()
    assert Path(res.data["backup"]["path"]).read_bytes() == old
    assert res.data["verifications"] and res.data["verifications"][0]["ok"] is True
    assert dev.powered == "reset"


def test_plugin_edl_large_verification_streams_multiple_chunks(tmp_path):
    from turboflash.device.qcom_edl import EdlSession
    from turboflash.device.qcom_package import FlashOp, FlashPlan

    # 4 MiB + one sector forces the streaming verifier to use two read-back chunks.
    data = bytes((i % 251) for i in range(4 * 1024 * 1024 + 512))
    img = tmp_path / "boot_large.bin"
    img.write_bytes(data)
    sectors = len(data) // 512
    dev = FakeFirehoseTransport(partitions=(("boot", 100, sectors),), total_sectors=100 + sectors + 16)
    dev.put(100, data)
    plugin = make_plugin(dev, tmp_path / "b")
    ctx = make_ctx("edl_plan")
    session = EdlSession(dev)
    session.open()
    session.configure("emmc")
    op = FlashOp(
        kind="program", label="boot", lun=0, sector_size=512, start_sector="100",
        start_sector_int=100, num_sectors=sectors, filename="boot_large.bin",
        file_path=str(img), file_offset=0, zero_pad=True, readbackverify=True,
    )
    big_op = FlashOp(
        kind="program", label="boot", lun=0, sector_size=512, start_sector="100",
        start_sector_int=100, num_sectors=70 * 1024 * 1024 // 512, readbackverify=True,
    )
    assert plugin._should_verify(big_op, "critical") is True
    assert plugin._should_verify(big_op, "all") is True
    plan = FlashPlan(package_dir=str(tmp_path), rawprogram=str(img), loader="", ops=[op], total_bytes=len(data))
    _completed, verifications = plugin._execute_plan(session, plan, ctx, verify_mode="critical")
    assert len(verifications) == 1
    v = verifications[0]
    assert v["performed"] is True and v["ok"] is True
    assert v["bytes"] == len(data) and v["chunk_bytes"] == 4 * 1024 * 1024
    session.close()


def test_plugin_edl_flash_partition_pads_short_image(tmp_path):
    make_package(tmp_path, with_sparse=False)
    image = tmp_path / "short.bin"
    image.write_bytes(b"\xAA" * 1000)
    dev = FakeFirehoseTransport(partitions=(("boot", 100, 8),))
    plugin = make_plugin(dev, tmp_path / "b")
    res = plugin.run("edl_flash_partition", make_ctx(
        "edl_flash_partition", partition="boot", image=str(image), confirm="CONFIRM",
        flash_token="FLASH_BOOT", skip_backup="1", verify="1"))
    assert res.ok, res.message
    assert dev.get(100, 1024) == b"\xAA" * 1000 + b"\x00" * 24
    assert res.data["plan"]["ops"][0]["num_sectors"] == 2


def test_plugin_edl_flash_partition_rejects_too_large_image(tmp_path):
    make_package(tmp_path, with_sparse=False)
    big = tmp_path / "big.bin"
    big.write_bytes(b"Z" * (8 * 512 + 1))
    dev = FakeFirehoseTransport(partitions=(("boot", 100, 8),))
    plugin = make_plugin(dev, tmp_path / "b")
    res = plugin.run("edl_flash_partition", make_ctx(
        "edl_flash_partition", partition="boot", image=str(big), confirm="CONFIRM",
        flash_token="FLASH_BOOT", skip_backup="1"))
    assert not res.ok and "larger than partition" in res.message
    assert dev.programs == []


def test_plugin_edl_frp_erase_scans_luns(tmp_path):
    dev = FakeFirehoseTransport(
        total_sectors=1024,
        lun_partitions={0: (("system", 100, 8),), 1: (("frp", 600, 4),)},
    )
    original = b"FRP-LUN1" * 256  # 2048 bytes
    dev.put(600, original, lun=1)
    plugin = make_plugin(dev, tmp_path / "backups")
    ctx = make_ctx("edl_frp_erase", lun="auto", partition="frp", confirm="CONFIRM",
                   erase_token="ERASE_FRP", backup_dir=str(tmp_path / "out"), verify="1")
    res = plugin.run("edl_frp_erase", ctx)
    assert res.ok, res.message
    assert res.data["partition"]["lun"] == 1
    assert Path(res.data["backup"]["path"]).read_bytes() == original
    assert dev.erasures == [(1, 600, 4, 512)]
    assert dev.get(600, 2048, lun=1) == b"\x00" * 2048


# ---------------------------------------------------------------------------
# Fastboot protocol + plugin operations
# ---------------------------------------------------------------------------

def test_parse_fastboot_status_and_client_wrappers(tmp_path):
    from tests.test_native_usb import FakeFastbootTransport
    assert parse_fastboot_status("OKAY [ 0.010s]\nFinished. Total time: 0.010s")[0] is True
    ok, msg = parse_fastboot_status("FAILED (remote: 'Command not allowed')")
    assert not ok and "Command not allowed" in msg
    fake = FakeFastbootTransport(serial="SER", unlocked="yes")
    fb = FastbootClient(transport_factory=lambda: [fake])
    val, res = fb.getvar("SER", "unlocked")
    assert val == "yes" and res.ok
    img = tmp_path / "boot.img"
    img.write_bytes(b"BOOT" * 256)
    assert fb.flash("SER", "boot", str(img), slot="all").ok
    assert fake.partitions["boot_a"] == img.read_bytes() and fake.partitions["boot_b"] == img.read_bytes()
    assert fb.erase("SER", "frp").ok
    assert fb.oem("SER", "device-info").ok
    assert fb.flashing("SER", "get_unlock_ability").ok
    assert "getvar:unlocked" in fake.commands
    assert "getvar:has-slot:boot" in fake.commands
    assert "erase:frp" in fake.commands
    assert "oem device-info" in fake.commands
    assert "flashing get_unlock_ability" in fake.commands


def test_plugin_fastboot_frp_erase_gates_and_locked_failure(monkeypatch):
    calls = []
    plugin = QualcommPlugin(load_settings(user_path=""))
    res = plugin.run("fastboot_frp_erase", make_ctx("fastboot_frp_erase", erase_token="ERASE_FRP"))
    assert not res.ok and "Confirmation required" in res.message
    res = plugin.run("fastboot_frp_erase", make_ctx("fastboot_frp_erase", confirm="CONFIRM", erase_token="bad"))
    assert not res.ok and "ERASE_FRP" in res.message
    ctx = make_ctx("fastboot_frp_erase", confirm="CONFIRM", erase_token="ERASE_FRP")
    ctx.dry_run = True
    res = plugin.run("fastboot_frp_erase", ctx)
    assert res.ok and "Dry run" in res.message

    monkeypatch.setattr(FastbootClient, "devices", lambda self, timeout=10.0: ["ALE21"])
    monkeypatch.setattr(FastbootClient, "getvar", lambda self, s, k, timeout=15.0: ("no" if k == "unlocked" else "yes", ProcessResult([], 0, "OKAY", "")))

    def fake_erase(self, serial, partition, slot="", timeout=90.0):
        calls.append((serial, partition, slot))
        return ProcessResult(["fastboot", "erase", partition], 1, "", "FAILED (remote: 'Command not allowed')")

    monkeypatch.setattr(FastbootClient, "erase", fake_erase)
    res = plugin.run("fastboot_frp_erase", make_ctx("fastboot_frp_erase", confirm="CONFIRM", erase_token="ERASE_FRP"))
    assert not res.ok
    assert "Command not allowed" in res.message and "unlocked=no" in res.message
    assert res.data["unlocked"] == "no" and calls == [("ALE21", "frp", "")]
    # Success path
    monkeypatch.setattr(FastbootClient, "erase", lambda self, serial, partition, slot="", timeout=90.0:
                        ProcessResult(["fastboot"], 0, "OKAY [  0.001s]", ""))
    res = plugin.run("fastboot_frp_erase", make_ctx("fastboot_frp_erase", confirm="CONFIRM", erase_token="ERASE_FRP"))
    assert res.ok, res.message


def test_plugin_fastboot_flash_partition(tmp_path, monkeypatch):
    image = tmp_path / "boot.img"
    image.write_bytes(b"IMG" * 100)
    platform_calls = []
    plugin = QualcommPlugin(load_settings(user_path=""))
    res = plugin.run("fastboot_flash_partition", make_ctx(
        "fastboot_flash_partition", partition="boot", image=str(image), confirm="CONFIRM", flash_token="FLASH_RECOVERY"))
    assert not res.ok and "FLASH_BOOT" in res.message
    ctx = make_ctx("fastboot_flash_partition", partition="boot", image=str(image),
                   confirm="CONFIRM", flash_token="FLASH_BOOT", slot="a")
    ctx.dry_run = True
    res = plugin.run("fastboot_flash_partition", ctx)
    assert res.ok and "Dry run" in res.message

    monkeypatch.setattr(FastbootClient, "devices", lambda self, timeout=10.0: ["ALE21"])
    monkeypatch.setattr(FastbootClient, "getvar", lambda self, s, k, timeout=15.0: ("no", ProcessResult([], 0, "OKAY", "")))

    def fake_flash(self, serial, partition, image_path, slot="", timeout=900.0):
        platform_calls.append((serial, partition, image_path, slot))
        return ProcessResult(["fastboot"], 1, "", "FAILED (remote: 'Flashing is not allowed in Lock State')")

    monkeypatch.setattr(FastbootClient, "flash", fake_flash)
    res = plugin.run("fastboot_flash_partition", make_ctx(
        "fastboot_flash_partition", partition="boot", image=str(image), slot="a",
        confirm="CONFIRM", flash_token="FLASH_BOOT"))
    assert not res.ok
    assert "Lock State" in res.message and "unlocked=no" in res.message
    assert platform_calls == [("ALE21", "boot", str(image), "a")]

    monkeypatch.setattr(FastbootClient, "flash", lambda self, serial, partition, image_path, slot="", timeout=900.0:
                        ProcessResult(["fastboot"], 0, "OKAY [  0.001s]", ""))
    res = plugin.run("fastboot_flash_partition", make_ctx(
        "fastboot_flash_partition", partition="boot", image=str(image),
        confirm="CONFIRM", flash_token="FLASH_BOOT"))
    assert res.ok, res.message


def test_plugin_fastboot_unlock_dry_run_and_already_unlocked(monkeypatch):
    plugin = QualcommPlugin(load_settings(user_path=""))
    res = plugin.run("fastboot_unlock", make_ctx("fastboot_unlock", unlock_token="UNLOCK"))
    assert not res.ok and "Confirmation required" in res.message
    res = plugin.run("fastboot_unlock", make_ctx("fastboot_unlock", confirm="CONFIRM", unlock_token="bad"))
    assert not res.ok and "UNLOCK" in res.message
    ctx = make_ctx("fastboot_unlock", confirm="CONFIRM", unlock_token="UNLOCK", method="auto")
    ctx.dry_run = True
    res = plugin.run("fastboot_unlock", ctx)
    assert res.ok and "Dry run" in res.message
    assert len(res.data["attempts"]) == 2

    monkeypatch.setattr(FastbootClient, "devices", lambda self, timeout=10.0: ["ALE21"])
    monkeypatch.setattr(FastbootClient, "getvar", lambda self, s, k, timeout=15.0: ("yes" if k == "unlocked" else "yes", ProcessResult([], 0, "OKAY", "")))
    res = plugin.run("fastboot_unlock", make_ctx("fastboot_unlock", confirm="CONFIRM", unlock_token="UNLOCK"))
    assert res.ok and "already unlocked" in res.message


def test_plugin_fastboot_unlock_locked_ale_l21_failure(monkeypatch):
    plugin = QualcommPlugin(load_settings(user_path=""))
    oem_calls = []

    monkeypatch.setattr(FastbootClient, "devices", lambda self, timeout=10.0: ["ALE21"])
    monkeypatch.setattr(FastbootClient, "getvar", lambda self, s, k, timeout=15.0:
                        ("no" if k == "unlocked" else "yes", ProcessResult([], 0, "OKAY", "")))

    def fake_flashing(self, serial, *args, timeout=60.0):
        if args == ("get_unlock_ability",):
            return ProcessResult(["fastboot"], 1, "", "FAILED (remote: 'unknown command')")
        return ProcessResult(["fastboot"], 1, "", "FAILED (remote: 'unknown command')")

    def fake_oem(self, serial, *args, timeout=60.0):
        oem_calls.append(args)
        return ProcessResult(["fastboot"], 1, "", "FAILED (remote: 'Command not allowed')")

    monkeypatch.setattr(FastbootClient, "flashing", fake_flashing)
    monkeypatch.setattr(FastbootClient, "oem", fake_oem)
    monkeypatch.setattr(FastbootClient, "wait_for_device", lambda self, serial="", timeout=30.0, poll=0.5: "ALE21")
    res = plugin.run("fastboot_unlock", make_ctx("fastboot_unlock", confirm="CONFIRM", unlock_token="UNLOCK"))
    assert not res.ok
    assert "did not succeed" in res.message
    assert len(res.data["attempts"]) == 2
    assert oem_calls == [("unlock",)]
    assert res.data["final_unlocked"] == "no"
    assert res.data["unlocked_now"] is False


def test_plugin_fastboot_unlock_oem_with_code_success(monkeypatch):
    plugin = QualcommPlugin(load_settings(user_path=""))
    state = {"unlocked": "no", "rebooted": False}
    oem_calls = []

    monkeypatch.setattr(FastbootClient, "devices", lambda self, timeout=10.0: ["ALE21"])

    def fake_getvar(self, s, k, timeout=15.0):
        return (state["unlocked"] if k == "unlocked" else "yes"), ProcessResult([], 0, "OKAY", "")

    monkeypatch.setattr(FastbootClient, "getvar", fake_getvar)
    monkeypatch.setattr(FastbootClient, "flashing", lambda self, s, *a, timeout=60.0:
                        ProcessResult(["fastboot"], 1, "", "FAILED (remote: 'unknown command')"))

    def fake_oem(self, s, *args, timeout=60.0):
        oem_calls.append(args)
        if args == ("unlock", "SECRET-CODE-123"):
            state["unlocked"] = "yes"
            return ProcessResult(["fastboot"], 0, "OKAY [ 0.5s]", "")
        return ProcessResult(["fastboot"], 1, "", "FAILED (remote: 'Command not allowed')")

    monkeypatch.setattr(FastbootClient, "oem", fake_oem)
    monkeypatch.setattr(FastbootClient, "wait_for_device", lambda self, serial="", timeout=30.0, poll=0.5: "ALE21")

    def fake_reboot(self, serial, target=""):
        state["rebooted"] = True
        return ProcessResult(["fastboot"], 0, "OKAY", "")

    monkeypatch.setattr(FastbootClient, "reboot", fake_reboot)
    ctx = make_ctx("fastboot_unlock", confirm="CONFIRM", unlock_token="UNLOCK",
                   method="auto", unlock_code="SECRET-CODE-123")
    res = plugin.run("fastboot_unlock", ctx)
    assert res.ok, res.message
    assert res.data["unlocked_now"] is True
    assert state["rebooted"] is True
    assert oem_calls[0] == ("unlock", "SECRET-CODE-123")
    # The unlock code must not leak into logs, messages or serialised result data.
    assert "SECRET-CODE-123" not in res.message
    assert "SECRET-CODE-123" not in json.dumps(res.data)
    assert all("SECRET-CODE-123" not in line for line in ctx.log_lines)
