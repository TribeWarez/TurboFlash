import hashlib

from turboflash.usb.writer import (
    FileRawDevice,
    UsbDisk,
    UsbWriteError,
    validate_iso,
    validate_target_disk,
    write_iso,
)


def make_hybrid_iso(path, payload_size=20000, fill=b"TURBOFLASH-DATA"):
    size = 0x9000 + payload_size
    data = bytearray(size)
    # Valid MBR partition entry #1: type 0xEF, start LBA 156, 65536 sectors
    entry = bytearray(16)
    entry[4] = 0xEF
    entry[8:12] = (156).to_bytes(4, "little")
    entry[12:16] = (65536).to_bytes(4, "little")
    data[446 + 16:446 + 32] = entry
    data[510:512] = b"\x55\xaa"
    if payload_size > 0:
        body = (fill * ((payload_size // len(fill)) + 1))[:payload_size]
        data[0x9000:0x9000 + payload_size] = body
    data[0x8001:0x8006] = b"CD001"
    path.write_bytes(bytes(data))
    return hashlib.sha256(data).hexdigest(), size


def make_disk(**overrides):
    base = dict(number=1, model="Test USB Stick", serial="SER123456", size_bytes=4 * 1024 * 1024,
                bus_type="USB", is_system=False, is_boot=False, volumes=["E:"],
                pnp_device_id=r"USB\VID_1234&PID_5678", interface_type="USB")
    base.update(overrides)
    return UsbDisk(**base)


def test_validate_iso_hybrid_and_mismatches(tmp_path):
    iso = tmp_path / "bootra1n.iso"
    sha, size = make_hybrid_iso(iso)
    info = validate_iso(iso, expected_sha256=sha, expected_size=size)
    assert info.is_hybrid and info.iso9660 and info.sha256_ok and info.size_ok
    assert info.writable_raw
    assert info.mbr_signature == "55aa"

    bad_hash = validate_iso(iso, expected_sha256="0" * 64, expected_size=size)
    assert not bad_hash.sha256_ok and bad_hash.is_hybrid
    bad_size = validate_iso(iso, expected_sha256=sha, expected_size=size + 1)
    assert not bad_size.size_ok

    plain = tmp_path / "plain.iso"
    plain.write_bytes(b"\x00" * 0x9000)
    plain_info = validate_iso(plain)
    assert not plain_info.is_hybrid and not plain_info.iso9660
    assert not validate_iso(tmp_path / "missing.iso").size_ok


def test_disk_validation_refuses_unsafe_targets():
    assert validate_target_disk(make_disk()) == []
    assert validate_target_disk(make_disk(number=0))
    assert validate_target_disk(make_disk(is_system=True))
    assert validate_target_disk(make_disk(is_boot=True))
    assert validate_target_disk(make_disk(bus_type="SATA", interface_type="SATA", pnp_device_id="PCI\\X"))


def test_write_iso_and_readback_verify(tmp_path):
    iso = tmp_path / "bootra1n.iso"
    sha, size = make_hybrid_iso(iso, payload_size=20001)  # non-sector-aligned size to test padding
    disk = make_disk()
    backing = tmp_path / "disk.img"
    device = FileRawDevice(backing, volumes=disk.volumes)
    events = []

    result = write_iso(
        iso, disk, confirm_token=disk.serial, progress=lambda p, m: events.append((p, m)),
        verify=True, expected_sha256=sha, expected_size=size, device_factory=lambda d: device)

    assert result["ok"] is True, result
    data = result["data"]
    assert data["bytes_written"] == size
    assert data["readback_sha256"] == sha
    assert data["verified"] is True
    assert data["padded_bytes"] % 512 == 0 and data["padded_bytes"] >= size
    assert events[-1][0] == 100
    assert any("read-back" in m.lower() or "verifying" in m.lower() for _, m in events)
    # The fake device saw lock + dismount for every volume; writer closes volumes afterwards.
    assert device.locked_volumes == [] and device.dismounted_volumes == []
    assert backing.read_bytes()[:size] == iso.read_bytes()
    assert backing.read_bytes()[size:] == b"\x00" * (data["padded_bytes"] - size)


def test_confirmation_token_required(tmp_path):
    iso = tmp_path / "x.iso"
    sha, size = make_hybrid_iso(iso)
    disk = make_disk()
    for bad in ("", "CONFIRM", "ERASE:2", "wrong"):
        result = write_iso(iso, disk, confirm_token=bad, expected_sha256=sha, expected_size=size,
                           device_factory=lambda d: FileRawDevice(tmp_path / "nope.img"))
        assert result["ok"] is False
        assert "Confirmation token mismatch" in result["message"]
    # Serial suffix (last 6) is accepted by the writer.
    result = write_iso(iso, disk, confirm_token=disk.serial[-6:], expected_sha256=sha, expected_size=size,
                       verify=False, device_factory=lambda d: FileRawDevice(tmp_path / "ok.img"))
    assert result["ok"] is True
    assert result["data"]["verified"] is False


def test_dry_run_does_not_open_device(tmp_path):
    iso = tmp_path / "x.iso"
    sha, size = make_hybrid_iso(iso)
    called = []
    result = write_iso(iso, make_disk(), confirm_token="", dry_run=True, expected_sha256=sha,
                       expected_size=size, device_factory=lambda d: called.append(d))
    assert result["ok"] is True
    assert result["data"]["dry_run"] is True
    assert called == []
    assert result["data"]["bytes_to_write"] == size


def test_unsafe_disk_refused_even_with_token(tmp_path):
    iso = tmp_path / "x.iso"
    sha, size = make_hybrid_iso(iso)
    for disk in (make_disk(number=0), make_disk(is_system=True), make_disk(bus_type="SATA", interface_type="SATA", pnp_device_id="PCI\\X")):
        result = write_iso(iso, disk, confirm_token="ERASE:0" if disk.number == 0 else disk.serial,
                           expected_sha256=sha, expected_size=size,
                           device_factory=lambda d: FileRawDevice(tmp_path / "should_not_exist.img"))
        assert result["ok"] is False


def test_non_hybrid_and_hash_mismatch_handling(tmp_path):
    plain = tmp_path / "plain.iso"
    plain.write_bytes(b"\x00" * 4096)
    result = write_iso(plain, make_disk(), confirm_token="ERASE:1",
                       device_factory=lambda d: FileRawDevice(tmp_path / "never.img"))
    assert result["ok"] is False

    iso = tmp_path / "x.iso"
    sha, size = make_hybrid_iso(iso)
    disk = make_disk()
    result = write_iso(iso, disk, confirm_token=disk.serial, expected_sha256="f" * 64, expected_size=size,
                       device_factory=lambda d: FileRawDevice(tmp_path / "never2.img"))
    assert result["ok"] is False and "SHA-256" in result["message"]
    result = write_iso(iso, disk, confirm_token=disk.serial, expected_sha256="f" * 64, expected_size=size,
                       allow_unverified=True, verify=False,
                       device_factory=lambda d: FileRawDevice(tmp_path / "allowed.img"))
    assert result["ok"] is True


def test_capacity_and_readback_mismatch(tmp_path):
    iso = tmp_path / "x.iso"
    sha, size = make_hybrid_iso(iso)
    small = make_disk(size_bytes=1024)
    result = write_iso(iso, small, confirm_token=small.serial, expected_sha256=sha, expected_size=size,
                       device_factory=lambda d: FileRawDevice(tmp_path / "small.img"))
    assert result["ok"] is False and "too small" in result["message"]

    class BadReadback(FileRawDevice):
        def read_prefix_hash(self, length, progress=None):
            h, n = super().read_prefix_hash(length, progress)
            return "0" * 64, n

    disk = make_disk()
    result = write_iso(iso, disk, confirm_token=disk.serial, expected_sha256=sha, expected_size=size,
                       verify=True, device_factory=lambda d: BadReadback(tmp_path / "corrupt.img"))
    assert result["ok"] is False
    assert "Read-back SHA-256 does not match" in result["message"]


def test_device_prepare_failure_is_reported(tmp_path):
    iso = tmp_path / "x.iso"
    sha, size = make_hybrid_iso(iso)
    disk = make_disk()

    class FailingDevice(FileRawDevice):
        def prepare(self):
            raise UsbWriteError("Could not lock volume E: simulated")

    result = write_iso(iso, disk, confirm_token=disk.serial, expected_sha256=sha, expected_size=size,
                       device_factory=lambda d: FailingDevice(tmp_path / "fail.img"))
    assert result["ok"] is False
    assert "simulated" in result["message"]
