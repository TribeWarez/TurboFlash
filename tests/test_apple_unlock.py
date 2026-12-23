import contextlib
import io
import json
import plistlib
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from turboflash.cli import build_parser, main
from turboflash.core.models import OperationContext
from turboflash.core.settings import load_settings
from turboflash.device import apple_checkm8, apple_mux, apple_unlock
from turboflash.device.apple_chip_db import chip_lookup
from turboflash.device.apple_payloads import GASTER_PWND_TAG
from turboflash.plugins import apple as apple_plugin_module
from turboflash.plugins.apple import ApplePlugin

# ---------------------------------------------------------------------------
# chip table / path selection / signal
# ---------------------------------------------------------------------------


def test_chip_table_and_path_selection():
    a11 = chip_lookup(0x8015)
    a14 = chip_lookup(0x8101)
    assert a11 and a11.name == "A11" and a11.checkm8_vulnerable == 1
    assert a14 and a14.name == "A14" and a14.checkm8_vulnerable == 0
    assert chip_lookup(0x9999) is None
    assert apple_checkm8.supports_checkm8("0x8015") is True
    assert apple_checkm8.supports_checkm8("0x8101") is False

    dfu_a11 = apple_unlock.UnlockDevice(cpid=0x8015, is_dfu_mode=True)
    dfu_a14 = apple_unlock.UnlockDevice(cpid=0x8101, is_dfu_mode=True)
    normal = apple_unlock.UnlockDevice(cpid=0x8015, is_dfu_mode=False)
    assert apple_unlock.select_unlock_path(dfu_a11) == "path_a"
    assert apple_unlock.select_unlock_path(dfu_a14) == "path_b"
    assert apple_unlock.select_unlock_path(dfu_a11, "b") == "path_b"
    assert apple_unlock.select_unlock_path(dfu_a14, "a") == "path_a"
    assert apple_unlock.select_unlock_path(normal) == ""
    assert apple_unlock.select_unlock_path(apple_unlock.UnlockDevice(cpid=0x9999, is_dfu_mode=True)) == ""
    plan = apple_unlock.build_unlock_plan(dfu_a11)
    assert plan["path"] == "path_a" and plan["chip"] == "A11" and plan["checkm8_vulnerable"] is True
    assert apple_unlock.build_unlock_plan(normal)["path"] == ""
    assert any("DFU" in reason for reason in apple_unlock.build_unlock_plan(normal)["reasons"])

    device = apple_unlock.UnlockDevice(cpid=0x8015, ecid=0xABC)
    notes = apple_unlock.apply_id_overrides(device, cpid="0x8101", ecid="0xDEF")
    assert device.cpid == 0x8015 and device.ecid == 0xABC
    assert any("ignoring" in note for note in notes)
    blank = apple_unlock.UnlockDevice()
    apple_unlock.apply_id_overrides(blank, cpid="0x8101", ecid="0xDEF")
    assert blank.cpid == 0x8101 and blank.ecid == 0xDEF


def test_signal_detection_variants():
    assert apple_unlock.signal_detect_type(apple_unlock.UnlockDevice()) == apple_unlock.SIGNAL_NONE
    gsm = apple_unlock.UnlockDevice(imei="352000123456789")
    meid = apple_unlock.UnlockDevice(meid="99000012345678")
    dual = apple_unlock.UnlockDevice(imei="352", meid="9900")
    assert apple_unlock.signal_detect_type(gsm) == apple_unlock.SIGNAL_GSM
    assert apple_unlock.signal_detect_type(meid) == apple_unlock.SIGNAL_MEID
    assert apple_unlock.signal_detect_type(dual) == apple_unlock.SIGNAL_DUAL
    assert apple_unlock.signal_can_preserve(gsm) is True
    assert apple_unlock.signal_can_preserve(apple_unlock.UnlockDevice()) is False
    assert apple_unlock.signal_get_carrier_id(dual) == "9900"
    with pytest.raises(apple_unlock.UnlockError):
        apple_unlock.signal_get_carrier_id(apple_unlock.UnlockDevice())
    info = apple_unlock.signal_info(gsm)
    assert info["type"] == "gsm" and info["can_preserve"] is True
    assert info["carrier_id"] == "352000123456789"


# ---------------------------------------------------------------------------
# payload assembly / checkm8
# ---------------------------------------------------------------------------


class FakeDfuTransport:
    def __init__(self, *, sent=0x100, pad_ret=-9, state=2):
        self.calls = []
        self.sent = sent
        self.pad_ret = pad_ret
        self.state = state
        self.resets = 0
        self.get_descriptor_mode = "short"

    def control_transfer(self, bm, req, value, index, data, length, timeout_ms):
        self.calls.append((bm, req, value, index, None if data is None else len(data), length, timeout_ms))
        if bm == 0xA1 and req == 0x03:  # GETSTATUS
            return 6, bytes([0, 0, 0, 0, self.state, 0])
        if bm == 0x00 and req == 0x00:
            return self.pad_ret, b""
        if bm == 0x80 and req == 0x06:
            if length == apple_checkm8.EP0_MAX_PACKET_SZ:
                return 0, b""  # leak
            if length == 3 * apple_checkm8.EP0_MAX_PACKET_SZ + 1:
                return 0, b""  # no_leak
            if self.get_descriptor_mode == "short":
                return length - 1, b""
            return length, b""
        if bm == 0x02 and req == 0x03 and index == 0x80:
            return -9, b""  # STALL for stall/overwrite
        if bm == 0x21 and req == apple_checkm8.DFU_REQ_CLRSTATUS:
            return 0, b""
        if bm == 0x21 and req == apple_checkm8.DFU_REQ_DNLOAD:
            return len(data or b""), b""
        if bm == 0x21 and req == apple_checkm8.DFU_REQ_ABORT:
            return 0, b""
        return 0, b""

    def dnload_abort(self, bm, req, value, index, data, length, abort_ms):
        self.calls.append(("dnload_abort", abort_ms, length))
        return self.sent

    def reset_device(self):
        self.resets += 1
        return 0


def test_assemble_payload_headers_and_rop():
    a11 = chip_lookup(0x8015)
    assert a11 is not None
    payload = apple_checkm8.assemble_payload(a11)
    main_code_len = len(apple_checkm8.PAYLOAD_NOTA9) - apple_checkm8.PAYLOAD_NOTA9_TAIL
    handler_code_len = len(apple_checkm8.PAYLOAD_HANDLE_CHECKM8_REQUEST) - apple_checkm8.HANDLER_TAIL
    # TLBI chips reserve an extra DFU_MAX_TRANSFER_SZ and start main code after ttbr0_sram_off.
    assert len(payload) == (a11.ttbr0_sram_off + 16 + main_code_len + apple_checkm8.PAYLOAD_NOTA9_TAIL
                            + handler_code_len + apple_checkm8.HANDLER_TAIL)
    assert struct.unpack_from("<Q", payload, a11.ttbr0_vrom_off)[0] == 0x1000006A5
    assert struct.unpack_from("<Q", payload, a11.ttbr0_sram_off)[0] == 0x60000180000625
    main_start = a11.ttbr0_sram_off + 16
    tail = payload[main_start + main_code_len:main_start + main_code_len + apple_checkm8.PAYLOAD_NOTA9_TAIL]
    assert tail[:16] == GASTER_PWND_TAG.encode("ascii") + b"\x00"
    payload_dest, _bus_reset, _handle_req, payload_off, payload_sz, memcpy_addr = struct.unpack_from("<6Q", tail, 16)
    expected_dest = a11.boot_tramp_end - handler_code_len - apple_checkm8.HANDLER_TAIL
    assert payload_dest == expected_dest
    assert payload_off == main_code_len + apple_checkm8.PAYLOAD_NOTA9_TAIL
    assert payload_sz == handler_code_len + apple_checkm8.HANDLER_TAIL
    assert memcpy_addr == a11.memcpy_addr
    handler_tail = struct.unpack_from("<7Q", payload, len(payload) - apple_checkm8.HANDLER_TAIL)
    assert handler_tail[0] == a11.handle_interface_request
    assert handler_tail[2:5] == (apple_checkm8.EXEC_MAGIC, apple_checkm8.DONE_MAGIC,
                                 apple_checkm8.MEMC_MAGIC)

    a9 = chip_lookup(0x8000)
    a9_payload = apple_checkm8.assemble_payload(a9)
    a9_main = len(apple_checkm8.PAYLOAD_A9) - apple_checkm8.PAYLOAD_A9_TAIL
    a9_handler = len(apple_checkm8.PAYLOAD_HANDLE_CHECKM8_REQUEST) - apple_checkm8.HANDLER_TAIL
    assert len(a9_payload) == a9_main + apple_checkm8.PAYLOAD_A9_TAIL + a9_handler + apple_checkm8.HANDLER_TAIL

    armv7 = chip_lookup(0x8950)
    v7_payload = apple_checkm8.assemble_payload(armv7)
    v7_main = len(apple_checkm8.PAYLOAD_NOTA9_ARMV7) - apple_checkm8.PAYLOAD_ARMV7_TAIL
    v7_handler = len(apple_checkm8.PAYLOAD_HANDLE_CHECKM8_REQUEST_ARMV7) - apple_checkm8.HANDLER_ARMV7_TAIL
    assert len(v7_payload) == v7_main + apple_checkm8.PAYLOAD_ARMV7_TAIL + v7_handler + apple_checkm8.HANDLER_ARMV7_TAIL
    v7_dest = struct.unpack_from("<I", v7_payload, v7_main + 16)[0]
    assert v7_dest == armv7.payload_dest_armv7


def test_checkm8_stages_and_pwn_with_fake_transport():
    a11 = chip_lookup(0x8015)
    transport = FakeDfuTransport(sent=0x100)
    logs: list[str] = []
    no_sleep = lambda _s: None  # noqa: E731
    assert apple_checkm8.checkm8_stage_reset(transport, log=logs.append, sleep=no_sleep)
    assert apple_checkm8.checkm8_stage_setup(transport, a11, log=logs.append, sleep=no_sleep)
    assert any(call[0] == "dnload_abort" for call in transport.calls)
    assert apple_checkm8.checkm8_stage_spray(transport, a11, 3, log=logs.append, sleep=no_sleep)
    clr_calls = [c for c in transport.calls if c[0] == 0x21 and c[1] == apple_checkm8.DFU_REQ_CLRSTATUS
                 and c[5] == 0xC1]
    assert clr_calls
    assert apple_checkm8.checkm8_stage_patch(transport, a11, 3, log=logs.append, sleep=no_sleep)
    assert transport.resets >= 1
    dnload_sizes = [c[4] for c in transport.calls
                    if c[0] == 0x21 and c[1] == apple_checkm8.DFU_REQ_DNLOAD and isinstance(c[4], int)]
    assert apple_checkm8.DFU_FILE_SUFFIX_LEN in dnload_sizes and 0 in dnload_sizes

    # End-to-end checkm8_pwn via transport fake + explicit CPID.
    transport2 = FakeDfuTransport(sent=0x100)
    assert apple_checkm8.checkm8_pwn(transport2, logs.append, cpid=0x8015, iserial_idx=3, sleep=no_sleep)
    assert "all stages complete" in logs[-1]

    # Setup retries and gives up cleanly when padding never STALLs.
    bad = FakeDfuTransport(sent=0x100, pad_ret=-1)
    assert not apple_checkm8.checkm8_stage_setup(bad, a11, sleep=no_sleep)
    bad_calls = [c for c in bad.calls if c[0] == "dnload_abort"]
    assert len(bad_calls) == apple_checkm8.MAX_SETUP_RETRIES

    # Non-vulnerable chips are refused before any transport I/O.
    with pytest.raises(Exception) as exc:
        apple_checkm8.checkm8_pwn(FakeDfuTransport(), cpid=0x8101, sleep=no_sleep)
    assert "not checkm8-vulnerable" in str(exc.value)


# ---------------------------------------------------------------------------
# activation record / handshake / signing
# ---------------------------------------------------------------------------


@pytest.fixture
def ec_key(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / "signing.pem"
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    return key, path


def test_activation_record_builders_and_signing(tmp_path, ec_key):
    key, key_path = ec_key
    dev = apple_unlock.UnlockDevice(
        cpid=0x8015, ecid=0x001A2B3C4D5E6F70, udid="abc123", product_type="iPhone10,3",
        serial="F2LXXXXXABCD", imei="352000123456789", hardware_model="D22AP")
    record = apple_unlock.build_activation_record(dev, signing_key_path=str(key_path))
    assert set(record) >= {"AccountToken", "AccountTokenCertificate", "AccountTokenSignature",
                           "DeviceCertificate", "FairPlayKeyData", "UniqueDeviceCertificate",
                           "ack-received", "unbrick"}
    assert record["AccountTokenCertificate"] == b"" and record["FairPlayKeyData"] == b""
    token_text = record["AccountToken"].decode("utf-8")
    assert "<string>352000123456789</string>" in token_text
    assert "<string>F2LXXXXXABCD</string>" in token_text
    assert "<string>iPhone10,3</string>" in token_text
    assert apple_unlock.signer_ecdsa_verify(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
        record["AccountToken"], record["AccountTokenSignature"]) is True
    assert apple_unlock.signer_ecdsa_verify(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
        b"tampered", record["AccountTokenSignature"]) is False

    record_empty_sig = apple_unlock.build_activation_record(dev)
    assert record_empty_sig["AccountTokenSignature"] == b""
    assert "ECID" not in record_empty_sig

    a12 = apple_unlock.build_activation_record(
        dev, certs={"DeviceCertificate": b"DEVCERT", "AccountTokenCertificate": b"ACCTCERT"},
        signing_key_path=str(key_path), a12=True)
    assert a12["ECID"] == str(0x001A2B3C4D5E6F70)
    assert a12["HardwareModel"] == "D22AP" and a12["ChipID"] == 0x8015
    assert a12["RKCData"] == b"" and a12["SepNonce"] == b"" and a12["SessionMode"] is True
    assert a12["DeviceCertificate"] == b"DEVCERT" and a12["AccountTokenCertificate"] == b"ACCTCERT"
    parsed = plistlib.loads(apple_unlock.record_to_xml(a12))
    assert parsed["SessionMode"] is True and parsed["AccountTokenSignature"] == a12["AccountTokenSignature"]


def test_offline_handshake_and_online_helpers():
    dev = apple_unlock.UnlockDevice(udid="UDID1")
    session = {"HandshakeRequestMessage": b"HRM-BYTES", "CollectionBlob": b"x"}
    handshake = apple_unlock.build_offline_handshake(dev, session)
    assert handshake == {"FDRBlob": b"", "SUInfo": {},
                         "HandshakeResponseMessage": b"HRM-BYTES",
                         "serverKP": b"", "UniqueDeviceID": "UDID1"}
    with_wait = apple_unlock.append_baseband_wait(handshake)
    assert with_wait["BasebandWaitCount"] == 90 and "BasebandWaitCount" not in handshake
    empty = apple_unlock.build_offline_handshake(dev, {})
    assert empty["HandshakeResponseMessage"] == b""

    calls = []

    def fake_post(url, body, content_type, timeout=30.0, headers=None):
        calls.append((url, body, content_type))
        if url.endswith("drmHandshake"):
            assert content_type == apple_unlock.CONTENT_TYPE_APPLE_PLIST
            return plistlib.dumps({"serverKP": b"KP", "FDRBlob": b"FDR"})
        assert content_type == apple_unlock.CONTENT_TYPE_URLENCODED
        assert body.startswith(b"activation-info=")
        return plistlib.dumps({"AccountToken": b"tok", "FairPlayKeyData": b"fp"})

    hs = apple_unlock.online_drm_handshake(session, post=fake_post)
    assert hs["serverKP"] == b"KP"
    record = apple_unlock.online_device_activation({"ActivationRandomness": "AA"}, post=fake_post)
    assert record["AccountToken"] == b"tok"
    assert len(calls) == 2 and calls[0][0] == apple_unlock.ALBERT_DRM_HANDSHAKE_URL

    ingest = json.dumps({"serial": "F2L", "blob": "x" * 100})
    cb = plistlib.dumps({"IngestBody": ingest})
    info = {"CollectionBlob": cb, "HandshakeRequestMessage": b"12345"}
    probe = apple_unlock.probe_albert(info, post=lambda *_a, **_k: plistlib.dumps({"FDRBlob": b"", "SUInfo": {}}))
    assert probe["ingest_body_present"] is True
    assert probe["ingest_fields"]["serial"] == "F2L"
    assert probe["ingest_fields"]["blob"].startswith("[100 bytes")
    assert probe["handshake_request_message_size"] == 5
    assert probe["response_parsed"] is True
    assert {item["key"] for item in probe["response_keys"]} == {"FDRBlob", "SUInfo"}
    unparseable = apple_unlock.probe_albert({"CollectionBlob": b"not-a-plist"},
                                            post=lambda *_a, **_k: b"binary")
    assert unparseable["ingest_body_present"] is False and unparseable["response_parsed"] is False


# ---------------------------------------------------------------------------
# deletescript
# ---------------------------------------------------------------------------


class FakeAfc:
    def __init__(self, *, setup_app=True, fail_rename=False):
        self.files: dict[str, bytes] = {}
        if setup_app:
            self.files[apple_unlock.SETUP_APP_PATH] = b"setup"
        self.dirs: dict[str, list[str]] = {
            apple_unlock.ACT_RECORDS_ROOT: ["old1.plist", "old2.plist"],
            apple_unlock.ACT_RECORDS_MOBILE: ["m.plist"],
            apple_unlock.CACHE_DIR_PURPLEBUDDY: ["c1", "c2"],
        }
        self.renames: list[tuple[str, str]] = []
        self.fail_rename = fail_rename
        self.removed: list[str] = []

    def exists(self, path):
        return path in self.files or path in self.dirs

    def listdir(self, path):
        if path not in self.dirs:
            raise RuntimeError("AFC status 8")
        return [*self.dirs[path], ".", ".."]

    def remove(self, path):
        parent, _, name = path.rpartition("/")
        if parent in self.dirs and name in self.dirs[parent]:
            self.dirs[parent].remove(name)
            self.removed.append(path)
            return True
        return False

    def rename(self, old, new):
        if self.fail_rename:
            raise RuntimeError("rename denied")
        self.renames.append((old, new))
        self.files[new] = self.files.pop(old)

    def set_file_contents(self, path, data):
        self.files[path] = data


def test_deletescript_cleanup_and_failures():
    afc = FakeAfc()
    logs: list[str] = []
    report = apple_unlock.run_deletescript(afc, log=logs.append)
    assert report["ok"] is True
    assert report["setup_app_renamed"] is True
    assert afc.renames == [(apple_unlock.SETUP_APP_PATH, apple_unlock.SETUP_APP_BAK)]
    assert afc.files[apple_unlock.PURPLEBUDDY_PLIST] == apple_unlock.PURPLEBUDDY_XML
    assert report["purged_records"] == 3 and report["cleared_caches"] == 2
    assert apple_unlock.ACT_RECORDS_ROOT in afc.dirs and afc.dirs[apple_unlock.ACT_RECORDS_ROOT] == []

    already = FakeAfc(setup_app=False)
    report2 = apple_unlock.run_deletescript(already)
    assert report2["ok"] is True and report2["setup_app_found"] is False
    assert report2["purged_records"] == 3

    failing = FakeAfc(fail_rename=True)
    report3 = apple_unlock.run_deletescript(failing)
    assert report3["ok"] is False and any("Setup.app" in err for err in report3["errors"])


def test_ramdisk_image_resolution(tmp_path):
    product_dir = tmp_path / "iPhone10,3"
    product_dir.mkdir()
    for name in ("iBSS.img4", "iBEC.img4", "DeviceTree.img4", "trustcache.img4", "ramdisk.img4"):
        (product_dir / name).write_bytes(b"IMG")
    resolved = apple_unlock.resolve_ramdisk_images(tmp_path, "iPhone10,3")
    assert Path(resolved["ibss"]).name == "iBSS.img4"
    assert Path(resolved["trustcache"]).name == "trustcache.img4"
    assert apple_unlock.missing_ramdisk_images(resolved) == []
    override = tmp_path / "custom_ibss.bin"
    override.write_bytes(b"X")
    resolved2 = apple_unlock.resolve_ramdisk_images(tmp_path, "iPhone10,3", {"ibss": str(override)})
    assert resolved2["ibss"] == str(override)
    missing = apple_unlock.missing_ramdisk_images({"ibss": resolved["ibss"], "ibec": "", "devicetree": "",
                                                   "ramdisk": str(tmp_path / "nope")})
    assert len(missing) == 3


# ---------------------------------------------------------------------------
# flow orchestration with fake runtime
# ---------------------------------------------------------------------------


class FakeRuntime:
    def __init__(self, *, dfu=None, normal=None, activation_state="Activated", afc=None):
        self.dfu = dfu or {}
        self.normal = normal or {}
        self.state = activation_state
        self.afc = afc or FakeAfc()
        self.events: list[tuple] = []
        self.ssh_commands: list[str] = []
        self.uploads: list[tuple] = []
        self.submitted: list[dict] = []
        self.session_records: list[tuple] = []
        self.http_requests: list[tuple] = []
        self.recovery_serial = "CPID:8020 CPRV:11 ECID:0022334455667788"
        self.closed = False

    # probing
    def dfu_info(self, timeout=6.0):
        self.events.append(("dfu_info",))
        return dict(self.dfu)

    def normal_values(self, timeout=15.0):
        self.events.append(("normal_values",))
        return dict(self.normal)

    def activation_state(self, udid=None, timeout=12.0):
        self.events.append(("activation_state", udid))
        return self.state

    # Path A
    def pwn_dfu(self, *, log=None, timeout=75.0):
        self.events.append(("pwn_dfu",))
        return True

    def verify_pwnd(self, timeout=8.0):
        self.events.append(("verify_pwnd",))
        return True

    def load_ramdisk(self, images, *, ssh_port, timeout, log, progress, cancel=None):
        self.events.append(("load_ramdisk", ssh_port, sorted(images)))

    def ssh_run(self, port, command, timeout=30.0):
        self.events.append(("ssh_run", command))
        self.ssh_commands.append(command)
        if "stat -c" in command:
            return 0, "755 root:wheel\n", ""
        if "mount -u -w" in command or "jbinit" in command:
            return 0, "", ""
        return 0, "", ""

    def ssh_upload(self, port, local_path, remote_path, mode=0o755):
        self.events.append(("ssh_upload", Path(local_path).name, remote_path, mode))
        self.uploads.append((local_path, remote_path, mode))

    def extract_certificates(self, udid=None):
        self.events.append(("extract_certificates", udid))
        return {"DeviceCertificate": b"DEVCERT"}

    def submit_activation_record(self, record, dev):
        self.events.append(("submit_activation_record", dev.udid))
        self.submitted.append(record)

    @contextlib.contextmanager
    def afc2(self, udid=None):
        self.events.append(("afc2", udid))
        yield self.afc

    # Path B
    def dfu_abort_to_recovery(self, timeout=60.0):
        self.events.append(("dfu_abort_to_recovery",))
        return True

    def read_recovery_serial(self):
        self.events.append(("read_recovery_serial",))
        return self.recovery_serial

    def set_recovery_serial(self, serial):
        self.events.append(("set_recovery_serial", serial))
        self.recovery_serial = serial
        return True

    def reboot_recovery_to_normal(self, timeout=90.0):
        self.events.append(("reboot_recovery_to_normal",))
        return True

    def create_session_info(self, udid=None):
        self.events.append(("create_session_info", udid))
        return {"HandshakeRequestMessage": b"HRM", "CollectionBlob": b"CB", "UniqueDeviceID": udid or ""}

    def create_activation_info(self, udid, handshake_response):
        self.events.append(("create_activation_info", udid))
        self.session_records.append(("activation_info_input", handshake_response))
        return {"ActivationInfo": "ok"}

    def activate_with_session(self, udid, record, handshake_response):
        self.events.append(("activate_with_session", udid))
        self.submitted.append(record)
        self.session_records.append(("session", record, handshake_response))
        return {"Result": "Success"}

    def http_post(self, url, body, content_type, timeout=30.0, headers=None):
        self.events.append(("http_post", url))
        self.http_requests.append((url, body, content_type))
        if url.endswith("drmHandshake"):
            return plistlib.dumps({"serverKP": b"KP", "FDRBlob": b"FDR", "SUInfo": {}})
        return plistlib.dumps({"AccountToken": b"tok", "FairPlayKeyData": b"fp", "SessionMode": True})

    def close(self):
        self.closed = True


def _path_a_fixtures(tmp_path):
    product_dir = tmp_path / "iPhone10,3"
    product_dir.mkdir()
    for name in ("iBSS.img4", "iBEC.img4", "DeviceTree.img4", "trustcache.img4", "ramdisk.img4"):
        (product_dir / name).write_bytes(b"IMG")
    mad = tmp_path / "mobileactivationd"
    mad.write_bytes(b"MAD")
    images = apple_unlock.resolve_ramdisk_images(tmp_path, "iPhone10,3")
    options = {"images": images, "patched_mad": str(mad), "ssh_port": 2222, "ssh_timeout": 5,
               "ramdisk_timeout": 10}
    return options


def test_path_a_orchestration_happy_and_failures(tmp_path):
    dev = apple_unlock.UnlockDevice(cpid=0x8015, ecid=0xABC, udid="UDID-A", product_type="iPhone10,3",
                                    is_dfu_mode=True)
    options = _path_a_fixtures(tmp_path)
    runtime = FakeRuntime()
    progress = []
    logs = []
    report = apple_unlock.run_path_a(runtime, dev, options, log=logs.append,
                                     progress=lambda p, m: progress.append((p, m)))
    assert report["ok"] is True and report["activated"] is True
    assert report["steps"] == ["checkm8", "verify_pwnd", "ramdisk", "jailbreak", "replace_mad",
                               "activate", "deletescript", "verify"]
    assert runtime.submitted and runtime.submitted[0]["AccountToken"].startswith(b"<?xml")
    assert runtime.uploads == [(str(options["patched_mad"]), apple_unlock.MAD_REMOTE_PATH, 0o755)]
    assert any("mount -u -w -t apfs" in c for c in runtime.ssh_commands)
    assert any("jbinit --patch-amfi" in c for c in runtime.ssh_commands)
    assert any("stat -c" in c for c in runtime.ssh_commands)
    assert runtime.afc.files[apple_unlock.PURPLEBUDDY_PLIST] == apple_unlock.PURPLEBUDDY_XML
    assert progress[-1][0] == 100

    # checkm8 failure stops before ramdisk / SSH / activation.
    class FailingPwn(FakeRuntime):
        def pwn_dfu(self, *, log=None, timeout=75.0):
            self.events.append(("pwn_dfu",))
            return False
    rt_fail = FailingPwn()
    with pytest.raises(apple_unlock.UnlockError, match="checkm8 exploit failed"):
        apple_unlock.run_path_a(rt_fail, dev, options)
    assert not any(e[0] in {"load_ramdisk", "ssh_run"} for e in rt_fail.events)
    assert rt_fail.submitted == []

    # Missing ramdisk files stop before upload.
    rt_missing = FakeRuntime()
    with pytest.raises(apple_unlock.UnlockError, match="missing ramdisk inputs"):
        apple_unlock.run_path_a(rt_missing, dev, {"images": {}, "patched_mad": options["patched_mad"]})
    assert not any(e[0] == "load_ramdisk" for e in rt_missing.events)

    # SSH mount failure stops before mobileactivationd replacement and activation.
    class FailingMount(FakeRuntime):
        def ssh_run(self, port, command, timeout=30.0):
            super().ssh_run(port, command, timeout)
            if "mount -u -w" in command:
                return 1, "", "mount failed"
            return 0, "", ""
    rt_mount = FailingMount()
    with pytest.raises(apple_unlock.UnlockError, match="mount failed"):
        apple_unlock.run_path_a(rt_mount, dev, options)
    assert rt_mount.uploads == [] and rt_mount.submitted == []

    # Upload failure (SCP/SFTP) stops before activation submit.
    class FailingUpload(FakeRuntime):
        def ssh_upload(self, port, local_path, remote_path, mode=0o755):
            raise RuntimeError("scp failed")
    rt_upload = FailingUpload()
    with pytest.raises(RuntimeError, match="scp failed"):
        apple_unlock.run_path_a(rt_upload, dev, options)
    assert rt_upload.submitted == []

    # Deletescript failure fails Path A.
    rt_cleanup = FakeRuntime(afc=FakeAfc(fail_rename=True))
    with pytest.raises(apple_unlock.UnlockError, match="deletescript"):
        apple_unlock.run_path_a(rt_cleanup, dev, options)

    # Not activated after submit fails verification.
    rt_state = FakeRuntime(activation_state="Unactivated")
    with pytest.raises(apple_unlock.UnlockError, match="NOT activated"):
        apple_unlock.run_path_a(rt_state, dev, options)


def test_path_b_orchestration_offline_and_online():
    dev = apple_unlock.UnlockDevice(cpid=0x8020, ecid=0x2233, product_type="iPhone11,8",
                                    is_dfu_mode=True)
    values = {"ProductType": "iPhone11,8", "ProductVersion": "17.4", "BuildVersion": "21E219",
              "SerialNumber": "F2LYYYYABCD", "UniqueDeviceID": "UDID-B",
              "InternationalMobileEquipmentIdentity": "358000987654321", "HardwareModel": "N841AP",
              "ActivationState": "Unactivated"}
    runtime = FakeRuntime(normal=values)
    report = apple_unlock.run_path_b(runtime, dev, {"session_mode": "offline"})
    assert report["ok"] is True and report["path"] == "path_b"
    assert report["steps"] == ["dfu_to_recovery", "identity", "reboot_normal", "signal",
                               "session_handshake", "activation_info", "activate",
                               "deletescript", "verify"]
    assert runtime.recovery_serial.endswith(apple_unlock.PWND_MARKER)
    assert ("set_recovery_serial", runtime.recovery_serial) in runtime.events
    assert report["signal"]["type"] == "gsm" and report["signal"]["can_preserve"] is True
    assert report["device"]["udid"] == "UDID-B" and report["device"]["ios_version"] == "17.4"
    ai_input = next(v for kind, v in runtime.session_records if kind == "activation_info_input")
    assert ai_input["HandshakeResponseMessage"] == b"HRM"
    assert ai_input["BasebandWaitCount"] == 90 and ai_input["UniqueDeviceID"] == "UDID-B"
    session_record = runtime.session_records[-1]
    assert session_record[0] == "session"
    record, handshake = session_record[1], session_record[2]
    assert record["SessionMode"] is True and record["ChipID"] == 0x8020
    assert handshake["HandshakeResponseMessage"] == b"HRM"
    assert runtime.afc.files[apple_unlock.SETUP_APP_BAK] == b"setup"
    assert runtime.http_requests == []

    # Already-marked serial skips setenv; online mode posts drmHandshake to Albert.
    runtime2 = FakeRuntime(normal=values)
    runtime2.recovery_serial = "CPID:8020" + apple_unlock.PWND_MARKER
    report2 = apple_unlock.run_path_b(runtime2, dev, {"session_mode": "online"})
    assert report2["ok"] is True
    assert not any(e[0] == "set_recovery_serial" for e in runtime2.events)
    assert runtime2.http_requests and runtime2.http_requests[0][0] == apple_unlock.ALBERT_DRM_HANDSHAKE_URL
    online_session = runtime2.session_records[-1]
    assert online_session[2]["serverKP"] == b"KP"

    # Recovery transition failure stops immediately.
    class NoRecovery(FakeRuntime):
        def dfu_abort_to_recovery(self, timeout=60.0):
            return False
    with pytest.raises(apple_unlock.UnlockError, match="recovery mode"):
        apple_unlock.run_path_b(NoRecovery(), dev, {})

    # Verification failure surfaces cleanly.
    with pytest.raises(apple_unlock.UnlockError, match="NOT activated"):
        apple_unlock.run_path_b(FakeRuntime(normal=values, activation_state="Unactivated"), dev, {})


def test_online_activation_and_probe_through_runtime():
    values = {"ProductType": "iPhone10,3", "ProductVersion": "16.7", "UniqueDeviceID": "UDID-ONLINE",
              "SerialNumber": "SER123", "ActivationState": "Unactivated"}
    runtime = FakeRuntime(normal=values)
    report = apple_unlock.run_online_activation(runtime, apple_unlock.UnlockDevice())
    assert report["ok"] is True and report["device"]["udid"] == "UDID-ONLINE"
    urls = [item[0] for item in runtime.http_requests]
    assert urls == [apple_unlock.ALBERT_DRM_HANDSHAKE_URL, apple_unlock.ALBERT_DEVICE_ACTIVATION_URL]
    assert runtime.submitted[0]["AccountToken"] == b"tok"
    assert runtime.session_records[-1][2]["serverKP"] == b"KP"

    # Albert probe only posts drmHandshake and decodes IngestBody.
    ingest = json.dumps({"serial": "SER123", "deviceType": "iPhone10,3"})
    class ProbeRuntime(FakeRuntime):
        def create_session_info(self, udid=None):
            return {"CollectionBlob": plistlib.dumps({"IngestBody": ingest}),
                    "HandshakeRequestMessage": b"HRM123"}
    probe_runtime = ProbeRuntime(normal=values)
    report2 = apple_unlock.probe_albert(probe_runtime.create_session_info("UDID-ONLINE"),
                                        post=probe_runtime.http_post)
    assert report2["ingest_body_present"] is True
    assert report2["ingest_fields"]["serial"] == "SER123"
    assert [item[0] for item in probe_runtime.http_requests] == [apple_unlock.ALBERT_DRM_HANDSHAKE_URL]


# ---------------------------------------------------------------------------
# plugin operations / CLI / mux protocol additions
# ---------------------------------------------------------------------------


def make_ctx(op, **inputs):
    return OperationContext(plugin="apple", operation=op, input={k: str(v) for k, v in inputs.items()})


def test_plugin_unlock_status_and_flow_with_fake_runtime(tmp_path, monkeypatch):
    settings = load_settings(user_path="")
    settings.paths["apple_ramdisk_dir"] = str(tmp_path / "ramdisks")
    product_dir = tmp_path / "ramdisks" / "iPhone10,3"
    product_dir.mkdir(parents=True)
    for name in ("iBSS.img4", "iBEC.img4", "DeviceTree.img4", "trustcache.img4", "ramdisk.img4"):
        (product_dir / name).write_bytes(b"IMG")
    mad = tmp_path / "mobileactivationd"
    mad.write_bytes(b"MAD")

    dfu = {"CPID": "0x8015", "ECID": "0xabc", "PRODUCT": "iPhone10,3", "MODE": "DFU",
           "PWND": "checkm8", "SERIAL": "CPID:8015 ECID:ABC PWND:[checkm8]"}
    runtime = FakeRuntime(dfu=dfu)
    plugin = ApplePlugin(settings)
    plugin.unlock_runtime_factory = lambda _ctx: runtime

    res = plugin.run("unlock_status", make_ctx("unlock_status"))
    assert res.ok, res.message
    assert res.data["plan"]["path"] == "path_a"
    assert res.data["device"]["cpid"] == 0x8015
    assert "Unlock plan: path=path_a" in res.message
    runtime.events.clear()

    # Confirmation gate and dry-run plan.
    res = plugin.run("unlock_flow", make_ctx("unlock_flow", path="a"))
    assert not res.ok and "Confirmation required" in res.message
    ctx = make_ctx("unlock_flow", path="a", confirm="CONFIRM", patched_mad=str(mad),
                   product_type="iPhone10,3")
    ctx.dry_run = True
    res = plugin.run("unlock_flow", ctx)
    assert res.ok and "Dry run" in res.message
    assert res.data["missing_ramdisk_images"] == []
    assert runtime.events == []  # dry-run never touches the runtime/device

    # Real Path A via fake runtime.
    ctx = make_ctx("unlock_flow", path="a", confirm="CONFIRM", product_type="iPhone10,3",
                   patched_mad=str(mad), ssh_port="2222")
    res = plugin.run("unlock_flow", ctx)
    assert res.ok, res.message
    assert "path_a" in res.message and "Activated" in res.message
    assert res.data["report"]["ok"] is True
    assert runtime.submitted
    assert runtime.closed is True

    # Path B via fake runtime after rebooted normal values.
    runtime_b = FakeRuntime(dfu={"CPID": "0x8020", "ECID": "0x2233", "MODE": "DFU"},
                            normal={"ProductType": "iPhone11,8", "ProductVersion": "17.4",
                                    "UniqueDeviceID": "UDID-B",
                                    "InternationalMobileEquipmentIdentity": "358000987654321"})
    plugin.unlock_runtime_factory = lambda _ctx: runtime_b
    res = plugin.run("unlock_flow", make_ctx("unlock_flow", path="b", confirm="CONFIRM"))
    assert res.ok, res.message
    assert "path_b" in res.message and res.data["report"]["path"] == "path_b"

    # Missing device is reported cleanly.
    plugin.unlock_runtime_factory = lambda _ctx: FakeRuntime()
    res = plugin.run("unlock_status", make_ctx("unlock_status"))
    assert not res.ok and "No Apple device found" in res.message

    # Offline online-activate/probe dry-run and confirmation gating.
    plugin.unlock_runtime_factory = lambda _ctx: FakeRuntime(normal={"ProductType": "iPhone10,3"})
    assert not plugin.run("online_activate", make_ctx("online_activate")).ok
    ctx = make_ctx("online_activate", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("online_activate", ctx)
    assert res.ok and "Dry run" in res.message
    ctx = make_ctx("probe_albert")
    ctx.dry_run = True
    res = plugin.run("probe_albert", ctx)
    assert res.ok and "Dry run" in res.message


def test_plugin_operations_exposed_and_cli_parsing(tmp_path, monkeypatch):
    plugin = ApplePlugin(load_settings(user_path=""))
    ids = {spec.id for spec in plugin.operations()}
    assert {"unlock_status", "unlock_flow", "online_activate", "probe_albert"} <= ids
    parser = build_parser()
    args = parser.parse_args(["apple", "unlock-status", "--path", "a", "--cpid", "0x8015"])
    assert args.action == "unlock-status" and args.path == "a" and args.cpid == "0x8015"
    args = parser.parse_args([
        "apple", "unlock-flow", "--path", "b", "--cpid", "0x8020", "--ecid", "0xabc",
        "--session-mode", "online", "--ssh-port", "2224", "--ssh-user", "root",
        "--ssh-password", "secret", "--ssh-timeout", "90", "--signing-key", "key.pem",
        "--ibss", "a.img4", "--ibec", "b.img4", "--devicetree", "dt.img4", "--trustcache", "tc.img4",
        "--ramdisk", "rd.img4", "--patched-mad", "mad", "--jbinit-patcher", "jb", "--confirm", "CONFIRM",
        "--dry-run"])
    assert args.action == "unlock-flow" and args.path == "b" and args.session_mode == "online"
    assert args.ssh_port == 2224 and args.signing_key == "key.pem" and args.dry_run
    assert parser.parse_args(["apple", "online-activate", "--confirm", "CONFIRM", "--dry-run"]).action == \
        "online-activate"
    assert parser.parse_args(["apple", "probe-albert", "--dry-run"]).action == "probe-albert"

    # CLI dry-run returns JSON and does not touch hardware.
    monkeypatch.setattr(apple_plugin_module, "list_normal_udids", lambda *a, **k: [])
    out = io.StringIO()
    monkeypatch.setattr("sys.stdout", out)
    rc = main(["apple", "unlock-flow", "--path", "a", "--confirm", "CONFIRM", "--dry-run"])
    payload = json.loads(out.getvalue())
    assert rc == 0 and payload["ok"] is True and payload["data"]["dry_run"] is True


def test_apple_mux_mobileactivation_and_afc2_wire_helpers(monkeypatch):
    captured = []

    def fake_command(udid, command, value=None, timeout=15.0, **extra):
        captured.append((udid, command, value, extra))
        return {"Value": {"Session": 1}}

    monkeypatch.setattr(apple_mux, "_mobileactivation_command", fake_command)
    value = apple_mux.create_activation_info_with_session("UDID", {"HandshakeRequestMessage": b"HRM"})
    assert value == {"Session": 1}
    _udid, command, sent_value, _extra = captured[-1]
    assert command == "CreateTunnel1ActivationInfoRequest"
    assert isinstance(sent_value, bytes) and sent_value.startswith(b"<?xml")
    assert plistlib.loads(sent_value)["HandshakeRequestMessage"] == b"HRM"

    apple_mux.handle_activation_record("UDID", {"AccountToken": b"tok"})
    assert captured[-1][1] == "HandleActivationInfoRequest"
    assert captured[-1][2] == {"AccountToken": b"tok"}

    apple_mux.activate_with_session("UDID", {"AccountToken": b"tok", "SessionMode": True},
                                    {"serverKP": b"KP"})
    _u, command, record_bytes, extra = captured[-1]
    assert command == "HandleActivationInfoWithSessionRequest"
    assert isinstance(record_bytes, bytes) and plistlib.loads(record_bytes)["SessionMode"] is True
    assert extra["ActivationResponseHeaders"] == {"serverKP": b"KP"}

    assert apple_mux.SERVICE_AFP2 == "com.apple.afc2"
    assert apple_mux._plist_data_bytes(b"raw") == b"raw"
