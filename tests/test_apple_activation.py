import base64
import datetime as dt
import plistlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

from turboflash.core.models import OperationContext
from turboflash.core.settings import load_settings
from turboflash.device.apple_activation import (
    SHOULD_HACTIVATE_KEY,
    load_activation_record,
    parse_account_token,
    patch_mobilegestalt_plist,
    verify_activation_record,
)
from turboflash.plugins import apple as apple_plugin_module
from turboflash.plugins.apple import ApplePlugin

UDID = "1bd539c7ee6adaf2cddc4c369ba703289611aed9"
SERIAL = "DMPNQVDYG5W"


def make_signed_record(tmp_path, *, udid=UDID, serial=SERIAL, ic_info=None, tamper=False,
                       expired=False, root_cert_path=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Activation"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Apple iPhone Activation Test"),
    ])
    now = dt.datetime.now(dt.UTC)
    not_after = now - dt.timedelta(days=1) if expired else now + dt.timedelta(days=3650)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(issuer).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=3650))
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    if root_cert_path is None:
        root_cert_path = tmp_path / "root.cer"
    root_cert_path.write_bytes(cert_pem)
    token_text = (
        '{\n'
        f'\t"SerialNumber" = "{serial}";\n'
        '\t"ProductType" = "iPad2,2";\n'
        f'\t"UniqueDeviceID" = "{udid}";\n'
        '\t"PostponementInfo" = {};\n'
        '\t"ActivationRandomness" = "AAAA-BBBB";\n'
        '}\n'
    )
    token_bytes = token_text.encode("utf-8")
    sig = key.sign(token_bytes, padding.PKCS1v15(), hashes.SHA1())
    if tamper:
        sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    fake_ic = ic_info or (bytes(range(256)) * 4 + bytes(116))
    assert len(fake_ic) == 1140
    container = (
        "-----BEGIN CONTAINER-----\n"
        + base64.b64encode(fake_ic).decode("ascii")
        + "\n-----END CONTAINER-----\n"
    ).encode("ascii")
    record = {
        "AccountTokenCertificate": cert_pem,
        "DeviceCertificate": cert_pem,
        "FairPlayKeyData": container,
        "AccountToken": token_bytes,
        "AccountTokenSignature": sig,
    }
    path = tmp_path / ("tampered.plist" if tamper else "activation_record.plist")
    path.write_bytes(plistlib.dumps(record, fmt=plistlib.FMT_XML))
    return path, fake_ic, token_text


def test_verify_activation_record_valid_tampered_and_mismatch(tmp_path):
    path, ic, token_text = make_signed_record(tmp_path)
    root = tmp_path / "root.cer"
    assert parse_account_token(token_text)["SerialNumber"] == SERIAL
    assert load_activation_record(path)["FairPlayKeyData"]
    # No trusted root -> signature can be checked but chain anchoring fails.
    unanchored, _ = verify_activation_record(path)
    assert unanchored["valid"] is False and unanchored["root_anchored"] is False
    assert unanchored["token_signature_valid"] is True
    report, ic_out = verify_activation_record(
        path, expected_udid=UDID, expected_serial=SERIAL, trusted_roots=[root])
    assert report["valid"] is True, report["errors"]
    assert report["token_signature_valid"] is True
    assert report["signature_algorithm"] == "RSA-PKCS1v15-SHA1"
    assert report["certificate_validity_ok"] is True
    assert report["root_anchored"] is True and report["certificate_chain_ok"] is True
    assert report["ic_info_size"] == 1140
    assert ic_out == ic
    assert report["device_match"] is True

    report2, _ = verify_activation_record(path, expected_udid="0" * 40, trusted_roots=[root])
    assert report2["valid"] is False and report2["device_match"] is False

    bad_path, _, _ = make_signed_record(tmp_path, tamper=True)
    report3, ic3 = verify_activation_record(bad_path, trusted_roots=[root])
    assert report3["valid"] is False and report3["token_signature_valid"] is False
    assert ic3 is not None  # IC-Info can still be extracted even with bad token sig

    # Wrong root must fail chain anchoring even though the token signature itself is valid.
    wrong_path, _, _ = make_signed_record(tmp_path / "wrong", tamper=False)
    wrong_root = wrong_path.parent / "root.cer"
    good_again, _, _ = make_signed_record(tmp_path / "good", tamper=False)
    report_wrong, _ = verify_activation_record(
        good_again, trusted_roots=[wrong_root])
    assert report_wrong["token_signature_valid"] is True
    assert report_wrong["valid"] is False and report_wrong["root_anchored"] is False

    # Expired certificates must be rejected even with a trusted root.
    exp_dir = tmp_path / "expired"
    exp_dir.mkdir()
    exp_path, _, _ = make_signed_record(exp_dir, expired=True)
    report_exp, _ = verify_activation_record(exp_path, trusted_roots=[exp_dir / "root.cer"])
    assert report_exp["valid"] is False and report_exp["certificate_validity_ok"] is False
    assert report_exp["account_token_certificate"]["expired"] is True

    record = load_activation_record(path)
    del record["AccountTokenSignature"]
    bad_missing = tmp_path / "missing.plist"
    bad_missing.write_bytes(plistlib.dumps(record, fmt=plistlib.FMT_XML))
    report4, ic4 = verify_activation_record(bad_missing, trusted_roots=[root])
    assert report4["valid"] is False and "AccountTokenSignature" in report4["missing_keys"]
    assert ic4 is None


def test_patch_mobilegestalt_plist(tmp_path):
    source_plist = {
        "CacheVersion": "13G36",
        "CacheUUID": "TEST-UUID",
        "CacheData": b"\x00\x01\x02",
        "CacheExtra": {"h9jDsbgj7xIVeIQ8S3/X3Q": "iPad2,2"},
    }
    src = tmp_path / "MobileGestalt.plist"
    src.write_bytes(plistlib.dumps(source_plist, fmt=plistlib.FMT_BINARY))
    out = tmp_path / "patched.plist"
    info = patch_mobilegestalt_plist(src, out)
    assert info["key"] == SHOULD_HACTIVATE_KEY and info["value"] is True
    assert info["has_cache_data"] is True and info["cache_version"] == "13G36"
    raw = out.read_bytes()
    assert raw.startswith(b"bplist")
    loaded = plistlib.loads(raw)
    assert loaded["CacheExtra"][SHOULD_HACTIVATE_KEY] is True
    assert loaded["CacheExtra"]["h9jDsbgj7xIVeIQ8S3/X3Q"] == "iPad2,2"
    assert loaded["CacheData"] == b"\x00\x01\x02"

    # Patching again reports previous True.
    info2 = patch_mobilegestalt_plist(out, out, should_hactivate=True)
    assert info2["previous"] is True


@pytest.fixture
def activation_settings(tmp_path, monkeypatch):
    settings = load_settings(user_path="")
    settings.paths["patched_plist_dir"] = ""
    return settings


def make_ctx(plugin, op, **inputs):
    return OperationContext(plugin=plugin, operation=op, input={k: str(v) for k, v in inputs.items()})


def test_activation_status_operation(activation_settings, monkeypatch, tmp_path):
    record_path, _, _ = make_signed_record(tmp_path)
    values = {
        "ProductType": "iPad2,2", "ProductVersion": "9.3.5", "BuildVersion": "13G36",
        "SerialNumber": SERIAL, "UniqueDeviceID": UDID, "UniqueChipID": "3895537073486",
        "ActivationState": "Activated", "InternationalMobileEquipmentIdentity": "012803006913332",
    }

    monkeypatch.setattr(apple_plugin_module.apple_native, "native_read_values",
                        lambda keys, udid=None, timeout=20.0: {k: values.get(k, "") for k in keys})
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_gestalt_value",
                        lambda udid=None, key="ShouldHactivate", timeout=15.0: (True, "true"))
    plugin = ApplePlugin(activation_settings)
    ctx = make_ctx("apple", "activation_status", record_path=str(record_path),
                   root_cert=str(tmp_path / "root.cer"))
    res = plugin.run("activation_status", ctx)
    assert res.ok, res.message
    assert res.data["lockdown_activation_state"] == "Activated"
    assert res.data["should_hactivate"] is True
    assert res.data["effective_activated"] is True
    assert res.data["mode_a_record_valid"] is True
    assert res.data["activation_record"]["valid"] is True


def test_activation_record_verify_operation_export(activation_settings, tmp_path):
    path, ic, _ = make_signed_record(tmp_path)
    export = tmp_path / "IC-Info.sisv"
    plugin = ApplePlugin(activation_settings)
    root = str(tmp_path / "root.cer")
    ctx = make_ctx("apple", "activation_record_verify", record_path=str(path),
                   root_cert=root, udid=UDID, serial=SERIAL, export_ic_info=str(export))
    res = plugin.run("activation_record_verify", ctx)
    assert res.ok, res.message
    assert res.data["valid"] is True and export.read_bytes() == ic
    # Without a trusted root the record must not be considered valid.
    no_root = plugin.run("activation_record_verify",
                         make_ctx("apple", "activation_record_verify", record_path=str(path)))
    assert not no_root.ok and no_root.data["root_anchored"] is False

    bad, _, _ = make_signed_record(tmp_path, tamper=True)
    ctx = make_ctx("apple", "activation_record_verify", record_path=str(bad), root_cert=root)
    res = plugin.run("activation_record_verify", ctx)
    assert not res.ok and "validation failed" in res.message.lower()


def test_mobilegestalt_patch_operation(activation_settings, tmp_path):
    src = tmp_path / "MobileGestalt.plist"
    src.write_bytes(plistlib.dumps({"CacheExtra": {}, "CacheVersion": "13G36"}, fmt=plistlib.FMT_XML))
    plugin = ApplePlugin(activation_settings)
    out = tmp_path / "patched.plist"
    ctx = make_ctx("apple", "mobilegestalt_patch", input_path=str(src), output_path=str(out))
    ctx.dry_run = True
    res = plugin.run("mobilegestalt_patch", ctx)
    assert res.ok and "Dry run" in res.message and not out.exists()
    ctx = make_ctx("apple", "mobilegestalt_patch", input_path=str(src), output_path=str(out))
    res = plugin.run("mobilegestalt_patch", ctx)
    assert res.ok and out.is_file()
    assert plistlib.loads(out.read_bytes())["CacheExtra"][SHOULD_HACTIVATE_KEY] is True


def test_mode_a_install_not_exposed(activation_settings):
    plugin = ApplePlugin(activation_settings)
    ids = {spec.id for spec in plugin.operations()}
    assert "activation_record_install" not in ids
    assert {"activation_status", "activation_record_verify", "mobilegestalt_patch"} <= ids
    res = plugin.run("activation_record_install", make_ctx("apple", "activation_record_install"))
    assert not res.ok and "Unknown Apple operation" in res.message
