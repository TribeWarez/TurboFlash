import hashlib

from turboflash.core.settings import load_settings
from turboflash.core.trust import (
    check_helper,
    verify_all_helpers,
    verify_helper,
)


def _write_manifest(path, root, block_file, warn_file, missing_name):
    def sha(p):
        return hashlib.sha256(p.read_bytes()).hexdigest()

    block_sha = sha(root / block_file)
    warn_sha = sha(root / warn_file)
    path.write_text(
        f'''version = 1

[helpers.block_helper]
label = "Block Helper"
root_key = "apple_ramdisk_dir"
relative = "{block_file}"
sha256 = "{block_sha}"
size = {(root / block_file).stat().st_size}
version = "1.0"
mode = "block"

[helpers.warn_helper]
label = "Warn Helper"
root_key = "apple_ramdisk_dir"
relative = "{warn_file}"
sha256 = "{warn_sha}"
size = {(root / warn_file).stat().st_size}
version = "1.0"
mode = "warn"

[helpers.missing_helper]
label = "Missing Helper"
root_key = "apple_ramdisk_dir"
relative = "{missing_name}"
sha256 = "{"0" * 64}"
size = 10
version = "1.0"
mode = "block"
''',
        encoding="utf-8",
    )


def test_trust_manifest_match_mismatch_warn_and_override(tmp_path):
    root = tmp_path / "helpers"
    root.mkdir()
    block = root / "block.exe"
    warn = root / "warn.exe"
    block.write_bytes(b"block-helper-original")
    warn.write_bytes(b"warn-helper-original")
    manifest = tmp_path / "tool_hashes.toml"
    _write_manifest(manifest, root, "block.exe", "warn.exe", "missing.exe")
    settings = load_settings(user_path="")
    settings.paths["apple_ramdisk_dir"] = str(root)

    st = verify_helper("block_helper", settings, manifest_path=manifest)
    assert st is not None and st.exists and st.match and st.state == "ok"
    ok, msg, _ = check_helper("block_helper", settings, manifest_path=manifest)
    assert ok and "SHA-256 verified" in msg

    ok, msg, st = check_helper("warn_helper", settings, manifest_path=manifest)
    assert ok and "SHA-256 verified" in msg

    # Tamper with both helpers.
    block.write_bytes(b"tampered-block!")
    warn.write_bytes(b"tampered-warn!")
    ok, msg, st = check_helper("block_helper", settings, manifest_path=manifest)
    assert not ok and "failed hash pinning" in msg and st is not None and st.state == "mismatch-block"

    # Explicit setting override allows block-mode mismatch with a warning.
    settings.set_adv("allow_unverified_helpers", True)
    ok, msg, _ = check_helper("block_helper", settings, manifest_path=manifest)
    assert ok and "WARNING" in msg and "Allow unverified helpers" in msg
    settings.set_adv("allow_unverified_helpers", False)

    # Warn-mode helper mismatch is allowed but reports a warning.
    ok, msg, st = check_helper("warn_helper", settings, manifest_path=manifest)
    assert ok and "WARNING" in msg and st is not None and st.state == "mismatch-warn"

    # Missing helper is always blocked.
    ok, msg, st = check_helper("missing_helper", settings, manifest_path=manifest)
    assert not ok and "not found" in msg and st is not None and st.state == "missing"
    ok, msg, st = check_helper("unknown_helper", settings, manifest_path=manifest)
    assert not ok and "not present" in msg and st is None

    all_statuses = verify_all_helpers(settings, manifest_path=manifest)
    assert [s.key for s in all_statuses] == ["block_helper", "warn_helper", "missing_helper"]


def test_real_manifest_has_no_external_apple_helper_pins():
    settings = load_settings(user_path="")
    statuses = verify_all_helpers(settings)
    assert statuses == []
    assert not any(key.startswith(("bobik_", "hacktivator", "irecovery", "gaster", "iproxy",
                                   "set_dfu_driver")) for key in settings.paths)


def test_libusb_bundle_notice_and_license_present():
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    spec = (root / "packaging" / "TurboFlash.spec").read_text(encoding="utf-8")
    notices = (root / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    assert "libusb-1.0.COPYING" in spec
    assert "bundled" in notices.lower() and "libusb-1.0.dll" in notices
    assert "USB backend loaded at runtime (not bundled)" not in notices
    assert (root / "packaging" / "libusb-1.0.COPYING").is_file()


def test_cli_trust_verify_reports_status(capsys):
    import json

    from turboflash.cli import main as cli_main

    rc = cli_main(["trust", "verify", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert set(out.keys()) == {"ok", "helpers"}
    assert out["helpers"] == []
    assert out["ok"] is True and rc == 0
