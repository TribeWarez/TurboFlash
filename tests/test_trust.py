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
root_key = "ramdisk_dir"
relative = "{block_file}"
sha256 = "{block_sha}"
size = {(root / block_file).stat().st_size}
version = "1.0"
mode = "block"

[helpers.warn_helper]
label = "Warn Helper"
root_key = "ramdisk_dir"
relative = "{warn_file}"
sha256 = "{warn_sha}"
size = {(root / warn_file).stat().st_size}
version = "1.0"
mode = "warn"

[helpers.missing_helper]
label = "Missing Helper"
root_key = "ramdisk_dir"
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
    settings.paths["ramdisk_dir"] = str(root)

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


def test_real_manifest_parses_and_matches_available_local_helpers():
    settings = load_settings(user_path="")
    statuses = verify_all_helpers(settings)
    assert len(statuses) == 11
    for st in statuses:
        assert st.mode in {"block", "warn"}
        if st.exists:
            assert st.match, f"{st.label} hash mismatch: {st.issue}"


def test_cli_trust_verify_reports_status(capsys):
    import json

    from turboflash.cli import main as cli_main

    rc = cli_main(["trust", "verify", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert set(out.keys()) == {"ok", "helpers"}
    assert len(out["helpers"]) == 11
    assert rc in {0, 1}
    assert out["ok"] is (rc == 0)
    assert all("state" in row and "mode" in row and "allowed" in row for row in out["helpers"])
    # On a machine without the local UMT/Hacktivator helpers, missing files are reported and fail.
    missing = [row for row in out["helpers"] if row["state"] == "missing"]
    if missing:
        assert out["ok"] is False
        assert all(row["allowed"] is False for row in missing)
