import hashlib
from pathlib import Path

from turboflash.core.settings import DEFAULTS, load_settings


def test_load_settings_from_manifest():
    s = load_settings(user_path="")
    assert s.manifest_path and Path(s.manifest_path).is_file()
    assert s.apple_ramdisk_dir.endswith("ramdisks")
    assert s.patched_plist_dir == ""
    assert s.apple_tools_dir and s.apple_tools_dir.endswith("apple_tools")
    assert s.adv("apple_activation_server") == "http://127.0.0.1:18080/"
    assert s.adv_int("apple_reboot_wait") == 90
    assert not hasattr(s, "hacktivator_win")
    assert not hasattr(s, "ramdisk_dir")
    assert not hasattr(s, "bobik_win")
    assert not hasattr(s, "ultimate_sams_dir")
    assert not hasattr(s, "qc_fire_dir")
    assert s.bootra1n_sha256 == "846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef"
    assert s.bootra1n_size == 430964736
    # Native Apple backend requires no local helper folders.
    assert s.usb_dll_dirs() == []


def test_bootra1n_iso_hash_matches_manifest_if_present():
    s = load_settings(user_path="")
    iso = Path(s.bootra1n_iso)
    if not iso.is_file():
        return
    assert iso.stat().st_size == s.bootra1n_size
    h = hashlib.sha256()
    with iso.open("rb") as fh:
        for chunk in iter(lambda: fh.read(4 * 1024 * 1024), b""):
            h.update(chunk)
    assert h.hexdigest() == s.bootra1n_sha256


def test_defaults_are_complete():
    assert set(DEFAULTS["paths"]) >= {"apple_ramdisk_dir", "patched_plist_dir", "apple_tools_dir"}
    assert "hacktivator_win" not in DEFAULTS["paths"]
    assert "ramdisk_dir" not in DEFAULTS["paths"]
    assert "bobik_win" not in DEFAULTS["paths"]
    assert "ultimate_sams_dir" not in DEFAULTS["paths"]
    assert "qc_fire_dir" not in DEFAULTS["paths"]
    assert "samsung_adb" not in DEFAULTS["paths"]
    assert DEFAULTS["bootra1n"]["mode"] == "raw"
    assert "auto_refresh_on_open" in DEFAULTS["advanced"]
    assert "edl_loader" in DEFAULTS["advanced"]


def test_user_overlay_save_load_and_reset(tmp_path):
    cfg = tmp_path / "settings.json"
    s = load_settings(user_path=cfg)
    assert not cfg.exists()
    s.paths["apple_ramdisk_dir"] = r"X:\custom\ramdisk"
    s.bootra1n["iso"] = r"X:\custom\bootra1n.iso"
    s.set_adv("apple_ssh_port", 2223)
    s.set_adv("dry_run_default", True)
    saved = s.save_user_settings()
    assert saved == cfg and cfg.is_file()

    s2 = load_settings(user_path=cfg)
    assert s2.apple_ramdisk_dir == r"X:\custom\ramdisk"
    assert s2.bootra1n_iso == r"X:\custom\bootra1n.iso"
    assert s2.adv_int("apple_ssh_port") == 2223
    assert s2.adv_bool("dry_run_default") is True
    # Pinned bootra1n hash/size remain from the manifest unless overridden.
    assert s2.bootra1n_sha256 == DEFAULTS["bootra1n"]["sha256"]

    s2.reset_user_settings()
    assert not cfg.exists()
    assert s2.apple_ramdisk_dir == DEFAULTS["paths"]["apple_ramdisk_dir"]
    assert s2.adv_int("apple_ssh_port") == 2222
    s3 = load_settings(user_path=cfg)
    assert s3.adv_bool("dry_run_default") is False


def test_user_overlay_ignores_unknown_and_removed_keys(tmp_path):
    cfg = tmp_path / "settings.json"
    cfg.write_text(
        '{"paths": {"unknown": "x", "ramdisk_dir": "Y:\\\\r", "hacktivator_win": "Z:\\\\h",'
        ' "bobik_win": "Q:\\\\b", "apple_ramdisk_dir": "Y:\\\\new"},'
        ' "advanced": {"bogus": 1, "edl_memory": "ufs"}}',
        encoding="utf-8",
    )
    s = load_settings(user_path=cfg)
    assert s.apple_ramdisk_dir == r"Y:\new"
    assert not hasattr(s, "ramdisk_dir")
    assert not hasattr(s, "hacktivator_win")
    assert not hasattr(s, "bobik_win")
    assert "unknown" not in s.paths and "ramdisk_dir" not in s.paths
    assert "hacktivator_win" not in s.paths and "bobik_win" not in s.paths
    assert "bogus" not in s.advanced
    assert s.adv("edl_memory") == "ufs"
