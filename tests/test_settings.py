import hashlib
from pathlib import Path

from turboflash.core.settings import DEFAULTS, load_settings


def test_load_settings_from_manifest():
    s = load_settings(user_path="")
    assert s.manifest_path and Path(s.manifest_path).is_file()
    assert s.ultimate_sams_dir == r"C:\UMTOnline\UltimateSams"
    assert s.qc_fire_dir == r"C:\UMTOnline\QcFire"
    assert s.hacktivator_dir == r"G:\Hacktivator"
    assert s.ramdisk_dir == r"C:\UMT\iphone_ramdisk_module"
    assert s.bootra1n_sha256 == "846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef"
    assert s.bootra1n_size == 430964736
    # Helper files only exist on machines with locally installed tools; when present they must resolve.
    if Path(s.ramdisk_dir).is_dir():
        assert s.irecovery_path and Path(s.irecovery_path).is_file()
        assert s.gaster_path and Path(s.gaster_path).is_file()
        assert s.iproxy_path and Path(s.iproxy_path).is_file()
    if Path(s.hacktivator_win).is_dir():
        assert s.hacktivator_ideviceinfo and Path(s.hacktivator_ideviceinfo).is_file()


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
    assert set(DEFAULTS["paths"]) >= {"umt_online", "ultimate_sams_dir", "qc_fire_dir", "hacktivator_win", "ramdisk_dir"}
    assert DEFAULTS["bootra1n"]["mode"] == "raw"
    assert "auto_refresh_on_open" in DEFAULTS["advanced"]
    assert "edl_loader" in DEFAULTS["advanced"]


def test_user_overlay_save_load_and_reset(tmp_path):
    cfg = tmp_path / "settings.json"
    s = load_settings(user_path=cfg)
    assert not cfg.exists()
    s.paths["ramdisk_dir"] = r"X:\custom\ramdisk"
    s.bootra1n["iso"] = r"X:\custom\bootra1n.iso"
    s.set_adv("apple_ssh_port", 2223)
    s.set_adv("dry_run_default", True)
    saved = s.save_user_settings()
    assert saved == cfg and cfg.is_file()

    s2 = load_settings(user_path=cfg)
    assert s2.ramdisk_dir == r"X:\custom\ramdisk"
    assert s2.bootra1n_iso == r"X:\custom\bootra1n.iso"
    assert s2.adv_int("apple_ssh_port") == 2223
    assert s2.adv_bool("dry_run_default") is True
    # Pinned bootra1n hash/size remain from the manifest unless overridden.
    assert s2.bootra1n_sha256 == DEFAULTS["bootra1n"]["sha256"]

    s2.reset_user_settings()
    assert not cfg.exists()
    assert s2.ramdisk_dir == DEFAULTS["paths"]["ramdisk_dir"]
    assert s2.adv_int("apple_ssh_port") == 2222
    s3 = load_settings(user_path=cfg)
    assert s3.adv_bool("dry_run_default") is False


def test_user_overlay_ignores_unknown_keys(tmp_path):
    cfg = tmp_path / "settings.json"
    cfg.write_text('{"paths": {"unknown": "x", "ramdisk_dir": "Y:\\\\r"}, "advanced": {"bogus": 1, "edl_memory": "ufs"}}', encoding="utf-8")
    s = load_settings(user_path=cfg)
    assert s.ramdisk_dir == r"Y:\r"
    assert "unknown" not in s.paths and "bogus" not in s.advanced
    assert s.adv("edl_memory") == "ufs"
