"""Settings loaded from manifests/sources.toml plus an optional per-user JSON overlay."""
from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from turboflash.core.paths import resource_base

PROJECT_ROOT = resource_base()
DEFAULT_MANIFEST = PROJECT_ROOT / "manifests" / "sources.toml"


def default_user_config_path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or str(Path.home())
    return Path(base) / "TurboFlash" / "settings.json"


DEFAULTS: dict[str, dict[str, Any]] = {
    "paths": {
        "umt_online": r"C:\UMTOnline",
        "ultimate_sams_dir": r"C:\UMTOnline\UltimateSams",
        "qc_fire_dir": r"C:\UMTOnline\QcFire",
        "hacktivator_dir": r"G:\Hacktivator",
        "hacktivator_win": r"G:\Hacktivator\win-x64",
        "ramdisk_dir": r"C:\UMT\iphone_ramdisk_module",
        "samsung_adb": r"C:\UMTOnline\UltimateSams\adb.exe",
        "qualcomm_adb": r"C:\UMTOnline\QcFire\adb.exe",
        "qualcomm_fastboot": r"C:\UMTOnline\QcFire\fastboot.exe",
        "ultimate_mtk_dir": r"C:\UMTOnline\UltimateMTK2",
        "ultimate_hst_dir": r"C:\UMTOnline\UltimateHST",
        "unisoc_module_dir": r"C:\UMT\unisoc_module",
        "unisoc_team_dir": r"C:\UmtTeam\unisoc_module",
    },
    "bootra1n": {
        "iso": r"D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso",
        "sha256": "846f3c9951a7fd27d164ca80b6d633944ce2c8d1ea3269f0f252e439191348ef",
        "size": 430964736,
        "mode": "raw",
        "name": "bootra1n 0.10.1 (Void Linux x86_64 + checkra1n)",
    },
    "advanced": {
        # General / safety
        "auto_refresh_on_open": True,
        "dry_run_default": False,
        "confirm_close_running": True,
        "allow_unverified_helpers": False,
        # Samsung
        "samsung_default_port": "",
        "samsung_at_wait_ms": 1500,
        # Qualcomm EDL
        "edl_loader": "",
        "edl_memory": "auto",
        "edl_backup_dir": "",
        "edl_verify": True,
        "edl_reset_after_erase": False,
        "edl_dll_dir": r"G:\Hacktivator\win-x64",
        # Apple
        "apple_ssh_port": 2222,
        "apple_wait_dfu": 180,
        "apple_boot_timeout": 150,
    },
}


@dataclass
class Settings:
    paths: dict[str, str] = field(default_factory=lambda: dict(DEFAULTS["paths"]))
    bootra1n: dict[str, Any] = field(default_factory=lambda: dict(DEFAULTS["bootra1n"]))
    advanced: dict[str, Any] = field(default_factory=lambda: dict(DEFAULTS["advanced"]))
    manifest_path: str | None = None
    user_config_path: str | None = None

    # ------------------------------------------------------------- general
    def adv(self, key: str, default: Any = None) -> Any:
        if key in self.advanced:
            return self.advanced[key]
        if key in DEFAULTS["advanced"]:
            return DEFAULTS["advanced"][key]
        return default

    def set_adv(self, key: str, value: Any) -> None:
        self.advanced[key] = value

    def adv_int(self, key: str, default: int = 0) -> int:
        try:
            return int(self.adv(key, default))
        except (TypeError, ValueError):
            return default

    def adv_bool(self, key: str, default: bool = False) -> bool:
        value = self.adv(key, default)
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return bool(value)

    # ------------------------------------------------------------- paths
    @property
    def ultimate_sams_dir(self) -> str:
        return self.paths.get("ultimate_sams_dir", DEFAULTS["paths"]["ultimate_sams_dir"])

    @property
    def qc_fire_dir(self) -> str:
        return self.paths.get("qc_fire_dir", DEFAULTS["paths"]["qc_fire_dir"])

    @property
    def hacktivator_dir(self) -> str:
        return self.paths.get("hacktivator_dir", DEFAULTS["paths"]["hacktivator_dir"])

    @property
    def hacktivator_win(self) -> str:
        return self.paths.get("hacktivator_win", DEFAULTS["paths"]["hacktivator_win"])

    @property
    def ramdisk_dir(self) -> str:
        return self.paths.get("ramdisk_dir", DEFAULTS["paths"]["ramdisk_dir"])

    @property
    def samsung_adb(self) -> str:
        return self.paths.get("samsung_adb", DEFAULTS["paths"]["samsung_adb"])

    @property
    def qualcomm_adb(self) -> str:
        return self.paths.get("qualcomm_adb", DEFAULTS["paths"]["qualcomm_adb"])

    @property
    def qualcomm_fastboot(self) -> str:
        return self.paths.get("qualcomm_fastboot", DEFAULTS["paths"]["qualcomm_fastboot"])

    @property
    def ultimate_mtk_dir(self) -> str:
        return self.paths.get("ultimate_mtk_dir", DEFAULTS["paths"]["ultimate_mtk_dir"])

    @property
    def ultimate_hst_dir(self) -> str:
        return self.paths.get("ultimate_hst_dir", DEFAULTS["paths"]["ultimate_hst_dir"])

    @property
    def unisoc_module_dir(self) -> str:
        return self.paths.get("unisoc_module_dir", DEFAULTS["paths"]["unisoc_module_dir"])

    @property
    def unisoc_team_dir(self) -> str:
        return self.paths.get("unisoc_team_dir", DEFAULTS["paths"]["unisoc_team_dir"])

    @property
    def bootra1n_iso(self) -> str:
        return str(self.bootra1n.get("iso", ""))

    @property
    def bootra1n_sha256(self) -> str:
        return str(self.bootra1n.get("sha256", "")).lower()

    @property
    def bootra1n_size(self) -> int:
        try:
            return int(self.bootra1n.get("size", 0))
        except (TypeError, ValueError):
            return 0

    # ------------------------------------------------------------- Apple helpers
    @property
    def irecovery_path(self) -> str | None:
        root = Path(self.ramdisk_dir)
        for rel in (Path("tools") / "irecovery" / "irecovery.exe", Path("Library") / "irecovery.exe"):
            p = root / rel
            if p.is_file():
                return str(p)
        return None

    @property
    def gaster_path(self) -> str | None:
        root = Path(self.ramdisk_dir)
        for rel in (Path("drivers") / "gaster" / "win64" / "gaster.exe",
                    Path("drivers") / "gaster" / "win64" / "gaster2.exe"):
            p = root / rel
            if p.is_file():
                return str(p)
        return None

    @property
    def iproxy_path(self) -> str | None:
        p = Path(self.ramdisk_dir) / "Library" / "iproxy.exe"
        return str(p) if p.is_file() else None

    @property
    def set_dfu_driver_path(self) -> str | None:
        p = Path(self.ramdisk_dir) / "tools" / "SetDfuDriver.exe"
        return str(p) if p.is_file() else None

    @property
    def ramdisks_root(self) -> Path:
        return Path(self.ramdisk_dir) / "ramdisks"

    @property
    def hacktivator_ideviceinfo(self) -> str | None:
        p = Path(self.hacktivator_win) / "ideviceinfo.exe"
        return str(p) if p.is_file() else None

    @property
    def hacktivator_idevice_id(self) -> str | None:
        p = Path(self.hacktivator_win) / "idevice_id.exe"
        return str(p) if p.is_file() else None

    @property
    def hacktivator_imobiledevice_dll(self) -> str | None:
        p = Path(self.hacktivator_win) / "imobiledevice.dll"
        return str(p) if p.is_file() else None

    @property
    def hacktivator_exe(self) -> str | None:
        p = Path(self.hacktivator_dir) / "Hackt1vator.exe"
        return str(p) if p.is_file() else None

    # ------------------------------------------------------------- persistence
    def to_user_dict(self) -> dict[str, Any]:
        return {
            "paths": dict(self.paths),
            "bootra1n": {
                "iso": self.bootra1n.get("iso", ""),
                "sha256": self.bootra1n.get("sha256", ""),
                "size": self.bootra1n.get("size", 0),
                "mode": self.bootra1n.get("mode", "raw"),
                "name": self.bootra1n.get("name", ""),
            },
            "advanced": dict(self.advanced),
        }

    def save_user_settings(self, path: str | os.PathLike | None = None) -> Path:
        target = Path(path) if path else (Path(self.user_config_path) if self.user_config_path else default_user_config_path())
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(self.to_user_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        self.user_config_path = str(target)
        return target

    def reset_user_settings(self, path: str | os.PathLike | None = None) -> None:
        """Delete the user overlay and restore manifest/built-in values in place."""
        target = Path(path) if path else (Path(self.user_config_path) if self.user_config_path else default_user_config_path())
        try:
            target.unlink()
        except FileNotFoundError:
            pass
        fresh = load_settings(user_path="")
        self.paths = fresh.paths
        self.bootra1n = fresh.bootra1n
        self.advanced = fresh.advanced
        self.user_config_path = str(target)


def _merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], value)
        else:
            out[key] = value
    return out


def load_settings(path: str | os.PathLike | None = None,
                  user_path: str | os.PathLike | None = None) -> Settings:
    """Load built-ins ← manifest ← user JSON overlay.

    `user_path=None` uses %LOCALAPPDATA%/TurboFlash/settings.json; pass an explicit
    path for tests, or an empty string to skip the overlay.
    """
    manifest = Path(path) if path else DEFAULT_MANIFEST
    data: dict[str, Any] = {
        "paths": dict(DEFAULTS["paths"]),
        "bootra1n": dict(DEFAULTS["bootra1n"]),
        "advanced": dict(DEFAULTS["advanced"]),
    }
    if manifest.is_file():
        try:
            with manifest.open("rb") as fh:
                loaded = tomllib.load(fh)
            data = _merge(data, loaded)
        except Exception as exc:  # invalid manifest should not crash the UI
            data["manifest_error"] = str(exc)

    explicit_user = user_path is not None
    user_file = Path(user_path) if user_path else (default_user_config_path() if not explicit_user else None)
    used_user_file: str | None = None
    if user_file is not None and user_file.is_file():
        try:
            overlay = json.loads(user_file.read_text(encoding="utf-8"))
            if isinstance(overlay, dict):
                allowed = {
                    "paths": {k: str(v) for k, v in (overlay.get("paths") or {}).items()
                              if k in DEFAULTS["paths"] and v is not None},
                    "bootra1n": {k: v for k, v in (overlay.get("bootra1n") or {}).items()
                                 if k in DEFAULTS["bootra1n"] and v is not None},
                    "advanced": {k: v for k, v in (overlay.get("advanced") or {}).items()
                                 if k in DEFAULTS["advanced"] and v is not None},
                }
                data = _merge(data, allowed)
                used_user_file = str(user_file)
        except Exception as exc:
            data["user_config_error"] = str(exc)

    settings = Settings(
        paths={str(k): str(v) for k, v in data.get("paths", {}).items()},
        bootra1n=dict(data.get("bootra1n", {})),
        advanced=dict(data.get("advanced", {})),
        manifest_path=str(manifest) if manifest.is_file() else None,
        user_config_path=str(user_file) if user_file is not None else None,
    )
    if "manifest_error" in data:
        settings.advanced["_manifest_error"] = data["manifest_error"]
    if "user_config_error" in data:
        settings.advanced["_user_config_error"] = data["user_config_error"]
    settings.advanced["_loaded_user_config"] = used_user_file or ""
    return settings
