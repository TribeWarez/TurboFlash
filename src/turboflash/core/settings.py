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
        # Optional user-supplied Apple ramdisk image set (<ProductType>/*.img4).
        # Apple firmware/ramdisk images are not bundled or downloaded by TurboFlash.
        "apple_ramdisk_dir": str(default_user_config_path().parent / "ramdisks"),
        # Optional alternate folder containing <ProductType>/<BuildVersion>/patched.plist
        # files (blank = bundled MIT hacktiv8 corpus under assets/apple_bypass).
        "patched_plist_dir": "",
        # Runtime-downloaded jailbreak/sideload tools (PlumeSign, primepwn, EverPwnage cache).
        "apple_tools_dir": str(default_user_config_path().parent / "apple_tools"),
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
        # Appearance
        "theme": "matrix",
        # Samsung
        "samsung_default_port": "",
        "samsung_at_wait_ms": 1500,
        # Qualcomm EDL
        "edl_loader": "",
        "edl_memory": "auto",
        "edl_backup_dir": "",
        "edl_verify": True,
        "edl_reset_after_erase": False,
        "edl_dll_dir": "",
        # MediaTek BROM/PreLoader/DA scaffold
        "mtk_da_path": "",
        "mtk_da_addr": "",
        "mtk_backup_dir": "",
        "mtk_dll_dir": "",
        # Unisoc download-mode transport scaffold
        "sprd_dll_dir": "",
        # Apple
        "apple_ssh_port": 2222,
        "apple_wait_dfu": 180,
        "apple_boot_timeout": 150,
        # Apple activation-lock / iCloud bypass
        "apple_activation_server": "http://127.0.0.1:18080/",
        "apple_reboot_wait": 90,
        "apple_ic_info_file": "",
        "apple_ic_info_port": 18080,
        # Apple unlock flow (tr4mpass Path A/B)
        "apple_ssh_user": "root",
        "apple_ssh_password": "alpine",
        "apple_signing_key": "",
        "apple_patched_mad": "",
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
    def apple_ramdisk_dir(self) -> str:
        raw = str(self.paths.get("apple_ramdisk_dir", "") or "").strip()
        return raw or str(default_user_config_path().parent / "ramdisks")

    @property
    def patched_plist_dir(self) -> str:
        return str(self.paths.get("patched_plist_dir", DEFAULTS["paths"]["patched_plist_dir"]) or "")

    @property
    def apple_tools_dir(self) -> str:
        raw = str(self.paths.get("apple_tools_dir", "") or "").strip()
        return raw or str(default_user_config_path().parent / "apple_tools")

    @property
    def apple_plumesign_path(self) -> str | None:
        root = Path(self.apple_tools_dir)
        for name in ("plumesign.exe", "plumesign-windows-x86_64.exe"):
            p = root / name
            if p.is_file():
                return str(p)
        return None

    @property
    def apple_primepwn_path(self) -> str | None:
        root = Path(self.apple_tools_dir)
        for rel in (Path("primepwn") / "primepwn.exe", Path("primepwn.exe")):
            p = root / rel
            if p.is_file():
                return str(p)
        return None

    def usb_dll_dirs(self) -> list[str]:
        """Optional directories containing libusb-1.0.dll for native USB transports."""
        dirs: list[str] = []
        candidates = [
            str(self.adv("edl_dll_dir", "") or "").strip(),
            str(self.adv("mtk_dll_dir", "") or "").strip(),
            str(self.adv("sprd_dll_dir", "") or "").strip(),
        ]
        for cand in candidates:
            if cand and Path(cand).is_dir() and cand not in dirs:
                dirs.append(cand)
        return dirs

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
    def ramdisks_root(self) -> Path:
        return Path(self.apple_ramdisk_dir)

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

    merged_paths = {str(k): str(v) for k, v in data.get("paths", {}).items()}
    if not merged_paths.get("apple_tools_dir", "").strip():
        merged_paths["apple_tools_dir"] = DEFAULTS["paths"]["apple_tools_dir"]
    if not merged_paths.get("apple_ramdisk_dir", "").strip():
        merged_paths["apple_ramdisk_dir"] = DEFAULTS["paths"]["apple_ramdisk_dir"]
    settings = Settings(
        paths=merged_paths,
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
