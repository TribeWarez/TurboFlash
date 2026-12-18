"""Resource path helpers that work both from source and from a PyInstaller bundle."""
from __future__ import annotations

import sys
from pathlib import Path


def is_frozen() -> bool:
    return bool(getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"))


def resource_base() -> Path:
    """Return directory containing bundled resources (manifests/assets)."""
    if is_frozen():
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass)
    return Path(__file__).resolve().parents[3]


def resource_path(*parts: str) -> Path:
    return resource_base().joinpath(*parts)


def user_data_dir() -> Path:
    base = __import__("os").environ.get("LOCALAPPDATA") or __import__("os").environ.get("APPDATA") or str(Path.home())
    return Path(base) / "TurboFlash"
