"""Apple activation-lock / iCloud payload flow helpers (offline A5 + native A4 flow).

Version routing mirrors the recovered activation-lock workflow:

* iOS 6.0-7.1.2 (A4) uses the native localhost ``sliver.php`` activation exchange.
* iOS 8.0-10.2.1 / 10.3-10.3.4 (A5) builds a local ``downloads.28.sqlitedb`` from
  the bundled MIT hacktiv8 template and pushes a per-ProductType/BuildVersion
  ``patched.plist`` plus the DB over native AFC. Restart counts mirror the
  recovered workflow (2 restarts for 8.0-10.2.1, 1 restart + sidecar cleanup for
  10.3-10.3.4).
* Activation is verified natively through the diagnostics relay MobileGestalt
  ``ShouldHactivate`` value (``true`` / ``<true/>``).
* The optional iCloud fix renders the bundled iCloud-fix SQL template with the
  asset URL ``<service>/checkm8wifi.php?ucid=<UniqueChipID>&udid=<UniqueDeviceID>``
  and target ``/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisv``.

This module contains only pure planning/SQLite/zip helpers so the plugin stays
testable without a device or external helper executables.
"""
from __future__ import annotations

import re
import sqlite3
import zipfile
from dataclasses import dataclass
from pathlib import Path

DOWNLOADS_DB_REMOTE = "/Downloads/downloads.28.sqlitedb"
DOWNLOADS_SHM_REMOTE = "/Downloads/downloads.28.sqlitedb-shm"
DOWNLOADS_WAL_REMOTE = "/Downloads/downloads.28.sqlitedb-wal"
PATCHED_PLIST_REMOTE = "/Downloads/patched.plist"
PATCHED_PLIST_LOCAL_URL = "/private/var/mobile/Media/Downloads/patched.plist"
ICLOUD_FIX_TARGET_PATH = "/private/var/mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisv"

MOBILEGESTALT_TARGET_IOS8_10_2 = "/private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist"
MOBILEGESTALT_TARGET_IOS10_3 = (
    "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/"
    "Library/Caches/com.apple.MobileGestalt.plist"
)

DEFAULT_ACTIVATION_SERVER = "http://127.0.0.1:18080/"
SAFE_PATH_TOKEN = re.compile(r"^[A-Za-z0-9._,-]+$")


@dataclass(frozen=True)
class BypassPlan:
    """Resolved activation-lock flow for one iOS version."""

    version: tuple[int, ...] | None
    mode: str  # "a4_tethered" or "a5_payload"
    restart_count: int = 0
    clean_sidecars_before_put: bool = False
    target_path: str = ""


def parse_ios_version(text: str) -> tuple[int, ...] | None:
    """Parse a ProductVersion string like ``10.3.4`` into an int tuple."""
    m = re.match(r"\s*(\d+(?:\.\d+){0,3})", text or "")
    if not m:
        return None
    return tuple(int(part) for part in m.group(1).split("."))


def _version_key(version: tuple[int, ...]) -> tuple[int, int, int, int]:
    padded = tuple(version[:4]) + (0,) * max(0, 4 - len(version))
    return padded  # type: ignore[return-value]


def _in_range(version: tuple[int, ...] | None, low: tuple[int, int], high: tuple[int, int, int]) -> bool:
    if version is None:
        return False
    key = _version_key(version)
    return _version_key(low) <= key <= _version_key(high)


def mobilegestalt_target_path(version_text: str) -> str:
    """Return the MobileGestalt cache path used by the payload for this iOS version."""
    version = parse_ios_version(version_text)
    if version is not None and _version_key(version) >= _version_key((10, 3)):
        return MOBILEGESTALT_TARGET_IOS10_3
    return MOBILEGESTALT_TARGET_IOS8_10_2


def plan_activation_bypass(version_text: str) -> BypassPlan:
    """Return the recovered version routing with offline payload details."""
    version = parse_ios_version(version_text)
    if _in_range(version, (6, 0), (7, 1, 2)):
        return BypassPlan(version=version, mode="a4_tethered")

    target_path = mobilegestalt_target_path(version_text)
    if _in_range(version, (10, 3), (10, 3, 4)):
        return BypassPlan(
            version=version,
            mode="a5_payload",
            restart_count=1,
            clean_sidecars_before_put=True,
            target_path=target_path,
        )
    if _in_range(version, (8, 0), (10, 2, 1)):
        return BypassPlan(
            version=version,
            mode="a5_payload",
            restart_count=2,
            target_path=target_path,
        )

    # Fall back to the base payload and two restarts when the iOS version is
    # outside the recognised ranges (or could not be parsed); the base payload
    # targets the pre-10.3 MobileGestalt cache path.
    return BypassPlan(
        version=version,
        mode="a5_payload",
        restart_count=2,
        target_path=MOBILEGESTALT_TARGET_IOS8_10_2,
    )


def _ensure_trailing_slash(base: str) -> str:
    text = (base or DEFAULT_ACTIVATION_SERVER).strip()
    return text if text.endswith("/") else text + "/"


def build_sliver_url(service_base: str) -> str:
    """Build an external A4 tethered activation service URL (``<base>sliver.php``)."""
    return _ensure_trailing_slash(service_base) + "sliver.php"


def build_icloud_fix_url(service_base: str, ucid: str, udid: str) -> str:
    """Build the iCloud record URL used by ``payload.sql`` (checkm8wifi.php)."""
    base = _ensure_trailing_slash(service_base)
    return f"{base}checkm8wifi.php?ucid={ucid}&udid={udid}"


def _write_sqlite_db(sql: str, output_path: str | Path) -> Path:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        out.unlink()
    except FileNotFoundError:
        pass
    connection = sqlite3.connect(str(out))
    try:
        connection.executescript(sql)
        connection.commit()
    finally:
        connection.close()
    return out


def render_payload_sql(template_text: str, backend_url: str,
                       target_path: str = ICLOUD_FIX_TARGET_PATH) -> str:
    """Replace the two placeholders in the bundled iCloud-fix SQL template."""
    if "BACKEND_URL" not in template_text or "TARGET_PATH" not in template_text:
        raise ValueError("payload.sql template must contain BACKEND_URL and TARGET_PATH placeholders.")
    return template_text.replace("BACKEND_URL", backend_url).replace("TARGET_PATH", target_path)


def build_icloud_fix_db(template_path: str | Path, output_path: str | Path,
                        backend_url: str, target_path: str = ICLOUD_FIX_TARGET_PATH) -> Path:
    """Create the temp ``downloads.28.sqlitedb`` from the iCloud-fix SQL template."""
    template = Path(template_path).read_text(encoding="utf-8")
    sql = render_payload_sql(template, backend_url, target_path)
    return _write_sqlite_db(sql, output_path)


def build_offline_payload_db(template_path: str | Path, output_path: str | Path,
                             target_path: str) -> Path:
    """Create the offline ``downloads.28.sqlitedb`` from the hacktiv8 template.

    The template references ``/private/var/mobile/Media/Downloads/patched.plist``
    as its asset source and uses ``TARGET_PATH`` for the MobileGestalt cache
    destination. No remote URL is embedded.
    """
    template = Path(template_path).read_text(encoding="utf-8")
    if "TARGET_PATH" not in template:
        raise ValueError("offline payload SQL template must contain a TARGET_PATH placeholder.")
    sql = template.replace("TARGET_PATH", target_path)
    return _write_sqlite_db(sql, output_path)


def patched_plist_key(product_type: str, build_version: str) -> str | None:
    """Return the zip member / relative path key for a device, or None if unsafe."""
    product = (product_type or "").strip()
    build = (build_version or "").strip()
    if not SAFE_PATH_TOKEN.fullmatch(product) or not SAFE_PATH_TOKEN.fullmatch(build):
        return None
    return f"{product}/{build}/patched.plist"


def load_patched_plist(product_type: str, build_version: str, *,
                       plist_dir: str | Path | None = None,
                       archive_path: str | Path | None = None) -> bytes | None:
    """Load a per-ProductType/BuildVersion ``patched.plist`` from a folder or zip."""
    key = patched_plist_key(product_type, build_version)
    if key is None:
        return None
    if plist_dir:
        candidate = Path(plist_dir) / key
        if candidate.is_file():
            try:
                return candidate.read_bytes()
            except OSError:
                return None
    if archive_path:
        archive = Path(archive_path)
        if archive.is_file():
            try:
                with zipfile.ZipFile(archive) as zf:
                    try:
                        return zf.read(key)
                    except KeyError:
                        return None
            except (OSError, zipfile.BadZipFile):
                return None
    return None


def clean_id_value(text: str | None) -> str:
    """Trim and strip CR/LF/spaces from identifier values."""
    return "".join((text or "").split())


def is_gestalt_true(output: str | None) -> bool:
    """Return True for ``true`` (case-insensitive) or ``<true/>``."""
    low = (output or "").lower()
    return "true" in low or "<true/>" in low


def activation_state_is_activated(output: str | None) -> bool:
    """Return True when activation output contains ``Activated`` or ``FactoryActivated``."""
    text = output or ""
    return "FactoryActivated" in text or "Activated" in text
