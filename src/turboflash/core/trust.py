"""SHA-256 pinning/verification for external helper binaries."""
from __future__ import annotations

import hashlib
import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

from turboflash.core.paths import resource_path
from turboflash.core.settings import Settings

DEFAULT_TRUST_MANIFEST = resource_path("manifests", "tool_hashes.toml")
_HASH_CACHE: dict[tuple[str, int, int], tuple[str, int]] = {}


@dataclass(frozen=True)
class TrustEntry:
    key: str
    label: str
    root_key: str
    relative: str
    sha256: str
    size: int
    version: str
    mode: str  # "block" or "warn"


@dataclass
class HelperStatus:
    key: str
    label: str
    path: str
    exists: bool
    pinned: bool
    expected_sha256: str
    expected_size: int
    actual_sha256: str
    actual_size: int
    match: bool
    mode: str
    version: str
    issue: str = ""

    @property
    def short_expected(self) -> str:
        return self.expected_sha256[:12]

    @property
    def short_actual(self) -> str:
        return self.actual_sha256[:12]

    @property
    def state(self) -> str:
        if not self.exists:
            return "missing"
        if not self.pinned:
            return "unpinned"
        if self.match:
            return "ok"
        return "mismatch-warn" if self.mode == "warn" else "mismatch-block"


def load_trust_entries(path: str | os.PathLike | None = None) -> dict[str, TrustEntry]:
    manifest = Path(path) if path else DEFAULT_TRUST_MANIFEST
    if not manifest.is_file():
        return {}
    try:
        with manifest.open("rb") as fh:
            data = tomllib.load(fh)
    except Exception:
        return {}
    entries: dict[str, TrustEntry] = {}
    for key, raw in (data.get("helpers") or {}).items():
        if not isinstance(raw, dict):
            continue
        try:
            entries[key] = TrustEntry(
                key=key,
                label=str(raw.get("label") or key),
                root_key=str(raw.get("root_key") or "apple_ramdisk_dir"),
                relative=str(raw.get("relative") or ""),
                sha256=str(raw.get("sha256") or "").lower(),
                size=int(raw.get("size") or 0),
                version=str(raw.get("version") or ""),
                mode=str(raw.get("mode") or "block").lower(),
            )
        except (TypeError, ValueError):
            continue
    return entries


def resolve_helper_path(entry: TrustEntry, settings: Settings) -> Path:
    root = str(settings.paths.get(entry.root_key, "") or "").strip()
    rel = entry.relative.replace("/", os.sep).replace("\\", os.sep)
    if not root:
        return Path(rel) if rel else Path()
    return Path(root) / Path(rel) if rel else Path(root)


def _sha256(path: Path) -> tuple[str, int]:
    try:
        st = path.stat()
        key = (str(path), int(st.st_mtime_ns), int(st.st_size))
        cached = _HASH_CACHE.get(key)
        if cached is not None:
            return cached
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
        res = (h.hexdigest(), int(st.st_size))
        _HASH_CACHE[key] = res
        return res
    except OSError:
        return "", 0


def verify_helper(key: str, settings: Settings, entries: dict[str, TrustEntry] | None = None,
                  manifest_path: str | os.PathLike | None = None) -> HelperStatus | None:
    table = entries if entries is not None else load_trust_entries(manifest_path)
    entry = table.get(key)
    if entry is None:
        return None
    path = resolve_helper_path(entry, settings)
    exists = bool(entry.relative or str(path)) and path.is_file()
    actual_sha, actual_size = _sha256(path) if exists else ("", 0)
    pinned = bool(entry.sha256) and entry.size > 0
    match = bool(exists and pinned and actual_sha == entry.sha256 and actual_size == entry.size)
    if not exists:
        issue = f"not found at {path}"
    elif not pinned:
        issue = "no hash pin recorded"
    elif not match:
        issue = f"SHA-256/size mismatch: expected {entry.sha256[:16]}… ({entry.size} bytes), got {actual_sha[:16]}… ({actual_size} bytes)"
    else:
        issue = ""
    return HelperStatus(
        key=key, label=entry.label, path=str(path), exists=exists, pinned=pinned,
        expected_sha256=entry.sha256, expected_size=entry.size,
        actual_sha256=actual_sha, actual_size=actual_size, match=match,
        mode=entry.mode, version=entry.version, issue=issue,
    )


def verify_all_helpers(settings: Settings, manifest_path: str | os.PathLike | None = None) -> list[HelperStatus]:
    table = load_trust_entries(manifest_path)
    out: list[HelperStatus] = []
    for key in table:
        st = verify_helper(key, settings, entries=table)
        if st is not None:
            out.append(st)
    return out


def allow_unverified(settings: Settings) -> bool:
    return settings.adv_bool("allow_unverified_helpers", False)


def check_helper(key: str, settings: Settings, allow: bool | None = None,
                 manifest_path: str | os.PathLike | None = None) -> tuple[bool, str, HelperStatus | None]:
    """Return (allowed, human_message, status). Enforces block/warn pinning modes."""
    st = verify_helper(key, settings, manifest_path=manifest_path)
    if st is None:
        return False, f"Helper '{key}' is not present in tool_hashes.toml.", None
    if not st.exists:
        return False, f"{st.label} not found: {st.path}", st
    if not st.pinned:
        return True, f"{st.label}: no hash pin recorded (unverified).", st
    if st.match:
        return True, f"{st.label}: SHA-256 verified ({st.short_actual}).", st
    override = allow_unverified(settings) if allow is None else bool(allow)
    if st.mode == "warn" or override:
        reason = "warn-mode helper" if st.mode == "warn" and not override else "allowed by 'Allow unverified helpers' setting"
        return True, (
            f"WARNING: {st.label} hash mismatch ({st.issue}); {reason}. Path: {st.path}"
        ), st
    return False, (
        f"{st.label} failed hash pinning: {st.issue}. Path: {st.path}. "
        "If you intentionally updated this helper, enable 'Allow unverified helpers' in Settings -> Trusted helpers."
    ), st
