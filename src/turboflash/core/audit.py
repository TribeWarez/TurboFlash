"""File and memory audit logger."""
from __future__ import annotations

import os
import re
import threading
import time
from pathlib import Path

AUDIT_LEVELS: tuple[str, ...] = ("INFO", "WARNING", "ERROR", "CRITICAL")
_LEVEL_ALIASES = {
    "WARN": "WARNING",
    "CRIT": "CRITICAL",
    "DEBUG": "INFO",
    "NOTICE": "INFO",
}
_AUDIT_LEVEL_RE = re.compile(r"\[(INFO|WARNING|WARN|ERROR|CRITICAL|CRIT|DEBUG|NOTICE)\]", re.IGNORECASE)


def normalize_audit_level(level: str) -> str:
    """Map audit level spellings/case to INFO, WARNING, ERROR or CRITICAL."""
    key = (level or "").strip().upper() or "INFO"
    key = _LEVEL_ALIASES.get(key, key)
    return key if key in AUDIT_LEVELS else "INFO"


def parse_audit_level(line: str) -> str:
    """Extract the normalized audit level from a formatted log line, or '' if absent."""
    match = _AUDIT_LEVEL_RE.search(line or "")
    if not match:
        return ""
    return normalize_audit_level(match.group(1))


def default_log_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(base) / "TurboFlash" / "logs"


class AuditLogger:
    """Thread-safe logger that mirrors entries to a daily file and memory."""

    def __init__(self, log_dir: Path | str | None = None, max_entries: int = 2000):
        self.log_dir = Path(log_dir) if log_dir else default_log_dir()
        self.max_entries = max_entries
        self._entries: list[str] = []
        self._lock = threading.Lock()
        self._path: Path | None = None
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            # A read-only environment should not crash the app; memory logging still works.
            self.log_dir = None  # type: ignore[assignment]

    def _line(self, level: str, message: str, plugin: str = "", operation: str = "") -> str:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        scope = "/".join(x for x in (plugin, operation) if x)
        prefix = f"[{stamp}] [{level}]"
        return f"{prefix} [{scope}] {message}" if scope else f"{prefix} {message}"

    def write(self, message: str, level: str = "INFO", plugin: str = "", operation: str = "") -> str:
        line = self._line(level, message, plugin, operation)
        with self._lock:
            self._entries.append(line)
            if len(self._entries) > self.max_entries:
                self._entries = self._entries[-self.max_entries:]
            if self.log_dir is not None:
                try:
                    self.log_dir.mkdir(parents=True, exist_ok=True)
                    path = self.log_dir / f"audit-{time.strftime('%Y%m%d')}.log"
                    with path.open("a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
                    self._path = path
                except OSError:
                    pass
        return line

    def tail(self, count: int = 300) -> list[str]:
        with self._lock:
            return self._entries[-count:]

    def clear_memory(self) -> None:
        with self._lock:
            self._entries.clear()

    @property
    def current_file(self) -> Path | None:
        return self._path
