"""Shared data models and contracts for TurboFlash plugins."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int, str], None]


class RiskLevel(StrEnum):
    SAFE = "safe"
    CAUTION = "caution"
    DESTRUCTIVE = "destructive"


class BackendKind(StrEnum):
    NATIVE = "native"
    EXTERNAL = "external"
    GUIDE = "guide"


class DeviceMode(StrEnum):
    NONE = "none"
    UNKNOWN = "unknown"
    NORMAL = "normal"
    ADB = "adb"
    FASTBOOT = "fastboot"
    RECOVERY = "recovery"
    SIDELOAD = "sideload"
    DOWNLOAD = "download"
    EDL = "edl"
    DFU = "dfu"
    APPLE_RECOVERY = "apple_recovery"


@dataclass
class DeviceSummary:
    """A single detected device/mode entry returned by a plugin."""

    plugin: str
    mode: DeviceMode
    summary: str
    serial: str = ""
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class OperationSpec:
    id: str
    title: str
    description: str
    plugin: str
    risk: RiskLevel = RiskLevel.SAFE
    backend: BackendKind = BackendKind.NATIVE
    requires_confirmation: bool = False
    experimental: bool = False

    @property
    def confirm_token(self) -> str:
        return "CONFIRM" if self.requires_confirmation else ""


@dataclass
class OperationResult:
    ok: bool
    message: str
    data: dict[str, Any] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)

    @classmethod
    def success(cls, message: str, data: dict[str, Any] | None = None,
                evidence: list[str] | None = None) -> OperationResult:
        return cls(True, message, data or {}, evidence or [])

    @classmethod
    def failure(cls, message: str, data: dict[str, Any] | None = None,
                evidence: list[str] | None = None) -> OperationResult:
        return cls(False, message, data or {}, evidence or [])


@dataclass
class OperationContext:
    """Runtime context passed to plugin operations (UI or CLI)."""

    plugin: str
    operation: str
    input: dict[str, str] = field(default_factory=dict)
    dry_run: bool = False
    settings: Any = None
    log_cb: LogCallback | None = None
    progress_cb: ProgressCallback | None = None
    cancel_cb: Callable[[], bool] | None = None
    _log_lines: list[str] = field(default_factory=list, repr=False)

    def log(self, message: str) -> None:
        self._log_lines.append(message)
        if self.log_cb:
            self.log_cb(message)

    def progress(self, percent: int, message: str = "") -> None:
        pct = max(0, min(100, int(percent)))
        if self.progress_cb:
            self.progress_cb(pct, message)

    def cancelled(self) -> bool:
        return bool(self.cancel_cb and self.cancel_cb())

    def confirmed(self) -> bool:
        return self.input.get("confirm", "") == "CONFIRM"

    def get(self, key: str, default: str = "") -> str:
        value = self.input.get(key, default)
        return default if value is None else str(value)

    @property
    def log_lines(self) -> list[str]:
        return list(self._log_lines)
