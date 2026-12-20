"""Offline MediaTek SP Flash Tool scatter-file parser scaffold.

Parses the text scatter layout into partition records without touching a device.
This is a software-only scaffold for future package/validation flows; it does not
perform flashing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ScatterError(RuntimeError):
    pass


@dataclass
class ScatterPartition:
    index: str = ""
    name: str = ""
    file_name: str = ""
    partition_size: int | None = None
    linear_start_addr: int | None = None
    physical_start_addr: int | None = None
    region: str = ""
    storage: str = ""
    is_download: bool = False
    partition_type: str = ""
    operation_type: str = ""
    boundary_check: bool = False
    is_reserved: bool = False
    raw: dict[str, str] = field(default_factory=dict)

    @property
    def end_addr(self) -> int | None:
        if self.physical_start_addr is not None and self.partition_size is not None:
            return self.physical_start_addr + self.partition_size
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "name": self.name,
            "file_name": self.file_name,
            "partition_size": self.partition_size,
            "linear_start_addr": self.linear_start_addr,
            "physical_start_addr": self.physical_start_addr,
            "end_addr": self.end_addr,
            "region": self.region,
            "storage": self.storage,
            "is_download": self.is_download,
            "type": self.partition_type,
            "operation_type": self.operation_type,
            "boundary_check": self.boundary_check,
            "is_reserved": self.is_reserved,
        }


def _parse_bool(value: str) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes", "on"}


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _build_partition(raw: dict[str, str]) -> ScatterPartition:
    return ScatterPartition(
        index=raw.get("partition_index", ""),
        name=raw.get("partition_name", ""),
        file_name=raw.get("file_name", ""),
        partition_size=_parse_int(raw.get("partition_size")),
        linear_start_addr=_parse_int(raw.get("linear_start_addr")),
        physical_start_addr=_parse_int(raw.get("physical_start_addr")),
        region=raw.get("region", ""),
        storage=raw.get("storage", ""),
        is_download=_parse_bool(raw.get("is_download", "")),
        partition_type=raw.get("type", ""),
        operation_type=raw.get("operation_type", ""),
        boundary_check=_parse_bool(raw.get("boundary_check", "")),
        is_reserved=_parse_bool(raw.get("is_reserved", "")),
        raw=dict(raw),
    )


def parse_scatter(text: str) -> list[ScatterPartition]:
    """Parse SP Flash Tool scatter text into partition records."""
    partitions: list[ScatterPartition] = []
    current: dict[str, str] = {}
    saw_any_key = False

    def _flush() -> None:
        nonlocal current
        if current:
            part = _build_partition(current)
            if part.name or part.index:
                partitions.append(part)
            current = {}

    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            line = line[1:].strip()
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.strip().lower()
        val = val.strip().strip('"')
        if not key:
            continue
        saw_any_key = True
        if key == "partition_index" and current.get("partition_index"):
            _flush()
        if key in current and key not in {"partition_index"} and key in {
            "physical_start_addr", "partition_size", "partition_name"
        }:
            # Starting a new block without a partition_index header (some tools omit it).
            _flush()
        current[key] = val
    _flush()
    if not saw_any_key or not partitions:
        raise ScatterError("No valid MediaTek scatter partition entries were found.")
    return partitions


def parse_scatter_file(path: str | Path) -> list[ScatterPartition]:
    p = Path(path).expanduser()
    if not p.is_file():
        raise ScatterError(f"Scatter file not found: {path}")
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ScatterError(f"Could not read scatter file {path}: {exc}") from exc
    return parse_scatter(text)
