"""ADB client built on argument-list subprocess calls."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from turboflash.core.process import ProcessResult, first_existing, run_process, which


@dataclass
class AdbDevice:
    serial: str
    state: str
    attributes: dict[str, str] = field(default_factory=dict)

    @property
    def model(self) -> str:
        return self.attributes.get("model", "")

    @property
    def product(self) -> str:
        return self.attributes.get("product", "")

    @property
    def transport_id(self) -> str:
        return self.attributes.get("transport_id", "")


def parse_adb_devices(text: str) -> list[AdbDevice]:
    devices: list[AdbDevice] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("*") or line.startswith("List of devices") or line.startswith("adb server"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        attrs: dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                k, v = token.split(":", 1)
                attrs[k] = v
        devices.append(AdbDevice(serial=serial, state=state, attributes=attrs))
    return devices


class AdbClient:
    def __init__(self, adb_path: str | None = None):
        self.path = first_existing(adb_path) or which("adb") or adb_path or "adb"

    @property
    def available(self) -> bool:
        return bool(first_existing(self.path) or which(self.path))

    def _run(self, *args: str, timeout: float = 20.0) -> ProcessResult:
        return run_process([self.path, *args], timeout=timeout)

    def version(self) -> str:
        if not self.available:
            return ""
        res = self._run("version", timeout=8)
        return res.stdout.splitlines()[0].strip() if res.stdout.strip() else ""

    def devices(self, timeout: float = 15.0) -> list[AdbDevice]:
        if not self.available:
            return []
        res = self._run("devices", "-l", timeout=timeout)
        if res.error or res.timed_out:
            return []
        return parse_adb_devices(res.stdout)

    def getprop(self, serial: str, key: str, timeout: float = 10.0) -> str:
        res = self._run("-s", serial, "shell", "getprop", key, timeout=timeout)
        if res.error or res.timed_out or res.returncode != 0:
            return ""
        return res.stdout.strip()

    def getprops(self, serial: str, keys: list[str]) -> dict[str, str]:
        data: dict[str, str] = {}
        for key in keys:
            value = self.getprop(serial, key)
            if value:
                data[key] = value
        return data

    def reboot(self, serial: str, target: str = "") -> ProcessResult:
        args = ["-s", serial, "reboot"]
        if target:
            args.append(target)
        return self._run(*args, timeout=15)


ADB_INFO_KEYS = [
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.product.device",
    "ro.product.name",
    "ro.build.version.release",
    "ro.build.version.incremental",
    "ro.build.version.security_patch",
    "ro.build.fingerprint",
    "ro.bootloader",
    "ro.boot.serialno",
    "ro.csc.country_code",
    "ro.csc.sales_code",
]


def parse_adb_devices_file(path: str | Path) -> list[AdbDevice]:
    return parse_adb_devices(Path(path).read_text(encoding="utf-8", errors="replace"))
