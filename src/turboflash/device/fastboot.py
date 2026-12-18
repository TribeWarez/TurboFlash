"""Fastboot client and output parsers."""
from __future__ import annotations

import re

from turboflash.core.process import ProcessResult, first_existing, run_process, which


def parse_fastboot_devices(text: str) -> list[str]:
    serials: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("<") or line.lower().startswith("list of devices"):
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[1].lower() in {"fastboot", "fastbootd"}:
            serials.append(parts[0])
    return serials


_GETVAR_RE = re.compile(r"^\s*(?:\(bootloader\)\s*)?([A-Za-z0-9_.\-]+)\s*:\s*(.*?)\s*$")
_IGNORE_KEYS = {"finished", "execution time", "all", "fetch", "download", "sending", "writing", "okay"}


def parse_fastboot_getvar(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("Finished") or line.startswith("Execution time"):
            continue
        m = _GETVAR_RE.match(line)
        if not m:
            continue
        key = m.group(1).strip()
        value = m.group(2).strip()
        if key.lower() in _IGNORE_KEYS:
            continue
        # "all:" echoes the argument; skip.
        if value == "" and key.lower() == "all":
            continue
        if key.lower() in {"finished", "total time"}:
            continue
        values[key] = value
    return values


class FastbootClient:
    def __init__(self, fastboot_path: str | None = None):
        self.path = first_existing(fastboot_path) or which("fastboot") or fastboot_path or "fastboot"

    @property
    def available(self) -> bool:
        return bool(first_existing(self.path) or which(self.path))

    def _run(self, *args: str, timeout: float = 20.0) -> ProcessResult:
        return run_process([self.path, *args], timeout=timeout)

    def devices(self, timeout: float = 10.0) -> list[str]:
        if not self.available:
            return []
        res = self._run("devices", timeout=timeout)
        if res.error or res.timed_out:
            return []
        return parse_fastboot_devices(res.stdout)

    def getvar_all(self, serial: str, timeout: float = 20.0) -> tuple[dict[str, str], str, ProcessResult]:
        res = self._run("-s", serial, "getvar", "all", timeout=timeout)
        raw = res.output
        return parse_fastboot_getvar(raw), raw, res

    def reboot(self, serial: str, target: str = "") -> ProcessResult:
        args = ["-s", serial, "reboot"]
        if target:
            args.append(target)
        return self._run(*args, timeout=15)

    def oem_edl(self, serial: str) -> ProcessResult:
        return self._run("-s", serial, "oem", "edl", timeout=15)

    def try_edl(self, serial: str) -> tuple[ProcessResult, list[dict[str, object]]]:
        """Try the Fastboot->EDL commands seen in unpacked QcFire strings, in order.

        Candidates: 'oem edl', 'oem reboot-edl', 'reboot-edl'. Returns the first successful
        result (or the last result) plus an attempt log for diagnostics.
        """
        attempts: list[dict[str, object]] = []
        result: ProcessResult | None = None
        for cmd in (("oem", "edl"), ("oem", "reboot-edl"), ("reboot-edl",)):
            result = self._run("-s", serial, *cmd, timeout=15)
            attempts.append({
                "command": "fastboot " + " ".join(cmd),
                "returncode": result.returncode,
                "timed_out": result.timed_out,
                "output": result.output[:500],
                "ok": result.ok,
            })
            if result.ok:
                return result, attempts
        assert result is not None
        return result, attempts
