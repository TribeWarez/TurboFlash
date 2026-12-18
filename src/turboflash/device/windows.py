"""Windows discovery helpers: admin check, CIM/PnP devices, COM ports, Apple DFU driver state."""
from __future__ import annotations

import ctypes
import json
import os
import re
import time
from pathlib import Path
from typing import Any

from turboflash.core.process import run_process, which

POWERSHELL = which("powershell.exe") or which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
PNPUTIL = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "pnputil.exe")
COM_RE = re.compile(r"\((COM\d+)\)", re.IGNORECASE)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_powershell(script: str, timeout: float = 20.0, env: dict[str, str] | None = None) -> str:
    """Run a PowerShell script and return stdout (stderr is ignored except for errors)."""
    prefix = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'SilentlyContinue'; "
    args = [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", prefix + script]
    result = run_process(args, timeout=timeout, env=env)
    if result.error or result.timed_out:
        return ""
    return result.stdout.strip()


def _json_list(text: str) -> list[dict[str, Any]]:
    text = (text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    return []


def list_pnp_devices(pnp_pattern: str = r"^USB\\") -> list[dict[str, Any]]:
    """List present PnP entities whose PNPDeviceID matches a PowerShell regex."""
    script = (
        "$pat = $env:TURBOFLASH_PNP_PATTERN; "
        "Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | "
        "Where-Object { $_.PNPDeviceID -match $pat -or $_.Name -match $pat } | "
        "Select-Object Name,PNPDeviceID,Manufacturer,Status,Service | "
        "ConvertTo-Json -Compress -Depth 3"
    )
    out = run_powershell(script, env={"TURBOFLASH_PNP_PATTERN": pnp_pattern})
    return _json_list(out)


def extract_com_port(name: str) -> str:
    m = COM_RE.search(name or "")
    return m.group(1).upper() if m else ""


def list_com_ports() -> list[dict[str, str]]:
    """Return present COM ports with friendly name and PnP ID."""
    script = (
        "Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Name -match '\\(COM\\d+\\)' } | "
        "Select-Object Name,PNPDeviceID,Manufacturer | ConvertTo-Json -Compress -Depth 3"
    )
    out = run_powershell(script)
    ports: list[dict[str, str]] = []
    for row in _json_list(out):
        name = str(row.get("Name") or "")
        com = extract_com_port(name)
        if com:
            ports.append({
                "port": com,
                "name": name,
                "pnp_device_id": str(row.get("PNPDeviceID") or ""),
                "manufacturer": str(row.get("Manufacturer") or ""),
            })
    return sorted(ports, key=lambda p: int(re.sub(r"\D", "", p["port"]) or 0))


def samsung_pnp_entries() -> list[dict[str, str]]:
    entries: list[dict[str, str]] = []
    for row in list_pnp_devices(r"VID_04E8"):
        name = str(row.get("Name") or "")
        entries.append({
            "name": name,
            "pnp_device_id": str(row.get("PNPDeviceID") or ""),
            "manufacturer": str(row.get("Manufacturer") or ""),
            "status": str(row.get("Status") or ""),
            "service": str(row.get("Service") or ""),
            "com_port": extract_com_port(name),
        })
    return entries


def get_dfu_pnp_info() -> dict[str, str] | None:
    """Return present Apple DFU PnP device info (InstanceId, Service, Inf) or None."""
    script = (
        "$dev = Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | "
        "Where-Object { $_.InstanceId -match 'VID_05AC&PID_1227' } | Select-Object -First 1; "
        "if (-not $dev) { return }; "
        "$svc = Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction SilentlyContinue; "
        "$inf = Get-PnpDeviceProperty -InstanceId $dev.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction SilentlyContinue; "
        "[pscustomobject]@{ instance_id=$dev.InstanceId; service=[string]$svc.Data; inf=[string]$inf.Data } | "
        "ConvertTo-Json -Compress"
    )
    out = run_powershell(script, timeout=15)
    rows = _json_list(out)
    if not rows:
        return None
    row = rows[0]
    return {
        "instance_id": str(row.get("instance_id") or ""),
        "service": str(row.get("service") or ""),
        "inf": str(row.get("inf") or ""),
    }


def get_libusbk_published_inf() -> str | None:
    """Find the staged libusbK DFU driver package via pnputil /enum-drivers."""
    if not os.path.isfile(PNPUTIL):
        return None
    result = run_process([PNPUTIL, "/enum-drivers"], timeout=30)
    text = result.output
    blocks = re.split(r"\r?\n\s*\r?\n", text)
    for block in blocks:
        if re.search(r"apple_mobile_device_\(dfu_mode\)\.inf", block, re.IGNORECASE):
            m = re.search(r"(oem\d+\.inf)", block, re.IGNORECASE)
            if m:
                return os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "INF", m.group(1))
    return None


def find_apple_dfu_inf(ramdisk_dir: str, log_dir: str | None = None) -> str | None:
    """Locate the published Apple WinUSB DFU INF (saved state first, then scan INF dir)."""
    windir = os.environ.get("WINDIR", r"C:\Windows")
    state_dirs = []
    if log_dir:
        state_dirs.append(Path(log_dir))
    state_dirs.append(Path(ramdisk_dir) / "Logs")
    for d in state_dirs:
        f = d / "apple_dfu_driver_inf.txt"
        if f.is_file():
            try:
                name = f.read_text(encoding="utf-8", errors="ignore").splitlines()[0].strip()
            except (OSError, IndexError):
                continue
            if re.fullmatch(r"oem\d+\.inf", name, re.IGNORECASE):
                p = Path(windir) / "INF" / name
                if p.is_file():
                    return str(p)
    inf_dir = Path(windir) / "INF"
    try:
        for p in inf_dir.glob("oem*.inf"):
            try:
                if "AppleUsbMux_Install" in p.read_text(encoding="utf-8", errors="ignore"):
                    return str(p)
            except OSError:
                continue
    except OSError:
        pass
    return None


def save_apple_dfu_inf(ramdisk_dir: str, inf_name: str) -> None:
    if not re.fullmatch(r"oem\d+\.inf", inf_name or "", re.IGNORECASE):
        return
    try:
        log_dir = Path(ramdisk_dir) / "Logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        (log_dir / "apple_dfu_driver_inf.txt").write_text(inf_name, encoding="ascii")
    except OSError:
        pass


def get_apple_dfu_driver_status() -> dict[str, Any]:
    """Report whether the libusbK DFU package is staged and whether a DFU device is present."""
    published = get_libusbk_published_inf()
    pnp = get_dfu_pnp_info()
    return {
        "libusbk_staged": bool(published),
        "published_inf": published or "",
        "dfu_present": bool(pnp),
        "dfu_service": (pnp or {}).get("service", ""),
        "dfu_inf": (pnp or {}).get("inf", ""),
        "dfu_instance": (pnp or {}).get("instance_id", ""),
    }


def wait_seconds(seconds: float, cancel=None) -> bool:
    """Sleep in short slices; returns False if cancelled."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cancel and cancel():
            return False
        time.sleep(min(0.2, max(0.0, end - time.monotonic())))
    return not (cancel and cancel())
