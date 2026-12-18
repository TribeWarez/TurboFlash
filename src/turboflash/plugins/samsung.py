"""Samsung plugin: detection, AT info/console, ADB tools, external fallback."""
from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from turboflash.core.models import (
    BackendKind,
    DeviceMode,
    DeviceSummary,
    OperationContext,
    OperationResult,
    OperationSpec,
    RiskLevel,
)
from turboflash.device.adb import ADB_INFO_KEYS, AdbClient
from turboflash.device.windows import samsung_pnp_entries
from turboflash.plugins.base import Plugin

# Recovered from the dynamically unpacked UltimateSams.exe v1.2 function at VA 0x72a088
# (RVA 0x32a088, CODE section). Each command was confirmed as a direct absolute string
# reference in the unpacked code; see reverse-engineering/reports/dynamic-unpacking.md.
ADB_AT_SEQUENCE: list[str] = [
    "AT+KSTRINGB=0,3",
    "AT+DUMPCTRL=1,0",
    "AT+DEBUGLVC=0,5",
    "AT+SWATD=0",
    "AT+ACTIVATE=0,0,0",
    "AT+SWATD=1",
    "AT+DEBUGLVC=0,5",
]

AT_CANONICAL = {
    "MN": "Model", "MODEL": "Model", "MODELNAME": "Model",
    "VER": "Software", "SW": "Software", "SWVER": "Software", "VERSION": "Software",
    "CSC": "Product", "PRODUCT": "Product", "PRODUCTCODE": "Product",
    "IMEI": "IMEI",
    "SN": "Serial", "SERIAL": "Serial", "SERIALNO": "Serial",
    "UNIQID": "UniqueId", "UNIQ_ID": "UniqueId", "UNIQUEID": "UniqueId",
}


def parse_at_response(raw: str) -> dict[str, str]:
    """Best-effort parser for Samsung modem AT responses; raw text is always returned separately."""
    parsed: dict[str, str] = {}
    text = raw or ""
    # Drop echoed AT commands and final OK/ERROR tokens.
    lines: list[str] = []
    for line in text.replace("\r", "\n").split("\n"):
        s = line.strip()
        if not s:
            continue
        if re.fullmatch(r"AT[+A-Za-z0-9_=?]*", s, re.IGNORECASE):
            continue
        if s.upper() in {"OK", "ERROR", "COMMAND NOT SUPPORTED"}:
            continue
        lines.append(s)

    # Pattern 1: key: value or key=value tokens (also across comma-separated values).
    tokens: list[str] = []
    for line in lines:
        cleaned = re.sub(r"^\+?[A-Za-z0-9_]+:\s*", "", line) if re.match(r"^\+[A-Za-z0-9_]+:\s*", line) else line
        # If the cleaned line still contains multiple KEY:VALUE pairs, split them conservatively.
        if len(re.findall(r"[A-Za-z_][A-Za-z0-9_ ]{1,20}\s*[:=]", cleaned)) > 1:
            tokens.extend(cleaned.split(","))
        else:
            tokens.append(cleaned)
    for token in tokens:
        m = re.match(r"^\s*\(?\d*\)?\s*([A-Za-z_][A-Za-z0-9_ ]{0,24})\s*[:=]\s*(.*?)\s*$", token)
        if not m:
            continue
        key_raw = m.group(1).strip()
        value = m.group(2).strip()
        if not value or value.upper() in {"OK", "ERROR"}:
            continue
        key_norm = re.sub(r"[^A-Z0-9]", "", key_raw.upper())
        name = AT_CANONICAL.get(key_norm) or key_raw
        if name not in parsed:
            parsed[name] = value
    return parsed


def send_at_command(port: str, command: str, wait: float = 1.5) -> tuple[bool, str, str]:
    """Open the COM port, send one AT line, return (ok, raw_response, error)."""
    try:
        import serial  # pyserial
    except Exception as exc:  # pragma: no cover
        return False, "", f"pyserial is not available: {exc}"
    cmd = command.strip()
    if not cmd:
        return False, "", "Empty AT command"
    if not cmd.upper().startswith("AT"):
        cmd = "AT" + cmd
    try:
        with serial.Serial(port=port, baudrate=115200, bytesize=8, parity="N", stopbits=1,
                           timeout=0.2, write_timeout=2.0) as ser:
            ser.reset_input_buffer()
            ser.write((cmd + "\r\n").encode("ascii", errors="replace"))
            ser.flush()
            chunks: list[bytes] = []
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline:
                chunk = ser.read(4096)
                if chunk:
                    chunks.append(chunk)
                    deadline = max(deadline, time.monotonic() + 0.2)
                else:
                    time.sleep(0.03)
            raw = b"".join(chunks).decode("utf-8", errors="replace")
            return True, raw, ""
    except Exception as exc:  # serial.SerialException, OSError, permission errors
        return False, "", str(exc)


class SamsungPlugin(Plugin):
    id = "samsung"
    name = "Samsung"
    description = "Samsung modem/ADB detection and servicing helpers (UltimateSams workflow reference)."

    def _adb(self) -> AdbClient:
        return AdbClient(self.settings.samsung_adb)

    def operations(self) -> list[OperationSpec]:
        return [
            OperationSpec("read_info_at",
                          "Read info via AT (experimental)",
                          "Send AT + AT+DEVCONINFO to the Samsung modem COM port (inferred from UltimateSams logs) and show the raw response. No ADB/FRP state is changed.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE, experimental=True),
            OperationSpec("enable_adb_at",
                          "Enable ADB via recovered AT sequence (experimental)",
                          "Sends the 7-command Samsung modem AT sequence recovered from the unpacked UltimateSams.exe (function 0x72a088): KSTRINGB, DUMPCTRL, DEBUGLVC, SWATD, ACTIVATE, SWATD, DEBUGLVC. No FRP partition is touched; check the phone screen for the ADB authorization prompt afterwards.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("at_command",
                          "Send AT command",
                          "Send a user-entered AT command to the Samsung modem COM port. You are responsible for the command; raw request/response is logged.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("adb_info",
                          "ADB info",
                          "List ADB devices and read Samsung build/CSC properties from an authorized ADB device.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("adb_reboot",
                          "ADB reboot",
                          "Reboot an ADB-authorized Samsung device into system, recovery, or download mode.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True),
            OperationSpec("launch_ultimate",
                          "Launch UltimateSams (fallback)",
                          "Launch the locally installed UltimateSams GUI. Needed for the packed FRP/Exynos/MTK workflows that TurboFlash does not reimplement.",
                          self.id, RiskLevel.SAFE, BackendKind.EXTERNAL),
            OperationSpec("frp_guide",
                          "FRP workflow notes",
                          "Show the observed UltimateSams FRP flow, prerequisites, and what remains unverified in TurboFlash.",
                          self.id, RiskLevel.SAFE, BackendKind.GUIDE),
        ]

    def detect(self) -> list[DeviceSummary]:
        results: list[DeviceSummary] = []
        # ADB devices
        adb = self._adb()
        for dev in adb.devices():
            manufacturer = adb.getprop(dev.serial, "ro.product.manufacturer") if dev.state == "device" else ""
            model = adb.getprop(dev.serial, "ro.product.model") if dev.state == "device" else dev.model
            details = {
                "transport": "adb",
                "serial": dev.serial,
                "state": dev.state,
                "manufacturer": manufacturer,
                "model": model or dev.model,
                "product": dev.product,
                "adb_path": adb.path,
            }
            label = model or dev.model or dev.serial
            results.append(DeviceSummary(
                plugin=self.id, mode=DeviceMode.ADB if dev.state == "device" else DeviceMode.UNKNOWN,
                summary=f"ADB ({dev.state}): {label}" + (f" [{manufacturer}]" if manufacturer else ""),
                serial=dev.serial, details=details))

        # Samsung USB / modem PnP
        for entry in samsung_pnp_entries():
            name = entry["name"]
            com = entry["com_port"]
            low = name.lower()
            if com and ("modem" in low or "6860" in entry["pnp_device_id"].lower()):
                mode = DeviceMode.NORMAL
                summary = f"Samsung modem on {com}: {name}"
            elif "download" in low or "odin" in low:
                mode = DeviceMode.DOWNLOAD
                summary = f"Samsung download/unknown: {name}"
            else:
                mode = DeviceMode.UNKNOWN
                summary = f"Samsung USB: {name}"
            details = dict(entry)
            details["transport"] = "usb"
            results.append(DeviceSummary(self.id, mode, summary, serial=entry["pnp_device_id"], details=details))

        if not results:
            results.append(DeviceSummary(self.id, DeviceMode.NONE,
                                         "No Samsung ADB/Modem devices detected."))
        return results

    def _first_modem_port(self) -> str:
        for entry in samsung_pnp_entries():
            if entry.get("com_port"):
                return entry["com_port"]
        return str(self.settings.adv("samsung_default_port", "") or "").strip()

    def _at_operation(self, ctx: OperationContext, command: str, show_parsed: bool) -> OperationResult:
        port = ctx.get("port") or self._first_modem_port()
        if not port:
            return OperationResult.failure("No Samsung modem COM port found. Pass a port such as COM9.")
        if ctx.dry_run:
            return OperationResult.success(f"Dry run: would send {command!r} to {port}",
                                           {"port": port, "command": command})
        ctx.log(f"Opening {port} and sending {command!r}")
        ctx.progress(20, "Sending AT command")
        wait_s = max(0.3, self.settings.adv_int("samsung_at_wait_ms", 1500) / 1000.0)
        ok, raw, err = send_at_command(port, command, wait=wait_s)
        if not ok:
            return OperationResult.failure(f"AT command failed on {port}: {err}", {"port": port, "command": command})
        ctx.progress(90, "Parsing response")
        parsed = parse_at_response(raw) if show_parsed else {}
        ctx.log(f"Raw response: {raw.strip()!r}")
        data = {"port": port, "command": command, "raw": raw, "parsed": parsed}
        msg = f"Response received on {port} ({len(raw.strip())} chars)."
        if parsed:
            msg += " Parsed fields: " + ", ".join(f"{k}={v}" for k, v in parsed.items())
        return OperationResult.success(msg, data)

    def _enable_adb_at(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM after reviewing the AT sequence warning.")
        port = ctx.get("port") or self._first_modem_port()
        if not port:
            return OperationResult.failure("No Samsung modem COM port found. Pass a port such as COM9.")
        if ctx.dry_run:
            return OperationResult.success(
                f"Dry run: would send {len(ADB_AT_SEQUENCE)} recovered AT commands to {port}",
                {"port": port, "sequence": list(ADB_AT_SEQUENCE)})
        results: list[dict] = []
        total = len(ADB_AT_SEQUENCE)
        wait_s = max(0.3, self.settings.adv_int("samsung_at_wait_ms", 1500) / 1000.0)
        for idx, cmd in enumerate(ADB_AT_SEQUENCE, 1):
            if ctx.cancelled():
                return OperationResult.failure("Cancelled before completing the AT sequence.", {"port": port, "results": results})
            ctx.progress(int((idx - 1) / total * 100), f"Sending {idx}/{total}: {cmd}")
            ok, raw, err = send_at_command(port, cmd, wait=wait_s)
            entry = {"command": cmd, "ok": ok, "raw": raw, "error": err}
            results.append(entry)
            ctx.log(f"[{idx}/{total}] {cmd} -> {(raw or '').strip()!r}" + (f" ERROR: {err}" if err else ""))
            if not ok:
                return OperationResult.failure(
                    f"AT sequence stopped at command {idx}/{total} ({cmd}): {err}",
                    {"port": port, "results": results})
            time.sleep(0.3)
        ctx.progress(100, "AT sequence sent")
        return OperationResult.success(
            f"Recovered AT sequence sent to {port} ({total} commands). Check the phone screen: authorize USB debugging if prompted, then refresh devices and use ADB info/reboot.",
            {"port": port, "sequence": list(ADB_AT_SEQUENCE), "results": results})

    def _launch(self, ctx: OperationContext, exe: str, cwd: str, label: str) -> OperationResult:
        p = Path(exe)
        if not p.is_file():
            return OperationResult.failure(f"{label} executable not found: {p}")
        if ctx.dry_run:
            return OperationResult.success(f"Dry run: would launch {p}", {"exe": str(p), "cwd": cwd})
        try:
            proc = subprocess.Popen([str(p)], cwd=cwd if Path(cwd).is_dir() else None)
        except OSError as exc:
            return OperationResult.failure(f"Could not launch {label}: {exc}")
        ctx.log(f"Launched {label} PID {proc.pid}")
        return OperationResult.success(f"Launched {label} (PID {proc.pid}).", {"pid": proc.pid, "exe": str(p)})

    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        adb = self._adb()
        if op_id == "read_info_at":
            return self._at_operation(ctx, "AT+DEVCONINFO", show_parsed=True)
        if op_id == "enable_adb_at":
            return self._enable_adb_at(ctx)
        if op_id == "at_command":
            if not ctx.confirmed():
                return OperationResult.failure("Confirmation required: pass confirm=CONFIRM after reviewing the AT command warning.")
            cmd = ctx.get("command").strip()
            if not cmd:
                return OperationResult.failure("No AT command provided.")
            return self._at_operation(ctx, cmd, show_parsed=False)
        if op_id == "adb_info":
            devices = adb.devices()
            if not devices:
                return OperationResult.failure("No ADB devices found." + ("" if adb.available else f" adb not available: {adb.path}"))
            serial = ctx.get("serial") or next((d.serial for d in devices if d.state == "device"), devices[0].serial)
            dev = next((d for d in devices if d.serial == serial), None)
            if dev is None:
                return OperationResult.failure(f"ADB device not found: {serial}")
            if dev.state != "device":
                return OperationResult.failure(f"ADB device {serial} is in state '{dev.state}', not 'device'.")
            props = adb.getprops(serial, ADB_INFO_KEYS)
            data = {"serial": serial, "state": dev.state, "attributes": dev.attributes, "properties": props}
            model = props.get("ro.product.model") or dev.model or serial
            return OperationResult.success(f"ADB info for {model}: " + ", ".join(f"{k}={v}" for k, v in props.items()), data)
        if op_id == "adb_reboot":
            if not ctx.confirmed():
                return OperationResult.failure("Confirmation required: pass confirm=CONFIRM to reboot the device.")
            target = ctx.get("target", "system").strip().lower() or "system"
            if target not in {"system", "recovery", "download"}:
                return OperationResult.failure("Invalid target; use system, recovery, or download.")
            devices = adb.devices()
            serial = ctx.get("serial") or next((d.serial for d in devices if d.state == "device"), "")
            if not serial:
                return OperationResult.failure("No ADB-authorized device found for reboot.")
            if ctx.dry_run:
                return OperationResult.success(f"Dry run: would run adb -s {serial} reboot {target if target != 'system' else ''}".strip(),
                                               {"serial": serial, "target": target})
            res = adb.reboot(serial, "" if target == "system" else target)
            if not res.ok:
                return OperationResult.failure(f"ADB reboot failed: {res.output or res.error}")
            return OperationResult.success(f"Reboot command sent to {serial} ({target}).", {"serial": serial, "target": target})
        if op_id == "launch_ultimate":
            return self._launch(ctx, str(Path(self.settings.ultimate_sams_dir) / "UltimateSams.exe"),
                                self.settings.ultimate_sams_dir, "UltimateSams")
        if op_id == "frp_guide":
            guide = (
                "UltimateSams v1.2 observed workflow (from bundled logs):\n"
                "1. The phone exposes a Samsung modem: USB VID 04E8, PID 6860, friendly name 'SAMSUNG Mobile USB Modem #N' on COMx.\n"
                "2. 'FRP Bypass [Enable ADB]' reads phone info over that modem port, prints 'Enabling ADB...OK', then waits for an ADB device.\n"
                "3. Other methods (2024 USA, Android 16 2025, Open YouTube, Custom Link, Exynos/MTK/UART FRP) live in the original UltimateSams executable; most are not yet reproduced natively in TurboFlash.\n"
                "\nTurboFlash status:\n"
                "- Native: USB/COM/ADB detection, experimental AT info read, AT console, ADB info/reboot.\n"
                "- Recovered by dynamic unpacking (memory dump of the running unpacked process): the 7-command AT enable-ADB sequence in function 0x72a088, plus the AT table used by the Android 16 exploit flow (AT+SWATD=0, AT+DEVCONINFO, AT+VERSNAME=3,2,3, AT+FRPUNLCK=3,0,0, AT+ACTIVATE=0,0,0, AT+SWATD=1).\n"
                "- Native 'Enable ADB via recovered AT sequence' sends the 7-command ADB-enabling sequence; it is experimental and still needs hardware verification.\n"
                "- Still not natively implemented: Android 16 classes.dex/app_process exploit, Custom Link, Open YouTube, 2024 USA, Exynos/MTK download-mode FRP. Use 'Launch UltimateSams (fallback)' for those.\n"
                "\nOnly service devices you own or are authorized to repair."
            )
            return OperationResult.success("FRP workflow notes", {"guide": guide})
        return OperationResult.failure(f"Unknown Samsung operation: {op_id}")
