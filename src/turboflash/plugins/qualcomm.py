"""Qualcomm plugin: ADB/Fastboot/EDL detection and safe operations (QcFire reference)."""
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
from turboflash.core.settings import Settings
from turboflash.device.adb import ADB_INFO_KEYS, AdbClient
from turboflash.device.fastboot import FastbootClient
from turboflash.device.qcom_edl import (
    EdlSession,
    EdlTransport,
    PyUsbEdlTransport,
    resolve_loader,
    sha256_bytes,
)
from turboflash.device.windows import extract_com_port, list_pnp_devices
from turboflash.plugins.base import Plugin

_EDL_RE = re.compile(r"QDLoader|9008|Emergency\s+Download|Qualcomm\s+HS-USB", re.IGNORECASE)


class QualcommPlugin(Plugin):
    id = "qualcomm"
    name = "Qualcomm"
    description = "ADB, Fastboot, and Qualcomm EDL (Sahara/Firehose) detection, info, and FRP workflows (QcFire code reference)."

    def __init__(self, settings: Settings, edl_transport_factory=None):
        super().__init__(settings)
        # Injectable for tests: callable(settings) -> EdlTransport
        self.edl_transport_factory = edl_transport_factory

    def _adb(self) -> AdbClient:
        return AdbClient(self.settings.qualcomm_adb)

    def _fastboot(self) -> FastbootClient:
        return FastbootClient(self.settings.qualcomm_fastboot)

    def operations(self) -> list[OperationSpec]:
        return [
            OperationSpec("adb_info",
                          "Read info via ADB",
                          "Read Android build/device properties from an ADB-authorized device.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("fastboot_info",
                          "Read info via Fastboot",
                          "Run 'fastboot getvar all' and show the parsed bootloader variables.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("reboot",
                          "Reboot / change mode",
                          "Reboot an ADB or Fastboot device. The experimental 'edl' option tries vendor EDL entry commands.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True),
            OperationSpec("edl_info",
                          "EDL info (Sahara + Firehose)",
                          "Connect to a Qualcomm EDL/9008 device. If the device is in Sahara mode, upload the supplied vendor Firehose loader (ELF/MBN), configure eMMC/UFS via Firehose XML, and query read-only getvar values. Requires a WinUSB/libusb-bound EDL device; does not bypass SLA/Mi Auth.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, experimental=True),
            OperationSpec("edl_frp_erase",
                          "Erase FRP partition (EDL/Firehose)",
                          "Connect via Sahara+Firehose, locate the FRP partition in GPT (default name 'frp') or use an explicit start_sector/num_sectors, back it up to disk, erase it with the recovered QcFire erase XML template, optionally verify by read-back and reset. Destructive: owner-authorized devices only.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("launch_qcfire",
                          "Launch QcFire (fallback)",
                          "Launch the locally installed QcFire GUI for EDL/FRP/flash workflows that TurboFlash does not reimplement.",
                          self.id, RiskLevel.SAFE, BackendKind.EXTERNAL),
            OperationSpec("edl_guide",
                          "EDL / FRP notes",
                          "Show EDL entry guidance and the QcFire workflow/credit boundaries observed in logs.",
                          self.id, RiskLevel.SAFE, BackendKind.GUIDE),
        ]

    def detect(self) -> list[DeviceSummary]:
        results: list[DeviceSummary] = []
        adb = self._adb()
        for dev in adb.devices():
            if dev.state == "device":
                mode = DeviceMode.ADB
                label = dev.model or dev.serial
                summary = f"ADB: {label}"
            elif dev.state == "recovery":
                mode = DeviceMode.RECOVERY
                summary = f"ADB recovery: {dev.serial}"
            elif dev.state == "sideload":
                mode = DeviceMode.SIDELOAD
                summary = f"ADB sideload: {dev.serial}"
            else:
                mode = DeviceMode.UNKNOWN
                summary = f"ADB ({dev.state}): {dev.serial}"
            details = {
                "transport": "adb", "serial": dev.serial, "state": dev.state,
                "attributes": dev.attributes, "adb_path": adb.path,
            }
            results.append(DeviceSummary(self.id, mode, summary, serial=dev.serial, details=details))

        fb = self._fastboot()
        for serial in fb.devices():
            results.append(DeviceSummary(
                self.id, DeviceMode.FASTBOOT, f"Fastboot: {serial}", serial=serial,
                details={"transport": "fastboot", "serial": serial, "fastboot_path": fb.path}))

        pattern = r"VID_05C6|VID_18D1|VID_2A70|QDLoader|Qualcomm HS-USB|Emergency Download"
        for row in list_pnp_devices(pattern):
            name = str(row.get("Name") or "")
            pnp = str(row.get("PNPDeviceID") or "")
            if _EDL_RE.search(name) or re.search(r"PID_9008|PID_900E", pnp, re.IGNORECASE):
                mode = DeviceMode.EDL
                summary = f"Qualcomm EDL: {name}"
            elif "android" in name.lower() or "adb" in name.lower() or "bootloader" in name.lower():
                mode = DeviceMode.UNKNOWN
                summary = f"Android USB: {name}"
            else:
                mode = DeviceMode.UNKNOWN
                summary = f"Qualcomm USB: {name}"
            details = {
                "transport": "usb", "name": name, "pnp_device_id": pnp,
                "com_port": extract_com_port(name), "service": str(row.get("Service") or ""),
                "status": str(row.get("Status") or ""),
            }
            results.append(DeviceSummary(self.id, mode, summary, serial=pnp, details=details))

        if not results:
            results.append(DeviceSummary(self.id, DeviceMode.NONE,
                                         "No ADB, Fastboot, or Qualcomm EDL devices detected."))
        return results

    # ---------------------------------------------------------- EDL/Firehose
    def _make_edl_transport(self) -> EdlTransport:
        if self.edl_transport_factory is not None:
            return self.edl_transport_factory(self.settings)
        dll_dirs: list[str] = []
        for cand in (str(self.settings.adv("edl_dll_dir", "") or "").strip(), self.settings.hacktivator_win):
            if cand and Path(cand).is_dir() and cand not in dll_dirs:
                dll_dirs.append(cand)
        return PyUsbEdlTransport(dll_dirs=dll_dirs)

    def _resolve_loader_input(self, value: str) -> tuple[str | None, str]:
        text = (value or "").strip().strip('"')
        if not text:
            return None, ""
        resolved = resolve_loader(text)
        if resolved:
            return resolved, ""
        p = Path(text)
        if p.exists():
            return None, f"No Firehose loader (prog*firehose*.elf/.mbn) found in: {text}"
        return None, f"Firehose loader path not found: {text}"

    def _open_edl_session(self, ctx: OperationContext, loader_path: str | None) -> EdlSession:
        transport = self._make_edl_transport()
        session = EdlSession(transport, log=ctx.log, progress=ctx.progress, cancel=ctx.cancelled)
        session.open(loader_path)
        return session

    def _default_backup_dir(self) -> Path:
        configured = str(self.settings.adv("edl_backup_dir", "") or "").strip()
        if configured:
            return Path(configured).expanduser()
        if self.settings.manifest_path:
            root = Path(self.settings.manifest_path).resolve().parent.parent
        else:
            root = Path.cwd()
        return root / "backups" / "edl"

    @staticmethod
    def _int_input(ctx: OperationContext, key: str, default: int | None = None) -> int | None:
        raw = ctx.get(key).strip()
        if raw == "":
            return default
        return int(raw, 0)

    def _op_edl_info(self, ctx: OperationContext) -> OperationResult:
        loader_raw = ctx.get("loader")
        loader_path, err = self._resolve_loader_input(loader_raw)
        if err:
            return OperationResult.failure(err)
        memory = ctx.get("memory", "auto").strip().lower() or "auto"
        if memory not in {"auto", "emmc", "ufs"}:
            return OperationResult.failure("Invalid memory type; use auto, emmc, or ufs.")
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would connect to the EDL device and query Firehose info"
                + (f" after uploading {Path(loader_path).name}" if loader_path else " (Firehose mode only; no loader given)"),
                {"loader": loader_path, "memory": memory, "note": "No device communication in dry-run."})
        session: EdlSession | None = None
        try:
            ctx.progress(5, "Opening EDL transport")
            session = self._open_edl_session(ctx, loader_path)
            ctx.progress(45, "Configuring Firehose")
            conf = session.configure(memory=memory)
            getvars: dict[str, dict] = {}
            for key in ("max-download-size", "max-payload-size", "serial"):
                try:
                    r = session.getvar(key)
                    getvars[key] = {"response": r.response, "attrs": r.attrs, "data": r.data, "logs": r.logs}
                    if r.data:
                        ctx.log(f"getvar {key}: {r.data}")
                except Exception as exc:
                    ctx.log(f"getvar {key} not available: {exc}")
                    getvars[key] = {"error": str(exc)}
            ctx.progress(100, "EDL info collected")
            data = {
                "loader": loader_path,
                "loader_uploaded": session.loader_uploaded,
                "sahara_hello": session.hello.__dict__ if session.hello else None,
                "memory_name": session.memory_name,
                "sector_size": session.sector_size,
                "max_payload": session.max_payload,
                "configure": {"response": conf.response, "attrs": conf.attrs, "logs": conf.logs},
                "getvars": getvars,
            }
            msg = (f"EDL Firehose connected: memory={session.memory_name}, sector_size={session.sector_size}, "
                   f"max_payload={session.max_payload}" + (" (loader uploaded)" if session.loader_uploaded else " (already in Firehose)"))
            return OperationResult.success(msg, data)
        except Exception as exc:
            return OperationResult.failure(f"EDL info failed: {exc}")
        finally:
            if session is not None:
                session.close()

    def _op_edl_frp_erase(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM after reviewing the destructive FRP erase warning.")
        token = ctx.get("erase_token", "").strip().upper()
        if token != "ERASE_FRP":
            return OperationResult.failure("Typed confirmation token required: set erase_token=ERASE_FRP to erase the FRP partition.")
        loader_raw = ctx.get("loader")
        loader_path, err = self._resolve_loader_input(loader_raw)
        if err:
            return OperationResult.failure(err)
        try:
            lun = self._int_input(ctx, "lun", 0)
            assert lun is not None
            if lun < 0 or lun > 5:
                return OperationResult.failure("LUN must be between 0 and 5.")
            manual_start = self._int_input(ctx, "start_sector", None)
            manual_sectors = self._int_input(ctx, "num_sectors", None)
            sector_override = self._int_input(ctx, "sector_size", None)
            if sector_override is not None and sector_override not in (512, 4096):
                return OperationResult.failure("sector_size must be 512 or 4096.")
            memory = ctx.get("memory", "auto").strip().lower() or "auto"
            if memory not in {"auto", "emmc", "ufs"}:
                return OperationResult.failure("Invalid memory type; use auto, emmc, or ufs.")
        except ValueError:
            return OperationResult.failure("Invalid numeric input for lun/start_sector/num_sectors/sector_size.")
        partition = ctx.get("partition", "frp").strip() or "frp"
        reset_after = ctx.get("reset", "0").strip().lower() in {"1", "true", "yes", "on"}
        verify = ctx.get("verify", "1").strip().lower() not in {"0", "false", "no", "off"}
        skip_backup = ctx.get("skip_backup", "0").strip().lower() in {"1", "true", "yes", "on"}

        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: FRP erase plan prepared; no EDL connection or write was performed",
                {"loader": loader_path, "memory": memory, "lun": lun, "partition": partition,
                 "start_sector": manual_start, "num_sectors": manual_sectors,
                 "sector_size_override": sector_override, "verify": verify,
                 "reset": reset_after, "skip_backup": skip_backup,
                 "erase_token_ok": True, "steps": ["Sahara load/attach", "configure", "read GPT if manual range absent",
                                                   "backup partition", "erase via Firehose", "optional read-back verify", "optional reset"]})

        session: EdlSession | None = None
        try:
            ctx.progress(3, "Opening EDL transport")
            session = self._open_edl_session(ctx, loader_path)
            cfg = session.configure(memory=memory, sector_size=sector_override)
            ctx.log(f"Firehose configured: {cfg.describe()}")
            ss = session.sector_size

            if manual_start is not None and manual_sectors is not None:
                start, sectors = manual_start, manual_sectors
                part_name = f"manual_{partition}"
                part_info = {"source": "manual", "lun": lun, "name": part_name,
                             "start_sector": start, "num_sectors": sectors, "sector_size": ss}
                if start < 0 or sectors <= 0:
                    return OperationResult.failure("Manual start_sector must be >= 0 and num_sectors must be > 0.")
            else:
                ctx.progress(15, "Reading GPT")
                gpt = session.read_gpt(lun)
                ctx.log(f"GPT LUN{lun}: {len(gpt)} partitions")
                target = next((p for p in gpt if p.name.lower() == partition.lower()), None)
                if target is None:
                    frp_like = [f"{p.name} (LUN{lun}, start={p.start_sector}, sectors={p.num_sectors})"
                                for p in gpt if any(k in p.name.lower() for k in ("frp", "persist", "misc"))]
                    return OperationResult.failure(
                        f"Partition '{partition}' was not found in GPT LUN{lun}. "
                        "Supply --partition with an existing name, or explicit --start-sector/--num-sectors "
                        "(matching QcFire's custom FRP Address/LUN option).",
                        {"lun": lun, "available_frp_like": frp_like,
                         "partitions": [p.name for p in gpt]})
                start, sectors = target.start_sector, target.num_sectors
                part_name = target.name
                part_info = {"source": "gpt", "lun": lun, "name": target.name,
                             "start_sector": start, "num_sectors": sectors, "sector_size": ss,
                             "end_sector": target.end_sector, "type_guid": target.type_guid}
            size_bytes = sectors * ss
            ctx.log(f"FRP target: LUN{lun} '{part_name}' start_sector={start} sectors={sectors} ({size_bytes} bytes, sector_size={ss})")

            backup_info: dict = {"skipped": bool(skip_backup)}
            if not skip_backup:
                ctx.progress(20, "Backing up partition")
                backup = session.read_sectors(
                    lun, start, sectors,
                    progress=lambda done, total: ctx.progress(20 + int(done * 30 / max(total, 1)),
                                                              f"Backup {done}/{total} bytes"))
                if len(backup) != size_bytes:
                    return OperationResult.failure(f"Backup read returned {len(backup)} bytes, expected {size_bytes}; aborting before erase.")
                backup_dir = Path(ctx.get("backup_dir").strip()) if ctx.get("backup_dir").strip() else self._default_backup_dir()
                backup_dir.mkdir(parents=True, exist_ok=True)
                safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", part_name)
                backup_path = backup_dir / f"frp_backup_{time.strftime('%Y%m%d_%H%M%S')}_LUN{lun}_{safe_name}.bin"
                backup_path.write_bytes(backup)
                digest = sha256_bytes(backup)
                backup_info = {"skipped": False, "path": str(backup_path), "bytes": len(backup),
                               "sha256": digest, "zero_bytes": backup.count(0), "ff_bytes": backup.count(0xFF)}
                ctx.log(f"Backup saved: {backup_path} ({len(backup)} bytes, sha256={digest})")

            ctx.progress(55, f"Erasing LUN{lun} sectors {start}..{start + sectors - 1}")
            erase_resp = session.erase_sectors(lun, start, sectors)
            ctx.log(f"Erase response: {erase_resp.describe()}")
            if not erase_resp.ok:
                return OperationResult.failure("Firehose erase returned NAK: " + erase_resp.describe(),
                                               {"partition": part_info, "backup": backup_info,
                                                "erase": erase_resp.__dict__})

            readback_info: dict = {"performed": False}
            verified_blank = None
            if verify:
                ctx.progress(70, "Reading back erased sectors")
                readback = session.read_sectors(
                    lun, start, sectors,
                    progress=lambda done, total: ctx.progress(70 + int(done * 25 / max(total, 1)),
                                                              f"Read-back {done}/{total} bytes"))
                all_zero = readback.count(0) == len(readback) and len(readback) > 0
                all_ff = readback.count(0xFF) == len(readback) and len(readback) > 0
                verified_blank = bool(all_zero or all_ff)
                readback_info = {"performed": True, "bytes": len(readback), "sha256": sha256_bytes(readback),
                                 "all_zero": all_zero, "all_ff": all_ff, "blank_ok": verified_blank}
                ctx.log(f"Read-back: all_zero={all_zero}, all_ff={all_ff}, sha256={readback_info['sha256']}")

            reset_info: dict = {"requested": reset_after}
            if reset_after:
                ctx.progress(97, "Sending power reset")
                pr = session.power("reset")
                reset_info["response"] = pr.describe()
                ctx.log(f"Power reset: {pr.describe()}")

            ctx.progress(100, "FRP erase complete")
            msg = f"Firehose erase ACK for LUN{lun} '{part_name}' ({sectors} sectors, {size_bytes} bytes)."
            if backup_info.get("skipped"):
                msg += " Backup was skipped."
            elif backup_info.get("path"):
                msg += f" Backup: {backup_info['path']}."
            if verify:
                msg += " Read-back blank: " + ("yes" if verified_blank else "NO — inspect partition before rebooting") + "."
            data = {
                "loader": loader_path, "loader_uploaded": session.loader_uploaded,
                "memory_name": session.memory_name, "sector_size": ss,
                "partition": part_info, "backup": backup_info,
                "erase": {"response": erase_resp.response, "attrs": erase_resp.attrs, "logs": erase_resp.logs},
                "readback": readback_info, "reset": reset_info,
            }
            return OperationResult.success(msg, data)
        except Exception as exc:
            return OperationResult.failure(f"EDL FRP erase failed: {exc}")
        finally:
            if session is not None:
                session.close()

    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        adb = self._adb()
        fb = self._fastboot()
        if op_id == "edl_info":
            return self._op_edl_info(ctx)
        if op_id == "edl_frp_erase":
            return self._op_edl_frp_erase(ctx)
        if op_id == "adb_info":
            devices = [d for d in adb.devices() if d.state == "device"] or adb.devices()
            if not devices:
                return OperationResult.failure("No ADB devices found." + ("" if adb.available else f" adb not available: {adb.path}"))
            serial = ctx.get("serial") or devices[0].serial
            dev = next((d for d in devices if d.serial == serial), None)
            if dev is None:
                return OperationResult.failure(f"ADB device not found: {serial}")
            if dev.state != "device":
                return OperationResult.failure(f"ADB device {serial} is in state '{dev.state}', not 'device'.")
            props = adb.getprops(serial, ADB_INFO_KEYS)
            data_out: dict[str, object] = {"serial": serial, "state": dev.state, "attributes": dev.attributes, "properties": props}
            model = props.get("ro.product.model") or dev.model or serial
            return OperationResult.success(f"ADB info for {model}: " + ", ".join(f"{k}={v}" for k, v in props.items()), data_out)

        if op_id == "fastboot_info":
            serials = fb.devices()
            if not serials:
                return OperationResult.failure("No Fastboot devices found." + ("" if fb.available else f" fastboot not available: {fb.path}"))
            serial = ctx.get("serial") or serials[0]
            if serial not in serials:
                return OperationResult.failure(f"Fastboot device not found: {serial}")
            variables, raw, res = fb.getvar_all(serial)
            data: dict[str, object] = {"serial": serial, "variables": variables, "raw": raw, "returncode": res.returncode}
            if not variables:
                return OperationResult.failure(f"Fastboot returned no variables for {serial}: {res.error or raw[:200]}", data)
            keys = ("product", "variant", "serialno", "secure", "unlocked", "current-slot", "hw-revision", "battery-voltage")
            picked = ", ".join(f"{k}={variables[k]}" for k in keys if k in variables)
            return OperationResult.success(f"Fastboot info for {serial}: {picked or f'{len(variables)} variables'}", data)

        if op_id == "reboot":
            if not ctx.confirmed():
                return OperationResult.failure("Confirmation required: pass confirm=CONFIRM to reboot/change device mode.")
            transport = ctx.get("transport", "adb").strip().lower() or "adb"
            mode = ctx.get("mode", "system").strip().lower() or "system"
            if transport not in {"adb", "fastboot"}:
                return OperationResult.failure("Invalid transport; use adb or fastboot.")
            if mode not in {"system", "bootloader", "recovery", "edl"}:
                return OperationResult.failure("Invalid mode; use system, bootloader, recovery, or edl.")
            if transport == "fastboot" and mode == "recovery":
                return OperationResult.failure("Fastboot cannot reboot directly to recovery; use adb transport.")
            serial = ctx.get("serial").strip()
            if not serial:
                if transport == "adb":
                    adb_candidates = adb.devices()
                    serial = next((d.serial for d in adb_candidates if d.state == "device"), "")
                else:
                    fb_candidates = fb.devices()
                    serial = fb_candidates[0] if fb_candidates else ""
            if not serial:
                return OperationResult.failure(f"No {transport} device found for reboot.")
            plan: dict[str, object] = {"transport": transport, "mode": mode, "serial": serial}
            if ctx.dry_run:
                return OperationResult.success(f"Dry run: would reboot {serial} via {transport} to {mode}", plan)
            attempts: list[dict[str, object]] = []
            if transport == "fastboot" and mode == "edl":
                res, attempts = fb.try_edl(serial)
                plan["attempts"] = attempts
                if res.ok:
                    ctx.log(f"EDL accepted by: {attempts[-1]['command']}")
            else:
                if transport == "adb":
                    target = "" if mode == "system" else mode
                    res = adb.reboot(serial, target)
                else:
                    res = fb.reboot(serial, "" if mode == "system" else mode)
            if not res.ok:
                return OperationResult.failure(f"{transport} reboot to {mode} failed: {res.output or res.error}", plan)
            note = ""
            if mode == "edl":
                accepted = attempts[-1]["command"] if attempts else "fastboot oem edl"
                note = f" (experimental; accepted command: {accepted} — from unpacked QcFire strings)"
            return OperationResult.success(f"Reboot command sent to {serial} via {transport}: {mode}{note}.", plan)

        if op_id == "launch_qcfire":
            exe = Path(self.settings.qc_fire_dir) / "QcFire.exe"
            if not exe.is_file():
                return OperationResult.failure(f"QcFire executable not found: {exe}")
            if ctx.dry_run:
                return OperationResult.success(f"Dry run: would launch {exe}", {"exe": str(exe)})
            try:
                proc = subprocess.Popen([str(exe)], cwd=self.settings.qc_fire_dir)
            except OSError as exc:
                return OperationResult.failure(f"Could not launch QcFire: {exc}")
            return OperationResult.success(f"Launched QcFire (PID {proc.pid}).", {"pid": proc.pid, "exe": str(exe)})

        if op_id == "edl_guide":
            guide = (
                "QcFire v14.5 observed workflow (from bundled logs):\n"
                "1. EDL methods prompt: power off, hold Vol UP + Vol DOWN while plugging USB; some phones need an EDL cable/test point.\n"
                "2. Samsung EDL cable: hold the EDL button while inserting USB, then press Vol Down + Power (or Vol Up + Down on 'SAMSUNG NEW') 3+ times.\n"
                "3. ADB methods require USB debugging and an authorized ADB device.\n"
                "4. Sideload methods identify recovery/sideload devices (codename, build, region).\n"
                "5. Fastboot -> EDL switching is logged as 'Switching to EDL Mode...OK/Failed' after 'Connecting to Fastboot device...Done'.\n"
                "6. EDL/FRP/forensic operations are credit-gated in QcFire ('Checking for Available Credits....Connection Error!') and need vendor Firehose loaders (TempBL pack is not bundled).\n"
                "\nTurboFlash status:\n"
                "- Native: ADB/Fastboot/EDL detection, ADB & Fastboot info, safe reboot/mode commands (EDL command experimental).\n"
                "- Not implemented: EDL/Sahara/Firehose flashing, Reset FRP (EDL), Mi Anti Relock, Forensic, and loader handling. QcFire's executable is packed, and its data assets are encrypted.\n"
                "- Hybrid fallback: use 'Launch QcFire (fallback)' with a licensed install for those operations.\n"
                "\nOnly service devices you own or are authorized to repair."
            )
            return OperationResult.success("EDL/FRP workflow notes", {"guide": guide})

        return OperationResult.failure(f"Unknown Qualcomm operation: {op_id}")
