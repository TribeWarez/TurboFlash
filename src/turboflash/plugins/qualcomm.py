"""Qualcomm plugin: ADB/Fastboot/EDL detection and native flashing/service operations."""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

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
from turboflash.device.qcom_package import (
    VERIFY_PARTITIONS,
    FlashOp,
    FlashPlan,
    PackageError,
    build_flash_plan,
    candidate_from_paths,
    discover_packages,
    is_sparse_file,
    make_program_source,
    sparse_image_plan,
    validate_plan_against_gpt,
)
from turboflash.device.windows import extract_com_port, list_pnp_devices
from turboflash.plugins.base import Plugin

_EDL_RE = re.compile(r"QDLoader|9008|Emergency\s+Download|Qualcomm\s+HS-USB", re.IGNORECASE)
_TRUE_VALUES = {"1", "true", "yes", "on"}
_UNLOCKED_TRUE = {"1", "yes", "true", "unlocked"}


class FlashRunError(RuntimeError):
    def __init__(self, message: str, completed: list[dict], failed_op: dict, verifications: list[dict]):
        super().__init__(message)
        self.completed = completed
        self.failed_op = failed_op
        self.verifications = verifications


def _sha256(data: bytes) -> str:
    return sha256_bytes(data)


class QualcommPlugin(Plugin):
    id = "qualcomm"
    name = "Qualcomm"
    description = "ADB, Fastboot, and Qualcomm EDL (Sahara/Firehose) detection, info, flashing, FRP, and Fastboot unlock workflows (QcFire code reference)."

    def __init__(self, settings: Settings, edl_transport_factory=None):
        super().__init__(settings)
        # Injectable for tests: callable(settings) -> EdlTransport
        self.edl_transport_factory = edl_transport_factory

    def _adb(self) -> AdbClient:
        return AdbClient(dll_dirs=self.settings.usb_dll_dirs())

    def _fastboot(self) -> FastbootClient:
        return FastbootClient(dll_dirs=self.settings.usb_dll_dirs())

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
            OperationSpec("edl_plan",
                          "Plan EDL firmware package",
                          "Auto-discover rawprogram*/patch* XML files and the Firehose loader in a firmware package, validate paths/images/sparse images, and show the full flash plan without touching the device. Multiple candidates must be selected explicitly.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE, experimental=True),
            OperationSpec("edl_backup_partition",
                          "Back up EDL partition (read-only)",
                          "Connect via Sahara+Firehose, locate a GPT partition (or manual range), read it, and save a SHA-256 verified backup file. Read-only; requires an authorized EDL device and matching loader.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE, experimental=True),
            OperationSpec("edl_flash_partition",
                          "Flash one partition (EDL/Firehose)",
                          "Connect via Sahara+Firehose, locate a GPT partition, back it up, write a raw or Android sparse image to it with Firehose <program>, optionally verify by read-back and reset. Destructive: owner-authorized devices only.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("edl_flash_package",
                          "Flash firmware package (EDL/Firehose)",
                          "Apply a selected rawprogram/patch XML set (including expanded Android sparse images) through Firehose <program>/<patch>/<erase>. Validates XMLs, images, overlay ranges, sector size and live GPT partition bounds before any write; backs up GPT/plan first. Destructive: owner-authorized devices only.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("edl_frp_erase",
                          "Erase FRP partition (EDL/Firehose)",
                          "Connect via Sahara+Firehose, locate the FRP partition in GPT (scans LUN 0-5 when lun=auto) or use an explicit start_sector/num_sectors, back it up to disk, erase it with the recovered QcFire erase XML template, optionally verify by read-back and reset. Destructive: owner-authorized devices only.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("fastboot_frp_erase",
                          "Erase FRP via Fastboot",
                          "Run 'fastboot erase frp'. Requires an unlocked/permissive bootloader; locked bootloaders usually reject the command. Destructive: owner-authorized devices only.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("fastboot_flash_partition",
                          "Flash partition via Fastboot",
                          "Run 'fastboot flash <partition> <image>' (optional slot) on a Fastboot device. Requires an unlocked bootloader. Destructive: owner-authorized devices only.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("fastboot_unlock",
                          "Unlock bootloader (Fastboot OEM)",
                          "Generic vendor-authorized Fastboot unlock flow: captures unlock state, runs 'flashing unlock' and/or legacy 'oem unlock [code]' with a device-prompt wait, then re-checks 'getvar unlocked'. Never bypasses vendor unlock codes/tokens. Wipes userdata on devices that require it.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("frp_reset",
                          "FRP reset (unified Fastboot/EDL router, experimental)",
                          "Routes FRP erase to Fastboot or EDL/Firehose with explicit CONFIRM + ERASE_FRP. Optional auto_edl=1 only attempts recovered Fastboot->EDL entry candidates (or ADB->EDL when no Fastboot device is present) after a locked/permissive rejection; it never enables automatically without auto_edl=1. EDL requires a local loader if in Sahara; auth-restricted loaders are refused.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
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
                "attributes": dev.attributes, "adb_backend": adb.backend,
            }
            results.append(DeviceSummary(self.id, mode, summary, serial=dev.serial, details=details))

        fb = self._fastboot()
        for serial in fb.devices():
            results.append(DeviceSummary(
                self.id, DeviceMode.FASTBOOT, f"Fastboot: {serial}", serial=serial,
                details={"transport": "fastboot", "serial": serial, "fastboot_backend": fb.backend}))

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

    # ---------------------------------------------------------- helpers
    @staticmethod
    def _flag(ctx: OperationContext, key: str, default: str = "0") -> bool:
        return ctx.get(key, default).strip().lower() in _TRUE_VALUES

    @staticmethod
    def _parse_lun(raw: str, default: str = "auto") -> int | str:
        text = (raw or "").strip().lower()
        if text in ("", "auto"):
            return "auto"
        try:
            lun = int(text, 0)
        except ValueError as exc:
            raise ValueError(f"Invalid LUN {raw!r}; use auto or 0-5.") from exc
        if lun < 0 or lun > 5:
            raise ValueError("LUN must be between 0 and 5.")
        return lun

    @staticmethod
    def _lun_list(value: int | str) -> list[int]:
        return list(range(6)) if value == "auto" else [int(value)]

    # ---------------------------------------------------------- EDL/Firehose
    def _make_edl_transport(self) -> EdlTransport:
        if self.edl_transport_factory is not None:
            return self.edl_transport_factory(self.settings)
        return PyUsbEdlTransport(dll_dirs=self.settings.usb_dll_dirs())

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

    @staticmethod
    def _memory_input(ctx: OperationContext) -> str:
        memory = ctx.get("memory", "auto").strip().lower() or "auto"
        if memory not in {"auto", "emmc", "ufs"}:
            raise ValueError("Invalid memory type; use auto, emmc, or ufs.")
        return memory

    def _save_backup(self, data: bytes, lun: int, part_name: str, backup_dir: Path | None,
                     prefix: str = "backup") -> dict:
        target_dir = backup_dir if backup_dir is not None else self._default_backup_dir()
        target_dir.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", part_name) or "partition"
        path = target_dir / f"{prefix}_{time.strftime('%Y%m%d_%H%M%S')}_LUN{lun}_{safe_name}.bin"
        path.write_bytes(data)
        info = {
            "path": str(path), "bytes": len(data), "sha256": _sha256(data),
            "zero_bytes": data.count(0), "ff_bytes": data.count(0xFF),
        }
        return info

    def _resolve_package(self, ctx: OperationContext) -> tuple:
        """Select a package candidate (rawprogram/patch/loader). Raises PackageError."""
        package_raw = ctx.get("package").strip().strip('"')
        rawprogram = ctx.get("rawprogram").strip().strip('"')
        patch_in = ctx.get("patch").strip().strip('"')
        loader_in = ctx.get("loader").strip().strip('"')
        select_raw = ctx.get("select").strip().lower()
        allow_wipe = self._flag(ctx, "allow_wipe")

        candidate = None
        if rawprogram:
            candidate = candidate_from_paths(rawprogram, patch_in or None, None)
        else:
            if not package_raw:
                raise PackageError("Package folder is required (or provide an explicit rawprogram XML path).")
            candidates = discover_packages(package_raw)
            if select_raw in ("", "auto", "0"):
                if len(candidates) == 1:
                    candidate = candidates[0]
                else:
                    listing = "; ".join(f"{c.index}) {c.display_name()}" for c in candidates)
                    raise PackageError(
                        f"Multiple firmware packages/XML sets found ({len(candidates)}). "
                        f"Select one with select=<number> or rawprogram=<path>: {listing}")
            else:
                try:
                    idx = int(select_raw)
                except ValueError as exc:
                    raise PackageError("select must be a 1-based candidate number.") from exc
                if idx < 1 or idx > len(candidates):
                    raise PackageError(f"select={idx} is out of range (1..{len(candidates)}).")
                candidate = candidates[idx - 1]
        if "wipe_variant" in candidate.risk_flags and not allow_wipe:
            raise PackageError(
                f"Candidate {Path(candidate.rawprogram).name} is marked as a wipe/erase/format variant. "
                "Set allow_wipe=1 only if you explicitly intend to run it.")
        patch_path = patch_in or candidate.patch or ""
        if patch_in and candidate.patch and Path(patch_in).resolve() != Path(candidate.patch).resolve():
            patch_path = patch_in
        if patch_path and not Path(patch_path).is_file():
            raise PackageError(f"patch XML not found: {patch_path}")

        loader_path: str | None = None
        if loader_in:
            loader_path, err = self._resolve_loader_input(loader_in)
            if err:
                raise PackageError(err)
        elif candidate.loader:
            loader_path = candidate.loader
        else:
            default_loader = str(self.settings.adv("edl_loader", "") or "").strip()
            if default_loader:
                resolved, err = self._resolve_loader_input(default_loader)
                if not err:
                    loader_path = resolved
        return candidate, loader_path, patch_path

    @staticmethod
    def _should_verify(op: FlashOp, verify_mode: str) -> bool:
        mode = (verify_mode or "").strip().lower()
        if mode in ("", "0", "false", "no", "off", "none"):
            return False
        if op.kind != "program" or op.byte_count <= 0:
            return False
        label = (op.label or "").strip().lower()
        if op.readbackverify or label in VERIFY_PARTITIONS:
            return True
        return mode in ("all", "every")

    @staticmethod
    def _verify_program_op(session: EdlSession, op: FlashOp, ctx: OperationContext) -> dict:
        """Stream expected source vs device read-back in sector-aligned chunks.

        Supports arbitrarily large partitions without loading the whole image or
        read-back buffer into memory.
        """
        if op.start_sector_int is None:
            raise PackageError(f"Unresolved start_sector for '{op.label}'.")
        total = op.byte_count
        ss = max(1, int(op.sector_size))
        chunk = max(ss, (4 * 1024 * 1024 // ss) * ss)
        exp_hash = hashlib.sha256()
        got_hash = hashlib.sha256()
        matched = True
        mismatch_offset: int | None = None
        done = 0
        got_total = 0
        src = make_program_source(op)
        try:
            while done < total:
                if ctx.cancelled():
                    raise PackageError(f"Cancelled during read-back verification of '{op.label}'.")
                n = min(chunk, total - done)
                buf = bytearray()
                while len(buf) < n:
                    part = src.read(n - len(buf))
                    if not part:
                        raise PackageError(
                            f"Source for '{op.label}' ended early at {done + len(buf)}/{total} bytes.")
                    buf.extend(part)
                expected = bytes(buf[:n])
                sectors = n // ss
                got = session.read_sectors(op.lun, op.start_sector_int + done // ss, sectors)
                got_total += len(got)
                if len(got) != len(expected):
                    matched = False
                    if mismatch_offset is None:
                        mismatch_offset = done + min(len(got), len(expected))
                elif matched and got != expected:
                    matched = False
                    for i in range(len(expected)):
                        if expected[i] != got[i]:
                            mismatch_offset = done + i
                            break
                exp_hash.update(expected)
                got_hash.update(got)
                done += n
                ctx.log(f"Verified '{op.label}' read-back {done}/{total} bytes")
        finally:
            try:
                src.close()
            except Exception:
                pass
        return {
            "label": op.label, "lun": op.lun, "performed": True,
            "bytes": got_total, "expected_sha256": exp_hash.hexdigest(),
            "readback_sha256": got_hash.hexdigest(),
            "ok": bool(matched and exp_hash.digest() == got_hash.digest()),
            "mismatch_offset": mismatch_offset, "chunk_bytes": chunk,
        }

    def _backup_plan(self, plan: FlashPlan, session: EdlSession, ctx: OperationContext) -> dict:
        root = self._default_backup_dir() / f"package_{time.strftime('%Y%m%d_%H%M%S')}"
        root.mkdir(parents=True, exist_ok=True)
        plan_path = root / "plan.json"
        plan_path.write_text(json.dumps(plan.to_dict(), indent=2), encoding="utf-8")
        gpt_info: dict[str, dict] = {}
        sectors = (0x8000 + session.sector_size - 1) // session.sector_size
        for lun in plan.luns():
            try:
                data = session.read_sectors(lun, 0, sectors)
            except Exception as exc:
                ctx.log(f"GPT backup LUN{lun} skipped: {exc}")
                continue
            gpt_path = root / f"gpt_LUN{lun}.bin"
            gpt_path.write_bytes(data)
            gpt_info[str(lun)] = {"path": str(gpt_path), "bytes": len(data), "sha256": _sha256(data)}
        ctx.log(f"Package backup metadata saved to {root}")
        return {"dir": str(root), "plan": str(plan_path), "gpt": gpt_info}

    def _execute_plan(self, session: EdlSession, plan: FlashPlan, ctx: OperationContext,
                      verify_mode: str = "critical") -> tuple[list[dict], list[dict]]:
        completed: list[dict] = []
        verifications: list[dict] = []
        total_ops = max(1, len(plan.ops))
        for idx, op in enumerate(plan.ops):
            if ctx.cancelled():
                raise FlashRunError("Cancelled by user.", completed, op.to_dict(), verifications)
            base_pct = 5 + int(idx * 90 / total_ops)
            span = max(1, int(90 / total_ops))
            try:
                if op.kind == "program":
                    if op.start_sector_int is None:
                        raise PackageError(f"Unresolved start_sector for '{op.label}'.")
                    ctx.log(
                        f"Programming LUN{op.lun} '{op.label}' at sector {op.start_sector_int} "
                        f"({op.num_sectors} sectors, {op.byte_count} bytes, file={op.filename or 'fill'})")
                    src = make_program_source(op)
                    try:
                        def _prog(done: int, total: int, _b: int = base_pct, _s: int = span,
                                  _label: str = op.label) -> None:
                            pct = _b + int(done * _s / max(total, 1))
                            ctx.progress(pct, f"Writing {_label} {done}/{total} bytes")
                        resp = session.program_sectors(
                            op.lun, op.start_sector_int, op.num_sectors, src,
                            filename=op.filename or op.label, progress=_prog,
                            slot=op.slot if op.slot else None)
                    finally:
                        try:
                            src.close()
                        except Exception:
                            pass
                elif op.kind == "patch":
                    if op.start_sector_int is None:
                        raise PackageError("Unresolved start_sector in patch operation.")
                    ctx.log(
                        f"Patching LUN{op.lun} sector {op.start_sector_int} offset {op.byte_offset} "
                        f"size {op.size_in_bytes} value={op.value}")
                    resp = session.patch(
                        op.lun, op.start_sector_int, op.byte_offset, op.size_in_bytes, op.value,
                        what=op.what)
                elif op.kind == "erase":
                    if op.start_sector_int is None:
                        raise PackageError("Unresolved start_sector in erase operation.")
                    ctx.log(f"Erasing LUN{op.lun} '{op.label}' at sector {op.start_sector_int} "
                            f"({op.num_sectors} sectors)")
                    resp = session.erase_sectors(op.lun, op.start_sector_int, op.num_sectors)
                else:
                    raise PackageError(f"Unsupported plan operation kind: {op.kind}")
                record = op.to_dict()
                record["response"] = getattr(resp, "response", "ACK")
                completed.append(record)
                if self._should_verify(op, verify_mode):
                    ctx.log(f"Verifying read-back for '{op.label}' ({op.byte_count} bytes)...")
                    verify = self._verify_program_op(session, op, ctx)
                    verifications.append(verify)
                    if not verify["ok"]:
                        raise PackageError(
                            f"Read-back verification failed for '{op.label}' "
                            f"(expected {verify['expected_sha256']}, got {verify['readback_sha256']}, "
                            f"mismatch_offset={verify.get('mismatch_offset')}).")
                ctx.progress(base_pct + span, f"Completed {op.label} ({op.kind})")
            except FlashRunError:
                raise
            except Exception as exc:
                raise FlashRunError(f"{type(exc).__name__}: {exc}", completed, op.to_dict(), verifications) from exc
        return completed, verifications

    # ---------------------------------------------------------- EDL operations
    def _op_edl_info(self, ctx: OperationContext) -> OperationResult:
        loader_raw = ctx.get("loader")
        loader_path, err = self._resolve_loader_input(loader_raw)
        if err:
            return OperationResult.failure(err)
        try:
            memory = self._memory_input(ctx)
        except ValueError as exc:
            return OperationResult.failure(str(exc))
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

    def _op_edl_plan(self, ctx: OperationContext) -> OperationResult:
        try:
            candidate, loader_path, patch_path = self._resolve_package(ctx)
        except PackageError as exc:
            return OperationResult.failure(str(exc))
        try:
            plan = build_flash_plan(candidate.rawprogram, patch_path or None,
                                    package_root=candidate.package_dir, loader=loader_path)
        except PackageError as exc:
            return OperationResult.failure(f"Flash plan validation failed: {exc}")
        data = plan.to_dict()
        data["candidate"] = candidate.to_dict()
        data["loader"] = loader_path or ""
        msg = (f"Plan ready: {plan.program_count} program, {plan.patch_count} patch, "
               f"{plan.erase_count} erase operations, {plan.total_bytes} bytes"
               + (f" | risks: {', '.join(plan.risk_flags)}" if plan.risk_flags else "")
               + (f" | loader: {Path(loader_path).name}" if loader_path else " | no loader found"))
        return OperationResult.success(msg, data)

    def _op_edl_backup_partition(self, ctx: OperationContext) -> OperationResult:
        loader_path, err = self._resolve_loader_input(ctx.get("loader"))
        if err:
            return OperationResult.failure(err)
        try:
            memory = self._memory_input(ctx)
            lun_sel = self._parse_lun(ctx.get("lun", "auto"))
            manual_start = self._int_input(ctx, "start_sector", None)
            manual_sectors = self._int_input(ctx, "num_sectors", None)
            sector_override = self._int_input(ctx, "sector_size", None)
            if sector_override is not None and sector_override not in (512, 4096):
                return OperationResult.failure("sector_size must be 512 or 4096.")
        except ValueError as exc:
            return OperationResult.failure(str(exc))
        partition = ctx.get("partition", "frp").strip() or "frp"
        backup_dir_raw = ctx.get("backup_dir").strip()
        backup_dir = Path(backup_dir_raw) if backup_dir_raw else None
        if (manual_start is None) != (manual_sectors is None):
            return OperationResult.failure("Manual range requires both start_sector and num_sectors.")
        if manual_start is not None and (manual_start < 0 or (manual_sectors or 0) <= 0):
            return OperationResult.failure("Manual start_sector must be >= 0 and num_sectors must be > 0.")
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would read the partition and save a backup; no EDL connection or write was performed",
                {"loader": loader_path, "memory": memory, "lun": lun_sel, "partition": partition,
                 "manual_start": manual_start, "manual_sectors": manual_sectors,
                 "backup_dir": str(backup_dir) if backup_dir else str(self._default_backup_dir())})
        session: EdlSession | None = None
        try:
            session = self._open_edl_session(ctx, loader_path)
            session.configure(memory=memory, sector_size=sector_override)
            ss = session.sector_size
            part_info: dict[str, Any]
            if manual_start is not None and manual_sectors is not None:
                lun = 0 if lun_sel == "auto" else int(lun_sel)
                start, sectors, part_name = manual_start, manual_sectors, f"manual_{partition}"
                part_info = {"source": "manual", "lun": lun, "name": part_name,
                             "start_sector": start, "num_sectors": sectors, "sector_size": ss}
            else:
                scans = session.scan_partitions(self._lun_list(lun_sel))
                target = None
                for parts in scans.values():
                    target = next((p for p in parts if p.name.lower() == partition.lower()), None)
                    if target is not None:
                        break
                if target is None:
                    names = [f"LUN{lun_idx}:{p.name}" for lun_idx, parts in scans.items() for p in parts][:40]
                    return OperationResult.failure(
                        f"Partition '{partition}' was not found in any readable GPT ({lun_sel}).",
                        {"available": names})
                start, sectors, part_name = target.start_sector, target.num_sectors, target.name
                part_info = {"source": "gpt", "lun": target.lun, "name": target.name,
                             "start_sector": start, "num_sectors": sectors, "sector_size": ss,
                             "end_sector": target.end_sector, "type_guid": target.type_guid}
            size_bytes = sectors * ss
            ctx.log(f"Backup target: LUN{part_info['lun']} '{part_name}' start_sector={start} "
                    f"sectors={sectors} ({size_bytes} bytes, sector_size={ss})")
            data = session.read_sectors(
                part_info["lun"], start, sectors,
                progress=lambda done, total: ctx.progress(10 + int(done * 80 / max(total, 1)),
                                                          f"Reading {done}/{total} bytes"))
            if len(data) != size_bytes:
                return OperationResult.failure(
                    f"Backup read returned {len(data)} bytes, expected {size_bytes}.")
            backup_info = self._save_backup(data, part_info["lun"], part_name, backup_dir, prefix="backup")
            ctx.log(f"Backup saved: {backup_info['path']} ({backup_info['bytes']} bytes, sha256={backup_info['sha256']})")
            ctx.progress(100, "Backup complete")
            return OperationResult.success(
                f"Backed up LUN{part_info['lun']} '{part_name}' ({size_bytes} bytes) to {backup_info['path']}.",
                {"loader": loader_path, "loader_uploaded": session.loader_uploaded,
                 "memory_name": session.memory_name, "sector_size": ss,
                 "partition": part_info, "backup": backup_info})
        except Exception as exc:
            return OperationResult.failure(f"EDL partition backup failed: {exc}")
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
            lun_sel = self._parse_lun(ctx.get("lun", "auto"))
            manual_start = self._int_input(ctx, "start_sector", None)
            manual_sectors = self._int_input(ctx, "num_sectors", None)
            sector_override = self._int_input(ctx, "sector_size", None)
            if sector_override is not None and sector_override not in (512, 4096):
                return OperationResult.failure("sector_size must be 512 or 4096.")
            memory = self._memory_input(ctx)
        except ValueError as exc:
            return OperationResult.failure(str(exc))
        partition = ctx.get("partition", "frp").strip() or "frp"
        if (manual_start is None) != (manual_sectors is None):
            return OperationResult.failure(
                "Both start_sector and num_sectors are required for a manual FRP sector range.")
        reset_after = self._flag(ctx, "reset")
        verify = ctx.get("verify", "1").strip().lower() not in {"0", "false", "no", "off"}
        skip_backup = self._flag(ctx, "skip_backup")

        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: FRP erase plan prepared; no EDL connection or write was performed",
                {"loader": loader_path, "memory": memory, "lun": lun_sel, "partition": partition,
                 "start_sector": manual_start, "num_sectors": manual_sectors,
                 "sector_size_override": sector_override, "verify": verify,
                 "reset": reset_after, "skip_backup": skip_backup,
                 "erase_token_ok": True, "steps": ["Sahara load/attach", "configure",
                                                   "scan GPT (LUN 0-5 if auto) or use manual range",
                                                   "backup partition", "erase via Firehose",
                                                   "optional read-back verify", "optional reset"]})

        session: EdlSession | None = None
        try:
            ctx.progress(3, "Opening EDL transport")
            session = self._open_edl_session(ctx, loader_path)
            cfg = session.configure(memory=memory, sector_size=sector_override)
            ctx.log(f"Firehose configured: {cfg.describe()}")
            ss = session.sector_size
            part_info: dict[str, Any]
            if manual_start is not None and manual_sectors is not None:
                lun = 0 if lun_sel == "auto" else int(lun_sel)
                start, sectors = manual_start, manual_sectors
                part_name = f"manual_{partition}"
                part_info = {"source": "manual", "lun": lun, "name": part_name,
                             "start_sector": start, "num_sectors": sectors, "sector_size": ss}
                if start < 0 or sectors <= 0:
                    return OperationResult.failure("Manual start_sector must be >= 0 and num_sectors must be > 0.")
            else:
                ctx.progress(15, "Scanning GPT")
                try:
                    scans = session.scan_partitions(self._lun_list(lun_sel))
                except Exception as exc:
                    return OperationResult.failure(
                        f"GPT partition scan failed on LUN {lun_sel}: {exc}. Non-GPT/unreadable partition tables "
                        "are not supported for label lookup; provide both explicit start_sector and num_sectors "
                        "only if you have a verified FRP range.",
                        {"lun": lun_sel, "partition": partition, "error": str(exc)})
                target = None
                checked_labels = [partition]
                for parts in scans.values():
                    target = next((p for p in parts if p.name.lower() == partition.lower()), None)
                    if target is not None:
                        break
                if target is None:
                    frp_like = [
                        f"{p.name} (LUN{lun_idx}, start={p.start_sector}, sectors={p.num_sectors})"
                        for lun_idx, parts in scans.items() for p in parts
                        if any(k in p.name.lower() for k in ("frp", "persist", "misc"))
                    ]
                    all_names = [f"LUN{lun_idx}:{p.name}" for lun_idx, parts in scans.items() for p in parts]
                    return OperationResult.failure(
                        f"FRP partition label {checked_labels} was not found in GPT (scanned LUN {lun_sel}). "
                        "Supply --partition with an existing name, or explicit --start-sector/--num-sectors "
                        "(matching QcFire's custom FRP Address/LUN option). persist/misc are never auto-selected.",
                        {"lun": lun_sel, "checked_labels": checked_labels,
                         "available_frp_like": frp_like, "partitions": all_names})
                start, sectors, part_name = target.start_sector, target.num_sectors, target.name
                part_info = {"source": "gpt", "lun": target.lun, "name": target.name,
                             "start_sector": start, "num_sectors": sectors, "sector_size": ss,
                             "end_sector": target.end_sector, "type_guid": target.type_guid}
            lun = part_info["lun"]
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
                backup_dir_raw = ctx.get("backup_dir").strip()
                backup_dir = Path(backup_dir_raw) if backup_dir_raw else None
                path_info = self._save_backup(backup, lun, part_name, backup_dir, prefix="frp_backup")
                backup_info = {"skipped": False, **path_info}
                ctx.log(f"Backup saved: {backup_info['path']} ({len(backup)} bytes, sha256={backup_info['sha256']})")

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
                readback_info = {"performed": True, "bytes": len(readback), "sha256": _sha256(readback),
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

    def _op_edl_flash_partition(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM after reviewing the destructive partition flash warning.")
        partition = ctx.get("partition", "boot").strip() or "boot"
        expected_token = "FLASH_" + re.sub(r"[^A-Z0-9]+", "_", partition.upper()).strip("_")
        token = ctx.get("flash_token", "").strip().upper()
        if token != expected_token:
            return OperationResult.failure(
                f"Typed confirmation token required: set flash_token={expected_token} to flash partition '{partition}'.")
        image_raw = ctx.get("image", "").strip().strip('"')
        if not image_raw:
            return OperationResult.failure("Image file is required (image=<path>).")
        image_path = Path(image_raw).expanduser()
        if not image_path.is_file():
            return OperationResult.failure(f"Image file not found: {image_raw}")
        if image_path.stat().st_size <= 0:
            return OperationResult.failure(f"Image file is empty: {image_raw}")
        loader_path, err = self._resolve_loader_input(ctx.get("loader"))
        if err:
            return OperationResult.failure(err)
        try:
            memory = self._memory_input(ctx)
            lun_sel = self._parse_lun(ctx.get("lun", "auto"))
            sector_override = self._int_input(ctx, "sector_size", None)
            if sector_override is not None and sector_override not in (512, 4096):
                return OperationResult.failure("sector_size must be 512 or 4096.")
        except ValueError as exc:
            return OperationResult.failure(str(exc))
        skip_backup = self._flag(ctx, "skip_backup")
        verify_mode = "all" if ctx.get("verify", "1").strip().lower() not in {"0", "false", "no", "off"} else "none"
        reset_after = self._flag(ctx, "reset")
        sparse = is_sparse_file(image_path)
        if ctx.dry_run:
            ss = sector_override or (4096 if memory == "ufs" else 512)
            notices = ["Sparse Android image: will be expanded into Firehose program operations."] if sparse else []
            return OperationResult.success(
                "Dry run: partition flash plan prepared; no EDL connection or write was performed",
                {"loader": loader_path, "memory": memory, "lun": lun_sel, "partition": partition,
                 "image": str(image_path), "image_bytes": image_path.stat().st_size,
                 "sparse": sparse, "sector_size": ss, "token_ok": True,
                 "verify": verify_mode != "none", "reset": reset_after,
                 "skip_backup": skip_backup, "notes": notices,
                 "steps": ["Sahara load/attach", "configure", "locate partition via GPT",
                           "back up existing partition (unless skipped)", "program image",
                           "optional read-back verify", "optional reset"]})
        session: EdlSession | None = None
        try:
            ctx.progress(3, "Opening EDL transport")
            session = self._open_edl_session(ctx, loader_path)
            session.configure(memory=memory, sector_size=sector_override)
            ss = session.sector_size
            scans = session.scan_partitions(self._lun_list(lun_sel))
            target = None
            for parts in scans.values():
                target = next((p for p in parts if p.name.lower() == partition.lower()), None)
                if target is not None:
                    break
            if target is None:
                names = [f"LUN{lun_idx}:{p.name}" for lun_idx, parts in scans.items() for p in parts]
                return OperationResult.failure(
                    f"Partition '{partition}' was not found in any readable GPT ({lun_sel}).",
                    {"available": names[:80]})
            if target.sector_size != ss:
                return OperationResult.failure(
                    f"Device LUN{target.lun} reports {target.sector_size}-byte sectors but session uses {ss}.")
            part_info = {"lun": target.lun, "name": target.name, "start_sector": target.start_sector,
                         "end_sector": target.end_sector, "num_sectors": target.num_sectors,
                         "sector_size": ss, "type_guid": target.type_guid}
            part_bytes = target.num_sectors * ss
            file_size = image_path.stat().st_size

            if sparse:
                ops, expanded = sparse_image_plan(
                    image_path, target.lun, target.start_sector, ss, target.name,
                    fit_sectors=target.num_sectors)
                spans = [(op.start_sector_int, int(op.num_sectors)) for op in ops if op.start_sector_int is not None]
                for start, count in spans:
                    if start < target.start_sector or start + count > target.end_sector + 1:
                        return OperationResult.failure(
                            f"Sparse image maps sectors [{start}, {start + count}) outside partition '{target.name}'.")
            else:
                if file_size > part_bytes:
                    return OperationResult.failure(
                        f"Image is {file_size} bytes, larger than partition '{target.name}' ({part_bytes} bytes).")
                sectors = (file_size + ss - 1) // ss
                ops = [FlashOp(
                    kind="program", label=target.name, lun=target.lun, sector_size=ss,
                    start_sector=str(target.start_sector), start_sector_int=target.start_sector,
                    num_sectors=sectors, filename=image_path.name, file_path=str(image_path),
                    file_offset=0, zero_pad=True, readbackverify=True)]
            plan = FlashPlan(
                package_dir=str(image_path.parent), rawprogram=str(image_path),
                loader=loader_path or "", ops=ops,
                total_bytes=sum(op.byte_count for op in ops), risk_flags=[])
            ctx.log(f"Flash target: LUN{target.lun} '{target.name}' sectors {target.start_sector}+{target.num_sectors} "
                    f"({part_bytes} bytes, sector_size={ss}); image {file_size} bytes"
                    + (" (sparse)" if sparse else ""))

            backup_info: dict = {"skipped": bool(skip_backup)}
            if not skip_backup:
                ctx.progress(10, "Backing up existing partition")
                old = session.read_sectors(
                    target.lun, target.start_sector, target.num_sectors,
                    progress=lambda done, total: ctx.progress(10 + int(done * 25 / max(total, 1)),
                                                              f"Backup {done}/{total} bytes"))
                if len(old) != part_bytes:
                    return OperationResult.failure(
                        f"Backup read returned {len(old)} bytes, expected {part_bytes}; aborting before flash.")
                backup_dir_raw = ctx.get("backup_dir").strip()
                backup_dir = Path(backup_dir_raw) if backup_dir_raw else None
                info = self._save_backup(old, target.lun, target.name, backup_dir, prefix="partition_backup")
                backup_info = {"skipped": False, **info}
                ctx.log(f"Backup saved: {info['path']} ({len(old)} bytes, sha256={info['sha256']})")

            completed, verifications = self._execute_plan(session, plan, ctx, verify_mode=verify_mode)
            reset_info: dict = {"requested": reset_after}
            if reset_after:
                ctx.progress(97, "Sending power reset")
                pr = session.power("reset")
                reset_info["response"] = pr.describe()
            ctx.progress(100, "Partition flash complete")
            msg = (f"Flashed '{target.name}' on LUN{target.lun} with {image_path.name} "
                   f"({file_size} bytes{' sparse' if sparse else ''}, {len(completed)} operations).")
            if not backup_info.get("skipped"):
                msg += f" Backup: {backup_info.get('path')}."
            if verifications:
                ok_all = all(v.get("ok", v.get("performed") is False) for v in verifications)
                msg += " Read-back verification: " + ("OK." if ok_all else "CHECK FAILED.")
            return OperationResult.success(msg, {
                "loader": loader_path, "loader_uploaded": session.loader_uploaded,
                "memory_name": session.memory_name, "sector_size": ss,
                "partition": part_info, "image": str(image_path), "sparse": sparse,
                "backup": backup_info, "plan": plan.to_dict(),
                "completed": completed, "verifications": verifications, "reset": reset_info,
            })
        except FlashRunError as exc:
            return OperationResult.failure(
                f"EDL partition flash failed during {exc.failed_op.get('label')}: {exc}",
                {"completed": exc.completed, "failed_op": exc.failed_op,
                 "verifications": exc.verifications})
        except Exception as exc:
            return OperationResult.failure(f"EDL partition flash failed: {exc}")
        finally:
            if session is not None:
                session.close()

    def _op_edl_flash_package(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM after reviewing the destructive package flash warning.")
        token = ctx.get("flash_token", "").strip().upper()
        if token != "FLASH_PACKAGE":
            return OperationResult.failure("Typed confirmation token required: set flash_token=FLASH_PACKAGE to flash a firmware package.")
        try:
            candidate, loader_path, patch_path = self._resolve_package(ctx)
        except PackageError as exc:
            return OperationResult.failure(str(exc))
        try:
            offline_plan = build_flash_plan(candidate.rawprogram, patch_path or None,
                                            package_root=candidate.package_dir, loader=loader_path)
            memory = self._memory_input(ctx)
        except (PackageError, ValueError) as exc:
            return OperationResult.failure(f"Flash plan validation failed: {exc}")
        if ctx.dry_run:
            data = offline_plan.to_dict()
            data["candidate"] = candidate.to_dict()
            data["loader"] = loader_path or ""
            data["steps"] = ["Sahara load/attach", "configure", "read device GPT geometry",
                             "validate plan against live GPT", "back up GPT + plan",
                             "execute program/patch/erase operations", "optional verify", "optional reset"]
            return OperationResult.success(
                "Dry run: firmware package plan validated offline; no EDL connection or write was performed",
                data)
        backup_gpt = ctx.get("backup_gpt", "1").strip().lower() not in {"0", "false", "no", "off"}
        verify_mode = "all" if ctx.get("verify", "1").strip().lower() in {"all", "every"} else (
            "critical" if ctx.get("verify", "1").strip().lower() not in {"0", "false", "no", "off", "none"} else "none")
        reset_after = self._flag(ctx, "reset")
        session: EdlSession | None = None
        plan = offline_plan
        try:
            ctx.progress(3, "Opening EDL transport")
            session = self._open_edl_session(ctx, loader_path)
            cfg = session.configure(memory=memory)
            ctx.log(f"Firehose configured: {cfg.describe()}")
            luns = offline_plan.luns()
            geometry = {}
            for lun in luns:
                try:
                    geometry[lun] = session.read_geometry(lun)
                except Exception as exc:
                    raise PackageError(f"Could not read GPT geometry on LUN{lun}: {exc}") from exc
            plan = build_flash_plan(candidate.rawprogram, patch_path or None,
                                    package_root=candidate.package_dir, geometry=geometry,
                                    loader=loader_path)
            bad_sectors = [op for op in plan.ops if op.sector_size != session.sector_size]
            if bad_sectors:
                op0 = bad_sectors[0]
                return OperationResult.failure(
                    f"Sector size mismatch: device reports {session.sector_size} bytes but '{op0.label}' "
                    f"declares {op0.sector_size}.",
                    {"plan": plan.to_dict(), "device_sector_size": session.sector_size})
            gpt_by_lun: dict[int, list] = {}
            for lun in plan.luns():
                try:
                    gpt_by_lun[lun] = session.read_gpt(lun)
                except Exception as exc:
                    raise PackageError(f"Could not read GPT on LUN{lun}: {exc}") from exc
            validate_plan_against_gpt(plan, gpt_by_lun)
            ctx.log(f"Plan validated against device GPT: {plan.op_count} operations, {plan.total_bytes} bytes, "
                    f"LUNs {plan.luns()}")

            backup_info: dict = {}
            if backup_gpt:
                ctx.progress(8, "Backing up GPT and plan")
                backup_info = self._backup_plan(plan, session, ctx)

            completed, verifications = self._execute_plan(session, plan, ctx, verify_mode=verify_mode)
            reset_info: dict = {"requested": reset_after}
            if reset_after:
                ctx.progress(97, "Sending power reset")
                pr = session.power("reset")
                reset_info["response"] = pr.describe()
                ctx.log(f"Power reset: {pr.describe()}")
            ctx.progress(100, "Package flash complete")
            msg = (f"Flashed package {Path(candidate.rawprogram).name}: {len(completed)} operations, "
                   f"{plan.total_bytes} bytes on LUNs {plan.luns()}.")
            if backup_info.get("dir"):
                msg += f" Backup metadata: {backup_info['dir']}."
            if verifications:
                ok_all = all(v.get("ok", v.get("performed") is False) for v in verifications)
                msg += " Read-back verification: " + ("OK." if ok_all else "one or more partitions were skipped/failed.")
            return OperationResult.success(msg, {
                "loader": loader_path, "loader_uploaded": session.loader_uploaded,
                "memory_name": session.memory_name, "sector_size": session.sector_size,
                "plan": plan.to_dict(), "candidate": candidate.to_dict(),
                "backup": backup_info, "completed": completed,
                "verifications": verifications, "reset": reset_info,
            })
        except FlashRunError as exc:
            return OperationResult.failure(
                f"EDL package flash failed during {exc.failed_op.get('label')}: {exc}",
                {"completed": exc.completed, "failed_op": exc.failed_op,
                 "verifications": exc.verifications, "plan": plan.to_dict()})
        except Exception as exc:
            return OperationResult.failure(f"EDL package flash failed: {exc}",
                                           {"plan": plan.to_dict()})
        finally:
            if session is not None:
                session.close()

    # ---------------------------------------------------------- Fastboot operations
    def _select_fastboot_serial(self, ctx: OperationContext, required: bool = True) -> tuple[str, list[str]]:
        fb = self._fastboot()
        serials = fb.devices()
        serial = ctx.get("serial").strip()
        if serial:
            if serial in serials:
                return serial, serials
            return "", serials
        if serials:
            return serials[0], serials
        return "", serials

    def _op_fastboot_frp_erase(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM after reviewing the destructive Fastboot FRP erase warning.")
        token = ctx.get("erase_token", "").strip().upper()
        if token != "ERASE_FRP":
            return OperationResult.failure("Typed confirmation token required: set erase_token=ERASE_FRP to erase the FRP partition.")
        serial = ctx.get("serial").strip()
        plan = {"method": "fastboot", "command": ["fastboot", "<serial>", "erase", "frp"],
                "serial": serial or "<first Fastboot device>"}
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would run 'fastboot erase frp' on the selected Fastboot device; no device access performed.",
                {**plan, "erase_token_ok": True})
        fb = self._fastboot()
        serials = fb.devices()
        if not serials:
            return OperationResult.failure("No Fastboot devices found." + ("" if fb.available else f" fastboot not available: {fb.path}"))
        serial = serial or serials[0]
        if serial not in serials:
            return OperationResult.failure(f"Fastboot device not found: {serial}", {"devices": serials})
        unlocked, _ = fb.getvar(serial, "unlocked")
        secure, _ = fb.getvar(serial, "secure")
        ctx.log(f"Fastboot device {serial}: unlocked={unlocked or '?'} secure={secure or '?'}")
        res = fb.erase(serial, "frp")
        ok, err = fb.run_ok(res)
        data = {"serial": serial, "unlocked": unlocked, "secure": secure,
                "command": ["fastboot", "-s", serial, "erase", "frp"],
                "returncode": res.returncode, "output": res.output[:2000], "ok": ok}
        if not ok:
            hint = ""
            if unlocked.strip().lower() in ("no", "false", "0", "locked"):
                hint = " Bootloader reports unlocked=no; locked bootloaders usually reject erase commands."
            outputs = f"{err} {res.output}".lower()
            locked_reject = (
                unlocked.strip().lower() in ("no", "false", "0", "locked")
                or any(token in outputs for token in ("not allowed", "locked", "permission denied", "not permitted"))
            )
            if self._flag(ctx, "auto_edl") and locked_reject:
                return self._auto_edl_after_fastboot(ctx, serial, data)
            return OperationResult.failure(
                f"Fastboot erase frp failed: {err or res.output.strip()[:400] or 'unknown error'}.{hint}", data)
        ctx.log("fastboot erase frp succeeded")
        return OperationResult.success(f"Fastboot erase frp completed on {serial}.", data)

    def _auto_edl_after_fastboot(self, ctx: OperationContext, serial: str,
                                 fast_data: dict[str, Any]) -> OperationResult:
        attempts: list[dict[str, Any]] = []
        ctx.log("Fastboot FRP erase rejected; auto_edl=1 supplied, trying recovered EDL entry candidates")
        try:
            res, edl_attempts = self._fastboot().try_edl(serial)
            attempts.extend(edl_attempts)
            ctx.log(f"Fastboot->EDL candidate result: {res.output[:200] or res.error}")
        except Exception as exc:
            attempts.append({"command": "fastboot try_edl", "ok": False, "error": str(exc)})
            ctx.log(f"Fastboot->EDL candidate attempt warning: {exc}")
        edl_result = self._op_edl_frp_erase(ctx)
        if edl_result.ok:
            return OperationResult.success(
                f"Fastboot FRP erase failed, but EDL fallback succeeded: {edl_result.message}",
                {**edl_result.data, "auto_edl": True, "auto_edl_source": "fastboot",
                 "auto_edl_attempts": attempts, "fastboot_attempt": fast_data})
        return OperationResult.failure(
            f"Fastboot FRP erase failed and EDL fallback failed: {edl_result.message}",
            {"auto_edl": True, "auto_edl_source": "fastboot", "auto_edl_attempts": attempts,
             "fastboot_attempt": fast_data, "edl_attempt": edl_result.data})

    def _op_adb_to_edl_frp(self, ctx: OperationContext) -> OperationResult:
        serial_in = ctx.get("serial").strip()
        if ctx.dry_run:
            edl_plan = self._op_edl_frp_erase(ctx)
            return OperationResult.success(
                "Dry run: would reboot an authorized ADB device into EDL and run EDL FRP erase; no device access performed.",
                {"transport": "adb", "serial": serial_in or "<first ADB device>",
                 "steps": ["adb reboot edl", "open EDL/Sahara+Firehose", "EDL FRP erase plan"],
                 "edl_plan": edl_plan.data})
        adb = self._adb()
        devices = [d for d in adb.devices()
                   if d.state == "device" and (not serial_in or d.serial == serial_in)]
        if not devices:
            return OperationResult.failure(
                "No authorized ADB device found for ADB->EDL FRP entry.",
                {"serial": serial_in or "<first ADB device>"})
        serial = devices[0].serial
        try:
            res = adb.reboot(serial, "edl")
        except Exception as exc:
            return OperationResult.failure(f"ADB reboot edl failed: {exc}", {"serial": serial})
        attempts = [{"command": f"adb -s {serial} reboot edl", "ok": res.ok,
                     "returncode": res.returncode, "output": res.output[:500]}]
        if not res.ok:
            return OperationResult.failure(
                f"ADB reboot edl failed: {res.output or res.error}",
                {"serial": serial, "attempts": attempts})
        edl_result = self._op_edl_frp_erase(ctx)
        if edl_result.ok:
            return OperationResult.success(
                f"ADB->EDL FRP erase succeeded via EDL: {edl_result.message}",
                {**edl_result.data, "auto_edl": True, "auto_edl_source": "adb",
                 "auto_edl_attempts": attempts})
        return OperationResult.failure(
            f"ADB->EDL FRP erase failed: {edl_result.message}",
            {"auto_edl": True, "auto_edl_source": "adb", "attempts": attempts,
             "edl_attempt": edl_result.data})

    def _op_frp_reset(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: pass confirm=CONFIRM after reviewing the destructive FRP reset warning.")
        token = ctx.get("erase_token", "").strip().upper()
        if token != "ERASE_FRP":
            return OperationResult.failure(
                "Typed confirmation token required: set erase_token=ERASE_FRP to reset FRP.")
        transport = (ctx.get("transport", "auto").strip().lower() or "auto")
        if transport not in {"auto", "fastboot", "edl", "adb"}:
            return OperationResult.failure("transport must be auto, fastboot, edl, or adb.")
        auto_edl = self._flag(ctx, "auto_edl")
        if ctx.dry_run:
            if transport == "edl":
                return self._op_edl_frp_erase(ctx)
            if transport == "adb":
                return self._op_adb_to_edl_frp(ctx)
            fast_plan = self._op_fastboot_frp_erase(ctx)
            if transport == "fastboot":
                return fast_plan
            data: dict[str, Any] = {
                "transport": "auto", "auto_edl": auto_edl,
                "fastboot_plan": fast_plan.data,
                "steps": ["try Fastboot erase frp",
                          "if auto_edl=1 and rejected/missing, try recovered Fastboot/ADB->EDL entry",
                          "run EDL FRP erase only after explicit auto_edl=1"],
            }
            if auto_edl:
                data["edl_fallback_plan"] = self._op_edl_frp_erase(ctx).data
            return OperationResult.success(
                "Dry run: unified FRP reset plan prepared; no device access performed.", data)
        if transport == "edl":
            return self._op_edl_frp_erase(ctx)
        if transport == "adb":
            return self._op_adb_to_edl_frp(ctx)
        fast_result = self._op_fastboot_frp_erase(ctx)
        if fast_result.ok:
            return fast_result
        if transport == "auto" and auto_edl and "No Fastboot devices found" in fast_result.message:
            return self._op_adb_to_edl_frp(ctx)
        return fast_result

    def _op_fastboot_flash_partition(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM after reviewing the destructive Fastboot flash warning.")
        partition = ctx.get("partition", "").strip()
        if not partition or not re.match(r"^[A-Za-z0-9_.\-]+$", partition):
            return OperationResult.failure("A valid partition name is required (partition=<name>).")
        expected_token = "FLASH_" + re.sub(r"[^A-Z0-9]+", "_", partition.upper()).strip("_")
        token = ctx.get("flash_token", "").strip().upper()
        if token != expected_token:
            return OperationResult.failure(
                f"Typed confirmation token required: set flash_token={expected_token} to flash partition '{partition}'.")
        image_raw = ctx.get("image", "").strip().strip('"')
        if not image_raw:
            return OperationResult.failure("Image file is required (image=<path>).")
        image = Path(image_raw).expanduser()
        if not image.is_file():
            return OperationResult.failure(f"Image file not found: {image_raw}")
        if image.stat().st_size <= 0:
            return OperationResult.failure(f"Image file is empty: {image_raw}")
        slot = ctx.get("slot", "").strip().lower()
        if slot not in ("", "a", "b", "all"):
            return OperationResult.failure("slot must be blank, a, b, or all.")
        serial = ctx.get("serial").strip()
        cmd = ["fastboot"] + (["--slot=" + slot] if slot else []) + ["flash", partition, str(image)]
        plan = {"serial": serial or "<first Fastboot device>", "partition": partition,
                "image": str(image), "slot": slot, "command": cmd}
        if ctx.dry_run:
            return OperationResult.success(
                f"Dry run: would run 'fastboot flash {partition} {image.name}'; no device access performed.",
                {**plan, "token_ok": True})
        fb = self._fastboot()
        serials = fb.devices()
        if not serials:
            return OperationResult.failure("No Fastboot devices found." + ("" if fb.available else f" fastboot not available: {fb.path}"))
        serial = serial or serials[0]
        if serial not in serials:
            return OperationResult.failure(f"Fastboot device not found: {serial}", {"devices": serials})
        unlocked, _ = fb.getvar(serial, "unlocked")
        ctx.log(f"Fastboot device {serial}: unlocked={unlocked or '?'}; flashing '{partition}' with {image.name}")
        res = fb.flash(serial, partition, str(image), slot=slot)
        ok, err = fb.run_ok(res)
        data = {"serial": serial, "partition": partition, "image": str(image), "slot": slot,
                "unlocked": unlocked, "command": ["fastboot", "-s", serial] + cmd[1:],
                "returncode": res.returncode, "output": res.output[:2000], "ok": ok}
        if not ok:
            hint = ""
            if unlocked.strip().lower() in ("no", "false", "0", "locked"):
                hint = " Bootloader reports unlocked=no; flashing requires an unlocked bootloader."
            return OperationResult.failure(
                f"Fastboot flash {partition} failed: {err or res.output.strip()[:400] or 'unknown error'}.{hint}", data)
        return OperationResult.success(
            f"Fastboot flashed '{partition}' with {image.name} on {serial}.", data)

    def _op_fastboot_unlock(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM after reviewing the bootloader unlock warning.")
        token = ctx.get("unlock_token", "").strip().upper()
        if token != "UNLOCK":
            return OperationResult.failure("Typed confirmation token required: set unlock_token=UNLOCK to attempt a bootloader unlock.")
        method = ctx.get("method", "auto").strip().lower() or "auto"
        if method not in ("auto", "flashing", "oem"):
            return OperationResult.failure("method must be auto, flashing, or oem.")
        unlock_code = ctx.get("unlock_code", "").strip()
        serial_in = ctx.get("serial").strip()
        if method == "flashing":
            plan_attempts = [["fastboot", "flashing", "unlock"]]
        elif method == "oem":
            plan_attempts = [["fastboot", "oem", "unlock"] + ([unlock_code] if unlock_code else [])]
        else:
            plan_attempts = [["fastboot", "flashing", "unlock"],
                             ["fastboot", "oem", "unlock"] + ([unlock_code] if unlock_code else [])]
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would capture unlock state and try the generic Fastboot unlock commands "
                "(device-screen confirmation may be required; userdata may be wiped); no device access performed.",
                {"serial": serial_in or "<first Fastboot device>", "method": method,
                 "unlock_code_supplied": bool(unlock_code), "attempts": plan_attempts,
                 "unlock_token_ok": True,
                 "note": "Vendor unlock codes/tokens are never generated or bypassed."})
        fb = self._fastboot()
        serial = serial_in
        serials = fb.devices()
        if serial and serial not in serials:
            serials = fb.devices()
        if serial_in and serial_in not in fb.devices():
            # Maybe the device is in ADB mode; reboot it to the bootloader.
            adb = self._adb()
            adb_devs = [d for d in adb.devices() if d.state == "device" and (not serial_in or d.serial == serial_in)]
            if adb_devs:
                target = serial_in or adb_devs[0].serial
                ctx.log(f"Device {target} is in ADB mode; rebooting to bootloader...")
                r = adb.reboot(target, "bootloader")
                if not r.ok:
                    return OperationResult.failure(f"adb reboot bootloader failed: {r.output or r.error}")
                serial = fb.wait_for_device(target, timeout=30)
                if not serial:
                    return OperationResult.failure("Device did not appear in Fastboot mode after adb reboot bootloader.")
                serials = fb.devices()
        if not serial:
            serials = fb.devices()
            if not serials:
                return OperationResult.failure("No Fastboot devices found. Boot the device into Fastboot mode and retry.")
            serial = serials[0]
        if serial not in serials:
            return OperationResult.failure(f"Fastboot device not found: {serial}", {"devices": serials})

        unlocked_val, _r_un = fb.getvar(serial, "unlocked")
        secure_val, _r_sec = fb.getvar(serial, "secure")
        ability_val = ""
        ability_out = ""
        try:
            res_ab = fb.flashing(serial, "get_unlock_ability", timeout=20)
            ability_out = res_ab.output[:500]
            for line in res_ab.output.splitlines():
                if "(bootloader)" in line and "get_unlock_ability" in line and ":" in line:
                    ability_val = line.split(":", 1)[1].strip()
                elif line.strip() in ("0", "1") and not ability_val:
                    ability_val = line.strip()
        except Exception as exc:
            ability_out = f"error: {exc}"
        ctx.log(f"Fastboot state for {serial}: unlocked={unlocked_val or '?'}, secure={secure_val or '?'}, "
                f"unlock_ability={ability_val or '?'}")
        base_data = {"serial": serial, "initial_unlocked": unlocked_val, "secure": secure_val,
                     "unlock_ability": ability_val, "unlock_ability_output": ability_out}
        if unlocked_val.strip().lower() in _UNLOCKED_TRUE:
            return OperationResult.success(f"Bootloader on {serial} is already unlocked.", base_data)

        if method == "flashing":
            steps = [("flashing", ["unlock"])]
        elif method == "oem":
            steps = [("oem", ["unlock"] + ([unlock_code] if unlock_code else []))]
        else:
            steps = [("flashing", ["unlock"]),
                     ("oem", ["unlock"] + ([unlock_code] if unlock_code else []))]

        attempts: list[dict] = []
        for kind, args in steps:
            if ctx.cancelled():
                return OperationResult.failure("Cancelled by user.", {**base_data, "attempts": attempts})
            display_args = [args[0], "<unlock_code>"] if (kind == "oem" and len(args) > 1) else list(args)
            ctx.log("Running: fastboot -s " + serial + " " + kind + " " + " ".join(display_args))
            if kind == "flashing":
                res = fb.flashing(serial, *args, timeout=120.0)
            else:
                res = fb.oem(serial, *args, timeout=120.0)
            ok, err = fb.run_ok(res)
            attempt = {
                "command": (["fastboot", "-s", serial, kind, *args[:1]]
                            + (["<unlock_code>"] if kind == "oem" and len(args) > 1 else args[1:])),
                "kind": kind, "ok": ok, "returncode": res.returncode,
                "output": res.output[:1500], "error": err,
            }
            attempts.append(attempt)
            ctx.log(f"{kind} unlock attempt -> {'OK' if ok else 'FAILED'}: {err or res.output.strip()[:200]}")
            if ok:
                break

        final_unlocked = ""
        try:
            if fb.wait_for_device(serial, timeout=15):
                for _ in range(4):
                    final_unlocked, _r = fb.getvar(serial, "unlocked")
                    if final_unlocked:
                        break
                    time.sleep(0.5)
        except Exception as exc:
            ctx.log(f"Post-unlock state check warning: {exc}")
        data = {**base_data, "attempts": attempts, "final_unlocked": final_unlocked,
                "unlocked_now": final_unlocked.strip().lower() in _UNLOCKED_TRUE}
        if data["unlocked_now"]:
            try:
                fb.reboot(serial, "")
            except Exception:
                pass
            return OperationResult.success(
                f"Bootloader unlocked on {serial} (getvar unlocked={final_unlocked}). The device may reboot and wipe userdata.",
                data)
        outputs = " ".join(a.get("output", "") + " " + str(a.get("error", "")) for a in attempts).lower()
        hint = "Device did not report unlocked after the commands."
        if "code" in outputs or "unlock code" in outputs or "signature" in outputs:
            hint = ("A vendor unlock code is required. For legacy Huawei devices use method=oem with a valid "
                    "unlock_code (fastboot oem unlock <code>). TurboFlash does not generate or bypass unlock codes.")
        elif ability_val.strip() == "0":
            hint = ("Device reports get_unlock_ability=0. Enable 'OEM unlocking' in Developer options "
                    "(and remove accounts/connectivity requirements) before retrying.")
        elif "command not allowed" in outputs or "not allowed" in outputs:
            hint = ("The bootloader rejected the command ('command not allowed'). The device may require "
                    "a valid OEM unlock code or a vendor-authorized unlock method.")
        return OperationResult.failure(f"Bootloader unlock did not succeed on {serial}. {hint}", data)

    # ---------------------------------------------------------- dispatch
    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        adb = self._adb()
        fb = self._fastboot()
        if op_id == "edl_info":
            return self._op_edl_info(ctx)
        if op_id == "edl_plan":
            return self._op_edl_plan(ctx)
        if op_id == "edl_backup_partition":
            return self._op_edl_backup_partition(ctx)
        if op_id == "edl_flash_partition":
            return self._op_edl_flash_partition(ctx)
        if op_id == "edl_flash_package":
            return self._op_edl_flash_package(ctx)
        if op_id == "edl_frp_erase":
            return self._op_edl_frp_erase(ctx)
        if op_id == "fastboot_frp_erase":
            return self._op_fastboot_frp_erase(ctx)
        if op_id == "fastboot_flash_partition":
            return self._op_fastboot_flash_partition(ctx)
        if op_id == "fastboot_unlock":
            return self._op_fastboot_unlock(ctx)
        if op_id == "frp_reset":
            return self._op_frp_reset(ctx)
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
            data = {"serial": serial, "state": dev.state, "attributes": dev.attributes, "properties": props}
            model = props.get("ro.product.model") or dev.model or serial
            return OperationResult.success(f"ADB info for {model}: " + ", ".join(f"{k}={v}" for k, v in props.items()), data)

        if op_id == "fastboot_info":
            serials = fb.devices()
            if not serials:
                return OperationResult.failure("No Fastboot devices found." + ("" if fb.available else f" fastboot not available: {fb.path}"))
            serial = ctx.get("serial") or serials[0]
            if serial not in serials:
                return OperationResult.failure(f"Fastboot device not found: {serial}")
            variables, raw, res = fb.getvar_all(serial)
            fb_data: dict[str, Any] = {"serial": serial, "variables": variables, "raw": raw,
                                       "returncode": res.returncode}
            if not variables:
                return OperationResult.failure(f"Fastboot returned no variables for {serial}: {res.error or raw[:200]}", fb_data)
            keys = ("product", "variant", "serialno", "secure", "unlocked", "current-slot", "hw-revision", "battery-voltage")
            picked = ", ".join(f"{k}={variables[k]}" for k in keys if k in variables)
            return OperationResult.success(f"Fastboot info for {serial}: {picked or f'{len(variables)} variables'}", fb_data)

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
            plan: dict[str, Any] = {"transport": transport, "mode": mode, "serial": serial}
            if ctx.dry_run:
                return OperationResult.success(f"Dry run: would reboot {serial} via {transport} to {mode}", plan)
            attempts: list[dict[str, object]] = []
            if transport == "adb":
                target = "" if mode == "system" else mode
                res = adb.reboot(serial, target)
            elif mode == "edl":
                res, attempts = fb.try_edl(serial)
                plan["attempts"] = attempts
                if res.ok:
                    ctx.log(f"EDL accepted by: {attempts[-1]['command']}")
            else:
                res = fb.reboot(serial, "" if mode == "system" else mode)
            if not res.ok:
                return OperationResult.failure(f"{transport} reboot to {mode} failed: {res.output or res.error}", plan)
            note = ""
            if mode == "edl":
                accepted = attempts[-1]["command"] if attempts else "fastboot oem edl"
                note = f" (experimental; accepted command: {accepted} — from unpacked QcFire strings)"
            return OperationResult.success(f"Reboot command sent to {serial} via {transport}: {mode}{note}.", plan)

        if op_id == "edl_guide":
            guide = (
                "QcFire v14.5 observed workflow (from bundled logs):\n"
                "1. EDL methods prompt: power off, hold Vol UP + Vol DOWN while plugging USB; some phones need an EDL cable/test point.\n"
                "2. Samsung EDL cable: hold the EDL button while inserting USB, then press Vol Down + Power (or Vol Up + Down on 'SAMSUNG NEW') 3+ times.\n"
                "3. ADB methods require USB debugging and an authorized ADB device.\n"
                "4. Sideload methods identify recovery/sideload devices (codename, build, region).\n"
                "5. Fastboot -> EDL switching is logged as 'Switching to EDL Mode...OK/Failed' after 'Connecting to Fastboot device...Done'.\n"
                "6. A Huawei P8 Lite ALE-L21 uses a Kirin 620 (no Qualcomm EDL); only US ALE-L04/ALE-TL00 P8 Lite use Snapdragon 615.\n"
                "\nTurboFlash status:\n"
                "- Native: ADB/Fastboot/EDL detection, ADB & Fastboot info, reboot/mode commands (EDL command experimental).\n"
                "- Native EDL (experimental, mock-tested; hardware validation pending): Sahara+Firehose info, package plan/discovery, GPT/plan backup, single-partition flash, rawprogram/patch package flash, multi-LUN FRP erase.\n"
                "- Native Fastboot over USB (PyUSB, no fastboot.exe): partition flash, FRP erase, generic OEM/flashing unlock (no unlock-code bypass). Native ADB-over-USB with RSA auth replaces adb.exe.\n"
                "- Not implemented / dropped: SLA/Mi Auth/VIP loader bypass, vendor unlock token/code bypass, QcFire MSVCXR/EFS, QcFire sideload/exploit flows, forensic/credit-gated flows. The external QcFire fallback launcher has been removed.\n"
                "\nOnly service devices you own or are authorized to repair."
            )
            return OperationResult.success("EDL/FRP workflow notes", {"guide": guide})

        return OperationResult.failure(f"Unknown Qualcomm operation: {op_id}")
