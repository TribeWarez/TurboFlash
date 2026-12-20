"""Unisoc plugin: generic scaffold operations plus transport-only FDL scaffold."""
from __future__ import annotations

import re

from turboflash.core.models import (
    BackendKind,
    OperationContext,
    OperationResult,
    OperationSpec,
    RiskLevel,
)
from turboflash.core.settings import Settings
from turboflash.device.sprd_fdl import (
    SPRD_VID,
    PyUsbSprdTransport,
    SerialSprdTransport,
)
from turboflash.plugins.generic_adb import UnisocPlugin as _BaseUnisocPlugin


class UnisocPlugin(_BaseUnisocPlugin):
    description = (
        "Unisoc/Spreadtrum ADB/Fastboot detection and info, download-mode transport descriptor scaffold, "
        "FDL/download-mode guidance (transport-only scaffold; FDL flash read/write not implemented; external fallback launcher removed)."
    )

    def __init__(self, settings: Settings, sprd_transport_factory=None):
        super().__init__(settings)
        self.sprd_transport_factory = sprd_transport_factory

    def operations(self) -> list[OperationSpec]:
        ops = super().operations()
        ops.extend([
            OperationSpec(
                "sprd_transport_info",
                "Unisoc download transport info (scaffold)",
                "Open the configured Unisoc/Spreadtrum USB (VID 0x1782) or COM transport and report descriptor "
                "information (VID/PID/serial/product/manufacturer or port/baudrate). Read-only; no FDL protocol commands are sent.",
                self.id, RiskLevel.SAFE, BackendKind.NATIVE, experimental=True),
            OperationSpec(
                "sprd_fdl_info",
                "Unisoc FDL info (not implemented)",
                "Scaffold placeholder for future clean-room FDL1/FDL2 handshake, storage detection and partition-table "
                "reading. Currently reports that the FDL protocol is not implemented; no guessed commands are sent.",
                self.id, RiskLevel.CAUTION, BackendKind.NATIVE, experimental=True),
            OperationSpec(
                "sprd_backup_partition",
                "Back up Unisoc partition (not implemented)",
                "Scaffold placeholder for FDL partition read/backup. Currently reports not implemented.",
                self.id, RiskLevel.SAFE, BackendKind.NATIVE, experimental=True),
            OperationSpec(
                "sprd_write_partition",
                "Write Unisoc partition (not implemented)",
                "Scaffold placeholder for FDL partition write. Requires CONFIRM + WRITE_<PARTITION> gates before "
                "reporting that the FDL protocol is not implemented in this scaffold.",
                self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
        ])
        return ops

    def _make_transport(self, ctx: OperationContext):
        if self.sprd_transport_factory is not None:
            return self.sprd_transport_factory(self.settings)
        port = ctx.get("port").strip()
        if port:
            return SerialSprdTransport(port)
        vid = int(ctx.get("vid").strip() or str(SPRD_VID), 0)
        pid_raw = ctx.get("pid").strip()
        pid = int(pid_raw, 0) if pid_raw else None
        return PyUsbSprdTransport(dll_dirs=self.settings.usb_dll_dirs(), vid=vid, pid=pid)

    def _op_sprd_transport_info(self, ctx: OperationContext) -> OperationResult:
        plan = {"port": ctx.get("port").strip() or "auto USB",
                "vid": ctx.get("vid").strip() or f"0x{SPRD_VID:04x}",
                "pid": ctx.get("pid").strip() or "auto", "note": "transport descriptor lookup only; no FDL commands sent"}
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would open the Unisoc download-mode transport and report descriptors; no device access performed.",
                plan)
        transport = None
        try:
            transport = self._make_transport(ctx)
            transport.open()
            info = transport.describe()
            return OperationResult.success(
                "Unisoc download transport opened (descriptor info only; FDL protocol not implemented).", info)
        except Exception as exc:
            return OperationResult.failure(f"Unisoc transport info failed: {exc}", plan)
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    def _unsupported_result(self, operation: str, ctx: OperationContext,
                            extra: dict | None = None) -> OperationResult:
        msg = (
            f"Unisoc FDL operation '{operation}' is not implemented in this scaffold. "
            "Only Unisoc download transport descriptor reporting (`sprd_transport_info`) is available; "
            "FDL1/FDL2 upload, storage detection, partition-table parsing and flash read/write require a "
            "clean-room validated protocol specification. No secure-boot/authentication bypass is attempted; "
            "use an authorized external tool.")
        return OperationResult.failure(msg, extra or {})

    def _op_sprd_fdl_info(self, ctx: OperationContext) -> OperationResult:
        return self._unsupported_result("fdl_info", ctx,
                                        {"note": "dry-run does not change behavior: protocol not implemented"})

    def _op_sprd_backup_partition(self, ctx: OperationContext) -> OperationResult:
        partition = ctx.get("partition", "frp").strip() or "frp"
        return self._unsupported_result("backup_partition", ctx, {"partition": partition})

    def _op_sprd_write_partition(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: pass confirm=CONFIRM after reviewing the destructive Unisoc write warning.")
        partition = ctx.get("partition", "").strip()
        if not partition or not re.match(r"^[A-Za-z0-9_.\-]+$", partition):
            return OperationResult.failure("A valid partition name is required (partition=<name>).")
        expected_token = "WRITE_" + re.sub(r"[^A-Z0-9]+", "_", partition.upper()).strip("_")
        token = ctx.get("write_token", "").strip().upper()
        if token != expected_token:
            return OperationResult.failure(
                f"Typed confirmation token required: set write_token={expected_token} to write partition '{partition}'.")
        return self._unsupported_result("write_partition", ctx, {"partition": partition})

    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        if op_id == "sprd_transport_info":
            return self._op_sprd_transport_info(ctx)
        if op_id == "sprd_fdl_info":
            return self._op_sprd_fdl_info(ctx)
        if op_id == "sprd_backup_partition":
            return self._op_sprd_backup_partition(ctx)
        if op_id == "sprd_write_partition":
            return self._op_sprd_write_partition(ctx)
        return super().run(op_id, ctx)
