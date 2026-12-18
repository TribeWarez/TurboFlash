"""Shared scaffold for additional vendor plugins (MediaTek, Unisoc, Xiaomi, Huawei).

Scope is intentionally read-only/guidance/external-fallback:
- detection via ADB properties + Windows PnP USB entries
- ADB / Fastboot info, safe reboot/mode switching
- guided notes and launching the locally installed vendor fallback tool
No flashing, unlock or auth-bypass logic is implemented in these scaffolds.
"""
from __future__ import annotations

import re
import subprocess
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
from turboflash.device.adb import AdbClient
from turboflash.device.fastboot import FastbootClient
from turboflash.device.windows import extract_com_port, list_pnp_devices
from turboflash.plugins.base import Plugin

BASE_INFO_KEYS = [
    "ro.product.manufacturer",
    "ro.product.brand",
    "ro.product.model",
    "ro.product.device",
    "ro.build.version.release",
    "ro.build.version.incremental",
    "ro.build.version.security_patch",
    "ro.build.fingerprint",
    "ro.bootloader",
    "ro.boot.serialno",
    "ro.hardware",
    "ro.board.platform",
    "ro.boot.hardware",
]


class GenericVendorPlugin(Plugin):
    """Data-driven vendor scaffold. Subclasses override profile attributes/matchers."""

    short_name: str = ""
    pnp_pattern: str = ""
    vendor_adb_keys: list[str] = []
    launch_label: str = ""
    launch_candidates: list[tuple[str, str]] = []
    guide_title: str = "Workflow notes"
    guide_text: str = ""

    def _adb(self) -> AdbClient:
        return AdbClient(self.settings.qualcomm_adb)

    def _fastboot(self) -> FastbootClient:
        return FastbootClient(self.settings.qualcomm_fastboot)

    @property
    def adb_keys(self) -> list[str]:
        return BASE_INFO_KEYS + [k for k in self.vendor_adb_keys if k not in BASE_INFO_KEYS]

    # ------------------------------------------------------------- profile hooks
    def match_adb(self, props: dict[str, str]) -> bool:
        return False

    def operations(self) -> list[OperationSpec]:
        return [
            OperationSpec("adb_info",
                          "Read info via ADB",
                          f"Read Android/vendor properties from an authorized ADB device and identify {self.name} devices.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("fastboot_info",
                          "Read info via Fastboot",
                          "Run 'fastboot getvar all' and show the parsed bootloader variables.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("reboot",
                          "Reboot / change mode",
                          "Reboot an ADB or Fastboot device to system, bootloader, or recovery. No EDL/EDL-vendor command is attempted by this scaffold.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True),
            OperationSpec("launch_tool",
                          f"Launch {self.launch_label} (fallback)",
                          f"Launch the locally installed {self.launch_label} GUI for workflows not yet implemented natively in TurboFlash.",
                          self.id, RiskLevel.SAFE, BackendKind.EXTERNAL),
            OperationSpec("guide",
                          "Workflow notes",
                          f"Show detected scope, mode/transport notes, fallback tool path, and safety boundaries for {self.name}.",
                          self.id, RiskLevel.SAFE, BackendKind.GUIDE),
        ]

    # ------------------------------------------------------------- detection
    def _mode_from_pnp_name(self, name: str) -> tuple[DeviceMode, str]:
        low = name.lower()
        if any(k in low for k in ("download", "preloader", "bootrom", "brom", "fdl", "diag")):
            return DeviceMode.DOWNLOAD, f"{self.short_name} download/composite USB: {name}"
        return DeviceMode.UNKNOWN, f"{self.short_name} USB: {name}"

    def detect(self) -> list[DeviceSummary]:
        results: list[DeviceSummary] = []
        adb = self._adb()
        for dev in adb.devices():
            if dev.state != "device":
                continue
            props = adb.getprops(dev.serial, self.adb_keys)
            if not props or not self.match_adb(props):
                continue
            model = props.get("ro.product.model") or dev.model or dev.serial
            brand = props.get("ro.product.brand") or props.get("ro.product.manufacturer") or ""
            details = {
                "transport": "adb", "serial": dev.serial, "state": dev.state,
                "brand": brand, "model": model, "properties": props, "attributes": dev.attributes,
                "adb_path": adb.path,
            }
            summary = f"ADB: {brand} {model}".strip()
            results.append(DeviceSummary(self.id, DeviceMode.ADB, summary, serial=dev.serial, details=details))

        if self.pnp_pattern:
            for row in list_pnp_devices(self.pnp_pattern):
                name = str(row.get("Name") or "")
                pnp = str(row.get("PNPDeviceID") or "")
                mode, summary = self._mode_from_pnp_name(name)
                details = {
                    "transport": "usb", "name": name, "pnp_device_id": pnp,
                    "com_port": extract_com_port(name), "service": str(row.get("Service") or ""),
                    "status": str(row.get("Status") or ""),
                }
                results.append(DeviceSummary(self.id, mode, summary, serial=pnp, details=details))

        if not results:
            results.append(DeviceSummary(self.id, DeviceMode.NONE,
                                         f"No {self.name} ADB/USB devices detected."))
        return results

    # ------------------------------------------------------------- operations
    def _launch_path(self) -> tuple[Path | None, list[str]]:
        searched: list[str] = []
        for dir_key, exe in self.launch_candidates:
            root = str(self.settings.paths.get(dir_key, "") or "").strip()
            candidate = Path(root) / exe if root else Path(exe)
            searched.append(str(candidate))
            if candidate.is_file():
                return candidate, searched
        return None, searched

    def _op_adb_info(self, ctx: OperationContext) -> OperationResult:
        adb = self._adb()
        devices = [d for d in adb.devices() if d.state == "device"] or adb.devices()
        if not devices:
            return OperationResult.failure("No ADB devices found." + ("" if adb.available else f" adb not available: {adb.path}"))
        serial = ctx.get("serial") or devices[0].serial
        dev = next((d for d in devices if d.serial == serial), None)
        if dev is None:
            return OperationResult.failure(f"ADB device not found: {serial}")
        if dev.state != "device":
            return OperationResult.failure(f"ADB device {serial} is in state '{dev.state}', not 'device'.")
        props = adb.getprops(serial, self.adb_keys)
        data = {"serial": serial, "state": dev.state, "attributes": dev.attributes,
                "properties": props, "vendor_match": self.match_adb(props)}
        model = props.get("ro.product.model") or dev.model or serial
        matched_note = "" if data["vendor_match"] else f" (not identified as {self.name}; showing raw properties)"
        return OperationResult.success(
            f"ADB info for {model}{matched_note}: " + ", ".join(f"{k}={v}" for k, v in props.items()), data)

    def _op_fastboot_info(self, ctx: OperationContext) -> OperationResult:
        fb = self._fastboot()
        serials = fb.devices()
        if not serials:
            return OperationResult.failure("No Fastboot devices found." + ("" if fb.available else f" fastboot not available: {fb.path}"))
        serial = ctx.get("serial") or serials[0]
        if serial not in serials:
            return OperationResult.failure(f"Fastboot device not found: {serial}")
        variables, raw, res = fb.getvar_all(serial)
        data = {"serial": serial, "variables": variables, "raw": raw, "returncode": res.returncode}
        if not variables:
            return OperationResult.failure(f"Fastboot returned no variables for {serial}: {res.error or raw[:200]}", data)
        keys = ("product", "variant", "serialno", "secure", "unlocked", "current-slot", "hw-revision", "battery-voltage")
        picked = ", ".join(f"{k}={variables[k]}" for k in keys if k in variables)
        return OperationResult.success(f"Fastboot info for {serial}: {picked or f'{len(variables)} variables'}", data)

    def _op_reboot(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM to reboot/change device mode.")
        transport = ctx.get("transport", "adb").strip().lower() or "adb"
        mode = ctx.get("mode", "system").strip().lower() or "system"
        if transport not in {"adb", "fastboot"}:
            return OperationResult.failure("Invalid transport; use adb or fastboot.")
        if mode not in {"system", "bootloader", "recovery"}:
            return OperationResult.failure("Invalid mode; use system, bootloader, or recovery.")
        if transport == "fastboot" and mode == "recovery":
            return OperationResult.failure("Fastboot cannot reboot directly to recovery; use adb transport.")
        serial = ctx.get("serial").strip()
        if not serial:
            if transport == "adb":
                adb_candidates = self._adb().devices()
                serial = next((d.serial for d in adb_candidates if d.state == "device"), "")
            else:
                fb_candidates = self._fastboot().devices()
                serial = fb_candidates[0] if fb_candidates else ""
        if not serial:
            return OperationResult.failure(f"No {transport} device found for reboot.")
        plan = {"transport": transport, "mode": mode, "serial": serial}
        if ctx.dry_run:
            return OperationResult.success(f"Dry run: would reboot {serial} via {transport} to {mode}", plan)
        if transport == "adb":
            res = self._adb().reboot(serial, "" if mode == "system" else mode)
        else:
            res = self._fastboot().reboot(serial, "" if mode == "system" else mode)
        if not res.ok:
            return OperationResult.failure(f"{transport} reboot to {mode} failed: {res.output or res.error}", plan)
        return OperationResult.success(f"Reboot command sent to {serial} via {transport}: {mode}.", plan)

    def _op_launch(self, ctx: OperationContext) -> OperationResult:
        exe, searched = self._launch_path()
        if exe is None:
            return OperationResult.failure(f"{self.launch_label} executable not found. Searched: " + "; ".join(searched),
                                           {"searched": searched})
        if ctx.dry_run:
            return OperationResult.success(f"Dry run: would launch {exe}", {"exe": str(exe), "searched": searched})
        try:
            proc = subprocess.Popen([str(exe)], cwd=str(exe.parent))
        except OSError as exc:
            return OperationResult.failure(f"Could not launch {self.launch_label}: {exc}", {"exe": str(exe)})
        return OperationResult.success(f"Launched {self.launch_label} (PID {proc.pid}).", {"pid": proc.pid, "exe": str(exe)})

    def _op_guide(self) -> OperationResult:
        candidates = "; ".join(f"{d}\\{e}" for d, e in self.launch_candidates)
        text = self.guide_text.strip() + (
            f"\n\nFallback executable search: {candidates}\n"
            "Configure folders in Settings → Additional platforms (fallback folders).\n"
            "Only service devices you own or are authorized to repair."
        )
        return OperationResult.success(f"{self.name} workflow notes", {"guide": text})

    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        if op_id == "adb_info":
            return self._op_adb_info(ctx)
        if op_id == "fastboot_info":
            return self._op_fastboot_info(ctx)
        if op_id == "reboot":
            return self._op_reboot(ctx)
        if op_id == "launch_tool":
            return self._op_launch(ctx)
        if op_id == "guide":
            return self._op_guide()
        if op_id == "detect":
            return OperationResult.success("Detected devices", {"devices": [d.__dict__ for d in self.detect()]})
        return OperationResult.failure(f"Unknown {self.name} operation: {op_id}")


class MediaTekPlugin(GenericVendorPlugin):
    id = "mediatek"
    name = "MediaTek"
    short_name = "MediaTek"
    description = "MediaTek ADB/Fastboot detection and info, BROM/Preloader/META guidance, UltimateMTK2 fallback (scaffold; no flashing yet)."
    pnp_pattern = r"VID_0E8D|MediaTek|PreLoader|DA USB VCOM|MTK"
    vendor_adb_keys = ["ro.mediatek.platform", "ro.mediatek.version.release", "ro.mediatek.version.sdk", "ro.boot.hardware"]
    launch_label = "UltimateMTK2"
    launch_candidates = [("ultimate_mtk_dir", "UltimateMTK.exe")]
    guide_title = "MediaTek workflow notes"
    guide_text = """MediaTek scaffold (detection / info / guides only):
- ADB: authorized Android device; info reads ro.mediatek.platform, ro.hardware/ro.board.platform (mt*), build props.
- Fastboot: read bootloader variables with getvar all; reboot between system/bootloader/recovery only.
- USB modes: PreLoader/DA/BROM composite devices can appear under VID 0E8D (e.g. MediaTek PreLoader USB VCOM / DA USB VCOM). Mode detection here is informational.
- BROM/Preloader handshake, DA loading, META mode, SP Flash Tool scatter flashing and FRP/format operations are NOT implemented natively yet. Use a properly authorized vendor tool and matching Download Agent (DA) files.
- Fallback: launch UltimateMTK2 from the configured UltimateMTK2 folder (external GUI). Do not disconnect during vendor flashing.
- Auth/DA signature checks are not bypassed."""
    def match_adb(self, props: dict[str, str]) -> bool:
        if props.get("ro.mediatek.platform"):
            return True
        for key in ("ro.hardware", "ro.board.platform", "ro.boot.hardware"):
            if re.match(r"^(mt|mtk)[0-9a-z]*$", (props.get(key) or "").strip(), re.IGNORECASE):
                return True
        return False


class UnisocPlugin(GenericVendorPlugin):
    id = "unisoc"
    name = "Unisoc"
    short_name = "Unisoc"
    description = "Unisoc/Spreadtrum ADB/Fastboot detection and info, FDL/download-mode guidance, Unisoc module fallback (scaffold; no flashing yet)."
    pnp_pattern = r"VID_1782|SPRD|Unisoc|Spreadtrum|U2S|Spreadtrum Download"
    vendor_adb_keys = ["ro.build.version.software", "ro.build.version.hardware", "ro.boot.hardware", "ro.board.platform"]
    launch_label = "Unisoc module"
    launch_candidates = [("unisoc_team_dir", "unisoc_module.exe"), ("unisoc_module_dir", "Ultimate_Unisoc_Module.exe")]
    guide_title = "Unisoc workflow notes"
    guide_text = """Unisoc / Spreadtrum scaffold (detection / info / guides only):
- ADB: authorized Android device; info reads ro.board.platform / ro.hardware (sc*, ums*, t*, etc.) and build props.
- Fastboot: read bootloader variables with getvar all; reboot system/bootloader/recovery only.
- Download mode: Unisoc/Spreadtrum download devices commonly enumerate under VID 1782 (e.g. SPRD U2S Diag / Spreadtrum Download). FDL/loader sending, partition read/write, erase FRP and backup operations are NOT implemented natively yet.
- Reference UMT Unisoc logs show flows like "Downloading file from server", loader selection (loader_setting.xml), FDL send, partition read and backup. Those require vendor FDL/loader files and authorized servers.
- Fallback: launch the UMT Team Unisoc module (unisoc_module.exe) or C:\\UMT module (Ultimate_Unisoc_Module.exe) from the configured folder.
- Do not bypass UMT smart-card/online checks."""
    def match_adb(self, props: dict[str, str]) -> bool:
        manuf = (props.get("ro.product.manufacturer") or "").lower()
        if "sprd" in manuf or "spreadtrum" in manuf or "unisoc" in manuf:
            return True
        for key in ("ro.board.platform", "ro.hardware", "ro.boot.hardware"):
            val = (props.get(key) or "").strip().lower()
            if re.match(r"^(sc\d|ums\d|t\d{3}|ud\d|sharkl\d)", val) or "sprd" in val or "spreadtrum" in val:
                return True
        return False


class XiaomiPlugin(GenericVendorPlugin):
    id = "xiaomi"
    name = "Xiaomi"
    short_name = "Xiaomi"
    description = "Xiaomi/Redmi/POCO ADB detection, MIUI info, Mi Account/anti-relock guidance and QcFire fallback (scaffold; no auth bypass)."
    pnp_pattern = r"VID_2717|Xiaomi|Redmi|POCO"
    vendor_adb_keys = ["ro.miui.ui.version.name", "ro.miui.ui.version.code", "ro.product.mod_device", "ro.mi.os.version.name"]
    launch_label = "QcFire"
    launch_candidates = [("qc_fire_dir", "QcFire.exe")]
    guide_title = "Xiaomi workflow notes"
    guide_text = """Xiaomi / Redmi / POCO scaffold (detection / info / guides only):
- ADB: info reads MIUI version, mod_device, model, fingerprint and build props.
- Fastboot: read getvar variables (product, unlocked/secure, slot, etc.); reboot system/bootloader/recovery only.
- Recovery/sideload and Fastboot EDL entry are handled in the Qualcomm page (QcFire-derived flows) when applicable.
- Mi Account reset, Mi Anti Relock, boot patch (.xbp), temporary bootloader unlock and firmware/sideload flashing are NOT implemented natively in this scaffold. Some Xiaomi EDL flows require signed Firehose loaders / Mi Auth; authentication is not bypassed.
- Fallback: launch QcFire from the configured QcFire folder for the external, credit-gated workflows."""
    def match_adb(self, props: dict[str, str]) -> bool:
        manuf = (props.get("ro.product.manufacturer") or "").lower()
        brand = (props.get("ro.product.brand") or "").lower()
        model = (props.get("ro.product.model") or "").lower()
        if any(x in manuf or x in brand or x in model for x in ("xiaomi", "redmi", "poco")):
            return True
        return bool(props.get("ro.miui.ui.version.name") or props.get("ro.product.mod_device"))


class HuaweiPlugin(GenericVendorPlugin):
    id = "huawei"
    name = "Huawei"
    short_name = "Huawei"
    description = "Huawei/Honor ADB/Fastboot detection, EMUI/Magic/HarmonyOS info, workflow guide and UltimateHST fallback (scaffold; no flashing yet)."
    pnp_pattern = r"VID_12D1|HUAWEI|Honor|HDB|Huawei"
    vendor_adb_keys = ["ro.build.version.emui", "ro.build.version.magic", "ro.build.version.harmony", "hw_sc.build.platform.version", "ro.product.model"]
    launch_label = "UltimateHST"
    launch_candidates = [("ultimate_hst_dir", "UltimateHST.exe")]
    guide_title = "Huawei workflow notes"
    guide_text = """Huawei / Honor scaffold (detection / info / guides only):
- ADB: info reads EMUI/Magic/HarmonyOS version properties, model and build fingerprint.
- Fastboot: read getvar variables with getvar all; reboot system/bootloader/recovery only.
- USB composite/fastboot devices may enumerate under VID 12D1 (Huawei). Huawei update/dload mode, firmware flashing, FRP reset and bootloader unlock are NOT implemented natively yet.
- Use the locally installed UltimateHST GUI for vendor workflows requiring its helpers/auth; UMT license checks are not bypassed.
- Only service devices you own or are authorized to repair."""
    def match_adb(self, props: dict[str, str]) -> bool:
        manuf = (props.get("ro.product.manufacturer") or "").lower()
        brand = (props.get("ro.product.brand") or "").lower()
        if "huawei" in manuf or "honor" in manuf or "huawei" in brand or "honor" in brand:
            return True
        return bool(props.get("ro.build.version.emui") or props.get("ro.build.version.magic")
                    or props.get("ro.build.version.harmony") or props.get("hw_sc.build.platform.version"))
