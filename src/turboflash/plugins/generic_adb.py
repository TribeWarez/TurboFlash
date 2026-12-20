"""Shared scaffold for additional vendor plugins (MediaTek, Unisoc, Xiaomi, Huawei).

Scope is intentionally read-only/guidance-only:
- detection via ADB properties + Windows PnP USB entries
- native ADB/Fastboot info and safe reboot/mode switching
- guided notes for supported/unimplemented workflows
No external fallback launchers, flashing, unlock or auth-bypass logic are implemented
in these generic scaffolds.
"""
from __future__ import annotations

import hashlib
import re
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
from turboflash.device.hisi_vcom import (
    HisiVcomError,
    HisiVcomUploader,
    SerialHisiVcomTransport,
)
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
    guide_title: str = "Workflow notes"
    guide_text: str = ""

    def _adb(self) -> AdbClient:
        return AdbClient(dll_dirs=self.settings.usb_dll_dirs())

    def _fastboot(self) -> FastbootClient:
        return FastbootClient(dll_dirs=self.settings.usb_dll_dirs())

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
            OperationSpec("guide",
                          "Workflow notes",
                          f"Show detected scope, mode/transport notes, implemented support, and safety boundaries for {self.name}.",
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
                "adb_backend": adb.backend,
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

    def _op_guide(self) -> OperationResult:
        text = self.guide_text.strip() + (
            "\n\nADB and Fastboot are implemented natively over USB (no external adb.exe/fastboot.exe).\n"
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
        if op_id == "guide":
            return self._op_guide()
        if op_id == "detect":
            return OperationResult.success("Detected devices", {"devices": [d.__dict__ for d in self.detect()]})
        return OperationResult.failure(f"Unknown {self.name} operation: {op_id}")


class MediaTekPlugin(GenericVendorPlugin):
    id = "mediatek"
    name = "MediaTek"
    short_name = "MediaTek"
    description = "MediaTek ADB/Fastboot detection and info, experimental BROM/PreLoader/DA scaffold, BROM/META guidance."
    pnp_pattern = r"VID_0E8D|MediaTek|PreLoader|DA USB VCOM|MTK"
    vendor_adb_keys = ["ro.mediatek.platform", "ro.mediatek.version.release", "ro.mediatek.version.sdk", "ro.boot.hardware"]
    guide_title = "MediaTek workflow notes"
    guide_text = """MediaTek scaffold (detection / info / guides + experimental BROM/PreLoader/DA protocol):
- ADB: authorized Android device; info reads ro.mediatek.platform, ro.hardware/ro.board.platform (mt*), build props.
- Fastboot: read bootloader variables with getvar all; reboot between system/bootloader/recovery only.
- USB modes: PreLoader/DA/BROM composite devices can appear under VID 0E8D (e.g. MediaTek PreLoader USB VCOM / DA USB VCOM). Mode detection here is informational.
- Native experimental scaffold (mock/protocol-tested, hardware validation pending): `brom-info` handshake + HW code/security flags; `da-info` uploads a user-supplied DA (mtkclient-style SEND_DA/JUMP_DA + XFLASH sync), detects eMMC/UFS/NAND/NOR storage and reads eMMC/UFS GPT; `backup-partition` and `write-partition` use DA READ_DATA/WRITE_DATA. Requires a WinUSB/libusb or VCOM driver and a matching user-supplied DA + load address (no vendor DA bundled).
- Offline `mtk_scatter_info` / CLI `mediatek scatter-info --scatter FILE` parses a user-supplied SP Flash Tool scatter file without device access.
- Auth/SLA/DAA-protected targets are refused with a clear error (including SEND_DA status 0x1D0D / SLA-enabled status). No SLA challenge/response, auth/cert bypass, BROM exploit, or vendor binary redistribution is performed.
- NOT implemented / explicitly unsupported: legacy DA / XML DA2 protocols, NAND/NOR PMT partition-table parsing and operations, scatter/whole-ROM flashing, erase/FRP/format, META mode, preloader exploits. The external UltimateMTK2 fallback launcher has been removed."""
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
    description = "Unisoc/Spreadtrum ADB/Fastboot detection and info, FDL/download-mode guidance (scaffold; no flashing yet)."
    pnp_pattern = r"VID_1782|SPRD|Unisoc|Spreadtrum|U2S|Spreadtrum Download"
    vendor_adb_keys = ["ro.build.version.software", "ro.build.version.hardware", "ro.boot.hardware", "ro.board.platform"]
    guide_title = "Unisoc workflow notes"
    guide_text = """Unisoc / Spreadtrum scaffold (detection / info / guides + transport-only FDL scaffold):
- ADB: authorized Android device; info reads ro.board.platform / ro.hardware (sc*, ums*, t*, etc.) and build props.
- Fastboot: read bootloader variables with getvar all; reboot system/bootloader/recovery only.
- Download mode: Unisoc/Spreadtrum download devices commonly enumerate under VID 1782 (e.g. SPRD U2S Diag / Spreadtrum Download).
- Native transport-only scaffold: `sprd_transport_info` opens the USB/COM transport and reports descriptors (read-only, no protocol bytes sent). `sprd_fdl_info`, `sprd_backup_partition` and `sprd_write_partition` (CLI `unisoc fdl-info|backup-partition|write-partition` and UI dialogs) are explicit placeholders that return “not implemented” because no clean-room validated FDL1/FDL2 protocol specification is available yet; write checks CONFIRM + WRITE_<PARTITION> first. No guessed FDL commands, secure-boot/auth bypass, or vendor FDL redistribution.
- NOT implemented / dropped: FDL1/FDL2 upload, storage detection, partition-table parsing, flash read/write, erase/FRP/format. The external Unisoc module fallback launcher has been removed.
- Do not attempt vendor secure-boot/authentication bypasses."""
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
    description = "Xiaomi/Redmi/POCO ADB detection, MIUI info, Mi Account/anti-relock guidance (scaffold; no auth bypass)."
    pnp_pattern = r"VID_2717|Xiaomi|Redmi|POCO"
    vendor_adb_keys = ["ro.miui.ui.version.name", "ro.miui.ui.version.code", "ro.product.mod_device", "ro.mi.os.version.name"]
    guide_title = "Xiaomi workflow notes"
    guide_text = """Xiaomi / Redmi / POCO scaffold (detection / info / guides only):
- ADB: info reads MIUI version, mod_device, model, fingerprint and build props.
- Fastboot: read getvar variables (product, unlocked/secure, slot, etc.); reboot system/bootloader/recovery only.
- Recovery/sideload and Fastboot EDL entry are handled in the Qualcomm page (QcFire-derived flows) when applicable.
- Mi Account reset, Mi Anti Relock, boot patch (.xbp), temporary bootloader unlock and firmware/sideload flashing are NOT implemented natively in this scaffold. Some Xiaomi EDL flows require signed Firehose loaders / Mi Auth; authentication is not bypassed. Qualcomm-based Xiaomi devices use the Qualcomm page's EDL/Fastboot tools when authorized; Mi Auth/SLA-protected loaders are refused, not bypassed.
- The external QcFire fallback launcher has been removed; unsupported vendor-specific flows are not implemented."""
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
    description = "Huawei/Honor ADB/Fastboot detection, EMUI/Magic/HarmonyOS info, experimental user-supplied VCOM loader FRP erase and workflow guide."
    pnp_pattern = r"VID_12D1|HUAWEI|Honor|HDB|Huawei"
    vendor_adb_keys = ["ro.build.version.emui", "ro.build.version.magic", "ro.build.version.harmony", "hw_sc.build.platform.version", "ro.product.model"]
    guide_title = "Huawei workflow notes"
    guide_text = """Huawei / Honor workflow notes:
- ADB: info reads EMUI/Magic/HarmonyOS version properties, model and build fingerprint.
- Fastboot: read getvar variables with getvar all; reboot system/bootloader/recovery only.
- USB composite/fastboot devices may enumerate under VID 12D1 (Huawei).
- Native experimental 'FRP erase via user-supplied VCOM loader' opens a COM port, uploads local user-supplied xloader/fastboot images using the clean-room frame/CRC/ACK protocol, waits for Fastboot, then runs fastboot erase frp. Gates: CONFIRM + ERASE_FRP. No Kirin_*.uhl or bootloader binaries are bundled/downloaded; the fused .uhl format remains unsupported until specified. Requires authorized hardware validation.
- Huawei update/dload mode, firmware flashing and bootloader unlock code generation remain unsupported in this scaffold.
- Bootloader unlock boundary: legacy Huawei devices may require a vendor-issued unlock code (fastboot oem unlock <code>); no unlock code/token is generated or bypassed. Kirin factory/test-point exploit tooling beyond the user-supplied xloader/fastboot VCOM flow is out of scope. Qualcomm-based Huawei variants (e.g. P8 Lite ALE-L04) are serviced through the Qualcomm page when authorized.
- The external UltimateHST fallback launcher has been removed; unsupported vendor-specific workflows are not implemented.
- Only service devices you own or are authorized to repair."""
    def __init__(self, settings, vcom_transport_factory=None, fastboot_factory=None):
        super().__init__(settings)
        self.vcom_transport_factory = vcom_transport_factory
        self.fastboot_factory = fastboot_factory

    def _fastboot(self) -> FastbootClient:
        if self.fastboot_factory is not None:
            return self.fastboot_factory(self.settings)
        return super()._fastboot()

    def _make_vcom_transport(self, port: str):
        if self.vcom_transport_factory is not None:
            return self.vcom_transport_factory(self.settings)
        return SerialHisiVcomTransport(port)

    def operations(self) -> list[OperationSpec]:
        return super().operations() + [
            OperationSpec(
                "frp_erase_vcom",
                "FRP erase via user-supplied VCOM loader (experimental)",
                "Open a COM port, upload user-supplied local xloader/fastboot images using the clean-room "
                "HiSilicon VCOM frame/CRC/0xAA-ACK protocol, wait for Fastboot, then run fastboot erase frp. "
                "Requires CONFIRM + ERASE_FRP. No vendor loader/.uhl binaries are bundled or downloaded; "
                "fused .uhl format is unsupported. Hardware validation pending.",
                self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE,
                requires_confirmation=True, experimental=True),
        ]

    def match_adb(self, props: dict[str, str]) -> bool:
        manuf = (props.get("ro.product.manufacturer") or "").lower()
        brand = (props.get("ro.product.brand") or "").lower()
        if "huawei" in manuf or "honor" in manuf or "huawei" in brand or "honor" in brand:
            return True
        return bool(props.get("ro.build.version.emui") or props.get("ro.build.version.magic")
                    or props.get("ro.build.version.harmony") or props.get("hw_sc.build.platform.version"))

    @staticmethod
    def _parse_vcom_addr(raw: str, label: str) -> int:
        text = (raw or "").strip()
        if not text:
            raise ValueError(f"{label} is required (e.g. 0xF9800800).")
        try:
            value = int(text, 0)
        except ValueError as exc:
            raise ValueError(f"Invalid {label}: {text!r}") from exc
        if value < 0 or value > 0xFFFFFFFF:
            raise ValueError(f"{label} is out of 32-bit range.")
        return value

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def _prepare_vcom_images(self, ctx: OperationContext) -> tuple[list[dict], str]:
        loader_raw = ctx.get("loader").strip().strip('"')
        if not loader_raw:
            return [], "A user-supplied xloader/loader image file is required (loader=<path>)."
        try:
            loader_addr = self._parse_vcom_addr(ctx.get("loader_addr"), "loader_addr")
        except ValueError as exc:
            return [], str(exc)
        specs = [("loader", loader_raw, loader_addr, ctx.get("loader_sha256"))]
        fastboot_raw = ctx.get("fastboot_image").strip().strip('"')
        if fastboot_raw:
            try:
                fastboot_addr = self._parse_vcom_addr(ctx.get("fastboot_addr"), "fastboot_addr")
            except ValueError as exc:
                return [], str(exc)
            specs.append(("fastboot", fastboot_raw, fastboot_addr, ctx.get("fastboot_sha256")))
        elif ctx.get("fastboot_addr").strip():
            return [], "fastboot_image is required when fastboot_addr is supplied."
        entries: list[dict] = []
        for role, raw, addr, expected_raw in specs:
            path = Path(raw).expanduser()
            if not path.is_file():
                return [], f"VCOM {role} image not found: {raw}"
            try:
                size = path.stat().st_size
                actual = self._sha256_file(path)
            except OSError as exc:
                return [], f"Could not read VCOM {role} image: {exc}"
            if size <= 0:
                return [], f"VCOM {role} image is empty: {raw}"
            expected = (expected_raw or "").strip().lower()
            if expected:
                if not re.fullmatch(r"[0-9a-f]{64}", expected):
                    return [], f"{role}_sha256 must be a 64-character SHA-256 hex digest."
                if actual != expected:
                    return [], (
                        f"VCOM {role} image SHA-256 mismatch: expected {expected}, got {actual}.")
            entries.append({
                "role": role, "path": str(path), "address": addr, "address_hex": f"0x{addr:08X}",
                "bytes": size, "sha256": actual, "expected_sha256": expected,
            })
        return entries, ""

    def _op_frp_erase_vcom(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: pass confirm=CONFIRM after reviewing the Huawei VCOM FRP erase warning.")
        token = ctx.get("erase_token", "").strip().upper()
        if token != "ERASE_FRP":
            return OperationResult.failure(
                "Typed confirmation token required: set erase_token=ERASE_FRP to erase the FRP partition.")
        port = ctx.get("port").strip()
        if not port:
            return OperationResult.failure("A VCOM COM port is required (port=COMx).")
        entries, err = self._prepare_vcom_images(ctx)
        if err:
            return OperationResult.failure(err)
        serial_in = ctx.get("serial").strip()
        try:
            wait_timeout = float(ctx.get("wait_timeout", "30") or 30)
        except ValueError:
            return OperationResult.failure("wait_timeout must be a number of seconds.")
        plan = {
            "port": port,
            "images": [{k: v for k, v in e.items() if k != "expected_sha256"} for e in entries],
            "serial": serial_in or "<first Fastboot device>",
            "wait_timeout": wait_timeout,
            "erase_token_ok": True,
            "steps": ["open VCOM COM port", "upload user-supplied images via frame/CRC/ACK protocol",
                      "wait for Fastboot device", "run fastboot erase frp"],
        }
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: Huawei VCOM FRP erase plan prepared; no COM or Fastboot access performed.", plan)
        transport = None
        uploaded: list[dict] = []
        try:
            transport = self._make_vcom_transport(port)
            transport.open()
            uploader = HisiVcomUploader(
                transport, log=ctx.log, progress=ctx.progress, cancel=ctx.cancelled)
            for entry in entries:
                info = uploader.upload_image(
                    entry["path"], entry["address"], role=entry["role"],
                    expected_sha256=entry["expected_sha256"])
                uploaded.append(info.to_dict())
                ctx.log(f"Uploaded VCOM {entry['role']}: {info.path} @ 0x{info.address:08X} "
                        f"({info.bytes} bytes, sha256={info.sha256})")
        except HisiVcomError as exc:
            return OperationResult.failure(f"Huawei VCOM upload failed: {exc}", plan)
        finally:
            if transport is not None:
                transport.close()
        fb = self._fastboot()
        serial = serial_in
        try:
            wait_fn = getattr(fb, "wait_for_device", None)
            if callable(wait_fn):
                serial = wait_fn(serial, timeout=wait_timeout)
            else:
                serials = fb.devices()
                if serial and serial not in serials:
                    serial = ""
                serial = serial or (serials[0] if serials else "")
            if not serial:
                return OperationResult.failure(
                    f"No Fastboot device appeared within {wait_timeout}s after VCOM upload. "
                    "Check the user-supplied loader images/addresses and cable; nothing was erased.",
                    {**plan, "uploaded": uploaded})
            unlocked, _ = fb.getvar(serial, "unlocked")
            ctx.log(f"Fastboot device {serial}: unlocked={unlocked or '?'}; erasing frp")
            res = fb.erase(serial, "frp")
            ok, err = fb.run_ok(res)
            data = {
                **plan, "uploaded": uploaded, "serial": serial, "unlocked": unlocked,
                "returncode": res.returncode, "output": res.output[:2000], "ok": ok,
            }
            if not ok:
                hint = ""
                if unlocked.strip().lower() in ("no", "false", "0", "locked"):
                    hint = " Bootloader reports unlocked=no; locked bootloaders usually reject erase commands."
                return OperationResult.failure(
                    f"Fastboot erase frp failed after VCOM upload: {err or res.output.strip()[:400] or 'unknown error'}.{hint}",
                    data)
            return OperationResult.success(
                f"Huawei VCOM upload complete and Fastboot erase frp completed on {serial}.", data)
        except Exception as exc:
            return OperationResult.failure(
                f"Huawei Fastboot FRP erase failed after VCOM upload: {exc}",
                {**plan, "uploaded": uploaded})

    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        if op_id == "frp_erase_vcom":
            return self._op_frp_erase_vcom(ctx)
        return super().run(op_id, ctx)
