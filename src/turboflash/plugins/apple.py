"""Apple plugin: native detection, SSH ramdisk, activation, sideload and bootra1n writer."""
from __future__ import annotations

import hashlib
import os
import re
import shlex
import shutil
import tempfile
import time
from dataclasses import asdict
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
from turboflash.core.paths import resource_path
from turboflash.core.process import ProcessResult, run_process
from turboflash.core.settings import Settings
from turboflash.core.trust import allow_unverified
from turboflash.device import apple_native, apple_unlock
from turboflash.device.apple import (
    deactivate_activation,
    get_irecovery_info,
    list_normal_udids,
    normalize_hex,
    read_idevice_info,
)
from turboflash.device.apple_activation import (
    ActivationRecordError,
    patch_mobilegestalt_plist,
    verify_activation_record,
)
from turboflash.device.apple_bypass import (
    DEFAULT_ACTIVATION_SERVER,
    DOWNLOADS_DB_REMOTE,
    DOWNLOADS_SHM_REMOTE,
    DOWNLOADS_WAL_REMOTE,
    ICLOUD_FIX_TARGET_PATH,
    PATCHED_PLIST_REMOTE,
    activation_state_is_activated,
    build_icloud_fix_db,
    build_icloud_fix_url,
    build_offline_payload_db,
    build_sliver_url,
    clean_id_value,
    load_patched_plist,
    patched_plist_key,
    plan_activation_bypass,
)
from turboflash.device.apple_icinfo import (
    DEFAULT_IC_INFO_PORT,
    IC_INFO_PATH,
    LocalICInfoServer,
    detect_lan_ip,
    load_ic_info_bytes,
)
from turboflash.device.apple_jailbreak import (
    CARBON_META,
    CYDIA_WEBVIEW_DEB_META,
    DOPAMINE_META,
    EVERPWN_META,
    PLUMESIGN_META,
    PRIMEPWN_META,
    JailbreakError,
    detect_jailbreak_apps,
    ensure_download,
    extract_primepwn_zip,
    inspect_deb,
    inspect_ipa,
    parse_plumesign_devices,
    plan_dfu,
    plan_jailbreak,
    verify_pinned_file,
)
from turboflash.device.apple_sliver import LocalSliverServer
from turboflash.device.windows import (
    get_apple_dfu_driver_status,
    get_dfu_pnp_info,
    is_admin,
    wait_seconds,
)
from turboflash.plugins.base import Plugin
from turboflash.usb.writer import (
    UsbDisk,
    enumerate_usb_disks,
    validate_iso,
    write_iso,
)

RAMDISK_PRODUCTS: dict[str, dict[str, Any]] = {
    "iPhone7,2": {"name": "iPhone 6", "board": "n61AP", "model": "n61ap", "cpid": "0x7000", "a7": False},
    "iPad4,4": {"name": "iPad mini 2 (Wi-Fi)", "board": "J85AP", "model": "j85ap", "cpid": "0x8960", "a7": True},
    "iPad4,5": {"name": "iPad mini 2 (Cellular)", "board": "J86AP", "model": "j86ap", "cpid": "0x8960", "a7": True},
    "iPad4,6": {"name": "iPad mini 2 (Cellular)", "board": "J87AP", "model": "j87ap", "cpid": "0x8960", "a7": True},
}
MODEL_TO_PRODUCT = {v["model"]: k for k, v in RAMDISK_PRODUCTS.items()}
RAMDISK_FILES = ["iBSS.img4", "iBEC.img4", "devicetree.img4", "ramdisk.img4",
                 "trustcache.img4", "kernelcache.img4", "logo.img4"]
DFU_HWID = r"USB\VID_05AC&PID_1227"
PWND_RE = re.compile(r"PWND:\[([^\]]+)\]|PWND:(\S+)", re.IGNORECASE)


def extract_pwnd(text: str) -> bool:
    if not text:
        return False
    m = PWND_RE.search(text)
    return bool(m and (m.group(1) or m.group(2)))


def resolve_product(info: dict[str, str], requested: str = "") -> str:
    """Resolve a supported ramdisk product type from native DFU info."""
    if requested:
        return requested if requested in RAMDISK_PRODUCTS else ""
    product = (info.get("PRODUCT") or "").strip()
    if product in RAMDISK_PRODUCTS:
        return product
    model = (info.get("MODEL") or "").strip().lower()
    if model in MODEL_TO_PRODUCT:
        return MODEL_TO_PRODUCT[model]
    cpid = normalize_hex(info.get("CPID", ""), 4)
    if cpid == "0x7000":
        return "iPhone7,2"
    return ""


class ApplePlugin(Plugin):
    id = "apple"
    name = "Apple"
    description = "checkm8 SSH ramdisk, normal-mode info, activation/iCloud, sideload/jailbreak orchestration, A4-A6 DFU handling, and bootra1n USB media."

    def __init__(self, settings: Settings, device_factory=None):
        super().__init__(settings)
        self.device_factory = device_factory
        self._iproxy_proc: Any = None
        self._iproxy_port: int = 2222

    # ------------------------------------------------------------------ ops
    def operations(self) -> list[OperationSpec]:
        return [
            OperationSpec("device_info",
                          "Read normal-mode info",
                          "Read lockdown values (model, iOS version, serial, activation state) from a paired normal-mode device.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("prepare_dfu_driver",
                          "Prepare Apple DFU driver (libusbK)",
                          "Run the bundled verified driver staging step once (trusts the bundled certificate, stages the libusbK DFU driver package and saves the Apple WinUSB INF). Requires Administrator; no device needs to be connected.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True),
            OperationSpec("ramdisk_boot",
                          "Boot checkm8 SSH ramdisk",
                          "Native USB/DFU flow: DFU detection, checkm8 pwn, image uploads/commands, usbmux SSH tunnel and SSH wait. Requires Administrator. Supported: iPhone 6 and iPad mini 2 with user-supplied ramdisk images.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("ssh_command",
                          "Run ramdisk SSH command",
                          "Run a command on 127.0.0.1:<port> as root/alpine via the ramdisk SSH tunnel. Shortcuts: mount, reboot.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("activation_deactivate",
                          "Deactivate activation (owner-authorized)",
                          "Start Apple's mobileactivation service natively over usbmux/lockdown and send DeactivateRequest. Destructive/high-risk: only for devices you own or are authorized to service. No remote activation endpoints.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("activation_bypass",
                          "Bypass activation lock (offline A5 / local A4 sliver)",
                          "Offline A5 flow: iOS 8.0-10.2.1/10.3-10.3.4 builds a local downloads.28.sqlitedb pointing at /private/var/mobile/Media/Downloads/patched.plist and pushes it plus the per-ProductType/BuildVersion patched.plist over native AFC (no remote payload server), reboots 2x/1x and verifies MobileGestalt ShouldHactivate. iOS 6.0-7.1.2 uses native A4 activation against a built-in localhost sliver.php server (or an explicit service_url override). Optional chained iCloud fix template still uses the configured service. Owner-authorized devices only.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("icloud_fix",
                          "Fix iCloud record (payload.sql)",
                          "Read UniqueChipID/UniqueDeviceID natively, render the bundled MIT iCloud-fix SQL template with <service>/checkm8wifi.php?ucid=..&udid=.. and target IC-Info.sisv, build downloads.28.sqlitedb, push over native AFC, clear -shm/-wal and reboot. Defaults to the built-in local checkm8wifi.php backend serving a 1140-byte IC-Info.sisv from an activation record or bundled static record; explicit service_url uses an external backend. Owner-authorized devices only.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("activation_status",
                          "Read activation state + ShouldHactivate (Mode B)",
                          "Read-only view of lockdownd ActivationState, MobileGestalt ShouldHactivate and effective activated state (Mode B). Optionally validate a user-supplied activation_record.plist against the connected device UDID/serial.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("activation_record_verify",
                          "Verify activation record / export IC-Info.sisv",
                          "Read-only helper for a user-supplied activation_record.plist: validate required keys, AccountTokenSignature over AccountToken with AccountTokenCertificate (RSA/SHA-1), device UDID/serial match, certificate expiry/not-before and X.509 chain against a user-supplied trusted root (root_cert), and derive the 1140-byte IC-Info.sisv from FairPlayKeyData (optional export for icloud_fix). Without a trusted root the record is not marked valid. Does not sign, install or modify records; Mode B (MobileGestalt ShouldHactivate + offline A5 payload) is the supported activation path.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("mobilegestalt_patch",
                          "Patch MobileGestalt plist (Mode B ShouldHactivate)",
                          "Mode B local plist transform: set CacheExtra[a6vjPkzcRjrsXmniFsm0dg]=true (ShouldHactivate) in a MobileGestalt cache file and write a binary plist copy for root/SSH ramdisk deployment.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("unlock_status",
                          "Unlock flow status (Path A checkm8 / Path B session)",
                          "Read-only unlock plan ported from tr4mpass: probe a DFU or normal-mode Apple device, resolve chip CPID/ECID/name, checkm8 vulnerability, auto-selected or forced path (Path A checkm8 for A5-A11 in DFU; Path B identity manipulation + session activation for A12+ in DFU), PWND state and cellular/WiFi signal info.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("unlock_flow",
                          "Run unlock flow (Path A checkm8 / Path B session)",
                          "Owner-authorized activation-lock unlock pipeline ported from tr4mpass. Path A (A5-A11 in DFU): native checkm8 exploit + PWND verify, iBSS/iBEC/DeviceTree/TrustCache/ramdisk upload + bootx, SSH rw mount/AFMI patch/mobileactivationd replacement, activation record build/submit, AFC2 deletescript cleanup (Setup.app rename, purplebuddy, record/cache purge) and activation verification. Path B (A12+ in DFU): DFU_ABORT to recovery, serial PWND marker via iBoot setenv/saveenv, reboot to normal iOS, signal detection, drmHandshake (offline local or online Albert), CreateTunnel1ActivationInfoRequest, A12+ record submit via HandleActivationInfoWithSessionRequest, deletescript cleanup and verification. Requires CONFIRM.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("online_activate",
                          "Online activation via Albert (--activate-only)",
                          "Owner-authorized online activation flow from tr4mpass: session info, online drmHandshake and deviceActivation requests to albert.apple.com, then HandleActivationInfoWithSessionRequest and activation-state verification. Contacts Apple activation endpoints; requires CONFIRM.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("probe_albert",
                          "Probe Albert drmHandshake (IngestBody dump)",
                          "Read-only probe: decodes CollectionBlob/IngestBody from the device session info, reports HandshakeRequestMessage size, POSTs the session info to Albert drmHandshake (no deviceActivation) and reports the response keys.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, experimental=True),
            OperationSpec("fetch_tools",
                          "Fetch pinned jailbreak/sideload tools",
                          "Download pinned external tools into the local Apple tools folder: PlumeSign v2.7.3 (MIT, Apple-ID IPA signing), primepwn Windows release (GPL-3.0, A4 BootROM pwn + pwned A5/A6 image upload), Cydia Webview Modifier deb (MIT), and Dopamine v3.0.13 IPA (MIT, rootless semi-untethered iOS 15+ jailbreak). Nothing is bundled; files are SHA-256/size verified before use.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE),
            OperationSpec("sideload_ipa",
                          "Sideload IPA (sign + install)",
                          "Inspect an IPA, optionally sign it with PlumeSign using the configured Apple ID account/device registration, then install it natively through AFC staging + installation_proxy. Signed IPAs can be installed directly. Dry-run supported; requires CONFIRM.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("jailbreak_status",
                          "Jailbreak / untether status",
                          "Read-only: read device type/iOS/activation state, recommend a matching jailbreak/untether method (Dopamine for iOS 15+, Carbon/EverPwnage for 32-bit iOS 7.0-9.3.6, aquila/g1lbertJB for iOS 5/6, Socket/MeridianFix for iOS 10, p0insettia plus for iPhone5 10.3.4), and check common jailbreak/untether/OpenSSH/Cydia/rootless /var/jb artifacts over USB SSH when available.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("jailbreak_prepare",
                          "Prepare jailbreak + untether (Dopamine / Carbon / EverPwnage)",
                          "Confirm-gated orchestration: for iOS 15+ supported devices fetches/verifies the pinned Dopamine v3.0.13 IPA (or local ipa_path), signs with PlumeSign when needed and sideloads it, then guides opening Dopamine on the device and tapping Jailbreak (rootless semi-untethered); for 32-bit iOS 8.0-9.3.6 recommends/guides Carbon web jailbreak in device Safari (http://carbon.sep.lol/, no sideload/MIS verification; iocaste untether from Cydia on 9.3.5/9.3.6); for iOS 7.x fetches/verifies EverPwnage v2.0.3 IPA (or local ipa_path), signs with PlumeSign when needed and sideloads it. Explicit method=everpwnage remains available with an iOS 9 verification warning.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("dfu_status",
                          "DFU pwn plan (A4/A5/A6)",
                          "Read-only DFU/recovery status over native USB: CPID/model/PWND state, SoC family, pwn method (primepwn for A4-era, external checkm8-a5 hardware for A5/A5X/A6, checkm8 for A7+), and primepwn availability.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("dfu_pwn",
                          "Pwn DFU (primepwn / checkm8-a5)",
                          "Confirm-gated DFU pwn handling: runs primepwn from the PC for A4-era BootROM devices; for A5/A5X/A6 verifies already-pwned DFU (e.g. after external checkm8-a5 RP2040/Pico hardware) and reports exact external-hardware guidance instead of attempting an impossible PC-only exploit; verifies PWND state.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("dfu_send_image",
                          "Send image to pwned DFU device",
                          "Confirm-gated upload of a local iBSS/iBEC/DFU image to an already-pwned A5/A6/A4 DFU device using pinned primepwn (handles A5/A6 unpacked iBSS upload sequence). Requires a pwned DFU device (PWND reported).",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("deb_install",
                          "Install Cydia tweak (.deb over SSH)",
                          "Confirm-gated optional tweak installation: inspect a local .deb (or preset cydia-webview, fetched pinned from the CydiaWebviewModifier release), connect to root@127.0.0.1:<ssh_port> with OpenSSH on a jailbroken device, upload to /tmp and run dpkg -i. Can optionally respring SpringBoard.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("iso_verify",
                          "Verify bootra1n ISO",
                          "Check ISO size, pinned SHA-256, MBR signature and ISO9660 layout for the configured bootra1n image.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("usb_write",
                          "Write bootra1n ISO to USB",
                          "Raw-write the verified hybrid ISO to a physical USB disk, then read back and verify SHA-256. Destructive: requires Administrator and typed confirmation.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True),
        ]

    # -------------------------------------------------------------- helpers
    def _usb_dll_dirs(self) -> list[str]:
        try:
            return self.settings.usb_dll_dirs()
        except Exception:
            return []

    def _native_required(self, ctx: OperationContext, *keys: str) -> None:
        # All Apple helper operations are native; retained as a no-op extension point.
        for key in keys:
            ctx.log(f"Native backend: {key} (no external helper pin required).")

    def _probe_dfu(self, timeout: float = 8.0, cancel=None) -> dict[str, str]:
        if cancel is not None and cancel():
            return {}
        return get_irecovery_info(None, timeout=timeout, cancel=cancel)

    def _probe_pwnd(self, timeout: float = 8.0) -> bool:
        info = self._probe_dfu(timeout=timeout)
        if info and any(info.get(k) for k in ("PWND",)):
            return True
        pnp = get_dfu_pnp_info()
        return bool(pnp and extract_pwnd(pnp.get("instance_id", "")))

    def _normal_info(self) -> tuple[list[str], dict[str, str]]:
        udids = list_normal_udids(None)
        if not udids:
            return [], {}
        return udids, read_idevice_info(None, None, udid=udids[0])

    def detect(self) -> list[DeviceSummary]:
        results: list[DeviceSummary] = []
        dfu = self._probe_dfu(timeout=6)
        if dfu:
            raw_mode = (dfu.get("MODE") or "DFU").upper()
            mode = DeviceMode.DFU if raw_mode == "DFU" else (
                DeviceMode.APPLE_RECOVERY if "RECOVERY" in raw_mode else DeviceMode.UNKNOWN)
            label = dfu.get("PRODUCT") or dfu.get("MODEL") or "Apple device"
            extra = []
            if dfu.get("CPID"):
                extra.append(f"CPID {dfu['CPID']}")
            if dfu.get("ECID"):
                extra.append(f"ECID {dfu['ECID']}")
            if dfu.get("PWND"):
                extra.append(f"PWND {dfu['PWND']}")
            summary = f"{raw_mode}: {label}" + (f" ({', '.join(extra)})" if extra else "")
            results.append(DeviceSummary(self.id, mode, summary, serial=dfu.get("ECID", ""),
                                         details={"transport": "usb", "info": dfu}))

        udids, info = self._normal_info()
        if udids:
            name = info.get("DeviceName") or info.get("ProductType") or udids[0]
            ver = info.get("ProductVersion", "")
            summary = f"Normal: {name}" + (f" (iOS {ver})" if ver else "") + (
                f" [ActivationState={info['ActivationState']}]" if info.get("ActivationState") else "")
            results.append(DeviceSummary(self.id, DeviceMode.NORMAL, summary,
                                         serial=info.get("UniqueDeviceID") or udids[0],
                                         details={"transport": "usb", "udids": udids, "info": info}))

        if not results:
            results.append(DeviceSummary(self.id, DeviceMode.NONE,
                                         "No Apple DFU/recovery/normal-mode devices detected."))
        return results

    # --------------------------------------------------------- ramdisk flow
    def _wait_for_dfu(self, ctx: OperationContext, timeout: float) -> dict[str, str]:
        deadline = time.monotonic() + timeout
        ctx.log(f"Waiting up to {int(timeout)}s for an Apple DFU device...")
        while time.monotonic() < deadline:
            if ctx.cancelled():
                raise RuntimeError("Cancelled while waiting for DFU.")
            info = self._probe_dfu(timeout=6, cancel=ctx.cancelled)
            if info:
                return info
            wait_seconds(2, ctx.cancelled)
        raise RuntimeError("No device in DFU/recovery mode (timed out).")

    def _switch_to_libusbk(self, ctx: OperationContext) -> None:
        ctx.log("Native USB transport active (no external DFU driver switch needed).")

    def _switch_to_apple_winusb(self, ctx: OperationContext) -> None:
        ctx.log("Native USB transport active (no Apple WinUSB handoff helper needed).")

    def _invoke_pwn(self, ctx: OperationContext, timeout: float = 75.0) -> None:
        ctx.log("Running native checkm8 DFU pwn...")
        if ctx.cancelled():
            raise RuntimeError("Cancelled during checkm8 pwn.")
        try:
            ok = apple_native.native_dfu_pwn(self._usb_dll_dirs(), progress_cb=ctx.log, timeout=timeout)
        except Exception as exc:
            raise RuntimeError(str(exc)) from exc
        if not ok:
            deadline = time.monotonic() + min(timeout, 15.0)
            while time.monotonic() < deadline:
                if self._probe_pwnd(timeout=3):
                    ok = True
                    break
                if not wait_seconds(1, ctx.cancelled):
                    raise RuntimeError("Cancelled during checkm8 pwn.")
        if not ok:
            raise RuntimeError("Native checkm8 pwn did not result in a PWND device. Re-enter DFU and retry.")
        ctx.log("Device is pwned (PWND detected).")

    def _upload_file(self, ctx: OperationContext, path: str, timeout: float = 60.0) -> None:
        if not Path(path).is_file():
            raise RuntimeError(f"Image file not found: {path}")

        def _progress(pct: float) -> None:
            if pct >= 100.0 or int(pct) % 25 == 0:
                ctx.log(f"Uploading {Path(path).name}: {pct:.1f}%")

        try:
            apple_native.native_dfu_upload(path, self._usb_dll_dirs(), progress_cb=_progress, timeout=timeout)
        except Exception as exc:
            raise RuntimeError(f"Native DFU upload failed for {Path(path).name}: {exc}") from exc
        ctx.log(f"Uploaded {Path(path).name} (100.0%)")

    def _send_irecovery_cmd(self, ctx: OperationContext, command: str, ignore_errors: bool = False,
                            timeout: float = 20.0) -> None:
        try:
            apple_native.native_dfu_command(command, self._usb_dll_dirs(), timeout=timeout)
        except Exception as exc:
            if ignore_errors:
                ctx.log(f"Native recovery command '{command}' reported an error (ignored): {exc}")
                return
            raise RuntimeError(f"Native recovery command '{command}' failed: {exc}") from exc
        ctx.log(f"Recovery command OK: {command}")

    # -------------------------------------------------------------- SSH tunnel
    def _start_iproxy(self, ctx: OperationContext, port: int) -> Any:
        try:
            proxy = apple_native.native_start_ssh_tunnel(port, log_cb=ctx.log)
        except Exception as exc:
            raise RuntimeError(f"Could not start native usbmux tunnel: {exc}") from exc
        self._iproxy_proc = proxy
        self._iproxy_port = port
        ctx.log(f"Started native usbmux tunnel on 127.0.0.1:{port} (device port 22).")
        return proxy

    def _stop_iproxy(self) -> None:
        proxy = self._iproxy_proc
        if proxy is not None:
            try:
                proxy.stop()
            except Exception:
                pass
        self._iproxy_proc = None

    @staticmethod
    def _ssh_connect(port: int, timeout: float = 4.0):
        # paramiko<4 is pinned in pyproject: iOS 9's OpenSSH 6.7 only offers
        # legacy ssh-rsa host keys, which paramiko 5.x no longer negotiates.
        import paramiko

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect("127.0.0.1", port=port, username="root", password="alpine",
                       timeout=timeout, banner_timeout=timeout, auth_timeout=timeout,
                       look_for_keys=False, allow_agent=False)
        return client

    def _test_ssh(self, port: int, timeout: float = 4.0) -> bool:
        client = None
        try:
            client = self._ssh_connect(port, timeout)
            return True
        except Exception:
            return False
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    def _run_ssh(self, port: int, command: str, timeout: float = 30.0) -> tuple[int, str, str]:
        client = self._ssh_connect(port, timeout=6.0)
        try:
            _stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            out = stdout.read().decode("utf-8", errors="replace") if stdout else ""
            err = stderr.read().decode("utf-8", errors="replace") if stderr else ""
            rc = stdout.channel.recv_exit_status() if stdout is not None else -1
            return int(rc), out, err
        finally:
            try:
                client.close()
            except Exception:
                pass

    # --------------------------------------------------------------- actions
    def _op_device_info(self, ctx: OperationContext) -> OperationResult:
        udids, info = self._normal_info()
        if not udids:
            return OperationResult.failure("No normal-mode Apple device found over usbmux.")
        data = {"udids": udids, "info": info, "backend": "native-usbmux-lockdown"}
        summary = ", ".join(f"{k}={v}" for k, v in info.items()) or "device paired but no values returned"
        return OperationResult.success(f"Normal-mode device info: {summary}", data)

    def _op_ramdisk_boot(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM to start the ramdisk boot flow.")
        requested = ctx.get("product", "").strip()
        skip_pwn = ctx.get("skip_pwn", "").strip().lower() in {"1", "true", "yes", "on"}
        pwn_only = ctx.get("pwn_only", "").strip().lower() in {"1", "true", "yes", "on"}
        try:
            ssh_port = int(ctx.get("ssh_port") or 2222)
            wait_dfu_timeout = float(ctx.get("wait_dfu") or 180)
            boot_timeout = float(ctx.get("boot_timeout") or 150)
        except ValueError:
            return OperationResult.failure("Invalid numeric timeout/port value.")
        ramdisk_dir = self.settings.apple_ramdisk_dir

        # Local preflight checks (also usable as dry-run plan).
        if requested and requested not in RAMDISK_PRODUCTS:
            return OperationResult.failure(f"Unsupported product '{requested}'. Supported: {', '.join(RAMDISK_PRODUCTS)}")
        admin = is_admin()
        driver = get_apple_dfu_driver_status()
        driver_msg = "Native Apple USB/DFU transport (PyUSB); no external driver staging helper is required."
        ctx.log(driver_msg)
        if ctx.dry_run:
            msg = "Dry run: ramdisk boot preflight passed" + ("" if admin else " (NOTE: Administrator rights required for real run)")
            return OperationResult.success(
                msg,
                {"product": requested or "auto", "skip_pwn": skip_pwn, "ssh_port": ssh_port,
                 "helpers_ok": True, "is_admin": admin, "ramdisk_dir": ramdisk_dir,
                 "driver_staged": True, "driver": driver, "backend": "native-usb"})
        if not admin:
            return OperationResult.failure("Administrator rights are required for USB reset and checkm8 boot.")

        started_iproxy = False
        try:
            ctx.progress(5, "Waiting for DFU device")
            info = self._wait_for_dfu(ctx, wait_dfu_timeout)
            ctx.log(f"DFU device: PRODUCT={info.get('PRODUCT')} MODEL={info.get('MODEL')} CPID={info.get('CPID')} "
                    f"ECID={info.get('ECID')} PWND={info.get('PWND')}")
            detected = resolve_product(info)
            if not detected and not requested:
                return OperationResult.failure(
                    f"Could not determine a supported product from DFU (PRODUCT={info.get('PRODUCT')!r}, "
                    f"MODEL={info.get('MODEL')!r}, CPID={info.get('CPID')!r}). Select a product explicitly.")
            product = requested or detected
            if product not in RAMDISK_PRODUCTS:
                return OperationResult.failure(f"Unsupported product '{product}'. Supported: {', '.join(RAMDISK_PRODUCTS)}")
            if requested and detected and requested != detected:
                ctx.log(f"WARNING: selected ramdisk '{requested}' but DFU reports '{detected}'. Continuing because {requested} was explicitly selected.")
            d = RAMDISK_PRODUCTS[product]
            if info.get("MODEL") and info["MODEL"].lower() != d["model"]:
                ctx.log(f"WARNING: expected board {d['model']}, DFU reports {info['MODEL']}.")
            cpid = normalize_hex(info.get("CPID", ""), 4)
            if cpid and cpid != d["cpid"]:
                return OperationResult.failure(f"CPID mismatch: {product} needs {d['cpid']}, but device reports {cpid}. Aborting.")

            ramdisk_path = self.settings.ramdisks_root / product
            missing = [f for f in RAMDISK_FILES if not (ramdisk_path / f).is_file()]
            if missing:
                return OperationResult.failure(f"Ramdisk files missing in {ramdisk_path}: {', '.join(missing)}")

            mode_dfu = (info.get("MODE") or "DFU").upper() == "DFU"
            if mode_dfu and not skip_pwn and not info.get("PWND"):
                ctx.progress(12, "Preparing DFU USB transport")
                self._switch_to_libusbk(ctx)
                if not wait_seconds(2, ctx.cancelled):
                    return OperationResult.failure("Cancelled.")
            if skip_pwn and not info.get("PWND"):
                ctx.log("SkipPwn set, but device does not report PWND. Boot may fail.")
            elif info.get("PWND"):
                ctx.log(f"Device is already pwned in DFU (PWND={info.get('PWND')}); skipping pwn stage.")
            else:
                ctx.progress(20, "Running checkm8 exploit")
                self._invoke_pwn(ctx)

            if mode_dfu:
                ctx.progress(28, "Refreshing DFU transport")
                self._switch_to_apple_winusb(ctx)
                if not wait_seconds(2, ctx.cancelled):
                    return OperationResult.failure("Cancelled.")
                ire = None
                for _ in range(15):
                    ire = self._probe_dfu(timeout=5)
                    if ire and (ire.get("MODE", "DFU").upper() == "DFU"):
                        break
                    if not wait_seconds(1, ctx.cancelled):
                        return OperationResult.failure("Cancelled.")
                if not ire:
                    return OperationResult.failure("Native USB transport cannot see the DFU device after pwn.")
                ctx.log(f"Native USB sees DFU: PRODUCT={ire.get('PRODUCT')} MODEL={ire.get('MODEL')} CPID={ire.get('CPID')} PWND={ire.get('PWND')}")

            if pwn_only:
                return OperationResult.success("Pwn completed (pwn_only). Device remains in pwned DFU mode.", {"product": product})

            ctx.log(f"Booting SSH ramdisk for {product} ({d['name']}) from {ramdisk_path}")
            ctx.progress(35, "Uploading iBSS/iBEC")
            self._upload_file(ctx, str(ramdisk_path / "iBSS.img4"))
            if not wait_seconds(2, ctx.cancelled):
                return OperationResult.failure("Cancelled.")
            self._upload_file(ctx, str(ramdisk_path / "iBEC.img4"))
            if not wait_seconds(4 if d["a7"] else 10, ctx.cancelled):
                return OperationResult.failure("Cancelled.")
            try:
                self._upload_file(ctx, str(ramdisk_path / "logo.img4"), timeout=30)
                self._send_irecovery_cmd(ctx, "setpicture 0x1", ignore_errors=True)
            except Exception as exc:
                ctx.log(f"Logo step skipped: {exc}")
            if not wait_seconds(1, ctx.cancelled):
                return OperationResult.failure("Cancelled.")
            ctx.progress(50, "Uploading ramdisk")
            self._upload_file(ctx, str(ramdisk_path / "ramdisk.img4"), timeout=240)
            self._send_irecovery_cmd(ctx, "ramdisk")
            if not wait_seconds(1, ctx.cancelled):
                return OperationResult.failure("Cancelled.")
            ctx.progress(65, "Uploading device tree and kernel")
            self._upload_file(ctx, str(ramdisk_path / "devicetree.img4"))
            self._send_irecovery_cmd(ctx, "devicetree")
            if not wait_seconds(1, ctx.cancelled):
                return OperationResult.failure("Cancelled.")
            self._upload_file(ctx, str(ramdisk_path / "trustcache.img4"))
            self._send_irecovery_cmd(ctx, "firmware")
            if not wait_seconds(1, ctx.cancelled):
                return OperationResult.failure("Cancelled.")
            self._upload_file(ctx, str(ramdisk_path / "kernelcache.img4"))
            self._send_irecovery_cmd(ctx, "bootx")
            ctx.log("Boot chain sent. Waiting for the ramdisk to start SSH...")

            ctx.progress(80, "Starting native SSH tunnel and waiting for SSH")
            self._start_iproxy(ctx, ssh_port)
            started_iproxy = True
            deadline = time.monotonic() + boot_timeout
            ready = False
            while time.monotonic() < deadline:
                if ctx.cancelled():
                    return OperationResult.failure("Cancelled while waiting for SSH.")
                if self._test_ssh(ssh_port, timeout=4):
                    ready = True
                    break
                wait_seconds(3, ctx.cancelled)
            if not ready:
                return OperationResult.failure(
                    f"SSH did not come up on 127.0.0.1:{ssh_port} within {int(boot_timeout)}s. "
                    f"Check the device screen, then retry with 'Run ramdisk SSH command' or re-run boot.")
            ctx.progress(100, "SSH ramdisk ready")
            self._iproxy_port = ssh_port
            return OperationResult.success(
                f"SSH ramdisk is up on 127.0.0.1:{ssh_port} (root/alpine).",
                {"product": product, "ssh_port": ssh_port, "ramdisk_dir": str(ramdisk_path)})
        except Exception as exc:
            if started_iproxy:
                self._stop_iproxy()
            return OperationResult.failure(str(exc))

    def _op_ssh_command(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM to run an SSH command.")
        command = ctx.get("command", "").strip()
        if not command:
            return OperationResult.failure("No SSH command provided.")
        shortcuts = {"mount": "/usr/bin/mount_filesystems", "reboot": "/sbin/reboot"}
        actual = shortcuts.get(command.lower(), command)
        try:
            port = int(ctx.get("ssh_port") or self._iproxy_port or 2222)
        except ValueError:
            return OperationResult.failure("Invalid ssh_port.")
        if ctx.dry_run:
            return OperationResult.success(f"Dry run: would run {actual!r} on root@127.0.0.1:{port}", {"command": actual, "port": port})
        started_here = False
        try:
            if not self._test_ssh(port, timeout=4):
                self._start_iproxy(ctx, port)
                started_here = True
                up = False
                for _ in range(3):
                    if self._test_ssh(port, timeout=4):
                        up = True
                        break
                    wait_seconds(2, ctx.cancelled)
                if not up:
                    self._stop_iproxy()
                    return OperationResult.failure(f"Cannot connect to root@127.0.0.1:{port}. Boot the ramdisk first.")
            rc, out, err = self._run_ssh(port, actual, timeout=45)
            data = {"command": actual, "port": port, "returncode": rc, "stdout": out, "stderr": err}
            message = out.strip() or err.strip() or f"Command exited with code {rc}."
            return OperationResult(rc == 0, message, data)
        except Exception as exc:
            if started_here:
                self._stop_iproxy()
            return OperationResult.failure(f"SSH command failed: {exc}")

    def _op_activation_deactivate(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: this is a destructive, owner-authorized operation. Pass confirm=CONFIRM.")
        if ctx.dry_run:
            return OperationResult.success("Dry run: would send mobileactivation DeactivateRequest on the connected normal-mode device.",
                                           {"backend": "native-mobileactivation"})
        ok, message, rc = deactivate_activation(
            udid=ctx.get("udid", "").strip() or None,
            binding_factory=getattr(self, "activation_binding_factory", None))
        data = {"returncode": rc, "backend": "native-mobileactivation"}
        return OperationResult(ok, message, data)

    # ------------------------------------------- activation-lock / iCloud fix
    @staticmethod
    def _ctx_flag(ctx: OperationContext, key: str, default: bool = False) -> bool:
        raw = ctx.get(key, "").strip().lower()
        if raw == "":
            return default
        return raw in {"1", "true", "yes", "on"}

    @staticmethod
    def _ctx_number(ctx: OperationContext, key: str, default: float, *, minimum: float | None = None) -> float:
        raw = ctx.get(key, "").strip()
        if raw == "":
            value = float(default)
        else:
            try:
                value = float(raw)
            except ValueError as exc:
                raise ValueError(f"Invalid {key}: {raw!r}") from exc
        if minimum is not None and value < minimum:
            value = minimum
        return value

    def _resolve_service_url(self, ctx: OperationContext) -> str:
        raw = ctx.get("service_url", "").strip()
        if raw:
            return raw
        default = str(self.settings.adv("apple_activation_server", DEFAULT_ACTIVATION_SERVER) or "")
        return default.strip() or DEFAULT_ACTIVATION_SERVER

    @staticmethod
    def _bypass_asset_path(*parts: str) -> Path:
        return resource_path("assets", "apple_bypass", *parts)

    def _plist_dir_override(self, ctx: OperationContext) -> str:
        return (ctx.get("plist_dir", "").strip()
                or str(self.settings.paths.get("patched_plist_dir", "") or "").strip())

    def _load_offline_plist(self, ctx: OperationContext, product_type: str,
                            build_version: str) -> bytes | None:
        override = self._plist_dir_override(ctx)
        archive = self._bypass_asset_path("patched_plists.zip")
        return load_patched_plist(
            product_type, build_version,
            plist_dir=override or None,
            archive_path=archive if archive.is_file() else None,
        )

    def _native_info_value(self, ctx: OperationContext, key: str, udid: str = "") -> str:
        try:
            values = apple_native.native_read_values([key], udid or None, timeout=20.0)
        except Exception as exc:
            ctx.log(f"Native lockdown read failed for {key}: {exc}")
            return ""
        value = str(values.get(key, "") or "").strip()
        return "" if "error" in value.lower() else value

    def _native_first_udid(self, ctx: OperationContext) -> str:
        try:
            udids = apple_native.native_list_udids(timeout=15.0)
        except Exception:
            udids = []
        if not udids:
            try:
                udids = list_normal_udids(None, timeout=15.0)
            except Exception:
                udids = []
        return udids[0] if udids else ""

    def _afc_remove_sidecars(self, ctx: OperationContext, afc: Any, udid: str) -> None:
        for remote in (DOWNLOADS_SHM_REMOTE, DOWNLOADS_WAL_REMOTE):
            try:
                removed = apple_native.native_afc_remove(udid, remote)
                ctx.log(f"AFC remove {remote}: {'removed' if removed else 'not present'}")
            except Exception as exc:
                ctx.log(f"Warning: AFC rm {remote} did not complete cleanly: {exc}")

    def _afc_put(self, ctx: OperationContext, afc: Any, udid: str, local_path: Path,
                 remote_path: str = DOWNLOADS_DB_REMOTE) -> None:
        try:
            apple_native.native_afc_put(udid, str(local_path), remote_path)
            ctx.log(f"AFC put {local_path.name} -> {remote_path}")
        except Exception as exc:
            hint = ""
            if any(token in str(exc).lower() for token in ("invalid hostid", "pair", "lockdown", "ssl")):
                hint = " Lockdown/AFC pairing error: reconnect or re-pair the device and retry."
            raise RuntimeError(f"Native AFC put {remote_path} failed: {exc}.{hint}".rstrip()) from exc

    def _afc_verify_present(self, ctx: OperationContext, afc: Any, udid: str,
                            required: tuple[str, ...] = ("downloads.28.sqlitedb",)) -> None:
        try:
            names = apple_native.native_afc_listdir(udid, "/Downloads")
        except Exception as exc:
            raise RuntimeError(f"Native AFC verification failed: {exc}") from exc
        lowered = {str(name).lower() for name in names}
        missing = [name for name in required if name.lower() not in lowered]
        if missing:
            raise RuntimeError(f"Native AFC verification failed: /Downloads missing {', '.join(missing)} "
                               f"(found: {', '.join(sorted(lowered)) or 'none'}).")
        ctx.log("Verified in /Downloads: " + ", ".join(required))

    def _diag_restart(self, ctx: OperationContext, diag: Any = None, udid: str | None = None) -> dict[str, str]:
        try:
            output = apple_native.native_diagnostics_restart(udid)
        except Exception as exc:
            raise RuntimeError(f"Native diagnostics restart failed: {exc}") from exc
        ctx.log(output)
        return {"output": output}

    @staticmethod
    def _sleep_ctx(ctx: OperationContext, seconds: float, label: str) -> bool:
        if seconds <= 0:
            return True
        ctx.log(f"{label} ({int(seconds)}s)...")
        return wait_seconds(seconds, ctx.cancelled)

    def _gestalt_should_hactivate(self, ctx: OperationContext, udid: str | None = None) -> tuple[bool, str]:
        try:
            activated, output = apple_native.native_gestalt_value(udid, "ShouldHactivate")
        except Exception as exc:
            ctx.log(f"Native diagnostics MobileGestalt query failed: {exc}")
            return False, ""
        return bool(activated), output

    def _poll_should_hactivate(self, ctx: OperationContext, udid: str | None, verify_wait: float,
                               attempts: int, interval: float) -> tuple[bool, bool, list[str]]:
        activated, output = self._gestalt_should_hactivate(ctx, udid)
        outputs = [output]
        if activated:
            return True, True, outputs
        if verify_wait > 0 and not self._sleep_ctx(ctx, verify_wait, "Waiting for activation services"):
            raise RuntimeError("Cancelled while waiting for activation services.")
        for attempt in range(1, attempts + 1):
            ctx.log(f"Checking activation ({attempt}/{attempts}) via native MobileGestalt ShouldHactivate")
            activated, output = self._gestalt_should_hactivate(ctx, udid)
            outputs.append(output)
            if activated:
                return True, False, outputs
            if attempt < attempts and interval > 0:
                if not self._sleep_ctx(ctx, interval, "Waiting before next activation check"):
                    raise RuntimeError("Cancelled while waiting before next activation check.")
        return False, False, outputs

    def _run_icloud_fix(self, ctx: OperationContext, *, service_url: str, disable_reboot: bool,
                        reboot_wait: float, ucid: str = "", udid: str = "",
                        local_backend: bool = False) -> OperationResult:
        template_path = self._bypass_asset_path("icloud_fix_payload.sql")
        try:
            template_text = template_path.read_text(encoding="utf-8")
        except OSError as exc:
            return OperationResult.failure(f"Could not read bundled iCloud-fix SQL template: {exc}")
        if "BACKEND_URL" not in template_text or "TARGET_PATH" not in template_text:
            return OperationResult.failure("Bundled iCloud-fix SQL template is missing BACKEND_URL or TARGET_PATH placeholders.")
        ucid_value = clean_id_value(ucid or ctx.get("ucid", ""))
        udid_value = clean_id_value(udid or ctx.get("udid", ""))
        if not ctx.dry_run:
            if not ucid_value:
                ucid_value = clean_id_value(self._native_info_value(ctx, "UniqueChipID"))
            if not udid_value:
                udid_value = clean_id_value(self._native_info_value(ctx, "UniqueDeviceID"))
            if not ucid_value or not udid_value:
                return OperationResult.failure(
                    "Failed to get Device IDs (UniqueChipID/UniqueDeviceID). Pass ucid/udid or connect a paired normal-mode device.")
        else:
            ucid_value = ucid_value or "<UCID>"
            udid_value = udid_value or "<UDID>"

        ic_info_bytes: bytes | None = None
        ic_info_source = ""
        local_port = DEFAULT_IC_INFO_PORT
        if local_backend:
            ic_info_file = (ctx.get("ic_info_file", "").strip()
                            or str(self.settings.adv("apple_ic_info_file", "") or "").strip())
            try:
                ic_info_bytes, ic_info_source = load_ic_info_bytes(ic_info_file or None)
            except Exception as exc:
                return OperationResult.failure(f"Could not load IC-Info.sisv source: {exc}")
            try:
                raw_port = ctx.get("local_port", "").strip()
                local_port = int(raw_port) if raw_port else self.settings.adv_int("apple_ic_info_port", DEFAULT_IC_INFO_PORT)
            except (TypeError, ValueError):
                return OperationResult.failure("Invalid local_port for the local IC-Info backend.")
            if not 1 <= local_port <= 65535:
                return OperationResult.failure("local_port must be between 1 and 65535.")
            if ctx.dry_run:
                service_url = f"http://{detect_lan_ip()}:{local_port}/"

        if ctx.dry_run:
            ic_url = build_icloud_fix_url(service_url, ucid_value, udid_value)
            data: dict[str, Any] = {
                "ucid": ucid_value, "udid": udid_value, "service_url": service_url, "url": ic_url,
                "target_path": ICLOUD_FIX_TARGET_PATH, "template": str(template_path),
                "remote_path": DOWNLOADS_DB_REMOTE, "reboot_wait": reboot_wait, "disable_reboot": disable_reboot,
                "local_backend": bool(local_backend),
            }
            if local_backend:
                data.update({"ic_info_source": ic_info_source, "ic_info_bytes": len(ic_info_bytes or b""),
                             "local_port": local_port})
            backend_msg = " via the built-in local checkm8wifi.php backend" if local_backend else ""
            return OperationResult.success(
                f"Dry run: would build downloads.28.sqlitedb from the bundled iCloud-fix template for UCID {ucid_value}/UDID {udid_value}"
                f"{backend_msg}, push it over native AFC to {DOWNLOADS_DB_REMOTE}, remove -shm/-wal and restart the device.",
                data)

        server: LocalICInfoServer | None = None
        if local_backend:
            try:
                server = LocalICInfoServer(ic_info_bytes or b"", port=local_port, log_cb=ctx.log).start()
            except Exception as exc:
                return OperationResult.failure(
                    f"Could not start local IC-Info backend on 0.0.0.0:{local_port}: {exc}")
            service_url = server.service_base()
            ctx.log(f"Local checkm8wifi.php backend ready at {service_url}{IC_INFO_PATH.lstrip('/')}")
            ctx.log(f"IC-Info.sisv source: {ic_info_source} ({len(ic_info_bytes or b'')} bytes)")

        ic_url = build_icloud_fix_url(service_url, ucid_value, udid_value)
        data = {
            "ucid": ucid_value, "udid": udid_value, "service_url": service_url, "url": ic_url,
            "target_path": ICLOUD_FIX_TARGET_PATH, "template": str(template_path),
            "remote_path": DOWNLOADS_DB_REMOTE, "reboot_wait": reboot_wait, "disable_reboot": disable_reboot,
            "local_backend": bool(local_backend),
        }
        if local_backend:
            data.update({"ic_info_source": ic_info_source, "ic_info_bytes": len(ic_info_bytes or b""),
                         "local_port": server.port if server else local_port})
        afc = None
        diag = None
        tmp_dir = tempfile.mkdtemp(prefix="turboflash_icloud_")
        try:
            db_path = Path(tmp_dir) / "downloads.28.sqlitedb"
            ctx.progress(40, "Building downloads.28.sqlitedb from payload.sql")
            build_icloud_fix_db(template_path, db_path, ic_url, ICLOUD_FIX_TARGET_PATH)
            ctx.log(f"Built {db_path.name} ({db_path.stat().st_size} bytes) for {ic_url}")
            ctx.progress(45, "Pushing downloads.28.sqlitedb via AFC")
            self._afc_put(ctx, afc, udid_value, db_path)
            self._afc_remove_sidecars(ctx, afc, udid_value)
            ctx.progress(55, "Restarting device")
            self._diag_restart(ctx, diag, udid=udid_value)
            if not self._sleep_ctx(ctx, reboot_wait, "Waiting after iCloud-fix reboot"):
                return OperationResult.failure("Cancelled while waiting after iCloud-fix reboot.", data)
            restarts = 1
            if not disable_reboot:
                if not self._sleep_ctx(ctx, 2.0, "Waiting before final reboot"):
                    return OperationResult.failure("Cancelled before final reboot.", data)
                ctx.progress(90, "Final reboot")
                self._diag_restart(ctx, diag)
                restarts += 1
            data["restarts"] = restarts
            if server is not None:
                data["ic_info_requests"] = server.request_count
                data["ic_info_requests_detail"] = list(server.requests)
                if server.request_count == 0:
                    return OperationResult.failure(
                        "iCloud fix payload was pushed and device restarted, but the local checkm8wifi.php backend "
                        f"received 0 requests on port {server.port}. Check that the device is on the same Wi-Fi/LAN "
                        "and Windows Firewall allows inbound TCP connections to this port.", data)
            ctx.progress(100, "iCloud fix complete")
            suffix = "final reboot skipped" if disable_reboot else f"{restarts} restart(s)"
            backend_note = (f"; local backend served IC-Info.sisv {server.request_count} time(s)"
                            if server is not None else "")
            return OperationResult.success(
                f"iCloud fix payload pushed and device restarted ({suffix}){backend_note}.", data)
        except Exception as exc:
            return OperationResult.failure(f"iCloud fix failed: {exc}", data)
        finally:
            if server is not None:
                data["ic_info_requests"] = server.request_count
                data["ic_info_requests_detail"] = list(server.requests)
                server.stop()
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _op_icloud_fix(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: this is a destructive, owner-authorized operation. Pass confirm=CONFIRM.")
        try:
            external_url = ctx.get("service_url", "").strip()
            local_backend = (not external_url) and self._ctx_flag(ctx, "local_backend", True)
            service_url = "" if local_backend else (external_url or self._resolve_service_url(ctx))
            disable_reboot = self._ctx_flag(ctx, "disable_reboot", False)
            reboot_wait = self._ctx_number(
                ctx, "reboot_wait", float(self.settings.adv_int("apple_reboot_wait", 90)), minimum=0.0)
        except ValueError as exc:
            return OperationResult.failure(str(exc))
        return self._run_icloud_fix(ctx, service_url=service_url, disable_reboot=disable_reboot,
                                   reboot_wait=reboot_wait, local_backend=local_backend)

    def _op_activation_bypass(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: this is a destructive, owner-authorized operation. Pass confirm=CONFIRM.")
        try:
            fix_icloud = self._ctx_flag(ctx, "fix_icloud", False)
            disable_reboot = self._ctx_flag(ctx, "disable_reboot", False)
            reboot_wait = self._ctx_number(
                ctx, "reboot_wait", float(self.settings.adv_int("apple_reboot_wait", 90)), minimum=0.0)
            verify_wait = self._ctx_number(ctx, "verify_wait", 45.0, minimum=0.0)
            verify_attempts = max(1, int(self._ctx_number(ctx, "verify_attempts", 5.0, minimum=1.0)))
            verify_interval = self._ctx_number(ctx, "verify_interval", 15.0, minimum=0.0)
        except ValueError as exc:
            return OperationResult.failure(str(exc))

        ios_version = ctx.get("ios_version", "").strip()
        product_type = ctx.get("product_type", "").strip()
        build_version = ctx.get("build_version", "").strip()
        udid = clean_id_value(ctx.get("udid", ""))
        requested_service_url = ctx.get("service_url", "").strip()

        if not ctx.dry_run and not ios_version:
            ios_version = self._native_info_value(ctx, "ProductVersion").strip()
            if not ios_version:
                ctx.log("ProductVersion unavailable; using the offline fallback target path.")

        plan = plan_activation_bypass(ios_version)
        if not ctx.dry_run and plan.mode == "a5_payload":
            if not product_type:
                product_type = self._native_info_value(ctx, "ProductType").strip()
            if not build_version:
                build_version = self._native_info_value(ctx, "BuildVersion").strip()
            if not udid:
                udid = clean_id_value(self._native_info_value(ctx, "UniqueDeviceID"))
                if not udid:
                    udid = clean_id_value(self._native_first_udid(ctx))
            if not udid:
                return OperationResult.failure(
                    "Could not determine the device UDID. Connect and pair a normal-mode device or pass udid=...")
            if not product_type or not build_version:
                return OperationResult.failure(
                    "Could not determine ProductType/BuildVersion; both are required to select the offline patched.plist "
                    "(pass product_type/build_version or connect a normal-mode device).")
        if ctx.dry_run:
            udid = udid or "<UDID>"

        data: dict[str, Any] = {
            "ios_version": ios_version or "(unknown)",
            "mode": plan.mode,
            "restart_count": plan.restart_count,
            "clean_sidecars_before_put": plan.clean_sidecars_before_put,
            "remote_path": DOWNLOADS_DB_REMOTE if plan.mode == "a5_payload" else "",
            "service_url": requested_service_url,
            "fix_icloud": fix_icloud and plan.mode == "a5_payload",
            "disable_reboot": disable_reboot,
            "reboot_wait": reboot_wait,
            "udid": udid,
            "backend": "native",
        }
        if plan.mode == "a4_tethered":
            external_url = requested_service_url
            if external_url:
                sliver_url = build_sliver_url(external_url)
                local_sliver = False
            else:
                sliver_url = "http://127.0.0.1:<local-port>/sliver.php"
                local_sliver = True
            data["sliver_url"] = sliver_url
            data["local_sliver"] = local_sliver
            if ctx.dry_run:
                if local_sliver:
                    msg = (
                        f"Dry run: would start the built-in localhost sliver.php server and send a native A4 "
                        f"activation request for iOS {data['ios_version']}, then check the lockdownd ActivationState."
                    )
                else:
                    msg = (
                        f"Dry run: would send a native A4 activation request to {sliver_url} for iOS "
                        f"{data['ios_version']}, then check the lockdownd ActivationState."
                    )
                return OperationResult.success(msg, data)
            server: LocalSliverServer | None = None
            try:
                if local_sliver:
                    try:
                        server = LocalSliverServer(log_cb=ctx.log).start()
                    except Exception as exc:
                        return OperationResult.failure(f"Could not start built-in sliver server: {exc}", data)
                    sliver_url = server.url
                    data["sliver_url"] = sliver_url
                    data["sliver_port"] = server.port
                    ctx.log(f"Built-in sliver.php server listening at {sliver_url}")
                ctx.progress(30, "Running native A4 activation")
                result = apple_native.native_activate_a4(
                    ctx.get("udid", "").strip() or None, sliver_url,
                    progress_cb=lambda pct, msg: ctx.progress(int(pct), msg))
                data["activate_output"] = str(result.get("aggregate") or "").strip()[-2000:]
                state_output = str(result.get("state") or "").strip()
                if not activation_state_is_activated(state_output):
                    try:
                        fresh = apple_native.native_activation_state(ctx.get("udid", "").strip() or None)
                        if fresh:
                            state_output = fresh
                    except Exception:
                        pass
                data["state_output"] = state_output[-1000:]
                if activation_state_is_activated(state_output) or activation_state_is_activated(data["activate_output"]):
                    ctx.progress(100, "A4 activation state is Activated")
                    return OperationResult.success(
                        "A4 native activation succeeded; lockdownd ActivationState reports Activated.", data)
                detail = state_output[-300:] or data["activate_output"] or "empty state output"
                return OperationResult.failure(
                    f"A4 activation did not report Activated (state output: {detail}).", data)
            except Exception as exc:
                return OperationResult.failure(f"A4 activation failed: {exc}", data)
            finally:
                if server is not None:
                    data["sliver_requests"] = server.request_count
                    if server.last_info:
                        data["sliver_request_device"] = {
                            key: server.last_info.get(key, "")
                            for key in ("UniqueDeviceID", "SerialNumber", "DeviceClass")
                        }
                    server.stop()

        # Offline A5 payload flow (local downloads.28.sqlitedb + patched.plist via native AFC)
        product_display = product_type or "<ProductType>"
        build_display = build_version or "<BuildVersion>"
        key = patched_plist_key(product_type, build_version) if product_type and build_version else None
        plist_bytes = None
        if product_type and build_version:
            plist_bytes = self._load_offline_plist(ctx, product_type, build_version)
        template_path = self._bypass_asset_path("hacktiv8_payload.sql")
        data.update({
            "target_path": plan.target_path,
            "template": str(template_path),
            "patched_plist_remote": PATCHED_PLIST_REMOTE,
            "product_type": product_display,
            "build_version": build_display,
            "patched_plist_key": key or f"{product_display}/{build_display}/patched.plist",
            "patched_plist_available": bool(plist_bytes is not None),
            "plist_dir_override": self._plist_dir_override(ctx),
            "verify_wait": verify_wait,
            "verify_attempts": verify_attempts,
            "verify_interval": verify_interval,
        })
        if ctx.dry_run:
            extra = " then run the bundled iCloud fix" if fix_icloud else ""
            warning = ""
            if product_type and build_version and plist_bytes is None:
                warning = f" (WARNING: no patched.plist for {product_type}/{build_version})"
            return OperationResult.success(
                f"Dry run: would build offline downloads.28.sqlitedb (target {plan.target_path}) from the bundled "
                f"hacktiv8 template, push patched.plist ({product_display}/{build_display}) and downloads.28.sqlitedb "
                f"over native AFC to /Downloads, restart {plan.restart_count} time(s) and verify MobileGestalt "
                f"ShouldHactivate{extra}.{warning}", data)
        if not product_type or not build_version:
            return OperationResult.failure(
                "ProductType and BuildVersion are required to select the offline patched.plist.", data)
        if not plist_bytes:
            expected = f"{product_type}/{build_version}/patched.plist"
            return OperationResult.failure(
                f"No patched.plist for ProductType={product_type!r} BuildVersion={build_version!r} "
                f"(expected {expected}). Use a hacktiv8-compatible patched_plist_dir or supply the file in the "
                "bundled patched_plists archive.", data)
        if not template_path.is_file():
            return OperationResult.failure(f"Bundled offline payload template not found: {template_path}", data)
        afc = None
        diag = None
        tmp_dir = tempfile.mkdtemp(prefix="turboflash_bypass_")
        try:
            plist_path = Path(tmp_dir) / "patched.plist"
            plist_path.write_bytes(plist_bytes)
            db_path = Path(tmp_dir) / "downloads.28.sqlitedb"
            ctx.progress(20, "Building offline downloads.28.sqlitedb")
            build_offline_payload_db(template_path, db_path, plan.target_path)
            ctx.log(f"Built local {db_path.name} ({db_path.stat().st_size} bytes) -> {plan.target_path}")
            ctx.log(f"Using patched.plist {product_type}/{build_version} ({len(plist_bytes)} bytes)")
            if plan.clean_sidecars_before_put:
                self._afc_remove_sidecars(ctx, afc, udid)
            ctx.progress(30, "Pushing patched.plist and downloads.28.sqlitedb via native AFC")
            self._afc_put(ctx, afc, udid, plist_path, PATCHED_PLIST_REMOTE)
            self._afc_put(ctx, afc, udid, db_path, DOWNLOADS_DB_REMOTE)
            ctx.progress(40, "Verifying upload")
            self._afc_verify_present(ctx, afc, udid, required=("downloads.28.sqlitedb", "patched.plist"))
            ctx.log("Offline payload present in /Downloads (patched.plist, downloads.28.sqlitedb).")
            for number in range(1, plan.restart_count + 1):
                ctx.progress(45 + number * 8, f"Restarting device ({number}/{plan.restart_count})")
                self._diag_restart(ctx, diag)
                if not self._sleep_ctx(ctx, reboot_wait, f"Waiting after restart {number}"):
                    return OperationResult.failure("Cancelled while waiting after restart.", data)
            ctx.progress(65, "Checking activation state")
            activated, quick, outputs = self._poll_should_hactivate(
                ctx, udid, verify_wait, verify_attempts, verify_interval)
            data["verify_outputs"] = outputs
            data["quick_check"] = quick
            if not activated:
                return OperationResult.failure(
                    "Activation check failed: MobileGestalt ShouldHactivate did not report true after "
                    f"{verify_attempts} attempt(s). Check Wi-Fi and that patched.plist matches this ProductType/BuildVersion.",
                    data)
            data["activated"] = True
            ctx.log("MobileGestalt ShouldHactivate is true (device reports activated).")
            if fix_icloud:
                ctx.progress(80, "Running iCloud fix")
                external_fix = ctx.get("service_url", "").strip()
                fix_local = (not external_fix) and self._ctx_flag(ctx, "local_backend", True)
                fix_service_url = "" if fix_local else (external_fix or self._resolve_service_url(ctx))
                data["service_url"] = fix_service_url
                data["local_backend"] = fix_local
                fix_res = self._run_icloud_fix(
                    ctx, service_url=fix_service_url, disable_reboot=disable_reboot,
                    reboot_wait=reboot_wait, udid=udid, local_backend=fix_local)
                data["icloud_fix"] = fix_res.data
                if not fix_res.ok:
                    return OperationResult.failure(
                        "Activation-lock bypass succeeded (ShouldHactivate=true), but iCloud fix failed: "
                        + fix_res.message, data)
                ctx.progress(100, "Activation and iCloud fix complete")
                return OperationResult.success(
                    "Activation-lock bypass succeeded (MobileGestalt ShouldHactivate=true) and the iCloud fix "
                    "payload was pushed.", data)
            final_reboot = False
            if not disable_reboot:
                if not self._sleep_ctx(ctx, 2.0, "Waiting before final reboot"):
                    return OperationResult.failure("Cancelled before final reboot.", data)
                try:
                    self._diag_restart(ctx, diag)
                    final_reboot = True
                except Exception as exc:
                    ctx.log(f"Final reboot failed (activation still reported): {exc}")
            data["final_reboot"] = final_reboot
            ctx.progress(100, "Activation-lock bypass complete")
            msg = "Activation-lock bypass succeeded (MobileGestalt ShouldHactivate=true)."
            if not disable_reboot and not final_reboot:
                msg += " Final reboot was not confirmed."
            return OperationResult.success(msg, data)
        except Exception as exc:
            return OperationResult.failure(f"Activation-lock bypass failed: {exc}", data)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _read_device_info(self, ctx: OperationContext, udid: str = "") -> dict[str, str]:
        keys = ("ProductType", "ProductVersion", "BuildVersion", "SerialNumber",
                "UniqueDeviceID", "UniqueChipID", "ActivationState",
                "InternationalMobileEquipmentIdentity")
        try:
            values = apple_native.native_read_values(keys, udid or None, timeout=20.0)
        except Exception as exc:
            raise RuntimeError(f"Could not read normal-mode device info natively: {exc}") from exc
        return {key: str(values.get(key, "") or "").strip() for key in keys}

    def _op_activation_status(self, ctx: OperationContext) -> OperationResult:
        try:
            info = self._read_device_info(ctx, ctx.get("udid", "").strip())
        except Exception as exc:
            return OperationResult.failure(str(exc))
        try:
            hactivate, gestalt_output = self._gestalt_should_hactivate(
                ctx, ctx.get("udid", "").strip() or info.get("UniqueDeviceID") or None)
        except Exception as exc:
            return OperationResult.failure(f"Could not query MobileGestalt ShouldHactivate: {exc}")
        state = info.get("ActivationState", "")
        effective = state.lower() == "activated" or hactivate
        data: dict[str, Any] = {
            "product_type": info.get("ProductType", ""),
            "ios_version": info.get("ProductVersion", ""),
            "build_version": info.get("BuildVersion", ""),
            "serial": info.get("SerialNumber", ""),
            "udid": info.get("UniqueDeviceID", ""),
            "unique_chip_id": info.get("UniqueChipID", ""),
            "imei": info.get("InternationalMobileEquipmentIdentity", ""),
            "lockdown_activation_state": state,
            "should_hactivate": hactivate,
            "should_hactivate_output": gestalt_output,
            "mode_b_active": hactivate,
            "effective_activated": effective,
        }
        record_path = ctx.get("record_path", "").strip()
        if record_path:
            root_cert = (ctx.get("root_cert", "").strip() or ctx.get("record_root_cert", "").strip() or None)
            report, _ic_info = verify_activation_record(
                record_path,
                expected_udid=info.get("UniqueDeviceID") or None,
                expected_serial=info.get("SerialNumber") or None,
                trusted_roots=[root_cert] if root_cert else None,
            )
            data["activation_record"] = report
            data["mode_a_record_valid"] = report["valid"]
        msg = (f"ActivationState={state or '?'}, ShouldHactivate={str(hactivate).lower()}, "
               f"effective_activated={str(effective).lower()}")
        if record_path:
            msg += f", record_valid={str(data.get('mode_a_record_valid')).lower()}"
        return OperationResult.success(msg, data)

    def _op_activation_record_verify(self, ctx: OperationContext) -> OperationResult:
        record_path = ctx.get("record_path", "").strip()
        if not record_path:
            return OperationResult.failure("No activation_record.plist path provided (record_path=...).")
        if not Path(record_path).is_file():
            return OperationResult.failure(f"Activation record not found: {record_path}")
        root_cert = (ctx.get("root_cert", "").strip() or ctx.get("record_root_cert", "").strip() or None)
        report, ic_info = verify_activation_record(
            record_path,
            expected_udid=ctx.get("udid", "").strip() or None,
            expected_serial=ctx.get("serial", "").strip() or None,
            trusted_roots=[root_cert] if root_cert else None,
        )
        export_path = ctx.get("export_ic_info", "").strip()
        if export_path and ic_info is not None:
            try:
                out = Path(export_path)
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_bytes(ic_info)
                report["exported_ic_info"] = str(out)
            except OSError as exc:
                report["errors"].append(f"could not export IC-Info.sisv: {exc}")
        report["record_path"] = record_path
        if report["valid"]:
            msg = (f"Activation record valid: signature={report['signature_algorithm']}, "
                   f"UDID={report['token_fields'].get('UniqueDeviceID', '?')}, "
                   f"IC-Info.sisv={report['ic_info_size']} bytes.")
            return OperationResult.success(msg, report)
        return OperationResult.failure(
            "Activation record validation failed: " + ("; ".join(report["errors"]) or "unknown error"), report)

    def _op_mobilegestalt_patch(self, ctx: OperationContext) -> OperationResult:
        input_path = (ctx.get("input_path", "").strip() or ctx.get("record_path", "").strip())
        if not input_path:
            return OperationResult.failure("No input MobileGestalt plist path provided (input_path=...).")
        if not Path(input_path).is_file():
            return OperationResult.failure(f"Input MobileGestalt plist not found: {input_path}")
        output_path = ctx.get("output_path", "").strip()
        if not output_path:
            output_path = str(Path(input_path).with_suffix(".patched.plist"))
        same_file = os.path.normcase(os.path.abspath(input_path)) == os.path.normcase(os.path.abspath(output_path))
        backup_path = ""
        if ctx.dry_run:
            return OperationResult.success(
                f"Dry run: would set CacheExtra[a6vjPkzcRjrsXmniFsm0dg]=true (ShouldHactivate) in "
                f"{Path(input_path).name} and write {output_path}.",
                {"input_path": input_path, "output_path": output_path, "key": "a6vjPkzcRjrsXmniFsm0dg",
                 "same_file": same_file})
        try:
            if same_file:
                backup_path = input_path + ".bak"
                shutil.copy2(input_path, backup_path)
            data = patch_mobilegestalt_plist(
                input_path, output_path,
                should_hactivate=not self._ctx_flag(ctx, "disable_hactivate", False))
        except (ActivationRecordError, OSError) as exc:
            return OperationResult.failure(f"MobileGestalt plist patch failed: {exc}")
        data.update({"input_path": input_path, "backup_path": backup_path})
        return OperationResult.success(
            f"Patched MobileGestalt cache: ShouldHactivate={data['value']} -> {output_path}", data)

    # ------------------------------------------- tr4mpass unlock flow (Path A/B)
    def _make_unlock_runtime(self, ctx: OperationContext) -> Any:
        factory = getattr(self, "unlock_runtime_factory", None)
        if callable(factory):
            return factory(ctx)
        ssh_user = (ctx.get("ssh_user", "").strip()
                    or str(self.settings.adv("apple_ssh_user", apple_unlock.DEFAULT_SSH_USER) or "")
                    or apple_unlock.DEFAULT_SSH_USER)
        ssh_password = (ctx.get("ssh_password", "")
                        or str(self.settings.adv("apple_ssh_password", apple_unlock.DEFAULT_SSH_PASSWORD) or "")
                        or apple_unlock.DEFAULT_SSH_PASSWORD)
        ssh_host = ctx.get("ssh_host", "").strip() or apple_unlock.DEFAULT_SSH_HOST
        return apple_unlock.NativeUnlockRuntime(
            self.settings, self._usb_dll_dirs(),
            ssh_user=ssh_user, ssh_password=ssh_password, ssh_host=ssh_host)

    @staticmethod
    def _close_unlock_runtime(runtime: Any) -> None:
        close = getattr(runtime, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    def _probe_unlock_device(self, ctx: OperationContext, runtime: Any) -> tuple[
            apple_unlock.UnlockDevice, dict[str, str], dict[str, str], list[str]]:
        notes: list[str] = []
        dfu_info: dict[str, str] = {}
        normal_info: dict[str, str] = {}
        try:
            dfu_info = runtime.dfu_info(timeout=4.0) or {}
        except Exception as exc:
            notes.append(f"DFU probe failed: {exc}")
        if dfu_info:
            dev = apple_unlock.device_from_values(dfu_info, is_dfu=True)
        else:
            try:
                normal_info = runtime.normal_values(timeout=10.0) or {}
            except Exception as exc:
                notes.append(f"normal-mode probe failed: {exc}")
            dev = (apple_unlock.device_from_values(normal_info) if normal_info
                   else apple_unlock.UnlockDevice())
        notes.extend(apple_unlock.apply_id_overrides(
            dev, ctx.get("cpid", "").strip(), ctx.get("ecid", "").strip()))
        return dev, dfu_info, normal_info, notes

    def _unlock_options(self, ctx: OperationContext, dev: apple_unlock.UnlockDevice) -> dict[str, Any]:
        try:
            ssh_port = int(ctx.get("ssh_port") or self.settings.adv_int("apple_ssh_port", 2222))
            ssh_timeout = float(ctx.get("ssh_timeout") or 120.0)
            ramdisk_timeout = float(ctx.get("ramdisk_timeout") or ssh_timeout or 120.0)
            pwn_timeout = float(ctx.get("pwn_timeout") or 75.0)
            recovery_timeout = float(ctx.get("recovery_timeout") or apple_unlock.DEFAULT_RECOVERY_WAIT)
            normal_timeout = float(ctx.get("normal_timeout") or apple_unlock.DEFAULT_NORMAL_WAIT)
        except ValueError as exc:
            raise apple_unlock.UnlockError(f"Invalid numeric unlock option: {exc}") from exc
        overrides = {key: ctx.get(key, "").strip() for key in apple_unlock.RAMDISK_IMAGE_CANDIDATES}
        product_type = ctx.get("product_type", "").strip() or dev.product_type
        images = apple_unlock.resolve_ramdisk_images(
            self.settings.ramdisks_root, product_type, overrides)
        patched_mad = ctx.get("patched_mad", "").strip() or str(
            self.settings.adv("apple_patched_mad", "") or "").strip()
        if not patched_mad:
            candidate = Path(self.settings.apple_tools_dir) / "mobileactivationd"
            if candidate.is_file():
                patched_mad = str(candidate)
        signing_key = ctx.get("signing_key", "").strip() or str(
            self.settings.adv("apple_signing_key", "") or "").strip()
        session_mode = ctx.get("session_mode", "offline").strip().lower() or "offline"
        if session_mode not in {"offline", "online"}:
            raise apple_unlock.UnlockError("session_mode must be 'offline' or 'online'")
        return {
            "images": images,
            "product_type": product_type,
            "patched_mad": patched_mad,
            "ssh_port": ssh_port,
            "ssh_timeout": ssh_timeout,
            "ramdisk_timeout": ramdisk_timeout,
            "pwn_timeout": pwn_timeout,
            "recovery_timeout": recovery_timeout,
            "normal_timeout": normal_timeout,
            "jbinit_patcher": ctx.get("jbinit_patcher", "").strip(),
            "signing_key": signing_key,
            "session_mode": session_mode,
        }

    def _op_unlock_status(self, ctx: OperationContext) -> OperationResult:
        runtime = self._make_unlock_runtime(ctx)
        try:
            dev, dfu_info, normal_info, notes = self._probe_unlock_device(ctx, runtime)
        finally:
            self._close_unlock_runtime(runtime)
        if not dfu_info and not normal_info:
            return OperationResult.failure(
                "No Apple device found in DFU or normal mode. Put the device in DFU mode "
                "for Path A/B selection." + (f" ({'; '.join(notes)})" if notes else ""))
        plan = apple_unlock.build_unlock_plan(dev, ctx.get("path", "auto").strip() or "auto")
        data = {"device": asdict(dev), "plan": plan, "dfu": dfu_info,
                "normal": normal_info, "notes": notes}
        msg = (f"Unlock plan: path={plan['path'] or 'none'}, chip={plan['chip'] or 'unknown'}, "
               f"CPID={plan['cpid'] or '?'}, DFU={str(plan['is_dfu_mode']).lower()}, "
               f"PWND={plan['pwnd'] or 'no'}; " + "; ".join(plan["reasons"]))
        return OperationResult.success(msg, data)

    def _op_unlock_flow(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: the unlock flow exploits DFU/BootROM, modifies the "
                "filesystem and activation state, and reboots the device. Pass confirm=CONFIRM.")
        path_force = ctx.get("path", "auto").strip().lower() or "auto"
        if path_force not in {"auto", "a", "b", "path_a", "path_b"}:
            return OperationResult.failure("Invalid path: use auto, a (Path A) or b (Path B).")
        try:
            options = self._unlock_options(ctx, apple_unlock.device_from_values({}))
        except apple_unlock.UnlockError as exc:
            return OperationResult.failure(str(exc))

        if ctx.dry_run:
            dry_dev = apple_unlock.UnlockDevice(
                cpid=apple_unlock.parse_hex_int(ctx.get("cpid", "")),
                ecid=apple_unlock.parse_hex_int(ctx.get("ecid", "")),
                product_type=ctx.get("product_type", "").strip(),
                is_dfu_mode=True,
            )
            plan = apple_unlock.build_unlock_plan(dry_dev, path_force)
            missing = apple_unlock.missing_ramdisk_images(options["images"])
            dry_data = {"dry_run": True, "path": path_force, "plan": plan, "options": options,
                        "missing_ramdisk_images": missing}
            hint = ""
            if path_force in {"a", "path_a"} and missing:
                hint = " (WARNING missing ramdisk images: " + ", ".join(missing) + ")"
            msg = (f"Dry run: would probe the DFU device, auto-select/force Path A or Path B "
                   f"(path={path_force}), run checkm8/ramdisk/SSH/activation/deletescript "
                   f"(Path A) or DFU-abort/identity/session/deletescript (Path B), then verify "
                   f"ActivationState.{hint}")
            return OperationResult.success(msg, dry_data)

        runtime = self._make_unlock_runtime(ctx)
        data: dict[str, Any] = {}
        try:
            dev, dfu_info, normal_info, notes = self._probe_unlock_device(ctx, runtime)
            if not dfu_info and not normal_info:
                return OperationResult.failure(
                    "No Apple device found in DFU or normal mode." +
                    (f" ({'; '.join(notes)})" if notes else ""))
            plan = apple_unlock.build_unlock_plan(dev, path_force)
            data = {"plan": plan, "device": asdict(dev), "notes": notes}
            if not plan["path"]:
                return OperationResult.failure(
                    "No compatible unlock path for this device: " + "; ".join(plan["reasons"]),
                    data)
            options = self._unlock_options(ctx, dev)
            data["options"] = options
            ctx.log(f"Unlock flow plan: path={plan['path']} chip={plan['chip'] or 'unknown'} "
                    f"CPID=0x{dev.cpid:04x} ECID=0x{dev.ecid:x}")
            if plan["path"] == "path_a":
                report = apple_unlock.run_path_a(
                    runtime, dev, options, log=ctx.log, progress=ctx.progress,
                    cancel=ctx.cancelled)
            else:
                report = apple_unlock.run_path_b(
                    runtime, dev, options, log=ctx.log, progress=ctx.progress,
                    cancel=ctx.cancelled)
            data.update({"report": report, "device": report.get("device", asdict(dev))})
            return OperationResult.success(
                f"Unlock flow ({plan['path']}) completed: ActivationState="
                f"{report.get('activation_state') or '?'}.", data)
        except Exception as exc:
            return OperationResult.failure(f"Unlock flow failed: {exc}", data)
        finally:
            self._close_unlock_runtime(runtime)

    def _op_online_activate(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: online activation contacts albert.apple.com and submits "
                "an activation record. Pass confirm=CONFIRM.")
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would read normal-mode session info, POST drmHandshake and "
                "deviceActivation to albert.apple.com, submit HandleActivationInfoWithSessionRequest "
                "and verify ActivationState (tr4mpass --activate-only).")
        runtime = self._make_unlock_runtime(ctx)
        try:
            values = runtime.normal_values(timeout=15.0) or {}
            if not values:
                return OperationResult.failure(
                    "No normal-mode Apple device found with lockdownd available.")
            dev = apple_unlock.device_from_values(values)
            report = apple_unlock.run_online_activation(
                runtime, dev, log=ctx.log, progress=ctx.progress, cancel=ctx.cancelled)
            return OperationResult.success(
                f"Online activation complete: ActivationState={report.get('activation_state')}.",
                {"report": report})
        except Exception as exc:
            return OperationResult.failure(f"Online activation failed: {exc}")
        finally:
            self._close_unlock_runtime(runtime)

    def _op_probe_albert(self, ctx: OperationContext) -> OperationResult:
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would read session info, decode CollectionBlob/IngestBody and POST "
                "the session info to Albert drmHandshake only (no deviceActivation).")
        runtime = self._make_unlock_runtime(ctx)
        try:
            values = runtime.normal_values(timeout=15.0) or {}
            if not values:
                return OperationResult.failure(
                    "No normal-mode Apple device found with lockdownd available.")
            udid = str(values.get("UniqueDeviceID") or "") or None
            session_info = runtime.create_session_info(udid)
            if not isinstance(session_info, dict):
                return OperationResult.failure("Could not read activation session info.")
            report = apple_unlock.probe_albert(session_info, post=runtime.http_post)
            return OperationResult.success(
                f"Albert probe: IngestBody present={str(report.get('ingest_body_present')).lower()}, "
                f"HandshakeRequestMessage={report.get('handshake_request_message_size', 0)} bytes, "
                f"drmHandshake parsed={str(report.get('response_parsed')).lower()}, "
                f"response={report.get('response_size', 0)} bytes.", report)
        except Exception as exc:
            return OperationResult.failure(f"Albert probe failed: {exc}")
        finally:
            self._close_unlock_runtime(runtime)

    # -------------------------------------------- jailbreak / sideload / DFU
    def _run_logged(self, ctx: OperationContext, args: list[str], *, timeout: float = 60.0,
                    cwd: str | None = None, env: dict[str, str] | None = None) -> ProcessResult:
        ctx.log("Run: " + " ".join([Path(args[0]).name, *[str(a) for a in args[1:]]]))
        res = run_process(args, timeout=timeout, cwd=cwd, env=env, cancel=ctx.cancelled)
        output = (res.output or "").strip()
        if output:
            lines = output.splitlines()
            for line in lines[:20]:
                ctx.log("  " + line[:500])
            if len(lines) > 20:
                ctx.log(f"  ... ({len(lines) - 20} more output lines)")
        return res

    def _detect_installed_jailbreak_apps(self, ctx: OperationContext, udid: str = "") -> list[str]:
        try:
            bundle_ids = apple_native.native_installed_apps(udid or None)
        except Exception as exc:
            ctx.log(f"Installed-app check skipped: {exc}")
            return []
        found = detect_jailbreak_apps("\n".join(bundle_ids).lower())
        if found:
            ctx.log("Detected jailbreak-related apps: " + ", ".join(found))
        return found

    def _verify_tool(self, ctx: OperationContext, path: str, expected_sha256: str,
                     expected_size: int, label: str) -> None:
        ok, msg = verify_pinned_file(path, expected_sha256, expected_size, label)
        if ok:
            ctx.log(msg)
            return
        if allow_unverified(self.settings):
            ctx.log("WARNING: " + msg + " Allowed by 'Allow unverified helpers' setting.")
            return
        raise RuntimeError(msg + " Re-run 'apple fetch-tools' or enable 'Allow unverified helpers'.")

    def _ensure_ssh(self, ctx: OperationContext, port: int, *, attempts: int = 5,
                    timeout: float = 3.0) -> tuple[bool, bool]:
        """Return (reachable, started_tunnel_here)."""
        if self._test_ssh(port, timeout=timeout):
            return True, False
        try:
            self._start_iproxy(ctx, port)
        except Exception as exc:
            ctx.log(f"Could not start native SSH tunnel: {exc}")
            return False, False
        for _ in range(attempts):
            if self._test_ssh(port, timeout=timeout):
                return True, True
            if not wait_seconds(1, ctx.cancelled):
                break
        self._stop_iproxy()
        return False, False

    def _ssh_upload_file(self, port: int, local_path: str, remote_path: str) -> None:
        client = self._ssh_connect(port, timeout=8.0)
        try:
            sftp = client.open_sftp()
            try:
                sftp.put(str(local_path), remote_path)
            finally:
                sftp.close()
        finally:
            try:
                client.close()
            except Exception:
                pass

    def _execute_sideload(self, ctx: OperationContext, ipa_path: str, udid: str,
                          sign_mode: str) -> dict[str, Any]:
        if sign_mode not in {"auto", "none", "plumesign"}:
            raise JailbreakError(f"Unsupported sign mode: {sign_mode!r}")
        meta = inspect_ipa(ipa_path)
        needs_sign = sign_mode == "plumesign" or (sign_mode == "auto" and not meta["signed"])
        if sign_mode == "none":
            needs_sign = False
        tmp_dir = ""
        install_ipa = Path(ipa_path)
        signed_by_plumesign = False
        try:
            if needs_sign:
                plumesign = self.settings.apple_plumesign_path
                if not plumesign:
                    raise JailbreakError(
                        f"PlumeSign not found in {self.settings.apple_tools_dir}. "
                        "Run 'apple fetch-tools --components plumesign' first.")
                self._verify_tool(ctx, plumesign, PLUMESIGN_META["sha256"],
                                  PLUMESIGN_META["size"], "PlumeSign")
                ctx.log("Checking PlumeSign account and registered devices...")
                devices = self._run_logged(ctx, [plumesign, "account", "devices"], timeout=60)
                if not devices.ok:
                    raise RuntimeError(
                        "PlumeSign account/device check failed. Sign in first with "
                        f"'{Path(plumesign).name} account login -u <apple-id>' (or PlumeImpactor). "
                        f"Output: {devices.output[-500:]}")
                if not parse_plumesign_devices(devices.output, udid):
                    name = ctx.get("device_name", "").strip() or f"TurboFlash-{udid[:8]}"
                    ctx.log(f"Registering device {udid} with PlumeSign as {name!r}...")
                    reg = self._run_logged(
                        ctx, [plumesign, "account", "register-device", "--udid", udid, "--name", name],
                        timeout=120)
                    if not reg.ok:
                        raise RuntimeError("PlumeSign device registration failed: " + reg.output[-500:])
                tmp_dir = tempfile.mkdtemp(prefix="tf-sideload-")
                signed_ipa = Path(tmp_dir) / "signed.ipa"
                ctx.log(f"Signing {Path(ipa_path).name} with PlumeSign (Apple ID)...")
                sign = self._run_logged(
                    ctx, [plumesign, "sign", "-p", str(ipa_path), "--apple-id", "--udid", udid,
                          "-o", str(signed_ipa)], timeout=300)
                if not sign.ok or not signed_ipa.is_file() or signed_ipa.stat().st_size == 0:
                    raise RuntimeError("PlumeSign signing failed: " + sign.output[-600:])
                inspect_ipa(signed_ipa)
                install_ipa = signed_ipa
                signed_by_plumesign = True
                ctx.log(f"PlumeSign produced signed IPA ({signed_ipa.stat().st_size} bytes).")
            ctx.log(f"Installing {meta['bundle_id'] or Path(ipa_path).name} on {udid} natively...")
            try:
                messages = apple_native.native_install_ipa(
                    udid, str(install_ipa),
                    progress_cb=lambda pct, msg: ctx.progress(max(0, min(100, int(pct))), msg))
                data_out = {"messages": messages}
            except Exception as exc:
                detail = str(exc)[-600:] or "native installation_proxy error"
                hint = ""
                lower = detail.lower()
                if any(tok in lower for tok in ("applicationverificationfailed", "0xe800800d",
                                                "0xe8008018", "0xe8008024")):
                    hint = (
                        " Known iOS 9 issue: online-auth-agent/MIS reports missing device identity "
                        "(-25300) and installd rejects developer-signed apps; use the Carbon web "
                        f"jailbreak in Safari ({CARBON_META['url']}) instead of sideloading on iOS 9 "
                        "(see EverPwnage v2.0.3 release notes).")
                raise RuntimeError("Native installation_proxy failed: " + detail + hint) from exc
            return {
                "ipa": meta,
                "ipa_path": str(ipa_path),
                "install_path": str(install_ipa),
                "udid": udid,
                "sign_mode": sign_mode,
                "signed_by_plumesign": signed_by_plumesign,
                "installer": "native-installation-proxy",
                "bundle_id": meta["bundle_id"],
                **data_out,
            }
        finally:
            if tmp_dir:
                shutil.rmtree(tmp_dir, ignore_errors=True)

    def _op_fetch_tools(self, ctx: OperationContext) -> OperationResult:
        raw = ctx.get("components", "").strip().lower()
        valid = {"plumesign", "primepwn", "cydia-webview", "dopamine"}
        components = set(valid) if raw in {"", "all"} else {c.strip() for c in re.split(r"[,\s]+", raw) if c.strip()}
        unknown = components - valid
        if unknown:
            return OperationResult.failure("Unknown tool component(s): " + ", ".join(sorted(unknown)))
        tools = Path(self.settings.apple_tools_dir)
        jobs = {
            "plumesign": (PLUMESIGN_META["url"], str(tools / PLUMESIGN_META["filename"]),
                          PLUMESIGN_META["sha256"], PLUMESIGN_META["size"]),
            "primepwn": (PRIMEPWN_META["url"], str(tools / PRIMEPWN_META["filename"]),
                         PRIMEPWN_META["sha256"], PRIMEPWN_META["size"]),
            "cydia-webview": (CYDIA_WEBVIEW_DEB_META["url"], str(tools / CYDIA_WEBVIEW_DEB_META["filename"]),
                              CYDIA_WEBVIEW_DEB_META["sha256"], CYDIA_WEBVIEW_DEB_META["size"]),
            "dopamine": (DOPAMINE_META["url"],
                         str(tools / DOPAMINE_META["dest_dir"] / DOPAMINE_META["filename"]),
                         DOPAMINE_META["sha256"], DOPAMINE_META["size"]),
        }
        if ctx.dry_run:
            return OperationResult.success(
                f"Dry run: would fetch verified tools into {tools}: {', '.join(sorted(components))}.",
                {"tools_dir": str(tools), "components": sorted(components),
                 "jobs": {k: {"url": jobs[k][0], "path": jobs[k][1], "sha256": jobs[k][2], "size": jobs[k][3]}
                          for k in sorted(components)}})
        try:
            tools.mkdir(parents=True, exist_ok=True)
            results: dict[str, Any] = {}
            if "plumesign" in components:
                url, dest, sha, size = jobs["plumesign"]
                results["plumesign"] = ensure_download(url, dest, sha, size, timeout=120, log_cb=ctx.log)
                self._verify_tool(ctx, dest, sha, size, "PlumeSign")
            if "primepwn" in components:
                url, dest, sha, size = jobs["primepwn"]
                zmeta = ensure_download(url, dest, sha, size, timeout=120, log_cb=ctx.log)
                files = extract_primepwn_zip(zmeta["path"], tools / PRIMEPWN_META["dest_dir"])
                psha, psize = PRIMEPWN_META["files"]["primepwn.exe"]
                self._verify_tool(ctx, str(tools / PRIMEPWN_META["dest_dir"] / "primepwn.exe"),
                                  psha, psize, "primepwn.exe")
                results["primepwn"] = {"archive": zmeta, "files": files}
            if "cydia-webview" in components:
                url, dest, sha, size = jobs["cydia-webview"]
                results["cydia-webview"] = ensure_download(url, dest, sha, size, timeout=60, log_cb=ctx.log)
            if "dopamine" in components:
                url, dest, sha, size = jobs["dopamine"]
                results["dopamine"] = ensure_download(url, dest, sha, size, timeout=300, log_cb=ctx.log)
                self._verify_tool(ctx, dest, sha, size, "Dopamine IPA")
        except Exception as exc:
            return OperationResult.failure(f"Tool fetch failed: {exc}")
        return OperationResult.success(
            f"Fetched verified tools into {tools}: {', '.join(sorted(components))}.",
            {"tools_dir": str(tools), "components": sorted(components), "results": results})

    def _op_sideload_ipa(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: installing/signing an IPA changes apps on the device. Pass confirm=CONFIRM.")
        ipa_path = ctx.get("ipa_path", "").strip()
        if not ipa_path:
            return OperationResult.failure("No IPA path provided (ipa_path=...).")
        try:
            meta = inspect_ipa(ipa_path)
        except JailbreakError as exc:
            return OperationResult.failure(str(exc))
        sign_mode = ctx.get("sign", "auto").strip().lower() or "auto"
        if sign_mode not in {"auto", "none", "plumesign"}:
            return OperationResult.failure("Invalid sign mode; use auto, none or plumesign.")
        needs_sign = sign_mode == "plumesign" or (sign_mode == "auto" and not meta["signed"])
        if sign_mode == "none":
            needs_sign = False
        installer_ok = True
        if ctx.dry_run:
            warnings: list[str] = []
            if needs_sign and not self.settings.apple_plumesign_path:
                warnings.append(f"PlumeSign missing in {self.settings.apple_tools_dir} (run 'apple fetch-tools')")
            msg = ("Dry run: would " + ("sign with PlumeSign and " if needs_sign else "") +
                   f"install {meta['bundle_id'] or Path(ipa_path).name} "
                   f"({meta['bundle_version'] or '?'}, {'signed' if meta['signed'] else 'unsigned'}) "
                   f"on {ctx.get('udid', '').strip() or 'the connected device'}.")
            if warnings:
                msg += " WARNING: " + "; ".join(warnings)
            return OperationResult.success(msg, {
                "ipa": meta, "sign_needed": needs_sign, "sign_mode": sign_mode,
                "plumesign_available": bool(self.settings.apple_plumesign_path),
                "ideviceinstaller_available": True, "native_installer_available": installer_ok,
                "warnings": warnings,
            })
        udid = ctx.get("udid", "").strip()
        try:
            if not udid:
                udid = self._native_first_udid(ctx)
            if not udid:
                return OperationResult.failure(
                    "No normal-mode Apple device found; connect/pair the device or pass udid=...")
            data = self._execute_sideload(ctx, ipa_path, udid, sign_mode)
        except Exception as exc:
            return OperationResult.failure(f"IPA sideload failed: {exc}")
        signed_note = " (signed with PlumeSign)" if data["signed_by_plumesign"] else ""
        return OperationResult.success(
            f"Installed {data['bundle_id'] or Path(ipa_path).name} on {udid}{signed_note}.", data)

    def _op_jailbreak_status(self, ctx: OperationContext) -> OperationResult:
        try:
            info = self._read_device_info(ctx)
        except RuntimeError as exc:
            return OperationResult.failure(str(exc))
        plan = plan_jailbreak(info)
        try:
            port = int(ctx.get("ssh_port") or self.settings.adv_int("apple_ssh_port", 2222))
        except (TypeError, ValueError):
            return OperationResult.failure("Invalid ssh_port.")
        artifacts: dict[str, bool] = {}
        packages: list[str] = []
        ssh_reachable = False
        started = False
        paths = ["/everuntether", "/untether", "/untether/untether", "/daibutsu", "/aquila",
                 "/private/var/root/iocaste", "/var/root/iocaste",
                 "/usr/bin/iocaste", "/usr/lib/iocaste.dylib",
                 "/Applications/Cydia.app", "/Applications/Melder.app",
                 "/var/lib/dpkg/status", "/usr/sbin/sshd", "/bin/tar",
                 # Dopamine rootless bootstrap markers (iOS 15+)
                 "/var/jb", "/var/jb/basebin/jbctl", "/var/jb/usr/bin/dpkg",
                 "/var/jb/Library/dpkg/status", "/var/jb/Applications/Sileo.app",
                 "/var/jb/Applications/Zebra.app", "/var/jb/usr/sbin/sshd",
                 "/var/jb/usr/lib/systemhook.dylib", "/usr/lib/systemhook.dylib"]
        if ctx.get("check_ssh", "1").strip().lower() not in {"0", "false", "off", "no"}:
            try:
                ssh_reachable, started = self._ensure_ssh(ctx, port, attempts=3, timeout=2.0)
                if ssh_reachable:
                    quoted = " ".join(shlex.quote(p) for p in paths)
                    cmd = (f'for p in {quoted}; do [ -e "$p" ] && echo "FOUND:$p"; done; '
                           'if /usr/bin/dpkg -s com.lukezgd.cydiawebviewmodifier >/dev/null 2>&1 '
                           '|| dpkg -s com.lukezgd.cydiawebviewmodifier >/dev/null 2>&1; '
                           'then echo "PKG:com.lukezgd.cydiawebviewmodifier"; fi; true')
                    rc, out, err = self._run_ssh(port, cmd, timeout=15)
                    for line in out.splitlines():
                        line = line.strip()
                        if line.startswith("FOUND:"):
                            artifacts[line.split("FOUND:", 1)[1]] = True
                        elif line.startswith("PKG:"):
                            packages.append(line.split("PKG:", 1)[1])
                    if rc != 0 and err.strip():
                        ctx.log(f"SSH artifact check warning: {err.strip()[-300:]}")
            except Exception as exc:
                ctx.log(f"SSH jailbreak check skipped: {exc}")
            finally:
                if started:
                    self._stop_iproxy()
        detected = sorted(artifacts)
        untether = ""
        if "/everuntether" in artifacts:
            untether = "everuntether"
        elif ("/private/var/root/iocaste" in artifacts or "/var/root/iocaste" in artifacts
              or "/usr/bin/iocaste" in artifacts or "/usr/lib/iocaste.dylib" in artifacts):
            untether = "iocaste"
        elif "/untether/untether" in artifacts or "/untether" in artifacts:
            untether = "untether"
        elif "/daibutsu" in artifacts:
            untether = "daibutsu"
        elif "/aquila" in artifacts:
            untether = "aquila_7"
        apps = self._detect_installed_jailbreak_apps(ctx, info.get("UniqueDeviceID", ""))
        cydia_installed = "cydia" in apps or "melder" in apps
        cydia_tweak_installed = "com.lukezgd.cydiawebviewmodifier" in packages
        dopamine_detected = any(
            p.startswith("/var/jb") or p == "/usr/lib/systemhook.dylib" for p in detected)
        dopamine_app_installed = "dopamine" in apps
        jailbroken = bool(detected) or cydia_installed or dopamine_detected
        data: dict[str, Any] = {
            "info": info,
            "plan": plan,
            "ssh_port": port,
            "ssh_reachable": ssh_reachable,
            "artifacts": artifacts,
            "packages": packages,
            "detected_artifacts": detected,
            "apps_detected": apps,
            "cydia_installed": cydia_installed,
            "cydia_tweak_installed": cydia_tweak_installed,
            "dopamine_detected": dopamine_detected,
            "dopamine_app_installed": dopamine_app_installed,
            "jailbroken": jailbroken,
            "untether_detected": untether,
        }
        rec = plan.get("recommended") or plan.get("method") or "none"
        state = "detected" if jailbroken else "not detected"
        msg = (f"Jailbreak {state}: {info.get('ProductType', '?')} iOS {info.get('ProductVersion', '?')}, "
               f"untether={untether or 'none'}, SSH={'up' if ssh_reachable else 'unavailable'}; "
               f"recommended={rec}")
        if apps:
            msg += f"; apps={','.join(apps)}"
        if plan.get("untether"):
            msg += f" (plan untether={plan['untether']})"
        return OperationResult.success(msg, data)

    def _op_jailbreak_prepare(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: jailbreak preparation changes the device (or guides an on-device web exploit). Pass confirm=CONFIRM.")
        try:
            info = self._read_device_info(ctx)
        except RuntimeError as exc:
            return OperationResult.failure(str(exc))
        plan = plan_jailbreak(info)
        method = ctx.get("method", "auto").strip().lower() or "auto"
        if method not in {"auto", "carbon", "everpwnage", "dopamine"}:
            return OperationResult.failure("Invalid method; use auto, dopamine, carbon or everpwnage.")
        if not plan.get("supported"):
            return OperationResult.failure(
                f"Jailbreak prepare is not applicable to {info.get('ProductType', '?')} "
                f"iOS {info.get('ProductVersion', '?')}; recommended={plan.get('recommended') or 'none'}. "
                "Use sideload-ipa for a user-provided IPA or follow the plan notes.", {"plan": plan})
        activation_ok = plan.get("activation_state", "").lower() in {"activated", "factoryactivated"}
        use_carbon = method == "carbon" or (method == "auto" and plan.get("preferred") == "carbon")
        if use_carbon:
            if not plan.get("web_url"):
                return OperationResult.failure(
                    f"Carbon web jailbreak is not applicable to {info.get('ProductType', '?')} "
                    f"iOS {info.get('ProductVersion', '?')} (32-bit iOS 8.0-9.3.6 only); "
                    f"recommended={plan.get('recommended') or 'none'}.", {"plan": plan})
            if not activation_ok:
                return OperationResult.failure(
                    "Device is not activated; run apple activation-bypass (Mode B) first, then prepare the jailbreak.",
                    {"plan": plan})
            url = str(plan["web_url"])
            steps = [
                f"Open Safari on the device and go to {url} (HTTP, not HTTPS).",
                "Tap Run. If Safari crashes/refreshes or the device reboots without Cydia, reopen the page "
                "and tap Run again (10-30 attempts are common).",
                "After restart, Cydia should appear on the home screen; run 'apple jailbreak-status' to confirm.",
                "For an untethered iOS 9.3.5/9.3.6 jailbreak, open Cydia, search 'iocaste untether' "
                "(add repo https://lukezgd.github.io/repo if needed) and install it; it may take ~5 minutes - "
                "do not exit Cydia during installation, then reboot when prompted.",
                "Install OpenSSH (and optionally Zebra) from Cydia, then use "
                "'apple deb-install --preset cydia-webview' over SSH.",
            ]
            data: dict[str, Any] = {
                "plan": plan, "method": "carbon", "web_url": url,
                "web_cert_url": plan.get("web_cert_url", ""), "next_steps": steps,
            }
            if ctx.dry_run:
                return OperationResult.success(
                    f"Dry run: would prepare Carbon web jailbreak for {info.get('ProductType')} "
                    f"iOS {info.get('ProductVersion')}: open {url} in device Safari, tap Run, then install "
                    "iocaste untether from Cydia for iOS 9.3.5/9.3.6.", data)
            for line in steps:
                ctx.log(line)
            return OperationResult.success(
                f"Carbon web jailbreak: open Safari on {info.get('ProductType')} "
                f"iOS {info.get('ProductVersion')} and go to {url}, tap Run. After Cydia appears install "
                "'iocaste untether' (untether=" + (plan.get("untether") or "iocaste") + ").", data)
        if method == "carbon":
            return OperationResult.failure(
                f"Carbon web jailbreak is not applicable to {info.get('ProductType', '?')} "
                f"iOS {info.get('ProductVersion', '?')}; recommended={plan.get('recommended') or 'none'}.",
                {"plan": plan})
        want_dopamine = method == "dopamine" or (
            method == "auto" and plan.get("preferred") == "dopamine")
        if want_dopamine:
            if plan.get("method") != "dopamine":
                return OperationResult.failure(
                    f"Dopamine prepare is not applicable to {info.get('ProductType', '?')} "
                    f"iOS {info.get('ProductVersion', '?')}; recommended={plan.get('recommended') or 'none'}. "
                    "Dopamine requires iOS 15+ according to its support matrix.", {"plan": plan})
            if not activation_ok:
                return OperationResult.failure(
                    "Device is not activated; activate/unlock it normally before sideloading Dopamine "
                    "(the legacy Mode B offline A5 flow is not applicable to iOS 15+).", {"plan": plan})
            tools = Path(self.settings.apple_tools_dir)
            cached_ipa = tools / DOPAMINE_META["dest_dir"] / DOPAMINE_META["filename"]
            ipa_path = ctx.get("ipa_path", "").strip()
            sign_mode = ctx.get("sign", "auto").strip().lower() or "auto"
            if sign_mode not in {"auto", "none", "plumesign"}:
                return OperationResult.failure("Invalid sign mode; use auto, none or plumesign.")
            dopamine_steps = [
                "Unlock the device and open the Dopamine app.",
                "Tap Jailbreak and keep the device unlocked until the exploit finishes and the device resprings/reboots.",
                "Dopamine installs a rootless bootstrap under /var/jb (Procursus/Sileo/Zebra, ElleKit).",
                "After every reboot, open the Dopamine app and tap Jailbreak again (semi-untethered; no separate untether package).",
                "Install OpenSSH from Sileo/Zebra if needed, then run 'apple jailbreak-status' to verify rootless artifacts.",
            ]
            ipa_meta: dict[str, Any] | None = None
            if ctx.dry_run:
                if ipa_path:
                    try:
                        ipa_meta = inspect_ipa(ipa_path)
                    except JailbreakError as exc:
                        return OperationResult.failure(str(exc))
                target = ipa_path or str(cached_ipa)
                msg = (f"Dry run: would obtain {DOPAMINE_META['name']} v{DOPAMINE_META['version']} "
                       f"({DOPAMINE_META['size']} bytes, SHA-256 {DOPAMINE_META['sha256'][:12]}), "
                       f"sign with PlumeSign if needed and sideload on {info.get('ProductType')} "
                       f"iOS {info.get('ProductVersion')}. After install, open Dopamine on the device and "
                       "tap Jailbreak (rootless semi-untethered; repeat after every reboot).")
                return OperationResult.success(msg, {
                    "plan": plan, "method": "dopamine", "ipa_path": target, "ipa_meta": ipa_meta,
                    "would_download": not ipa_path and not cached_ipa.is_file(),
                    "plumesign_available": bool(self.settings.apple_plumesign_path),
                    "sign_mode": sign_mode, "license": DOPAMINE_META["license"],
                    "rootless": True, "semi_untethered": True, "next_steps": dopamine_steps,
                })
            try:
                if not ipa_path:
                    dl = ensure_download(
                        DOPAMINE_META["url"], cached_ipa,
                        DOPAMINE_META["sha256"], DOPAMINE_META["size"],
                        timeout=300, log_cb=ctx.log)
                    ipa_path = dl["path"]
                ipa_meta = inspect_ipa(ipa_path)
                if ipa_meta["bundle_id"] != DOPAMINE_META["bundle_id"]:
                    raise JailbreakError(
                        f"Expected Dopamine bundle ID {DOPAMINE_META['bundle_id']}, got "
                        f"{ipa_meta['bundle_id']!r}. Use sideload-ipa for other IPA files.")
                udid = ctx.get("udid", "").strip() or info.get("UniqueDeviceID", "")
                if not udid:
                    raise JailbreakError("Device UDID unavailable; provide udid=...")
                data = self._execute_sideload(ctx, ipa_path, udid, sign_mode)
            except Exception as exc:
                return OperationResult.failure(f"Dopamine prepare failed: {exc}")
            data.update({
                "plan": plan, "method": "dopamine", "ipa_meta": ipa_meta,
                "rootless": True, "semi_untethered": True, "license": DOPAMINE_META["license"],
                "next_steps": dopamine_steps,
            })
            return OperationResult.success(
                f"Dopamine installed on {data['udid']}. Open it on the device and tap Jailbreak "
                "(rootless semi-untethered; re-open Dopamine after every reboot).", data)
        if plan.get("method") != "everpwnage":
            return OperationResult.failure(
                f"EverPwnage prepare is not applicable to {info.get('ProductType', '?')} "
                f"iOS {info.get('ProductVersion', '?')}; recommended={plan.get('recommended') or 'none'}. "
                "Use sideload-ipa for a user-provided IPA or follow the plan notes.", {"plan": plan})
        if not activation_ok:
            return OperationResult.failure(
                "Device is not activated; run apple activation-bypass (Mode B) first, then prepare the jailbreak.",
                {"plan": plan})
        tools = Path(self.settings.apple_tools_dir)
        cached_ipa = tools / "everpwnage" / EVERPWN_META["filename"]
        ipa_path = ctx.get("ipa_path", "").strip()
        sign_mode = ctx.get("sign", "auto").strip().lower() or "auto"
        if sign_mode not in {"auto", "none", "plumesign"}:
            return OperationResult.failure("Invalid sign mode; use auto, none or plumesign.")
        ios9_warning = (
            " WARNING: on iOS 9 sideload verification can fail (ApplicationVerificationFailed 0xe800800d / "
            f"online-auth MIS device identity); Carbon web ({CARBON_META['url']}) is recommended."
            if str(info.get("ProductVersion", "")).startswith("9.") else "")
        ever_ipa_meta: dict[str, Any] | None = None
        if ctx.dry_run:
            if ipa_path:
                try:
                    ever_ipa_meta = inspect_ipa(ipa_path)
                except JailbreakError as exc:
                    return OperationResult.failure(str(exc))
            target = ipa_path or str(cached_ipa)
            msg = (f"Dry run: would obtain {EVERPWN_META['name']} v{EVERPWN_META['version']} "
                   f"({EVERPWN_META['size']} bytes, SHA-256 {EVERPWN_META['sha256'][:12]}), "
                   f"sign with PlumeSign if needed and sideload on {info.get('ProductType')} "
                   f"iOS {info.get('ProductVersion')} (untether={plan.get('untether') or 'unknown'})."
                   + ios9_warning)
            return OperationResult.success(msg, {
                "plan": plan, "method": "everpwnage", "ipa_path": target, "ipa_meta": ever_ipa_meta,
                "would_download": not ipa_path and not cached_ipa.is_file(),
                "plumesign_available": bool(self.settings.apple_plumesign_path), "sign_mode": sign_mode,
                "warning": ios9_warning.strip(),
            })
        try:
            if not ipa_path:
                dl = ensure_download(
                    EVERPWN_META["url"], cached_ipa, EVERPWN_META["sha256"], EVERPWN_META["size"],
                    timeout=180, log_cb=ctx.log)
                ipa_path = dl["path"]
            ever_ipa_meta = inspect_ipa(ipa_path)
            if ever_ipa_meta["bundle_id"] != EVERPWN_META["bundle_id"]:
                raise JailbreakError(
                    f"Expected EverPwnage bundle ID {EVERPWN_META['bundle_id']}, got "
                    f"{ever_ipa_meta['bundle_id']!r}. Use sideload-ipa for other IPA files.")
            udid = ctx.get("udid", "").strip() or info.get("UniqueDeviceID", "")
            if not udid:
                raise JailbreakError("Device UDID unavailable; provide udid=...")
            data = self._execute_sideload(ctx, ipa_path, udid, sign_mode)
        except Exception as exc:
            return OperationResult.failure(f"Jailbreak prepare failed: {exc}")
        data.update({
            "plan": plan, "method": "everpwnage", "ipa_meta": ever_ipa_meta,
            "next_steps": [
                "Open EverPwnage on the device.",
                "Keep 'Install Untether' enabled and tap Jailbreak (the exploit may take a few tries).",
                "The device reboots; run 'apple jailbreak-status' after reboot to confirm the untether and OpenSSH.",
            ],
        })
        return OperationResult.success(
            f"EverPwnage installed on {data['udid']}. Open it on the device, keep Install Untether "
            f"enabled and tap Jailbreak; expected untether={plan.get('untether') or 'auto'}.", data)

    def _op_dfu_status(self, ctx: OperationContext) -> OperationResult:
        info = self._probe_dfu(timeout=6)
        if not info:
            return OperationResult.failure(
                "No Apple DFU/recovery device detected. Put the device in DFU mode and retry.")
        plan = plan_dfu(info)
        pp = self.settings.apple_primepwn_path
        msg = (f"DFU {plan['mode']}: CPID={plan['cpid'] or '?'} family={plan['family']} "
               f"PWND={plan['pwnd'] or 'no'}; method={plan['method']}")
        if plan.get("pwned"):
            msg += "; ready for dfu-send-image"
        return OperationResult.success(msg, {
            "dfu": info, "plan": plan, "primepwn_path": pp, "primepwn_available": bool(pp),
        })

    def _op_dfu_pwn(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: running a BootROM exploit changes the DFU device state. Pass confirm=CONFIRM.")
        try:
            wait = self._ctx_number(ctx, "wait_dfu", 30.0, minimum=0.0)
        except ValueError as exc:
            return OperationResult.failure(str(exc))
        pp = self.settings.apple_primepwn_path
        if ctx.dry_run:
            try:
                info = self._probe_dfu(timeout=3)
            except Exception:
                info = {}
            plan = plan_dfu(info) if info else {
                "method": "primepwn/checkm8-a5", "pwned": False,
                "instructions": ["Probe DFU on real run: A4-era uses primepwn; A5/A6 needs external checkm8-a5 hardware; A7+ uses native checkm8."],
            }
            return OperationResult.success(
                f"Dry run: would inspect DFU ({plan.get('method', 'unknown')}); primepwn "
                f"{'available' if pp else 'missing'}.", {
                    "dfu": info, "plan": plan, "primepwn_available": bool(pp), "is_admin": is_admin(),
                })
        try:
            info = self._wait_for_dfu(ctx, wait) if wait > 0 else self._probe_dfu(timeout=6)
            if not info:
                return OperationResult.failure("No Apple DFU device detected (timed out).")
        except Exception as exc:
            return OperationResult.failure(str(exc))
        plan = plan_dfu(info)
        data: dict[str, Any] = {"dfu": info, "plan": plan}
        if plan.get("pwned"):
            return OperationResult.success(
                f"Device is already pwned ({plan.get('pwnd')}); use dfu-send-image to upload an image.", data)
        method = plan.get("method")
        if method == "checkm8-a5":
            return OperationResult.failure(
                "A5/A5X/A6 devices cannot be pwned from a PC over USB: use external checkm8-a5 hardware "
                "(RP2040/Pi Pico, Arduino + USB Host Shield, or Wii a5mate) or a jailbroken kDFU path. "
                "After pwned DFU is reached (device reports PWND), reconnect and run dfu-send-image.", data)
        if method == "checkm8":
            return OperationResult.failure(
                "A7+ device: use apple ramdisk-boot --pwn-only (native checkm8) for this SoC.", data)
        if method != "primepwn":
            return OperationResult.failure(
                f"Unsupported DFU device/CPID ({plan.get('cpid') or 'unknown'}); no pwn method available.", data)
        if not pp:
            return OperationResult.failure(
                f"primepwn not found in {self.settings.apple_tools_dir}. Run 'apple fetch-tools --components primepwn'.",
                data)
        try:
            psha, psize = PRIMEPWN_META["files"]["primepwn.exe"]
            self._verify_tool(ctx, pp, psha, psize, "primepwn.exe")
        except RuntimeError as exc:
            return OperationResult.failure(str(exc), data)
        if not is_admin():
            return OperationResult.failure(
                "Administrator rights are required to switch the DFU driver and run primepwn.", data)
        try:
            if plan.get("mode") == "DFU":
                self._switch_to_libusbk(ctx)
            res = self._run_logged(ctx, [pp], timeout=60, cwd=str(Path(pp).parent),
                                   env={"USB_TIMEOUT": "1000"})
            pwned = self._probe_pwnd(timeout=5)
            if not pwned:
                for _ in range(5):
                    if not wait_seconds(1, ctx.cancelled):
                        break
                    if self._probe_pwnd(timeout=4):
                        pwned = True
                        break
            if not pwned:
                detail = res.output[-400:] if res.output else f"rc={res.returncode}"
                return OperationResult.failure(
                    f"primepwn finished but device did not report PWND. Re-enter DFU and retry. Output: {detail}",
                    data)
            data["pwned"] = True
            return OperationResult.success(
                f"primepwn pwned {plan.get('family')} (CPID {plan.get('cpid')}); device is in pwned DFU.", data)
        except Exception as exc:
            return OperationResult.failure(f"primepwn DFU pwn failed: {exc}", data)

    def _op_dfu_send_image(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: uploading an iBSS/iBEC image to DFU changes the boot state. Pass confirm=CONFIRM.")
        image = ctx.get("image_path", "").strip()
        if not image:
            return OperationResult.failure("No image path provided (image_path=...).")
        img_path = Path(image)
        if not img_path.is_file():
            return OperationResult.failure(f"Image file not found: {image}")
        size = img_path.stat().st_size
        if size == 0:
            return OperationResult.failure(f"Image file is empty: {image}")
        img_meta = {"path": str(img_path), "size": size, "sha256": hashlib.sha256(img_path.read_bytes()).hexdigest()}
        pp = self.settings.apple_primepwn_path
        if ctx.dry_run:
            try:
                info = self._probe_dfu(timeout=3)
            except Exception:
                info = {}
            plan = plan_dfu(info) if info else {}
            return OperationResult.success(
                f"Dry run: would send {img_path.name} ({size} bytes) to pwned DFU via primepwn; "
                f"primepwn {'available' if pp else 'missing'}.", {
                    "image": img_meta, "dfu": info, "plan": plan, "primepwn_available": bool(pp),
                })
        info = self._probe_dfu(timeout=6)
        if not info:
            return OperationResult.failure("No Apple DFU device detected.")
        plan = plan_dfu(info)
        data: dict[str, Any] = {"image": img_meta, "dfu": info, "plan": plan}
        if not plan.get("pwned"):
            return OperationResult.failure(
                "Device is not in pwned DFU mode (no PWND field). Run dfu-pwn or use checkm8-a5 hardware first.",
                data)
        if not plan.get("upload_supported"):
            return OperationResult.failure(
                f"Image upload is not supported for this DFU CPID ({plan.get('cpid') or 'unknown'}).", data)
        if not pp:
            return OperationResult.failure(
                f"primepwn not found in {self.settings.apple_tools_dir}. Run 'apple fetch-tools --components primepwn'.",
                data)
        try:
            psha, psize = PRIMEPWN_META["files"]["primepwn.exe"]
            self._verify_tool(ctx, pp, psha, psize, "primepwn.exe")
        except RuntimeError as exc:
            return OperationResult.failure(str(exc), data)
        res = self._run_logged(ctx, [pp, str(img_path)], timeout=120, cwd=str(Path(pp).parent))
        if not res.ok:
            detail = res.output[-500:] if res.output else f"rc={res.returncode}"
            return OperationResult.failure(f"primepwn image upload failed: {detail}", data)
        return OperationResult.success(
            f"Sent {img_path.name} to pwned DFU device ({plan.get('family')}).", data)

    def _op_deb_install(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: installing a .deb package modifies the jailbroken device. Pass confirm=CONFIRM.")
        deb_path = ctx.get("deb_path", "").strip()
        preset = ctx.get("preset", "").strip().lower()
        tools = Path(self.settings.apple_tools_dir)
        source = deb_path
        download_needed = False
        if not source:
            if preset in {"cydia-webview", "cydia_webview"}:
                source = str(tools / CYDIA_WEBVIEW_DEB_META["filename"])
                download_needed = not Path(source).is_file()
            else:
                return OperationResult.failure("No deb_path provided (or pass preset=cydia-webview).")
        deb_meta: dict[str, Any] | None = None
        if Path(source).is_file():
            try:
                deb_meta = inspect_deb(source)
            except JailbreakError as exc:
                return OperationResult.failure(str(exc))
        elif not download_needed:
            return OperationResult.failure(f"deb package not found: {source}")
        try:
            port = int(ctx.get("ssh_port") or self.settings.adv_int("apple_ssh_port", 2222))
        except (TypeError, ValueError):
            return OperationResult.failure("Invalid ssh_port.")
        respring = ctx.get("respring", "").strip().lower() in {"1", "true", "yes", "on"}
        if ctx.dry_run:
            pkg = deb_meta["package"] if deb_meta else CYDIA_WEBVIEW_DEB_META["name"]
            return OperationResult.success(
                "Dry run: would " + ("download and " if download_needed else "") +
                f"install {pkg} via SSH root@127.0.0.1:{port} (jailbroken + OpenSSH required).", {
                    "source": source, "preset": preset, "would_download": download_needed,
                    "deb": deb_meta, "ssh_port": port, "respring": respring,
                })
        started = False
        try:
            if download_needed:
                ensure_download(CYDIA_WEBVIEW_DEB_META["url"], source, CYDIA_WEBVIEW_DEB_META["sha256"],
                                CYDIA_WEBVIEW_DEB_META["size"], timeout=60, log_cb=ctx.log)
                deb_meta = inspect_deb(source)
            if deb_meta is None:
                deb_meta = inspect_deb(source)
            reachable, started = self._ensure_ssh(ctx, port, attempts=5, timeout=3.0)
            if not reachable:
                return OperationResult.failure(
                    f"Cannot connect to root@127.0.0.1:{port} (root/alpine). A jailbroken device with "
                    "OpenSSH and the native usbmux SSH tunnel are required.")
            pkg = re.sub(r"[^A-Za-z0-9._+-]", "_", deb_meta.get("package") or Path(source).stem) or "tweak"
            remote = f"/tmp/tf-{pkg}.deb"
            ctx.log(f"Uploading {Path(source).name} -> {remote} ...")
            self._ssh_upload_file(port, source, remote)
            rc, out, err = self._run_ssh(
                port,
                f"if [ -x /usr/bin/dpkg ]; then /usr/bin/dpkg -i {shlex.quote(remote)}; "
                f"else dpkg -i {shlex.quote(remote)}; fi",
                timeout=120)
            output = "\n".join(x for x in (out.strip(), err.strip()) if x)
            if output:
                for line in output.splitlines()[:20]:
                    ctx.log("  " + line[:500])
            if rc != 0:
                return OperationResult.failure(
                    f"dpkg -i failed (rc={rc}): {output[-500:] or 'no output'}",
                    {"deb": deb_meta, "ssh_port": port, "remote": remote})
            try:
                self._run_ssh(port, f"rm -f {shlex.quote(remote)}", timeout=15)
            except Exception:
                pass
            respring_rc: int | None = None
            if respring:
                try:
                    respring_rc, _o, _e = self._run_ssh(port, "/usr/bin/killall -9 SpringBoard", timeout=15)
                except Exception as exc:
                    ctx.log(f"Respring request failed: {exc}")
            return OperationResult.success(
                f"Installed {deb_meta.get('package')} {deb_meta.get('version', '')} over SSH"
                + ("; respring requested." if respring else "."), {
                    "deb": deb_meta, "ssh_port": port, "remote": remote,
                    "respring": respring, "respring_rc": respring_rc,
                })
        except Exception as exc:
            return OperationResult.failure(f"deb installation failed: {exc}")
        finally:
            if started:
                self._stop_iproxy()

    def _op_prepare_dfu_driver(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: pass confirm=CONFIRM to verify native Apple DFU USB access.")
        admin = is_admin()
        before = get_apple_dfu_driver_status()
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would verify the native PyUSB/libUSB Apple DFU transport and report the Windows DFU "
                "driver binding (no external driver staging script or helper is used).",
                {"backend": "native-usb", "is_admin": admin, "driver_before": before,
                 "driver": before, "script": ""})
        try:
            from turboflash.device import apple_usb
            apple_usb._prepare_pyusb(self._usb_dll_dirs())
        except Exception as exc:
            return OperationResult.failure(f"Native PyUSB/libusb backend is unavailable: {exc}",
                                           {"is_admin": admin, "driver_before": before})
        data = {"backend": "native-usb", "is_admin": admin, "driver_before": before}
        if before.get("dfu_present"):
            info = apple_native.native_dfu_info(self._usb_dll_dirs(), timeout=4.0)
            data["dfu"] = info
            if not info:
                return OperationResult.failure(
                    "An Apple DFU device is present, but the native USB transport cannot open it. Bind a "
                    "WinUSB/libusb-compatible driver to the DFU interface in Windows Device Manager and retry.",
                    data)
            ctx.progress(100, "Native Apple DFU USB transport verified")
            return OperationResult.success(
                f"Native Apple DFU USB transport is ready: {info.get('PRODUCT') or info.get('MODEL') or 'Apple device'} "
                f"(CPID {info.get('CPID') or '?'}).", data)
        ctx.progress(100, "Native Apple USB backend ready")
        return OperationResult.success(
            "Native Apple USB/DFU backend ready (PyUSB/libUSB). No external driver staging script is required; "
            "connect a supported device in DFU mode to verify its Windows driver binding.", data)

    def _op_iso_verify(self, ctx: OperationContext) -> OperationResult:
        iso_path = ctx.get("iso_path") or self.settings.bootra1n_iso
        pinned = os.path.normcase(os.path.abspath(iso_path)) == os.path.normcase(os.path.abspath(self.settings.bootra1n_iso))
        info = validate_iso(iso_path,
                            expected_sha256=self.settings.bootra1n_sha256 if pinned else "",
                            expected_size=self.settings.bootra1n_size if pinned else None)
        data = info.__dict__.copy()
        data["pinned"] = pinned
        if not info.size_ok or not info.sha256_ok or not info.is_hybrid:
            return OperationResult.failure("ISO validation failed: " + "; ".join(info.issues), data)
        msg = f"ISO verified: {info.size} bytes, SHA-256 {info.sha256}, hybrid MBR+ISO9660 OK."
        return OperationResult.success(msg, data)

    def _op_usb_write(self, ctx: OperationContext) -> OperationResult:
        try:
            disk_number = int(ctx.get("disk_number", ""))
        except ValueError:
            return OperationResult.failure("No valid USB disk number provided.")
        iso_path = ctx.get("iso_path") or self.settings.bootra1n_iso
        pinned = os.path.normcase(os.path.abspath(iso_path)) == os.path.normcase(os.path.abspath(self.settings.bootra1n_iso))
        allow_unverified = ctx.get("allow_unverified", "").strip().lower() in {"1", "true", "yes", "on"}
        if not pinned and not allow_unverified and not ctx.dry_run:
            return OperationResult.failure(
                "The selected ISO is not the pinned bootra1n image. Enable 'allow unverified/custom ISO' explicitly to continue.")
        if not ctx.dry_run and not is_admin() and self.device_factory is None:
            return OperationResult.failure("Administrator rights are required to write a physical USB disk.")
        disks = enumerate_usb_disks()
        disk = next((d for d in disks if d.number == disk_number), None)
        if disk is None:
            # Allow a JSON disk description for tests/automation when explicitly provided.
            if self.device_factory is not None and ctx.get("disk_number"):
                disk = UsbDisk(number=disk_number, model="Injected test disk", serial=ctx.get("disk_serial", "TEST"),
                               size_bytes=ctx.get("disk_size") and int(ctx.get("disk_size")) or (1 << 40),
                               bus_type="USB", interface_type="USB", pnp_device_id="USB\\VID_TEST")
            else:
                return OperationResult.failure(f"USB disk {disk_number} was not found (enumerate USB disks first).")
        verify = ctx.get("verify", "1").strip().lower() not in {"0", "false", "no", "off"}
        result = write_iso(
            iso_path, disk, confirm_token=ctx.get("confirm", ""),
            progress=lambda pct, msg: ctx.progress(pct, msg),
            verify=verify, dry_run=ctx.dry_run, allow_unverified=allow_unverified,
            expected_sha256=self.settings.bootra1n_sha256 if pinned else "",
            expected_size=self.settings.bootra1n_size if pinned else None,
            device_factory=self.device_factory,
        )
        data = dict(result.get("data") or {})
        if result.get("iso"):
            data.setdefault("iso", result["iso"])
        if result.get("disk"):
            data.setdefault("disk", result["disk"])
        if result.get("warnings"):
            data["warnings"] = result["warnings"]
        return OperationResult(bool(result.get("ok")), str(result.get("message") or ""), data)

    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        if op_id == "device_info":
            return self._op_device_info(ctx)
        if op_id == "prepare_dfu_driver":
            return self._op_prepare_dfu_driver(ctx)
        if op_id == "ramdisk_boot":
            return self._op_ramdisk_boot(ctx)
        if op_id == "ssh_command":
            return self._op_ssh_command(ctx)
        if op_id == "activation_deactivate":
            return self._op_activation_deactivate(ctx)
        if op_id == "activation_bypass":
            return self._op_activation_bypass(ctx)
        if op_id == "icloud_fix":
            return self._op_icloud_fix(ctx)
        if op_id == "activation_status":
            return self._op_activation_status(ctx)
        if op_id == "activation_record_verify":
            return self._op_activation_record_verify(ctx)
        if op_id == "mobilegestalt_patch":
            return self._op_mobilegestalt_patch(ctx)
        if op_id == "unlock_status":
            return self._op_unlock_status(ctx)
        if op_id == "unlock_flow":
            return self._op_unlock_flow(ctx)
        if op_id == "online_activate":
            return self._op_online_activate(ctx)
        if op_id == "probe_albert":
            return self._op_probe_albert(ctx)
        if op_id == "fetch_tools":
            return self._op_fetch_tools(ctx)
        if op_id == "sideload_ipa":
            return self._op_sideload_ipa(ctx)
        if op_id == "jailbreak_status":
            return self._op_jailbreak_status(ctx)
        if op_id == "jailbreak_prepare":
            return self._op_jailbreak_prepare(ctx)
        if op_id == "dfu_status":
            return self._op_dfu_status(ctx)
        if op_id == "dfu_pwn":
            return self._op_dfu_pwn(ctx)
        if op_id == "dfu_send_image":
            return self._op_dfu_send_image(ctx)
        if op_id == "deb_install":
            return self._op_deb_install(ctx)
        if op_id == "iso_verify":
            return self._op_iso_verify(ctx)
        if op_id == "usb_write":
            return self._op_usb_write(ctx)
        return OperationResult.failure(f"Unknown Apple operation: {op_id}")
