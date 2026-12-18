"""Apple plugin: detection, checkm8 SSH ramdisk, activation binding, bootra1n USB writer."""
from __future__ import annotations

import os
import re
import subprocess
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
from turboflash.core.process import CREATE_NO_WINDOW, run_process, which
from turboflash.core.settings import Settings
from turboflash.core.trust import check_helper
from turboflash.device.apple import (
    DEFAULT_IDEVICEINFO_KEYS,
    deactivate_activation,
    get_irecovery_info,
    list_normal_udids,
    normalize_hex,
    read_idevice_info,
)
from turboflash.device.windows import (
    find_apple_dfu_inf,
    get_apple_dfu_driver_status,
    get_dfu_pnp_info,
    get_libusbk_published_inf,
    is_admin,
    save_apple_dfu_inf,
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
    """Resolve a supported ramdisk product type from DFU info; mirrors ramdisk.ps1 logic."""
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
    description = "checkm8 SSH ramdisk, normal-mode info, owner-authorized activation service, and bootra1n USB media."

    def __init__(self, settings: Settings, device_factory=None):
        super().__init__(settings)
        self.device_factory = device_factory
        self._iproxy_proc: subprocess.Popen | None = None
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
                          "Python port of the verified ramdisk.ps1 flow: DFU detection, driver handoff, gaster pwn, irecovery uploads, iproxy + SSH wait. Requires Administrator. Supported: iPhone 6 and iPad mini 2.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("ssh_command",
                          "Run ramdisk SSH command",
                          "Run a command on 127.0.0.1:<port> as root/alpine via the ramdisk SSH tunnel. Shortcuts: mount, reboot.",
                          self.id, RiskLevel.CAUTION, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("activation_deactivate",
                          "Deactivate activation (owner-authorized)",
                          "Start Apple's mobileactivation service and call mobileactivation_deactivate via Hacktivator's imobiledevice.dll. Destructive/high-risk: only for devices you own or are authorized to service. No remote activation endpoints.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec("iso_verify",
                          "Verify bootra1n ISO",
                          "Check ISO size, pinned SHA-256, MBR signature and ISO9660 layout for the configured bootra1n image.",
                          self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("usb_write",
                          "Write bootra1n ISO to USB",
                          "Raw-write the verified hybrid ISO to a physical USB disk, then read back and verify SHA-256. Destructive: requires Administrator and typed confirmation.",
                          self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True),
            OperationSpec("launch_hacktivator",
                          "Launch Hacktivator (fallback)",
                          "Launch the locally installed Hacktivator GUI as an optional fallback. TurboFlash never automates it or its network calls.",
                          self.id, RiskLevel.SAFE, BackendKind.EXTERNAL),
        ]

    # -------------------------------------------------------------- helpers
    def _irecovery_cwd(self) -> str | None:
        p = self.settings.irecovery_path
        return str(Path(p).parent) if p else None

    def _require_trusted(self, ctx: OperationContext, *keys: str) -> None:
        errors: list[str] = []
        for key in keys:
            ok, msg, _st = check_helper(key, self.settings)
            if msg:
                ctx.log(msg)
            if not ok:
                errors.append(msg)
        if errors:
            raise RuntimeError("Helper integrity check failed: " + " | ".join(errors))

    def _probe_dfu(self, timeout: float = 8.0, cancel=None) -> dict[str, str]:
        if self.settings.irecovery_path and not check_helper("irecovery", self.settings)[0]:
            return {}
        return get_irecovery_info(self.settings.irecovery_path, cwd=self._irecovery_cwd(),
                                  timeout=timeout, cancel=cancel)

    def _probe_pwnd(self, timeout: float = 8.0) -> bool:
        info = self._probe_dfu(timeout=timeout)
        if info and any(info.get(k) for k in ("PWND",)):
            return True
        pnp = get_dfu_pnp_info()
        return bool(pnp and extract_pwnd(pnp.get("instance_id", "")))

    def _normal_info(self) -> tuple[list[str], dict[str, str]]:
        if not check_helper("idevice_id", self.settings)[0] or not check_helper("ideviceinfo", self.settings)[0]:
            return [], {}
        udids = list_normal_udids(self.settings.hacktivator_idevice_id)
        if not udids:
            return [], {}
        return udids, read_idevice_info(self.settings.hacktivator_ideviceinfo, DEFAULT_IDEVICEINFO_KEYS, udid=udids[0])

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
        self._require_trusted(ctx, "set_dfu_driver")
        pnp = get_dfu_pnp_info()
        if pnp and pnp.get("service", "").lower() == "libusbk":
            return
        if pnp and re.fullmatch(r"oem\d+\.inf", pnp.get("inf", ""), re.IGNORECASE):
            save_apple_dfu_inf(self.settings.ramdisk_dir, pnp["inf"])
        published = get_libusbk_published_inf()
        helper = self.settings.set_dfu_driver_path
        if not published:
            raise RuntimeError("DFU device is not using libusbK and the libusbK package is not staged. Run ramdisk.cmd driver first.")
        if not helper:
            raise RuntimeError("SetDfuDriver.exe helper was not found.")
        ctx.log(f"Switching DFU device to libusbK ({Path(published).name})...")
        res = run_process([helper, DFU_HWID, published], timeout=60)
        if res.output.strip():
            ctx.log(res.output.strip())
        for _ in range(10):
            if not wait_seconds(1, ctx.cancelled):
                raise RuntimeError("Cancelled.")
            pnp2 = get_dfu_pnp_info()
            if pnp2 and pnp2.get("service", "").lower() == "libusbk":
                ctx.log("DFU device is now bound to libusbK.")
                return
        raise RuntimeError("DFU device did not switch to libusbK within 10s.")

    def _switch_to_apple_winusb(self, ctx: OperationContext) -> None:
        self._require_trusted(ctx, "set_dfu_driver")
        pnp = None
        for _ in range(12):
            pnp = get_dfu_pnp_info()
            if pnp:
                break
            if not wait_seconds(1, ctx.cancelled):
                raise RuntimeError("Cancelled.")
        if not pnp:
            raise RuntimeError("DFU device disappeared after pwn.")
        if pnp.get("service", "").lower() != "libusbk":
            return
        inf = find_apple_dfu_inf(self.settings.ramdisk_dir)
        helper = self.settings.set_dfu_driver_path
        if not inf:
            raise RuntimeError("Could not locate Apple WinUSB DFU driver INF (appleusb.inf).")
        if not helper:
            raise RuntimeError("SetDfuDriver.exe helper was not found.")
        ctx.log(f"Switching pwned DFU device to Apple WinUSB ({Path(inf).name})...")
        res = run_process([helper, DFU_HWID, inf], timeout=60)
        if res.output.strip():
            ctx.log(res.output.strip())
        for _ in range(12):
            if not wait_seconds(1, ctx.cancelled):
                raise RuntimeError("Cancelled.")
            pnp2 = get_dfu_pnp_info()
            if pnp2 and pnp2.get("service", "").lower() != "libusbk":
                ctx.log("DFU device handed back to Apple WinUSB.")
                return
        raise RuntimeError("DFU device did not switch back to Apple WinUSB within 12s.")

    def _invoke_pwn(self, ctx: OperationContext, timeout: float = 45.0) -> None:
        self._require_trusted(ctx, "gaster")
        gaster = self.settings.gaster_path
        if not gaster:
            raise RuntimeError("gaster binary not found under drivers\\gaster\\win64.")
        ctx.log(f"Running checkm8 exploit: {Path(gaster).name} pwn")
        env = os.environ.copy()
        env["USB_TIMEOUT"] = "1000"
        try:
            proc = subprocess.Popen(
                [gaster, "pwn"], cwd=str(Path(gaster).parent), env=env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW)
        except OSError as exc:
            raise RuntimeError(f"Could not start gaster: {exc}") from exc
        pwned = False
        deadline = time.monotonic() + timeout
        try:
            while time.monotonic() < deadline:
                if ctx.cancelled():
                    raise RuntimeError("Cancelled during checkm8 pwn.")
                if self._probe_pwnd(timeout=5):
                    pwned = True
                    break
                if proc.poll() is not None:
                    # One last PnP probe even if gaster exited.
                    if self._probe_pwnd(timeout=3):
                        pwned = True
                    break
                wait_seconds(1, ctx.cancelled)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    out, err = proc.communicate(timeout=4)
                except Exception:
                    proc.kill()
                    out, err = proc.communicate(timeout=4)
            else:
                try:
                    out, err = proc.communicate(timeout=2)
                except Exception:
                    out, err = "", ""
            for label, text in (("gaster stdout", out), ("gaster stderr", err)):
                if text and text.strip():
                    ctx.log(f"[{label}] {text.strip()[-1500:]}")
        if not pwned:
            raise RuntimeError("gaster pwn did not result in a PWND device. Re-enter DFU and retry (checkm8 may need more than one attempt).")
        ctx.log("Device is pwned (PWND detected).")

    def _upload_file(self, ctx: OperationContext, path: str, timeout: float = 60.0) -> None:
        self._require_trusted(ctx, "irecovery")
        ire = self.settings.irecovery_path
        if not ire:
            raise RuntimeError("irecovery.exe not found.")
        res = run_process([ire, "-v", "-v", "-f", path], timeout=timeout, cwd=self._irecovery_cwd(),
                          cancel=ctx.cancelled)
        output = res.output
        if res.cancelled or res.timed_out or res.returncode != 0 or "100.0%" not in output:
            tail = output.strip().splitlines()[-4:] if output.strip() else []
            raise RuntimeError(f"irecovery failed uploading {Path(path).name} (rc={res.returncode}, timed_out={res.timed_out}): {' | '.join(tail)}")
        ctx.log(f"Uploaded {Path(path).name} (100.0%)")

    def _send_irecovery_cmd(self, ctx: OperationContext, command: str, ignore_errors: bool = False,
                            timeout: float = 20.0) -> None:
        self._require_trusted(ctx, "irecovery")
        ire = self.settings.irecovery_path
        if not ire:
            raise RuntimeError("irecovery.exe not found.")
        res = run_process([ire, "-v", "-v", "-c", command], timeout=timeout, cwd=self._irecovery_cwd(),
                          cancel=ctx.cancelled)
        output = res.output
        bad = res.cancelled or res.timed_out or res.returncode != 0 or bool(
            re.search(r"\berror\b|\bfailed\b|unable", output, re.IGNORECASE))
        if bad:
            if ignore_errors:
                ctx.log(f"irecovery command '{command}' reported an error (ignored).")
                return
            raise RuntimeError(f"irecovery command '{command}' failed (rc={res.returncode}): {output.strip()[-400:]}")
        ctx.log(f"irecovery command OK: {command}")

    # -------------------------------------------------------------- iproxy/SSH
    def _start_iproxy(self, ctx: OperationContext, port: int) -> subprocess.Popen:
        self._require_trusted(ctx, "iproxy")
        iproxy = self.settings.iproxy_path
        if not iproxy:
            raise RuntimeError("iproxy.exe not found in the ramdisk module Library folder.")
        try:
            proc = subprocess.Popen(
                [iproxy, f"{port}:22"], cwd=str(Path(iproxy).parent),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW)
        except OSError as exc:
            raise RuntimeError(f"Could not start iproxy: {exc}") from exc
        self._iproxy_proc = proc
        self._iproxy_port = port
        ctx.log(f"Started iproxy on 127.0.0.1:{port} (PID {proc.pid}).")
        return proc

    def _stop_iproxy(self) -> None:
        proc = self._iproxy_proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self._iproxy_proc = None

    @staticmethod
    def _ssh_connect(port: int, timeout: float = 4.0):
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
            return OperationResult.failure("No normal-mode Apple device found (idevice_id returned no UDID).")
        data = {"udids": udids, "info": info, "helper": self.settings.hacktivator_ideviceinfo}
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
        ramdisk_dir = self.settings.ramdisk_dir

        # Local preflight checks (also usable as dry-run plan).
        if requested and requested not in RAMDISK_PRODUCTS:
            return OperationResult.failure(f"Unsupported product '{requested}'. Supported: {', '.join(RAMDISK_PRODUCTS)}")
        helper_issues: list[str] = []
        trust_issues: list[str] = []
        for key in ("irecovery", "gaster", "iproxy", "set_dfu_driver"):
            ok, msg, _st = check_helper(key, self.settings)
            if msg and _st is not None and _st.exists:
                ctx.log(msg)
            if not ok:
                trust_issues.append(msg)
        if trust_issues:
            return OperationResult.failure("Helper preflight failed: " + " | ".join(trust_issues),
                                           {"helper_issues": trust_issues})
        if not self.settings.irecovery_path:
            helper_issues.append("irecovery.exe missing")
        if not self.settings.gaster_path:
            helper_issues.append("gaster.exe missing")
        if not self.settings.iproxy_path:
            helper_issues.append("iproxy.exe missing")
        if not self.settings.set_dfu_driver_path:
            helper_issues.append("SetDfuDriver.exe missing")
        if helper_issues and not skip_pwn:
            return OperationResult.failure("Missing helpers: " + ", ".join(helper_issues))
        admin = is_admin()
        driver = get_apple_dfu_driver_status()
        driver_ready = bool(driver.get("libusbk_staged"))
        driver_msg = (
            f"libusbK DFU driver package staged: {Path(driver.get('published_inf', '')).name}"
            if driver_ready else
            "libusbK DFU driver package is NOT staged. Run 'Prepare Apple DFU driver (libusbK)' first."
        )
        ctx.log(driver_msg)
        if ctx.dry_run:
            msg = "Dry run: ramdisk boot preflight passed" + ("" if admin else " (NOTE: Administrator rights required for real run)")
            if not skip_pwn and not driver_ready:
                msg += " — WARNING: " + driver_msg
            return OperationResult.success(
                msg,
                {"product": requested or "auto", "skip_pwn": skip_pwn, "ssh_port": ssh_port,
                 "helpers_ok": not helper_issues, "is_admin": admin, "ramdisk_dir": ramdisk_dir,
                 "driver_staged": driver_ready, "driver": driver})
        if not admin:
            return OperationResult.failure("Administrator rights are required for driver switching and checkm8 boot.")
        if not skip_pwn and not driver_ready:
            return OperationResult.failure(
                "libusbK DFU driver package is not staged. Run the Apple operation 'Prepare Apple DFU driver (libusbK)' first, then retry.",
                {"driver": driver})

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
                ctx.progress(12, "Switching DFU driver to libusbK")
                self._switch_to_libusbk(ctx)
                if not wait_seconds(2, ctx.cancelled):
                    return OperationResult.failure("Cancelled.")
            if not skip_pwn:
                ctx.progress(20, "Running checkm8 exploit")
                self._invoke_pwn(ctx)
            elif not info.get("PWND"):
                ctx.log("SkipPwn set, but device does not report PWND. Boot may fail.")

            if mode_dfu:
                ctx.progress(28, "Restoring Apple WinUSB driver")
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
                    return OperationResult.failure("libirecovery cannot see the DFU device after switching back to Apple WinUSB.")
                ctx.log(f"libirecovery sees DFU: PRODUCT={ire.get('PRODUCT')} MODEL={ire.get('MODEL')} CPID={ire.get('CPID')} PWND={ire.get('PWND')}")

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

            ctx.progress(80, "Starting iproxy and waiting for SSH")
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
        trust_ok, trust_msg, _st = check_helper("imobiledevice_dll", self.settings)
        if trust_msg:
            ctx.log(trust_msg)
        if not trust_ok:
            return OperationResult.failure(trust_msg)
        if ctx.dry_run:
            return OperationResult.success("Dry run: would call mobileactivation_deactivate on the connected normal-mode device.",
                                           {"dll": self.settings.hacktivator_imobiledevice_dll})
        ok, message, rc = deactivate_activation(self.settings.hacktivator_win,
                                                binding_factory=getattr(self, "activation_binding_factory", None))
        data = {"returncode": rc, "dll": self.settings.hacktivator_imobiledevice_dll}
        return OperationResult(ok, message, data)

    def _op_prepare_dfu_driver(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure("Confirmation required: pass confirm=CONFIRM to stage/trust the bundled libusbK DFU driver package.")
        script = Path(self.settings.ramdisk_dir) / "ramdisk.ps1"
        powershell = which("powershell.exe") or which("powershell") or r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
        admin = is_admin()
        before = get_apple_dfu_driver_status()
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would run ramdisk.ps1 driver to trust the bundled certificate and stage the libusbK DFU driver."
                + ("" if admin else " (NOTE: Administrator rights required)"),
                {"script": str(script), "powershell": powershell, "is_admin": admin, "driver_before": before})
        if not admin:
            return OperationResult.failure("Administrator rights are required to trust the certificate and stage the DFU driver.")
        if not script.is_file():
            return OperationResult.failure(f"ramdisk.ps1 not found: {script}")
        ctx.log("Staging Apple DFU driver (libusbK) using the verified ramdisk.ps1 driver step...")
        ctx.progress(15, "Running driver staging script")
        res = run_process(
            [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), "driver"],
            cwd=self.settings.ramdisk_dir, timeout=240, cancel=ctx.cancelled,
        )
        for line in res.output.splitlines():
            if line.strip():
                ctx.log(line.rstrip())
        after = get_apple_dfu_driver_status()
        data = {"script": str(script), "returncode": res.returncode, "timed_out": res.timed_out,
                "driver_before": before, "driver_after": after}
        if res.error or res.timed_out or res.returncode != 0:
            return OperationResult.failure(
                f"Driver staging failed (rc={res.returncode}, timed_out={res.timed_out}): {res.error or res.output.strip()[-300:]}",
                data)
        if not after.get("libusbk_staged"):
            return OperationResult.failure(
                "Driver script finished, but the libusbK DFU package was not detected by pnputil /enum-drivers.", data)
        ctx.progress(100, "Apple DFU driver staged")
        return OperationResult.success(
            f"Apple DFU driver ready: libusbK package staged ({Path(after.get('published_inf', '')).name}). "
            "You can now boot the checkm8 SSH ramdisk on a supported DFU device.", data)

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

    def _op_launch_hacktivator(self, ctx: OperationContext) -> OperationResult:
        exe = self.settings.hacktivator_exe
        if not exe:
            return OperationResult.failure(f"Hacktivator executable not found under {self.settings.hacktivator_dir}")
        if ctx.dry_run:
            return OperationResult.success(f"Dry run: would launch {exe}", {"exe": exe})
        try:
            proc = subprocess.Popen([exe], cwd=self.settings.hacktivator_dir)
        except OSError as exc:
            return OperationResult.failure(f"Could not launch Hacktivator: {exc}")
        return OperationResult.success(f"Launched Hacktivator (PID {proc.pid}).", {"pid": proc.pid, "exe": exe})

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
        if op_id == "iso_verify":
            return self._op_iso_verify(ctx)
        if op_id == "usb_write":
            return self._op_usb_write(ctx)
        if op_id == "launch_hacktivator":
            return self._op_launch_hacktivator(ctx)
        return OperationResult.failure(f"Unknown Apple operation: {op_id}")
