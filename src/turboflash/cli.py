"""TurboFlash command-line interface (mirrors plugin operations used by the UI)."""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from turboflash import __version__
from turboflash.core.models import OperationContext, OperationResult
from turboflash.core.settings import load_settings
from turboflash.core.trust import allow_unverified, verify_all_helpers
from turboflash.plugins.base import Plugin
from turboflash.plugins.registry import build_plugins
from turboflash.usb.writer import enumerate_usb_disks


def _progress(percent: int, message: str) -> None:
    if message:
        print(f"[{percent:3d}%] {message}", file=sys.stderr)
    else:
        print(f"[{percent:3d}%]", file=sys.stderr)


def _log(line: str) -> None:
    print(f"  {line}", file=sys.stderr)


def _ctx(plugin: str, operation: str, *, inputs: dict[str, str] | None = None,
         dry_run: bool = False, quiet: bool = False) -> OperationContext:
    return OperationContext(
        plugin=plugin, operation=operation, input=dict(inputs or {}), dry_run=dry_run,
        settings=load_settings(), log_cb=None if quiet else _log,
        progress_cb=None if quiet else _progress,
    )


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "value"):
        return obj.value
    if hasattr(obj, "__dict__"):
        return obj.__dict__
    return str(obj)


def _print_result(result: OperationResult, as_json: bool = True) -> int:
    if as_json:
        print(json.dumps({"ok": result.ok, "message": result.message, "data": result.data},
                         indent=2, ensure_ascii=False, default=_json_default))
    else:
        print(("OK: " if result.ok else "FAILED: ") + result.message)
        if result.data.get("guide"):
            print(result.data["guide"])
    return 0 if result.ok else 1


def _run_op(plugins: dict[str, Plugin], plugin: str, op_id: str, *, inputs: dict[str, str] | None = None,
            dry_run: bool = False, as_json: bool = True) -> int:
    ctx = _ctx(plugin, op_id, inputs=inputs, dry_run=dry_run, quiet=not as_json)
    try:
        result = plugins[plugin].run(op_id, ctx)
    except Exception as exc:  # last-resort CLI error handling
        result = OperationResult.failure(f"Unexpected error: {exc}")
    return _print_result(result, as_json=as_json)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="turboflash",
        description="TurboFlash CLI (Samsung, Qualcomm, Apple, plus MediaTek/Unisoc/Xiaomi/Huawei scaffolds)",
    )
    p.add_argument("--version", action="version", version=f"TurboFlash {__version__}")
    sub = p.add_subparsers(dest="group", required=True)

    plugin_choices = ["all", "samsung", "qualcomm", "apple", "mediatek", "unisoc", "xiaomi", "huawei"]
    d = sub.add_parser("detect", help="Detect devices for one plugin or all")
    d.add_argument("plugin", nargs="?", default="all", choices=plugin_choices)
    d.add_argument("--json", action="store_true", help="Print JSON (default)")

    t = sub.add_parser("trust", help="Verify optional pinned external helper binaries")
    ts = t.add_subparsers(dest="action", required=True)
    a = ts.add_parser("verify", help="Check optional SHA-256/size pins in manifests/tool_hashes.toml")
    a.add_argument("--json", action="store_true")

    # Samsung -----------------------------------------------------------------
    s = sub.add_parser("samsung", help="Samsung operations")
    ss = s.add_subparsers(dest="action", required=True)
    a = ss.add_parser("read-info", help="Experimental AT info read")
    a.add_argument("--port", default="")
    a = ss.add_parser("enable-adb", help="Send the recovered 7-command AT sequence to enable ADB")
    a.add_argument("--port", default="")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = ss.add_parser("frp-unlock-at", help="Experimental OEM FRP AT sequence with optional local payload staging")
    a.add_argument("--port", default="", help="Samsung modem COM port (blank = first detected)")
    a.add_argument("--confirm", default="")
    a.add_argument("--frp-token", default="", help="Type FRP_AT to confirm")
    a.add_argument("--payload", default="", help="Optional user-supplied local APK/DEX file")
    a.add_argument("--payload-kind", default="apk", choices=["apk", "dex"])
    a.add_argument("--payload-sha256", default="", help="Required SHA-256 when --payload is supplied")
    a.add_argument("--dry-run", action="store_true")
    a = ss.add_parser("at", help="Send a user-entered AT command")
    a.add_argument("--port", default="")
    a.add_argument("--command", required=True)
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = ss.add_parser("adb-info", help="ADB properties")
    a.add_argument("--serial", default="")
    a = ss.add_parser("adb-reboot", help="Reboot via ADB")
    a.add_argument("--serial", default="")
    a.add_argument("--target", default="system", choices=["system", "recovery", "download"])
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = ss.add_parser("guide", help="Show observed FRP workflow notes")
    a.add_argument("--json", action="store_true")

    # Qualcomm ----------------------------------------------------------------
    q = sub.add_parser("qualcomm", help="Qualcomm operations")
    qs = q.add_subparsers(dest="action", required=True)
    a = qs.add_parser("adb-info", help="ADB properties")
    a.add_argument("--serial", default="")
    a = qs.add_parser("fastboot-info", help="Fastboot getvar all")
    a.add_argument("--serial", default="")
    a = qs.add_parser("reboot", help="Reboot/change mode")
    a.add_argument("--transport", default="adb", choices=["adb", "fastboot"])
    a.add_argument("--mode", default="system", choices=["system", "bootloader", "recovery", "edl"])
    a.add_argument("--serial", default="")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("edl-info", help="Connect via Sahara/Firehose and query EDL info")
    a.add_argument("--loader", default="", help="Firehose loader file (prog_firehose_ddr.elf/.mbn) or folder")
    a.add_argument("--memory", default="auto", choices=["auto", "emmc", "ufs"])
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("edl-plan", help="Auto-discover and validate an EDL firmware package (no device access)")
    a.add_argument("--package", default="", help="Firmware package folder to scan")
    a.add_argument("--select", default="", help="1-based candidate number when multiple packages exist")
    a.add_argument("--rawprogram", default="", help="Explicit rawprogram*.xml path")
    a.add_argument("--patch", default="", help="Explicit patch*.xml path")
    a.add_argument("--loader", default="", help="Firehose loader file or folder")
    a.add_argument("--allow-wipe", action="store_true",
                   help="Allow selecting a package/XML flagged as wipe/erase/format variant")
    a = qs.add_parser("edl-frp-erase", help="Back up and erase the FRP partition via EDL/Firehose")
    a.add_argument("--loader", default="")
    a.add_argument("--lun", default="auto", help="LUN 0-5 or 'auto' (scan all LUNs)")
    a.add_argument("--partition", default="frp")
    a.add_argument("--memory", default="auto", choices=["auto", "emmc", "ufs"])
    a.add_argument("--start-sector", type=int, default=None)
    a.add_argument("--num-sectors", type=int, default=None)
    a.add_argument("--sector-size", type=int, default=None, choices=[512, 4096])
    a.add_argument("--backup-dir", default="")
    a.add_argument("--reset", action="store_true")
    a.add_argument("--no-verify", action="store_true")
    a.add_argument("--skip-backup", action="store_true")
    a.add_argument("--confirm", default="")
    a.add_argument("--erase-token", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("edl-backup-partition", help="Back up one partition via EDL/Firehose (read-only)")
    a.add_argument("--loader", default="")
    a.add_argument("--partition", default="frp")
    a.add_argument("--lun", default="auto")
    a.add_argument("--memory", default="auto", choices=["auto", "emmc", "ufs"])
    a.add_argument("--start-sector", type=int, default=None)
    a.add_argument("--num-sectors", type=int, default=None)
    a.add_argument("--sector-size", type=int, default=None, choices=[512, 4096])
    a.add_argument("--backup-dir", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("edl-flash-partition", help="Back up and flash one partition via EDL/Firehose")
    a.add_argument("--loader", default="")
    a.add_argument("--partition", required=True)
    a.add_argument("--image", required=True)
    a.add_argument("--lun", default="auto")
    a.add_argument("--memory", default="auto", choices=["auto", "emmc", "ufs"])
    a.add_argument("--sector-size", type=int, default=None, choices=[512, 4096])
    a.add_argument("--backup-dir", default="")
    a.add_argument("--skip-backup", action="store_true")
    a.add_argument("--no-verify", action="store_true")
    a.add_argument("--reset", action="store_true")
    a.add_argument("--confirm", default="")
    a.add_argument("--flash-token", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("edl-flash-package", help="Flash a rawprogram/patch package via EDL/Firehose")
    a.add_argument("--package", default="")
    a.add_argument("--select", default="")
    a.add_argument("--rawprogram", default="")
    a.add_argument("--patch", default="")
    a.add_argument("--loader", default="")
    a.add_argument("--memory", default="auto", choices=["auto", "emmc", "ufs"])
    a.add_argument("--no-backup-gpt", action="store_true")
    a.add_argument("--verify", default="critical", choices=["critical", "all", "none"])
    a.add_argument("--reset", action="store_true")
    a.add_argument("--allow-wipe", action="store_true")
    a.add_argument("--confirm", default="")
    a.add_argument("--flash-token", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("fastboot-frp-erase", help="Erase the FRP partition via Fastboot (optional explicit auto-EDL fallback)")
    a.add_argument("--serial", default="")
    a.add_argument("--loader", default="")
    a.add_argument("--partition", default="frp")
    a.add_argument("--lun", default="auto")
    a.add_argument("--memory", default="auto", choices=["auto", "emmc", "ufs"])
    a.add_argument("--start-sector", type=int, default=None)
    a.add_argument("--num-sectors", type=int, default=None)
    a.add_argument("--backup-dir", default="")
    a.add_argument("--reset", action="store_true")
    a.add_argument("--no-verify", action="store_true")
    a.add_argument("--skip-backup", action="store_true")
    a.add_argument("--auto-edl", action="store_true", help="Only with this flag, try recovered EDL entry after a locked rejection")
    a.add_argument("--confirm", default="")
    a.add_argument("--erase-token", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("frp-reset", help="Unified FRP reset router (Fastboot/EDL/ADB; explicit auto_edl opt-in)")
    a.add_argument("--transport", default="auto", choices=["auto", "fastboot", "edl", "adb"])
    a.add_argument("--serial", default="")
    a.add_argument("--loader", default="")
    a.add_argument("--partition", default="frp")
    a.add_argument("--lun", default="auto")
    a.add_argument("--memory", default="auto", choices=["auto", "emmc", "ufs"])
    a.add_argument("--start-sector", type=int, default=None)
    a.add_argument("--num-sectors", type=int, default=None)
    a.add_argument("--backup-dir", default="")
    a.add_argument("--reset", action="store_true")
    a.add_argument("--no-verify", action="store_true")
    a.add_argument("--skip-backup", action="store_true")
    a.add_argument("--auto-edl", action="store_true", help="Explicitly allow Fastboot/ADB->EDL entry after rejection")
    a.add_argument("--confirm", default="")
    a.add_argument("--erase-token", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("fastboot-flash", help="Flash one partition via Fastboot")
    a.add_argument("--serial", default="")
    a.add_argument("--partition", required=True)
    a.add_argument("--image", required=True)
    a.add_argument("--slot", default="", choices=["", "a", "b", "all"])
    a.add_argument("--confirm", default="")
    a.add_argument("--flash-token", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("fastboot-unlock", help="Generic Fastboot OEM unlock flow (device confirmation required)")
    a.add_argument("--serial", default="")
    a.add_argument("--method", default="auto", choices=["auto", "flashing", "oem"])
    a.add_argument("--unlock-code", default="")
    a.add_argument("--confirm", default="")
    a.add_argument("--unlock-token", default="")
    a.add_argument("--dry-run", action="store_true")
    a = qs.add_parser("guide", help="Show EDL/FRP workflow notes")
    a.add_argument("--json", action="store_true")

    # Apple -------------------------------------------------------------------
    ap = sub.add_parser("apple", help="Apple operations")
    aps = ap.add_subparsers(dest="action", required=True)
    a = aps.add_parser("device-info", help="Normal-mode lockdown info")
    a = aps.add_parser("iso-verify", help="Verify bootra1n ISO")
    a.add_argument("--iso", default="")
    a = aps.add_parser("usb-disks", help="Enumerate physical USB disks")
    a.add_argument("--json", action="store_true")
    a = aps.add_parser("usb-write", help="Raw-write and verify an ISO on a USB disk")
    a.add_argument("--disk", type=int, required=True)
    a.add_argument("--iso", default="")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a.add_argument("--allow-unverified", action="store_true")
    a.add_argument("--no-verify", action="store_true")
    a = aps.add_parser("prepare-driver", help="Stage the bundled libusbK Apple DFU driver package")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("ramdisk-boot", help="Boot checkm8 SSH ramdisk")
    a.add_argument("--product", default="")
    a.add_argument("--ssh-port", type=int, default=2222)
    a.add_argument("--skip-pwn", action="store_true")
    a.add_argument("--pwn-only", action="store_true")
    a.add_argument("--wait-dfu", type=float, default=180)
    a.add_argument("--boot-timeout", type=float, default=150)
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("ssh", help="Run a command on the ramdisk SSH")
    a.add_argument("--command", required=True)
    a.add_argument("--ssh-port", type=int, default=2222)
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("deactivate", help="Owner-authorized mobileactivation_deactivate")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("activation-bypass", help="Apple activation-lock bypass (offline A5 payload / local A4 sliver)")
    a.add_argument("--service-url", default="", help="A4 sliver URL override (blank = built-in local server); also iCloud fix base if --fix-icloud")
    a.add_argument("--ios-version", default="", help="iOS version override (blank = read from device)")
    a.add_argument("--product-type", default="", help="ProductType override (blank = read from device, e.g. iPhone7,2)")
    a.add_argument("--build-version", default="", help="BuildVersion override (blank = read from device, e.g. 14G60)")
    a.add_argument("--udid", default="", help="Device UDID override (blank = read from device)")
    a.add_argument("--fix-icloud", action="store_true", help="Also run the payload.sql iCloud fix after activation")
    a.add_argument("--disable-reboot", action="store_true", help="Skip the final reboot")
    a.add_argument("--reboot-wait", type=float, default=None, help="Seconds to wait after each reboot")
    a.add_argument("--verify-wait", type=float, default=None, help="Seconds before activation retry loop")
    a.add_argument("--verify-attempts", type=int, default=None, help="ShouldHactivate check attempts")
    a.add_argument("--verify-interval", type=float, default=None, help="Seconds between activation checks")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("icloud-fix", help="Apple iCloud record fix via payload.sql + AFC")
    a.add_argument("--service-url", default="", help="External activation service base URL (blank = built-in local checkm8wifi.php backend)")
    a.add_argument("--ucid", default="", help="UniqueChipID override (blank = read from device)")
    a.add_argument("--udid", default="", help="UDID override (blank = read from device)")
    a.add_argument("--ic-info-file", default="", help="IC-Info.sisv or activation_record.plist for local backend (blank = bundled static record)")
    a.add_argument("--local-port", type=int, default=None, help="TCP port for built-in local checkm8wifi.php backend")
    a.add_argument("--disable-reboot", action="store_true", help="Skip the final reboot")
    a.add_argument("--reboot-wait", type=float, default=None, help="Seconds to wait after the first reboot")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("activation-status", help="Read ActivationState + MobileGestalt ShouldHactivate (Mode B status, read-only)")
    a.add_argument("--record", default="", help="Optional activation_record.plist to validate against the device (read-only)")
    a.add_argument("--root-cert", default="", help="Trusted root certificate (PEM/DER) for activation-record chain validation")
    a = aps.add_parser("record-verify", help="Read-only validation of a user-supplied activation_record.plist / IC-Info.sisv export")
    a.add_argument("--record", required=True, help="Path to activation_record.plist")
    a.add_argument("--root-cert", default="", help="Trusted root certificate (PEM/DER) to anchor the certificate chain")
    a.add_argument("--udid", default="", help="Expected UniqueDeviceID")
    a.add_argument("--serial", default="", help="Expected SerialNumber")
    a.add_argument("--export-ic-info", default="", help="Optional output path for derived 1140-byte IC-Info.sisv")
    a = aps.add_parser("patch-gestalt", help="Mode B: set CacheExtra ShouldHactivate=true in a local MobileGestalt plist")
    a.add_argument("--input", required=True, help="Input MobileGestalt plist")
    a.add_argument("--output", default="", help="Output path (blank = <input>.patched.plist)")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("fetch-tools", help="Download pinned PlumeSign/primepwn/CydiaWebviewModifier/Dopamine tools into the local tools folder")
    a.add_argument("--components", default="all", help="Comma-separated: all, plumesign, primepwn, cydia-webview, dopamine")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("sideload-ipa", help="Sign (PlumeSign) and install an IPA on a normal-mode device")
    a.add_argument("--ipa", required=True, help="Path to .ipa file")
    a.add_argument("--udid", default="", help="Device UDID (blank = first normal-mode device)")
    a.add_argument("--sign", default="auto", choices=["auto", "none", "plumesign"],
                   help="auto = sign only when unsigned, none = install as-is, plumesign = force PlumeSign signing")
    a.add_argument("--device-name", default="", help="Device name used for PlumeSign registration")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("jailbreak-status", help="Read jailbreak/untether plan and detected artifacts (read-only)")
    a.add_argument("--ssh-port", type=int, default=2222, help="Local USB SSH tunnel port")
    a.add_argument("--no-ssh", action="store_true", help="Skip the SSH artifact check")
    a = aps.add_parser("jailbreak-prepare", help="Prepare jailbreak/untether: Dopamine IPA (iOS 15+), Carbon web (iOS 8-9.3.6) or EverPwnage IPA (32-bit 7.0-9.3.6)")
    a.add_argument("--method", default="auto", choices=["auto", "dopamine", "carbon", "everpwnage"],
                   help="auto = Dopamine for iOS 15+, Carbon web for 32-bit iOS 8.0-9.3.6, EverPwnage for iOS 7.x")
    a.add_argument("--ipa", default="", help="Local EverPwnage/Dopamine IPA override (blank = cached/pinned download)")
    a.add_argument("--udid", default="", help="Device UDID (blank = connected device)")
    a.add_argument("--sign", default="auto", choices=["auto", "none", "plumesign"])
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("dfu-status", help="Classify DFU device and show A4/A5/A6 pwn plan (read-only)")
    a = aps.add_parser("dfu-pwn", help="Pwn DFU via primepwn (A4-era) or verify checkm8-a5 pwned DFU (A5/A6)")
    a.add_argument("--wait-dfu", type=float, default=30.0)
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("dfu-send-image", help="Send an iBSS/iBEC image to an already-pwned DFU device")
    a.add_argument("--image", required=True, help="Path to image file")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("deb-install", help="Install a Cydia .deb package over SSH (or preset cydia-webview)")
    a.add_argument("--deb", default="", help="Local .deb path")
    a.add_argument("--preset", default="", help="Preset package (cydia-webview)")
    a.add_argument("--ssh-port", type=int, default=2222)
    a.add_argument("--respring", action="store_true", help="Kill SpringBoard after installation")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("unlock-status", help="Read-only unlock flow plan (Path A checkm8 / Path B session)")
    a.add_argument("--path", default="auto", choices=["auto", "a", "b", "path_a", "path_b"],
                   help="auto = pick Path A (A5-A11 checkm8) or Path B (A12+ session) from CPID")
    a.add_argument("--cpid", default="", help="CPID override (hex, applied only when device reports 0)")
    a.add_argument("--ecid", default="", help="ECID override (hex, applied only when device reports 0)")
    a = aps.add_parser("unlock-flow", help="Run native unlock flow (Path A checkm8 / Path B identity+session)")
    a.add_argument("--path", default="auto", choices=["auto", "a", "b", "path_a", "path_b"])
    a.add_argument("--cpid", default="", help="CPID override (hex, applied only when device reports 0)")
    a.add_argument("--ecid", default="", help="ECID override (hex, applied only when device reports 0)")
    a.add_argument("--product-type", default="", help="ProductType for ramdisk image lookup (blank = device)")
    a.add_argument("--ibss", default="", help="Signed iBSS image path (blank = ramdisk folder lookup)")
    a.add_argument("--ibec", default="", help="Signed iBEC image path (blank = ramdisk folder lookup)")
    a.add_argument("--devicetree", default="", help="DeviceTree image path (blank = ramdisk folder lookup)")
    a.add_argument("--trustcache", default="", help="Static trust cache image (optional)")
    a.add_argument("--ramdisk", default="", help="Staged ramdisk .dmg/.img4 path (blank = ramdisk folder lookup)")
    a.add_argument("--patched-mad", default="", help="Patched mobileactivationd binary (Path A)")
    a.add_argument("--ssh-host", default="", help="Ramdisk SSH host (default 127.0.0.1)")
    a.add_argument("--ssh-port", type=int, default=2222, help="Ramdisk SSH port (default 2222)")
    a.add_argument("--ssh-user", default="", help="Ramdisk SSH user (default root)")
    a.add_argument("--ssh-password", default="", help="Ramdisk SSH password (default alpine)")
    a.add_argument("--ssh-timeout", type=float, default=120.0, help="Ramdisk boot/SSH timeout in seconds")
    a.add_argument("--signing-key", default="", help="P-256 private key PEM used to ECDSA-sign AccountToken")
    a.add_argument("--jbinit-patcher", default="", help="Override AMFI patch command (default /usr/bin/jbinit --patch-amfi ...)")
    a.add_argument("--session-mode", default="offline", choices=["offline", "online"],
                   help="Path B drmHandshake: offline local response (default) or online Albert")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("online-activate", help="Online activation via Albert (tr4mpass --activate-only)")
    a.add_argument("--confirm", default="")
    a.add_argument("--dry-run", action="store_true")
    a = aps.add_parser("probe-albert", help="Probe Albert drmHandshake and dump IngestBody fields (no deviceActivation)")
    a.add_argument("--dry-run", action="store_true")
    # Additional vendor scaffolds ------------------------------------------------
    vendor_sub: dict[str, Any] = {}
    for pid, label in (("mediatek", "MediaTek"), ("unisoc", "Unisoc"),
                       ("xiaomi", "Xiaomi"), ("huawei", "Huawei")):
        vp = sub.add_parser(pid, help=f"{label} scaffold operations")
        vs = vp.add_subparsers(dest="action", required=True)
        vendor_sub[pid] = vs
        a = vs.add_parser("adb-info", help="ADB properties")
        a.add_argument("--serial", default="")
        a = vs.add_parser("fastboot-info", help="Fastboot getvar all")
        a.add_argument("--serial", default="")
        a = vs.add_parser("reboot", help="Reboot via ADB or Fastboot (system/bootloader/recovery)")
        a.add_argument("--transport", default="adb", choices=["adb", "fastboot"])
        a.add_argument("--mode", default="system", choices=["system", "bootloader", "recovery"])
        a.add_argument("--serial", default="")
        a.add_argument("--confirm", default="")
        a.add_argument("--dry-run", action="store_true")
        a = vs.add_parser("guide", help=f"Show {label} scaffold notes")
        a.add_argument("--json", action="store_true")

    # MediaTek native BROM/PreLoader/DA scaffold operations
    mvs = vendor_sub["mediatek"]
    a = mvs.add_parser("scatter-info", help="Parse an offline SP Flash Tool scatter file (no device access)")
    a.add_argument("--scatter", required=True, help="Path to MediaTek SP Flash Tool scatter text file")
    a = mvs.add_parser("brom-info", help="Handshake with MediaTek BROM/PreLoader and read target/security info")
    a.add_argument("--port", default="", help="COM port for PreLoader VCOM (blank = USB auto)")
    a.add_argument("--vid", default="")
    a.add_argument("--pid", default="")
    a.add_argument("--attempts", default="5")
    a.add_argument("--dry-run", action="store_true")
    a = mvs.add_parser("da-info", help="Upload user-supplied DA, sync XFLASH, detect storage and read eMMC/UFS GPT (NAND/NOR/PMT unsupported)")
    a.add_argument("--port", default="")
    a.add_argument("--da", default="", help="User-supplied Download Agent file")
    a.add_argument("--da-addr", default="", help="DA load address (0x...)")
    a.add_argument("--vid", default="")
    a.add_argument("--pid", default="")
    a.add_argument("--attempts", default="5")
    a.add_argument("--dry-run", action="store_true")
    a = mvs.add_parser("backup-partition", help="Read a MediaTek eMMC/UFS GPT partition via DA and save a backup (NAND/NOR/PMT unsupported)")
    a.add_argument("--port", default="")
    a.add_argument("--da", default="")
    a.add_argument("--da-addr", default="")
    a.add_argument("--vid", default="")
    a.add_argument("--pid", default="")
    a.add_argument("--attempts", default="5")
    a.add_argument("--partition", required=True)
    a.add_argument("--backup-dir", default="")
    a.add_argument("--dry-run", action="store_true")
    a = mvs.add_parser("write-partition", help="Back up and write an eMMC/UFS GPT partition via MediaTek DA (NAND/NOR/PMT unsupported)")
    a.add_argument("--port", default="")
    a.add_argument("--da", default="")
    a.add_argument("--da-addr", default="")
    a.add_argument("--vid", default="")
    a.add_argument("--pid", default="")
    a.add_argument("--attempts", default="5")
    a.add_argument("--partition", required=True)
    a.add_argument("--image", required=True)
    a.add_argument("--backup-dir", default="")
    a.add_argument("--skip-backup", action="store_true")
    a.add_argument("--no-verify", action="store_true")
    a.add_argument("--confirm", default="")
    a.add_argument("--write-token", default="")
    a.add_argument("--dry-run", action="store_true")
    a = mvs.add_parser("frp-erase", help="Erase the MediaTek GPT 'frp' partition via user-supplied DA (backup + zero-write + optional verify)")
    a.add_argument("--port", default="")
    a.add_argument("--da", default="")
    a.add_argument("--da-addr", default="")
    a.add_argument("--vid", default="")
    a.add_argument("--pid", default="")
    a.add_argument("--attempts", default="5")
    a.add_argument("--partition", default="frp")
    a.add_argument("--backup-dir", default="")
    a.add_argument("--no-verify", action="store_true")
    a.add_argument("--confirm", default="")
    a.add_argument("--erase-token", default="")
    a.add_argument("--dry-run", action="store_true")
    # Huawei VCOM loader FRP erase (user-supplied files only)
    hvs = vendor_sub["huawei"]
    a = hvs.add_parser("frp-erase-vcom", help="Upload user-supplied xloader/fastboot over HiSilicon VCOM then erase FRP via Fastboot")
    a.add_argument("--port", required=True, help="VCOM COM port (e.g. COM25)")
    a.add_argument("--loader", required=True, help="Local user-supplied xloader/loader image")
    a.add_argument("--loader-addr", required=True, help="Loader load address (0x...)")
    a.add_argument("--loader-sha256", default="")
    a.add_argument("--fastboot-image", default="", help="Optional local user-supplied fastboot image")
    a.add_argument("--fastboot-addr", default="")
    a.add_argument("--fastboot-sha256", default="")
    a.add_argument("--serial", default="")
    a.add_argument("--wait-timeout", default="30")
    a.add_argument("--confirm", default="")
    a.add_argument("--erase-token", default="")
    a.add_argument("--dry-run", action="store_true")
    # Unisoc download-mode transport scaffold
    uvs = vendor_sub["unisoc"]
    a = uvs.add_parser("transport-info", help="Report Unisoc download-mode transport descriptors (no FDL commands)")
    a.add_argument("--port", default="", help="COM port (blank = USB auto)")
    a.add_argument("--vid", default="")
    a.add_argument("--pid", default="")
    a.add_argument("--dry-run", action="store_true")
    a = uvs.add_parser("fdl-info", help="Unisoc FDL info placeholder (FDL protocol not implemented)")
    a.add_argument("--port", default="", help="COM port (informational; no FDL commands are sent)")
    a.add_argument("--vid", default="")
    a.add_argument("--pid", default="")
    a.add_argument("--dry-run", action="store_true")
    a = uvs.add_parser("backup-partition", help="Unisoc FDL partition backup placeholder (not implemented)")
    a.add_argument("--partition", default="frp")
    a.add_argument("--dry-run", action="store_true")
    a = uvs.add_parser("write-partition", help="Unisoc FDL partition write placeholder (not implemented; gates enforced)")
    a.add_argument("--partition", required=True)
    a.add_argument("--confirm", default="")
    a.add_argument("--write-token", default="")
    a.add_argument("--dry-run", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    settings = load_settings()
    plugins = build_plugins(settings)

    if args.group == "detect":
        target_ids = list(plugins) if args.plugin == "all" else [args.plugin]
        out: dict[str, Any] = {}
        for pid in target_ids:
            try:
                devices = plugins[pid].detect()
            except Exception as exc:
                out[pid] = [{"error": str(exc)}]
                continue
            out[pid] = [
                {"mode": d.mode.value, "summary": d.summary, "serial": d.serial, "details": d.details}
                for d in devices
            ]
        print(json.dumps(out, indent=2, ensure_ascii=False, default=_json_default))
        return 0

    if args.group == "trust":
        override = allow_unverified(settings)
        statuses = verify_all_helpers(settings)
        rows = []
        all_ok = True
        for st in statuses:
            state = st.state
            allowed = state in {"ok", "unpinned", "mismatch-warn", "mismatch-block"} and (
                state != "mismatch-block" or override
            )
            if state == "missing":
                allowed = False
            if not allowed:
                all_ok = False
            rows.append({
                "key": st.key, "label": st.label, "path": st.path, "state": state,
                "mode": st.mode, "allowed": allowed, "expected": st.expected_sha256,
                "actual": st.actual_sha256, "version": st.version, "issue": st.issue,
            })
        if args.json:
            print(json.dumps({"ok": all_ok, "helpers": rows}, indent=2, ensure_ascii=False))
        else:
            for row in rows:
                flag = "OK" if row["allowed"] else "FAIL"
                detail = f" — {row['issue']}" if row["issue"] else ""
                print(f"[{flag}] {row['label']} ({row['state']}, {row['mode']}): {row['path']}{detail}")
        return 0 if all_ok else 1

    if args.group == "samsung":
        inputs: dict[str, str] = {}
        dry = getattr(args, "dry_run", False)
        if args.action == "read-info":
            return _run_op(plugins, "samsung", "read_info_at", inputs={"port": args.port}, dry_run=dry)
        if args.action == "enable-adb":
            inputs = {"port": args.port, "confirm": args.confirm}
            return _run_op(plugins, "samsung", "enable_adb_at", inputs=inputs, dry_run=dry)
        if args.action == "frp-unlock-at":
            inputs = {
                "port": args.port, "confirm": args.confirm, "frp_token": args.frp_token,
                "payload_path": args.payload, "payload_kind": args.payload_kind,
                "payload_sha256": args.payload_sha256,
            }
            return _run_op(plugins, "samsung", "frp_unlock_at", inputs=inputs, dry_run=dry)
        if args.action == "at":
            inputs = {"port": args.port, "command": args.command, "confirm": args.confirm}
            return _run_op(plugins, "samsung", "at_command", inputs=inputs, dry_run=dry)
        if args.action == "adb-info":
            return _run_op(plugins, "samsung", "adb_info", inputs={"serial": args.serial})
        if args.action == "adb-reboot":
            inputs = {"serial": args.serial, "target": args.target, "confirm": args.confirm}
            return _run_op(plugins, "samsung", "adb_reboot", inputs=inputs, dry_run=dry)
        if args.action == "guide":
            return _run_op(plugins, "samsung", "frp_guide", as_json=args.json)

    if args.group == "qualcomm":
        dry = getattr(args, "dry_run", False)
        if args.action == "adb-info":
            return _run_op(plugins, "qualcomm", "adb_info", inputs={"serial": args.serial})
        if args.action == "fastboot-info":
            return _run_op(plugins, "qualcomm", "fastboot_info", inputs={"serial": args.serial})
        if args.action == "reboot":
            inputs = {"transport": args.transport, "mode": args.mode, "serial": args.serial, "confirm": args.confirm}
            return _run_op(plugins, "qualcomm", "reboot", inputs=inputs, dry_run=dry)
        if args.action == "edl-info":
            inputs = {"loader": args.loader, "memory": args.memory}
            return _run_op(plugins, "qualcomm", "edl_info", inputs=inputs, dry_run=dry)
        if args.action == "edl-plan":
            inputs = {"package": args.package, "select": args.select, "rawprogram": args.rawprogram,
                      "patch": args.patch, "loader": args.loader,
                      "allow_wipe": "1" if args.allow_wipe else "0"}
            return _run_op(plugins, "qualcomm", "edl_plan", inputs=inputs)
        if args.action == "edl-frp-erase":
            inputs = {
                "loader": args.loader, "lun": str(args.lun), "partition": args.partition,
                "memory": args.memory,
                "start_sector": "" if args.start_sector is None else str(args.start_sector),
                "num_sectors": "" if args.num_sectors is None else str(args.num_sectors),
                "sector_size": "" if args.sector_size is None else str(args.sector_size),
                "backup_dir": args.backup_dir, "reset": "1" if args.reset else "0",
                "verify": "0" if args.no_verify else "1",
                "skip_backup": "1" if args.skip_backup else "0",
                "confirm": args.confirm, "erase_token": args.erase_token,
            }
            return _run_op(plugins, "qualcomm", "edl_frp_erase", inputs=inputs, dry_run=dry)
        if args.action == "edl-backup-partition":
            inputs = {
                "loader": args.loader, "partition": args.partition, "lun": str(args.lun),
                "memory": args.memory,
                "start_sector": "" if args.start_sector is None else str(args.start_sector),
                "num_sectors": "" if args.num_sectors is None else str(args.num_sectors),
                "sector_size": "" if args.sector_size is None else str(args.sector_size),
                "backup_dir": args.backup_dir,
            }
            return _run_op(plugins, "qualcomm", "edl_backup_partition", inputs=inputs, dry_run=dry)
        if args.action == "edl-flash-partition":
            inputs = {
                "loader": args.loader, "partition": args.partition, "image": args.image,
                "lun": str(args.lun), "memory": args.memory,
                "sector_size": "" if args.sector_size is None else str(args.sector_size),
                "backup_dir": args.backup_dir,
                "skip_backup": "1" if args.skip_backup else "0",
                "verify": "0" if args.no_verify else "1",
                "reset": "1" if args.reset else "0",
                "confirm": args.confirm, "flash_token": args.flash_token,
            }
            return _run_op(plugins, "qualcomm", "edl_flash_partition", inputs=inputs, dry_run=dry)
        if args.action == "edl-flash-package":
            inputs = {
                "package": args.package, "select": args.select, "rawprogram": args.rawprogram,
                "patch": args.patch, "loader": args.loader, "memory": args.memory,
                "backup_gpt": "0" if args.no_backup_gpt else "1",
                "verify": args.verify, "reset": "1" if args.reset else "0",
                "allow_wipe": "1" if args.allow_wipe else "0",
                "confirm": args.confirm, "flash_token": args.flash_token,
            }
            return _run_op(plugins, "qualcomm", "edl_flash_package", inputs=inputs, dry_run=dry)
        if args.action == "fastboot-frp-erase":
            inputs = {
                "serial": args.serial, "confirm": args.confirm, "erase_token": args.erase_token,
                "loader": args.loader, "partition": args.partition, "lun": str(args.lun),
                "memory": args.memory,
                "start_sector": "" if args.start_sector is None else str(args.start_sector),
                "num_sectors": "" if args.num_sectors is None else str(args.num_sectors),
                "backup_dir": args.backup_dir, "reset": "1" if args.reset else "0",
                "verify": "0" if args.no_verify else "1",
                "skip_backup": "1" if args.skip_backup else "0",
                "auto_edl": "1" if args.auto_edl else "0",
            }
            return _run_op(plugins, "qualcomm", "fastboot_frp_erase", inputs=inputs, dry_run=dry)
        if args.action == "frp-reset":
            inputs = {
                "transport": args.transport, "serial": args.serial, "loader": args.loader,
                "partition": args.partition, "lun": str(args.lun), "memory": args.memory,
                "start_sector": "" if args.start_sector is None else str(args.start_sector),
                "num_sectors": "" if args.num_sectors is None else str(args.num_sectors),
                "backup_dir": args.backup_dir, "reset": "1" if args.reset else "0",
                "verify": "0" if args.no_verify else "1",
                "skip_backup": "1" if args.skip_backup else "0",
                "auto_edl": "1" if args.auto_edl else "0",
                "confirm": args.confirm, "erase_token": args.erase_token,
            }
            return _run_op(plugins, "qualcomm", "frp_reset", inputs=inputs, dry_run=dry)
        if args.action == "fastboot-flash":
            inputs = {"serial": args.serial, "partition": args.partition, "image": args.image,
                      "slot": args.slot, "confirm": args.confirm, "flash_token": args.flash_token}
            return _run_op(plugins, "qualcomm", "fastboot_flash_partition", inputs=inputs, dry_run=dry)
        if args.action == "fastboot-unlock":
            inputs = {"serial": args.serial, "method": args.method, "unlock_code": args.unlock_code,
                      "confirm": args.confirm, "unlock_token": args.unlock_token}
            return _run_op(plugins, "qualcomm", "fastboot_unlock", inputs=inputs, dry_run=dry)
        if args.action == "guide":
            return _run_op(plugins, "qualcomm", "edl_guide", as_json=args.json)

    if args.group == "apple":
        dry = getattr(args, "dry_run", False)
        if args.action == "device-info":
            return _run_op(plugins, "apple", "device_info")
        if args.action == "iso-verify":
            return _run_op(plugins, "apple", "iso_verify", inputs={"iso_path": args.iso})
        if args.action == "usb-disks":
            disks = enumerate_usb_disks()
            print(json.dumps([d.__dict__ for d in disks], indent=2))
            return 0
        if args.action == "usb-write":
            inputs = {
                "disk_number": str(args.disk), "iso_path": args.iso, "confirm": args.confirm,
                "allow_unverified": "1" if args.allow_unverified else "0",
                "verify": "0" if args.no_verify else "1",
            }
            return _run_op(plugins, "apple", "usb_write", inputs=inputs, dry_run=dry)
        if args.action == "prepare-driver":
            return _run_op(plugins, "apple", "prepare_dfu_driver",
                           inputs={"confirm": args.confirm}, dry_run=dry)
        if args.action == "ramdisk-boot":
            inputs = {
                "product": args.product, "ssh_port": str(args.ssh_port),
                "skip_pwn": "1" if args.skip_pwn else "0", "pwn_only": "1" if args.pwn_only else "0",
                "wait_dfu": str(args.wait_dfu), "boot_timeout": str(args.boot_timeout),
                "confirm": args.confirm,
            }
            return _run_op(plugins, "apple", "ramdisk_boot", inputs=inputs, dry_run=dry)
        if args.action == "ssh":
            inputs = {"command": args.command, "ssh_port": str(args.ssh_port), "confirm": args.confirm}
            return _run_op(plugins, "apple", "ssh_command", inputs=inputs, dry_run=dry)
        if args.action == "deactivate":
            return _run_op(plugins, "apple", "activation_deactivate",
                           inputs={"confirm": args.confirm}, dry_run=dry)
        if args.action == "activation-bypass":
            inputs = {
                "service_url": args.service_url, "ios_version": args.ios_version,
                "product_type": args.product_type, "build_version": args.build_version,
                "udid": args.udid, "fix_icloud": "1" if args.fix_icloud else "0",
                "disable_reboot": "1" if args.disable_reboot else "0", "confirm": args.confirm,
            }
            for key, value in (("reboot_wait", args.reboot_wait), ("verify_wait", args.verify_wait),
                               ("verify_attempts", args.verify_attempts), ("verify_interval", args.verify_interval)):
                if value is not None:
                    inputs[key] = str(value)
            return _run_op(plugins, "apple", "activation_bypass", inputs=inputs, dry_run=dry)
        if args.action == "icloud-fix":
            inputs = {
                "service_url": args.service_url, "ucid": args.ucid, "udid": args.udid,
                "ic_info_file": args.ic_info_file,
                "disable_reboot": "1" if args.disable_reboot else "0", "confirm": args.confirm,
            }
            if args.local_port is not None:
                inputs["local_port"] = str(args.local_port)
            if args.reboot_wait is not None:
                inputs["reboot_wait"] = str(args.reboot_wait)
            return _run_op(plugins, "apple", "icloud_fix", inputs=inputs, dry_run=dry)
        if args.action == "activation-status":
            return _run_op(plugins, "apple", "activation_status",
                           inputs={"record_path": args.record, "root_cert": args.root_cert}, dry_run=False)
        if args.action == "record-verify":
            inputs = {"record_path": args.record, "root_cert": args.root_cert,
                      "udid": args.udid, "serial": args.serial,
                      "export_ic_info": args.export_ic_info}
            return _run_op(plugins, "apple", "activation_record_verify", inputs=inputs, dry_run=False)
        if args.action == "patch-gestalt":
            return _run_op(plugins, "apple", "mobilegestalt_patch",
                           inputs={"input_path": args.input, "output_path": args.output}, dry_run=dry)
        if args.action == "fetch-tools":
            return _run_op(plugins, "apple", "fetch_tools",
                           inputs={"components": args.components}, dry_run=dry)
        if args.action == "sideload-ipa":
            inputs = {"ipa_path": args.ipa, "udid": args.udid, "sign": args.sign,
                      "device_name": args.device_name, "confirm": args.confirm}
            return _run_op(plugins, "apple", "sideload_ipa", inputs=inputs, dry_run=dry)
        if args.action == "jailbreak-status":
            inputs = {"ssh_port": str(args.ssh_port), "check_ssh": "0" if args.no_ssh else "1"}
            return _run_op(plugins, "apple", "jailbreak_status", inputs=inputs, dry_run=False)
        if args.action == "jailbreak-prepare":
            inputs = {"method": args.method, "ipa_path": args.ipa, "udid": args.udid,
                      "sign": args.sign, "confirm": args.confirm}
            return _run_op(plugins, "apple", "jailbreak_prepare", inputs=inputs, dry_run=dry)
        if args.action == "dfu-status":
            return _run_op(plugins, "apple", "dfu_status", inputs={}, dry_run=False)
        if args.action == "dfu-pwn":
            return _run_op(plugins, "apple", "dfu_pwn",
                           inputs={"wait_dfu": str(args.wait_dfu), "confirm": args.confirm}, dry_run=dry)
        if args.action == "dfu-send-image":
            return _run_op(plugins, "apple", "dfu_send_image",
                           inputs={"image_path": args.image, "confirm": args.confirm}, dry_run=dry)
        if args.action == "deb-install":
            inputs = {"deb_path": args.deb, "preset": args.preset, "ssh_port": str(args.ssh_port),
                      "respring": "1" if args.respring else "0", "confirm": args.confirm}
            return _run_op(plugins, "apple", "deb_install", inputs=inputs, dry_run=dry)
        if args.action == "unlock-status":
            inputs = {"path": args.path, "cpid": args.cpid, "ecid": args.ecid}
            return _run_op(plugins, "apple", "unlock_status", inputs=inputs, dry_run=False)
        if args.action == "unlock-flow":
            inputs = {
                "path": args.path, "cpid": args.cpid, "ecid": args.ecid,
                "product_type": args.product_type, "ibss": args.ibss, "ibec": args.ibec,
                "devicetree": args.devicetree, "trustcache": args.trustcache,
                "ramdisk": args.ramdisk, "patched_mad": args.patched_mad,
                "ssh_host": args.ssh_host, "ssh_port": str(args.ssh_port),
                "ssh_user": args.ssh_user, "ssh_password": args.ssh_password,
                "ssh_timeout": str(args.ssh_timeout), "signing_key": args.signing_key,
                "jbinit_patcher": args.jbinit_patcher, "session_mode": args.session_mode,
                "confirm": args.confirm,
            }
            return _run_op(plugins, "apple", "unlock_flow", inputs=inputs, dry_run=dry)
        if args.action == "online-activate":
            return _run_op(plugins, "apple", "online_activate",
                           inputs={"confirm": args.confirm}, dry_run=dry)
        if args.action == "probe-albert":
            return _run_op(plugins, "apple", "probe_albert", inputs={}, dry_run=dry)
    if args.group in {"mediatek", "unisoc", "xiaomi", "huawei"}:
        dry = getattr(args, "dry_run", False)
        if args.group == "mediatek":
            mtk_conn = {"port": getattr(args, "port", ""), "vid": getattr(args, "vid", ""),
                        "pid": getattr(args, "pid", ""), "attempts": getattr(args, "attempts", "5")}
            if args.action == "scatter-info":
                return _run_op(plugins, "mediatek", "mtk_scatter_info",
                               inputs={"scatter": args.scatter}, dry_run=True)
            if args.action == "brom-info":
                return _run_op(plugins, "mediatek", "mtk_brom_info", inputs=mtk_conn, dry_run=dry)
            if args.action == "da-info":
                inputs = {**mtk_conn, "da": args.da, "da_addr": args.da_addr}
                return _run_op(plugins, "mediatek", "mtk_da_info", inputs=inputs, dry_run=dry)
            if args.action == "backup-partition":
                inputs = {**mtk_conn, "da": args.da, "da_addr": args.da_addr,
                          "partition": args.partition, "backup_dir": args.backup_dir}
                return _run_op(plugins, "mediatek", "mtk_backup_partition", inputs=inputs, dry_run=dry)
            if args.action == "write-partition":
                inputs = {**mtk_conn, "da": args.da, "da_addr": args.da_addr,
                          "partition": args.partition, "image": args.image,
                          "backup_dir": args.backup_dir,
                          "skip_backup": "1" if args.skip_backup else "0",
                          "verify": "0" if args.no_verify else "1",
                          "confirm": args.confirm, "write_token": args.write_token}
                return _run_op(plugins, "mediatek", "mtk_write_partition", inputs=inputs, dry_run=dry)
            if args.action == "frp-erase":
                inputs = {**mtk_conn, "da": args.da, "da_addr": args.da_addr,
                          "partition": args.partition, "backup_dir": args.backup_dir,
                          "verify": "0" if args.no_verify else "1",
                          "confirm": args.confirm, "erase_token": args.erase_token}
                return _run_op(plugins, "mediatek", "mtk_frp_erase", inputs=inputs, dry_run=dry)
        if args.group == "huawei":
            if args.action == "frp-erase-vcom":
                inputs = {
                    "port": args.port, "loader": args.loader, "loader_addr": args.loader_addr,
                    "loader_sha256": args.loader_sha256, "fastboot_image": args.fastboot_image,
                    "fastboot_addr": args.fastboot_addr, "fastboot_sha256": args.fastboot_sha256,
                    "serial": args.serial, "wait_timeout": args.wait_timeout,
                    "confirm": args.confirm, "erase_token": args.erase_token,
                }
                return _run_op(plugins, "huawei", "frp_erase_vcom", inputs=inputs, dry_run=dry)
        if args.group == "unisoc":
            if args.action == "transport-info":
                inputs = {"port": args.port, "vid": args.vid, "pid": args.pid}
                return _run_op(plugins, "unisoc", "sprd_transport_info", inputs=inputs, dry_run=dry)
            if args.action == "fdl-info":
                inputs = {"port": args.port, "vid": args.vid, "pid": args.pid}
                return _run_op(plugins, "unisoc", "sprd_fdl_info", inputs=inputs, dry_run=dry)
            if args.action == "backup-partition":
                return _run_op(plugins, "unisoc", "sprd_backup_partition",
                               inputs={"partition": args.partition}, dry_run=dry)
            if args.action == "write-partition":
                return _run_op(plugins, "unisoc", "sprd_write_partition",
                               inputs={"partition": args.partition, "confirm": args.confirm,
                                       "write_token": args.write_token}, dry_run=dry)
        if args.action == "adb-info":
            return _run_op(plugins, args.group, "adb_info", inputs={"serial": args.serial})
        if args.action == "fastboot-info":
            return _run_op(plugins, args.group, "fastboot_info", inputs={"serial": args.serial})
        if args.action == "reboot":
            inputs = {"transport": args.transport, "mode": args.mode, "serial": args.serial, "confirm": args.confirm}
            return _run_op(plugins, args.group, "reboot", inputs=inputs, dry_run=dry)
        if args.action == "guide":
            return _run_op(plugins, args.group, "guide", as_json=args.json)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
