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

    t = sub.add_parser("trust", help="Verify pinned external helper binaries")
    ts = t.add_subparsers(dest="action", required=True)
    a = ts.add_parser("verify", help="Check SHA-256/size pins in manifests/tool_hashes.toml")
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
    a = ss.add_parser("launch-ultimate", help="Launch UltimateSams fallback")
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
    a = qs.add_parser("edl-frp-erase", help="Back up and erase the FRP partition via EDL/Firehose")
    a.add_argument("--loader", default="")
    a.add_argument("--lun", type=int, default=0)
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
    a = qs.add_parser("launch-qcfire", help="Launch QcFire fallback")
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
    a = aps.add_parser("launch-hacktivator", help="Launch Hacktivator fallback")
    a.add_argument("--dry-run", action="store_true")

    # Additional vendor scaffolds ------------------------------------------------
    for pid, label in (("mediatek", "MediaTek"), ("unisoc", "Unisoc"),
                       ("xiaomi", "Xiaomi"), ("huawei", "Huawei")):
        vp = sub.add_parser(pid, help=f"{label} scaffold operations")
        vs = vp.add_subparsers(dest="action", required=True)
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
        a = vs.add_parser("launch", help=f"Launch {label} fallback tool")
        a.add_argument("--dry-run", action="store_true")
        a = vs.add_parser("guide", help=f"Show {label} scaffold notes")
        a.add_argument("--json", action="store_true")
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
        if args.action == "at":
            inputs = {"port": args.port, "command": args.command, "confirm": args.confirm}
            return _run_op(plugins, "samsung", "at_command", inputs=inputs, dry_run=dry)
        if args.action == "adb-info":
            return _run_op(plugins, "samsung", "adb_info", inputs={"serial": args.serial})
        if args.action == "adb-reboot":
            inputs = {"serial": args.serial, "target": args.target, "confirm": args.confirm}
            return _run_op(plugins, "samsung", "adb_reboot", inputs=inputs, dry_run=dry)
        if args.action == "launch-ultimate":
            return _run_op(plugins, "samsung", "launch_ultimate", dry_run=dry)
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
        if args.action == "launch-qcfire":
            return _run_op(plugins, "qualcomm", "launch_qcfire", dry_run=dry)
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
        if args.action == "launch-hacktivator":
            return _run_op(plugins, "apple", "launch_hacktivator", dry_run=dry)

    if args.group in {"mediatek", "unisoc", "xiaomi", "huawei"}:
        dry = getattr(args, "dry_run", False)
        if args.action == "adb-info":
            return _run_op(plugins, args.group, "adb_info", inputs={"serial": args.serial})
        if args.action == "fastboot-info":
            return _run_op(plugins, args.group, "fastboot_info", inputs={"serial": args.serial})
        if args.action == "reboot":
            inputs = {"transport": args.transport, "mode": args.mode, "serial": args.serial, "confirm": args.confirm}
            return _run_op(plugins, args.group, "reboot", inputs=inputs, dry_run=dry)
        if args.action == "launch":
            return _run_op(plugins, args.group, "launch_tool", dry_run=dry)
        if args.action == "guide":
            return _run_op(plugins, args.group, "guide", as_json=args.json)

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
