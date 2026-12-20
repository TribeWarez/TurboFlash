import json

import pytest

from tests.test_usb_writer import make_hybrid_iso
from turboflash.cli import build_parser, main


def test_cli_guides(capsys):
    assert main(["samsung", "guide", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and "UltimateSams" in out["data"]["guide"]
    assert main(["qualcomm", "guide", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and "QcFire" in out["data"]["guide"]
    assert main(["mediatek", "guide", "--json"]) == 0
    capsys.readouterr()
    assert main(["xiaomi", "guide", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "fallback launcher has been removed" in out["data"]["guide"]
    assert main(["huawei", "guide", "--json"]) == 0
    capsys.readouterr()


@pytest.mark.parametrize("argv", [
    ["samsung", "launch-ultimate"],
    ["qualcomm", "launch-qcfire"],
    ["apple", "launch-hacktivator"],
    ["mediatek", "launch"],
    ["unisoc", "launch"],
    ["xiaomi", "launch"],
    ["huawei", "launch"],
])
def test_cli_fallback_launch_commands_removed(argv):
    parser = build_parser()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args(argv)
    assert exc.value.code == 2


def test_cli_iso_verify_custom(tmp_path, capsys):
    iso = tmp_path / "custom.iso"
    sha, _ = make_hybrid_iso(iso)
    assert main(["apple", "iso-verify", "--iso", str(iso)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["data"]["sha256"] == sha and out["data"]["is_hybrid"] is True


def test_cli_reboot_requires_confirm(capsys):
    # Dry-run with confirm succeeds locally; without confirm fails before touching any device.
    rc = main(["qualcomm", "reboot", "--transport", "adb", "--mode", "system", "--confirm", "", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["ok"] is False and "Confirmation required" in out["message"]


def test_cli_qualcomm_fastboot_dry_runs(tmp_path, capsys):
    rc = main(["qualcomm", "fastboot-unlock", "--confirm", "CONFIRM", "--unlock-token", "UNLOCK", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and "Dry run" in out["message"]
    assert len(out["data"]["attempts"]) == 2
    img = tmp_path / "boot.img"
    img.write_bytes(b"IMG" * 10)
    rc = main(["qualcomm", "fastboot-flash", "--partition", "boot", "--image", str(img),
               "--confirm", "CONFIRM", "--flash-token", "FLASH_BOOT", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    rc = main(["qualcomm", "fastboot-frp-erase", "--confirm", "CONFIRM", "--erase-token", "ERASE_FRP", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    rc = main(["qualcomm", "fastboot-frp-erase", "--confirm", "CONFIRM", "--erase-token", "bad", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and "ERASE_FRP" in out["message"]


def test_cli_apple_bypass_commands_parse():
    parser = build_parser()
    args = parser.parse_args(["apple", "activation-bypass", "--ios-version", "10.3.4",
                              "--product-type", "iPhone5,1", "--build-version", "14G61",
                              "--fix-icloud", "--confirm", "CONFIRM", "--dry-run"])
    assert args.action == "activation-bypass" and args.product_type == "iPhone5,1"
    assert args.build_version == "14G61" and args.fix_icloud and args.dry_run
    args = parser.parse_args(["apple", "icloud-fix", "--ucid", "1", "--udid", "2", "--ic-info-file", "rec.plist",
                              "--local-port", "18081", "--disable-reboot", "--confirm", "CONFIRM", "--dry-run"])
    assert args.action == "icloud-fix" and args.disable_reboot and args.confirm == "CONFIRM"
    assert args.ic_info_file == "rec.plist" and args.local_port == 18081
    args = parser.parse_args(["apple", "activation-status", "--record", "activation_record.plist"])
    assert args.action == "activation-status" and args.record == "activation_record.plist"
    args = parser.parse_args(["apple", "record-verify", "--record", "rec.plist", "--export-ic-info", "IC.sisv"])
    assert args.action == "record-verify" and args.export_ic_info == "IC.sisv"
    args = parser.parse_args(["apple", "patch-gestalt", "--input", "MobileGestalt.plist", "--output", "out.plist"])
    assert args.action == "patch-gestalt" and args.output == "out.plist"
    with pytest.raises(SystemExit):
        parser.parse_args(["apple", "record-install", "--record", "rec.plist", "--confirm", "CONFIRM"])
    args = parser.parse_args(["apple", "fetch-tools", "--components", "plumesign,primepwn", "--dry-run"])
    assert args.action == "fetch-tools" and args.components == "plumesign,primepwn" and args.dry_run
    args = parser.parse_args(["apple", "sideload-ipa", "--ipa", "app.ipa", "--udid", "UDID", "--sign", "plumesign",
                              "--device-name", "iPad2,2", "--confirm", "CONFIRM", "--dry-run"])
    assert args.action == "sideload-ipa" and args.sign == "plumesign" and args.ipa == "app.ipa"
    args = parser.parse_args(["apple", "jailbreak-status", "--ssh-port", "2223", "--no-ssh"])
    assert args.action == "jailbreak-status" and args.no_ssh and args.ssh_port == 2223
    args = parser.parse_args(["apple", "jailbreak-prepare", "--method", "carbon", "--confirm", "CONFIRM", "--dry-run"])
    assert args.action == "jailbreak-prepare" and args.method == "carbon" and args.dry_run
    args = parser.parse_args(["apple", "jailbreak-prepare", "--method", "dopamine", "--confirm", "CONFIRM",
                              "--dry-run"])
    assert args.action == "jailbreak-prepare" and args.method == "dopamine" and args.dry_run
    args = parser.parse_args(["apple", "fetch-tools", "--components", "dopamine", "--dry-run"])
    assert args.action == "fetch-tools" and args.components == "dopamine" and args.dry_run
    args = parser.parse_args(["apple", "jailbreak-prepare", "--method", "everpwnage", "--ipa", "EverPwnage.ipa",
                              "--confirm", "CONFIRM", "--dry-run"])
    assert args.action == "jailbreak-prepare" and args.method == "everpwnage" and args.ipa == "EverPwnage.ipa"
    args = parser.parse_args(["apple", "dfu-status"])
    assert args.action == "dfu-status"
    args = parser.parse_args(["apple", "dfu-pwn", "--wait-dfu", "5", "--confirm", "CONFIRM", "--dry-run"])
    assert args.action == "dfu-pwn" and args.wait_dfu == 5 and args.confirm == "CONFIRM"
    args = parser.parse_args(["apple", "dfu-send-image", "--image", "ibss.dfu", "--confirm", "CONFIRM"])
    assert args.action == "dfu-send-image" and args.image == "ibss.dfu"
    args = parser.parse_args(["apple", "deb-install", "--preset", "cydia-webview", "--ssh-port", "2224",
                              "--respring", "--confirm", "CONFIRM", "--dry-run"])
    assert args.action == "deb-install" and args.preset == "cydia-webview" and args.respring


def test_cli_qualcomm_edl_plan(tmp_path, capsys):
    from tests.test_qcom_flash import make_package
    from turboflash.device.qcom_package import discover_packages
    pkg = make_package(tmp_path, with_sparse=False)
    rc = main(["qualcomm", "edl-plan", "--package", str(pkg)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    assert out["data"]["program_count"] == 1
    assert out["data"]["candidate"]["loader"].endswith("prog_firehose_ddr.elf")
    # Wipe-named candidate requires --allow-wipe on the CLI too.
    wipe = pkg / "rawprogram0_WIPE_PARTITIONS.xml"
    wipe.write_text((pkg / "rawprogram0.xml").read_text(encoding="utf-8"), encoding="utf-8")
    wipe_idx = next(c.index for c in discover_packages(pkg) if "wipe_variant" in c.risk_flags)
    rc = main(["qualcomm", "edl-plan", "--package", str(pkg), "--select", str(wipe_idx)])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and "wipe/erase/format" in out["message"]
    rc = main(["qualcomm", "edl-plan", "--package", str(pkg), "--select", str(wipe_idx), "--allow-wipe"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True
    # Missing package fails cleanly.
    rc = main(["qualcomm", "edl-plan", "--package", str(tmp_path / "missing")])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["ok"] is False
