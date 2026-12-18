import json

from tests.test_usb_writer import make_hybrid_iso
from turboflash.cli import main


def test_cli_guides(capsys):
    assert main(["samsung", "guide", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and "UltimateSams" in out["data"]["guide"]
    assert main(["qualcomm", "guide", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and "QcFire" in out["data"]["guide"]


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
