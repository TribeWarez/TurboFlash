import json
import xml.etree.ElementTree as ET

import pytest

from tests.test_qcom_edl import FakeFirehoseTransport, make_ctx
from turboflash.cli import main as cli_main
from turboflash.core.models import OperationResult
from turboflash.core.process import ProcessResult
from turboflash.core.settings import load_settings
from turboflash.device.adb import AdbDevice
from turboflash.device.fastboot import FastbootClient
from turboflash.device.qcom_edl import AUTH_HINTS, EdlError, EdlSession
from turboflash.plugins.qualcomm import QualcommPlugin


def test_frp_reset_dry_run_auto_edl_only_when_explicit():
    plugin = QualcommPlugin(
        load_settings(),
        edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("must not open EDL")))
    ctx = make_ctx("frp_reset", transport="auto", auto_edl="1", confirm="CONFIRM",
                   erase_token="ERASE_FRP")
    ctx.dry_run = True
    res = plugin.run("frp_reset", ctx)
    assert res.ok and "Dry run" in res.message
    assert res.data["auto_edl"] is True and "edl_fallback_plan" in res.data
    assert "fastboot_plan" in res.data

    ctx2 = make_ctx("frp_reset", transport="auto", confirm="CONFIRM", erase_token="ERASE_FRP")
    ctx2.dry_run = True
    res2 = plugin.run("frp_reset", ctx2)
    assert res2.ok and res2.data["auto_edl"] is False
    assert "edl_fallback_plan" not in res2.data


def test_fastboot_frp_auto_edl_requires_explicit_flag(monkeypatch):
    calls = {"try_edl": [], "edl": []}
    plugin = QualcommPlugin(
        load_settings(),
        edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("no EDL")))

    monkeypatch.setattr(FastbootClient, "devices", lambda self, timeout=10.0: ["ALE21"])
    monkeypatch.setattr(
        FastbootClient, "getvar",
        lambda self, serial, key, timeout=15.0: (
            ("no" if key == "unlocked" else "yes"), ProcessResult([], 0, "OKAY", "")))
    monkeypatch.setattr(
        FastbootClient, "erase",
        lambda self, serial, partition, slot="", timeout=90.0: ProcessResult(
            ["fastboot"], 1, "", "FAILED (remote: 'Command not allowed')"))

    def fake_try_edl(self, serial):
        calls["try_edl"].append(serial)
        return ProcessResult(["fastboot"], 0, "OKAY", ""), [{"command": "fastboot oem edl", "ok": True}]

    monkeypatch.setattr(FastbootClient, "try_edl", fake_try_edl)
    monkeypatch.setattr(
        plugin, "_op_edl_frp_erase",
        lambda ctx: calls["edl"].append(dict(ctx.input)) or OperationResult.success("edl fallback ok", {"edl": True}))

    res = plugin.run("frp_reset", make_ctx(
        "frp_reset", confirm="CONFIRM", erase_token="ERASE_FRP", transport="fastboot"))
    assert not res.ok and "auto_edl" not in res.data
    assert calls == {"try_edl": [], "edl": []}

    res2 = plugin.run("frp_reset", make_ctx(
        "frp_reset", confirm="CONFIRM", erase_token="ERASE_FRP", transport="auto", auto_edl="1"))
    assert res2.ok, res2.message
    assert res2.data["auto_edl"] is True and res2.data["auto_edl_source"] == "fastboot"
    assert res2.data["auto_edl_attempts"][0]["command"] == "fastboot oem edl"
    assert res2.data["fastboot_attempt"]["unlocked"] == "no"
    assert calls["try_edl"] == ["ALE21"] and len(calls["edl"]) == 1


def test_frp_reset_adb_to_edl_only_with_auto_edl_or_explicit_transport(monkeypatch):
    calls = {"reboot": [], "edl": []}
    plugin = QualcommPlugin(
        load_settings(),
        edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("no direct EDL")))

    class FakeAdb:
        def devices(self):
            return [AdbDevice("ADB1", "device", {"model": "Pixel"})]

        def reboot(self, serial, target=""):
            calls["reboot"].append((serial, target))
            return ProcessResult(["adb"], 0, "ok", "")

    monkeypatch.setattr(plugin, "_adb", lambda: FakeAdb())
    monkeypatch.setattr(FastbootClient, "devices", lambda self, timeout=10.0: [])
    monkeypatch.setattr(
        plugin, "_op_edl_frp_erase",
        lambda ctx: calls["edl"].append(1) or OperationResult.success("edl ok", {"edl": True}))

    res = plugin.run("frp_reset", make_ctx(
        "frp_reset", confirm="CONFIRM", erase_token="ERASE_FRP", transport="auto"))
    assert not res.ok and "No Fastboot devices found" in res.message
    assert calls == {"reboot": [], "edl": []}

    res2 = plugin.run("frp_reset", make_ctx(
        "frp_reset", confirm="CONFIRM", erase_token="ERASE_FRP", transport="auto", auto_edl="1"))
    assert res2.ok, res2.message
    assert calls["reboot"] == [("ADB1", "edl")] and len(calls["edl"]) == 1
    assert res2.data["auto_edl_source"] == "adb"
    assert res2.data["auto_edl_attempts"][0]["command"] == "adb -s ADB1 reboot edl"

    calls["reboot"].clear()
    calls["edl"].clear()
    ctx = make_ctx("frp_reset", transport="adb", confirm="CONFIRM", erase_token="ERASE_FRP")
    ctx.dry_run = True
    res3 = plugin.run("frp_reset", ctx)
    assert res3.ok and res3.data["transport"] == "adb" and calls["reboot"] == []


def test_edl_frp_manual_partial_range_and_non_gpt_errors(monkeypatch):
    plugin = QualcommPlugin(load_settings())
    res = plugin.run("edl_frp_erase", make_ctx(
        "edl_frp_erase", confirm="CONFIRM", erase_token="ERASE_FRP",
        start_sector=100, num_sectors=""))
    assert not res.ok and "Both start_sector and num_sectors" in res.message

    class BrokenGptSession:
        loader_uploaded = False
        memory_name = "eMMC"
        sector_size = 512

        def configure(self, memory="auto", sector_size=None):
            return type("Cfg", (), {"describe": lambda self: "configured"})()

        def scan_partitions(self, luns):
            raise RuntimeError("No GPT signature found")

        def close(self):
            pass

    monkeypatch.setattr(plugin, "_open_edl_session", lambda ctx, loader: BrokenGptSession())
    res2 = plugin.run("edl_frp_erase", make_ctx(
        "edl_frp_erase", confirm="CONFIRM", erase_token="ERASE_FRP", loader=""))
    assert not res2.ok and "Non-GPT/unreadable" in res2.message
    assert "start_sector" in res2.message and "error" in res2.data


def test_firehose_auth_hints_extended_and_refused():
    assert "authentication required" in AUTH_HINTS
    assert "signature verification failed" in AUTH_HINTS

    class AuthRestrictedDev(FakeFirehoseTransport):
        def _handle_firehose_write(self, data):
            root = ET.fromstring(data.decode("utf-8"))
            child = list(root)[0]
            if child.tag.lower() == "nop":
                super()._handle_firehose_write(data)
                return
            self.out.extend(
                b'<?xml version="1.0" encoding="UTF-8" ?><data><response value="NAK"/>'
                b'<log value="failed to authenticate"/></data>')

    dev = AuthRestrictedDev()
    session = EdlSession(dev)
    session.open()
    try:
        with pytest.raises(EdlError, match="authentication-restricted"):
            session.configure("emmc")
    finally:
        session.close()


def test_cli_frp_reset_and_samsung_payload_parser(capsys, tmp_path):
    rc = cli_main(["qualcomm", "frp-reset", "--transport", "auto", "--auto-edl",
                   "--confirm", "CONFIRM", "--erase-token", "ERASE_FRP", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and out["data"]["auto_edl"] is True
    rc = cli_main(["samsung", "frp-unlock-at", "--port", "COM9", "--confirm", "CONFIRM",
                   "--frp-token", "FRP_AT", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and out["data"]["frp_token_ok"] is True
