from turboflash.core.models import OperationContext
from turboflash.core.process import ProcessResult
from turboflash.core.settings import load_settings
from turboflash.device.fastboot import FastbootClient
from turboflash.plugins.qualcomm import QualcommPlugin


def test_try_edl_candidate_order(monkeypatch):
    calls = []

    def fake_run(self, *args, timeout=20.0):
        calls.append(list(args))
        if args[2:] == ("oem", "edl"):
            return ProcessResult(list(args), 1, "", "FAILED (remote: unknown command)")
        if args[2:] == ("oem", "reboot-edl"):
            return ProcessResult(list(args), 0, "OKAY", "")
        return ProcessResult(list(args), 0, "OKAY", "")

    monkeypatch.setattr(FastbootClient, "_run", fake_run)
    client = FastbootClient("fastboot.exe")
    res, attempts = client.try_edl("SER123")
    assert res.ok
    assert [a["command"] for a in attempts] == ["fastboot oem edl", "fastboot oem reboot-edl"]
    assert calls == [["-s", "SER123", "oem", "edl"], ["-s", "SER123", "oem", "reboot-edl"]]


def test_try_edl_all_candidates_fail(monkeypatch):
    calls = []

    def fake_run(self, *args, timeout=20.0):
        calls.append(args[2:])
        return ProcessResult(list(args), 1, "", "FAILED (remote: unknown command)")

    monkeypatch.setattr(FastbootClient, "_run", fake_run)
    client = FastbootClient("fastboot.exe")
    res, attempts = client.try_edl("SER123")
    assert not res.ok
    assert [a["command"] for a in attempts] == ["fastboot oem edl", "fastboot oem reboot-edl", "fastboot reboot-edl"]
    assert calls == [("oem", "edl"), ("oem", "reboot-edl"), ("reboot-edl",)]


def test_plugin_fastboot_edl_uses_recovered_candidates(monkeypatch):
    calls = []

    def fake_devices(self, timeout=10.0):
        return ["SER123"]

    def fake_try_edl(self, serial):
        calls.append(serial)
        return ProcessResult(["fastboot"], 0, "OKAY", ""), [{"command": "fastboot oem edl", "ok": True}]

    monkeypatch.setattr(FastbootClient, "devices", fake_devices)
    monkeypatch.setattr(FastbootClient, "try_edl", fake_try_edl)
    plugin = QualcommPlugin(load_settings())
    ctx = OperationContext(plugin="qualcomm", operation="reboot",
                           input={"transport": "fastboot", "mode": "edl", "serial": "SER123", "confirm": "CONFIRM"})
    res = plugin.run("reboot", ctx)
    assert res.ok, res.message
    assert calls == ["SER123"]
    assert "fastboot oem edl" in res.message
    assert res.data["attempts"][0]["command"] == "fastboot oem edl"


def test_plugin_reboot_requires_confirm():
    plugin = QualcommPlugin(load_settings())
    ctx = OperationContext(plugin="qualcomm", operation="reboot", input={"transport": "adb", "mode": "system"})
    res = plugin.run("reboot", ctx)
    assert not res.ok and "Confirmation required" in res.message
