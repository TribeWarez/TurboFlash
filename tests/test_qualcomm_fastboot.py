from turboflash.core.models import OperationContext
from turboflash.core.process import ProcessResult
from turboflash.core.settings import load_settings
from turboflash.device.fastboot import FastbootClient
from turboflash.plugins.qualcomm import QualcommPlugin


def test_plugin_adb_and_fastboot_info_handlers(monkeypatch):
    from turboflash.core.models import OperationContext
    from turboflash.device.adb import AdbDevice

    class FakeAdb:
        available = True
        path = "native-usb"

        def devices(self):
            return [AdbDevice("ADB1", "device", {"model": "Pixel"}), AdbDevice("ADB2", "offline")]

        def getprops(self, serial, keys):
            assert serial == "ADB1"
            return {"ro.product.model": "Pixel", "ro.bootloader": "boot"}

    class FakeFb:
        available = True
        path = "native-usb"

        def devices(self):
            return ["FB1"]

        def getvar_all(self, serial):
            assert serial == "FB1"
            return ({"product": "test", "unlocked": "yes"},
                    "(bootloader) product: test\n(bootloader) unlocked: yes",
                    ProcessResult(["fastboot-native"], 0, "", ""))

    plugin = QualcommPlugin(load_settings(), edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("no edl")))
    monkeypatch.setattr(plugin, "_adb", lambda: FakeAdb())
    monkeypatch.setattr(plugin, "_fastboot", lambda: FakeFb())
    ctx = OperationContext(plugin="qualcomm", operation="adb_info", input={})
    res = plugin.run("adb_info", ctx)
    assert res.ok and res.data["serial"] == "ADB1"
    ctx = OperationContext(plugin="qualcomm", operation="fastboot_info", input={})
    res = plugin.run("fastboot_info", ctx)
    assert res.ok and res.data["serial"] == "FB1"
    assert res.data["variables"]["unlocked"] == "yes"


def test_try_edl_candidate_order(monkeypatch):
    from tests.test_native_usb import FakeFastbootTransport
    fake = FakeFastbootTransport(serial="SER123", edl_ok=True)
    orig_write = fake.write
    state = {"failed_edl": False}

    def write(data, timeout_ms=5000):
        data = bytes(data)
        if data == b"oem edl" and not state["failed_edl"]:
            state["failed_edl"] = True
            fake.commands.append("oem edl")
            fake._queue(b"FAIL", b"unknown command")
            return
        orig_write(data, timeout_ms)

    fake.write = write  # type: ignore[method-assign]
    client = FastbootClient(transport_factory=lambda: [fake])
    res, attempts = client.try_edl("SER123")
    assert res.ok
    assert [a["command"] for a in attempts] == ["fastboot oem edl", "fastboot oem reboot-edl"]
    assert fake.commands == ["oem edl", "oem reboot-edl"]


def test_try_edl_all_candidates_fail(monkeypatch):
    from tests.test_native_usb import FakeFastbootTransport
    fake = FakeFastbootTransport(serial="SER123", edl_ok=False)
    client = FastbootClient(transport_factory=lambda: [fake])
    res, attempts = client.try_edl("SER123")
    assert not res.ok
    assert [a["command"] for a in attempts] == ["fastboot oem edl", "fastboot oem reboot-edl", "fastboot reboot-edl"]
    assert fake.commands == ["oem edl", "oem reboot-edl", "reboot-edl"]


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
