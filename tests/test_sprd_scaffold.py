import json

from turboflash.cli import main as cli_main
from turboflash.core.models import OperationContext
from turboflash.core.settings import load_settings
from turboflash.device.sprd_fdl import (
    SPRD_VID,
    SprdFdlClient,
    SprdUnsupportedError,
)
from turboflash.plugins.generic_adb import HuaweiPlugin, XiaomiPlugin
from turboflash.plugins.unisoc import UnisocPlugin


class FakeSprdTransport:
    def __init__(self, fail: bool = False):
        self.fail = fail
        self.opened = 0
        self.closed = 0

    def open(self):
        self.opened += 1
        if self.fail:
            raise RuntimeError("no device")

    def describe(self):
        return {"transport": "fake", "vid": f"0x{SPRD_VID:04x}", "pid": "0x4d00", "serial": "SPRD123"}

    def close(self):
        self.closed += 1


def make_ctx(plugin_id, op, **inputs):
    return OperationContext(plugin=plugin_id, operation=op,
                            input={k: str(v) for k, v in inputs.items()},
                            settings=load_settings(user_path=""))


def test_sprd_transport_info_dry_run_and_real():
    calls = []
    plugin = UnisocPlugin(load_settings(user_path=""),
                          sprd_transport_factory=lambda s: calls.append(1) or FakeSprdTransport())
    ctx = make_ctx("unisoc", "sprd_transport_info")
    ctx.dry_run = True
    res = plugin.run("sprd_transport_info", ctx)
    assert res.ok and "Dry run" in res.message and calls == []
    res = plugin.run("sprd_transport_info", make_ctx("unisoc", "sprd_transport_info"))
    assert res.ok, res.message
    assert res.data["transport"] == "fake" and res.data["serial"] == "SPRD123"
    assert calls


def test_sprd_transport_info_failure_and_close():
    fake = FakeSprdTransport(fail=True)
    plugin = UnisocPlugin(load_settings(user_path=""), sprd_transport_factory=lambda s: fake)
    res = plugin.run("sprd_transport_info", make_ctx("unisoc", "sprd_transport_info"))
    assert not res.ok and "no device" in res.message
    assert fake.closed == 1


def test_pyusb_sprd_transport_descriptors_offline(monkeypatch):
    from turboflash.device.sprd_fdl import PyUsbSprdTransport

    class FakeDev:
        idVendor = 0x1782
        idProduct = 0x4D00
        serial_number = "SPRD123"
        product = "Spreadtrum Download"
        manufacturer = "Spreadtrum"

    class FakeCore:
        @staticmethod
        def find(**kwargs):
            return [FakeDev()]

    class FakeUsb:
        core = FakeCore

    transport = PyUsbSprdTransport()
    monkeypatch.setattr(transport, "_prepare_usb", lambda: FakeUsb())
    info = transport.describe()
    assert info["transport"] == "usb"
    assert info["vid"] == "0x1782" and info["pid"] == "0x4d00"
    assert info["serial"] == "SPRD123"
    transport.close()
    assert transport._info is None and transport._device is None


def test_serial_sprd_transport_wrapper(monkeypatch):
    import sys
    import types

    from turboflash.device.sprd_fdl import SerialSprdTransport

    class FakeSerial:
        def __init__(self, port, baudrate, timeout=1.0, write_timeout=5.0):
            self.port = port
            self.baudrate = baudrate
            self.closed = False

        def close(self):
            self.closed = True

    monkeypatch.setitem(sys.modules, "serial", types.SimpleNamespace(Serial=FakeSerial))
    transport = SerialSprdTransport("COM7")
    info = transport.describe()
    assert info["transport"] == "serial" and info["port"] == "COM7"
    transport.close()
    assert transport._ser is None


def test_sprd_fdl_placeholders_are_explicitly_unsupported():
    plugin = UnisocPlugin(load_settings(user_path=""),
                          sprd_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("must not open")))
    res = plugin.run("sprd_fdl_info", make_ctx("unisoc", "sprd_fdl_info"))
    assert not res.ok and "not implemented in this scaffold" in res.message
    res = plugin.run("sprd_backup_partition", make_ctx("unisoc", "sprd_backup_partition", partition="frp"))
    assert not res.ok and "not implemented in this scaffold" in res.message
    # Write operation enforces confirmation and typed token before reporting unsupported.
    res = plugin.run("sprd_write_partition", make_ctx("unisoc", "sprd_write_partition", partition="boot"))
    assert not res.ok and "Confirmation required" in res.message
    res = plugin.run("sprd_write_partition", make_ctx(
        "unisoc", "sprd_write_partition", partition="boot", confirm="CONFIRM", write_token="WRONG"))
    assert not res.ok and "WRITE_BOOT" in res.message
    res = plugin.run("sprd_write_partition", make_ctx(
        "unisoc", "sprd_write_partition", partition="boot", confirm="CONFIRM", write_token="WRITE_BOOT"))
    assert not res.ok and "not implemented in this scaffold" in res.message


def test_sprd_fdl_client_methods_raise_unsupported():
    client = SprdFdlClient(FakeSprdTransport())
    for method in ("upload_fdl1", "upload_fdl2", "storage_info", "read_partition_table", "read_flash", "write_flash"):
        try:
            getattr(client, method)()
        except SprdUnsupportedError as exc:
            assert "not implemented" in str(exc)
        else:  # pragma: no cover
            raise AssertionError(f"{method} did not raise SprdUnsupportedError")


def test_cli_unisoc_transport_info_dry_run(capsys):
    rc = cli_main(["unisoc", "transport-info", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and "Dry run" in out["message"]


def test_cli_unisoc_placeholder_commands_report_unsupported(capsys):
    rc = cli_main(["unisoc", "fdl-info", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["ok"] is False and "not implemented in this scaffold" in out["message"]

    rc = cli_main(["unisoc", "backup-partition", "--partition", "frp", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["ok"] is False and "not implemented in this scaffold" in out["message"]

    rc = cli_main(["unisoc", "write-partition", "--partition", "boot"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and "Confirmation required" in out["message"]

    rc = cli_main(["unisoc", "write-partition", "--partition", "boot",
                   "--confirm", "CONFIRM", "--write-token", "WRONG"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and "WRITE_BOOT" in out["message"]

    rc = cli_main(["unisoc", "write-partition", "--partition", "boot",
                   "--confirm", "CONFIRM", "--write-token", "WRITE_BOOT", "--dry-run"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 1 and out["ok"] is False and "not implemented in this scaffold" in out["message"]


def test_xiaomi_and_huawei_guides_document_boundaries():
    settings = load_settings(user_path="")
    res = XiaomiPlugin(settings).run("guide", make_ctx("xiaomi", "guide"))
    text = res.data["guide"]
    assert res.ok and "Mi Auth" in text and "not bypassed" in text
    assert "fallback launcher has been removed" in text
    res = HuaweiPlugin(settings).run("guide", make_ctx("huawei", "guide"))
    text = res.data["guide"]
    assert res.ok and "vendor-issued unlock code" in text and "out of scope" in text
    assert "fallback launcher has been removed" in text
