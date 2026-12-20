import pytest

from tests.test_usb_writer import make_hybrid_iso
from turboflash.core.models import OperationContext
from turboflash.core.settings import load_settings
from turboflash.device.apple import ActivationError, deactivate_activation, describe_activation_rc
from turboflash.plugins import apple as apple_plugin_module
from turboflash.plugins.apple import ApplePlugin
from turboflash.usb.writer import FileRawDevice


class FakeBinding:
    def __init__(self, rc=0, exc=None):
        self.rc = rc
        self.exc = exc
        self.closed = False

    def deactivate(self, udid=None):
        if self.exc:
            raise self.exc
        return self.rc

    def close(self):
        self.closed = True


def test_deactivate_activation_success_and_failure():
    ok, msg, rc = deactivate_activation("unused", binding_factory=lambda _: FakeBinding(0))
    assert ok and rc == 0 and "SUCCESS" in msg
    ok, msg, rc = deactivate_activation("unused", binding_factory=lambda _: FakeBinding(-5))
    assert not ok and rc == -5 and "-5" in msg
    ok, msg, rc = deactivate_activation("unused", binding_factory=lambda _: (_ for _ in ()).throw(ActivationError("missing dll")))
    assert not ok and "missing dll" in msg
    assert "SUCCESS" in describe_activation_rc(0)


def make_ctx(plugin, op, **inputs):
    return OperationContext(plugin=plugin, operation=op, input={k: str(v) for k, v in inputs.items()})


@pytest.fixture
def apple_settings(tmp_path):
    settings = load_settings(user_path="")
    settings.paths["apple_ramdisk_dir"] = str(tmp_path / "ramdisks")
    return settings


def test_iso_verify_custom_hybrid_iso(tmp_path):
    iso = tmp_path / "custom.iso"
    sha, size = make_hybrid_iso(iso)
    plugin = ApplePlugin(load_settings())
    res = plugin.run("iso_verify", make_ctx("apple", "iso_verify", iso_path=str(iso)))
    assert res.ok, res.message
    assert res.data["sha256"] == sha
    assert res.data["is_hybrid"] is True
    assert res.data["pinned"] is False
    res2 = plugin.run("iso_verify", make_ctx("apple", "iso_verify", iso_path=str(tmp_path / "nope.iso")))
    assert not res2.ok


def test_usb_write_requires_unverified_opt_in_for_custom_iso(tmp_path, monkeypatch):
    monkeypatch.setattr(apple_plugin_module, "enumerate_usb_disks", lambda: [])
    iso = tmp_path / "custom.iso"
    sha, size = make_hybrid_iso(iso)
    backing = tmp_path / "disk.img"
    plugin = ApplePlugin(load_settings(), device_factory=lambda d: FileRawDevice(backing, volumes=[]))
    inputs = {
        "disk_number": "1", "disk_serial": "SER123456", "disk_size": str(2 * 1024 * 1024),
        "iso_path": str(iso), "confirm": "ERASE:1",
    }
    res = plugin.run("usb_write", make_ctx("apple", "usb_write", **inputs))
    assert not res.ok and "not the pinned" in res.message

    inputs["allow_unverified"] = "1"
    res = plugin.run("usb_write", make_ctx("apple", "usb_write", **inputs))
    assert res.ok, res.message
    assert res.data["readback_sha256"] == sha
    assert res.data["verified"] is True
    assert backing.read_bytes()[:size] == iso.read_bytes()


def test_usb_write_dry_run_does_not_require_token(tmp_path, monkeypatch):
    monkeypatch.setattr(apple_plugin_module, "enumerate_usb_disks", lambda: [])
    iso = tmp_path / "custom.iso"
    make_hybrid_iso(iso)
    called = []
    plugin = ApplePlugin(load_settings(), device_factory=lambda d: called.append(d))
    ctx = make_ctx("apple", "usb_write", disk_number="1", disk_serial="SER123456", disk_size=str(2 * 1024 * 1024),
                   iso_path=str(iso), allow_unverified="1")
    ctx.dry_run = True
    res = plugin.run("usb_write", ctx)
    assert res.ok, res.message
    assert res.data["dry_run"] is True
    assert called == []


def test_ramdisk_boot_dry_run_and_confirmation(apple_settings):
    plugin = ApplePlugin(apple_settings)
    ctx = make_ctx("apple", "ramdisk_boot", product="iPhone7,2")  # no confirm
    res = plugin.run("ramdisk_boot", ctx)
    assert not res.ok and "Confirmation required" in res.message
    ctx = make_ctx("apple", "ramdisk_boot", product="iPhone7,2", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("ramdisk_boot", ctx)
    assert res.ok, res.message
    assert res.data["product"] == "iPhone7,2"
    ctx = make_ctx("apple", "ramdisk_boot", product="iPhone99,9", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("ramdisk_boot", ctx)
    assert not res.ok and "Unsupported product" in res.message


def test_apple_device_info_and_ssh_command(apple_settings, monkeypatch):
    monkeypatch.setattr(apple_plugin_module, "list_normal_udids", lambda path: ["UDID1"])
    monkeypatch.setattr(apple_plugin_module, "read_idevice_info",
                        lambda path, keys, udid=None: {"ProductType": "iPhone7,2", "ProductVersion": "12.5.8"})
    plugin = ApplePlugin(apple_settings)
    res = plugin.run("device_info", make_ctx("apple", "device_info"))
    assert res.ok and res.data["udids"] == ["UDID1"]
    assert res.data["info"]["ProductType"] == "iPhone7,2"

    res = plugin.run("ssh_command", make_ctx("apple", "ssh_command", command="id"))
    assert not res.ok and "Confirmation required" in res.message
    ctx = make_ctx("apple", "ssh_command", command="id", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("ssh_command", ctx)
    assert res.ok and res.data["command"] == "id"

    monkeypatch.setattr(plugin, "_test_ssh", lambda port, timeout=4: True)
    monkeypatch.setattr(plugin, "_run_ssh", lambda port, command, timeout=45: (0, "uid=0", ""))
    res = plugin.run("ssh_command", make_ctx("apple", "ssh_command", command="id", confirm="CONFIRM"))
    assert res.ok and res.data["stdout"] == "uid=0"


def test_activation_deactivate_plugin_gate(apple_settings):
    plugin = ApplePlugin(apple_settings)
    res = plugin.run("activation_deactivate", make_ctx("apple", "activation_deactivate"))
    assert not res.ok and "Confirmation required" in res.message

    class Fake:
        def __init__(self, *_):
            pass

        def deactivate(self, udid=None):
            return 0

        def close(self):
            pass

    plugin.activation_binding_factory = Fake
    res = plugin.run("activation_deactivate", make_ctx("apple", "activation_deactivate", confirm="CONFIRM"))
    assert res.ok and res.data["returncode"] == 0


def test_prepare_dfu_driver_requires_confirmation_and_dry_run(apple_settings):
    plugin = ApplePlugin(apple_settings)
    res = plugin.run("prepare_dfu_driver", make_ctx("apple", "prepare_dfu_driver"))
    assert not res.ok and "Confirmation required" in res.message
    ctx = make_ctx("apple", "prepare_dfu_driver", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("prepare_dfu_driver", ctx)
    assert res.ok and "Dry run" in res.message
    assert res.data["backend"] == "native-usb"
    assert res.data["script"] == ""


def test_prepare_dfu_driver_native_backend_and_missing_device(monkeypatch, apple_settings):
    before = {"libusbk_staged": False, "published_inf": "", "dfu_present": False}
    monkeypatch.setattr(apple_plugin_module, "get_apple_dfu_driver_status", lambda: before)
    plugin = ApplePlugin(apple_settings)
    res = plugin.run("prepare_dfu_driver", make_ctx("apple", "prepare_dfu_driver", confirm="CONFIRM"))
    assert res.ok and "Native Apple USB/DFU backend ready" in res.message
    assert res.data["backend"] == "native-usb"

    present = dict(before, dfu_present=True)
    monkeypatch.setattr(apple_plugin_module, "get_apple_dfu_driver_status", lambda: present)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_dfu_info", lambda *a, **k: {})
    res2 = plugin.run("prepare_dfu_driver", make_ctx("apple", "prepare_dfu_driver", confirm="CONFIRM"))
    assert not res2.ok and "cannot open it" in res2.message


def test_prepare_dfu_driver_reports_native_dfu_info(monkeypatch, apple_settings):
    present = {"libusbk_staged": False, "published_inf": "", "dfu_present": True}
    monkeypatch.setattr(apple_plugin_module, "get_apple_dfu_driver_status", lambda: present)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_dfu_info",
                        lambda *a, **k: {"PRODUCT": "iPhone7,2", "CPID": "0x7000", "MODE": "DFU"})
    plugin = ApplePlugin(apple_settings)
    res = plugin.run("prepare_dfu_driver", make_ctx("apple", "prepare_dfu_driver", confirm="CONFIRM"))
    assert res.ok and "Native Apple DFU USB transport is ready" in res.message
    assert res.data["dfu"]["CPID"] == "0x7000"


def test_ramdisk_boot_native_dry_run_needs_no_helper_paths(apple_settings):
    plugin = ApplePlugin(apple_settings)
    ctx = make_ctx("apple", "ramdisk_boot", product="iPhone7,2", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("ramdisk_boot", ctx)
    assert res.ok and res.data["driver_staged"] is True
    assert res.data["backend"] == "native-usb"
    assert res.data["ramdisk_dir"] == str(apple_settings.apple_ramdisk_dir)
    assert not (apple_settings.paths.get("hacktivator_win") or "")

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(apple_plugin_module, "is_admin", lambda: False)
    try:
        ctx2 = make_ctx("apple", "ramdisk_boot", product="iPhone7,2", confirm="CONFIRM")
        res2 = plugin.run("ramdisk_boot", ctx2)
        assert not res2.ok and "Administrator rights" in res2.message
    finally:
        monkeypatch.undo()
