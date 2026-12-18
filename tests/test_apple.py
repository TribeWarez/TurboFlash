import pytest

from tests.test_usb_writer import make_hybrid_iso
from turboflash.core.models import OperationContext
from turboflash.core.process import ProcessResult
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


@pytest.fixture(autouse=True)
def _stub_helper_trust(monkeypatch, request):
    if request.node.name == "test_ramdisk_boot_blocks_untrusted_helpers":
        return
    monkeypatch.setattr(apple_plugin_module, "check_helper",
                        lambda key, settings: (True, f"{key}: test trust ok", None))


@pytest.fixture
def apple_settings(tmp_path):
    settings = load_settings(user_path="")
    rd = tmp_path / "ramdisk"
    rd.mkdir()
    (rd / "ramdisk.ps1").write_text("# stub", encoding="utf-8")
    for rel in ("tools/irecovery/irecovery.exe", "drivers/gaster/win64/gaster.exe",
                "Library/iproxy.exe", "tools/SetDfuDriver.exe"):
        p = rd / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"stub")
    hk = tmp_path / "hack"
    hk.mkdir()
    for name in ("ideviceinfo.exe", "idevice_id.exe", "imobiledevice.dll"):
        (hk / name).write_bytes(b"stub")
    settings.paths["ramdisk_dir"] = str(rd)
    settings.paths["hacktivator_win"] = str(hk)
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
    assert res.data["script"].endswith("ramdisk.ps1")


def test_prepare_dfu_driver_runs_script_and_checks_package(monkeypatch, apple_settings):
    calls = []

    def fake_run(args, timeout=30, cwd=None, cancel=None, **kwargs):
        calls.append((list(args), str(cwd), timeout))
        return ProcessResult(list(args), 0, "Driver package staged OK", "")

    before = {"libusbk_staged": False, "published_inf": "", "dfu_present": False}
    after = {"libusbk_staged": True, "published_inf": r"C:\Windows\INF\oem187.inf", "dfu_present": False}
    next_status = {"value": before}

    def fake_status():
        value = next_status["value"]
        next_status["value"] = after
        return value

    monkeypatch.setattr(apple_plugin_module, "is_admin", lambda: True)
    monkeypatch.setattr(apple_plugin_module, "run_process", fake_run)
    monkeypatch.setattr(apple_plugin_module, "get_apple_dfu_driver_status", fake_status)
    plugin = ApplePlugin(apple_settings)

    ctx = make_ctx("apple", "prepare_dfu_driver", confirm="CONFIRM")
    res = plugin.run("prepare_dfu_driver", ctx)
    assert res.ok, res.message
    assert "Apple DFU driver ready" in res.message
    assert calls and "-File" in calls[0][0]
    assert calls[0][0][-1] == "driver"
    assert calls[0][1] == plugin.settings.ramdisk_dir


def test_prepare_dfu_driver_fails_when_package_not_detected(monkeypatch, apple_settings):
    monkeypatch.setattr(apple_plugin_module, "is_admin", lambda: True)
    monkeypatch.setattr(apple_plugin_module, "run_process",
                        lambda *a, **k: ProcessResult(list(a[0]), 0, "done", ""))
    monkeypatch.setattr(apple_plugin_module, "get_apple_dfu_driver_status",
                        lambda: {"libusbk_staged": False, "published_inf": "", "dfu_present": False})
    plugin = ApplePlugin(apple_settings)
    res = plugin.run("prepare_dfu_driver", make_ctx("apple", "prepare_dfu_driver", confirm="CONFIRM"))
    assert not res.ok and "was not detected" in res.message


def test_ramdisk_boot_blocks_untrusted_helpers(monkeypatch):
    monkeypatch.setattr(apple_plugin_module, "check_helper",
                        lambda key, settings: (False, f"{key} hash mismatch", None))
    plugin = ApplePlugin(load_settings())
    ctx = make_ctx("apple", "ramdisk_boot", product="iPhone7,2", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("ramdisk_boot", ctx)
    assert not res.ok and "Helper preflight failed" in res.message
    assert "hash mismatch" in res.message


def test_ramdisk_boot_driver_preflight(monkeypatch, apple_settings):
    monkeypatch.setattr(apple_plugin_module, "get_apple_dfu_driver_status",
                        lambda: {"libusbk_staged": False, "published_inf": "", "dfu_present": False})
    plugin = ApplePlugin(apple_settings)
    ctx = make_ctx("apple", "ramdisk_boot", product="iPhone7,2", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("ramdisk_boot", ctx)
    assert res.ok and "NOT staged" in res.message
    assert res.data["driver_staged"] is False

    monkeypatch.setattr(apple_plugin_module, "is_admin", lambda: True)
    ctx2 = make_ctx("apple", "ramdisk_boot", product="iPhone7,2", confirm="CONFIRM")
    res2 = plugin.run("ramdisk_boot", ctx2)
    assert not res2.ok and "Prepare Apple DFU driver" in res2.message
