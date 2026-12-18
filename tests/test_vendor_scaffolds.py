import json

import pytest

from turboflash.cli import main as cli_main
from turboflash.core.models import DeviceMode, OperationContext
from turboflash.core.process import ProcessResult
from turboflash.core.settings import load_settings
from turboflash.device.adb import AdbClient, AdbDevice
from turboflash.device.fastboot import FastbootClient
from turboflash.plugins import generic_adb
from turboflash.plugins.generic_adb import (
    HuaweiPlugin,
    MediaTekPlugin,
    UnisocPlugin,
    XiaomiPlugin,
)
from turboflash.plugins.registry import build_plugins


def make_ctx(plugin_id, operation, **inputs):
    return OperationContext(plugin=plugin_id, operation=operation,
                            input={k: str(v) for k, v in inputs.items()},
                            settings=load_settings(user_path=""))


def patch_adb(monkeypatch, devices, props_by_serial):
    monkeypatch.setattr(AdbClient, "devices", lambda self, timeout=15.0: devices)
    monkeypatch.setattr(AdbClient, "getprops", lambda self, serial, keys: dict(props_by_serial.get(serial, {})))
    monkeypatch.setattr(generic_adb, "list_pnp_devices", lambda pattern: [])


@pytest.mark.parametrize("plugin_cls,props", [
    (MediaTekPlugin, {"ro.product.manufacturer": "Xiaomi", "ro.product.model": "Redmi Note 13",
                      "ro.mediatek.platform": "MT6789", "ro.board.platform": "mt6789"}),
    (MediaTekPlugin, {"ro.product.manufacturer": "TECNO", "ro.product.model": "Spark 10",
                      "ro.hardware": "mt6768"}),
    (UnisocPlugin, {"ro.product.manufacturer": "HMD", "ro.product.model": "Nokia X30",
                    "ro.board.platform": "ums512"}),
    (UnisocPlugin, {"ro.product.manufacturer": "Itel", "ro.product.model": "A60",
                    "ro.hardware": "sc9863a"}),
    (XiaomiPlugin, {"ro.product.manufacturer": "Xiaomi", "ro.product.brand": "Redmi",
                    "ro.product.model": "23021RAAEG", "ro.miui.ui.version.name": "V14"}),
    (XiaomiPlugin, {"ro.product.manufacturer": "POCO", "ro.product.model": "X5 Pro"}),
    (HuaweiPlugin, {"ro.product.manufacturer": "HUAWEI", "ro.product.model": "ELS-NX9",
                    "ro.build.version.emui": "EmotionUI_12.0.0"}),
    (HuaweiPlugin, {"ro.product.manufacturer": "HONOR", "ro.product.brand": "HONOR",
                    "ro.product.model": "BVL-N49", "ro.build.version.magic": "MagicOS_7"}),
])
def test_vendor_detection_matches_adb_props(monkeypatch, plugin_cls, props):
    patch_adb(monkeypatch, [AdbDevice("SERIAL1", "device")], {"SERIAL1": props})
    plugin = plugin_cls(load_settings(user_path=""))
    summaries = plugin.detect()
    assert summaries and summaries[0].mode == DeviceMode.ADB
    assert summaries[0].serial == "SERIAL1"
    assert summaries[0].details["properties"] == props
    assert "ADB" in summaries[0].summary


def test_vendor_detection_does_not_claim_unrelated_device(monkeypatch):
    props = {"ro.product.manufacturer": "Samsung", "ro.product.brand": "samsung",
             "ro.product.model": "SM-G991B", "ro.hardware": "exynos2100", "ro.board.platform": "exynos2100"}
    patch_adb(monkeypatch, [AdbDevice("SERIAL1", "device")], {"SERIAL1": props})
    for cls in (MediaTekPlugin, UnisocPlugin, XiaomiPlugin, HuaweiPlugin):
        plugin = cls(load_settings(user_path=""))
        summaries = plugin.detect()
        assert len(summaries) == 1 and summaries[0].mode == DeviceMode.NONE


def test_vendor_pnp_detection_mediaTek(monkeypatch):
    patch_adb(monkeypatch, [], {})
    monkeypatch.setattr(generic_adb, "list_pnp_devices", lambda pattern: [{
        "Name": "MediaTek PreLoader USB VCOM (COM5)",
        "PNPDeviceID": "USB\\VID_0E8D&PID_0003",
    }])
    plugin = MediaTekPlugin(load_settings(user_path=""))
    summaries = plugin.detect()
    assert summaries and summaries[0].mode == DeviceMode.DOWNLOAD
    assert summaries[0].details["com_port"] == "COM5"
    assert "COM5" in summaries[0].summary or "PreLoader" in summaries[0].summary


def test_vendor_adb_and_fastboot_info(monkeypatch):
    props = {"ro.product.manufacturer": "HUAWEI", "ro.product.model": "ELS-NX9",
             "ro.build.version.emui": "EmotionUI_12.0.0"}
    patch_adb(monkeypatch, [AdbDevice("HW1", "device")], {"HW1": props})
    plugin = HuaweiPlugin(load_settings(user_path=""))
    res = plugin.run("adb_info", make_ctx("huawei", "adb_info"))
    assert res.ok and res.data["vendor_match"] is True
    assert res.data["properties"]["ro.build.version.emui"] == "EmotionUI_12.0.0"

    monkeypatch.setattr(FastbootClient, "devices", lambda self, timeout=10.0: ["FB1"])
    monkeypatch.setattr(FastbootClient, "getvar_all",
                        lambda self, serial, timeout=20.0: (
                            {"product": "ELS", "unlocked": "no", "current-slot": "a"},
                            "(bootloader) product: ELS\n(bootloader) unlocked: no\n",
                            ProcessResult(["fastboot"], 0, "", "")))
    res = plugin.run("fastboot_info", make_ctx("huawei", "fastboot_info"))
    assert res.ok and "product=ELS" in res.message and res.data["variables"]["unlocked"] == "no"


def test_vendor_reboot_requires_confirm_and_dry_run(monkeypatch):
    plugin = XiaomiPlugin(load_settings(user_path=""))
    res = plugin.run("reboot", make_ctx("xiaomi", "reboot"))
    assert not res.ok and "Confirmation required" in res.message
    ctx = make_ctx("xiaomi", "reboot", transport="adb", mode="recovery", serial="SER1", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("reboot", ctx)
    assert res.ok and res.data["mode"] == "recovery"
    # EDL is not offered by the vendor scaffolds.
    res = plugin.run("reboot", make_ctx("xiaomi", "reboot", transport="fastboot", mode="edl", confirm="CONFIRM"))
    assert not res.ok and "Invalid mode" in res.message


def test_vendor_launch_tool_and_guide(tmp_path, monkeypatch):
    plugin = MediaTekPlugin(load_settings(user_path=""))
    plugin.settings.paths["ultimate_mtk_dir"] = str(tmp_path / "missing-tool-dir")
    res = plugin.run("launch_tool", make_ctx("mediatek", "launch_tool"))
    assert not res.ok and "not found" in res.message
    exe = tmp_path / "UltimateMTK.exe"
    exe.write_bytes(b"dummy")
    plugin.settings.paths["ultimate_mtk_dir"] = str(tmp_path)
    ctx = make_ctx("mediatek", "launch_tool")
    ctx.dry_run = True
    res = plugin.run("launch_tool", ctx)
    assert res.ok and res.data["exe"] == str(exe)

    res = plugin.run("guide", make_ctx("mediatek", "guide"))
    assert res.ok and "MediaTek scaffold" in res.data["guide"]


def test_registry_contains_all_vendor_plugins():
    plugins = build_plugins(load_settings(user_path=""))
    assert list(plugins.keys()) == ["samsung", "qualcomm", "apple", "mediatek", "unisoc", "xiaomi", "huawei"]


def test_cli_vendor_guides(capsys):
    for pid, needle in (("mediatek", "MediaTek"), ("unisoc", "Unisoc"), ("xiaomi", "Xiaomi"), ("huawei", "Huawei")):
        assert cli_main([pid, "guide", "--json"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["ok"] is True and needle in out["data"]["guide"]
