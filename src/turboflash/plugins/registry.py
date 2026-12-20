"""Plugin registry."""
from __future__ import annotations

from turboflash.core.settings import Settings, load_settings
from turboflash.plugins.apple import ApplePlugin
from turboflash.plugins.base import Plugin
from turboflash.plugins.generic_adb import (
    HuaweiPlugin,
    XiaomiPlugin,
)
from turboflash.plugins.mediatek import MediaTekPlugin
from turboflash.plugins.qualcomm import QualcommPlugin
from turboflash.plugins.samsung import SamsungPlugin
from turboflash.plugins.unisoc import UnisocPlugin

CORE_PLUGIN_IDS = ["samsung", "qualcomm", "apple"]
EXTRA_PLUGIN_IDS = ["mediatek", "unisoc", "xiaomi", "huawei"]


def build_plugins(settings: Settings | None = None) -> dict[str, Plugin]:
    settings = settings or load_settings()
    plugins: list[Plugin] = [
        SamsungPlugin(settings),
        QualcommPlugin(settings),
        ApplePlugin(settings),
        MediaTekPlugin(settings),
        UnisocPlugin(settings),
        XiaomiPlugin(settings),
        HuaweiPlugin(settings),
    ]
    return {p.id: p for p in plugins}
