import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from turboflash.core.settings import load_settings
from turboflash.ui.icons import (
    brand_icon_width,
    is_brand_icon,
    make_box_pixmap,
    make_icon,
    make_pixmap,
    normalize_brand_icon,
)


def get_app():
    return QApplication.instance() or QApplication([])


def _nontransparent_pixels(pixmap) -> int:
    image = pixmap.toImage()
    count = 0
    for y in range(0, image.height(), 2):
        for x in range(0, image.width(), 2):
            if image.pixelColor(x, y).alpha() > 20:
                count += 1
    return count


def test_brand_logo_assets_render_nontransparent_for_all_plugins():
    get_app()
    from turboflash.plugins.registry import build_plugins
    from turboflash.ui.pages import PLUGIN_ICONS

    plugins = build_plugins(load_settings(user_path=""))
    assert set(PLUGIN_ICONS) == set(plugins)
    for pid in plugins:
        icon_name = PLUGIN_ICONS[pid]
        assert icon_name == pid and is_brand_icon(icon_name)
        assert normalize_brand_icon(f"brand_{icon_name}") == icon_name
        small = make_pixmap(icon_name, "#ffffff", 24)
        assert not small.isNull()
        assert _nontransparent_pixels(small) > 0
        box = make_box_pixmap(icon_name, "#58a6ff", 72, 24)
        assert not box.isNull() and _nontransparent_pixels(box) > 0
        icon = make_icon(icon_name, "#58a6ff", 20, width=72, height=24)
        assert not icon.isNull()
    assert brand_icon_width("samsung", 40) > 40
    assert brand_icon_width("mediatek", 40) > 40
    assert brand_icon_width("huawei", 40) > 40
    assert brand_icon_width("apple", 40) == 40


def test_generic_icons_still_render():
    get_app()
    assert not is_brand_icon("smartphone")
    pix = make_pixmap("smartphone", "#ffffff", 20)
    assert not pix.isNull() and _nontransparent_pixels(pix) > 0
    box = make_box_pixmap("shield", "#ffffff", 56, 20)
    assert not box.isNull() and _nontransparent_pixels(box) > 0
