"""Inline SVG icons rendered to QIcon/QPixmap without external assets."""
from __future__ import annotations

import re
import tempfile
from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QImage, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from turboflash.core.paths import resource_path

# Real brand/vendor logo assets under assets/brands (rendered theme-aware).
_BRAND_FILES: dict[str, str] = {
    "samsung": "samsung.svg",
    "qualcomm": "qualcomm.svg",
    "apple": "apple.svg",
    "mediatek": "mediatek.svg",
    "unisoc": "unisoc.png",
    "xiaomi": "xiaomi.svg",
    "huawei": "huawei.svg",
    "honor": "honor.svg",
}
_BRAND_ALIASES: dict[str, str] = {f"brand_{name}": name for name in _BRAND_FILES}
_BRAND_VIEWBOXES: dict[str, str] = {
    "samsung": "0 10 24 4",
    "qualcomm": "1.5 0 21 24",
    "apple": "2 0 20 24",
    "mediatek": "0 8.8 24 6.4",
    "xiaomi": "0 0 24 24",
    "huawei": "0 3 24 18",
    "honor": "0 9.5 24 5",
}
_BRAND_WIDTH_FACTORS: dict[str, float] = {
    "samsung": 2.5,
    "qualcomm": 1.0,
    "apple": 1.0,
    "mediatek": 2.4,
    "unisoc": 2.8,
    "xiaomi": 1.0,
    "huawei": 1.4,
    "honor": 2.4,
}


def normalize_brand_icon(name: str) -> str:
    key = (name or "").strip().lower()
    if key in _BRAND_FILES:
        return key
    return _BRAND_ALIASES.get(key, "")


def is_brand_icon(name: str) -> bool:
    return bool(normalize_brand_icon(name))


def brand_icon_width(name: str, height: int = 24) -> int:
    """Width of a brand logo tile for a given height (wordmarks get wider tiles)."""
    brand = normalize_brand_icon(name)
    if not brand:
        return int(height)
    return max(int(height), int(round(int(height) * _BRAND_WIDTH_FACTORS.get(brand, 1.0))))


def _fit_aspect(max_w: float, max_h: float, aspect: float) -> tuple[float, float]:
    max_w = max(1.0, float(max_w))
    max_h = max(1.0, float(max_h))
    if aspect <= 0:
        return max_w, max_h
    if max_w / max_h > aspect:
        return max_h * aspect, max_h
    return max_w, max_w / aspect


def _paint_svg(svg_text: str, box_w: int, box_h: int,
               target_w: float, target_h: float) -> QPixmap:
    scale = 2
    box_w = max(1, int(box_w))
    box_h = max(1, int(box_h))
    pix = QPixmap(box_w * scale, box_h * scale)
    pix.fill(Qt.transparent)
    renderer = QSvgRenderer(QByteArray(svg_text.encode("utf-8")))
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.Antialiasing, True)
    tw = max(1.0, float(target_w) * scale)
    th = max(1.0, float(target_h) * scale)
    x = (box_w * scale - tw) / 2.0
    y = (box_h * scale - th) / 2.0
    renderer.render(painter, QRectF(x, y, tw, th))
    painter.end()
    pix.setDevicePixelRatio(float(scale))
    return pix


def _load_brand_svg(brand: str, color: str) -> tuple[str, float]:
    path = resource_path("assets", "brands", _BRAND_FILES.get(brand, ""))
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return "", 1.0
    viewbox = _BRAND_VIEWBOXES.get(brand, "0 0 24 24")
    text = re.sub(r'viewBox="[^"]*"', f'viewBox="{viewbox}"', text, count=1)
    text = text.replace("<svg ", f'<svg fill="{color}" ', 1)
    parts = viewbox.split()
    try:
        aspect = float(parts[2]) / float(parts[3])
    except (IndexError, ValueError, ZeroDivisionError):
        aspect = 1.0
    return text, aspect


def _raster_brand_pixmap(path: Path, color: str, box_w: int, box_h: int) -> QPixmap:
    scale = 2
    box_w = max(1, int(box_w))
    box_h = max(1, int(box_h))
    canvas_w, canvas_h = box_w * scale, box_h * scale
    image = QImage(str(path))
    if image.isNull():
        pix = QPixmap(canvas_w, canvas_h)
        pix.fill(Qt.transparent)
        pix.setDevicePixelRatio(float(scale))
        return pix
    scaled = image.scaled(canvas_w, canvas_h, Qt.KeepAspectRatio, Qt.SmoothTransformation)
    tinted = QImage(scaled.size(), QImage.Format_ARGB32)
    tinted.fill(Qt.transparent)
    painter = QPainter(tinted)
    painter.fillRect(tinted.rect(), QColor(color))
    painter.end()
    painter = QPainter(tinted)
    painter.setCompositionMode(QPainter.CompositionMode_DestinationIn)
    painter.drawImage(0, 0, scaled)
    painter.end()
    pix = QPixmap(canvas_w, canvas_h)
    pix.fill(Qt.transparent)
    painter = QPainter(pix)
    painter.drawImage((canvas_w - scaled.width()) // 2, (canvas_h - scaled.height()) // 2, tinted)
    painter.end()
    pix.setDevicePixelRatio(float(scale))
    return pix


@lru_cache(maxsize=512)
def make_box_pixmap(name: str, color: str = "#c9d6e5", width: int = 20, height: int | None = None,
                    stroke: float = 1.9) -> QPixmap:
    """Render a brand logo or normal icon into an arbitrary canvas, centered with aspect preserved."""
    box_h = int(height if height is not None else width)
    brand = normalize_brand_icon(name)
    if brand:
        if brand == "unisoc":
            return _raster_brand_pixmap(resource_path("assets", "brands", _BRAND_FILES[brand]),
                                        color, int(width), box_h)
        svg_text, aspect = _load_brand_svg(brand, color)
        if svg_text:
            tw, th = _fit_aspect(int(width), box_h, aspect)
            return _paint_svg(svg_text, int(width), box_h, tw, th)
    paths = _PATHS.get(name) or _PATHS["info"]
    svg_text = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" '
        f'fill="none" stroke="{color}" stroke-width="{stroke}" stroke-linecap="round" '
        f'stroke-linejoin="round">{paths}</svg>'
    )
    side = min(int(width), box_h)
    return _paint_svg(svg_text, int(width), box_h, side, side)


# Simple 24x24 stroke icons (Lucide-style geometry, no external files).
_PATHS: dict[str, str] = {
    "dashboard": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    "smartphone": '<rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M11 18h2"/>',
    "chip": '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    "device": '<rect x="4" y="2" width="16" height="20" rx="2.5"/><path d="M10 18h4"/><path d="M9 6h6"/>',
    "log": '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h6M8 9h2"/>',
    "settings": '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
    "help": '<circle cx="12" cy="12" r="10"/><path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3"/><path d="M12 17h.01"/>',
    "refresh": '<path d="M21 12a9 9 0 1 1-2.64-6.36"/><path d="M21 3v6h-6"/>',
    "play": '<polygon points="6 3 20 12 6 21 6 3"/>',
    "shield": '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
    "alert": '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    "book": '<path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/>',
    "external": '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6M10 14 21 3"/>',
    "search": '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    "copy": '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    "save": '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5M12 15V3"/>',
    "trash": '<path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6"/>',
    "folder": '<path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.7-.9L9.6 3.9A2 2 0 0 0 7.9 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2z"/>',
    "check": '<circle cx="12" cy="12" r="10"/><path d="m8 12 3 3 5-6"/>',
    "usb": '<circle cx="10" cy="7" r="1.5"/><circle cx="4" cy="12" r="1.5"/><circle cx="20" cy="12" r="1.5"/><path d="M10 8.5V17a2 2 0 0 0 2 2h6M10 12h7M10 15h4"/>',
    "terminal": '<path d="m4 17 6-6-6-6M12 19h8"/>',
    "info": '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
    "x": '<path d="M18 6 6 18M6 6l12 12"/>',
    "lock": '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    "sliders": '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
    "wrench": '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4z"/>',
    "chevron_right": '<path d="m9 18 6-6-6-6"/>',
    "plug": '<path d="M12 22v-5M9 8V2M15 8V2M6 8h12v4a6 6 0 0 1-12 0z"/>',
    "clock": '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
    "eye": '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    "zap": '<polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/>',
    "layers": '<path d="m12 2 9 5-9 5-9-5 9-5z"/><path d="m3 12 9 5 9-5M3 17l9 5 9-5"/>',
    "signal": '<path d="M2 20h.01M7 20v-4M12 20v-8M17 20V8M22 4v16"/>',
}


@lru_cache(maxsize=256)
def make_pixmap(name: str, color: str = "#c9d6e5", size: int = 20, stroke: float = 1.9) -> QPixmap:
    if is_brand_icon(name):
        return make_box_pixmap(name, color, size, size, stroke)
    paths = _PATHS.get(name) or _PATHS["info"]
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" '
        f'fill="none" stroke="{color}" stroke-width="{stroke}" stroke-linecap="round" '
        f'stroke-linejoin="round">{paths}</svg>'
    )
    scale = 2
    pix = QPixmap(size * scale, size * scale)
    pix.fill(Qt.transparent)
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    painter = QPainter(pix)
    painter.setRenderHint(QPainter.Antialiasing, True)
    renderer.render(painter, QRectF(0, 0, size * scale, size * scale))
    painter.end()
    pix.setDevicePixelRatio(float(scale))
    return pix


def make_icon(name: str, color: str = "#c9d6e5", size: int = 20, stroke: float = 1.9,
              width: int | None = None, height: int | None = None) -> QIcon:
    if width is not None or height is not None:
        return QIcon(make_box_pixmap(
            name, color, int(width if width is not None else size),
            int(height if height is not None else size), stroke))
    if is_brand_icon(name):
        return QIcon(make_box_pixmap(name, color, size, size, stroke))
    return QIcon(make_pixmap(name, color, size, stroke))


_CHECKBOX_UNCHECKED = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="36" height="36" viewBox="0 0 36 36">'
    '<rect x="5" y="5" width="26" height="26" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="2.5"/>'
    '</svg>'
)
_CHECKBOX_CHECKED = (
    '<svg xmlns="http://www.w3.org/2000/svg" width="36" height="36" viewBox="0 0 36 36">'
    '<rect x="5" y="5" width="26" height="26" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="2.5"/>'
    '<path d="M11 18.5l4.5 4.5L25.5 13" fill="none" stroke="{check}" stroke-width="3.4" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    '</svg>'
)


@lru_cache(maxsize=16)
def checkbox_qss(theme=None) -> str:
    """Generate theme-aware checkbox indicator PNGs once and return QSS rules."""
    if theme is None:
        from turboflash.ui.themes import current_theme
        theme = current_theme()
    elif isinstance(theme, str):
        from turboflash.ui.themes import get_theme
        theme = get_theme(theme)
    key = getattr(theme, "key", "dark")
    unchecked = _CHECKBOX_UNCHECKED.format(fill=theme.input_bg, stroke=theme.checkbox_border)
    checked = _CHECKBOX_CHECKED.format(fill=theme.primary_bg, stroke=theme.accent, check=theme.primary_ink)
    out_dir = Path(tempfile.gettempdir()) / "turboflash_ui_assets"
    out_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, str] = {}
    for name, svg in (
        (f"checkbox_unchecked_{key}", unchecked),
        (f"checkbox_checked_{key}", checked),
    ):
        png = out_dir / f"{name}.png"
        if not png.exists():
            img = QImage(36, 36, QImage.Format_ARGB32)
            img.fill(Qt.transparent)
            renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
            painter = QPainter(img)
            painter.setRenderHint(QPainter.Antialiasing, True)
            renderer.render(painter, QRectF(0, 0, 36, 36))
            painter.end()
            img.save(str(png), "PNG")
        paths[name] = str(png).replace("\\", "/")
    unchecked_name = f"checkbox_unchecked_{key}"
    checked_name = f"checkbox_checked_{key}"
    return (
        f'QCheckBox::indicator {{ width: 18px; height: 18px; image: url("{paths[unchecked_name]}"); }}'
        f'QCheckBox::indicator:checked {{ image: url("{paths[checked_name]}"); }}'
        'QCheckBox::indicator:disabled { opacity: 0.5; }'
    )
