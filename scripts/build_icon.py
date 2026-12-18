#!/usr/bin/env python3
"""Generate assets/turboflash.png and multi-size assets/turboflash.ico from the SVG logo."""
from __future__ import annotations

import sys
from pathlib import Path

from PIL import Image
from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QImage, QPainter
from PySide6.QtSvg import QSvgRenderer

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "assets" / "turboflash.svg"
PNG = ROOT / "assets" / "turboflash.png"
ICO = ROOT / "assets" / "turboflash.ico"


def render_png(size: int = 256) -> None:
    # QImage/QPainter + SVG renderer work without QGuiApplication; the logo has no text/fonts.
    img = QImage(size, size, QImage.Format_ARGB32)
    img.fill(Qt.transparent)
    renderer = QSvgRenderer(QByteArray(SVG.read_bytes()))
    painter = QPainter(img)
    painter.setRenderHint(QPainter.Antialiasing, True)
    renderer.render(painter, QRectF(0, 0, size, size))
    painter.end()
    if not img.save(str(PNG), "PNG"):
        raise SystemExit("Failed to write PNG")
    base = Image.open(PNG).convert("RGBA")
    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    base.save(ICO, format="ICO", sizes=sizes)
    print(f"Wrote {PNG} and {ICO} ({', '.join(f'{w}x{h}' for w, h in sizes)})")


if __name__ == "__main__":
    render_png()
