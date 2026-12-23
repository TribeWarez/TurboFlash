"""Render deterministic documentation screenshots of the TurboFlash desktop UI.

The screenshots are produced with Qt's offscreen platform plugin so they can be
regenerated in CI or on a workstation without touching a real device. Demo
settings and a temporary audit log are used; no user files or real device data
are required.

Usage::

    python scripts/capture_screenshots.py
    python scripts/capture_screenshots.py --out docs/screenshots

On Windows, ``QT_QPA_FONTDIR`` is set to ``%WINDIR%\\Fonts`` when Qt reports no
font families (the offscreen plugin does not always pick them up by itself).
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))


def _configure_qt_environment() -> None:
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    if os.name == "nt" and not os.environ.get("QT_QPA_FONTDIR"):
        fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
        if fonts.is_dir():
            os.environ["QT_QPA_FONTDIR"] = str(fonts)


def _demo_paths() -> tuple[Path, Path, Path]:
    if os.name == "nt":
        root = Path(r"C:\TurboFlash")
    else:
        root = Path("/opt/turboflash")
    ramdisks = root / "ramdisks"
    tools = root / "apple_tools"
    iso = root / "bootra1n-x86_64-0.10.1-20200408.iso"
    return ramdisks, tools, iso


@contextmanager
def _virtual_demo_paths(ramdisks: Path, tools: Path, iso: Path):
    """Make the fixed demo paths report as present without creating them on disk."""
    original_is_dir = Path.is_dir
    original_is_file = Path.is_file
    original_exists = Path.exists
    dirs = {str(ramdisks), str(tools)}
    files = {str(iso)}

    def is_dir(self: Path) -> bool:
        return str(self) in dirs or original_is_dir(self)

    def is_file(self: Path) -> bool:
        return str(self) in files or original_is_file(self)

    def exists(self: Path) -> bool:
        return str(self) in dirs or str(self) in files or original_exists(self)

    with mock.patch.object(Path, "is_dir", is_dir), \
            mock.patch.object(Path, "is_file", is_file), \
            mock.patch.object(Path, "exists", exists):
        yield


def _save_pixmap(pixmap, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not pixmap.save(str(path), "PNG"):
        raise RuntimeError(f"Failed to save screenshot: {path}")
    try:
        from PIL import Image
        with Image.open(path) as img:
            img.save(path, "PNG", optimize=True)
    except Exception:
        # Pillow is optional; the PySide6 PNG is already valid.
        pass


def capture_screenshots(out_dir: Path) -> list[Path]:
    _configure_qt_environment()

    from PySide6.QtGui import QFont
    from PySide6.QtWidgets import QApplication, QScrollArea

    from turboflash.core.audit import AuditLogger
    from turboflash.core.settings import load_settings
    from turboflash.device.apple_jailbreak import plan_jailbreak
    from turboflash.ui.apple_flow import AppleJailbreakDialog
    from turboflash.ui.main_window import MainWindow
    from turboflash.ui.themes import apply_theme

    app = QApplication.instance() or QApplication([])
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))

    ramdisks, tools, iso = _demo_paths()
    saved: list[Path] = []
    with tempfile.TemporaryDirectory(prefix="turboflash-shots-") as tmp_name:
        tmp = Path(tmp_name)
        with _virtual_demo_paths(ramdisks, tools, iso):
            settings = load_settings(user_path="")
            settings.user_config_path = str(tmp / "settings.json")
            settings.paths["apple_ramdisk_dir"] = str(ramdisks)
            settings.paths["apple_tools_dir"] = str(tools)
            settings.bootra1n["iso"] = str(iso)
            settings.advanced["auto_refresh_on_open"] = False
            settings.advanced["theme"] = "matrix"
            apply_theme(app, "matrix")

            audit = AuditLogger(log_dir=tmp / "logs")
            # Display polished demo paths in the Audit Log header without
            # creating files outside the temporary directory.
            if os.name == "nt":
                audit.log_dir = Path(r"C:\TurboFlash\logs")  # type: ignore[assignment]
                audit._path = audit.log_dir / "audit-20261223.log"
            for message, level, plugin, operation in (
                ("TurboFlash 0.3.0 started", "INFO", "app", ""),
                ("Native Apple/ADB/Fastboot backends ready; no external helper pins configured", "INFO", "trust", "verify"),
                ("Samsung modem scan completed; no authorized device connected", "INFO", "samsung", "detect"),
                ("Qualcomm EDL package plan validated (dry run, no device access)", "INFO", "qualcomm", "edl_plan"),
                ("Apple activation state check skipped: no device connected", "WARNING", "apple", "activation_status"),
                ("MediaTek BROM info requested in preview-only mode", "INFO", "mediatek", "mtk_brom_info"),
                ("Audit log initialized", "INFO", "audit", ""),
            ):
                audit.write(message, level, plugin, operation)

            window = MainWindow(settings=settings, audit=audit)
            window._refreshed = set(window.plugins.keys())
            window.resize(1440, 900)
            window.log_dock.hide()
            window._sync_log_dock_button()
            window.show()
            for _ in range(4):
                app.processEvents()

            def scroll_top() -> None:
                for area in window.findChildren(QScrollArea):
                    area.verticalScrollBar().setValue(0)

            pages = [
                ("dashboard", "dashboard.png"),
                ("samsung", "samsung.png"),
                ("qualcomm", "qualcomm.png"),
                ("apple", "apple.png"),
                ("mediatek", "mediatek.png"),
                ("settings", "settings.png"),
                ("help", "help-safety.png"),
                ("audit", "audit-log.png"),
            ]
            for page_key, filename in pages:
                window.open_page(page_key)
                for _ in range(3):
                    app.processEvents()
                scroll_top()
                app.processEvents()
                target = out_dir / filename
                _save_pixmap(window.grab(), target)
                saved.append(target)

            # Guided Apple jailbreak flow dialog with representative demo status.
            dialog = AppleJailbreakDialog(
                None, window.plugins["apple"], settings, audit, auto_refresh=False)
            info = {
                "ProductType": "iPhone12,1", "ProductVersion": "16.5",
                "BuildVersion": "20F66", "ActivationState": "Activated",
                "UniqueDeviceID": "00008101-001234567890001E",
            }
            dialog._status_data = {
                "info": info,
                "plan": plan_jailbreak(info),
                "ssh_port": 2222,
                "ssh_reachable": False,
                "artifacts": {},
                "packages": [],
                "apps_detected": [],
                "cydia_installed": False,
                "cydia_tweak_installed": False,
                "untether_detected": "",
                "dopamine_detected": False,
                "dopamine_app_installed": False,
                "jailbroken": False,
            }
            dialog._render_status()
            dialog.resize(1100, 980)
            dialog.show()
            for _ in range(3):
                app.processEvents()
            target = out_dir / "apple-guided-flow.png"
            _save_pixmap(dialog.grab(), target)
            saved.append(target)
            dialog.close()
            window.close()
            app.processEvents()
    return saved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", default=str(ROOT / "docs" / "screenshots"),
                        help="Output folder for PNG screenshots (default: docs/screenshots)")
    args = parser.parse_args(argv)
    out_dir = Path(args.out).resolve()
    saved = capture_screenshots(out_dir)
    for path in saved:
        print(path)
    print(f"Saved {len(saved)} screenshots to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
