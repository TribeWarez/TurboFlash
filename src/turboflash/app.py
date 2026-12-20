"""Qt application entry point."""
from __future__ import annotations

import os
import sys

from turboflash import __version__


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--version" in args:
        print(f"TurboFlash {__version__}")
        return 0
    smoke = "--smoke-test" in args
    if smoke:
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

    from PySide6.QtCore import QTimer
    from PySide6.QtGui import QFont, QIcon
    from PySide6.QtWidgets import QApplication

    from turboflash.core.audit import AuditLogger
    from turboflash.core.paths import resource_path
    from turboflash.core.settings import DEFAULTS, load_settings
    from turboflash.ui.main_window import MainWindow
    from turboflash.ui.themes import apply_theme

    existing = QApplication.instance()
    app = existing if isinstance(existing, QApplication) else QApplication(args)
    app.setApplicationName("TurboFlash")
    app.setApplicationVersion(__version__)
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 10))
    settings = load_settings()
    apply_theme(app, str(settings.adv("theme", DEFAULTS["advanced"]["theme"])))
    icon_file = resource_path("assets", "icon_purple.webp")
    if not icon_file.is_file():
        icon_file = resource_path("assets", "turboflash.png")
    if icon_file.is_file():
        app.setWindowIcon(QIcon(str(icon_file)))
    audit = AuditLogger()
    audit.write(f"TurboFlash {__version__} started" + (" (smoke test)" if smoke else ""))
    window = MainWindow(settings=settings, audit=audit)
    window.show()
    if smoke:
        QTimer.singleShot(250, app.quit)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
