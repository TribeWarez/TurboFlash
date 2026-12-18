"""TurboFlash main window."""
from __future__ import annotations

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from turboflash import __version__
from turboflash.core.audit import AuditLogger
from turboflash.core.settings import Settings, load_settings
from turboflash.device.windows import is_admin
from turboflash.plugins.registry import build_plugins
from turboflash.ui.icons import checkbox_qss, make_icon, make_pixmap
from turboflash.ui.pages import (
    PLUGIN_ICONS,
    AuditPage,
    DashboardPage,
    HelpPage,
    PluginPage,
    SettingsPage,
)

APP_STYLE = """
QMainWindow, QWidget { background-color: #0f141b; color: #e6edf3; font-family: "Segoe UI", "Inter", sans-serif; font-size: 10.5pt; }
QWidget#sidebar { background-color: #0a0f15; border-right: 1px solid #1f2a37; }
QLabel#brandTitle { color: #ffffff; font-size: 14pt; font-weight: 800; letter-spacing: 0.5px; background: transparent; }
QLabel#brandSub { color: #7d8da1; font-size: 8.5pt; background: transparent; }
QLabel#pageTitle { color: #ffffff; font-size: 20pt; font-weight: 700; background: transparent; }
QLabel#pageSubtitle { color: #9aa8ba; background: transparent; }
QLabel#sectionTitle { color: #ffffff; font-size: 11.5pt; font-weight: 600; background: transparent; }
QLabel#sectionSubtitle { color: #8b9bb0; font-size: 9pt; background: transparent; }
QLabel#deviceText { color: #c9d6e5; background: transparent; }
QLabel#opTitle { color: #ffffff; font-size: 10.5pt; font-weight: 600; background: transparent; }
QLabel#opDesc { color: #a8b6c8; background: transparent; }
QLabel#opHint { color: #7d8da1; font-size: 8.8pt; background: transparent; }
QLabel#fieldLabel { color: #dbe5f0; font-weight: 600; background: transparent; }
QLabel#statusText { color: #9aa8ba; background: transparent; }
QLabel#helpText { color: #c9d6e5; background: transparent; }
QLabel#warningLabel { color: #ffb86b; background-color: #2a1f12; border: 1px solid #5c4321; border-radius: 6px; padding: 8px; }
QFrame#card, QFrame#operationCard, QFrame#callout, QFrame#sectionCard, QFrame#statCard, QFrame#platformCard { background-color: #151c26; border: 1px solid #243041; border-radius: 10px; }
QFrame#operationCard:hover, QFrame#platformCard:hover { border-color: #35506f; }
QFrame#callout { border-color: #365070; background-color: #132033; }
QFrame#calloutBox { border-radius: 8px; }
QFrame#calloutBox[state="info"] { background-color: #132033; border: 1px solid #1f3b5c; }
QFrame#calloutBox[state="warning"] { background-color: #2a1f12; border: 1px solid #5c4321; }
QFrame#calloutBox[state="success"] { background-color: #12261a; border: 1px solid #238636; }
QFrame#calloutBox[state="error"] { background-color: #2d1517; border: 1px solid #da3633; }
QFrame#toast { border-radius: 8px; }
QFrame#toast[state="success"] { background-color: #12261a; border: 1px solid #238636; }
QFrame#toast[state="error"] { background-color: #2d1517; border: 1px solid #da3633; }
QFrame#toast[state="warning"] { background-color: #2a1f12; border: 1px solid #9e6a03; }
QFrame#toast[state="info"] { background-color: #132033; border: 1px solid #1f6feb; }
QPushButton#toastClose { background: transparent; border: none; color: #9aa8ba; font-size: 13pt; font-weight: 700; border-radius: 4px; padding: 0; }
QPushButton#toastClose:hover { background-color: #ffffff18; color: #ffffff; }
QFrame#separator { background-color: #243041; max-height: 1px; border: none; }
QLabel#statTitle { color: #7d8da1; font-size: 7.8pt; font-weight: 700; letter-spacing: 1px; background: transparent; }
QLabel#statValue { color: #e6edf3; font-size: 15pt; font-weight: 700; background: transparent; }
QLabel#statSub { color: #8b9bb0; font-size: 8.3pt; background: transparent; }
QLabel#platformStatus { color: #9aa8ba; font-size: 9pt; background: transparent; }
QPushButton { background-color: #1f6feb; color: white; border: none; border-radius: 6px; padding: 7px 14px; font-weight: 600; }
QPushButton:hover { background-color: #388bfd; }
QPushButton:pressed { background-color: #1858b8; }
QPushButton:disabled { background-color: #27323f; color: #6e7d8f; }
QPushButton#runButton { background-color: #238636; }
QPushButton#runButton:hover { background-color: #2ea043; }
QPushButton#runButton:disabled { background-color: #27323f; color: #6e7d8f; }
QPushButton#ghostButton { background-color: #18222f; color: #c9d6e5; border: 1px solid #2b3b4f; padding: 6px 11px; font-weight: 500; }
QPushButton#ghostButton:hover { background-color: #223044; border-color: #3a506a; color: #ffffff; }
QPushButton#ghostButton:pressed { background-color: #131c27; }
QPushButton#ghostButton:disabled { background-color: #151d27; color: #5f6f82; border-color: #1f2a37; }
QPushButton#quickButton { background-color: #101720; color: #c9d6e5; border: 1px solid #243041; text-align: left; padding: 8px 11px; font-weight: 500; }
QPushButton#quickButton:hover { background-color: #1a2636; border-color: #35506f; color: #ffffff; }
QListWidget#navList { background-color: transparent; border: none; outline: none; color: #9fb0c6; }
QListWidget#navList::item { padding: 6px 10px; border-radius: 7px; margin: 1px 8px; }
QListWidget#navList::item:selected { background-color: #1b2d44; color: #ffffff; }
QListWidget#navList::item:hover { background-color: #15212f; color: #ffffff; }
QPlainTextEdit { background-color: #090d12; color: #c9d6e5; border: 1px solid #1f2a37; border-radius: 6px; padding: 7px; font-family: "Cascadia Mono", "Consolas", monospace; font-size: 9.3pt; selection-background-color: #1f6feb; }
QLineEdit, QComboBox, QSpinBox { background-color: #0d131a; color: #e6edf3; border: 1px solid #2b394b; border-radius: 5px; padding: 5px 7px; selection-background-color: #1f6feb; }
QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border: 1px solid #58a6ff; }
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled { color: #6e7d8f; }
QComboBox QAbstractItemView { background-color: #121922; color: #e6edf3; border: 1px solid #2b394b; selection-background-color: #1b2d44; outline: none; }
QCheckBox { color: #dbe5f0; spacing: 8px; background: transparent; }
QProgressBar { background-color: #0d131a; border: 1px solid #243041; border-radius: 5px; text-align: center; color: #e6edf3; min-height: 18px; }
QProgressBar::chunk { background-color: #238636; border-radius: 4px; }
QScrollArea { background: transparent; border: none; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical { background: #2a394c; min-height: 28px; border-radius: 4px; }
QScrollBar::handle:vertical:hover { background: #3c526d; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical { background: transparent; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal { background: #2a394c; min-width: 28px; border-radius: 4px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QToolTip { background-color: #1b2432; color: #e6edf3; border: 1px solid #2c3a4d; padding: 5px 7px; }
QLabel#badgeDanger { background-color: #5c1a1a; color: #ff9b9b; border-radius: 4px; padding: 2px 7px; font-size: 7.8pt; font-weight: 700; }
QLabel#badgeWarn { background-color: #4a3515; color: #ffcf80; border-radius: 4px; padding: 2px 7px; font-size: 7.8pt; font-weight: 700; }
QLabel#badgeInfo { background-color: #17304d; color: #8cc8ff; border-radius: 4px; padding: 2px 7px; font-size: 7.8pt; font-weight: 700; }
QLabel#badgeOk { background-color: #173b24; color: #7ee787; border-radius: 4px; padding: 2px 7px; font-size: 7.8pt; font-weight: 700; }
QMessageBox, QDialog { background-color: #121922; }
QDialog QLabel { color: #e6edf3; background: transparent; }
"""
APP_STYLE += checkbox_qss()


class MainWindow(QMainWindow):
    def __init__(self, settings: Settings | None = None, audit: AuditLogger | None = None):
        super().__init__()
        self.settings = settings or load_settings()
        self.audit = audit or AuditLogger()
        self.setWindowTitle(f"TurboFlash {__version__}")
        self.resize(1320, 860)
        self.setMinimumSize(1080, 720)
        self.plugins = build_plugins(self.settings)
        self._refreshed: set[str] = set()
        self._row_by_key: dict[str, int] = {}
        self._key_by_row: dict[int, str] = {}
        self._icon_by_key: dict[str, str] = {}
        self._nav_icons: dict[int, object] = {}

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(228)
        sl = QVBoxLayout(sidebar)
        sl.setContentsMargins(6, 18, 6, 12)
        sl.setSpacing(0)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(10, 0, 10, 0)
        brand_row.setSpacing(9)
        logo = QLabel()
        logo.setFixedSize(32, 32)
        logo.setAlignment(Qt.AlignCenter)
        logo.setPixmap(make_pixmap("wrench", "#58a6ff", 19))
        logo.setStyleSheet("background-color: #14263a; border: 1px solid #2b4f77; border-radius: 8px;")
        brand_row.addWidget(logo)
        brand_col = QVBoxLayout()
        brand_col.setSpacing(0)
        brand = QLabel("TurboFlash")
        brand.setObjectName("brandTitle")
        brand_col.addWidget(brand)
        version = QLabel(f"v{__version__}  •  multi-suite toolkit")
        version.setObjectName("brandSub")
        brand_col.addWidget(version)
        brand_row.addLayout(brand_col, 1)
        sl.addLayout(brand_row)
        sl.addSpacing(16)

        self.nav = QListWidget()
        self.nav.setObjectName("navList")
        self.nav.setFocusPolicy(Qt.NoFocus)
        self.nav.setIconSize(QSize(18, 18))
        self.nav.setSpacing(1)
        sl.addWidget(self.nav, 1)

        admin = is_admin()
        self.admin_pill = QLabel("  ●  Administrator" if admin else "  ●  Standard user")
        self.admin_pill.setAlignment(Qt.AlignCenter)
        self.admin_pill.setStyleSheet(
            "color: #7ee787; background-color: #12261a; border: 1px solid #238636; border-radius: 6px; padding: 5px 4px; font-size: 8.6pt; font-weight: 600;"
            if admin else
            "color: #ffcf80; background-color: #2a1f12; border: 1px solid #9e6a03; border-radius: 6px; padding: 5px 4px; font-size: 8.6pt; font-weight: 600;")
        self.admin_pill.setToolTip("Some operations (driver switching, EDL, USB writes) require Administrator rights.")
        sl.addSpacing(8)
        sl.addWidget(self.admin_pill)
        footer = QLabel("Owner-authorized servicing only")
        footer.setObjectName("brandSub")
        footer.setAlignment(Qt.AlignCenter)
        footer.setContentsMargins(0, 8, 0, 0)
        sl.addWidget(footer)
        outer.addWidget(sidebar)

        self.stack = QStackedWidget()
        outer.addWidget(self.stack, 1)

        self.pages: dict[str, PluginPage] = {}
        for pid, plugin in self.plugins.items():
            self.pages[pid] = PluginPage(plugin, self.settings, self.audit)
            self.pages[pid].operation_finished.connect(self._on_operation_finished)

        self.dashboard = DashboardPage(
            self.pages, self.settings, self.audit,
            open_page_cb=self.open_page,
            open_settings_cb=lambda: self.open_page("settings"),
            open_audit_cb=lambda: self.open_page("audit"),
            open_help_cb=lambda: self.open_page("help"),
        )
        self.audit_page = AuditPage(self.audit)
        self.help_page = HelpPage()
        self.settings_page = SettingsPage(self.settings, self.audit)
        self.settings_page.settings_saved.connect(self._on_settings_saved)

        self._add_page("dashboard", "Dashboard", "dashboard", self.dashboard)
        for pid, page in self.pages.items():
            self._add_page(pid, page.plugin.name, PLUGIN_ICONS.get(pid, "device"), page)
        self._add_page("audit", "Audit Log", "log", self.audit_page)
        self._add_page("help", "Help & Safety", "help", self.help_page)
        self._add_page("settings", "Settings", "settings", self.settings_page)

        self.nav.currentRowChanged.connect(self._on_nav_changed)
        self.nav.setCurrentRow(self._row_by_key["dashboard"])

        # Keyboard shortcuts: F5 refresh current page, F1 help, Ctrl+, settings.
        self._shortcuts = [
            QShortcut(QKeySequence("F5"), self, activated=self._refresh_current),
            QShortcut(QKeySequence("F1"), self, activated=lambda: self.open_page("help")),
            QShortcut(QKeySequence("Ctrl+,"), self, activated=lambda: self.open_page("settings")),
        ]

    def _refresh_current(self) -> None:
        widget = self.stack.currentWidget()
        if isinstance(widget, DashboardPage):
            widget.refresh_all()
        elif isinstance(widget, PluginPage):
            pid = widget.plugin.id
            summaries = widget.refresh_devices()
            self.dashboard.update_summary(pid, summaries)
            self.dashboard.refresh_history()
        elif isinstance(widget, AuditPage):
            widget.refresh()

    def _add_page(self, key: str, label: str, icon_name: str, widget: QWidget) -> None:
        row = self.nav.count()
        item = QListWidgetItem("  " + label)
        item.setSizeHint(QSize(192, 35))
        item.setData(Qt.UserRole, key)
        icon = make_icon(icon_name, "#8fa1b8", 18)
        item.setIcon(icon)
        self.nav.addItem(item)
        self._nav_icons[row] = icon
        self.stack.addWidget(widget)
        self._row_by_key[key] = row
        self._key_by_row[row] = key
        self._icon_by_key[key] = icon_name

    def open_page(self, key: str) -> None:
        row = self._row_by_key.get(key)
        if row is not None:
            self.nav.setCurrentRow(row)

    def _on_nav_changed(self, row: int) -> None:
        if row < 0:
            return
        # Highlight the active icon with the accent color and mute the others.
        for r in range(self.nav.count()):
            item = self.nav.item(r)
            key = self._key_by_row.get(r, "")
            icon_name = self._icon_by_key.get(key, "info")
            color = "#58a6ff" if r == row else "#8fa1b8"
            item.setIcon(make_icon(icon_name, color, 18))
        self.stack.setCurrentIndex(row)
        widget = self.stack.currentWidget()
        key = self._key_by_row.get(row, "")
        if isinstance(widget, AuditPage):
            widget.refresh()
        elif isinstance(widget, DashboardPage):
            widget.refresh_source_health()
            widget.refresh_history()
        elif isinstance(widget, PluginPage):
            pid = widget.plugin.id
            if pid not in self._refreshed and self.settings.adv_bool("auto_refresh_on_open", True):
                self._refreshed.add(pid)
                QTimer.singleShot(80, lambda: self._auto_refresh(pid))

    def _auto_refresh(self, pid: str) -> None:
        page = self.pages.get(pid)
        if page is None or not self.isVisible():
            return
        summaries = page.refresh_devices()
        self.dashboard.update_summary(pid, summaries)
        self.dashboard.refresh_history()

    def _on_operation_finished(self, pid: str, ok: bool, message: str) -> None:
        self.dashboard.refresh_history()

    def _on_settings_saved(self) -> None:
        self.dashboard.refresh_source_health()
        self.dashboard.refresh_history()

    def _has_running_workers(self) -> bool:
        return any(p.worker is not None and p.worker.isRunning() for p in self.pages.values())

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        if self._has_running_workers() and self.settings.adv_bool("confirm_close_running", True):
            answer = QMessageBox.question(
                self, "Operation in progress",
                "An operation is still running. Cancel it and exit TurboFlash?",
                QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel)
            if answer != QMessageBox.Yes:
                event.ignore()
                return
        for page in self.pages.values():
            page.shutdown()
        event.accept()
