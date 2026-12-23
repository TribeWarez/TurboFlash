"""TurboFlash main window."""
from __future__ import annotations

from functools import lru_cache

from PySide6.QtCore import QEvent, QPoint, QRect, QSize, QStringListModel, Qt, QTimer
from PySide6.QtGui import QKeySequence, QPixmap, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QCompleter,
    QDockWidget,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from turboflash import __version__
from turboflash.core.audit import AuditLogger
from turboflash.core.paths import resource_path
from turboflash.core.settings import Settings, load_settings
from turboflash.device.windows import is_admin
from turboflash.plugins.registry import CORE_PLUGIN_IDS, EXTRA_PLUGIN_IDS, build_plugins
from turboflash.ui.filtering import FILTER_FIELDS, plugin_matches, search_suggestions
from turboflash.ui.icons import make_icon, make_pixmap
from turboflash.ui.pages import (
    PLUGIN_ICONS,
    AuditLogPanel,
    AuditPage,
    DashboardPage,
    HelpPage,
    PluginPage,
    SettingsPage,
)
from turboflash.ui.themes import (
    DEFAULT_THEME,
    apply_theme,
    build_stylesheet,
    current_theme,
    normalize_theme,
    theme_changed,
)
from turboflash.ui.widgets import IconButton

# Kept for backwards compatibility with code/tests that set the default style.
APP_STYLE = build_stylesheet(DEFAULT_THEME)

# Wide icon cell so wordmark brand logos stay legible in the sidebar.
NAV_ICON_WIDTH = 56
NAV_ICON_HEIGHT = 20

# Borderless window chrome: keep a small resize grip around the content.
WINDOW_EDGE_MARGIN = 5


@lru_cache(maxsize=8)
def brand_logo_pixmap(size: int = 32) -> QPixmap:
    """Load assets/icon_purple.webp, trim transparent padding, and scale for the sidebar."""
    source = QPixmap(str(resource_path("assets", "icon_purple.webp")))
    if source.isNull():
        return QPixmap()
    image = source.toImage()
    w, h = image.width(), image.height()
    step = max(1, min(w, h) // 256)
    min_x, min_y, max_x, max_y = w, h, -1, -1
    for y in range(0, h, step):
        for x in range(0, w, step):
            if image.pixelColor(x, y).alpha() > 8:
                min_x = min(min_x, x)
                min_y = min(min_y, y)
                max_x = max(max_x, x)
                max_y = max(max_y, y)
    if max_x > min_x and max_y > min_y:
        pad = step
        left = max(0, min_x - pad)
        top = max(0, min_y - pad)
        right = min(w - 1, max_x + pad)
        bottom = min(h - 1, max_y + pad)
        image = image.copy(QRect(left, top, right - left + 1, bottom - top + 1))
    return QPixmap.fromImage(image).scaled(
        size, size, Qt.KeepAspectRatio, Qt.SmoothTransformation)


class _ResizeHandle(QWidget):
    """Invisible edge/corner grip with its own resize cursor.

    Cursors are set on these tiny handles only; setting a resize cursor on the
    window/root widget would be inherited by every child and replace the normal
    arrow/hand cursors across the UI.
    """

    def __init__(self, parent: QWidget, edges: tuple[bool, bool, bool, bool],
                 cursor: Qt.CursorShape):
        super().__init__(parent)
        self._edges = edges
        self._resize_origin = QPoint()
        self._resize_geometry = QRect()
        self._resizing = False
        self.setAttribute(Qt.WA_TranslucentBackground, True)
        self.setAttribute(Qt.WA_NoSystemBackground, True)
        self.setStyleSheet("background: transparent;")
        self.setCursor(cursor)
        self.setFocusPolicy(Qt.NoFocus)

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.LeftButton and not self.window().isMaximized():
            self._resizing = True
            self._resize_origin = event.globalPosition().toPoint()
            self._resize_geometry = self.window().geometry()
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt API
        if self._resizing and event.buttons() & Qt.LeftButton:
            delta = event.globalPosition().toPoint() - self._resize_origin
            geo = QRect(self._resize_geometry)
            win = self.window()
            min_w, min_h = win.minimumWidth(), win.minimumHeight()
            left, right, top, bottom = self._edges
            if left:
                geo.setLeft(min(geo.right() - min_w + 1, geo.left() + delta.x()))
            if right:
                geo.setRight(max(geo.left() + min_w - 1, geo.right() + delta.x()))
            if top:
                geo.setTop(min(geo.bottom() - min_h + 1, geo.top() + delta.y()))
            if bottom:
                geo.setBottom(max(geo.top() + min_h - 1, geo.bottom() + delta.y()))
            win.setGeometry(geo)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.LeftButton and self._resizing:
            self._resizing = False
            event.accept()
            return
        super().mouseReleaseEvent(event)


class _WindowRoot(QWidget):
    """Central widget with edge grips for a frameless, resizable window."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("windowRoot")
        self._handles: list[_ResizeHandle] = []
        specs = [
            ((True, False, False, False), Qt.SizeHorCursor),
            ((False, True, False, False), Qt.SizeHorCursor),
            ((False, False, True, False), Qt.SizeVerCursor),
            ((False, False, False, True), Qt.SizeVerCursor),
            ((True, False, True, False), Qt.SizeFDiagCursor),
            ((False, True, False, True), Qt.SizeFDiagCursor),
            ((False, True, True, False), Qt.SizeBDiagCursor),
            ((True, False, False, True), Qt.SizeBDiagCursor),
        ]
        for edges, cursor in specs:
            self._handles.append(_ResizeHandle(self, edges, cursor))

    def resizeEvent(self, event) -> None:  # noqa: N802 - Qt API
        super().resizeEvent(event)
        self._layout_handles()

    def showEvent(self, event) -> None:  # noqa: N802 - Qt API
        super().showEvent(event)
        self._layout_handles()

    def _layout_handles(self) -> None:
        m = WINDOW_EDGE_MARGIN
        w, h = self.width(), self.height()
        if w <= 2 * m or h <= 2 * m:
            return
        geos = [
            (0, m, m, h - 2 * m),              # left
            (w - m, m, m, h - 2 * m),          # right
            (m, 0, w - 2 * m, m),              # top
            (m, h - m, w - 2 * m, m),          # bottom
            (0, 0, m, m),                      # top-left
            (w - m, h - m, m, m),              # bottom-right
            (w - m, 0, m, m),                  # top-right
            (0, h - m, m, m),                  # bottom-left
        ]
        for handle, (x, y, hw, hh) in zip(self._handles, geos, strict=True):
            handle.setGeometry(x, y, hw, hh)
            handle.raise_()


class _WindowTitleBar(QFrame):
    """Custom drag title bar with minimize/maximize/close controls for the frameless window."""

    def __init__(self, window: QMainWindow):
        super().__init__(window)
        self._window = window
        self._drag_offset: QPoint | None = None
        self.setObjectName("windowTitleBar")
        self.setFixedHeight(34)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 0, 8, 0)
        layout.setSpacing(6)
        self.title_label = QLabel(f"TurboFlash {__version__}")
        self.title_label.setObjectName("windowTitleLabel")
        self.title_label.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        layout.addWidget(self.title_label)
        layout.addStretch(1)
        self.min_button = self._make_button("−", "Minimize", self._window.showMinimized)
        self.max_button = self._make_button("□", "Maximize", self.toggle_maximize)
        self.close_button = self._make_button(
            "×", "Close", self._window.close, object_name="windowCloseButton")
        layout.addWidget(self.min_button)
        layout.addWidget(self.max_button)
        layout.addWidget(self.close_button)
        self.sync_state()

    def _make_button(self, text: str, tooltip: str, slot, *,
                     object_name: str = "windowControlButton") -> QPushButton:
        btn = QPushButton(text)
        btn.setObjectName(object_name)
        btn.setToolTip(tooltip)
        btn.setAccessibleName(tooltip)
        btn.setFixedSize(38, 24)
        btn.setFocusPolicy(Qt.NoFocus)
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(lambda _checked=False: slot())
        return btn

    def sync_state(self) -> None:
        maximized = self._window.isMaximized()
        self.max_button.setText("❐" if maximized else "□")
        tip = "Restore" if maximized else "Maximize"
        self.max_button.setToolTip(tip)
        self.max_button.setAccessibleName(tip)

    def toggle_maximize(self) -> None:
        if self._window.isMaximized():
            self._window.showNormal()
        else:
            self._window.showMaximized()
        self.sync_state()

    def mousePressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.LeftButton:
            self._drag_offset = (
                event.globalPosition().toPoint() - self._window.frameGeometry().topLeft())
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event) -> None:  # noqa: N802 - Qt API
        if self._drag_offset is not None and event.buttons() & Qt.LeftButton:
            if self._window.isMaximized():
                ratio = event.position().x() / max(1, self.width())
                self._window.showNormal()
                restored = max(self._window.width(), 1)
                self._drag_offset = QPoint(int(restored * ratio), self.height() // 2)
            self._window.move(event.globalPosition().toPoint() - self._drag_offset)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        self._drag_offset = None
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.button() == Qt.LeftButton:
            self.toggle_maximize()
            event.accept()
            return
        super().mouseDoubleClickEvent(event)


class MainWindow(QMainWindow):
    def __init__(self, settings: Settings | None = None, audit: AuditLogger | None = None):
        super().__init__()
        self.settings = settings or load_settings()
        self.audit = audit or AuditLogger()
        self._theme_key = normalize_theme(self.settings.adv("theme", DEFAULT_THEME))
        apply_theme(QApplication.instance(), self._theme_key)
        self.setWindowFlag(Qt.FramelessWindowHint, True)
        self.setWindowTitle(f"TurboFlash {__version__}")
        self.resize(1320, 860)
        self.setMinimumSize(1080, 720)
        self.plugins = build_plugins(self.settings)
        self._refreshed: set[str] = set()
        self._row_by_key: dict[str, int] = {}
        self._key_by_row: dict[int, str] = {}
        self._stack_index_by_key: dict[str, int] = {}
        self._icon_by_key: dict[str, str] = {}
        self._nav_icons: dict[int, object] = {}
        self._nav_section_rows: list[int] = []
        self._nav_divider_rows: list[int] = []
        self.nav_section_titles: list[str] = []

        central = _WindowRoot()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(
            WINDOW_EDGE_MARGIN, WINDOW_EDGE_MARGIN, WINDOW_EDGE_MARGIN, WINDOW_EDGE_MARGIN)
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
        self.logo_label = QLabel()
        self.logo_label.setFixedSize(32, 32)
        self.logo_label.setAlignment(Qt.AlignCenter)
        self.logo_label.setObjectName("brandLogo")
        self.logo_label.setToolTip("TurboFlash")
        self.logo_label.setAccessibleName("TurboFlash")
        self.logo_label.setPixmap(brand_logo_pixmap(32))
        brand_row.addWidget(self.logo_label)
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
        self.nav.setIconSize(QSize(NAV_ICON_WIDTH, NAV_ICON_HEIGHT))
        self.nav.setSpacing(1)
        sl.addWidget(self.nav, 1)

        admin = is_admin()
        self.admin_pill = QLabel("  ●  Administrator" if admin else "  ●  Standard user")
        self.admin_pill.setAlignment(Qt.AlignCenter)
        self.admin_pill.setToolTip("Some operations (driver switching, EDL, USB writes) require Administrator rights.")
        sl.addSpacing(8)
        sl.addWidget(self.admin_pill)
        footer = QLabel("Owner-authorized servicing only")
        footer.setObjectName("brandSub")
        footer.setAlignment(Qt.AlignCenter)
        footer.setContentsMargins(0, 8, 0, 0)
        sl.addWidget(footer)
        outer.addWidget(sidebar)

        main_area = QWidget()
        main_layout = QVBoxLayout(main_area)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        self.title_bar = _WindowTitleBar(self)
        main_layout.addWidget(self.title_bar)

        topbar = QFrame()
        topbar.setObjectName("topBar")
        top_layout = QHBoxLayout(topbar)
        top_layout.setContentsMargins(18, 6, 18, 6)
        top_layout.setSpacing(8)
        search_label = QLabel("Search")
        search_label.setObjectName("opHint")
        top_layout.addWidget(search_label)
        self.global_search = QLineEdit()
        self.global_search.setObjectName("globalSearchEdit")
        self.global_search.setAccessibleName("Search devices, chipsets, models, or flash types")
        self.global_search.setPlaceholderText(
            "Search devices, chipsets, models, or flash types (e.g., EDL, MT6765, iPhone7,2)...")
        self.global_search.setClearButtonEnabled(True)
        self.search_completer = QCompleter(self)
        self.search_completer.setCaseSensitivity(Qt.CaseInsensitive)
        self.search_completer.setFilterMode(Qt.MatchContains)
        self.search_completer.setCompletionMode(QCompleter.PopupCompletion)
        self.search_completer.setMaxVisibleItems(12)
        self._search_completer_model = QStringListModel([], self)
        self.search_completer.setModel(self._search_completer_model)
        self.global_search.setCompleter(self.search_completer)
        top_layout.addWidget(self.global_search, 1)
        self.search_field_combo = QComboBox()
        self.search_field_combo.setObjectName("searchFilterField")
        self.search_field_combo.setAccessibleName("Search filter field")
        self.search_field_combo.setToolTip(
            "Restrict the global search to device type, flash type, processor or phone variant.")
        for field in FILTER_FIELDS:
            self.search_field_combo.addItem(field)
        top_layout.addWidget(self.search_field_combo)
        self.search_summary_label = QLabel("")
        self.search_summary_label.setObjectName("opHint")
        self.search_summary_label.setVisible(False)
        top_layout.addWidget(self.search_summary_label)
        self.log_toggle_btn = IconButton("Hide log", "log", color_role="text_soft", icon_size=14)
        self.log_toggle_btn.setObjectName("ghostButton")
        self.log_toggle_btn.setCheckable(True)
        self.log_toggle_btn.setChecked(True)
        self.log_toggle_btn.setToolTip("Show or hide the dockable audit log panel (Ctrl+L)")
        self.log_toggle_btn.clicked.connect(self._toggle_log_dock)
        top_layout.addWidget(self.log_toggle_btn)
        main_layout.addWidget(topbar)
        self.stack = QStackedWidget()
        main_layout.addWidget(self.stack, 1)
        outer.addWidget(main_area, 1)

        self.pages: dict[str, PluginPage] = {}
        for pid, plugin in self.plugins.items():
            page = PluginPage(plugin, self.settings, self.audit)
            self.pages[pid] = page
            page.operation_finished.connect(self._on_operation_finished)
            page.variant_chosen.connect(
                lambda model, _pid=pid: self._on_variant_chosen(_pid, model))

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

        self._add_nav_section("Overview")
        self._add_page("dashboard", "Dashboard", "dashboard", self.dashboard)
        self._add_nav_divider()
        self._add_nav_section("Core Platforms")
        for pid in CORE_PLUGIN_IDS:
            page = self.pages[pid]
            self._add_page(pid, page.plugin.name, PLUGIN_ICONS.get(pid, "device"), page)
        self._add_nav_divider()
        self._add_nav_section("Additional Chipsets & Brands")
        for pid in EXTRA_PLUGIN_IDS:
            page = self.pages[pid]
            self._add_page(pid, page.plugin.name, PLUGIN_ICONS.get(pid, "device"), page)
        self._add_nav_divider()
        self._add_nav_section("System")
        self._add_page("audit", "Audit Log", "log", self.audit_page)
        self._add_page("help", "Help & Safety", "help", self.help_page)
        self._add_page("settings", "Settings", "settings", self.settings_page)

        self.log_panel = AuditLogPanel(
            self.audit, open_audit_cb=lambda: self.open_page("audit"))
        self.log_panel.setMinimumWidth(260)
        self.log_dock = QDockWidget("Audit Log", self)
        self.log_dock.setObjectName("auditLogDock")
        self.log_dock.setAllowedAreas(
            Qt.LeftDockWidgetArea | Qt.RightDockWidgetArea
            | Qt.TopDockWidgetArea | Qt.BottomDockWidgetArea)
        self.log_dock.setFeatures(
            QDockWidget.DockWidgetMovable | QDockWidget.DockWidgetFloatable
            | QDockWidget.DockWidgetClosable)
        self.log_dock.setWidget(self.log_panel)
        self.addDockWidget(Qt.RightDockWidgetArea, self.log_dock)
        self.log_dock.visibilityChanged.connect(self._sync_log_dock_button)
        self._sync_log_dock_button()
        self._audit_timer = QTimer(self)
        self._audit_timer.setInterval(1000)
        self._audit_timer.timeout.connect(self._refresh_audit_panels)
        self._audit_timer.start()

        self.nav.currentRowChanged.connect(self._on_nav_changed)
        self.nav.setCurrentRow(self._row_by_key["dashboard"])
        self.global_search.textChanged.connect(self._apply_global_search)
        self.global_search.returnPressed.connect(self._open_first_search_result)
        self.search_field_combo.currentIndexChanged.connect(self._on_search_field_changed)
        self._update_search_completer()

        self._admin = admin
        theme_changed.connect(self._apply_theme_chrome)
        self._apply_theme_chrome()

        # Keyboard shortcuts: F5 refresh current page, F1 help, Ctrl+, settings.
        self._shortcuts = [
            QShortcut(QKeySequence("F5"), self, activated=self._refresh_current),
            QShortcut(QKeySequence("F1"), self, activated=lambda: self.open_page("help")),
            QShortcut(QKeySequence("Ctrl+,"), self, activated=lambda: self.open_page("settings")),
            QShortcut(QKeySequence("Ctrl+L"), self, activated=self._toggle_log_dock),
        ]

    def _sync_log_dock_button(self, *_args) -> None:
        visible = not self.log_dock.isHidden()
        self.log_toggle_btn.setChecked(visible)
        self.log_toggle_btn.setText("Hide log" if visible else "Log panel")

    def _toggle_log_dock(self, checked=None) -> None:
        show = self.log_dock.isHidden() if checked is None else bool(checked)
        self.log_dock.setVisible(show)
        if show:
            self.log_dock.raise_()
        self._sync_log_dock_button()

    def _refresh_audit_panels(self) -> None:
        if not self.log_dock.isHidden():
            self.log_panel.refresh()

    def changeEvent(self, event) -> None:  # noqa: N802 - Qt API
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange and hasattr(self, "title_bar"):
            self.title_bar.sync_state()

    def _apply_theme_chrome(self, _key: str = "") -> None:
        theme = current_theme()
        logo = brand_logo_pixmap(32)
        if logo.isNull():
            logo = make_pixmap("wrench", theme.accent, 19)
        self.logo_label.setPixmap(logo)
        if self._admin:
            self.admin_pill.setStyleSheet(
                f"color: {theme.good_ink}; background-color: {theme.good_bg}; border: 1px solid {theme.good_border}; "
                "border-radius: 6px; padding: 5px 4px; font-size: 8.6pt; font-weight: 600;")
        else:
            self.admin_pill.setStyleSheet(
                f"color: {theme.warn_ink}; background-color: {theme.warn_bg}; border: 1px solid {theme.warn_toast_border}; "
                "border-radius: 6px; padding: 5px 4px; font-size: 8.6pt; font-weight: 600;")
        self._refresh_nav_icons(self.nav.currentRow())

    def _refresh_nav_icons(self, active_row: int) -> None:
        theme = current_theme()
        for r, key in self._key_by_row.items():
            item = self.nav.item(r)
            icon_name = self._icon_by_key.get(key, "info")
            color = theme.accent if r == active_row else theme.icon_inactive
            item.setIcon(make_icon(
                icon_name, color, 18, width=NAV_ICON_WIDTH, height=NAV_ICON_HEIGHT))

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

    def _add_nav_section(self, title: str) -> None:
        row = self.nav.count()
        # Keep the item text empty: the custom header label renders the title.
        # Populating both the item text and item widget caused double-painted/underlined headings.
        item = QListWidgetItem("")
        item.setFlags(Qt.NoItemFlags)
        # The navList item stylesheet consumes 14 px of vertical padding/margin
        # (6 px top/bottom + 1 px margin top/bottom), so the size hint must leave
        # room for the label itself or the section heading is clipped.
        item.setSizeHint(QSize(192, 31))
        item.setData(Qt.UserRole, None)
        self.nav.addItem(item)
        wrap = QWidget()
        wrap.setObjectName("navSectionWrap")
        wrap.setStyleSheet("background: transparent; border: none;")
        wrap.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        layout = QVBoxLayout(wrap)
        layout.setContentsMargins(0, 0, 0, 0)
        label = QLabel(title.upper())
        label.setObjectName("navSectionLabel")
        label.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        layout.addWidget(label)
        self.nav.setItemWidget(item, wrap)
        self._nav_section_rows.append(row)
        self.nav_section_titles.append(title)

    def _add_nav_divider(self) -> None:
        row = self.nav.count()
        item = QListWidgetItem("")
        item.setFlags(Qt.NoItemFlags)
        # Leave at least 1 px of content height after the item padding (14 px).
        item.setSizeHint(QSize(192, 15))
        self.nav.addItem(item)
        wrap = QWidget()
        wrap.setObjectName("navDividerWrap")
        wrap.setStyleSheet("background: transparent; border: none;")
        wrap.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        layout = QVBoxLayout(wrap)
        layout.setContentsMargins(14, 0, 14, 0)
        line = QFrame()
        line.setObjectName("navDivider")
        line.setAttribute(Qt.WA_StyledBackground, True)
        line.setFixedHeight(1)
        line.setFrameShape(QFrame.NoFrame)
        layout.addWidget(line)
        self.nav.setItemWidget(item, wrap)
        self._nav_divider_rows.append(row)

    def _add_page(self, key: str, label: str, icon_name: str, widget: QWidget) -> None:
        row = self.nav.count()
        item = QListWidgetItem("  " + label)
        item.setSizeHint(QSize(192, 34))
        item.setData(Qt.UserRole, key)
        icon = make_icon(
            icon_name, current_theme().icon_inactive, 18,
            width=NAV_ICON_WIDTH, height=NAV_ICON_HEIGHT)
        item.setIcon(icon)
        self.nav.addItem(item)
        self._nav_icons[row] = icon
        stack_index = self.stack.addWidget(widget)
        self._stack_index_by_key[key] = stack_index
        self._row_by_key[key] = row
        self._key_by_row[row] = key
        self._icon_by_key[key] = icon_name

    def open_page(self, key: str) -> None:
        row = self._row_by_key.get(key)
        if row is not None:
            self.nav.setCurrentRow(row)

    def _on_search_field_changed(self, *_args) -> None:
        self._update_search_completer()
        self._apply_global_search()

    def _update_search_completer(self, *_args) -> None:
        field = self.search_field_combo.currentText()
        self._search_completer_model.setStringList(search_suggestions(field))

    def _apply_global_search(self, *_args) -> None:
        query = self.global_search.text().strip()
        field = self.search_field_combo.currentText()
        total_ops = 0
        for page in self.pages.values():
            total_ops += page.set_search_filter(query, field)
        matched_platforms = self.dashboard.set_search_filter(query, field)
        if query:
            if total_ops:
                op_word = "operation" if total_ops == 1 else "operations"
                platform_word = "platform" if matched_platforms == 1 else "platforms"
                self.search_summary_label.setText(
                    f"{total_ops} {op_word} · {matched_platforms} {platform_word}")
            else:
                self.search_summary_label.setText("No matches")
            self.search_summary_label.setVisible(True)
        else:
            self.search_summary_label.setText("")
            self.search_summary_label.setVisible(False)

    def _open_first_search_result(self) -> None:
        query = self.global_search.text().strip()
        if not query:
            return
        field = self.search_field_combo.currentText()
        for pid, page in self.pages.items():
            if plugin_matches(pid, page.plugin.name, page.plugin.description,
                              page.plugin.operations(), query, field):
                self.open_page(pid)
                return

    def _on_variant_chosen(self, pid: str, model: str) -> None:
        model = (model or "").strip()
        if not model:
            return
        variant_idx = self.search_field_combo.findText("Phone variant")
        if variant_idx >= 0:
            self.search_field_combo.setCurrentIndex(variant_idx)
        self.global_search.setText(model)
        self.open_page(pid)

    def _on_nav_changed(self, row: int) -> None:
        key = self._key_by_row.get(row)
        if key is None:
            return
        stack_index = self._stack_index_by_key.get(key)
        if stack_index is None:
            return
        # Highlight the active icon with the accent color and mute the others.
        self._refresh_nav_icons(row)
        self.stack.setCurrentIndex(stack_index)
        widget = self.stack.currentWidget()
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
        self._refresh_audit_panels()

    def _on_settings_saved(self) -> None:
        key = normalize_theme(self.settings.adv("theme", DEFAULT_THEME))
        if QApplication.instance() is not None:
            apply_theme(QApplication.instance(), key)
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
