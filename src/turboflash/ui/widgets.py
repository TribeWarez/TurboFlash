"""Reusable UI widgets: stat cards, toast banners, badges, callouts."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont, QSyntaxHighlighter, QTextCharFormat
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from turboflash.core.audit import parse_audit_level
from turboflash.ui.icons import brand_icon_width, is_brand_icon, make_box_pixmap, make_icon, make_pixmap
from turboflash.ui.themes import current_theme, theme_changed


def audit_level_palette(theme=None) -> dict[str, dict[str, object]]:
    """Return level -> foreground/bold/background presentation for audit log lines."""
    t = theme or current_theme()
    return {
        "INFO": {"color": t.info, "bold": False, "background": ""},
        "WARNING": {"color": t.warn, "bold": False, "background": ""},
        "ERROR": {"color": t.bad, "bold": True, "background": ""},
        "CRITICAL": {"color": t.red, "bold": True, "background": t.bad_bg},
    }


class AuditLogHighlighter(QSyntaxHighlighter):
    """Syntax highlighter that colors audit log lines by their [LEVEL] tag."""

    def __init__(self, document):
        super().__init__(document)
        theme_changed.connect(self._on_theme_changed)

    def _on_theme_changed(self, *_args) -> None:
        self.rehighlight()

    def highlightBlock(self, text: str) -> None:  # noqa: N802 - Qt API
        level = parse_audit_level(text)
        if not level:
            return
        style = audit_level_palette().get(level)
        if not style:
            return
        fmt = QTextCharFormat()
        fmt.setForeground(QColor(str(style["color"])))
        if style.get("bold"):
            fmt.setFontWeight(QFont.Weight.Bold)
        background = str(style.get("background") or "")
        if background:
            fmt.setBackground(QColor(background))
        self.setFormat(0, len(text), fmt)


_LEGACY_ICON_ROLES = {
    "#ffffff": "primary_ink",
    "#c9d6e5": "text_soft",
    "#9fb0c6": "nav_text",
}
_LEGACY_ACCENT_ROLES = {
    "#58a6ff": "accent",
    "#3fb950": "green",
    "#d2a8ff": "purple",
    "#ffb86b": "warn",
}


def _status_color(theme, state: str) -> str:
    if state == "success":
        return theme.good
    if state == "error":
        return theme.bad
    if state == "warning":
        return theme.warn
    return theme.info


class ToastBanner(QFrame):
    """Inline success/error/info/warning banner with dismiss button."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("toast")
        self._state = "info"
        self.setProperty("state", self._state)
        self.setVisible(False)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 9, 8, 9)
        layout.setSpacing(10)
        self.icon_label = QLabel()
        self.icon_label.setFixedSize(22, 22)
        self.text_label = QLabel("")
        self.text_label.setWordWrap(True)
        self.text_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.close_btn = QPushButton("×")
        self.close_btn.setObjectName("toastClose")
        self.close_btn.setFixedSize(24, 24)
        self.close_btn.setCursor(Qt.PointingHandCursor)
        self.close_btn.clicked.connect(self.hide)
        layout.addWidget(self.icon_label, 0, Qt.AlignTop)
        layout.addWidget(self.text_label, 1)
        layout.addWidget(self.close_btn, 0, Qt.AlignTop)
        theme_changed.connect(self.apply_theme)

    def show_message(self, text: str, state: str = "info") -> None:
        self._state = state if state in ("success", "error", "warning", "info") else "info"
        self.setProperty("state", self._state)
        self.text_label.setText(text)
        self.apply_theme()
        self.setVisible(True)

    def apply_theme(self, _key: str = "") -> None:
        theme = current_theme()
        icon_name = "check" if self._state == "success" else (
            "alert" if self._state in ("error", "warning") else "info")
        color = _status_color(theme, self._state)
        self.icon_label.setPixmap(make_pixmap(icon_name, color, 18))
        self.style().unpolish(self)
        self.style().polish(self)


class StatCard(QFrame):
    """Compact metric card used on the dashboard."""

    clicked = Signal()

    def __init__(self, title: str, icon_name: str, accent: str = "accent", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("statCard")
        self._icon_name = icon_name
        if accent in _LEGACY_ACCENT_ROLES:
            accent = _LEGACY_ACCENT_ROLES[accent]
        self._accent_role = accent if hasattr(current_theme(), accent) else None
        self._accent_static = accent
        self._value_state = ""
        self._clickable = False
        self._show_dot = False
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 9, 12, 9)
        layout.setSpacing(10)
        self.icon_wrap = QLabel()
        self.icon_wrap.setFixedSize(34, 34)
        self.icon_wrap.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.icon_wrap)
        text_col = QVBoxLayout()
        text_col.setSpacing(1)
        self.title_label = QLabel(title.upper())
        self.title_label.setObjectName("statTitle")
        self.value_label = QLabel("-")
        self.value_label.setObjectName("statValue")
        self.dot_label = QLabel("●")
        self.dot_label.setObjectName("statDot")
        self.dot_label.setVisible(False)
        self.sub_label = QLabel("")
        self.sub_label.setObjectName("statSub")
        self.sub_label.setWordWrap(True)
        value_row = QHBoxLayout()
        value_row.setContentsMargins(0, 0, 0, 0)
        value_row.setSpacing(6)
        value_row.addWidget(self.value_label)
        value_row.addWidget(self.dot_label, 0, Qt.AlignVCenter)
        value_row.addStretch(1)
        text_col.addWidget(self.title_label)
        text_col.addLayout(value_row)
        text_col.addWidget(self.sub_label)
        layout.addLayout(text_col, 1)
        theme_changed.connect(self.apply_theme)
        self.apply_theme()

    @property
    def accent_color(self) -> str:
        theme = current_theme()
        if self._accent_role and hasattr(theme, self._accent_role):
            return getattr(theme, self._accent_role)
        return self._accent_static

    def set_status_dot(self, show: bool = True) -> None:
        self._show_dot = bool(show)
        self.dot_label.setVisible(self._show_dot)
        self._apply_value_style()

    def set_clickable(self, clickable: bool = True, tooltip: str = "") -> None:
        self._clickable = bool(clickable)
        self.setProperty("clickable", "true" if self._clickable else "false")
        if self._clickable:
            self.setCursor(Qt.PointingHandCursor)
            self.setFocusPolicy(Qt.StrongFocus)
            if tooltip:
                self.setToolTip(tooltip)
        else:
            self.unsetCursor()
            self.setFocusPolicy(Qt.NoFocus)
        self.style().unpolish(self)
        self.style().polish(self)

    def mouseReleaseEvent(self, event) -> None:  # noqa: N802 - Qt API
        if (self._clickable and event.button() == Qt.LeftButton
                and self.rect().contains(event.position().toPoint())):
            self.clicked.emit()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if self._clickable and event.key() in (Qt.Key_Return, Qt.Key_Enter, Qt.Key_Space):
            self.clicked.emit()
            event.accept()
            return
        super().keyPressEvent(event)

    def apply_theme(self, _key: str = "") -> None:
        theme = current_theme()
        accent = self.accent_color
        self.icon_wrap.setPixmap(make_pixmap(self._icon_name, accent, 20))
        self.icon_wrap.setStyleSheet(
            f"background-color: {theme.subtle_accent_bg}; border: 1px solid {accent}44; border-radius: 8px;")
        self._apply_value_style()

    def set_value(self, value: str, subtitle: str = "", state: str = "") -> None:
        self.value_label.setText(value)
        self.sub_label.setText(subtitle)
        self._value_state = state
        self._apply_value_style()

    def _apply_value_style(self) -> None:
        theme = current_theme()
        colors = {
            "ok": theme.good,
            "warn": theme.warn,
            "error": theme.bad,
            "": theme.text,
        }
        color = colors.get(self._value_state, colors[""])
        self.value_label.setStyleSheet(f"color: {color};")
        dot_color = colors.get(self._value_state, theme.text_muted)
        self.dot_label.setStyleSheet(f"color: {dot_color}; font-size: 8pt;")


class Badge(QLabel):
    def __init__(self, text: str, kind: str = "info", parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setObjectName({"danger": "badgeDanger", "warn": "badgeWarn", "info": "badgeInfo", "ok": "badgeOk"}.get(kind, "badgeInfo"))
        self.setAlignment(Qt.AlignCenter)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)


class IconButton(QPushButton):
    """Secondary button with a leading icon that follows the active theme."""

    def __init__(self, text: str, icon_name: str, parent: QWidget | None = None,
                 color: str | None = None, icon_size: int = 16, color_role: str | None = None):
        super().__init__(text, parent)
        self._icon_name = icon_name
        self._icon_size = icon_size
        if color_role is None:
            if color is None:
                color_role = "text_soft"
            else:
                color_role = _LEGACY_ICON_ROLES.get(color.lower())
        self._color_role = color_role if color_role and hasattr(current_theme(), color_role) else None
        self._static_color = color or current_theme().text_soft
        self.setCursor(Qt.PointingHandCursor)
        theme_changed.connect(self.apply_theme)
        self.apply_theme()

    def apply_theme(self, _key: str = "") -> None:
        color = getattr(current_theme(), self._color_role) if self._color_role else self._static_color
        self.setIcon(make_icon(self._icon_name, color, self._icon_size))


class Callout(QFrame):
    """Colored information/warning/success box."""

    def __init__(self, text: str, state: str = "info", parent: QWidget | None = None,
                 *, compact: bool = False):
        super().__init__(parent)
        self.setObjectName("calloutBox")
        self._state = state
        self._compact = bool(compact)
        self.setProperty("state", state)
        self.setProperty("compact", "true" if self._compact else "false")
        layout = QHBoxLayout(self)
        if self._compact:
            layout.setContentsMargins(12, 6, 12, 6)
            layout.setSpacing(8)
        else:
            layout.setContentsMargins(14, 12, 14, 12)
            layout.setSpacing(10)
        self._icon_name = {"success": "check", "warning": "alert", "error": "alert"}.get(state, "shield")
        self.icon = QLabel()
        self.icon.setFixedSize(16 if self._compact else 20, 16 if self._compact else 20)
        self.icon.setAlignment(Qt.AlignVCenter if self._compact else Qt.AlignTop)
        self.label = QLabel(text)
        self.label.setWordWrap(True)
        self.label.setObjectName("safetyBannerText" if self._compact else "calloutText")
        self.label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(self.icon, 0, Qt.AlignVCenter if self._compact else Qt.AlignTop)
        layout.addWidget(self.label, 1)
        theme_changed.connect(self.apply_theme)
        self.apply_theme()

    def apply_theme(self, _key: str = "") -> None:
        theme = current_theme()
        color = {
            "success": theme.good,
            "warning": theme.warn,
            "error": theme.bad,
        }.get(self._state, theme.info)
        self.icon.setPixmap(make_pixmap(self._icon_name, color, 15 if self._compact else 18))
        self.style().unpolish(self)
        self.style().polish(self)


class ThemeIcon(QLabel):
    """Icon tile whose glyph color follows the active theme (wide for brand logos)."""

    def __init__(self, icon_name: str, size: int = 40, icon_size: int = 21,
                 role: str = "accent", object_name: str = "iconBox", parent: QWidget | None = None,
                 width: int | None = None):
        super().__init__(parent)
        self._icon_name = icon_name
        self._icon_size = icon_size
        self._role = role
        if width is None and is_brand_icon(icon_name):
            width = brand_icon_width(icon_name, size)
        self._width = int(width or size)
        self._height = int(size)
        self.setFixedSize(self._width, self._height)
        self.setAlignment(Qt.AlignCenter)
        self.setObjectName(object_name)
        theme_changed.connect(self.apply_theme)
        self.apply_theme()

    def apply_theme(self, _key: str = "") -> None:
        theme = current_theme()
        color = getattr(theme, self._role, theme.accent)
        if is_brand_icon(self._icon_name):
            self.setPixmap(make_box_pixmap(
                self._icon_name, color, max(1, self._width - 10), max(1, self._height - 8)))
        else:
            self.setPixmap(make_pixmap(self._icon_name, color, self._icon_size))


def hline() -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.HLine)
    line.setObjectName("separator")
    return line
