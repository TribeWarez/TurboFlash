"""Reusable UI widgets: stat cards, toast banners, badges, callouts."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from turboflash.ui.icons import make_icon, make_pixmap


class ToastBanner(QFrame):
    """Inline success/error/info/warning banner with dismiss button."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("toast")
        self.setProperty("state", "info")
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

    def show_message(self, text: str, state: str = "info") -> None:
        colors = {
            "success": ("#3fb950", "check"),
            "error": ("#ff7b72", "alert"),
            "warning": ("#ffb86b", "alert"),
            "info": ("#58a6ff", "info"),
        }
        color, icon_name = colors.get(state, colors["info"])
        self.setProperty("state", state if state in colors else "info")
        self.icon_label.setPixmap(make_pixmap(icon_name, color, 18))
        self.text_label.setText(text)
        self.style().unpolish(self)
        self.style().polish(self)
        self.setVisible(True)


class StatCard(QFrame):
    """Compact metric card used on the dashboard."""

    def __init__(self, title: str, icon_name: str, accent: str = "#58a6ff", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("statCard")
        self._accent = accent
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(12)
        icon_wrap = QLabel()
        icon_wrap.setFixedSize(38, 38)
        icon_wrap.setAlignment(Qt.AlignCenter)
        icon_wrap.setPixmap(make_pixmap(icon_name, accent, 22))
        icon_wrap.setStyleSheet(
            f"background-color: rgba(88,166,255,0.08); border: 1px solid {accent}44; border-radius: 9px;")
        layout.addWidget(icon_wrap)
        text_col = QVBoxLayout()
        text_col.setSpacing(1)
        self.title_label = QLabel(title.upper())
        self.title_label.setObjectName("statTitle")
        self.value_label = QLabel("—")
        self.value_label.setObjectName("statValue")
        self.sub_label = QLabel("")
        self.sub_label.setObjectName("statSub")
        self.sub_label.setWordWrap(True)
        text_col.addWidget(self.title_label)
        text_col.addWidget(self.value_label)
        text_col.addWidget(self.sub_label)
        layout.addLayout(text_col, 1)

    def set_value(self, value: str, subtitle: str = "", state: str = "") -> None:
        self.value_label.setText(value)
        self.sub_label.setText(subtitle)
        colors = {"ok": "#3fb950", "warn": "#ffb86b", "error": "#ff7b72", "": "#e6edf3"}
        self.value_label.setStyleSheet(f"color: {colors.get(state, colors[''])};")


class Badge(QLabel):
    def __init__(self, text: str, kind: str = "info", parent: QWidget | None = None):
        super().__init__(text, parent)
        self.setObjectName({"danger": "badgeDanger", "warn": "badgeWarn", "info": "badgeInfo", "ok": "badgeOk"}.get(kind, "badgeInfo"))
        self.setAlignment(Qt.AlignCenter)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)


class IconButton(QPushButton):
    """Secondary button with a leading icon."""

    def __init__(self, text: str, icon_name: str, parent: QWidget | None = None,
                 color: str = "#c9d6e5", icon_size: int = 16):
        super().__init__(text, parent)
        self.setIcon(make_icon(icon_name, color, icon_size))
        self.setCursor(Qt.PointingHandCursor)


class Callout(QFrame):
    """Colored information/warning/success box."""

    def __init__(self, text: str, state: str = "info", parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("calloutBox")
        self.setProperty("state", state)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(10)
        icon_name = {"success": "check", "warning": "alert", "error": "alert"}.get(state, "shield")
        color = {"success": "#3fb950", "warning": "#ffb86b", "error": "#ff7b72"}.get(state, "#58a6ff")
        icon = QLabel()
        icon.setPixmap(make_pixmap(icon_name, color, 18))
        icon.setFixedSize(20, 20)
        icon.setAlignment(Qt.AlignTop)
        self.label = QLabel(text)
        self.label.setWordWrap(True)
        self.label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(icon, 0, Qt.AlignTop)
        layout.addWidget(self.label, 1)


def hline() -> QFrame:
    line = QFrame()
    line.setFrameShape(QFrame.HLine)
    line.setObjectName("separator")
    return line
