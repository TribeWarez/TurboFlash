"""Pages and widgets for the TurboFlash main window."""
from __future__ import annotations

import html
import json
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSize, Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication, QTextCursor
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from turboflash.core.audit import AUDIT_LEVELS, AuditLogger, default_log_dir, parse_audit_level
from turboflash.core.models import (
    BackendKind,
    DeviceMode,
    DeviceSummary,
    OperationContext,
    OperationResult,
    OperationSpec,
    RiskLevel,
)
from turboflash.core.settings import (
    Settings,
    default_user_config_path,
    load_settings,
)
from turboflash.core.trust import verify_all_helpers
from turboflash.device.qcom_package import build_flash_plan, discover_packages
from turboflash.device.windows import get_apple_dfu_driver_status, is_admin
from turboflash.plugins.base import Plugin
from turboflash.plugins.registry import CORE_PLUGIN_IDS, EXTRA_PLUGIN_IDS
from turboflash.ui.dialogs import (
    InputDialog,
    ModelPickerDialog,
    PackageSelectDialog,
    UsbWriteDialog,
    confirm_operation,
    show_plan_preview,
)
from turboflash.ui.filtering import (
    RISK_SORT_OPTIONS,
    operation_matches,
    plugin_matches,
    profile_for,
    risk_sort_key,
    supported_variants_summary,
)
from turboflash.ui.icons import make_pixmap
from turboflash.ui.themes import (
    DARK,
    DEFAULT_THEME,
    apply_theme,
    current_theme,
    normalize_theme,
    theme_changed,
    theme_choices,
)
from turboflash.ui.widgets import (
    AuditLogHighlighter,
    Badge,
    Callout,
    IconButton,
    StatCard,
    ThemeIcon,
    ToastBanner,
    audit_level_palette,
)
from turboflash.ui.workers import OperationWorker

PLUGIN_ICONS = {
    "samsung": "samsung", "qualcomm": "qualcomm", "apple": "apple",
    "mediatek": "mediatek", "unisoc": "unisoc", "xiaomi": "xiaomi", "huawei": "huawei",
}
EXTRA_VENDOR_IDS = set(EXTRA_PLUGIN_IDS)
PLATFORM_CAPABILITY_STATUS: dict[str, tuple[str, str]] = {
    "samsung": ("Ready", "ok"),
    "qualcomm": ("Ready", "ok"),
    "apple": ("Ready", "ok"),
    "mediatek": ("Experimental", "warn"),
    "unisoc": ("Guides / Info Only", "info"),
    "xiaomi": ("Guides / Info Only", "info"),
    "huawei": ("Guides / Info Only", "info"),
}
PLATFORM_SUMMARIES: dict[str, str] = {
    "samsung": "Modem/AT detection, FRP unlock helper, and native ADB/Fastboot tools.",
    "qualcomm": "ADB/Fastboot tools plus native EDL/Sahara-Firehose flashing and FRP erase.",
    "apple": "Checkm8 ramdisk, activation tools, jailbreak/sideload, DFU handling and USB writer.",
    "mediatek": "ADB/Fastboot info plus experimental BROM/PreLoader DA backup and write.",
    "unisoc": "ADB/Fastboot info and download-mode transport guides only; FDL flashing not implemented.",
    "xiaomi": "ADB/Fastboot info and MIUI workflow guides; no authentication bypass.",
    "huawei": "ADB/Fastboot info, VCOM FRP helper, and EMUI/MagicOS workflow guides.",
}
PLATFORM_CAPABILITY_TAGS: dict[str, tuple[str, ...]] = {
    "samsung": ("ADB/Fastboot", "AT / COM", "FRP"),
    "qualcomm": ("ADB/Fastboot", "EDL / Firehose", "FRP"),
    "apple": ("Checkm8", "Jailbreak", "DFU / USB"),
    "mediatek": ("ADB/Fastboot", "BROM / DA", "FRP"),
    "unisoc": ("ADB/Fastboot", "FDL", "Guides"),
    "xiaomi": ("ADB/Fastboot", "Guides", "No Bypass"),
    "huawei": ("ADB/Fastboot", "VCOM FRP", "Guides"),
}
PLATFORM_MODEL_COUNTS: dict[str, int] = {
    "samsung": 38, "qualcomm": 20, "apple": 53, "mediatek": 8,
    "unisoc": 8, "xiaomi": 13, "huawei": 33,
}
_MODE_COLOR_ROLES = {
    DeviceMode.NONE: "text_dim",
    DeviceMode.UNKNOWN: "text_muted",
    DeviceMode.NORMAL: "good",
    DeviceMode.ADB: "good",
    DeviceMode.FASTBOOT: "accent",
    DeviceMode.RECOVERY: "purple",
    DeviceMode.SIDELOAD: "warn",
    DeviceMode.DOWNLOAD: "warn",
    DeviceMode.EDL: "orange",
    DeviceMode.DFU: "purple",
    DeviceMode.APPLE_RECOVERY: "purple",
}
# Backwards-compatible static map (dark palette); live UI uses mode_color().
MODE_COLORS = {mode: getattr(DARK, role) for mode, role in _MODE_COLOR_ROLES.items()}


def mode_color(mode: DeviceMode) -> str:
    theme = current_theme()
    return getattr(theme, _MODE_COLOR_ROLES.get(mode, "text_muted"), theme.text_muted)


def _risk_text(risk: RiskLevel) -> str:
    return {RiskLevel.SAFE: "SAFE", RiskLevel.CAUTION: "CAUTION", RiskLevel.DESTRUCTIVE: "DESTRUCTIVE"}.get(risk, risk.value)


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "value"):
        return obj.value
    if hasattr(obj, "__dict__"):
        return obj.__dict__
    return str(obj)


def _badge_kind(risk: RiskLevel) -> str:
    if risk == RiskLevel.DESTRUCTIVE:
        return "danger"
    if risk == RiskLevel.CAUTION:
        return "warn"
    return "ok"


def platform_capability_badge(plugin_id: str) -> Badge:
    """Shared capability status badge used by dashboard cards and platform page headers."""
    text, kind = PLATFORM_CAPABILITY_STATUS.get(plugin_id, ("Ready", "ok"))
    return Badge(text, kind)


def platform_capability_chips(plugin_id: str) -> QWidget:
    """Shared compact capability tag row used by dashboard cards and platform page headers."""
    wrap = QWidget()
    wrap.setObjectName("capabilityChipRow")
    wrap.setStyleSheet("background: transparent;")
    row = QHBoxLayout(wrap)
    row.setContentsMargins(0, 0, 0, 0)
    row.setSpacing(5)
    for tag in PLATFORM_CAPABILITY_TAGS.get(plugin_id, ())[:4]:
        chip = QLabel(tag)
        chip.setObjectName("capabilityChip")
        row.addWidget(chip)
    row.addStretch(1)
    return wrap


OPS_SECTION_ORDER: tuple[str, ...] = ("Info", "Recovery / EDL", "Flashing", "Destructive")


def operation_section(spec: OperationSpec) -> str:
    """Classify an operation into one of the four dashboard-style list sections."""
    text = f"{spec.id} {spec.title}".lower()
    if spec.risk == RiskLevel.SAFE:
        return "Info"
    if any(k in text for k in (
            "flash", "write", "backup", "sideload", "install", "deb_install",
            "send image", "send_image", "program", "restore", "package")):
        return "Flashing"
    if spec.risk == RiskLevel.DESTRUCTIVE or any(k in text for k in (
            "erase", "frp", "unlock", "wipe", "format", "bypass",
            "deactivate", "icloud_fix", "frp_reset")):
        return "Destructive"
    return "Recovery / EDL"


def _section_card(title: str, subtitle: str = "") -> tuple[QFrame, QVBoxLayout, QVBoxLayout]:
    card = QFrame()
    card.setObjectName("sectionCard")
    outer = QVBoxLayout(card)
    outer.setContentsMargins(16, 14, 16, 14)
    outer.setSpacing(4)
    if title:
        t = QLabel(title)
        t.setObjectName("sectionTitle")
        outer.addWidget(t)
    if subtitle:
        s = QLabel(subtitle)
        s.setWordWrap(True)
        s.setObjectName("sectionSubtitle")
        outer.addWidget(s)
    body = QVBoxLayout()
    body.setSpacing(8)
    outer.addLayout(body)
    return card, outer, body


# ===========================================================================
# Operation card / plugin page
# ===========================================================================

class OperationCard(QFrame):
    def __init__(self, spec: OperationSpec, on_run, parent=None):
        super().__init__(parent)
        self.spec = spec
        self.on_run = on_run
        self.setObjectName("operationCard")
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(f"{spec.title} — {_risk_text(spec.risk)} operation")
        self.setAccessibleDescription(spec.description)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(12)

        if spec.backend == BackendKind.GUIDE:
            icon_name, role = "book", "purple"
        elif spec.backend == BackendKind.EXTERNAL:
            icon_name, role = "external", "blue"
        elif spec.risk == RiskLevel.DESTRUCTIVE:
            icon_name, role = "alert", "bad"
        elif spec.risk == RiskLevel.CAUTION:
            icon_name, role = "alert", "warn"
        else:
            icon_name, role = "shield", "accent"
        self._icon_name = icon_name
        self._icon_role = role
        self.icon_wrap = QLabel()
        self.icon_wrap.setFixedSize(36, 36)
        self.icon_wrap.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.icon_wrap, 0, Qt.AlignTop)
        theme_changed.connect(self.apply_theme)
        self.apply_theme()

        content = QVBoxLayout()
        content.setSpacing(5)
        top = QHBoxLayout()
        top.setSpacing(6)
        title = QLabel(spec.title)
        title.setObjectName("opTitle")
        top.addWidget(title)
        top.addStretch(1)
        if spec.risk != RiskLevel.SAFE:
            top.addWidget(Badge(_risk_text(spec.risk), _badge_kind(spec.risk)))
        if spec.experimental:
            top.addWidget(Badge("EXPERIMENTAL", "warn"))
        if spec.backend != BackendKind.NATIVE:
            top.addWidget(Badge(spec.backend.value.upper(), "info"))
        content.addLayout(top)

        desc = QLabel(spec.description)
        desc.setWordWrap(True)
        desc.setObjectName("opDesc")
        content.addWidget(desc)

        bottom = QHBoxLayout()
        if spec.backend == BackendKind.GUIDE:
            hint = "Opens guidance — does not touch the device"
            btn_text = "View guide"
        elif spec.backend == BackendKind.EXTERNAL:
            hint = "Launches the installed external tool"
            btn_text = "Launch"
        elif spec.risk == RiskLevel.SAFE and not spec.requires_confirmation:
            hint = "Read-only / local"
            btn_text = "Run"
        else:
            hint = "Shows a preview / confirmation dialog before running"
            btn_text = "Run…"
        hint_label = QLabel(hint)
        hint_label.setObjectName("opHint")
        bottom.addWidget(hint_label, 1)
        self.run_btn = QPushButton(btn_text)
        self.run_btn.setObjectName("runButton")
        self.run_btn.setCursor(Qt.PointingHandCursor)
        self.run_btn.setToolTip(spec.description)
        self.run_btn.setAccessibleName(f"{btn_text}: {spec.title}")
        self.run_btn.setAccessibleDescription(spec.description)
        self.run_btn.clicked.connect(lambda: self.on_run(self.spec))
        bottom.addWidget(self.run_btn)
        content.addLayout(bottom)
        layout.addLayout(content, 1)

    def keyPressEvent(self, event) -> None:  # noqa: N802 - Qt API
        if event.key() in (Qt.Key_Return, Qt.Key_Enter):
            self.on_run(self.spec)
            event.accept()
            return
        super().keyPressEvent(event)

    def apply_theme(self, _key: str = "") -> None:
        theme = current_theme()
        color = getattr(theme, self._icon_role, theme.accent)
        self.icon_wrap.setPixmap(make_pixmap(self._icon_name, color, 20))
        self.icon_wrap.setStyleSheet(
            f"background-color: {color}18; border: 1px solid {color}3d; border-radius: 9px;")


class PluginPage(QWidget):
    operation_finished = Signal(str, bool, str)
    variant_chosen = Signal(str)

    def __init__(self, plugin: Plugin, settings: Settings, audit: AuditLogger, parent=None):
        super().__init__(parent)
        self.plugin = plugin
        self.settings = settings
        self.audit = audit
        self.worker: OperationWorker | None = None
        self.cards: list[OperationCard] = []
        self._ops_layout: QVBoxLayout | None = None
        self._search_query = ""
        self._search_field = "All fields"
        self._risk_sort_mode = "default"
        self._last_summaries: list[DeviceSummary] = []
        self._has_scanned = False
        self.ops_sections: list[tuple[str, int]] = []
        self._build_ui()
        theme_changed.connect(self.apply_theme)

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 14, 24, 14)
        root.setSpacing(8)

        header = QHBoxLayout()
        header.setSpacing(10)
        header.addWidget(ThemeIcon(
            PLUGIN_ICONS.get(self.plugin.id, "device"), 40, 22, "accent", "iconBox"))
        titles = QVBoxLayout()
        titles.setSpacing(2)
        title_row = QHBoxLayout()
        title_row.setSpacing(8)
        self.page_title_label = QLabel(self.plugin.name)
        self.page_title_label.setObjectName("pageTitle")
        title_row.addWidget(self.page_title_label)
        self.platform_badge = platform_capability_badge(self.plugin.id)
        title_row.addWidget(self.platform_badge, 0, Qt.AlignVCenter)
        title_row.addStretch(1)
        titles.addLayout(title_row)
        desc = QLabel(PLATFORM_SUMMARIES.get(self.plugin.id, self.plugin.description))
        desc.setWordWrap(True)
        desc.setObjectName("pageSubtitle")
        self.platform_description_label = desc
        titles.addWidget(desc)
        self.capability_chips = platform_capability_chips(self.plugin.id)
        titles.addWidget(self.capability_chips)
        header.addLayout(titles, 1)
        root.addLayout(header)

        self.banner = ToastBanner()
        root.addWidget(self.banner)

        # Compact sticky device/progress header (kept outside the scrolling operation list)
        self.sticky_header = QFrame()
        self.sticky_header.setObjectName("deviceStickyHeader")
        sticky = QVBoxLayout(self.sticky_header)
        sticky.setContentsMargins(12, 7, 12, 7)
        sticky.setSpacing(4)
        top = QHBoxLayout()
        top.setSpacing(8)
        dtitle = QLabel("Device status")
        dtitle.setObjectName("stickyHeaderTitle")
        top.addWidget(dtitle)
        self.last_scan_label = QLabel("")
        self.last_scan_label.setObjectName("opHint")
        top.addWidget(self.last_scan_label)
        top.addStretch(1)
        models = self._variant_models()
        self.supported_variants_label = QLabel(f"{len(models)} documented models & variants")
        self.supported_variants_label.setObjectName("opHint")
        self.supported_variants_label.setToolTip(
            "Open Models to search the full documented model/variant list.")
        self.supported_variants_label.setAccessibleName(
            f"{len(models)} documented models and variants")
        top.addWidget(self.supported_variants_label)
        self.variant_picker_btn = IconButton("Models", "search", color_role="text_soft", icon_size=13)
        self.variant_picker_btn.setObjectName("ghostButton")
        self.variant_picker_btn.setToolTip(
            f"Browse and search the full documented {self.plugin.name} model/variant list.")
        self.variant_picker_btn.setAccessibleName(
            f"Browse and search {self.plugin.name} models and variants")
        self.variant_picker_btn.clicked.connect(self._open_variant_picker)
        top.addWidget(self.variant_picker_btn)
        self.refresh_btn = IconButton("Scan devices", "refresh", color_role="primary_ink", icon_size=15)
        self.refresh_btn.setToolTip("Scan for connected devices (F5)")
        self.refresh_btn.setAccessibleName(f"Scan devices for {self.plugin.name}")
        self.refresh_btn.clicked.connect(self.refresh_devices)
        top.addWidget(self.refresh_btn)
        sticky.addLayout(top)
        self.device_label = QLabel("Not scanned yet. Click <b>Scan devices</b> to detect connected hardware.")
        self.device_label.setWordWrap(True)
        self.device_label.setTextFormat(Qt.RichText)
        self.device_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.device_label.setObjectName("deviceText")
        self.device_label.setAccessibleName(f"{self.plugin.name} connected device summary")
        sticky.addWidget(self.device_label)
        prog_row = QHBoxLayout()
        prog_row.setSpacing(8)
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(True)
        self.progress.setAccessibleName("Operation progress")
        self.status_label = QLabel("Idle")
        self.status_label.setObjectName("statusText")
        self.status_label.setAccessibleName("Operation status")
        self.cancel_btn = IconButton("Cancel", "x", color_role="text_soft", icon_size=14)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.setAccessibleName("Cancel operation")
        self.cancel_btn.clicked.connect(self._cancel)
        prog_row.addWidget(self.progress, 1)
        prog_row.addWidget(self.status_label)
        prog_row.addWidget(self.cancel_btn)
        sticky.addLayout(prog_row)
        root.addWidget(self.sticky_header)

        if self.plugin.id == "apple":
            flow_card, _flow_outer, flow_body = _section_card(
                "iOS jailbreak flow",
                "Guided owner-authorized workflow: verify activation → fetch verified tools → "
                "Dopamine rootless (iOS 15+) or Carbon/EverPwnage (32-bit legacy) → "
                "Cydia/Sileo + untether → OpenSSH → pinned tweak install.")
            flow_row = QHBoxLayout()
            flow_row.setSpacing(10)
            self.apple_flow_hint = QLabel(
                "Use the guided flow to inspect jailbreak/untether/SSH state and run each step with "
                "confirmation gates. Individual operations remain available below.")
            self.apple_flow_hint.setWordWrap(True)
            self.apple_flow_hint.setObjectName("opHint")
            flow_row.addWidget(self.apple_flow_hint, 1)
            self.apple_flow_btn = QPushButton("Open guided flow…")
            self.apple_flow_btn.setObjectName("runButton")
            self.apple_flow_btn.setCursor(Qt.PointingHandCursor)
            self.apple_flow_btn.setAccessibleName("Open guided Apple jailbreak flow")
            self.apple_flow_btn.setToolTip(
                "Guided Apple jailbreak/untether/OpenSSH/tweak workflow with live status checks.")
            self.apple_flow_btn.clicked.connect(self._open_apple_flow)
            flow_row.addWidget(self.apple_flow_btn)
            flow_body.addLayout(flow_row)
            root.addWidget(flow_card)

        ops_header = QHBoxLayout()
        otitle = QLabel("Operations")
        otitle.setObjectName("sectionTitle")
        ops_header.addWidget(otitle)
        self.ops_count_label = QLabel(f"{len(self.plugin.operations())} available")
        self.ops_count_label.setObjectName("opHint")
        ops_header.addWidget(self.ops_count_label)
        ops_header.addStretch(1)
        sort_label = QLabel("Sort by risk:")
        sort_label.setObjectName("opHint")
        ops_header.addWidget(sort_label)
        self.risk_sort_combo = QComboBox()
        self.risk_sort_combo.setObjectName("riskSortCombo")
        self.risk_sort_combo.setAccessibleName("Sort operations by risk")
        self.risk_sort_combo.setToolTip("Sort operations by risk level (Safe, Caution, Destructive).")
        for label, mode in RISK_SORT_OPTIONS:
            self.risk_sort_combo.addItem(label, mode)
        self.risk_sort_combo.currentIndexChanged.connect(self._on_risk_sort_changed)
        ops_header.addWidget(self.risk_sort_combo)
        root.addLayout(ops_header)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setObjectName("opsScroll")
        holder = QWidget()
        self._ops_holder = holder
        self._ops_layout = QVBoxLayout(holder)
        ops_layout = self._ops_layout
        ops_layout.setContentsMargins(0, 0, 4, 0)
        ops_layout.setSpacing(8)
        for index, spec in enumerate(self.plugin.operations()):
            card = OperationCard(spec, self._on_run, holder)
            card._original_index = index
            card._filter_match = True
            self.cards.append(card)
        self.ops_empty_label = QLabel("No operations match the current search.", holder)
        self.ops_empty_label.setObjectName("opHint")
        self.ops_empty_label.setAlignment(Qt.AlignCenter)
        self.ops_empty_label.setWordWrap(True)
        self.ops_empty_label.setVisible(False)
        self._refresh_operations_view()
        scroll.setWidget(holder)
        root.addWidget(scroll, 3)

        log_card = QFrame()
        log_card.setObjectName("card")
        ll = QVBoxLayout(log_card)
        ll.setContentsMargins(12, 9, 12, 10)
        ll.setSpacing(6)
        log_head = QHBoxLayout()
        lt = QLabel("Activity log")
        lt.setObjectName("sectionTitle")
        log_head.addWidget(lt)
        log_head.addStretch(1)
        for text, icon_name, slot in (("Copy", "copy", self._copy_log), ("Save", "save", self._save_log), ("Clear", "trash", self._clear_log)):
            b = IconButton(text, icon_name, color_role="ghost_text", icon_size=13)
            b.setObjectName("ghostButton")
            b.setIconSize(QSize(13, 13))
            b.setCursor(Qt.PointingHandCursor)
            b.setAccessibleName(f"{text} activity log")
            b.clicked.connect(slot)
            log_head.addWidget(b)
        ll.addLayout(log_head)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(4000)
        self.log_view.setPlaceholderText("Operation logs, progress details and results will appear here.")
        self.log_view.setObjectName("logView")
        self.log_view.setAccessibleName("Operation activity log")
        self.log_view.setMinimumHeight(115)
        ll.addWidget(self.log_view)
        root.addWidget(log_card, 2)

    def _variant_models(self) -> list[str]:
        return list(dict.fromkeys(str(v) for v in profile_for(self.plugin.id).variants if str(v).strip()))

    def _open_variant_picker(self) -> None:
        models = self._variant_models()
        dlg = ModelPickerDialog(
            self, f"{self.plugin.name} models & variants", models,
            intro=f"Search the full documented {self.plugin.name} model/variant list "
                  f"({len(models)} entries). Select a model to apply it to the global search.")
        if dlg.exec() == QDialog.Accepted:
            selected = dlg.selected_model()
            if selected:
                self.variant_chosen.emit(selected)

    # --------------------------------------------------- search / risk sort
    def _on_risk_sort_changed(self, _index: int) -> None:
        self._risk_sort_mode = str(self.risk_sort_combo.currentData() or "default")
        self._refresh_operations_view()

    def set_risk_sort(self, mode: str) -> None:
        """Select a risk-sort mode: ``default``, ``risk_asc`` or ``risk_desc``."""
        index = self.risk_sort_combo.findData(mode)
        if index < 0:
            return
        if index == self.risk_sort_combo.currentIndex():
            self._risk_sort_mode = mode
            self._refresh_operations_view()
        else:
            self.risk_sort_combo.setCurrentIndex(index)

    def set_search_filter(self, query: str, field: str = "All fields") -> int:
        """Filter operation cards by *query* using the selected field; return visible count."""
        self._search_query = query or ""
        self._search_field = field or "All fields"
        return self._refresh_operations_view()

    def visible_cards(self) -> list[OperationCard]:
        return [card for card in self.cards if getattr(card, "_filter_match", True)]

    def _refresh_operations_view(self) -> int:
        layout = self._ops_layout
        if layout is None:
            return len(self.cards)
        query = self._search_query.strip()
        for card in self.cards:
            card._filter_match = operation_matches(
                self.plugin.id, self.plugin.name, card.spec, query, self._search_field)
        self.cards.sort(key=lambda card: risk_sort_key(
            card.spec, self._risk_sort_mode, int(getattr(card, "_original_index", 0))))
        # Take widgets out of the layout without deleting the reusable OperationCards.
        while layout.count():
            layout.takeAt(0)
        visible = [card for card in self.cards if getattr(card, "_filter_match", True)]
        for card in self.cards:
            card.setVisible(False)
        buckets: dict[str, list[OperationCard]] = {name: [] for name in OPS_SECTION_ORDER}
        for card in visible:
            buckets[operation_section(card.spec)].append(card)
        self.ops_sections = []
        for name in OPS_SECTION_ORDER:
            bucket = buckets[name]
            if not bucket:
                continue
            header = QLabel(f"{name} ({len(bucket)})")
            header.setObjectName("opsSectionHeader")
            header.setAccessibleName(f"{name} operations, {len(bucket)}")
            layout.addWidget(header)
            self.ops_sections.append((name, len(bucket)))
            for card in bucket:
                layout.addWidget(card)
                card.setVisible(True)
        visible_count = len(visible)
        total = len(self.cards)
        if visible_count == 0:
            if query:
                self.ops_empty_label.setText(
                    "No operations match the current search. Clear the top search bar to show all operations.")
            else:
                self.ops_empty_label.setText("No operations available.")
            self.ops_empty_label.setVisible(True)
            layout.addWidget(self.ops_empty_label)
        else:
            self.ops_empty_label.setVisible(False)
            self.ops_empty_label.setParent(self._ops_holder)
        layout.addStretch(1)
        self.ops_count_label.setText(
            f"{visible_count} of {total} available" if query else f"{total} available")
        return visible_count

    # ------------------------------------------------------------ devices
    def refresh_devices(self) -> list[DeviceSummary]:
        if not self.refresh_btn.isEnabled():
            return self._last_summaries
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Scanning…")
        QApplication.setOverrideCursor(Qt.WaitCursor)
        QApplication.processEvents()
        try:
            summaries = self.plugin.detect()
        except Exception as exc:
            summaries = [DeviceSummary(self.plugin.id, DeviceMode.UNKNOWN, f"Detection error: {exc}")]
        finally:
            QApplication.restoreOverrideCursor()
            self.refresh_btn.setEnabled(True)
            self.refresh_btn.setText("Scan devices")
        self._last_summaries = summaries
        self.render_devices(summaries)
        return summaries

    def render_devices(self, summaries: list[DeviceSummary]) -> None:
        self._has_scanned = True
        self.last_scan_label.setText("Last scanned " + time.strftime("%H:%M:%S"))
        if not summaries:
            self.device_label.setText("No devices detected.")
            return
        theme = current_theme()
        rows = []
        for s in summaries:
            color = mode_color(s.mode)
            mode = html.escape(s.mode.value.upper())
            summary = html.escape(s.summary)
            serial = (
                f'  <span style="color:{theme.text_dim};">serial: {html.escape(s.serial)}</span>'
                if s.serial else "")
            rows.append(
                f'<div style="margin:2px 0;"><span style="color:{color}; font-weight:700;">● {mode}</span>&nbsp;&nbsp;'
                f'<span style="color:{theme.text};">{summary}</span>{serial}</div>')
        self.device_label.setText("".join(rows))

    def apply_theme(self, _key: str = "") -> None:
        if self._has_scanned:
            self.render_devices(self._last_summaries)

    def _default_port(self) -> str:
        try:
            for s in self.plugin.detect():
                port = s.details.get("com_port")
                if port:
                    return str(port)
        except Exception:
            pass
        return str(self.settings.adv("samsung_default_port", "") or "").strip()

    # ------------------------------------------------------------ inputs
    def _dry_field(self) -> tuple:
        return ("check", "dry_run", "Preview only (dry run — no device changes)", self.settings.adv_bool("dry_run_default", False))

    def _collect_inputs(self, spec: OperationSpec) -> tuple[dict[str, str], bool, bool] | None:
        """Return (inputs, dry_run, needs_generic_confirmation) or None if cancelled."""
        key = (spec.plugin, spec.id)
        if key == ("apple", "usb_write"):
            dlg = UsbWriteDialog(self, self.settings)
            if dlg.exec() != UsbWriteDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False

        dry_field = self._dry_field()
        if key == ("samsung", "read_info_at"):
            dlg = InputDialog(self, spec.title,
                              "Sends AT and AT+DEVCONINFO (experimental) on the Samsung modem COM port. The raw response is always shown.",
                              [("line", "port", "COM port (blank = first Samsung modem)", self._default_port())])
            if dlg.exec() != InputDialog.Accepted:
                return None
            return dlg.values(), False, False
        if key == ("samsung", "enable_adb_at"):
            dlg = InputDialog(self, spec.title,
                              "Sends the recovered 7-command Samsung modem AT sequence from unpacked UltimateSams function 0x72a088. "
                              "Afterwards check the phone screen for the ADB authorization prompt.",
                              [("line", "port", "COM port (blank = first Samsung modem)", self._default_port()), dry_field],
                              warning="Experimental: commands such as AT+SWATD and AT+ACTIVATE change modem/debug state. Do not unplug the cable while the sequence is running.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("samsung", "frp_unlock_at"):
            dlg = InputDialog(
                self, spec.title,
                "Opens one persistent Samsung modem COM session, sends ATE0 and the recovered 8-command FRP table, "
                "classifies OK/ERROR/UNLOCK/LOCK/ACTIVATE tokens, and optionally stages a local SHA-256-verified "
                "APK/DEX via recovered AT+CAMEAUTO commands. No payload bytes are bundled or downloaded; success "
                "is reported only when an explicit unlock token is observed.",
                [("line", "port", "COM port (blank = first Samsung modem)", self._default_port()),
                 ("line", "frp_token", "Type FRP_AT to confirm", ""),
                 ("file", "payload_path", "Optional local APK/DEX file", ""),
                 ("combo", "payload_kind", "Payload kind", ["apk", "dex"], "apk"),
                 ("line", "payload_sha256", "Payload SHA-256 (required with payload)", ""),
                 dry_field],
                warning="DESTRUCTIVE / EXPERIMENTAL: may unlock/reset FRP modem state and optionally stage a local payload on the device. Only use on devices you own or are authorized to service; hardware validation pending.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("samsung", "at_command"):
            dlg = InputDialog(self, spec.title,
                              "Send one AT line to the Samsung modem COM port. The command is sent verbatim (AT prefix added if missing).",
                              [("line", "port", "COM port (blank = first Samsung modem)", self._default_port()),
                               ("line", "command", "AT command", ""), dry_field],
                              warning="Advanced: arbitrary AT commands can change modem/device state. Double-check the command before continuing.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("samsung", "adb_reboot"):
            dlg = InputDialog(self, spec.title, "Reboot an ADB-authorized Samsung device.",
                              [("line", "serial", "Serial (blank = first ADB device)", ""),
                               ("combo", "target", "Target mode", ["system", "recovery", "download"], "system"),
                               dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("qualcomm", "reboot"):
            dlg = InputDialog(self, spec.title,
                              "Reboot an ADB or Fastboot device. 'edl' uses vendor-specific Fastboot commands recovered from QcFire.",
                              [("combo", "transport", "Transport", ["adb", "fastboot"], "adb"),
                               ("combo", "mode", "Mode", ["system", "bootloader", "recovery", "edl"], "system"),
                               ("line", "serial", "Serial (blank = first device)", ""), dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if spec.plugin in EXTRA_VENDOR_IDS and spec.id == "reboot":
            dlg = InputDialog(self, spec.title,
                              f"Reboot an ADB or Fastboot device ({self.plugin.name} scaffold: system, bootloader or recovery only).",
                              [("combo", "transport", "Transport", ["adb", "fastboot"], "adb"),
                               ("combo", "mode", "Mode", ["system", "bootloader", "recovery"], "system"),
                               ("line", "serial", "Serial (blank = first device)", ""), dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("qualcomm", "edl_info"):
            dlg = InputDialog(self, spec.title,
                              "Connects to a Qualcomm EDL/9008 device. If it is in Sahara mode, a vendor Firehose loader "
                              "(prog_firehose_ddr.elf or .mbn) is uploaded first; then Firehose configure/getvar are queried. "
                              "SLA/Mi Auth is not bypassed.",
                              [("line", "loader", "Firehose loader file or folder", str(self.settings.adv("edl_loader", "") or "")),
                               ("combo", "memory", "Storage type", ["auto", "emmc", "ufs"], str(self.settings.adv("edl_memory", "auto") or "auto")),
                               dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("qualcomm", "edl_plan"):
            dlg = PackageSelectDialog(
                self, discover_packages, spec.title,
                "Auto-discover rawprogram*/patch* XML sets and the Firehose loader in a firmware package folder, "
                "review risk flags/warnings, and validate the plan without touching the device.",
                initial_folder=str(self.settings.adv("edl_package_dir", "") or ""))
            if dlg.exec() != PackageSelectDialog.Accepted:
                return None
            values = dlg.values()
            if not values.get("loader"):
                values["loader"] = str(self.settings.adv("edl_loader", "") or "")
            return values, False, False
        if key == ("qualcomm", "edl_backup_partition"):
            dlg = InputDialog(self, spec.title,
                              "Connects via Sahara+Firehose and reads one partition from the device (or a manual sector range) "
                              "into a SHA-256 verified backup file. Read-only: nothing is written to the device.",
                              [("line", "loader", "Firehose loader file or folder", str(self.settings.adv("edl_loader", "") or "")),
                               ("line", "partition", "Partition name (GPT)", "frp"),
                               ("combo", "lun", "LUN", ["auto", "0", "1", "2", "3", "4", "5"], "auto"),
                               ("combo", "memory", "Storage type", ["auto", "emmc", "ufs"], str(self.settings.adv("edl_memory", "auto") or "auto")),
                               ("line", "start_sector", "Manual start sector (optional)", ""),
                               ("line", "num_sectors", "Manual sector count (optional)", ""),
                               ("line", "backup_dir", "Backup folder (blank = default)", str(self.settings.adv("edl_backup_dir", "") or "")),
                               dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("qualcomm", "edl_flash_partition"):
            dlg = InputDialog(self, spec.title,
                              "Flashes a single raw or Android sparse image into a GPT partition via EDL/Firehose. "
                              "The existing partition is backed up first unless skipped, followed by write, optional read-back verify and optional reset.",
                              [("line", "loader", "Firehose loader file or folder", str(self.settings.adv("edl_loader", "") or "")),
                               ("line", "partition", "Partition name (GPT)", "boot"),
                               ("file", "image", "Image file (raw or Android sparse)", ""),
                               ("combo", "lun", "LUN", ["auto", "0", "1", "2", "3", "4", "5"], "auto"),
                               ("combo", "memory", "Storage type", ["auto", "emmc", "ufs"], str(self.settings.adv("edl_memory", "auto") or "auto")),
                               ("line", "backup_dir", "Backup folder (blank = default)", str(self.settings.adv("edl_backup_dir", "") or "")),
                               ("check", "skip_backup", "Skip backup (NOT recommended)", False),
                               ("check", "verify", "Verify written data by read-back", self.settings.adv_bool("edl_verify", True)),
                               ("check", "reset", "Send Firehose power reset after flashing", self.settings.adv_bool("edl_reset_after_erase", False)),
                               ("line", "flash_token", "Type FLASH_<PARTITION> to confirm", ""), dry_field],
                              warning="DESTRUCTIVE / EXPERIMENTAL: writes to device storage through Firehose. EDL write paths are mock-tested and await validation on a Qualcomm device. Only use on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("qualcomm", "edl_flash_package"):
            picker = PackageSelectDialog(
                self, discover_packages, spec.title,
                "Choose a firmware package XML set to flash. Discovery validates candidates and flags wipe/GPT "
                "variants; the validated plan preview is shown before the final confirmation.",
                initial_folder=str(self.settings.adv("edl_package_dir", "") or ""))
            if picker.exec() != PackageSelectDialog.Accepted:
                return None
            selected = picker.values()
            opts = InputDialog(
                self, f"{spec.title} — options",
                "Configure flash options for the selected package. The existing GPT and plan metadata are backed up "
                "before writing unless disabled. Read-back verification covers critical partitions by default.",
                [("combo", "memory", "Storage type", ["auto", "emmc", "ufs"], str(self.settings.adv("edl_memory", "auto") or "auto")),
                 ("check", "backup_gpt", "Back up GPT and plan JSON before flashing", True),
                 ("combo", "verify", "Read-back verification", ["critical", "all", "none"],
                  "critical" if self.settings.adv_bool("edl_verify", True) else "none"),
                 ("check", "reset", "Send Firehose power reset after flashing", self.settings.adv_bool("edl_reset_after_erase", False)),
                 ("line", "flash_token", "Type FLASH_PACKAGE to confirm", ""), dry_field],
                warning="DESTRUCTIVE / EXPERIMENTAL: rewrites multiple partitions and may replace the GPT. A failed flash mid-way leaves earlier writes in place. EDL write paths await validation on a Qualcomm device. Only use on devices you own or are authorized to service.")
            if opts.exec() != InputDialog.Accepted:
                return None
            values = {**selected, **opts.values()}
            if not values.get("loader"):
                values["loader"] = str(self.settings.adv("edl_loader", "") or "")
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("qualcomm", "fastboot_frp_erase"):
            dlg = InputDialog(self, spec.title,
                              "Runs 'fastboot erase frp' on the selected (or first) Fastboot device. "
                              "Locked bootloaders usually reject erase commands; the failure is reported with the device message. "
                              "Optional auto_edl=1 only attempts recovered EDL entry candidates after a locked rejection.",
                              [("line", "serial", "Serial (blank = first Fastboot device)", ""),
                               ("line", "loader", "Firehose loader (only needed for auto_edl)",
                                str(self.settings.adv("edl_loader", "") or "")),
                               ("line", "backup_dir", "EDL backup folder (blank = default)",
                                str(self.settings.adv("edl_backup_dir", "") or "")),
                               ("check", "auto_edl", "Try recovered EDL entry if locked/rejected (explicit opt-in)", False),
                               ("line", "erase_token", "Type ERASE_FRP to confirm", ""), dry_field],
                              warning="DESTRUCTIVE: erases the FRP partition via Fastboot; with explicit auto_edl it may also use EDL/Firehose. Only use on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            values.setdefault("partition", "frp")
            return values, dry, True
        if key == ("qualcomm", "frp_reset"):
            dlg = InputDialog(self, spec.title,
                              "Unified FRP reset router: Fastboot erase frp, EDL/Firehose erase, or explicit ADB->EDL. "
                              "auto_edl=1 (explicit opt-in) allows recovered Fastboot/ADB->EDL entry after rejection; "
                              "it is never enabled automatically. EDL auth-protected loaders are refused.",
                              [("combo", "transport", "Transport", ["auto", "fastboot", "edl", "adb"], "auto"),
                               ("line", "serial", "Serial (blank = first device)", ""),
                               ("line", "loader", "Firehose loader file/folder (for EDL/Sahara)",
                                str(self.settings.adv("edl_loader", "") or "")),
                               ("line", "partition", "FRP partition label (GPT)", "frp"),
                               ("combo", "lun", "LUN", ["auto", "0", "1", "2", "3", "4", "5"], "auto"),
                               ("combo", "memory", "Storage type", ["auto", "emmc", "ufs"],
                                str(self.settings.adv("edl_memory", "auto") or "auto")),
                               ("line", "backup_dir", "EDL backup folder (blank = default)",
                                str(self.settings.adv("edl_backup_dir", "") or "")),
                               ("check", "auto_edl", "Explicitly allow Fastboot/ADB->EDL entry fallback", False),
                               ("check", "verify", "EDL read-back verify", self.settings.adv_bool("edl_verify", True)),
                               ("check", "reset", "EDL power reset after erase",
                                self.settings.adv_bool("edl_reset_after_erase", False)),
                               ("line", "erase_token", "Type ERASE_FRP to confirm", ""), dry_field],
                              warning="DESTRUCTIVE / EXPERIMENTAL: resets the FRP partition via Fastboot or EDL; auto_edl is an explicit opt-in fallback. Only use on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("qualcomm", "fastboot_flash_partition"):
            dlg = InputDialog(self, spec.title,
                              "Runs 'fastboot flash <partition> <image>' on the selected (or first) Fastboot device. "
                              "Requires an unlocked bootloader; rejection messages are shown verbatim.",
                              [("line", "serial", "Serial (blank = first Fastboot device)", ""),
                               ("line", "partition", "Partition name", "boot"),
                               ("file", "image", "Image file", ""),
                               ("combo", "slot", "Slot", ["", "a", "b", "all"], ""),
                               ("line", "flash_token", "Type FLASH_<PARTITION> to confirm", ""), dry_field],
                              warning="DESTRUCTIVE / EXPERIMENTAL: writes a partition through Fastboot. Requires an unlocked bootloader. Only use on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("qualcomm", "fastboot_unlock"):
            dlg = InputDialog(self, spec.title,
                              "Generic Fastboot bootloader unlock: reads getvar unlocked/secure and get_unlock_ability, "
                              "then runs 'flashing unlock' and/or legacy 'oem unlock [code]' while allowing time for the on-device confirmation prompt, "
                              "and finally re-checks getvar unlocked. Vendor unlock codes/tokens are never generated or bypassed.",
                              [("line", "serial", "Serial (blank = first Fastboot/ADB device)", ""),
                               ("combo", "method", "Method", ["auto", "flashing", "oem"], "auto"),
                               ("line", "unlock_code", "Vendor unlock code (optional; Huawei legacy)", ""),
                               ("line", "unlock_token", "Type UNLOCK to confirm", ""), dry_field],
                              warning="DESTRUCTIVE / EXPERIMENTAL: unlocking the bootloader wipes userdata on devices that require it and may void warranty. Only use on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("qualcomm", "edl_frp_erase"):
            dlg = InputDialog(self, spec.title,
                              "Backs up and erases the FRP partition over EDL/Firehose. The partition is located from GPT "
                              "(default name 'frp', scanning LUN 0-5 when LUN=auto), or specify start_sector + num_sectors manually (like QcFire's custom FRP Address/LUN).",
                              [("line", "loader", "Firehose loader file or folder", str(self.settings.adv("edl_loader", "") or "")),
                               ("combo", "lun", "LUN", ["auto", "0", "1", "2", "3", "4", "5"], "auto"),
                               ("line", "partition", "Partition name (GPT)", "frp"),
                               ("combo", "memory", "Storage type", ["auto", "emmc", "ufs"], str(self.settings.adv("edl_memory", "auto") or "auto")),
                               ("line", "start_sector", "Manual start sector (optional)", ""),
                               ("line", "num_sectors", "Manual sector count (optional)", ""),
                               ("combo", "sector_size", "Sector size override", ["auto", "512", "4096"], "auto"),
                               ("line", "backup_dir", "Backup folder (blank = default)", str(self.settings.adv("edl_backup_dir", "") or "")),
                               ("check", "reset", "Send Firehose power reset after verification", self.settings.adv_bool("edl_reset_after_erase", False)),
                               ("check", "verify", "Read back erased sectors for verification", self.settings.adv_bool("edl_verify", True)),
                               ("check", "skip_backup", "Skip backup (NOT recommended)", False),
                               ("line", "erase_token", "Type ERASE_FRP to confirm", ""), dry_field],
                              warning="DESTRUCTIVE: erases the FRP partition on the device. A backup is read to disk first unless skipped. Only use on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            if values.get("sector_size") == "auto":
                values["sector_size"] = ""
            return values, dry, True
        if key == ("mediatek", "mtk_scatter_info"):
            dlg = InputDialog(
                self, spec.title,
                "Parses a user-supplied MediaTek SP Flash Tool scatter text file offline and reports partition "
                "entries. No device access or flashing is performed; NAND/NOR/PMT partition operations remain "
                "explicitly unsupported.",
                [("file", "scatter", "SP Flash Tool scatter file", "")],
                warning="Offline parser only: validates/reports scatter layout; it does not flash or modify a device.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            return dlg.values(), True, False
        if key == ("mediatek", "mtk_brom_info"):
            dlg = InputDialog(self, spec.title,
                              "Performs the public MediaTek BROM/PreLoader handshake and reads mode, hardware code and "
                              "target-config security flags. Read-only: no DA upload or device modification. "
                              "Auth/SLA-protected flags are reported and block later DA read/write operations.",
                              [("line", "port", "COM port (blank = USB auto-detect)", ""),
                               ("line", "vid", "USB VID (blank = 0x0e8d)", ""),
                               ("line", "pid", "USB PID (blank = auto)", ""),
                               ("line", "attempts", "Handshake attempts", "5"), dry_field],
                              warning="Requires BROM/PreLoader mode and a WinUSB/libusb or VCOM driver. For BROM hold volume keys/test point; for PreLoader connect without buttons.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("mediatek", "mtk_da_info"):
            dlg = InputDialog(self, spec.title,
                              "Handshakes, refuses SLA/DAA/auth-protected targets, uploads your locally supplied Download Agent "
                              "to the given load address, jumps to it, syncs with the XFLASH DA protocol, detects storage "
                              "type (eMMC/UFS/NAND/NOR) and reads the GPT partition table on eMMC/UFS. NAND/NOR PMT "
                              "partition tables are explicitly unsupported. No vendor DA is bundled.",
                              [("line", "port", "COM port (blank = USB auto-detect)", ""),
                               ("file", "da", "Download Agent (DA) file (user-supplied)", str(self.settings.adv("mtk_da_path", "") or "")),
                               ("line", "da_addr", "DA load address (0x...)", str(self.settings.adv("mtk_da_addr", "") or "")),
                               ("line", "attempts", "Handshake attempts", "5"), dry_field],
                              warning="Executes the supplied DA on the device. Auth/SLA/DAA-protected targets are refused; no bypass is attempted.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("mediatek", "mtk_backup_partition"):
            dlg = InputDialog(self, spec.title,
                              "Reads one GPT partition through the MediaTek BROM/PreLoader + DA path and saves a SHA-256 verified "
                              "backup file. Read-only on the device.",
                              [("line", "port", "COM port (blank = USB auto-detect)", ""),
                               ("file", "da", "Download Agent (DA) file (user-supplied)", str(self.settings.adv("mtk_da_path", "") or "")),
                               ("line", "da_addr", "DA load address (0x...)", str(self.settings.adv("mtk_da_addr", "") or "")),
                               ("line", "partition", "Partition name (GPT)", "frp"),
                               ("line", "backup_dir", "Backup folder (blank = default)", str(self.settings.adv("mtk_backup_dir", "") or "")),
                               ("line", "attempts", "Handshake attempts", "5"), dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("mediatek", "mtk_write_partition"):
            dlg = InputDialog(self, spec.title,
                              "Backs up and writes one GPT partition through the MediaTek BROM/PreLoader + DA path using the "
                              "XFLASH WRITE_DATA protocol, with partition-bounds validation and optional read-back verification.",
                              [("line", "port", "COM port (blank = USB auto-detect)", ""),
                               ("file", "da", "Download Agent (DA) file (user-supplied)", str(self.settings.adv("mtk_da_path", "") or "")),
                               ("line", "da_addr", "DA load address (0x...)", str(self.settings.adv("mtk_da_addr", "") or "")),
                               ("line", "partition", "Partition name (GPT)", "boot"),
                               ("file", "image", "Image file", ""),
                               ("line", "backup_dir", "Backup folder (blank = default)", str(self.settings.adv("mtk_backup_dir", "") or "")),
                               ("check", "skip_backup", "Skip backup (NOT recommended)", False),
                               ("check", "verify", "Verify written data by read-back", True),
                               ("line", "write_token", "Type WRITE_<PARTITION> to confirm", ""),
                               ("line", "attempts", "Handshake attempts", "5"), dry_field],
                              warning="DESTRUCTIVE / EXPERIMENTAL: writes device storage through a MediaTek DA. BROM/PreLoader/DA hardware flow awaits validation on a MediaTek device. Only use on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("mediatek", "mtk_frp_erase"):
            dlg = InputDialog(
                self, spec.title,
                "Connects through BROM/PreLoader + a user-supplied DA, refuses auth/SLA/DAA targets, locates the GPT "
                "'frp' partition, saves a backup first, stream-writes zeros via XFLASH WRITE_DATA, and optionally "
                "verifies the partition reads back all zero. No DA/exploit payload is bundled or downloaded.",
                [("line", "port", "COM port (blank = USB auto-detect)", ""),
                 ("file", "da", "Download Agent (DA) file (user-supplied)",
                  str(self.settings.adv("mtk_da_path", "") or "")),
                 ("line", "da_addr", "DA load address (0x...)", str(self.settings.adv("mtk_da_addr", "") or "")),
                 ("line", "partition", "FRP partition label (GPT)", "frp"),
                 ("line", "backup_dir", "Backup folder (blank = default)",
                  str(self.settings.adv("mtk_backup_dir", "") or "")),
                 ("check", "verify", "Verify zeroed partition by read-back", True),
                 ("line", "erase_token", "Type ERASE_FRP to confirm", ""),
                 ("line", "attempts", "Handshake attempts", "5"), dry_field],
                warning="DESTRUCTIVE / EXPERIMENTAL: backups and overwrites the GPT 'frp' partition with zeros via a user-supplied MediaTek DA. Auth/SLA/DAA targets are refused; hardware validation pending. Only use on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("huawei", "frp_erase_vcom"):
            dlg = InputDialog(
                self, spec.title,
                "Opens a COM port, uploads user-supplied local xloader/fastboot images using the clean-room HiSilicon "
                "VCOM frame/CRC/0xAA-ACK protocol, waits for Fastboot, then runs fastboot erase frp. Fused Kirin_*.uhl "
                "format is unsupported; no loader files are bundled or downloaded.",
                [("line", "port", "VCOM COM port (e.g. COM25)", ""),
                 ("file", "loader", "User-supplied xloader/loader image", ""),
                 ("line", "loader_addr", "Loader load address (0x...)", ""),
                 ("line", "loader_sha256", "Loader SHA-256 (optional pin)", ""),
                 ("file", "fastboot_image", "Optional user-supplied fastboot image", ""),
                 ("line", "fastboot_addr", "Fastboot image load address (0x...)", ""),
                 ("line", "fastboot_sha256", "Fastboot image SHA-256 (optional pin)", ""),
                 ("line", "serial", "Fastboot serial (blank = first)", ""),
                 ("line", "wait_timeout", "Wait for Fastboot timeout (seconds)", "30"),
                 ("line", "erase_token", "Type ERASE_FRP to confirm", ""), dry_field],
                warning="DESTRUCTIVE / EXPERIMENTAL: uploads local loader images over VCOM and runs fastboot erase frp. Verify loader/addresses for your exact device; hardware validation pending. No vendor binaries bundled.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("unisoc", "sprd_transport_info"):
            dlg = InputDialog(self, spec.title,
                              "Opens the Unisoc/Spreadtrum download-mode transport (USB VID 0x1782 or COM) and reports "
                              "descriptor information only. No FDL1/FDL2 protocol commands are sent; read-only.",
                              [("line", "port", "COM port (blank = USB auto-detect)", ""),
                               ("line", "vid", "USB VID (blank = 0x1782)", ""),
                               ("line", "pid", "USB PID (blank = auto)", ""), dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("unisoc", "sprd_fdl_info"):
            dlg = InputDialog(
                self, spec.title,
                "Unisoc FDL info is an explicit placeholder: FDL1/FDL2 upload, storage detection and partition-table "
                "parsing are NOT implemented. No device commands are sent; this dialog will report unsupported.",
                [("line", "port", "COM port (informational only)", ""),
                 ("line", "vid", "USB VID (informational only)", ""),
                 ("line", "pid", "USB PID (informational only)", ""), dry_field],
                warning="Unsupported flow: no FDL protocol is implemented and no authentication/secure-boot bypass is attempted.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("unisoc", "sprd_backup_partition"):
            dlg = InputDialog(self, spec.title,
                              "Scaffold placeholder: FDL partition backup/read is not implemented yet.",
                              [("line", "partition", "Partition name", "frp"), dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("unisoc", "sprd_write_partition"):
            dlg = InputDialog(self, spec.title,
                              "Scaffold placeholder: FDL partition write is not implemented yet. Confirmation gates are "
                              "still enforced before the explicit unsupported error is returned.",
                              [("line", "partition", "Partition name", "boot"),
                               ("line", "write_token", "Type WRITE_<PARTITION> to confirm", ""), dry_field],
                              warning="DESTRUCTIVE placeholder: no write will be performed; the scaffold reports the FDL protocol as not implemented.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "prepare_dfu_driver"):
            dlg = InputDialog(self, spec.title,
                              "Verifies the native PyUSB/libUSB Apple DFU transport and reports the current Windows "
                              "DFU driver binding. No external driver staging script, certificate change or helper executable is used.",
                              [dry_field],
                              warning="Read-only check: reports whether a connected DFU device can be opened by the native USB transport.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "ramdisk_boot"):
            dlg = InputDialog(self, spec.title,
                              "Boots the checkm8 SSH ramdisk using the native USB/DFU and usbmux transport. Requires Administrator. "
                              "Supported: iPhone 6 (iPhone7,2) and iPad mini 2 (iPad4,4/4,5/4,6) with user-supplied images.",
                              [("combo", "product", "Product", ["auto", "iPhone7,2", "iPad4,4", "iPad4,5", "iPad4,6"], "auto"),
                               ("int", "ssh_port", "Local SSH port", self.settings.adv_int("apple_ssh_port", 2222), 1024, 65535),
                               ("int", "wait_dfu", "Wait for DFU (seconds)", self.settings.adv_int("apple_wait_dfu", 180), 30, 600),
                               ("int", "boot_timeout", "SSH boot timeout (seconds)", self.settings.adv_int("apple_boot_timeout", 150), 30, 600),
                               ("check", "skip_pwn", "Device already pwned (skip checkm8 pwn)", False),
                               ("check", "pwn_only", "Pwn only (do not boot ramdisk)", False), dry_field],
                              warning="Uses native USB DFU/recovery transfers and a native usbmux SSH tunnel. Do not unplug the device during the boot chain.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            if values.get("product") == "auto":
                values["product"] = ""
            return values, dry, True
        if key == ("apple", "ssh_command"):
            dlg = InputDialog(self, spec.title,
                              "Run a command over the ramdisk SSH tunnel (root/alpine). Shortcuts: mount, reboot.",
                              [("line", "command", "Command", "id"),
                               ("int", "ssh_port", "Local SSH port", self.settings.adv_int("apple_ssh_port", 2222), 1024, 65535), dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "activation_deactivate"):
            dlg = InputDialog(self, spec.title,
                              "Sends mobileactivation DeactivateRequest natively over usbmux/lockdown to the connected normal-mode device. "
                              "No remote endpoints are contacted.",
                              [dry_field],
                              warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: only use on a device you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "activation_bypass"):
            dlg = InputDialog(
                self, spec.title,
                "Offline A5 flow: builds downloads.28.sqlitedb locally from the bundled hacktiv8 template, pushes "
                "patched.plist (matched by ProductType/BuildVersion) and the DB over native AFC, restarts 2x/1x, then "
                "verifies MobileGestalt ShouldHactivate. A4 iOS 6.0-7.1.2 uses native activation against "
                "the built-in localhost sliver.php server unless a service URL override is entered.",
                [("line", "service_url", "A4 sliver URL override (blank = built-in local server)",
                  ""),
                 ("line", "ios_version", "iOS version override (blank = read from device)", ""),
                 ("line", "product_type", "ProductType override (blank = read, e.g. iPhone7,2)", ""),
                 ("line", "build_version", "BuildVersion override (blank = read, e.g. 14G60)", ""),
                 ("line", "udid", "UDID override (blank = read from device)", ""),
                 ("check", "fix_icloud", "Run payload.sql iCloud fix after activation (needs a backend)", False),
                 ("check", "disable_reboot", "Skip final reboot after completion", False),
                 ("int", "reboot_wait", "Post-reboot wait (seconds)",
                  self.settings.adv_int("apple_reboot_wait", 90), 0, 600),
                 dry_field],
                warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: writes the Downloads payload database and patched "
                        "MobileGestalt plist, reboots the device and (for A4) starts a localhost activation server. "
                        "Use only on devices you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "icloud_fix"):
            dlg = InputDialog(
                self, spec.title,
                "iCloud fix: render the bundled SQL template with checkm8wifi.php?ucid=..&udid=.. and target IC-Info.sisv, "
                "build downloads.28.sqlitedb, push it over native AFC, clear -shm/-wal and reboot. Leave the service URL "
                "blank to use the built-in local checkm8wifi.php server (device must be on the same Wi-Fi/LAN).",
                [("line", "service_url", "External service URL (blank = built-in local backend)", ""),
                 ("line", "ucid", "UniqueChipID override (blank = read from device)", ""),
                 ("line", "udid", "UDID override (blank = read from device)", ""),
                 ("file", "ic_info_file", "IC-Info.sisv / activation_record.plist override (blank = bundled)",
                  str(self.settings.adv("apple_ic_info_file", "") or "")),
                 ("int", "local_port", "Local backend TCP port",
                  self.settings.adv_int("apple_ic_info_port", 18080), 1, 65535),
                 ("check", "disable_reboot", "Skip final reboot after wait", False),
                 ("int", "reboot_wait", "Post-reboot wait (seconds)",
                  self.settings.adv_int("apple_reboot_wait", 90), 0, 600),
                 dry_field],
                warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: overwrites /Downloads/downloads.28.sqlitedb, reboots the "
                        "device and (for the local backend) opens a LAN HTTP port serving IC-Info.sisv.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "activation_status"):
            dlg = InputDialog(
                self, spec.title,
                "Read-only query of lockdownd ActivationState, MobileGestalt ShouldHactivate and effective activation state "
                "(Mode B status). Optionally supply a local activation_record.plist to validate against the connected device "
                "UDID/serial.",
                [("file", "record_path", "activation_record.plist (optional)", ""),
                 ("file", "root_cert", "Trusted root CA certificate (PEM/DER, optional)", "")])
            if dlg.exec() != InputDialog.Accepted:
                return None
            return dlg.values(), False, False
        if key == ("apple", "activation_record_verify"):
            dlg = InputDialog(
                self, spec.title,
                "Read-only validation of a user-supplied activation_record.plist: required keys, AccountTokenSignature "
                "(RSA/SHA-1), UDID/serial match, certificate expiry/not-before and X.509 chain anchored to the supplied "
                "trusted root certificate, plus FairPlayKeyData -> 1140-byte IC-Info.sisv extraction (optionally export "
                "for icloud_fix). Does not sign, install or modify records; Mode B is the supported activation path.",
                [("file", "record_path", "activation_record.plist", ""),
                 ("file", "root_cert", "Trusted root CA certificate (PEM/DER)", ""),
                 ("line", "udid", "Expected UDID (optional)", ""),
                 ("line", "serial", "Expected serial (optional)", ""),
                 ("file", "export_ic_info", "Export IC-Info.sisv (optional)", "")])
            if dlg.exec() != InputDialog.Accepted:
                return None
            return dlg.values(), False, False
        if key == ("apple", "mobilegestalt_patch"):
            dlg = InputDialog(
                self, spec.title,
                "Mode B: set CacheExtra[a6vjPkzcRjrsXmniFsm0dg]=true (ShouldHactivate) in a local MobileGestalt cache "
                "plist copy and write a binary plist for root/SSH deployment.",
                [("file", "input_path", "Input MobileGestalt plist", ""),
                 ("file", "output_path", "Output plist (blank = <input>.patched.plist)", ""), dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        if key == ("apple", "fetch_tools"):
            dlg = InputDialog(
                self, spec.title,
                "Download SHA-256/size-verified external tools into the local Apple tools folder. Nothing is bundled "
                "in TurboFlash; PlumeSign is MIT (Apple-ID signing), primepwn is GPL-3.0 (A4 pwn / A5-A6 upload), "
                "CydiaWebviewModifier is MIT, and Dopamine v3.0.13 IPA is MIT (rootless semi-untethered iOS 15+ jailbreak).",
                [("check", "plumesign", "PlumeSign CLI v2.7.3 (PlumeImpactor)", True),
                 ("check", "primepwn", "primepwn Windows release", True),
                 ("check", "cydia-webview", "Cydia Webview Modifier deb", True),
                 ("check", "dopamine", "Dopamine v3.0.13 IPA (rootless iOS 15+)", True), dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            selected = [name for name in ("plumesign", "primepwn", "cydia-webview", "dopamine")
                        if values.pop(name, "0") == "1"]
            return {"components": ",".join(selected)}, dry, False
        if key == ("apple", "sideload_ipa"):
            dlg = InputDialog(
                self, spec.title,
                "Inspect an IPA, sign it with PlumeSign when unsigned (using the already logged-in PlumeSign account), "
                "and install it over native AFC staging + installation_proxy. The IPA's Info.plist and bundle ID are displayed in the result.",
                [("file", "ipa_path", "IPA file", ""),
                 ("line", "udid", "Device UDID (blank = first normal-mode device)", ""),
                 ("combo", "sign", "Signing", ["auto", "none", "plumesign"], "auto"),
                 ("line", "device_name", "PlumeSign device name (optional)", ""), dry_field],
                warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: installs an app on the connected device. "
                        "PlumeSign sends your Apple ID session to Apple to sign the IPA.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "jailbreak_status"):
            dlg = InputDialog(
                self, spec.title,
                "Read-only: device type/iOS/activation, matching jailbreak/untether plan, and common jailbreak "
                "artifacts over SSH (jailbroken + OpenSSH required for artifact detection).",
                [("int", "ssh_port", "Local USB SSH tunnel port",
                  self.settings.adv_int("apple_ssh_port", 2222), 1024, 65535),
                 ("check", "check_ssh", "Check SSH/untether artifacts", True)])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            return {"ssh_port": values.get("ssh_port", "2222"), "check_ssh": values.get("check_ssh", "0")}, False, False
        if key == ("apple", "jailbreak_prepare"):
            dlg = InputDialog(
                self, spec.title,
                "Jailbreak + untether preparation. auto: Dopamine v3.0.13 IPA sideload for supported iOS 15+ devices "
                "(rootless semi-untethered; open Dopamine on device and tap Jailbreak, repeat after every reboot), "
                "Carbon web jailbreak in device Safari for 32-bit iOS 8.0-9.3.6 (avoids iOS 9 sideload/MIS verification "
                "failures; install 'iocaste untether' from Cydia on 9.3.5/9.3.6), EverPwnage IPA sideload for iOS 7.x. "
                "dopamine/everpwnage: verify activation, use cached/pinned IPA (hash-verified) or local IPA, sign with "
                "PlumeSign if needed and install.",
                [("combo", "method", "Method", ["auto", "dopamine", "carbon", "everpwnage"], "auto"),
                 ("file", "ipa_path", "Local EverPwnage/Dopamine IPA override (blank = cached download)", ""),
                 ("line", "udid", "Device UDID (blank = connected device)", ""),
                 ("combo", "sign", "Signing (Dopamine/EverPwnage)", ["auto", "none", "plumesign"], "auto"), dry_field],
                warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: Dopamine/EverPwnage installs an app and changes the "
                        "device when run; Carbon runs a WebKit exploit in the device's Safari. Requires an activated device.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "dfu_status"):
            return {}, False, False
        if key == ("apple", "dfu_pwn"):
            dlg = InputDialog(
                self, spec.title,
                "DFU BootROM pwn handling: A4-era devices use primepwn over USB; A5/A5X/A6 devices require "
                "external checkm8-a5 hardware (RP2040/Pi Pico, Arduino+USB Host Shield, or Wii a5mate), after which "
                "this verifies the PWND state; A7+ uses ramdisk-boot --pwn-only. Requires Administrator for USB driver switch.",
                [("int", "wait_dfu", "Wait for DFU (seconds)", 30, 0, 600), dry_field],
                warning="CAUTION: changes DFU driver binding and device BootROM state. Do not unplug during pwn.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "dfu_send_image"):
            dlg = InputDialog(
                self, spec.title,
                "Upload a local iBSS/iBEC/DFU image to a device already in pwned DFU using the pinned primepwn binary.",
                [("file", "image_path", "Image file", ""), dry_field],
                warning="CAUTION: uploads a boot image to the pwned DFU device. Use only images matching the device.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "deb_install"):
            dlg = InputDialog(
                self, spec.title,
                "Install a .deb package over SSH (root/alpine, jailbroken device with OpenSSH). Leave deb path blank "
                "and use preset cydia-webview to fetch/install the pinned CydiaWebviewModifier package.",
                [("file", "deb_path", ".deb package (optional if preset set)", ""),
                 ("line", "preset", "Preset (cydia-webview or blank)", ""),
                 ("int", "ssh_port", "Local USB SSH tunnel port",
                  self.settings.adv_int("apple_ssh_port", 2222), 1024, 65535),
                 ("check", "respring", "Respring SpringBoard after install", False), dry_field],
                warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: runs dpkg -i on the jailbroken device.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "unlock_status"):
            dlg = InputDialog(
                self, spec.title,
                "Read-only unlock plan (tr4mpass Path A checkm8 / Path B session): probes a DFU or "
                "normal-mode Apple device, resolves CPID/ECID/chip from the chip database and reports "
                "the selected path, PWND state and cellular/WiFi signal info.",
                [("combo", "path", "Path selection", ["auto", "a", "b"], "auto"),
                 ("line", "cpid", "CPID override (hex, optional)", ""),
                 ("line", "ecid", "ECID override (hex, optional)", "")])
            if dlg.exec() != InputDialog.Accepted:
                return None
            return dlg.values(), False, False
        if key == ("apple", "unlock_flow"):
            dlg = InputDialog(
                self, spec.title,
                "Native unlock flow ported from tr4mpass. Path A (A5-A11 in DFU): checkm8 exploit, PWND "
                "verify, iBSS/iBEC/DeviceTree/TrustCache/ramdisk upload + bootx, SSH rw mount + AFMI patch, "
                "patched mobileactivationd upload, activation record submit, AFC2 deletescript cleanup and "
                "activation verify. Path B (A12+ in DFU): DFU_ABORT to recovery, serial PWND marker via "
                "iBoot setenv/saveenv, reboot to normal, signal detection, drmHandshake (offline/online), "
                "session activation record, deletescript cleanup and verify. Leave file fields blank to "
                "use the Apple ramdisk folder (<ProductType>/iBSS.img4, iBEC.img4, DeviceTree.img4, "
                "trustcache.img4, ramdisk.img4) and the tools-folder mobileactivationd.",
                [("combo", "path", "Path selection", ["auto", "a", "b"], "auto"),
                 ("line", "cpid", "CPID override (hex, optional)", ""),
                 ("line", "ecid", "ECID override (hex, optional)", ""),
                 ("line", "product_type", "ProductType for ramdisk lookup (optional)", ""),
                 ("file", "ibss", "iBSS image override (optional)", ""),
                 ("file", "ibec", "iBEC image override (optional)", ""),
                 ("file", "devicetree", "DeviceTree image override (optional)", ""),
                 ("file", "trustcache", "TrustCache image override (optional)", ""),
                 ("file", "ramdisk", "Ramdisk image override (optional)", ""),
                 ("file", "patched_mad", "Patched mobileactivationd (Path A, optional)", ""),
                 ("line", "ssh_host", "Ramdisk SSH host (blank = 127.0.0.1)", ""),
                 ("int", "ssh_port", "Ramdisk SSH port",
                  self.settings.adv_int("apple_ssh_port", 2222), 1024, 65535),
                 ("line", "ssh_user", "Ramdisk SSH user",
                  str(self.settings.adv("apple_ssh_user", "root") or "root")),
                 ("line", "ssh_password", "Ramdisk SSH password",
                  str(self.settings.adv("apple_ssh_password", "alpine") or "alpine")),
                 ("int", "ssh_timeout", "SSH/ramdisk timeout (seconds)", 120, 10, 900),
                 ("file", "signing_key", "AccountToken ECDSA P-256 PEM key (optional)",
                  str(self.settings.adv("apple_signing_key", "") or "")),
                 ("combo", "session_mode", "Path B drmHandshake mode",
                  ["offline", "online"], "offline"),
                 dry_field],
                warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: exploits BootROM DFU (checkm8) or "
                        "manipulates recovery identity, modifies the filesystem/activation records, "
                        "replaces mobileactivationd and reboots the device. Use only on devices you "
                        "own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "online_activate"):
            dlg = InputDialog(
                self, spec.title,
                "Online activation flow from tr4mpass (--activate-only): reads normal-mode session info, "
                "POSTs drmHandshake and deviceActivation to albert.apple.com, submits the resulting record "
                "with HandleActivationInfoWithSessionRequest and verifies ActivationState.",
                [dry_field],
                warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: contacts Apple activation endpoints and "
                        "changes the device activation state.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "probe_albert"):
            dlg = InputDialog(
                self, spec.title,
                "Read-only probe (tr4mpass --probe-albert): reads session info from a normal-mode device, "
                "decodes CollectionBlob/IngestBody for inspection, reports HandshakeRequestMessage size, "
                "POSTs the session info to Albert drmHandshake only and lists response keys. No "
                "deviceActivation request and no filesystem changes.",
                [dry_field])
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, False
        # No inputs: iso_verify, adb_info, fastboot_info, device_info, guides
        return {}, False, spec.requires_confirmation

    # ------------------------------------------------------------ plan preview
    @staticmethod
    def _redact_inputs(inputs: dict[str, str]) -> dict[str, str]:
        return {k: ("<redacted>" if k.lower() == "unlock_code" else v) for k, v in inputs.items()}

    def _plan_preview_lines(self, spec: OperationSpec, inputs: dict[str, str]) -> list[str]:
        key = (self.plugin.id, spec.id)
        if key == ("qualcomm", "edl_flash_package"):
            try:
                ctx = OperationContext(plugin=self.plugin.id, operation=spec.id,
                                       input=dict(inputs), settings=self.settings)
                resolver = getattr(self.plugin, "_resolve_package", None)
                if not callable(resolver):
                    return []
                candidate, loader_path, patch_path = resolver(ctx)
                plan = build_flash_plan(candidate.rawprogram, patch_path or None,
                                        package_root=candidate.package_dir, loader=loader_path)
            except Exception as exc:
                return ["Offline plan validation could not be completed:",
                        f"  {exc}", "", "Inputs: " + json.dumps(self._redact_inputs(inputs), indent=2)]
            lines = [
                f"Package folder: {candidate.package_dir}",
                f"rawprogram XML: {candidate.rawprogram}",
                f"patch XML: {patch_path or '(none)'}",
                f"Firehose loader: {loader_path or '(none — required only if device is in Sahara mode)'}",
                f"Operations: {plan.program_count} program, {plan.patch_count} patch, {plan.erase_count} erase; "
                f"total program bytes: {plan.total_bytes}",
                f"Risk flags: {', '.join(plan.risk_flags) if plan.risk_flags else 'none'}",
                f"GPT replacement entries: {'yes' if plan.gpt_replace else 'no'}",
            ]
            if plan.warnings:
                lines.append("Warnings:")
                lines.extend(f"  - {w}" for w in plan.warnings)
            lines.append("")
            lines.append("Operations:")
            shown = plan.ops[:80]
            for op in shown:
                if op.kind == "program":
                    start = op.start_sector_int if op.start_sector_int is not None else op.start_sector
                    src = f"fill=0x{op.fill_value:08X}" if op.fill_value is not None else op.filename
                    lines.append(f"  program  LUN{op.lun}  {op.label:20} start={start} "
                                 f"sectors={op.num_sectors} bytes={op.byte_count} src={src}")
                elif op.kind == "patch":
                    lines.append(f"  patch    LUN{op.lun}  start={op.start_sector} offset={op.byte_offset} "
                                 f"size={op.size_in_bytes} value={op.value}")
                else:
                    lines.append(f"  erase    LUN{op.lun}  {op.label:20} start={op.start_sector} "
                                 f"sectors={op.num_sectors}")
            if len(plan.ops) > len(shown):
                lines.append(f"  ... {len(plan.ops) - len(shown)} more operations")
            lines.append("")
            lines.append("Note: live device geometry/GPT bounds and sector size are validated again after connecting, "
                         "before any write.")
            return lines

        if key == ("qualcomm", "edl_flash_partition"):
            return [
                f"Partition: {inputs.get('partition', 'boot')} (LUN: {inputs.get('lun', 'auto') or 'auto'})",
                f"Image: {inputs.get('image', '')}",
                f"Loader: {inputs.get('loader', '') or '(none — Firehose mode only)'}",
                f"Storage type: {inputs.get('memory', 'auto') or 'auto'}",
                f"Backup existing partition: {'no (SKIPPED)' if inputs.get('skip_backup') == '1' else 'yes'}",
                f"Read-back verify: {'no' if inputs.get('verify') == '0' else 'yes'}",
                f"Reset after flash: {'yes' if inputs.get('reset') == '1' else 'no'}",
                "Note: partition bounds and image size are validated against the live GPT after connecting.",
            ]

        if key == ("qualcomm", "edl_frp_erase"):
            manual = ""
            if inputs.get("start_sector") and inputs.get("num_sectors"):
                manual = f" (manual range start={inputs['start_sector']} sectors={inputs['num_sectors']})"
            return [
                f"Target partition: {inputs.get('partition', 'frp')} (LUN: {inputs.get('lun', 'auto') or 'auto'}){manual}",
                f"Loader: {inputs.get('loader', '') or '(none — Firehose mode only)'}",
                f"Backup before erase: {'no (SKIPPED)' if inputs.get('skip_backup') == '1' else 'yes'}",
                f"Read-back blank check: {'no' if inputs.get('verify') == '0' else 'yes'}",
                f"Power reset after erase: {'yes' if inputs.get('reset') == '1' else 'no'}",
            ]

        if key == ("qualcomm", "fastboot_frp_erase"):
            return [f"Fastboot device serial: {inputs.get('serial', '') or '(first detected)'}",
                    "Command: fastboot erase frp",
                    "Note: locked bootloaders will reject this command; the device message is reported."]

        if key == ("qualcomm", "fastboot_flash_partition"):
            return [f"Fastboot device serial: {inputs.get('serial', '') or '(first detected)'}",
                    f"Partition: {inputs.get('partition', '')}",
                    f"Image: {inputs.get('image', '')}",
                    f"Slot: {inputs.get('slot', '') or '(default)'}",
                    "Note: requires an unlocked bootloader."]

        if key == ("qualcomm", "fastboot_unlock"):
            return [f"Fastboot/ADB device serial: {inputs.get('serial', '') or '(first detected)'}",
                    f"Method: {inputs.get('method', 'auto')}",
                    f"Legacy unlock code supplied: {'yes (hidden)' if inputs.get('unlock_code') else 'no'}",
                    "Commands: flashing unlock; then legacy oem unlock [code]. Userdata may be wiped; "
                    "the device screen prompt is awaited. No code/token is generated or bypassed."]

        if key == ("mediatek", "mtk_write_partition"):
            return [
                f"Partition: {inputs.get('partition', '')}",
                f"Image: {inputs.get('image', '')}",
                f"Download Agent: {inputs.get('da', '')} @ {inputs.get('da_addr', '')}",
                f"Backup existing partition: {'no (SKIPPED)' if inputs.get('skip_backup') == '1' else 'yes'}",
                f"Backup folder: {inputs.get('backup_dir', '') or '(default)'}",
                f"Read-back verify: {'no' if inputs.get('verify') == '0' else 'yes'}",
                "Note: SLA/DAA/auth-protected targets are refused; partition bounds are validated against the live GPT "
                "after connecting.",
            ]
        return []

    def _open_apple_flow(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.banner.show_message(
                "An operation is already running on this page. Wait for it to finish or cancel it first.",
                "warning")
            return
        from turboflash.ui.apple_flow import AppleJailbreakDialog

        dialog = AppleJailbreakDialog(self, self.plugin, self.settings, self.audit)
        dialog.exec()

    # ------------------------------------------------------------ run flow
    def _on_run(self, spec: OperationSpec) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.banner.show_message("An operation is already running. Wait for it to finish or click Cancel.", "warning")
            self._append_log("Another operation is still running. Wait for it to finish or cancel.")
            return
        collected = self._collect_inputs(spec)
        if collected is None:
            return
        inputs, dry_run, needs_confirm = collected
        shown_inputs = self._redact_inputs(inputs)
        if needs_confirm:
            preview = self._plan_preview_lines(spec, inputs)
            if preview and not show_plan_preview(self, spec.title, preview):
                self._append_log("Cancelled by user at plan preview.")
                return
        if needs_confirm and not confirm_operation(self, spec, f"Inputs: {shown_inputs}" if shown_inputs else ""):
            self._append_log("Cancelled by user before execution.")
            return
        if spec.id != "usb_write" and (spec.requires_confirmation or spec.risk != RiskLevel.SAFE):
            inputs["confirm"] = "CONFIRM"

        self._append_log("")
        self._append_log(f"━━━ {spec.title} ━━━" + ("  [DRY RUN]" if dry_run else "") + f"  {time.strftime('%H:%M:%S')}")
        self.banner.show_message(f"Running: {spec.title}…", "info")
        self.progress.setValue(0)
        self.status_label.setText("Running…")
        self.cancel_btn.setEnabled(True)
        for card in self.cards:
            card.run_btn.setEnabled(False)

        worker = OperationWorker(self.plugin, spec.id, inputs, dry_run, self.settings, self.audit, self)
        worker.progress.connect(self._on_progress)
        worker.log.connect(self._append_log)
        worker.finished_result.connect(lambda result, s=spec, w=worker: self._on_done(s, result, w))
        self.worker = worker
        worker.start()

    def _cancel(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.worker.cancel()
            self._append_log("Cancellation requested (stops at the next safe checkpoint).")
            self.status_label.setText("Cancelling…")

    def _on_progress(self, percent: int, message: str) -> None:
        self.progress.setValue(percent)
        if message:
            self.status_label.setText(message)

    def _append_log(self, line: str) -> None:
        self.log_view.appendPlainText(str(line))

    def _on_done(self, spec: OperationSpec, result: OperationResult, worker: OperationWorker) -> None:
        self.progress.setValue(100 if result.ok else self.progress.value())
        self.status_label.setText("Done" if result.ok else "Failed")
        self.cancel_btn.setEnabled(False)
        for card in self.cards:
            card.run_btn.setEnabled(True)
        banner_text = result.message if len(result.message) <= 260 else result.message[:257] + "…"
        self.banner.show_message(("Success: " if result.ok else "Failed: ") + banner_text,
                                 "success" if result.ok else "error")
        self._append_log(("OK: " if result.ok else "FAILED: ") + result.message)
        if result.data.get("guide"):
            self._append_log("")
            self._append_log(result.data["guide"])
        else:
            try:
                rendered = json.dumps(result.data, indent=2, ensure_ascii=False, default=_json_default)
            except Exception:
                rendered = str(result.data)
            self._append_log("")
            self._append_log(rendered)
        try:
            worker.wait(500)
        except Exception:
            pass
        worker.deleteLater()
        if self.worker is worker:
            self.worker = None
        self.operation_finished.emit(self.plugin.id, result.ok, result.message)

    def _copy_log(self) -> None:
        QGuiApplication.clipboard().setText(self.log_view.toPlainText())
        self.banner.show_message("Activity log copied to clipboard.", "info")

    def _save_log(self) -> None:
        default = f"turboflash_{self.plugin.id}_{time.strftime('%Y%m%d_%H%M%S')}.log"
        path, _ = QFileDialog.getSaveFileName(self, "Save activity log", default, "Log files (*.log *.txt);;All files (*.*)")
        if not path:
            return
        try:
            Path(path).write_text(self.log_view.toPlainText(), encoding="utf-8")
            self.banner.show_message(f"Activity log saved to {path}", "success")
        except OSError as exc:
            self.banner.show_message(f"Could not save log: {exc}", "error")

    def _clear_log(self) -> None:
        self.log_view.clear()
        self.banner.hide()

    def shutdown(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(1500)


# ===========================================================================
# Dashboard
# ===========================================================================

def source_health(settings: Settings) -> list[dict[str, Any]]:
    dll_dirs = settings.usb_dll_dirs()
    items: list[tuple[str, Path | None, str, bool]] = [
        ("Apple ramdisk folder", Path(settings.apple_ramdisk_dir), "dir", True),
        ("Apple tools folder", Path(settings.apple_tools_dir), "dir", True),
        ("bootra1n ISO", Path(settings.bootra1n_iso), "file", True),
        ("libusb DLL folder", Path(dll_dirs[0]) if dll_dirs else None, "dir", False),
    ]
    out = []
    for label, path, kind, core in items:
        exists = path is not None and (path.is_dir() if kind == "dir" else path.is_file())
        out.append({"label": label, "path": str(path) if path is not None else "", "exists": exists,
                    "core": core, "kind": kind})
    return out


class PlatformCard(QFrame):
    def __init__(self, pid: str, name: str, blurb: str, on_open, on_scan, parent=None):
        super().__init__(parent)
        self.pid = pid
        self._last_summaries: list[DeviceSummary] | None = None
        self._scanning = False
        self._scan_frame_index = 0
        self._scan_frames = ("◐", "◓", "◑", "◒")
        self._scan_timer = QTimer(self)
        self._scan_timer.setInterval(120)
        self._scan_timer.timeout.connect(self._tick_scan)
        self.setObjectName("platformCard")
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.setMinimumHeight(160)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 11, 12, 10)
        layout.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        top.addWidget(ThemeIcon(PLUGIN_ICONS.get(pid, "device"), 34, 19, "accent", "iconBoxSmall"))
        title = QLabel(name)
        title.setObjectName("sectionTitle")
        top.addWidget(title)
        top.addStretch(1)
        self.capability_badge = platform_capability_badge(pid)
        top.addWidget(self.capability_badge, 0, Qt.AlignVCenter)
        layout.addLayout(top)

        summary = QLabel(blurb)
        summary.setObjectName("platformSummary")
        summary.setWordWrap(True)
        summary.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        layout.addWidget(summary)

        self.capability_chips = platform_capability_chips(pid)
        layout.addWidget(self.capability_chips)

        variants_text = supported_variants_summary(pid)
        model_count = PLATFORM_MODEL_COUNTS.get(pid, 0)
        self.variants_label = QPushButton(f"{model_count}+ documented models")
        self.variants_label.setObjectName("variantLinkButton")
        self.variants_label.setCursor(Qt.PointingHandCursor)
        self.variants_label.setFlat(True)
        self.variants_label.setToolTip(variants_text)
        self.variants_label.setAccessibleName(f"Open {name} module for documented models")
        self.variants_label.clicked.connect(lambda: on_open(pid))
        layout.addWidget(self.variants_label, 0, Qt.AlignLeft)
        layout.addStretch(1)

        footer = QHBoxLayout()
        footer.setContentsMargins(0, 0, 0, 0)
        footer.setSpacing(6)
        self.status_dot = QLabel("●")
        self.status_dot.setObjectName("platformStatusDot")
        self.status_label = QLabel("Not scanned")
        self.status_label.setObjectName("platformStatus")
        self.scan_btn = IconButton("Scan", "refresh", color_role="text_soft", icon_size=13)
        self.scan_btn.setObjectName("ghostButton")
        self.scan_btn.setToolTip(f"Scan {name} for connected devices")
        self.scan_btn.clicked.connect(lambda: on_scan(pid))
        self.open_btn = QPushButton("Open →")
        self.open_btn.setObjectName("platformOpenButton")
        self.open_btn.setCursor(Qt.PointingHandCursor)
        self.open_btn.clicked.connect(lambda: on_open(pid))
        footer.addWidget(self.status_dot)
        footer.addWidget(self.status_label, 1)
        footer.addWidget(self.scan_btn)
        footer.addWidget(self.open_btn)
        layout.addLayout(footer)
        theme_changed.connect(self.apply_theme)
        self.apply_theme()

    def _apply_status(self, text: str, color: str, dot_color: str, tooltip: str = "") -> None:
        self.status_label.setText(text)
        self.status_label.setStyleSheet(f"color: {color}; font-weight: 600;")
        self.status_dot.setStyleSheet(f"color: {dot_color}; font-size: 8pt;")
        self.status_label.setToolTip(tooltip)
        self.status_dot.setToolTip(tooltip)

    def _show_idle(self) -> None:
        theme = current_theme()
        self._apply_status("Not scanned", theme.text_muted, theme.text_disabled)

    def _show_no_device(self) -> None:
        theme = current_theme()
        self._apply_status("No device found", theme.text_muted, theme.text_disabled)

    def set_scanning(self, scanning: bool = True) -> None:
        self._scanning = bool(scanning)
        self.scan_btn.setEnabled(not scanning)
        if scanning:
            self._scan_frame_index = 0
            self._scan_timer.start()
            theme = current_theme()
            self._apply_status(f"{self._scan_frames[0]} Scanning...", theme.accent, theme.accent)
        else:
            self._scan_timer.stop()
            if self._last_summaries is None:
                self._show_idle()
            else:
                self.set_summaries(self._last_summaries)

    def _tick_scan(self) -> None:
        if not self._scanning:
            return
        self._scan_frame_index = (self._scan_frame_index + 1) % len(self._scan_frames)
        theme = current_theme()
        frame = self._scan_frames[self._scan_frame_index]
        self._apply_status(f"{frame} Scanning...", theme.accent, theme.accent)

    def set_summaries(self, summaries: list[DeviceSummary]) -> None:
        self._last_summaries = list(summaries)
        self._scanning = False
        self._scan_timer.stop()
        self.scan_btn.setEnabled(True)
        theme = current_theme()
        if not summaries:
            self._show_no_device()
            return
        real = [s for s in summaries if s.mode != DeviceMode.NONE]
        if not real:
            self._show_no_device()
            return
        first = real[0]
        count = len(real)
        plural = "" if count == 1 else "s"
        mode_label = first.mode.value.upper()
        extra = f" (+{count - 1} more)" if count > 1 else ""
        detail = f"{mode_label} · {first.summary}{extra}"
        self._apply_status(f"{count} device{plural} connected · {mode_label}{extra}",
                           theme.good, theme.good, tooltip=detail)

    def apply_theme(self, _key: str = "") -> None:
        if self._scanning:
            self._tick_scan()
        elif self._last_summaries is not None:
            self.set_summaries(self._last_summaries)
        else:
            self._show_idle()
        self.style().unpolish(self)
        self.style().polish(self)


def _clear_layout(layout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        if widget is not None:
            widget.deleteLater()


class EnvironmentTable(QWidget):
    """Reusable structured Environment diagnostics table (Dashboard and Settings)."""

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setObjectName("environmentTable")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 2)
        self.summary_label = QLabel("")
        self.summary_label.setObjectName("opHint")
        header.addWidget(self.summary_label, 1)
        self.feedback_label = QLabel("")
        self.feedback_label.setObjectName("opHint")
        self.feedback_label.setAccessibleName("Path action status")
        header.addWidget(self.feedback_label, 0, Qt.AlignRight)
        layout.addLayout(header)
        self._rows_layout = QVBoxLayout()
        self._rows_layout.setContentsMargins(0, 0, 0, 0)
        self._rows_layout.setSpacing(4)
        layout.addLayout(self._rows_layout)
        self.rows: list[dict[str, Any]] = []

    def _copy_path(self, text: str) -> None:
        if not text:
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
            self.feedback_label.setText(f"Copied: {text}")
            self.feedback_label.setToolTip(text)

    def _open_path(self, text: str) -> None:
        if not text:
            return
        path = Path(text)
        target: Path | None = None
        if path.is_dir():
            target = path
        elif path.is_file():
            target = path.parent
        elif path.parent.is_dir():
            target = path.parent
        if target is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))
            self.feedback_label.setText(f"Opened: {target}")
        else:
            self.feedback_label.setText("Path not found")

    def _make_action_buttons(self, path_text: str) -> QWidget:
        wrap = QWidget()
        wrap.setObjectName("envActionsWrap")
        wrap.setStyleSheet("background: transparent;")
        row = QHBoxLayout(wrap)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(4)
        copy_btn = IconButton("", "copy", color_role="text_soft", icon_size=14)
        copy_btn.setObjectName("iconActionButton")
        copy_btn.setFixedSize(28, 25)
        copy_btn.setToolTip("Copy local path" if path_text else "No path configured")
        copy_btn.setAccessibleName("Copy local path")
        copy_btn.setEnabled(bool(path_text))
        copy_btn.clicked.connect(lambda: self._copy_path(path_text))
        open_btn = IconButton("", "folder", color_role="text_soft", icon_size=14)
        open_btn.setObjectName("iconActionButton")
        open_btn.setFixedSize(28, 25)
        open_btn.setToolTip("Open folder" if path_text else "No path configured")
        open_btn.setAccessibleName("Open folder")
        open_btn.setEnabled(bool(path_text))
        open_btn.clicked.connect(lambda: self._open_path(path_text))
        row.addWidget(copy_btn)
        row.addWidget(open_btn)
        return wrap

    def set_items(self, items: list[dict[str, Any]]) -> None:
        _clear_layout(self._rows_layout)
        self.rows.clear()
        header = QFrame()
        header.setObjectName("envHeaderRow")
        hrow = QHBoxLayout(header)
        hrow.setContentsMargins(8, 2, 8, 2)
        hrow.setSpacing(10)
        for title, width in (("Status", 90), ("Module", 160), ("Local path", 0), ("Actions", 66)):
            lbl = QLabel(title.upper())
            lbl.setObjectName("envHeader")
            if width:
                lbl.setFixedWidth(width)
            hrow.addWidget(lbl, 0 if width else 1)
        self._rows_layout.addWidget(header)
        for item in items:
            path_text = str(item.get("path") or "")
            row = QFrame()
            row.setObjectName("envRow")
            rlay = QHBoxLayout(row)
            rlay.setContentsMargins(8, 5, 8, 5)
            rlay.setSpacing(10)
            status_wrap = QWidget()
            status_wrap.setObjectName("envCellWrap")
            status_wrap.setStyleSheet("background: transparent;")
            status_wrap.setFixedWidth(90)
            slay = QHBoxLayout(status_wrap)
            slay.setContentsMargins(0, 0, 0, 0)
            if item["exists"]:
                badge = Badge("Found", "ok")
            elif item["core"]:
                badge = Badge("Missing", "danger")
            else:
                badge = Badge("Optional", "info")
            slay.addWidget(badge)
            slay.addStretch(1)
            rlay.addWidget(status_wrap)
            name = QLabel(str(item["label"]))
            name.setObjectName("envModule")
            name.setFixedWidth(160)
            name.setToolTip(str(item["label"]))
            rlay.addWidget(name)
            path_label = QLabel(path_text or "(not configured)")
            path_label.setObjectName("envPath")
            path_label.setWordWrap(True)
            path_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
            path_label.setToolTip(path_text or "No path configured")
            rlay.addWidget(path_label, 1)
            rlay.addWidget(self._make_action_buttons(path_text))
            self._rows_layout.addWidget(row)
            self.rows.append({"item": item, "row": row, "path_label": path_label, "badge": badge})
        if not items:
            self.feedback_label.setText("No source paths configured")


class DashboardPage(QWidget):
    def __init__(self, pages: dict[str, PluginPage], settings: Settings, audit: AuditLogger,
                 open_page_cb, open_settings_cb, open_audit_cb, open_help_cb, parent=None):
        super().__init__(parent)
        self.pages = pages
        self.settings = settings
        self.audit = audit
        self.open_page_cb = open_page_cb
        self.open_settings_cb = open_settings_cb
        self.open_audit_cb = open_audit_cb
        self.open_help_cb = open_help_cb
        self._summaries: dict[str, list[DeviceSummary]] = {}
        self.platform_cards: dict[str, PlatformCard] = {}
        self.env_rows: list[dict[str, Any]] = []
        self._search_query = ""
        self._search_field = "All fields"

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(self.scroll)
        content = QWidget()
        self.scroll.setWidget(content)
        root = QVBoxLayout(content)
        root.setContentsMargins(22, 12, 22, 16)
        root.setSpacing(8)

        header = QHBoxLayout()
        title_col = QVBoxLayout()
        title_col.setSpacing(0)
        title = QLabel("Dashboard")
        title.setObjectName("pageTitle")
        title_col.addWidget(title)
        sub = QLabel("Unified workspace for multi-brand and chipset device servicing.")
        sub.setObjectName("pageSubtitle")
        self.subtitle_label = sub
        title_col.addWidget(sub)
        header.addLayout(title_col, 1)
        self.refresh_btn = IconButton("Scan all devices", "refresh", color_role="primary_ink", icon_size=15)
        self.refresh_btn.setToolTip("Scan all platforms for connected devices")
        self.refresh_btn.clicked.connect(self.refresh_all)
        header.addWidget(self.refresh_btn)
        root.addLayout(header)

        # KPI strip
        stats = QHBoxLayout()
        stats.setSpacing(8)
        self.card_devices = StatCard("Connected devices", "smartphone", "accent")
        self.card_admin = StatCard("USB/EDL Writes", "shield", "green")
        self.card_sources = StatCard("Source health", "folder", "purple")
        self.card_sources.set_status_dot(True)
        self.card_sources.set_clickable(True, "Open Environment diagnostics")
        self.card_sources.clicked.connect(self._focus_environment)
        self.card_history = StatCard("Last activity", "clock", "warn")
        for c in (self.card_devices, self.card_admin, self.card_sources, self.card_history):
            stats.addWidget(c, 1)
        root.addLayout(stats)
        self._recount()
        self._update_admin_card()

        self.safety_callout = Callout(
            "Owner-authorized servicing only. FRP/activation work is limited to devices you own or are "
            "authorized to repair; destructive actions require confirmation and are written to the audit log.",
            "info", compact=True)
        root.addWidget(self.safety_callout)

        # Core platforms
        sec = QLabel("Core platforms")
        sec.setObjectName("sectionTitle")
        root.addWidget(sec)
        grid = QGridLayout()
        grid.setSpacing(9)
        for col, pid in enumerate(CORE_PLUGIN_IDS):
            page = self.pages[pid]
            card = PlatformCard(pid, page.plugin.name,
                                PLATFORM_SUMMARIES.get(pid, page.plugin.description),
                                self.open_page_cb, self._scan_one)
            self.platform_cards[pid] = card
            grid.addWidget(card, 0, col)
            grid.setColumnStretch(col, 1)
        root.addLayout(grid)

        # Additional chipset/brand scaffolds
        sec2 = QLabel("Additional chipsets & brands")
        sec2.setObjectName("sectionTitle")
        root.addWidget(sec2)
        extra_grid = QGridLayout()
        extra_grid.setSpacing(9)
        for col, pid in enumerate(EXTRA_PLUGIN_IDS):
            page = self.pages[pid]
            card = PlatformCard(pid, page.plugin.name,
                                PLATFORM_SUMMARIES.get(pid, page.plugin.description),
                                self.open_page_cb, self._scan_one)
            self.platform_cards[pid] = card
            extra_grid.addWidget(card, 0, col)
            extra_grid.setColumnStretch(col, 1)
        root.addLayout(extra_grid)
        self.no_search_results_label = QLabel("No platforms or operations match the current search.")
        self.no_search_results_label.setObjectName("opHint")
        self.no_search_results_label.setAlignment(Qt.AlignCenter)
        self.no_search_results_label.setWordWrap(True)
        self.no_search_results_label.setVisible(False)
        root.addWidget(self.no_search_results_label)

        # Environment diagnostics (full width, structured rows)
        self.env_card, _env_outer, env_body = _section_card(
            "Environment",
            "Local source paths are checked on this PC. Copy a path or open its folder below; edit paths in Settings.")
        self.env_card.setFocusPolicy(Qt.StrongFocus)
        self.env_table = EnvironmentTable()
        self.env_label = self.env_table.summary_label
        self.env_feedback_label = self.env_table.feedback_label
        self.env_rows = self.env_table.rows
        env_body.addWidget(self.env_table)
        root.addWidget(self.env_card)
        root.addStretch(1)

        theme_changed.connect(self.apply_theme)
        self.refresh_source_health()
        self.refresh_history()

    def apply_theme(self, _key: str = "") -> None:
        self.refresh_source_health()
        self.refresh_history()

    def set_search_filter(self, query: str, field: str = "All fields") -> int:
        """Show only platform cards matching the global search; return match count."""
        self._search_query = query or ""
        self._search_field = field or "All fields"
        if not self._search_query.strip():
            for card in self.platform_cards.values():
                card.setVisible(True)
            self.no_search_results_label.setVisible(False)
            return len(self.platform_cards)
        matched = 0
        for pid, card in self.platform_cards.items():
            page = self.pages[pid]
            ok = plugin_matches(
                pid, page.plugin.name, page.plugin.description,
                page.plugin.operations(), self._search_query, self._search_field)
            card.setVisible(ok)
            if ok:
                matched += 1
        if matched:
            self.no_search_results_label.setVisible(False)
        else:
            self.no_search_results_label.setText(
                f"No platforms or operations match “{self._search_query.strip()}” in {self._search_field.lower()}.")
            self.no_search_results_label.setVisible(True)
        return matched

    # ------------------------------------------------------------ helpers
    def _update_admin_card(self) -> None:
        admin = is_admin()
        if admin:
            self.card_admin.set_value(
                "Enabled", "Driver switching, EDL and raw USB access available", "ok")
            self.card_admin.setToolTip("USB/EDL Writes: Enabled")
        else:
            self.card_admin.set_value(
                "Limited", "Run as Administrator to enable USB/EDL writes and driver switching", "warn")
            self.card_admin.setToolTip("USB/EDL Writes: Limited")

    def _history_relative(self, stamp: datetime | None) -> str:
        if stamp is None:
            return "Just now"
        seconds = max(0, int((datetime.now() - stamp).total_seconds()))
        if seconds < 45:
            return "Just now"
        if seconds < 3600:
            return f"{max(1, seconds // 60)}m ago"
        if seconds < 86400:
            return f"{seconds // 3600}h ago"
        return stamp.strftime("%b %d")

    def refresh_history(self) -> None:
        lines = self.audit.tail(1)
        if lines:
            last = lines[-1]
            match = re.match(
                r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s*\[[^\]]+\]\s*(.*)$", last)
            stamp: datetime | None = None
            if match:
                try:
                    stamp = datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
                except ValueError:
                    stamp = None
                clock = match.group(1)[11:]
                message = match.group(2)
            else:
                clock = time.strftime("%H:%M:%S")
                message = last
            # Strip an optional [scope] prefix while keeping the human-readable message.
            if message.startswith("[") and "] " in message:
                message = message.split("] ", 1)[1]
            short = message if len(message) <= 68 else message[:65] + "..."
            self.card_history.set_value(f"{clock} · {self._history_relative(stamp)}", short, "ok")
            self.card_history.setToolTip(last)
        else:
            self.card_history.set_value("—", "No operations logged yet", "")
            self.card_history.setToolTip("")

    def _copy_env_path(self, text: str) -> None:
        self.env_table._copy_path(text)

    def _open_env_path(self, text: str) -> None:
        self.env_table._open_path(text)

    def _make_env_action_buttons(self, path_text: str) -> QWidget:
        return self.env_table._make_action_buttons(path_text)

    def _rebuild_environment_table(self, items: list[dict[str, Any]]) -> None:
        self.env_table.set_items(items)
        self.env_rows = self.env_table.rows

    def refresh_source_health(self) -> None:
        items = source_health(self.settings)
        core = [i for i in items if i["core"]]
        ok = sum(1 for i in core if i["exists"])
        missing = [i["label"] for i in core if not i["exists"]]
        state = "ok" if not missing else ("warn" if ok >= 3 else "error")
        self.card_sources.set_value(
            f"{ok}/{len(core)}",
            "All core sources found" if not missing else "Missing: " + ", ".join(missing[:2]),
            state)
        self.card_sources.set_status_dot(True)
        self.env_label.setText(
            f"{ok}/{len(core)} core source paths found" if not missing
            else f"{ok}/{len(core)} core source paths found · missing: " + ", ".join(missing))
        self.env_table.set_items(items)
        self.env_rows = self.env_table.rows

    def _focus_environment(self) -> None:
        self.scroll.ensureWidgetVisible(self.env_card, 24, 24)
        self.env_card.setFocus(Qt.FocusReason.OtherFocusReason)

    def _recount(self) -> None:
        total = 0
        parts = []
        for pid in self.pages:
            real = [s for s in self._summaries.get(pid, []) if s.mode != DeviceMode.NONE]
            total += len(real)
            if real:
                parts.append(f"{self.pages[pid].plugin.name}: {len(real)}")
        if total:
            self.card_devices.set_value(str(total), ", ".join(parts), "ok")
        else:
            self.card_devices.set_value("0", "No USB devices detected", "")

    def _scan_one(self, pid: str) -> None:
        card = self.platform_cards.get(pid)
        if card is not None:
            card.set_scanning(True)
        QApplication.processEvents()
        page = self.pages[pid]
        try:
            summaries = page.refresh_devices()
            self.update_summary(pid, summaries)
            self.refresh_history()
        finally:
            if card is not None and card._scanning:
                card.set_summaries(self._summaries.get(pid, []))

    def refresh_all(self) -> None:
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Scanning...")
        for card in self.platform_cards.values():
            card.set_scanning(True)
        QApplication.setOverrideCursor(Qt.WaitCursor)
        QApplication.processEvents()
        try:
            for pid, page in self.pages.items():
                summaries = page.refresh_devices()
                self.update_summary(pid, summaries)
            self.refresh_source_health()
            self.refresh_history()
        finally:
            for pid, card in self.platform_cards.items():
                if card._scanning:
                    card.set_summaries(self._summaries.get(pid, []))
            QApplication.restoreOverrideCursor()
            self.refresh_btn.setEnabled(True)
            self.refresh_btn.setText("Scan all devices")
        self._recount()

    def update_summary(self, plugin_id: str, summaries: list[DeviceSummary]) -> None:
        self._summaries[plugin_id] = summaries
        card = self.platform_cards.get(plugin_id)
        if card is not None:
            card.set_summaries(summaries)
        self._recount()

    def _verify_iso(self) -> None:
        page = self.pages["apple"]
        self.open_page_cb("apple")
        page._on_run(page.plugin.spec("iso_verify"))

# ===========================================================================
# Audit log
# ===========================================================================

class AuditPage(QWidget):
    def __init__(self, audit: AuditLogger, parent=None):
        super().__init__(parent)
        self.audit = audit
        self._raw_lines: list[str] = []
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 18)
        root.setSpacing(10)

        header = QHBoxLayout()
        header.addWidget(ThemeIcon("log", 40, 21, "accent", "iconBox"))
        tc = QVBoxLayout()
        tc.setSpacing(1)
        title = QLabel("Audit log")
        title.setObjectName("pageTitle")
        tc.addWidget(title)
        self.path_label = QLabel("")
        self.path_label.setObjectName("pageSubtitle")
        self.path_label.setWordWrap(True)
        tc.addWidget(self.path_label)
        header.addLayout(tc, 1)
        root.addLayout(header)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter log entries…")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.textChanged.connect(self._apply_filter)
        toolbar.addWidget(self.search_edit, 1)
        self.level_combo = QComboBox()
        self.level_combo.addItems(["All levels", *AUDIT_LEVELS])
        self.level_combo.currentIndexChanged.connect(self._apply_filter)
        toolbar.addWidget(self.level_combo)
        for text, icon_name, slot in (("Refresh", "refresh", self.refresh),
                                      ("Copy", "copy", self._copy),
                                      ("Open folder", "folder", self._open_folder)):
            b = IconButton(text, icon_name, color_role="text_soft", icon_size=14)
            b.setObjectName("ghostButton")
            b.clicked.connect(slot)
            toolbar.addWidget(b)
        root.addLayout(toolbar)

        self.level_legend = QLabel("")
        self.level_legend.setTextFormat(Qt.RichText)
        self.level_legend.setObjectName("opHint")
        root.addWidget(self.level_legend)
        theme_changed.connect(self._update_level_legend)
        self._update_level_legend()

        self.count_label = QLabel("")
        self.count_label.setObjectName("opHint")
        root.addWidget(self.count_label)

        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setObjectName("logView")
        self.highlighter = AuditLogHighlighter(self.view.document())
        root.addWidget(self.view, 1)
        self.refresh()

    def _update_level_legend(self, _key: str = "") -> None:
        palette = audit_level_palette()
        parts = []
        for level in AUDIT_LEVELS:
            style = palette.get(level, {})
            color = html.escape(str(style.get("color") or current_theme().text))
            weight = "; font-weight:700" if style.get("bold") else ""
            parts.append(f'<span style="color:{color}{weight};">● {level}</span>')
        self.level_legend.setText("&nbsp;&nbsp;&nbsp;".join(parts))

    def refresh(self) -> None:
        self._raw_lines = self.audit.tail(2000)
        self._apply_filter()
        self.path_label.setText(
            f"File: {self.audit.current_file or 'not written yet'}   •   Folder: {self.audit.log_dir or 'in-memory only'}")

    def _apply_filter(self) -> None:
        query = self.search_edit.text().strip().lower()
        level = self.level_combo.currentText()
        lines = []
        for line in self._raw_lines:
            if level != "All levels" and parse_audit_level(line) != level:
                continue
            if query and query not in line.lower():
                continue
            lines.append(line)
        self.view.setPlainText("\n".join(lines) if lines else "No audit entries match the current filter.")
        self.count_label.setText(f"Showing {len(lines)} of {len(self._raw_lines)} loaded entries")

    def _copy(self) -> None:
        QGuiApplication.clipboard().setText(self.view.toPlainText())

    def _open_folder(self) -> None:
        folder = self.audit.log_dir or default_log_dir()
        try:
            folder.mkdir(parents=True, exist_ok=True)
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))
        except OSError:
            pass


class AuditLogPanel(QWidget):
    """Compact colored, dockable audit log viewer for the right-side dock."""

    def __init__(self, audit: AuditLogger, open_audit_cb=None, parent=None):
        super().__init__(parent)
        self.audit = audit
        self.open_audit_cb = open_audit_cb
        self._raw_lines: list[str] = []
        self.setObjectName("auditDockPanel")
        root = QVBoxLayout(self)
        root.setContentsMargins(8, 8, 8, 8)
        root.setSpacing(6)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(6)
        self.level_combo = QComboBox()
        self.level_combo.addItems(["All levels", *AUDIT_LEVELS])
        self.level_combo.setToolTip("Filter audit entries by level.")
        self.level_combo.currentIndexChanged.connect(self._apply_filter)
        toolbar.addWidget(self.level_combo)
        self.count_label = QLabel("")
        self.count_label.setObjectName("opHint")
        toolbar.addWidget(self.count_label)
        toolbar.addStretch(1)
        copy_btn = IconButton("Copy", "copy", color_role="text_soft", icon_size=13)
        copy_btn.setObjectName("ghostButton")
        copy_btn.clicked.connect(self._copy)
        toolbar.addWidget(copy_btn)
        if self.open_audit_cb is not None:
            open_btn = IconButton("Open", "chevron_right", color_role="text_soft", icon_size=13)
            open_btn.setObjectName("ghostButton")
            open_btn.setToolTip("Open the full Audit Log page")
            open_btn.clicked.connect(self.open_audit_cb)
            toolbar.addWidget(open_btn)
        root.addLayout(toolbar)

        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setMaximumBlockCount(2000)
        self.view.setObjectName("logView")
        self.view.setPlaceholderText("Audit log entries will appear here.")
        self.highlighter = AuditLogHighlighter(self.view.document())
        root.addWidget(self.view, 1)
        self.refresh()

    def refresh(self) -> None:
        self._raw_lines = self.audit.tail(500)
        self._apply_filter()

    def _apply_filter(self, *_args) -> None:
        level = self.level_combo.currentText()
        lines = [
            line for line in self._raw_lines
            if level == "All levels" or parse_audit_level(line) == level
        ]
        self.view.setPlainText("\n".join(lines) if lines else "No audit entries match the current filter.")
        self.count_label.setText(f"{len(lines)} entries")
        cursor = self.view.textCursor()
        cursor.movePosition(QTextCursor.End)
        self.view.setTextCursor(cursor)
        self.view.ensureCursorVisible()

    def _copy(self) -> None:
        QGuiApplication.clipboard().setText(self.view.toPlainText())


# ===========================================================================
# Settings
# ===========================================================================

class PathRow(QWidget):
    def __init__(self, label: str, value: str, kind: str = "dir", hint: str = "", optional: bool = False, parent=None):
        super().__init__(parent)
        self.kind = kind
        self.optional = optional
        self.label_text = label
        row = QVBoxLayout(self)
        row.setContentsMargins(0, 2, 0, 2)
        row.setSpacing(3)
        top = QHBoxLayout()
        top.setSpacing(8)
        name = QLabel(label)
        name.setObjectName("fieldLabel")
        top.addWidget(name)
        if hint:
            h = QLabel(hint)
            h.setObjectName("opHint")
            h.setWordWrap(True)
            top.addWidget(h, 1)
        else:
            top.addStretch(1)
        self.status_badge = Badge("Optional" if optional else "Missing", "info" if optional else "danger")
        self.status_icon = self.status_badge
        top.addWidget(self.status_badge, 0, Qt.AlignVCenter)
        row.addLayout(top)
        line = QHBoxLayout()
        line.setSpacing(6)
        self.edit = QLineEdit(value)
        self.edit.setPlaceholderText("(not set)")
        self.edit.setClearButtonEnabled(True)
        self.edit.setAccessibleName(f"{label} path")
        self.edit.textChanged.connect(self._update_status)
        self.copy_btn = IconButton("", "copy", color_role="text_soft", icon_size=14)
        self.copy_btn.setObjectName("iconActionButton")
        self.copy_btn.setFixedSize(28, 25)
        self.copy_btn.setToolTip("Copy local path")
        self.copy_btn.setAccessibleName(f"Copy {label} path")
        self.copy_btn.clicked.connect(self._copy_path)
        self.open_btn = IconButton("", "folder", color_role="text_soft", icon_size=14)
        self.open_btn.setObjectName("iconActionButton")
        self.open_btn.setFixedSize(28, 25)
        self.open_btn.setToolTip("Open folder")
        self.open_btn.setAccessibleName(f"Open {label} folder")
        self.open_btn.clicked.connect(self._open_path)
        self.browse_btn = QPushButton("Browse…")
        self.browse_btn.setObjectName("ghostButton")
        self.browse_btn.setCursor(Qt.PointingHandCursor)
        self.browse_btn.setAccessibleName(f"Browse {label}")
        self.browse_btn.clicked.connect(self._browse)
        line.addWidget(self.edit, 1)
        line.addWidget(self.copy_btn)
        line.addWidget(self.open_btn)
        line.addWidget(self.browse_btn)
        row.addLayout(line)
        theme_changed.connect(self._update_status)
        self._update_status()

    def _set_badge(self, text: str, kind: str, tooltip: str) -> None:
        names = {"danger": "badgeDanger", "warn": "badgeWarn", "info": "badgeInfo", "ok": "badgeOk"}
        self.status_badge.setText(text)
        self.status_badge.setObjectName(names.get(kind, "badgeInfo"))
        self.status_badge.setToolTip(tooltip)
        self.status_badge.style().unpolish(self.status_badge)
        self.status_badge.style().polish(self.status_badge)

    def _browse(self) -> None:
        start = self.edit.text().strip() or str(Path.home())
        if self.kind == "dir":
            path = QFileDialog.getExistingDirectory(self, "Select folder", start)
        else:
            path, _ = QFileDialog.getOpenFileName(self, "Select file", start, "All files (*.*)")
        if path:
            self.edit.setText(path)

    def _copy_path(self) -> None:
        text = self.value()
        if not text:
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
            self.copy_btn.setToolTip("Copied local path")

    def _open_path(self) -> None:
        text = self.value()
        if not text:
            return
        path = Path(text)
        target: Path | None = None
        if path.is_dir():
            target = path
        elif path.is_file():
            target = path.parent
        elif path.parent.is_dir():
            target = path.parent
        if target is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(target)))
            self.open_btn.setToolTip("Opened folder")
        else:
            self.open_btn.setToolTip("Path not found")

    def _update_status(self, _key: str = "") -> None:
        text = self.value()
        configured = bool(text)
        self.copy_btn.setEnabled(configured)
        self.open_btn.setEnabled(configured)
        if not configured:
            self.copy_btn.setToolTip("No path configured")
            self.open_btn.setToolTip("No path configured")
            if self.optional:
                self._set_badge("Optional", "info",
                                "Optional — not set (a default or dialog value will be used)")
            else:
                self._set_badge("Missing", "danger", "Path not set")
            return
        exists = Path(text).is_dir() if self.kind == "dir" else Path(text).exists()
        if exists:
            self._set_badge("Found", "ok", "Path found")
        else:
            self._set_badge("Missing", "danger", "Path not found")

    def value(self) -> str:
        return self.edit.text().strip().strip('"')

    def set_value(self, value: str) -> None:
        self.edit.setText(value or "")

class SettingsPage(QWidget):
    settings_saved = Signal()

    def __init__(self, settings: Settings, audit: AuditLogger | None = None, parent=None):
        super().__init__(parent)
        self.settings = settings
        self.audit = audit
        self._path_rows: dict[str, PathRow] = {}
        self._syncing = False
        self._build_ui()
        self.reload_fields()
        theme_changed.connect(self._refresh_theme_styles)

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 16)
        root.setSpacing(10)

        header = QHBoxLayout()
        header.addWidget(ThemeIcon("settings", 40, 21, "accent", "iconBox"))
        tc = QVBoxLayout()
        tc.setSpacing(1)
        title = QLabel("Settings")
        title.setObjectName("pageTitle")
        tc.addWidget(title)
        sub = QLabel("Tool paths, platform defaults, safety options and advanced behavior. Saved to your per-user config file; manifest defaults stay untouched.")
        sub.setObjectName("pageSubtitle")
        sub.setWordWrap(True)
        tc.addWidget(sub)
        header.addLayout(tc, 1)
        root.addLayout(header)

        self.banner = ToastBanner()
        root.addWidget(self.banner)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        root.addWidget(scroll, 1)
        content = QWidget()
        scroll.setWidget(content)
        body = QVBoxLayout(content)
        body.setContentsMargins(0, 0, 6, 8)
        body.setSpacing(10)

        # Appearance
        card, _o, b = _section_card(
            "Appearance",
            "Switch between the default orange/purple Matrix Mode theme, the original dark workspace, and a bright light theme. Changes preview immediately and are saved with settings.")
        theme_form = QGridLayout()
        theme_form.setHorizontalSpacing(12)
        theme_form.setVerticalSpacing(8)
        theme_label = QLabel("Color theme")
        theme_label.setObjectName("fieldLabel")
        theme_form.addWidget(theme_label, 0, 0)
        self.theme_combo = QComboBox()
        for theme in theme_choices():
            self.theme_combo.addItem(theme.label, theme.key)
        self.theme_combo.currentIndexChanged.connect(self._on_theme_selected)
        theme_form.addWidget(self.theme_combo, 0, 1)
        theme_form.setColumnStretch(1, 1)
        b.addLayout(theme_form)
        self.theme_hint = QLabel("")
        self.theme_hint.setObjectName("opHint")
        self.theme_hint.setWordWrap(True)
        b.addWidget(self.theme_hint)
        body.addWidget(card)

        # General
        card, _o, b = _section_card("General & safety", "Behavior shared by all platform pages.")
        self.chk_auto_refresh = QCheckBox("Automatically scan for devices when opening a platform page")
        self.chk_dry_run = QCheckBox("Enable “Preview only (dry run)” by default for risky operations")
        self.chk_confirm_close = QCheckBox("Ask before closing while an operation is running")
        for c in (self.chk_auto_refresh, self.chk_dry_run, self.chk_confirm_close):
            b.addWidget(c)
        body.addWidget(card)

        # Source paths
        card, _o, b = _section_card(
            "Source & optional user paths",
            "Apple device, DFU/recovery, AFC, diagnostics, installation and activation operations are native Python. "
            "No external helper folders are required; only optional user-supplied images/tools are listed here.")
        self._add_path(b, "apple_ramdisk_dir",
                       "Apple ramdisk images folder (<ProductType>/*.img4, optional)",
                       "dir", hint="default: %LOCALAPPDATA%\\TurboFlash\\ramdisks (user-supplied firmware images)",
                       optional=True)
        self._add_path(b, "apple_tools_dir", "Apple jailbreak/sideload tools folder (PlumeSign/primepwn)",
                       "dir", hint="default: %LOCALAPPDATA%\\TurboFlash\\apple_tools", optional=True)
        self._add_path(b, "patched_plist_dir", "Patched plist override folder (<ProductType>/<BuildVersion>)",
                       "dir", hint="optional — blank uses the bundled hacktiv8 corpus", optional=True)
        self._add_path(b, "_edl_dll_dir", "libusb DLL folder (EDL/MediaTek/Unisoc/Fastboot/ADB)", "dir", hint="optional", optional=True)
        self._add_path(b, "_sprd_dll_dir", "libusb DLL folder (for Unisoc USB)", "dir", hint="optional", optional=True)
        body.addWidget(card)

        # Environment diagnostics (same structured table pattern as Dashboard)
        card, _o, b = _section_card(
            "Environment diagnostics",
            "Read-only snapshot of local source paths using the same status badges and Copy / Open Folder actions as the Dashboard. Edit paths above, then Save to refresh.")
        self.env_table = EnvironmentTable()
        b.addWidget(self.env_table)
        body.addWidget(card)

        # Samsung
        card, _o, b = _section_card("Samsung", "Defaults for modem AT operations.")
        form = QGridLayout()
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(8)
        form.addWidget(QLabel("Default COM port"), 0, 0)
        self.samsung_port_edit = QLineEdit()
        self.samsung_port_edit.setPlaceholderText("Auto-detect (e.g. COM9)")
        form.addWidget(self.samsung_port_edit, 0, 1)
        form.addWidget(QLabel("AT response wait (ms)"), 1, 0)
        self.samsung_wait_spin = QSpinBox()
        self.samsung_wait_spin.setRange(300, 5000)
        self.samsung_wait_spin.setSingleStep(100)
        form.addWidget(self.samsung_wait_spin, 1, 1)
        form.setColumnStretch(1, 1)
        b.addLayout(form)
        body.addWidget(card)

        # Qualcomm EDL
        card, _o, b = _section_card("Qualcomm EDL / Firehose", "Defaults for the native Sahara + Firehose client.")
        self._add_path(b, "_edl_loader", "Default Firehose loader", "file", hint="optional — file or folder can be typed in the dialog", optional=True)
        self._path_rows["_edl_loader"].kind = "any"
        form = QGridLayout()
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(8)
        form.addWidget(QLabel("Storage type"), 0, 0)
        self.edl_memory_combo = QComboBox()
        self.edl_memory_combo.addItems(["auto", "emmc", "ufs"])
        form.addWidget(self.edl_memory_combo, 0, 1)
        form.setColumnStretch(1, 1)
        b.addLayout(form)
        self.chk_edl_verify = QCheckBox("Read back erased sectors after FRP erase (recommended)")
        self.chk_edl_reset = QCheckBox("Send Firehose power reset after FRP erase by default")
        b.addWidget(self.chk_edl_verify)
        b.addWidget(self.chk_edl_reset)
        self._add_path(b, "_edl_backup_dir", "FRP backup folder", "dir", hint="blank = backups/edl in the project folder", optional=True)
        body.addWidget(card)

        # MediaTek BROM / PreLoader / DA scaffold
        card, _o, b = _section_card(
            "MediaTek BROM/PreLoader/DA (experimental scaffold)",
            "Defaults for the clean-room BROM handshake and Download Agent scaffold. Vendor DA files are user-supplied and never bundled.")
        self._add_path(b, "_mtk_da_path", "Default Download Agent (DA) file", "file",
                       hint="optional — user-supplied DA file (no vendor binary bundled)", optional=True)
        self._add_path(b, "_mtk_backup_dir", "MediaTek backup folder", "dir",
                       hint="blank = backups/mtk in the project folder", optional=True)
        self._add_path(b, "_mtk_dll_dir", "libusb DLL folder (for BROM/DA USB)", "dir", hint="optional", optional=True)
        mtk_form = QGridLayout()
        mtk_form.setHorizontalSpacing(12)
        mtk_form.setVerticalSpacing(8)
        mtk_form.addWidget(QLabel("Default DA load address"), 0, 0)
        self.mtk_da_addr_edit = QLineEdit()
        self.mtk_da_addr_edit.setPlaceholderText("e.g. 0x40000000")
        mtk_form.addWidget(self.mtk_da_addr_edit, 0, 1)
        mtk_form.setColumnStretch(1, 1)
        b.addLayout(mtk_form)
        body.addWidget(card)

        # Apple
        card, _o, b = _section_card("Apple", "Normal mode, checkm8 SSH ramdisk, jailbreak/sideload, DFU handling and bootra1n media.")
        self._add_path(b, "_bootra1n_iso", "bootra1n ISO file", "file")
        pin = QLabel(f"Pinned SHA-256: {self.settings.bootra1n_sha256}")
        pin.setObjectName("opHint")
        pin.setWordWrap(True)
        pin.setTextInteractionFlags(Qt.TextSelectableByMouse)
        b.addWidget(pin)
        form = QGridLayout()
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(8)
        form.addWidget(QLabel("Default SSH port"), 0, 0)
        self.ssh_port_spin = QSpinBox()
        self.ssh_port_spin.setRange(1024, 65535)
        form.addWidget(self.ssh_port_spin, 0, 1)
        form.addWidget(QLabel("Wait for DFU (seconds)"), 1, 0)
        self.wait_dfu_spin = QSpinBox()
        self.wait_dfu_spin.setRange(30, 600)
        form.addWidget(self.wait_dfu_spin, 1, 1)
        form.addWidget(QLabel("SSH boot timeout (seconds)"), 2, 0)
        self.boot_timeout_spin = QSpinBox()
        self.boot_timeout_spin.setRange(30, 600)
        form.addWidget(self.boot_timeout_spin, 2, 1)
        form.addWidget(QLabel("Activation service base URL"), 3, 0)
        self.apple_server_edit = QLineEdit()
        self.apple_server_edit.setPlaceholderText("https://.../")
        form.addWidget(self.apple_server_edit, 3, 1)
        form.addWidget(QLabel("Post-reboot wait (seconds)"), 4, 0)
        self.apple_reboot_wait_spin = QSpinBox()
        self.apple_reboot_wait_spin.setRange(0, 600)
        form.addWidget(self.apple_reboot_wait_spin, 4, 1)
        form.addWidget(QLabel("IC-Info local backend port"), 5, 0)
        self.apple_ic_info_port_spin = QSpinBox()
        self.apple_ic_info_port_spin.setRange(1, 65535)
        form.addWidget(self.apple_ic_info_port_spin, 5, 1)
        form.setColumnStretch(1, 1)
        b.addLayout(form)
        self._add_path(b, "_apple_ic_info_file", "Default IC-Info.sisv / activation_record.plist override",
                       "file", hint="optional - blank uses the bundled static sliver record", optional=True)
        self.helper_status = QLabel("")
        self.helper_status.setWordWrap(True)
        self.helper_status.setTextFormat(Qt.RichText)
        self.helper_status.setObjectName("opHint")
        b.addWidget(self.helper_status)
        self.apple_driver_label = QLabel("")
        self.apple_driver_label.setWordWrap(True)
        self.apple_driver_label.setObjectName("opHint")
        b.addWidget(self.apple_driver_label)
        body.addWidget(card)

        # Trusted helpers
        card, _o, b = _section_card("Trusted helpers",
                                    "Optional external helper SHA-256 pins from manifests/tool_hashes.toml. Native Apple, ADB, Fastboot, Qualcomm and MediaTek backends need no external helper binaries; runtime-fetched tools are verified against pinned hashes in code. Files are hashed locally; nothing is uploaded.")
        self.chk_allow_unverified_helpers = QCheckBox("Allow unverified helper hashes (only if you intentionally updated a helper — not recommended)")
        b.addWidget(self.chk_allow_unverified_helpers)
        self.trust_status = QLabel("")
        self.trust_status.setWordWrap(True)
        self.trust_status.setTextFormat(Qt.RichText)
        self.trust_status.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.trust_status.setObjectName("opHint")
        b.addWidget(self.trust_status)
        row_trust = QHBoxLayout()
        verify_btn = IconButton("Re-check helper hashes", "shield", icon_size=14)
        verify_btn.setObjectName("ghostButton")
        verify_btn.clicked.connect(self._refresh_trust_status)
        row_trust.addWidget(verify_btn)
        row_trust.addStretch(1)
        b.addLayout(row_trust)
        body.addWidget(card)

        # Diagnostics / files
        card, _o, b = _section_card("Configuration & maintenance", "Where TurboFlash stores settings and logs.")
        self.config_label = QLabel("")
        self.config_label.setWordWrap(True)
        self.config_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.config_label.setObjectName("opHint")
        b.addWidget(self.config_label)
        row = QHBoxLayout()
        open_cfg = IconButton("Open config folder", "folder", icon_size=14)
        open_cfg.setObjectName("ghostButton")
        open_cfg.clicked.connect(self._open_config_folder)
        reset_btn = IconButton("Reset to manifest defaults", "trash", icon_size=14)
        reset_btn.setObjectName("ghostButton")
        reset_btn.clicked.connect(self._reset_defaults)
        reload_btn = IconButton("Reload from disk", "refresh", icon_size=14)
        reload_btn.setObjectName("ghostButton")
        reload_btn.clicked.connect(self._reload_from_disk)
        row.addWidget(open_cfg)
        row.addWidget(reload_btn)
        row.addStretch(1)
        row.addWidget(reset_btn)
        b.addLayout(row)
        body.addWidget(card)
        body.addStretch(1)

        footer = QHBoxLayout()
        footer.setSpacing(8)
        self.dirty_label = QLabel("")
        self.dirty_label.setObjectName("opHint")
        footer.addWidget(self.dirty_label, 1)
        self.save_btn = IconButton("Save settings", "check", color_role="primary_ink", icon_size=15)
        self.save_btn.setCursor(Qt.PointingHandCursor)
        self.save_btn.clicked.connect(self.save)
        footer.addWidget(self.save_btn)
        root.addLayout(footer)

        # Helper/tool status updates when relevant paths change
        for key in ("apple_ramdisk_dir", "apple_tools_dir"):
            if key in self._path_rows:
                self._path_rows[key].edit.textChanged.connect(self._refresh_helper_status)

    def _add_path(self, layout: QVBoxLayout, key: str, label: str, kind: str, hint: str = "", optional: bool = False) -> None:
        row = PathRow(label, "", kind, hint, optional=optional)
        self._path_rows[key] = row
        layout.addWidget(row)

    # --------------------------------------------------------------- data
    def reload_fields(self) -> None:
        self._syncing = True
        try:
            s = self.settings
            theme_key = normalize_theme(str(s.adv("theme", DEFAULT_THEME) or DEFAULT_THEME))
            theme_idx = self.theme_combo.findData(theme_key)
            if theme_idx >= 0:
                self.theme_combo.setCurrentIndex(theme_idx)
            for key, row in self._path_rows.items():
                if key == "_edl_loader":
                    row.set_value(str(s.adv("edl_loader", "") or ""))
                elif key == "_edl_backup_dir":
                    row.set_value(str(s.adv("edl_backup_dir", "") or ""))
                elif key == "_edl_dll_dir":
                    row.set_value(str(s.adv("edl_dll_dir", "") or ""))
                elif key == "_mtk_da_path":
                    row.set_value(str(s.adv("mtk_da_path", "") or ""))
                elif key == "_mtk_backup_dir":
                    row.set_value(str(s.adv("mtk_backup_dir", "") or ""))
                elif key == "_mtk_dll_dir":
                    row.set_value(str(s.adv("mtk_dll_dir", "") or ""))
                elif key == "_sprd_dll_dir":
                    row.set_value(str(s.adv("sprd_dll_dir", "") or ""))
                elif key == "_apple_ic_info_file":
                    row.set_value(str(s.adv("apple_ic_info_file", "") or ""))
                elif key == "_bootra1n_iso":
                    row.set_value(s.bootra1n_iso)
                else:
                    row.set_value(s.paths.get(key, ""))
            self.chk_auto_refresh.setChecked(s.adv_bool("auto_refresh_on_open", True))
            self.chk_dry_run.setChecked(s.adv_bool("dry_run_default", False))
            self.chk_confirm_close.setChecked(s.adv_bool("confirm_close_running", True))
            self.chk_allow_unverified_helpers.setChecked(s.adv_bool("allow_unverified_helpers", False))
            self.samsung_port_edit.setText(str(s.adv("samsung_default_port", "") or ""))
            self.samsung_wait_spin.setValue(s.adv_int("samsung_at_wait_ms", 1500))
            mem = str(s.adv("edl_memory", "auto") or "auto")
            self.edl_memory_combo.setCurrentText(mem if mem in ("auto", "emmc", "ufs") else "auto")
            self.chk_edl_verify.setChecked(s.adv_bool("edl_verify", True))
            self.chk_edl_reset.setChecked(s.adv_bool("edl_reset_after_erase", False))
            self.mtk_da_addr_edit.setText(str(s.adv("mtk_da_addr", "") or ""))
            self.ssh_port_spin.setValue(s.adv_int("apple_ssh_port", 2222))
            self.wait_dfu_spin.setValue(s.adv_int("apple_wait_dfu", 180))
            self.boot_timeout_spin.setValue(s.adv_int("apple_boot_timeout", 150))
            self.apple_server_edit.setText(str(s.adv("apple_activation_server", "http://127.0.0.1:18080/") or ""))
            self.apple_reboot_wait_spin.setValue(s.adv_int("apple_reboot_wait", 90))
            self.apple_ic_info_port_spin.setValue(s.adv_int("apple_ic_info_port", 18080))
            cfg_path = s.user_config_path or str(default_user_config_path())
            self.config_label.setText(
                f"User config: {cfg_path}\nManifest: {s.manifest_path or 'built-in defaults'}\n"
                f"Audit logs: {(self.audit.log_dir if self.audit else default_log_dir())}")
            self._refresh_helper_status()
            self._refresh_apple_driver_label()
            self._refresh_trust_status()
            self._refresh_theme_hint()
            self._refresh_environment_table()
            self.dirty_label.setText("")
        finally:
            self._syncing = False

    def _on_theme_selected(self, _index: int = 0) -> None:
        if self._syncing:
            return
        key = self.theme_combo.currentData()
        self._refresh_theme_hint()
        if key:
            apply_theme(QApplication.instance(), str(key))

    def _refresh_theme_hint(self) -> None:
        key = normalize_theme(str(self.theme_combo.currentData() or DEFAULT_THEME))
        from turboflash.ui.themes import get_theme
        self.theme_hint.setText(get_theme(key).description)

    def _refresh_theme_styles(self, _key: str = "") -> None:
        self._refresh_helper_status()
        self._refresh_apple_driver_label()
        self._refresh_trust_status()
        self._refresh_theme_hint()
        self._refresh_environment_table()

    def _refresh_environment_table(self) -> None:
        items = source_health(self.settings)
        core = [i for i in items if i["core"]]
        ok = sum(1 for i in core if i["exists"])
        missing = [i["label"] for i in core if not i["exists"]]
        self.env_table.summary_label.setText(
            f"{ok}/{len(core)} core source paths found" if not missing
            else f"{ok}/{len(core)} core source paths found · missing: " + ", ".join(missing))
        self.env_table.set_items(items)

    def _refresh_apple_driver_label(self) -> None:
        theme = current_theme()
        try:
            st = get_apple_dfu_driver_status()
        except Exception as exc:
            self.apple_driver_label.setText(f"DFU driver status unavailable: {exc}")
            return
        if st.get("libusbk_staged"):
            self.apple_driver_label.setText(
                f"DFU driver: <span style='color:{theme.good};'>ready</span> — libusbK package staged "
                f"({html.escape(Path(st.get('published_inf', '')).name)})."
                + (" DFU device currently bound to " + html.escape(st.get('dfu_service', '') or 'unknown') if st.get("dfu_present") else " No DFU device connected."))
            self.apple_driver_label.setTextFormat(Qt.RichText)
        else:
            self.apple_driver_label.setText(
                f"DFU driver: <span style='color:{theme.warn};'>not staged</span> — run Apple → “Prepare Apple DFU driver (libusbK)” once.")
            self.apple_driver_label.setTextFormat(Qt.RichText)

    def _refresh_trust_status(self) -> None:
        theme = current_theme()
        statuses = verify_all_helpers(self.settings)
        rows = []
        problems = 0
        for st in statuses:
            if st.state == "ok":
                color, icon = theme.good, "✓"
            elif st.state == "mismatch-warn":
                color, icon = theme.warn, "⚠"
                problems += 1
            elif st.state == "unpinned":
                color, icon = theme.text_dim, "?"
            else:
                color, icon = (theme.warn if st.mode == "warn" else theme.bad), "✗"
                problems += 1
            extra = ""
            if st.state in {"mismatch-warn", "mismatch-block", "missing"}:
                extra = f" — {html.escape(st.issue)}"
            rows.append(
                f"<div style='margin:2px 0;'><span style='color:{color}; font-weight:700;'>{icon} {html.escape(st.label)}</span> "
                f"<span style='color:{theme.text_dim};'>[{html.escape(st.mode)}]</span> "
                f"<span style='color:{theme.text_subtle};'>{html.escape(st.path)}{extra}</span></div>")
        if not statuses:
            summary = (f"<span style='color:{theme.good};'>Native Apple backend active: "
                       "no external helper binaries are pinned or required.</span>")
        else:
            summary = (f"<span style='color:{theme.good};'>All {len(statuses)} pinned helpers verified.</span>"
                       if problems == 0 else
                       f"<span style='color:{theme.warn};'>{problems} helper issue(s) detected - inspect below.</span>")
        self.trust_status.setText(summary + "".join(rows))

    def _refresh_helper_status(self) -> None:
        theme = current_theme()
        temp = Settings(paths=dict(self.settings.paths), bootra1n=dict(self.settings.bootra1n),
                        advanced=dict(self.settings.advanced))
        if "apple_ramdisk_dir" in self._path_rows:
            temp.paths["apple_ramdisk_dir"] = self._path_rows["apple_ramdisk_dir"].value()
        if "apple_tools_dir" in self._path_rows:
            temp.paths["apple_tools_dir"] = self._path_rows["apple_tools_dir"].value()
        items = [
            ("USB DFU/recovery", True), ("usbmux/lockdown", True), ("AFC", True),
            ("diagnostics", True), ("installation_proxy", True), ("mobileactivation", True),
            ("PlumeSign", bool(temp.apple_plumesign_path)),
            ("primepwn", bool(temp.apple_primepwn_path)),
            ("ramdisk images", Path(temp.apple_ramdisk_dir).is_dir()),
        ]
        parts = []
        for label, ok in items:
            color = theme.good if ok else theme.warn
            parts.append(f'<span style="color:{color};">&#10003;</span> {html.escape(label)}')
        self.helper_status.setText("Apple backends/tools: " + "&nbsp;&nbsp; ".join(parts))

    def collect(self) -> dict[str, Any]:
        return {
            "paths": {k: row.value() for k, row in self._path_rows.items() if not k.startswith("_")},
            "loader": self._path_rows["_edl_loader"].value(),
            "backup_dir": self._path_rows["_edl_backup_dir"].value(),
            "dll_dir": self._path_rows["_edl_dll_dir"].value(),
            "mtk_da_path": self._path_rows["_mtk_da_path"].value(),
            "mtk_backup_dir": self._path_rows["_mtk_backup_dir"].value(),
            "mtk_dll_dir": self._path_rows["_mtk_dll_dir"].value(),
            "sprd_dll_dir": self._path_rows["_sprd_dll_dir"].value(),
            "apple_ic_info_file": self._path_rows["_apple_ic_info_file"].value(),
            "mtk_da_addr": self.mtk_da_addr_edit.text().strip(),
            "iso": self._path_rows["_bootra1n_iso"].value(),
            "auto_refresh": self.chk_auto_refresh.isChecked(),
            "dry_run": self.chk_dry_run.isChecked(),
            "confirm_close": self.chk_confirm_close.isChecked(),
            "allow_unverified_helpers": self.chk_allow_unverified_helpers.isChecked(),
            "samsung_port": self.samsung_port_edit.text().strip(),
            "samsung_wait": self.samsung_wait_spin.value(),
            "theme": normalize_theme(str(self.theme_combo.currentData() or DEFAULT_THEME)),
            "edl_memory": self.edl_memory_combo.currentText(),
            "edl_verify": self.chk_edl_verify.isChecked(),
            "edl_reset": self.chk_edl_reset.isChecked(),
            "ssh_port": self.ssh_port_spin.value(),
            "wait_dfu": self.wait_dfu_spin.value(),
            "boot_timeout": self.boot_timeout_spin.value(),
            "apple_server": self.apple_server_edit.text().strip(),
            "apple_reboot_wait": self.apple_reboot_wait_spin.value(),
            "apple_ic_info_port": self.apple_ic_info_port_spin.value(),
        }

    def save(self) -> bool:
        data = self.collect()
        if not data["iso"]:
            self.banner.show_message("Cannot save: bootra1n ISO path is empty.", "error")
            return False
        s = self.settings
        for key, value in data["paths"].items():
            s.paths[key] = value
        s.bootra1n["iso"] = data["iso"]
        s.set_adv("auto_refresh_on_open", data["auto_refresh"])
        s.set_adv("dry_run_default", data["dry_run"])
        s.set_adv("confirm_close_running", data["confirm_close"])
        s.set_adv("allow_unverified_helpers", data["allow_unverified_helpers"])
        s.set_adv("theme", data["theme"])
        s.set_adv("samsung_default_port", data["samsung_port"])
        s.set_adv("samsung_at_wait_ms", int(data["samsung_wait"]))
        s.set_adv("edl_loader", data["loader"])
        s.set_adv("edl_memory", data["edl_memory"])
        s.set_adv("edl_backup_dir", data["backup_dir"])
        s.set_adv("edl_verify", data["edl_verify"])
        s.set_adv("edl_reset_after_erase", data["edl_reset"])
        s.set_adv("edl_dll_dir", data["dll_dir"])
        s.set_adv("mtk_da_path", data["mtk_da_path"])
        s.set_adv("mtk_da_addr", data["mtk_da_addr"])
        s.set_adv("mtk_backup_dir", data["mtk_backup_dir"])
        s.set_adv("mtk_dll_dir", data["mtk_dll_dir"])
        s.set_adv("sprd_dll_dir", data["sprd_dll_dir"])
        s.set_adv("apple_ic_info_file", data["apple_ic_info_file"])
        s.set_adv("apple_ic_info_port", int(data["apple_ic_info_port"]))
        s.set_adv("apple_ssh_port", int(data["ssh_port"]))
        s.set_adv("apple_wait_dfu", int(data["wait_dfu"]))
        s.set_adv("apple_boot_timeout", int(data["boot_timeout"]))
        s.set_adv("apple_activation_server", data["apple_server"])
        s.set_adv("apple_reboot_wait", int(data["apple_reboot_wait"]))
        try:
            path = s.save_user_settings()
        except OSError as exc:
            self.banner.show_message(f"Could not save settings: {exc}", "error")
            return False
        self.reload_fields()
        apply_theme(QApplication.instance(), data["theme"])
        self.banner.show_message(f"Settings saved to {path}", "success")
        if self.audit:
            self.audit.write(f"Settings saved to {path}", "INFO", "settings")
        self.settings_saved.emit()
        return True

    def _open_config_folder(self) -> None:
        target = self.settings.user_config_path or str(default_user_config_path())
        folder = Path(target).parent
        try:
            folder.mkdir(parents=True, exist_ok=True)
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))
        except OSError:
            pass

    def _reset_defaults(self) -> None:
        if QMessageBox.question(self, "Reset settings",
                                "Delete your user settings overlay and restore manifest/built-in defaults?",
                                QMessageBox.Yes | QMessageBox.Cancel, QMessageBox.Cancel) != QMessageBox.Yes:
            return
        self.settings.reset_user_settings()
        self.reload_fields()
        apply_theme(QApplication.instance(), str(self.settings.adv("theme", DEFAULT_THEME)))
        self.banner.show_message("User settings reset to manifest/built-in defaults.", "warning")
        if self.audit:
            self.audit.write("User settings reset to defaults", "WARN", "settings")
        self.settings_saved.emit()

    def _reload_from_disk(self) -> None:
        fresh = load_settings(self.settings.manifest_path, self.settings.user_config_path or None)
        self.settings.paths = fresh.paths
        self.settings.bootra1n = fresh.bootra1n
        self.settings.advanced = fresh.advanced
        self.reload_fields()
        apply_theme(QApplication.instance(), str(self.settings.adv("theme", DEFAULT_THEME)))
        self.banner.show_message("Settings reloaded from disk.", "info")
        self.settings_saved.emit()


# ===========================================================================
# Help & safety
# ===========================================================================

class HelpPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        outer.addWidget(scroll)
        content = QWidget()
        scroll.setWidget(content)
        root = QVBoxLayout(content)
        root.setContentsMargins(24, 20, 24, 24)
        root.setSpacing(12)

        header = QHBoxLayout()
        header.addWidget(ThemeIcon("help", 40, 21, "accent", "iconBox"))
        tc = QVBoxLayout()
        tc.setSpacing(1)
        title = QLabel("Help & safety")
        title.setObjectName("pageTitle")
        tc.addWidget(title)
        sub = QLabel("Quick start, risk levels, platform checklists and troubleshooting.")
        sub.setObjectName("pageSubtitle")
        tc.addWidget(sub)
        header.addLayout(tc, 1)
        root.addLayout(header)

        sections = [
            ("Quick start", """
<ol style="margin-left:-20px;">
<li><b>Check Settings</b> — confirm optional local paths (Apple ramdisk folder, Apple tools cache, bootra1n ISO, Qualcomm/MediaTek loader files) and the theme.</li>
<li><b>Dashboard → Scan all devices</b> — see connected Samsung, Qualcomm, Apple and additional vendor devices at a glance.</li>
<li><b>Open a platform page</b> — read device info first; only run FRP/activation actions on devices you own or are authorized to repair.</li>
<li><b>Review the activity log</b> — copy or save it before closing if you need a record. Every operation is also written to the audit log.</li>
</ol>"""),
            ("Risk levels", ""),
            ("Samsung", """
<p><b>Detect:</b> a Samsung modem appears as <code>SAMSUNG Mobile USB Modem #N</code> on <code>COMx</code> (USB VID 04E8, PID 6860). ADB devices must be authorized on the phone.</p>
<p><b>Read info:</b> sends <code>AT</code> and <code>AT+DEVCONINFO</code> (experimental) and always shows the raw response.</p>
<p><b>Enable ADB:</b> sends the 7-command modem sequence recovered from unpacked UltimateSams.exe (function 0x72a088). After it finishes, check the phone screen and authorize USB debugging if prompted. This is experimental and model-dependent — verify on an authorized test device.</p>
<p><b>AT console:</b> advanced users only; every command is logged.</p>
<p><b>Unsupported flows:</b> other FRP variants are not implemented; the external UltimateSams fallback launcher has been removed. ADB uses the native USB ADB client with RSA authentication.</p>"""),
            ("Qualcomm", """
<p><b>ADB / Fastboot:</b> read info, reboot, or switch modes using native USB ADB/Fastboot (no external adb.exe/fastboot.exe). EDL entry tries the recovered Fastboot candidates <code>oem edl</code> → <code>oem reboot-edl</code> → <code>reboot-edl</code>.</p>
<p><b>EDL info / flashing:</b> requires a Qualcomm 9008 device with a WinUSB/libusb driver and, when the device is in Sahara mode, a matching signed vendor Firehose loader (<code>prog_firehose_ddr.elf</code> / <code>.mbn</code>). TurboFlash uploads the loader, configures eMMC/UFS, reads GPT and supports planned package/partition flashing and FRP erase.</p>
<p><b>Erase FRP partition:</b> locates <code>frp</code> in GPT (or use a manual start sector/count like QcFire's custom FRP Address/LUN), saves a backup to disk, sends the Firehose erase command, optionally reads back to verify blank and optionally resets. Requires typing <code>ERASE_FRP</code>.</p>
<p><b>Important:</b> SLA / Mi Auth / VIP loaders are not bypassed. If the loader only permits <code>nop</code>/<code>sig</code>, configure/erase will fail with a NAK. The external QcFire fallback launcher has been removed; unsupported vendor flows remain unimplemented.</p>"""),
            ("Apple", """
<p><b>Normal mode:</b> read model, iOS version, serial and activation state natively via usbmux/lockdown.</p>
<p><b>Activation / iCloud:</b> offline Mode B activation (<code>activation-bypass</code>) plus the local <code>icloud-fix</code> IC-Info.sisv backend; <code>activation-status</code> reports ActivationState and MobileGestalt ShouldHactivate.</p>
<p><b>Unlock flow (tr4mpass Path A / Path B):</b> <code>unlock-status</code> shows the read-only plan (chip, checkm8 vulnerability, auto/forced path, PWND state, cellular/WiFi signal). <code>unlock-flow</code> runs the owner-authorized pipeline: Path A (A5-A11 in DFU) native checkm8 exploit, PWND verify, iBSS/iBEC/DeviceTree/TrustCache/ramdisk upload + <code>bootx</code>, SSH rw mount/AFMI patch, patched <code>mobileactivationd</code> upload, activation record submit, AFC2 deletescript cleanup (Setup.app rename, purplebuddy, record/cache purge) and activation verification; Path B (A12+ in DFU) DFU_ABORT to recovery, serial PWND marker via iBoot <code>setenv</code>/<code>saveenv</code>, reboot to normal, signal detection, drmHandshake (offline local or online Albert), <code>CreateTunnel1ActivationInfoRequest</code>, A12+ record via <code>HandleActivationInfoWithSessionRequest</code>, deletescript cleanup and verification. <code>online-activate</code> is the tr4mpass <code>--activate-only</code> Albert flow; <code>probe-albert</code> dumps IngestBody + drmHandshake response keys without deviceActivation. All destructive operations require <code>CONFIRM</code> and support dry-run plans.</p>
<p><b>SSH ramdisk:</b> for checkm8-class devices (currently iPhone 6 / iPhone7,2 and iPad mini 2 / iPad4,4–4,6) in DFU mode. Run TurboFlash as Administrator. The native USB transport handles DFU/recovery transfers, uploads the ramdisk, starts a native usbmux SSH tunnel and waits for SSH (root/alpine). Do not unplug during the boot chain.</p>
<p><b>Jailbreak / sideload:</b> use <b>Open guided flow…</b> on the Apple page for the full owner-authorized workflow: verify activation → fetch SHA-256-pinned tools → prepare jailbreak (Dopamine v3.0.13 IPA for supported iOS 15+ devices, Carbon web in device Safari at <code>http://carbon.sep.lol/</code> for 32-bit iOS 8.0-9.3.6, or EverPwnage IPA sideload for iOS 7.x/alternatives) → detect Cydia or rootless <code>/var/jb</code> artifacts → install <code>iocaste untether</code> in Cydia (iOS 9.3.5/9.3.6; add repo <code>https://lukezgd.github.io/repo</code>, package <code>com.staturnz.iocaste</code>) → install OpenSSH → optionally install the pinned CydiaWebviewModifier deb over SSH. <code>jailbreak-status</code> reports Cydia/untether/OpenSSH and Dopamine/rootless artifacts; <code>deb-install</code> runs <code>dpkg -i</code> on a jailbroken device with OpenSSH (root/alpine). Sideloaded developer apps on iOS 9 can fail verification with <code>ApplicationVerificationFailed 0xe800800d</code> (MIS/online-auth device identity); use Carbon web instead.</p>
<p><b>DFU pwn handling:</b> <code>dfu-status</code> classifies CPID/family/PWND. A4-era devices use <code>dfu-pwn</code> (primepwn over USB); A5/A5X/A6 devices require external checkm8-a5 hardware (RP2040/Pi Pico, Arduino + USB Host Shield, or Wii a5mate) and are verified after reconnecting; <code>dfu-send-image</code> uploads iBSS/iBEC via primepwn once PWND is reported. A7+ uses the ramdisk-boot pwn-only flow.</p>
<p><b>Activation deactivate:</b> owner-authorized servicing only; sends <code>DeactivateRequest</code> natively to <code>com.apple.mobileactivationd</code> and never contacts remote activation services or handles credentials.</p>
<p><b>bootra1n USB writer:</b> verify the ISO (SHA-256 + hybrid MBR/ISO9660), select a physical USB disk, type <code>ERASE:&lt;disk number&gt;</code> or the disk serial, then write. Every volume on the disk is overwritten; use a disposable drive and make sure it is not your system/boot disk.</p>"""),
            ("Troubleshooting", """
<p><b>“No devices detected”</b> — check the cable/port, install the vendor USB driver, and on Android authorize the RSA prompt. On Windows, run as Administrator for driver switching and raw disk writes.</p>
<p><b>ADB shows “unauthorized”</b> — unlock the phone and accept the USB debugging prompt, then press Scan devices again.</p>
<p><b>EDL: “No Qualcomm EDL device found”</b> — the phone must be in 9008/EDL mode and bound to a WinUSB/libusb driver; check Device Manager. For Sahara mode, supply a loader; the folder shortcuts <code>prog*firehose*ddr*.elf/.mbn</code> are recognized.</p>
<p><b>EDL NAK / auth error</b> — the Firehose loader or device requires authentication (SLA/Mi Auth) or the loader is not signed for this model. TurboFlash does not bypass that.</p>
<p><b>SSH did not come up</b> — check the phone screen for USB/DFU errors; retry the ramdisk boot or use “Run ramdisk SSH command” after the device finishes booting.</p>"""),
            ("Safety, privacy & boundaries", """
<p>Only service devices you own or are authorized to repair. Keep FRP/partition backups until the device is verified working. Audit logs are stored in <code>%LOCALAPPDATA%\\TurboFlash\\logs</code>; FRP backups default to <code>backups\\edl</code> under the project folder.</p>
<p>TurboFlash does not bypass UMT dongle/online credits, QcFire's anti-tool checks, or EDL/Apple authentication. It does not redistribute vendor binaries, firmware, or ramdisk images. No external UMT/Hacktivator helper folders or fallback launchers are required; unsupported vendor-specific flows are not implemented.</p>"""),
        ]
        self._risk_label: QLabel | None = None
        for title_text, body_html in sections:
            card, _outer, body = _section_card(title_text)
            if title_text == "Risk levels":
                body_html = self._risk_html()
            lbl = QLabel(body_html)
            lbl.setWordWrap(True)
            lbl.setTextFormat(Qt.RichText)
            lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lbl.setObjectName("helpText")
            body.addWidget(lbl)
            if title_text == "Risk levels":
                self._risk_label = lbl
            root.addWidget(card)
        root.addStretch(1)
        theme_changed.connect(self.apply_theme)

    @staticmethod
    def _risk_html() -> str:
        theme = current_theme()
        return (
            f'<p><span style="color:{theme.good}; font-weight:700;">● SAFE</span> — read-only/local actions (info reads, scans, guides).</p>'
            f'<p><span style="color:{theme.warn}; font-weight:700;">● CAUTION</span> — changes device or helper state (reboots, AT/EDL commands, ramdisk boot, SSH commands).</p>'
            f'<p><span style="color:{theme.bad}; font-weight:700;">● DESTRUCTIVE</span> — erases data or alters media (FRP erase, activation deactivate, USB write). Requires a confirmation dialog; some also require a typed token such as <code>ERASE_FRP</code> or <code>ERASE:&lt;disk&gt;</code>.</p>'
            '<p>Use <b>Preview only (dry run)</b> in operation dialogs to validate inputs without touching hardware.</p>'
        )

    def apply_theme(self, _key: str = "") -> None:
        if self._risk_label is not None:
            self._risk_label.setText(self._risk_html())
