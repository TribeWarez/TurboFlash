"""Pages and widgets for the TurboFlash main window."""
from __future__ import annotations

import html
import json
import time
from pathlib import Path
from typing import Any

from PySide6.QtCore import QSize, Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QGuiApplication
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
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
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from turboflash.core.audit import AuditLogger, default_log_dir
from turboflash.core.models import (
    BackendKind,
    DeviceMode,
    DeviceSummary,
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
from turboflash.device.windows import get_apple_dfu_driver_status, is_admin
from turboflash.plugins.base import Plugin
from turboflash.plugins.registry import CORE_PLUGIN_IDS, EXTRA_PLUGIN_IDS
from turboflash.ui.dialogs import InputDialog, UsbWriteDialog, confirm_operation
from turboflash.ui.icons import make_icon, make_pixmap
from turboflash.ui.widgets import Badge, Callout, IconButton, StatCard, ToastBanner
from turboflash.ui.workers import OperationWorker

PLUGIN_ICONS = {
    "samsung": "smartphone", "qualcomm": "chip", "apple": "device",
    "mediatek": "zap", "unisoc": "layers", "xiaomi": "smartphone", "huawei": "signal",
}
EXTRA_VENDOR_IDS = set(EXTRA_PLUGIN_IDS)
MODE_COLORS = {
    DeviceMode.NONE: "#7d8da1", DeviceMode.UNKNOWN: "#9aa8ba", DeviceMode.NORMAL: "#3fb950",
    DeviceMode.ADB: "#3fb950", DeviceMode.FASTBOOT: "#58a6ff", DeviceMode.RECOVERY: "#d2a8ff",
    DeviceMode.SIDELOAD: "#ffb86b", DeviceMode.DOWNLOAD: "#ffb86b", DeviceMode.EDL: "#ff9e64",
    DeviceMode.DFU: "#d2a8ff", DeviceMode.APPLE_RECOVERY: "#d2a8ff",
}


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
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(12)

        if spec.backend == BackendKind.GUIDE:
            icon_name, color = "book", "#d2a8ff"
        elif spec.backend == BackendKind.EXTERNAL:
            icon_name, color = "external", "#79c0ff"
        elif spec.risk == RiskLevel.DESTRUCTIVE:
            icon_name, color = "alert", "#ff7b72"
        elif spec.risk == RiskLevel.CAUTION:
            icon_name, color = "alert", "#ffb86b"
        else:
            icon_name, color = "shield", "#58a6ff"
        icon_wrap = QLabel()
        icon_wrap.setFixedSize(36, 36)
        icon_wrap.setAlignment(Qt.AlignCenter)
        icon_wrap.setPixmap(make_pixmap(icon_name, color, 20))
        icon_wrap.setStyleSheet(
            f"background-color: {color}18; border: 1px solid {color}3d; border-radius: 9px;")
        layout.addWidget(icon_wrap, 0, Qt.AlignTop)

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
        self.run_btn.clicked.connect(lambda: self.on_run(self.spec))
        bottom.addWidget(self.run_btn)
        content.addLayout(bottom)
        layout.addLayout(content, 1)


class PluginPage(QWidget):
    operation_finished = Signal(str, bool, str)

    def __init__(self, plugin: Plugin, settings: Settings, audit: AuditLogger, parent=None):
        super().__init__(parent)
        self.plugin = plugin
        self.settings = settings
        self.audit = audit
        self.worker: OperationWorker | None = None
        self.cards: list[OperationCard] = []
        self._last_summaries: list[DeviceSummary] = []
        self._build_ui()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 16)
        root.setSpacing(10)

        header = QHBoxLayout()
        header.setSpacing(10)
        icon_box = QLabel()
        icon_box.setFixedSize(40, 40)
        icon_box.setAlignment(Qt.AlignCenter)
        icon_box.setPixmap(make_pixmap(PLUGIN_ICONS.get(self.plugin.id, "device"), "#58a6ff", 22))
        icon_box.setStyleSheet("background-color: #16283d; border: 1px solid #2a4a6b; border-radius: 10px;")
        header.addWidget(icon_box)
        titles = QVBoxLayout()
        titles.setSpacing(1)
        title = QLabel(self.plugin.name)
        title.setObjectName("pageTitle")
        titles.addWidget(title)
        desc = QLabel(self.plugin.description)
        desc.setWordWrap(True)
        desc.setObjectName("pageSubtitle")
        titles.addWidget(desc)
        header.addLayout(titles, 1)
        root.addLayout(header)

        self.banner = ToastBanner()
        root.addWidget(self.banner)

        # Device status card
        device_card = QFrame()
        device_card.setObjectName("card")
        dl = QVBoxLayout(device_card)
        dl.setContentsMargins(14, 11, 14, 12)
        dl.setSpacing(6)
        top = QHBoxLayout()
        dtitle = QLabel("Device status")
        dtitle.setObjectName("sectionTitle")
        top.addWidget(dtitle)
        self.last_scan_label = QLabel("")
        self.last_scan_label.setObjectName("opHint")
        top.addWidget(self.last_scan_label)
        top.addStretch(1)
        self.refresh_btn = IconButton("Scan devices", "refresh", color="#ffffff", icon_size=15)
        self.refresh_btn.setToolTip("Scan for connected devices (F5)")
        self.refresh_btn.clicked.connect(self.refresh_devices)
        top.addWidget(self.refresh_btn)
        dl.addLayout(top)
        self.device_label = QLabel("Not scanned yet. Click <b>Scan devices</b> to detect connected hardware.")
        self.device_label.setWordWrap(True)
        self.device_label.setTextFormat(Qt.RichText)
        self.device_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.device_label.setObjectName("deviceText")
        dl.addWidget(self.device_label)
        root.addWidget(device_card)

        ops_header = QHBoxLayout()
        otitle = QLabel("Operations")
        otitle.setObjectName("sectionTitle")
        ops_header.addWidget(otitle)
        count = QLabel(f"{len(self.plugin.operations())} available")
        count.setObjectName("opHint")
        ops_header.addWidget(count)
        ops_header.addStretch(1)
        root.addLayout(ops_header)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setObjectName("opsScroll")
        holder = QWidget()
        ops_layout = QVBoxLayout(holder)
        ops_layout.setContentsMargins(0, 0, 4, 0)
        ops_layout.setSpacing(8)
        for spec in self.plugin.operations():
            card = OperationCard(spec, self._on_run)
            self.cards.append(card)
            ops_layout.addWidget(card)
        ops_layout.addStretch(1)
        scroll.setWidget(holder)
        root.addWidget(scroll, 3)

        prog_row = QHBoxLayout()
        prog_row.setSpacing(8)
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setTextVisible(True)
        self.status_label = QLabel("Idle")
        self.status_label.setObjectName("statusText")
        self.cancel_btn = IconButton("Cancel", "x", color="#c9d6e5", icon_size=14)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._cancel)
        prog_row.addWidget(self.progress, 1)
        prog_row.addWidget(self.status_label)
        prog_row.addWidget(self.cancel_btn)
        root.addLayout(prog_row)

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
            b = QPushButton(text)
            b.setObjectName("ghostButton")
            b.setIcon(make_icon(icon_name, "#9fb0c6", 13))
            b.setIconSize(QSize(13, 13))
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(slot)
            log_head.addWidget(b)
        ll.addLayout(log_head)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(4000)
        self.log_view.setPlaceholderText("Operation logs, progress details and results will appear here.")
        self.log_view.setObjectName("logView")
        self.log_view.setMinimumHeight(125)
        ll.addWidget(self.log_view)
        root.addWidget(log_card, 2)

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
        self.last_scan_label.setText("Last scanned " + time.strftime("%H:%M:%S"))
        if not summaries:
            self.device_label.setText("No devices detected.")
            return
        rows = []
        for s in summaries:
            color = MODE_COLORS.get(s.mode, "#9aa8ba")
            mode = html.escape(s.mode.value.upper())
            summary = html.escape(s.summary)
            serial = f'  <span style="color:#7d8da1;">serial: {html.escape(s.serial)}</span>' if s.serial else ""
            rows.append(
                f'<div style="margin:2px 0;"><span style="color:{color}; font-weight:700;">● {mode}</span>&nbsp;&nbsp;'
                f'<span style="color:#e6edf3;">{summary}</span>{serial}</div>')
        self.device_label.setText("".join(rows))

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
        if key == ("qualcomm", "edl_frp_erase"):
            dlg = InputDialog(self, spec.title,
                              "Backs up and erases the FRP partition over EDL/Firehose. The partition is located from GPT "
                              "(default name 'frp'), or specify start_sector + num_sectors manually (like QcFire's custom FRP Address/LUN).",
                              [("line", "loader", "Firehose loader file or folder", str(self.settings.adv("edl_loader", "") or "")),
                               ("int", "lun", "LUN", 0, 0, 5),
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
        if key == ("apple", "prepare_dfu_driver"):
            dlg = InputDialog(self, spec.title,
                              "Runs the bundled ramdisk.ps1 driver step: trusts the bundled libusbK certificate and stages "
                              "the libusbK DFU driver package (apple_mobile_device_(dfu_mode).inf). No iPhone needs to be connected. "
                              "After this one-time step, the SSH ramdisk boot can switch libusbK <-> Apple WinUSB automatically.",
                              [dry_field],
                              warning="System change: adds the bundled driver certificate to LocalMachine certificate stores and stages a driver package. Requires Administrator.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        if key == ("apple", "ramdisk_boot"):
            dlg = InputDialog(self, spec.title,
                              "Boots the checkm8 SSH ramdisk using the verified helper chain. Requires Administrator. "
                              "Supported: iPhone 6 (iPhone7,2) and iPad mini 2 (iPad4,4/4,5/4,6).",
                              [("combo", "product", "Product", ["auto", "iPhone7,2", "iPad4,4", "iPad4,5", "iPad4,6"], "auto"),
                               ("int", "ssh_port", "Local SSH port", self.settings.adv_int("apple_ssh_port", 2222), 1024, 65535),
                               ("int", "wait_dfu", "Wait for DFU (seconds)", self.settings.adv_int("apple_wait_dfu", 180), 30, 600),
                               ("int", "boot_timeout", "SSH boot timeout (seconds)", self.settings.adv_int("apple_boot_timeout", 150), 30, 600),
                               ("check", "skip_pwn", "Device already pwned (skip gaster)", False),
                               ("check", "pwn_only", "Pwn only (do not boot ramdisk)", False), dry_field],
                              warning="The helper switches the DFU driver between libusbK and Apple WinUSB. Do not unplug the device during the boot chain.")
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
                              "Calls mobileactivation_deactivate on the connected normal-mode device via Hacktivator's imobiledevice.dll. "
                              "No remote endpoints are contacted.",
                              [dry_field],
                              warning="DESTRUCTIVE / OWNER-AUTHORIZED ONLY: only use on a device you own or are authorized to service.")
            if dlg.exec() != InputDialog.Accepted:
                return None
            values = dlg.values()
            dry = values.pop("dry_run", "0") == "1"
            return values, dry, True
        # No inputs: iso_verify, adb_info, fastboot_info, device_info, launch_*, guides
        return {}, False, spec.requires_confirmation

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
        if needs_confirm and not confirm_operation(self, spec, f"Inputs: {inputs}" if inputs else ""):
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
    items = [
        ("UltimateSams", Path(settings.ultimate_sams_dir), "dir", True),
        ("QcFire", Path(settings.qc_fire_dir), "dir", True),
        ("iPhone ramdisk module", Path(settings.ramdisk_dir), "dir", True),
        ("Hacktivator helpers", Path(settings.hacktivator_win), "dir", True),
        ("bootra1n ISO", Path(settings.bootra1n_iso), "file", True),
        ("EDL libusb folder", Path(str(settings.adv("edl_dll_dir", "") or "")), "dir", False),
        ("UltimateMTK2 folder", Path(settings.ultimate_mtk_dir), "dir", False),
        ("UltimateHST folder", Path(settings.ultimate_hst_dir), "dir", False),
        ("Unisoc module folder", Path(settings.unisoc_team_dir), "dir", False),
    ]
    out = []
    for label, path, kind, core in items:
        exists = path.is_dir() if kind == "dir" else path.is_file()
        out.append({"label": label, "path": str(path), "exists": exists, "core": core, "kind": kind})
    return out


class PlatformCard(QFrame):
    def __init__(self, pid: str, name: str, blurb: str, on_open, on_scan, parent=None):
        super().__init__(parent)
        self.pid = pid
        self.setObjectName("platformCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 14, 14, 12)
        layout.setSpacing(6)
        top = QHBoxLayout()
        icon_box = QLabel()
        icon_box.setFixedSize(34, 34)
        icon_box.setAlignment(Qt.AlignCenter)
        icon_box.setPixmap(make_pixmap(PLUGIN_ICONS.get(pid, "device"), "#58a6ff", 19))
        icon_box.setStyleSheet("background-color: #16283d; border: 1px solid #2a4a6b; border-radius: 8px;")
        top.addWidget(icon_box)
        title_col = QVBoxLayout()
        title_col.setSpacing(0)
        t = QLabel(name)
        t.setObjectName("sectionTitle")
        title_col.addWidget(t)
        sub = QLabel("Platform module")
        sub.setObjectName("opHint")
        title_col.addWidget(sub)
        top.addLayout(title_col, 1)
        layout.addLayout(top)
        blurb_label = QLabel(blurb)
        blurb_label.setWordWrap(True)
        blurb_label.setObjectName("opDesc")
        layout.addWidget(blurb_label)
        self.status_label = QLabel("Not scanned yet.")
        self.status_label.setWordWrap(True)
        self.status_label.setObjectName("platformStatus")
        layout.addWidget(self.status_label)
        layout.addStretch(1)
        buttons = QHBoxLayout()
        scan_btn = IconButton("Scan", "refresh", icon_size=14)
        scan_btn.setObjectName("ghostButton")
        scan_btn.clicked.connect(lambda: on_scan(pid))
        open_btn = QPushButton("Open  →")
        open_btn.setCursor(Qt.PointingHandCursor)
        open_btn.clicked.connect(lambda: on_open(pid))
        buttons.addWidget(scan_btn)
        buttons.addStretch(1)
        buttons.addWidget(open_btn)
        layout.addLayout(buttons)

    def set_summaries(self, summaries: list[DeviceSummary]) -> None:
        if not summaries:
            self.status_label.setText("Not scanned yet.")
            self.status_label.setStyleSheet("color: #7d8da1;")
            return
        real = [s for s in summaries if s.mode != DeviceMode.NONE]
        if not real:
            self.status_label.setText("No devices detected.")
            self.status_label.setStyleSheet("color: #7d8da1;")
            return
        first = real[0]
        color = MODE_COLORS.get(first.mode, "#e6edf3")
        extra = f"  (+{len(real) - 1} more)" if len(real) > 1 else ""
        self.status_label.setText(f"● {first.mode.value.upper()} — {html.escape(first.summary)}{extra}")
        self.status_label.setStyleSheet(f"color: {color}; font-weight: 600;")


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
        root.setSpacing(14)

        header = QHBoxLayout()
        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("Dashboard")
        title.setObjectName("pageTitle")
        title_col.addWidget(title)
        sub = QLabel("Unified workspace for Samsung, Qualcomm, and Apple device servicing.")
        sub.setObjectName("pageSubtitle")
        title_col.addWidget(sub)
        header.addLayout(title_col, 1)
        settings_btn = IconButton("Settings", "settings", color="#c9d6e5", icon_size=15)
        settings_btn.setObjectName("ghostButton")
        settings_btn.clicked.connect(self.open_settings_cb)
        header.addWidget(settings_btn)
        self.refresh_btn = IconButton("Scan all devices", "refresh", color="#ffffff", icon_size=15)
        self.refresh_btn.setToolTip("Scan all platforms for connected devices")
        self.refresh_btn.clicked.connect(self.refresh_all)
        header.addWidget(self.refresh_btn)
        root.addLayout(header)

        # Stat cards
        stats = QHBoxLayout()
        stats.setSpacing(10)
        self.card_devices = StatCard("Connected devices", "smartphone", "#58a6ff")
        self.card_admin = StatCard("Privilege", "shield", "#3fb950")
        self.card_sources = StatCard("Source health", "folder", "#d2a8ff")
        self.card_history = StatCard("Last activity", "clock", "#ffb86b")
        for c in (self.card_devices, self.card_admin, self.card_sources, self.card_history):
            stats.addWidget(c, 1)
        root.addLayout(stats)
        self._update_admin_card()

        callout = Callout(
            "Owner-authorized servicing only. FRP/activation operations are for devices you own or are authorized to repair. "
            "Destructive actions require explicit confirmation and are written to the audit log.", "info")
        root.addWidget(callout)

        # Core platforms
        sec = QLabel("Core platforms")
        sec.setObjectName("sectionTitle")
        root.addWidget(sec)
        grid = QGridLayout()
        grid.setSpacing(10)
        blurbs = {
            "samsung": "Samsung modem/COM detection, AT info & recovered ADB-enable sequence, ADB tools, UltimateSams fallback.",
            "qualcomm": "ADB/Fastboot detection, reboot & EDL entry, Sahara + Firehose EDL info, FRP backup/erase over EDL.",
            "apple": "Normal-mode info, checkm8 SSH ramdisk boot, ramdisk SSH, owner-authorized activation deactivate, bootra1n USB writer.",
            "mediatek": "ADB/Fastboot info, BROM/Preloader/META guides, UltimateMTK2 fallback. No native flashing yet.",
            "unisoc": "ADB/Fastboot info, FDL/download-mode guides, Unisoc module fallback. No native flashing yet.",
            "xiaomi": "MIUI/Redmi/POCO ADB info, sideload/Fastboot guidance, QcFire fallback. No Mi auth bypass.",
            "huawei": "Huawei/Honor ADB/Fastboot info, EMUI/Magic/HarmonyOS properties, UltimateHST fallback. No native flashing yet.",
        }
        for col, pid in enumerate(CORE_PLUGIN_IDS):
            page = self.pages[pid]
            card = PlatformCard(pid, page.plugin.name, blurbs.get(pid, page.plugin.description),
                                self.open_page_cb, self._scan_one)
            self.platform_cards[pid] = card
            grid.addWidget(card, 0, col)
        root.addLayout(grid)

        # Additional chipset/brand scaffolds
        sec2 = QLabel("Additional chipsets & brands")
        sec2.setObjectName("sectionTitle")
        root.addWidget(sec2)
        extra_grid = QGridLayout()
        extra_grid.setSpacing(10)
        for col, pid in enumerate(EXTRA_PLUGIN_IDS):
            page = self.pages[pid]
            card = PlatformCard(pid, page.plugin.name, blurbs.get(pid, page.plugin.description),
                                self.open_page_cb, self._scan_one)
            self.platform_cards[pid] = card
            extra_grid.addWidget(card, 0, col)
        for col in range(len(EXTRA_PLUGIN_IDS)):
            extra_grid.setColumnStretch(col, 1)
        root.addLayout(extra_grid)

        # Environment & quick actions
        bottom = QHBoxLayout()
        bottom.setSpacing(10)
        env_card, _env_outer, env_body = _section_card("Environment", "Source paths are checked locally; configure them in Settings.")
        self.env_label = QLabel("")
        self.env_label.setWordWrap(True)
        self.env_label.setTextFormat(Qt.RichText)
        self.env_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        env_body.addWidget(self.env_label)
        bottom.addWidget(env_card, 3)

        quick_card, _q_outer, quick_body = _section_card("Quick actions", "Shortcuts to common tasks.")
        for text, icon_name, slot in (
            ("Audit log", "log", self.open_audit_cb),
            ("Help & safety", "help", self.open_help_cb),
            ("Settings", "settings", self.open_settings_cb),
            ("Verify bootra1n ISO", "check", self._verify_iso),
        ):
            b = IconButton(text, icon_name, color="#c9d6e5", icon_size=15)
            b.setObjectName("quickButton")
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(slot)
            quick_body.addWidget(b)
        quick_body.addStretch(1)
        bottom.addWidget(quick_card, 2)
        root.addLayout(bottom)
        root.addStretch(1)

        self.refresh_source_health()
        self.refresh_history()

    # ------------------------------------------------------------ helpers
    def _update_admin_card(self) -> None:
        admin = is_admin()
        self.card_admin.set_value("Administrator" if admin else "Standard user",
                                  "Driver switching, EDL and USB writes enabled" if admin else "Some operations need an elevated run",
                                  "ok" if admin else "warn")

    def refresh_history(self) -> None:
        lines = self.audit.tail(1)
        if lines:
            last = lines[-1]
            # Prefer the human-readable message part over the timestamp/scope prefix.
            message = last.split("] ", 2)[-1] if "] " in last else last
            short = message if len(message) <= 58 else message[:55] + "…"
            self.card_history.set_value(time.strftime("%H:%M:%S"), short, "ok")
            self.card_history.setToolTip(last)
        else:
            self.card_history.set_value("—", "No operations logged yet", "")
            self.card_history.setToolTip("")

    def refresh_source_health(self) -> None:
        items = source_health(self.settings)
        core = [i for i in items if i["core"]]
        ok = sum(1 for i in core if i["exists"])
        missing = [i["label"] for i in core if not i["exists"]]
        state = "ok" if not missing else ("warn" if ok >= 3 else "error")
        self.card_sources.set_value(f"{ok}/{len(core)}", ("All core sources found" if not missing else "Missing: " + ", ".join(missing[:2]) + ("…" if len(missing) > 2 else "")), state)
        rows = []
        for item in items:
            color = "#3fb950" if item["exists"] else ("#ffb86b" if not item["core"] else "#ff7b72")
            tag = "found" if item["exists"] else ("optional" if not item["core"] else "missing")
            rows.append(
                f'<div style="margin:3px 0;"><span style="color:{color}; font-weight:700;">● {tag:<8}</span>&nbsp; '
                f'<b style="color:#e6edf3;">{html.escape(item["label"])}</b> '
                f'<span style="color:#7d8da1;">— {html.escape(item["path"] or "(not set)")}</span></div>')
        self.env_label.setText("".join(rows))

    def _recount(self) -> None:
        total = 0
        parts = []
        for pid in self.pages:
            real = [s for s in self._summaries.get(pid, []) if s.mode != DeviceMode.NONE]
            total += len(real)
            if real:
                parts.append(f"{self.pages[pid].plugin.name}: {len(real)}")
        self.card_devices.set_value(str(total), ", ".join(parts) if parts else "No devices detected yet", "ok" if total else "warn")

    def _scan_one(self, pid: str) -> None:
        page = self.pages[pid]
        summaries = page.refresh_devices()
        self.update_summary(pid, summaries)
        self.refresh_history()

    def refresh_all(self) -> None:
        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Scanning…")
        QApplication.setOverrideCursor(Qt.WaitCursor)
        QApplication.processEvents()
        try:
            for pid, page in self.pages.items():
                summaries = page.refresh_devices()
                self.update_summary(pid, summaries)
            self.refresh_source_health()
            self.refresh_history()
        finally:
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
        icon_box = QLabel()
        icon_box.setFixedSize(40, 40)
        icon_box.setAlignment(Qt.AlignCenter)
        icon_box.setPixmap(make_pixmap("log", "#58a6ff", 21))
        icon_box.setStyleSheet("background-color: #16283d; border: 1px solid #2a4a6b; border-radius: 10px;")
        header.addWidget(icon_box)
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
        self.level_combo.addItems(["All levels", "INFO", "ERROR", "WARN"])
        self.level_combo.currentIndexChanged.connect(self._apply_filter)
        toolbar.addWidget(self.level_combo)
        for text, icon_name, slot in (("Refresh", "refresh", self.refresh),
                                      ("Copy", "copy", self._copy),
                                      ("Open folder", "folder", self._open_folder)):
            b = IconButton(text, icon_name, color="#c9d6e5", icon_size=14)
            b.setObjectName("ghostButton")
            b.clicked.connect(slot)
            toolbar.addWidget(b)
        root.addLayout(toolbar)

        self.count_label = QLabel("")
        self.count_label.setObjectName("opHint")
        root.addWidget(self.count_label)

        self.view = QPlainTextEdit()
        self.view.setReadOnly(True)
        self.view.setObjectName("logView")
        root.addWidget(self.view, 1)
        self.refresh()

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
            if level != "All levels" and f"[{level}]" not in line:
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


# ===========================================================================
# Settings
# ===========================================================================

class PathRow(QWidget):
    def __init__(self, label: str, value: str, kind: str = "dir", hint: str = "", optional: bool = False, parent=None):
        super().__init__(parent)
        self.kind = kind
        self.optional = optional
        row = QVBoxLayout(self)
        row.setContentsMargins(0, 2, 0, 2)
        row.setSpacing(3)
        top = QHBoxLayout()
        name = QLabel(label)
        name.setObjectName("fieldLabel")
        top.addWidget(name)
        if hint:
            h = QLabel(hint)
            h.setObjectName("opHint")
            top.addWidget(h)
        top.addStretch(1)
        row.addLayout(top)
        line = QHBoxLayout()
        line.setSpacing(6)
        self.status_icon = QLabel()
        self.status_icon.setFixedSize(18, 18)
        self.edit = QLineEdit(value)
        self.edit.setPlaceholderText("(not set)")
        self.edit.textChanged.connect(self._update_status)
        self.browse_btn = QPushButton("Browse…")
        self.browse_btn.setObjectName("ghostButton")
        self.browse_btn.setCursor(Qt.PointingHandCursor)
        self.browse_btn.clicked.connect(self._browse)
        line.addWidget(self.status_icon)
        line.addWidget(self.edit, 1)
        line.addWidget(self.browse_btn)
        row.addLayout(line)
        self._update_status()

    def _browse(self) -> None:
        start = self.edit.text().strip() or str(Path.home())
        if self.kind == "dir":
            path = QFileDialog.getExistingDirectory(self, "Select folder", start)
        else:
            path, _ = QFileDialog.getOpenFileName(self, "Select file", start, "All files (*.*)")
        if path:
            self.edit.setText(path)

    def _update_status(self) -> None:
        text = self.edit.text().strip().strip('"')
        if not text:
            if self.optional:
                self.status_icon.setPixmap(make_pixmap("info", "#5f6f82", 16))
                self.status_icon.setToolTip("Optional — not set (a default or dialog value will be used)")
            else:
                self.status_icon.setPixmap(make_pixmap("alert", "#ffb86b", 16))
                self.status_icon.setToolTip("Path not set")
            return
        exists = Path(text).is_dir() if self.kind == "dir" else Path(text).exists()
        self.status_icon.setPixmap(make_pixmap("check" if exists else "alert", "#3fb950" if exists else "#ffb86b", 16))
        self.status_icon.setToolTip("Path found" if exists else "Path not found")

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

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 16)
        root.setSpacing(10)

        header = QHBoxLayout()
        icon_box = QLabel()
        icon_box.setFixedSize(40, 40)
        icon_box.setAlignment(Qt.AlignCenter)
        icon_box.setPixmap(make_pixmap("settings", "#58a6ff", 21))
        icon_box.setStyleSheet("background-color: #16283d; border: 1px solid #2a4a6b; border-radius: 10px;")
        header.addWidget(icon_box)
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

        # General
        card, _o, b = _section_card("General & safety", "Behavior shared by all platform pages.")
        self.chk_auto_refresh = QCheckBox("Automatically scan for devices when opening a platform page")
        self.chk_dry_run = QCheckBox("Enable “Preview only (dry run)” by default for risky operations")
        self.chk_confirm_close = QCheckBox("Ask before closing while an operation is running")
        for c in (self.chk_auto_refresh, self.chk_dry_run, self.chk_confirm_close):
            b.addWidget(c)
        body.addWidget(card)

        # Source paths
        card, _o, b = _section_card("Source & tool paths", "Point to your locally installed tools. Nothing is copied or redistributed.")
        self._add_path(b, "ultimate_sams_dir", "UltimateSams folder", "dir")
        self._add_path(b, "qc_fire_dir", "QcFire folder", "dir")
        self._add_path(b, "hacktivator_dir", "Hacktivator folder", "dir")
        self._add_path(b, "hacktivator_win", "Hacktivator win-x64 helpers", "dir")
        self._add_path(b, "ramdisk_dir", "iPhone ramdisk module", "dir")
        self._add_path(b, "samsung_adb", "Samsung adb.exe", "file")
        self._add_path(b, "qualcomm_adb", "Qualcomm adb.exe", "file")
        self._add_path(b, "qualcomm_fastboot", "Qualcomm fastboot.exe", "file")
        self._add_path(b, "edl_dll_dir", "libusb DLL folder (for EDL)", "dir", hint="optional", optional=True)
        body.addWidget(card)

        # Additional platform fallbacks
        card, _o, b = _section_card("Additional platforms (fallback folders)",
                                    "External fallback tools for MediaTek, Unisoc, Xiaomi and Huawei scaffolds. Detection/info/guides work without them.")
        self._add_path(b, "ultimate_mtk_dir", "UltimateMTK2 folder", "dir", optional=True)
        self._add_path(b, "ultimate_hst_dir", "UltimateHST folder", "dir", optional=True)
        self._add_path(b, "unisoc_module_dir", "UMT Unisoc module folder", "dir", optional=True)
        self._add_path(b, "unisoc_team_dir", "UMT Team Unisoc module folder", "dir", optional=True)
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

        # Apple
        card, _o, b = _section_card("Apple", "Normal mode, checkm8 SSH ramdisk and bootra1n media.")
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
        form.setColumnStretch(1, 1)
        b.addLayout(form)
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
                                    "SHA-256 pins for external helper binaries TurboFlash invokes (manifests/tool_hashes.toml). Files are hashed locally; nothing is uploaded.")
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
        self.save_btn = IconButton("Save settings", "check", color="#ffffff", icon_size=15)
        self.save_btn.setCursor(Qt.PointingHandCursor)
        self.save_btn.clicked.connect(self.save)
        footer.addWidget(self.save_btn)
        root.addLayout(footer)

        # Helper status updates when relevant paths change
        for key in ("ramdisk_dir", "hacktivator_win"):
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
            for key, row in self._path_rows.items():
                if key == "_edl_loader":
                    row.set_value(str(s.adv("edl_loader", "") or ""))
                elif key == "_edl_backup_dir":
                    row.set_value(str(s.adv("edl_backup_dir", "") or ""))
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
            self.ssh_port_spin.setValue(s.adv_int("apple_ssh_port", 2222))
            self.wait_dfu_spin.setValue(s.adv_int("apple_wait_dfu", 180))
            self.boot_timeout_spin.setValue(s.adv_int("apple_boot_timeout", 150))
            cfg_path = s.user_config_path or str(default_user_config_path())
            self.config_label.setText(
                f"User config: {cfg_path}\nManifest: {s.manifest_path or 'built-in defaults'}\n"
                f"Audit logs: {(self.audit.log_dir if self.audit else default_log_dir())}")
            self._refresh_helper_status()
            self._refresh_apple_driver_label()
            self._refresh_trust_status()
            self.dirty_label.setText("")
        finally:
            self._syncing = False

    def _refresh_apple_driver_label(self) -> None:
        try:
            st = get_apple_dfu_driver_status()
        except Exception as exc:
            self.apple_driver_label.setText(f"DFU driver status unavailable: {exc}")
            return
        if st.get("libusbk_staged"):
            self.apple_driver_label.setText(
                f"DFU driver: <span style='color:#3fb950;'>ready</span> — libusbK package staged "
                f"({html.escape(Path(st.get('published_inf', '')).name)})."
                + (" DFU device currently bound to " + html.escape(st.get('dfu_service', '') or 'unknown') if st.get("dfu_present") else " No DFU device connected."))
            self.apple_driver_label.setTextFormat(Qt.RichText)
        else:
            self.apple_driver_label.setText(
                "DFU driver: <span style='color:#ffb86b;'>not staged</span> — run Apple → “Prepare Apple DFU driver (libusbK)” once.")
            self.apple_driver_label.setTextFormat(Qt.RichText)

    def _refresh_trust_status(self) -> None:
        statuses = verify_all_helpers(self.settings)
        rows = []
        problems = 0
        for st in statuses:
            if st.state == "ok":
                color, icon = "#3fb950", "✓"
            elif st.state == "mismatch-warn":
                color, icon = "#ffb86b", "⚠"
                problems += 1
            elif st.state == "unpinned":
                color, icon = "#7d8da1", "?"
            else:
                color, icon = ("#ffb86b" if st.mode == "warn" else "#ff7b72"), "✗"
                problems += 1
            extra = ""
            if st.state in {"mismatch-warn", "mismatch-block", "missing"}:
                extra = f" — {html.escape(st.issue)}"
            rows.append(
                f"<div style='margin:2px 0;'><span style='color:{color}; font-weight:700;'>{icon} {html.escape(st.label)}</span> "
                f"<span style='color:#7d8da1;'>[{html.escape(st.mode)}]</span> "
                f"<span style='color:#8b9bb0;'>{html.escape(st.path)}{extra}</span></div>")
        summary = (f"<span style='color:#3fb950;'>All {len(statuses)} pinned helpers verified.</span>"
                   if problems == 0 else
                   f"<span style='color:#ffb86b;'>{problems} helper issue(s) detected — inspect below.</span>")
        self.trust_status.setText(summary + "".join(rows))

    def _refresh_helper_status(self) -> None:
        # Derive Apple helper status from the values currently in the fields (before saving).
        temp = Settings(paths=dict(self.settings.paths), bootra1n=dict(self.settings.bootra1n), advanced=dict(self.settings.advanced))
        if "ramdisk_dir" in self._path_rows:
            temp.paths["ramdisk_dir"] = self._path_rows["ramdisk_dir"].value()
        if "hacktivator_win" in self._path_rows:
            temp.paths["hacktivator_win"] = self._path_rows["hacktivator_win"].value()
        helpers = [
            ("irecovery", temp.irecovery_path), ("gaster", temp.gaster_path), ("iproxy", temp.iproxy_path),
            ("SetDfuDriver", temp.set_dfu_driver_path), ("ideviceinfo", temp.hacktivator_ideviceinfo),
            ("imobiledevice.dll", temp.hacktivator_imobiledevice_dll),
        ]
        parts = []
        for label, path in helpers:
            ok = bool(path)
            color = "#3fb950" if ok else "#ffb86b"
            parts.append(f'<span style="color:{color};">●</span> {html.escape(label)}')
        self.helper_status.setText("Apple helpers: " + "&nbsp;&nbsp; ".join(parts))

    def collect(self) -> dict[str, Any]:
        return {
            "paths": {k: row.value() for k, row in self._path_rows.items() if not k.startswith("_")},
            "loader": self._path_rows["_edl_loader"].value(),
            "backup_dir": self._path_rows["_edl_backup_dir"].value(),
            "iso": self._path_rows["_bootra1n_iso"].value(),
            "auto_refresh": self.chk_auto_refresh.isChecked(),
            "dry_run": self.chk_dry_run.isChecked(),
            "confirm_close": self.chk_confirm_close.isChecked(),
            "allow_unverified_helpers": self.chk_allow_unverified_helpers.isChecked(),
            "samsung_port": self.samsung_port_edit.text().strip(),
            "samsung_wait": self.samsung_wait_spin.value(),
            "edl_memory": self.edl_memory_combo.currentText(),
            "edl_verify": self.chk_edl_verify.isChecked(),
            "edl_reset": self.chk_edl_reset.isChecked(),
            "ssh_port": self.ssh_port_spin.value(),
            "wait_dfu": self.wait_dfu_spin.value(),
            "boot_timeout": self.boot_timeout_spin.value(),
        }

    def save(self) -> bool:
        data = self.collect()
        required = {
            "ultimate_sams_dir": "UltimateSams folder", "qc_fire_dir": "QcFire folder",
            "hacktivator_dir": "Hacktivator folder", "hacktivator_win": "Hacktivator win-x64 folder",
            "ramdisk_dir": "iPhone ramdisk module folder",
        }
        empty = [label for key, label in required.items() if not data["paths"].get(key)]
        if empty:
            self.banner.show_message("Cannot save: required path(s) are empty — " + ", ".join(empty), "error")
            return False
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
        s.set_adv("samsung_default_port", data["samsung_port"])
        s.set_adv("samsung_at_wait_ms", int(data["samsung_wait"]))
        s.set_adv("edl_loader", data["loader"])
        s.set_adv("edl_memory", data["edl_memory"])
        s.set_adv("edl_backup_dir", data["backup_dir"])
        s.set_adv("edl_verify", data["edl_verify"])
        s.set_adv("edl_reset_after_erase", data["edl_reset"])
        s.set_adv("apple_ssh_port", int(data["ssh_port"]))
        s.set_adv("apple_wait_dfu", int(data["wait_dfu"]))
        s.set_adv("apple_boot_timeout", int(data["boot_timeout"]))
        try:
            path = s.save_user_settings()
        except OSError as exc:
            self.banner.show_message(f"Could not save settings: {exc}", "error")
            return False
        self.reload_fields()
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
        icon_box = QLabel()
        icon_box.setFixedSize(40, 40)
        icon_box.setAlignment(Qt.AlignCenter)
        icon_box.setPixmap(make_pixmap("help", "#58a6ff", 21))
        icon_box.setStyleSheet("background-color: #16283d; border: 1px solid #2a4a6b; border-radius: 10px;")
        header.addWidget(icon_box)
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
<li><b>Check Settings</b> — make sure the tool/source paths and bootra1n ISO point to the right folders on this PC.</li>
<li><b>Dashboard → Scan all devices</b> — see connected Samsung, Qualcomm and Apple devices at a glance.</li>
<li><b>Open a platform page</b> — read device info first; only run FRP/activation actions on devices you own or are authorized to repair.</li>
<li><b>Review the activity log</b> — copy or save it before closing if you need a record. Every operation is also written to the audit log.</li>
</ol>"""),
            ("Risk levels", """
<p><span style="color:#3fb950; font-weight:700;">● SAFE</span> — read-only/local actions (info reads, scans, guides).</p>
<p><span style="color:#ffb86b; font-weight:700;">● CAUTION</span> — changes device or helper state (reboots, AT/EDL commands, ramdisk boot, SSH commands).</p>
<p><span style="color:#ff7b72; font-weight:700;">● DESTRUCTIVE</span> — erases data or alters media (FRP erase, activation deactivate, USB write). Requires a confirmation dialog; some also require a typed token such as <code>ERASE_FRP</code> or <code>ERASE:&lt;disk&gt;</code>.</p>
<p>Use <b>Preview only (dry run)</b> in operation dialogs to validate inputs without touching hardware.</p>"""),
            ("Samsung", """
<p><b>Detect:</b> a Samsung modem appears as <code>SAMSUNG Mobile USB Modem #N</code> on <code>COMx</code> (USB VID 04E8, PID 6860). ADB devices must be authorized on the phone.</p>
<p><b>Read info:</b> sends <code>AT</code> and <code>AT+DEVCONINFO</code> (experimental) and always shows the raw response.</p>
<p><b>Enable ADB:</b> sends the 7-command modem sequence recovered from unpacked UltimateSams.exe (function 0x72a088). After it finishes, check the phone screen and authorize USB debugging if prompted. This is experimental and model-dependent — verify on an authorized test device.</p>
<p><b>AT console:</b> advanced users only; every command is logged.</p>
<p><b>Fallback:</b> the original UltimateSams GUI can be launched for packed FRP variants that are not reproduced natively.</p>"""),
            ("Qualcomm", """
<p><b>ADB / Fastboot:</b> read info, reboot, or switch modes. EDL entry tries the recovered Fastboot candidates <code>oem edl</code> → <code>oem reboot-edl</code> → <code>reboot-edl</code>.</p>
<p><b>EDL info:</b> requires a Qualcomm 9008 device with a WinUSB/libusb driver and, when the device is in Sahara mode, a matching signed vendor Firehose loader (<code>prog_firehose_ddr.elf</code> / <code>.mbn</code>). TurboFlash uploads the loader, then configures eMMC/UFS and reads getvar values.</p>
<p><b>Erase FRP partition:</b> locates <code>frp</code> in GPT (or use a manual start sector/count like QcFire's custom FRP Address/LUN), saves a backup to disk, sends the Firehose erase command, optionally reads back to verify blank and optionally resets. Requires typing <code>ERASE_FRP</code>.</p>
<p><b>Important:</b> SLA / Mi Auth / VIP loaders are not bypassed. If the loader only permits <code>nop</code>/<code>sig</code>, configure/erase will fail with a NAK. Rawprogram/patch firmware flashing is not implemented yet.</p>"""),
            ("Apple", """
<p><b>Normal mode:</b> read model, iOS version, serial and activation state via the bundled libimobiledevice helpers.</p>
<p><b>SSH ramdisk:</b> for checkm8-class devices (currently iPhone 6 / iPhone7,2 and iPad mini 2 / iPad4,4–4,6) in DFU mode. Run TurboFlash as Administrator. The helper switches the DFU driver between libusbK and Apple WinUSB, uploads the ramdisk, starts <code>iproxy</code> and waits for SSH (root/alpine). Do not unplug during the boot chain.</p>
<p><b>Activation deactivate:</b> owner-authorized servicing only; calls <code>mobileactivation_deactivate</code> locally via <code>imobiledevice.dll</code> and never contacts remote activation services or handles credentials.</p>
<p><b>bootra1n USB writer:</b> verify the ISO (SHA-256 + hybrid MBR/ISO9660), select a physical USB disk, type <code>ERASE:&lt;disk number&gt;</code> or the disk serial, then write. Every volume on the disk is overwritten; use a disposable drive and make sure it is not your system/boot disk.</p>"""),
            ("Troubleshooting", """
<p><b>“No devices detected”</b> — check the cable/port, install the vendor USB driver, and on Android authorize the RSA prompt. On Windows, run as Administrator for driver switching and raw disk writes.</p>
<p><b>ADB shows “unauthorized”</b> — unlock the phone and accept the USB debugging prompt, then press Scan devices again.</p>
<p><b>EDL: “No Qualcomm EDL device found”</b> — the phone must be in 9008/EDL mode and bound to a WinUSB/libusb driver; check Device Manager. For Sahara mode, supply a loader; the folder shortcuts <code>prog*firehose*ddr*.elf/.mbn</code> are recognized.</p>
<p><b>EDL NAK / auth error</b> — the Firehose loader or device requires authentication (SLA/Mi Auth) or the loader is not signed for this model. TurboFlash does not bypass that.</p>
<p><b>SSH did not come up</b> — check the phone screen for USB/DFU errors; retry the ramdisk boot or use “Run ramdisk SSH command” after the device finishes booting.</p>"""),
            ("Safety, privacy & boundaries", """
<p>Only service devices you own or are authorized to repair. Keep FRP/partition backups until the device is verified working. Audit logs are stored in <code>%LOCALAPPDATA%\\TurboFlash\\logs</code>; FRP backups default to <code>backups\\edl</code> under the project folder.</p>
<p>TurboFlash does not bypass UMT dongle/online credits, QcFire's anti-tool checks, or EDL/Apple authentication. It does not redistribute vendor binaries, firmware, or ramdisk images.</p>"""),
        ]
        for title_text, body_html in sections:
            card, _outer, body = _section_card(title_text)
            lbl = QLabel(body_html)
            lbl.setWordWrap(True)
            lbl.setTextFormat(Qt.RichText)
            lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
            lbl.setObjectName("helpText")
            body.addWidget(lbl)
            root.addWidget(card)
        root.addStretch(1)
