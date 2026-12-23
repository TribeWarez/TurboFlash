"""Guided Apple jailbreak flow dialog for the TurboFlash GUI.

The dialog orchestrates the existing SHA-256 pinned plugin operations (status,
activation check, fetch tools, Jailbreak prepare, Cydia .deb install) and keeps
the user on one screen from Mode B activation through Cydia/untether/OpenSSH and
the optional Cydia tweak install.
"""
from __future__ import annotations

import html
import time

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from turboflash.core.audit import AuditLogger
from turboflash.core.models import OperationResult
from turboflash.core.settings import Settings
from turboflash.device.apple_jailbreak import (
    CARBON_META,
    CYDIA_WEBVIEW_PACKAGE,
    DOPAMINE_META,
    build_jailbreak_flow_steps,
    jailbreak_tools_inventory,
)
from turboflash.plugins.base import Plugin
from turboflash.ui.themes import current_theme
from turboflash.ui.widgets import IconButton
from turboflash.ui.workers import OperationWorker


class AppleJailbreakDialog(QDialog):
    """End-to-end guided Apple jailbreak/untether/tweak workflow."""

    def __init__(self, parent: QWidget | None, plugin: Plugin, settings: Settings,
                 audit: AuditLogger, *, auto_refresh: bool = True):
        super().__init__(parent)
        self.plugin = plugin
        self.settings = settings
        self.audit = audit
        self._worker: OperationWorker | None = None
        self._current_op: str = ""
        self._busy = False
        self._status_data: dict = {}
        self._activation_data: dict | None = None
        self._flow_steps: list[dict[str, str]] = []
        self._tools: dict = jailbreak_tools_inventory(self.settings.apple_tools_dir)
        self._carbon_url = CARBON_META["url"]
        self._action_buttons: list[QPushButton] = []

        self.setWindowTitle("Apple jailbreak flow")
        self.setMinimumSize(920, 780)
        self._poll_timer = QTimer(self)
        self._poll_timer.setInterval(6000)
        self._poll_timer.timeout.connect(self._poll_tick)

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 16, 18, 14)
        root.setSpacing(10)

        title = QLabel("Apple jailbreak flow")
        title.setObjectName("pageTitle")
        root.addWidget(title)
        subtitle = QLabel(
            "Owner-authorized devices only. Guided path: verify activation → fetch verified tools → "
            "Dopamine rootless IPA (iOS 15+) or Carbon web / EverPwnage IPA (legacy 32-bit) → "
            "Cydia/Sileo/untether → OpenSSH → optional tweak. Read-only status checks never change the device.")
        subtitle.setWordWrap(True)
        subtitle.setObjectName("sectionSubtitle")
        root.addWidget(subtitle)

        # Keep the status/checklist/actions scrollable so the dialog stays usable
        # on smaller or high-DPI screens while the activity log stays visible.
        scroll = QScrollArea()
        scroll.setObjectName("appleFlowScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll_content = QWidget()
        scroll_content.setObjectName("appleFlowContent")
        content_layout = QVBoxLayout(scroll_content)
        content_layout.setContentsMargins(0, 0, 6, 0)
        content_layout.setSpacing(10)
        scroll.setWidget(scroll_content)
        root.addWidget(scroll, 1)

        # ------------------------------------------------------------ summary
        summary_card = QFrame()
        summary_card.setObjectName("card")
        sl = QVBoxLayout(summary_card)
        sl.setContentsMargins(14, 10, 14, 10)
        sl.setSpacing(4)
        summary_title = QLabel("Device / jailbreak status")
        summary_title.setObjectName("sectionTitle")
        sl.addWidget(summary_title)
        self.summary_label = QLabel("Not checked yet — click Refresh status to inspect the connected device.")
        self.summary_label.setWordWrap(True)
        self.summary_label.setTextFormat(Qt.RichText)
        self.summary_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.summary_label.setObjectName("deviceText")
        sl.addWidget(self.summary_label)
        content_layout.addWidget(summary_card)

        # -------------------------------------------------------------- steps
        steps_card = QFrame()
        steps_card.setObjectName("card")
        stl = QVBoxLayout(steps_card)
        stl.setContentsMargins(14, 10, 14, 10)
        stl.setSpacing(4)
        steps_head = QHBoxLayout()
        steps_title = QLabel("Workflow checklist")
        steps_title.setObjectName("sectionTitle")
        steps_head.addWidget(steps_title)
        steps_head.addStretch(1)
        self.refresh_btn = IconButton("Refresh status", "refresh", color_role="primary_ink", icon_size=14)
        self.refresh_btn.setObjectName("ghostButton")
        self.refresh_btn.setCursor(Qt.PointingHandCursor)
        self.refresh_btn.clicked.connect(self.refresh_status)
        steps_head.addWidget(self.refresh_btn)
        self.poll_check = QCheckBox("Watch / auto-refresh (6 s)")
        self.poll_check.toggled.connect(self._on_poll_toggled)
        steps_head.addWidget(self.poll_check)
        stl.addLayout(steps_head)
        self.next_action_label = QLabel("")
        self.next_action_label.setWordWrap(True)
        self.next_action_label.setTextFormat(Qt.RichText)
        self.next_action_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.next_action_label.setObjectName("opHint")
        stl.addWidget(self.next_action_label)
        self.steps_label = QLabel("")
        self.steps_label.setWordWrap(True)
        self.steps_label.setTextFormat(Qt.RichText)
        self.steps_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        stl.addWidget(self.steps_label)
        content_layout.addWidget(steps_card)

        # ------------------------------------------------------------ actions
        actions_card = QFrame()
        actions_card.setObjectName("card")
        al = QVBoxLayout(actions_card)
        al.setContentsMargins(14, 10, 14, 10)
        al.setSpacing(8)
        actions_title = QLabel("Actions")
        actions_title.setObjectName("sectionTitle")
        al.addWidget(actions_title)

        # Activation + tools row
        row1 = QHBoxLayout()
        row1.setSpacing(8)
        self.check_activation_btn = QPushButton("Check activation (Mode B)")
        self.check_activation_btn.setObjectName("ghostButton")
        self.check_activation_btn.setCursor(Qt.PointingHandCursor)
        self.check_activation_btn.setToolTip(
            "Read-only: query lockdown ActivationState and MobileGestalt ShouldHactivate.")
        self.check_activation_btn.clicked.connect(self.check_activation)
        self._action_buttons.append(self.check_activation_btn)
        row1.addWidget(self.check_activation_btn)

        self.fetch_tools_btn = QPushButton("Fetch verified tools")
        self.fetch_tools_btn.setObjectName("ghostButton")
        self.fetch_tools_btn.setCursor(Qt.PointingHandCursor)
        self.fetch_tools_btn.setToolTip(
            "Download SHA-256/size-pinned PlumeSign, primepwn and CydiaWebviewModifier deb "
            "into the configured Apple tools folder.")
        self.fetch_tools_btn.clicked.connect(self.fetch_tools)
        self._action_buttons.append(self.fetch_tools_btn)
        row1.addWidget(self.fetch_tools_btn)
        row1.addStretch(1)
        self.tools_label = QLabel("")
        self.tools_label.setObjectName("opHint")
        self.tools_label.setWordWrap(True)
        row1.addWidget(self.tools_label, 1)
        al.addLayout(row1)

        # Prepare / Carbon row
        row2 = QHBoxLayout()
        row2.setSpacing(8)
        method_label = QLabel("Method")
        method_label.setObjectName("fieldLabel")
        row2.addWidget(method_label)
        self.method_combo = QComboBox()
        self.method_combo.addItems(["auto", "dopamine", "carbon", "everpwnage"])
        self.method_combo.setToolTip(
            "auto: Dopamine rootless IPA for iOS 15+ supported devices, Carbon web for 32-bit iOS 8.0-9.3.6, "
            "EverPwnage sideload for iOS 7.x. dopamine: sign+sideload pinned Dopamine v3.0.13 IPA. "
            "carbon: web jailbreak in device Safari. everpwnage: sign+sideload EverPwnage IPA.")
        row2.addWidget(self.method_combo)
        self.ipa_edit = QLineEdit()
        self.ipa_edit.setPlaceholderText("Dopamine/EverPwnage local IPA (optional; blank = cached/pinned download)")
        row2.addWidget(self.ipa_edit, 1)
        browse_brn = QPushButton("Browse…")
        browse_brn.setObjectName("ghostButton")
        browse_brn.setCursor(Qt.PointingHandCursor)
        browse_brn.clicked.connect(self._browse_ipa)
        row2.addWidget(browse_brn)
        self.prepare_btn = QPushButton("Prepare jailbreak")
        self.prepare_btn.setObjectName("runButton")
        self.prepare_btn.setCursor(Qt.PointingHandCursor)
        self.prepare_btn.clicked.connect(self.prepare_jailbreak)
        self._action_buttons.append(self.prepare_btn)
        row2.addWidget(self.prepare_btn)
        al.addLayout(row2)

        # Carbon URL row
        row3 = QHBoxLayout()
        row3.setSpacing(8)
        self.carbon_label = QLabel("")
        self.carbon_label.setTextFormat(Qt.RichText)
        self.carbon_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.carbon_label.setWordWrap(True)
        row3.addWidget(self.carbon_label, 1)
        self.copy_url_btn = QPushButton("Copy Carbon URL")
        self.copy_url_btn.setObjectName("ghostButton")
        self.copy_url_btn.setCursor(Qt.PointingHandCursor)
        self.copy_url_btn.setToolTip("Copy the Carbon web jailbreak URL to type into device Safari.")
        self.copy_url_btn.clicked.connect(self._copy_carbon_url)
        row3.addWidget(self.copy_url_btn)
        al.addLayout(row3)

        # Tweak install row
        row4 = QHBoxLayout()
        row4.setSpacing(8)
        self.tweak_btn = QPushButton("Install pinned Cydia tweak")
        self.tweak_btn.setObjectName("runButton")
        self.tweak_btn.setCursor(Qt.PointingHandCursor)
        self.tweak_btn.setToolTip(
            "Over SSH (root@127.0.0.1): install SHA-256-verified CydiaWebviewModifier deb via dpkg -i.")
        self.tweak_btn.clicked.connect(self.install_tweak)
        self._action_buttons.append(self.tweak_btn)
        row4.addWidget(self.tweak_btn)
        self.respring_check = QCheckBox("Respring SpringBoard after install")
        self.respring_check.setChecked(True)
        row4.addWidget(self.respring_check)
        tweak_hint = QLabel(
            f"Pinned package: {CYDIA_WEBVIEW_PACKAGE} (Cydia Webview Modifier). Requires OpenSSH.")
        tweak_hint.setObjectName("opHint")
        tweak_hint.setWordWrap(True)
        row4.addWidget(tweak_hint, 1)
        al.addLayout(row4)
        content_layout.addWidget(actions_card)
        content_layout.addStretch(1)

        # ------------------------------------------------------- progress/log
        prog_row = QHBoxLayout()
        prog_row.setSpacing(8)
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        prog_row.addWidget(self.progress, 1)
        self.status_label = QLabel("Idle")
        self.status_label.setObjectName("statusText")
        prog_row.addWidget(self.status_label)
        root.addLayout(prog_row)

        log_card = QFrame()
        log_card.setObjectName("card")
        ll = QVBoxLayout(log_card)
        ll.setContentsMargins(12, 8, 12, 10)
        ll.setSpacing(4)
        log_head = QHBoxLayout()
        lt = QLabel("Activity log")
        lt.setObjectName("sectionTitle")
        log_head.addWidget(lt)
        log_head.addStretch(1)
        clear_btn = IconButton("Clear", "trash", color_role="ghost_text", icon_size=13)
        clear_btn.setObjectName("ghostButton")
        clear_btn.setCursor(Qt.PointingHandCursor)
        clear_btn.clicked.connect(lambda: self.log_view.clear())
        log_head.addWidget(clear_btn)
        ll.addLayout(log_head)
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(4000)
        self.log_view.setMinimumHeight(96)
        self.log_view.setMaximumHeight(170)
        self.log_view.setPlaceholderText("Operation logs and results will appear here.")
        self.log_view.setObjectName("logView")
        ll.addWidget(self.log_view)
        root.addWidget(log_card, 0)

        bottom = QHBoxLayout()
        bottom.addStretch(1)
        self.close_btn = QPushButton("Close")
        self.close_btn.setObjectName("ghostButton")
        self.close_btn.setCursor(Qt.PointingHandCursor)
        self.close_btn.clicked.connect(self._on_close_clicked)
        bottom.addWidget(self.close_btn)
        root.addLayout(bottom)

        self._update_tools_label()
        self._render_status()
        self._sync_carbon_label()

        if auto_refresh:
            QTimer.singleShot(0, self.refresh_status)

    # ------------------------------------------------------------- rendering
    def _update_tools_label(self) -> None:
        tools = self._tools or {}
        parts = []
        for key, label in (("plumesign", "PlumeSign"), ("primepwn", "primepwn"),
                           ("cydia_webview", "Cydia deb")):
            entry = tools.get(key) or {}
            parts.append(f"{label}: {'✓' if entry.get('ok') else '✗'}")
        parts.append(f"Dopamine IPA cached: {'✓' if (tools.get('dopamine_cached') or {}).get('ok') else '✗'}")
        parts.append(f"EverPwnage IPA cached: {'✓' if (tools.get('everpwnage_cached') or {}).get('ok') else '✗'}")
        self.tools_label.setText(" • ".join(parts))

    def _sync_carbon_label(self) -> None:
        plan = (self._status_data or {}).get("plan") or {}
        if str(plan.get("method") or "") == "dopamine":
            self._carbon_url = ""
            self.copy_url_btn.setVisible(False)
            self.carbon_label.setText(
                f"<b>Dopamine on-device step</b>: install v{DOPAMINE_META['version']} IPA, open Dopamine on "
                "the device and tap <b>Jailbreak</b>. Rootless bootstrap appears under <code>/var/jb</code> "
                "(Sileo/Zebra). Semi-untethered: re-open Dopamine and tap Jailbreak after every reboot.")
            return
        self.copy_url_btn.setVisible(True)
        url = str(plan.get("web_url") or CARBON_META["url"])
        cert = str(plan.get("web_cert_url") or CARBON_META["cert_url"])
        self._carbon_url = url
        self.carbon_label.setText(
            f"<b>Carbon URL</b> (open in device Safari, desktop mode off): "
            f"<code>{html.escape(url)}</code>"
            f"<br><span>Cert profile if prompted: <code>{html.escape(cert)}</code></span>")

    def _render_status(self) -> None:
        theme = current_theme()
        data = self._status_data or {}
        info = data.get("info") or {}
        plan = data.get("plan") or {}
        apps = list(data.get("apps_detected") or [])
        untether = str(data.get("untether_detected") or "")
        ssh = bool(data.get("ssh_reachable"))
        tweak = bool(data.get("cydia_tweak_installed"))
        if not data:
            self.summary_label.setText(
                "Not checked yet — click <b>Refresh status</b> to inspect the connected device.")
        else:
            product = info.get("ProductType") or plan.get("product_type") or "?"
            version = info.get("ProductVersion") or plan.get("ios_version") or "?"
            build = info.get("BuildVersion") or plan.get("build_version") or ""
            act = info.get("ActivationState") or plan.get("activation_state") or "?"
            rows = [
                f"<b>Device:</b> {html.escape(str(product))} • iOS {html.escape(str(version))}"
                + (f" ({html.escape(str(build))})" if build else ""),
                f"<b>Activation:</b> {html.escape(str(act))}",
                f"<b>Recommended:</b> {html.escape(str(plan.get('recommended') or 'none'))}",
                f"<b>Cydia:</b> {'yes' if ('cydia' in apps or data.get('cydia_installed')) else 'no'}"
                + (f" • apps: {html.escape(', '.join(apps))}" if apps else ""),
                f"<b>Untether:</b> {html.escape(untether or 'none')}",
                f"<b>OpenSSH:</b> {'reachable' if ssh else 'unavailable'}"
                f" (port {data.get('ssh_port') or self.settings.adv_int('apple_ssh_port', 2222)})",
                f"<b>Cydia tweak:</b> {'installed' if tweak else 'not installed'}",
                f"<b>Dopamine/rootless:</b> "
                f"{'detected' if data.get('dopamine_detected') else ('app installed' if data.get('dopamine_app_installed') else 'not detected')}",
            ]
            self.summary_label.setText("<br>".join(rows))
            self.summary_label.setTextFormat(Qt.RichText)

        self._flow_steps = build_jailbreak_flow_steps(
            data, activation=self._activation_data, tools=self._tools)
        palette = {
            "done": (theme.good, "✓"),
            "action": (theme.warn, "●"),
            "pending": (theme.text_dim, "○"),
            "blocked": (theme.bad, "✕"),
        }
        parts = []
        action_detail = ""
        for step in self._flow_steps:
            color, glyph = palette.get(step.get("state", "pending"), (theme.text_dim, "○"))
            detail = html.escape(step.get("detail", ""))
            title = html.escape(step.get("title", ""))
            parts.append(
                f'<div style="margin: 3px 0;">'
                f'<span style="color:{color}; font-weight:700;">{glyph}</span>&nbsp;'
                f'<span style="color:{theme.text}; font-weight:600;">{title}</span><br>'
                f'<span style="color:{theme.text_soft};">{detail}</span></div>')
        self.steps_label.setText("".join(parts))

        action_step = next((s for s in self._flow_steps if s.get("state") == "action"), None)
        if action_step:
            action_detail = f"<b>Next:</b> {html.escape(action_step.get('detail', ''))}"
            self.next_action_label.setObjectName("warningLabel")
            self.next_action_label.setText(action_detail)
        else:
            if data and all(s.get("state") == "done" for s in self._flow_steps):
                self.next_action_label.setObjectName("callout")
                self.next_action_label.setText(
                    "<b>All workflow steps complete.</b> The device is jailbroken, untethered, "
                    "SSH reachable, and the pinned Cydia tweak is installed.")
            else:
                self.next_action_label.setObjectName("opHint")
                self.next_action_label.setText("")
        self.next_action_label.style().unpolish(self.next_action_label)
        self.next_action_label.style().polish(self.next_action_label)
        self._sync_carbon_label()

    # --------------------------------------------------------------- actions
    def _append_log(self, line: str) -> None:
        self.log_view.appendPlainText(str(line))

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for btn in self._action_buttons:
            btn.setEnabled(not busy)
        self.refresh_btn.setEnabled(not busy)
        self.poll_check.setEnabled(not busy)
        self.copy_url_btn.setEnabled(not busy)
        self.close_btn.setText("Cancel operation" if busy else "Close")
        if not busy:
            self.status_label.setText(self.status_label.text().replace("Running", "Done"))

    def _run_op(self, op_id: str, inputs: dict[str, str], label: str, *, confirm_text: str = "") -> None:
        if self._busy:
            self.status_label.setText("An operation is already running.")
            return
        if confirm_text:
            answer = QMessageBox.question(
                self, f"Confirm: {label}", confirm_text,
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                self._append_log("Cancelled by user before execution.")
                return
            inputs = dict(inputs, confirm="CONFIRM")
        self._set_busy(True)
        self.progress.setValue(0)
        self.status_label.setText(f"Running: {label}…")
        self._append_log("")
        self._append_log(f"━━━ {label} ━━━  {time.strftime('%H:%M:%S')}")
        self._current_op = op_id
        worker = OperationWorker(self.plugin, op_id, dict(inputs), False, self.settings, self.audit, self)
        worker.progress.connect(self._on_progress)
        worker.log.connect(self._append_log)
        worker.finished_result.connect(lambda result, op=op_id, lbl=label: self._on_done(result, op, lbl))
        self._worker = worker
        worker.start()

    def _on_progress(self, percent: int, message: str) -> None:
        self.progress.setValue(percent)
        if message:
            self.status_label.setText(message)

    def _on_done(self, result: OperationResult, op_id: str, label: str) -> None:
        self.progress.setValue(100 if result.ok else self.progress.value())
        self._append_log(("OK: " if result.ok else "FAILED: ") + result.message)
        if result.ok:
            self.status_label.setText(f"{label}: done")
        else:
            self.status_label.setText(f"{label}: failed")
        data = result.data or {}
        if op_id == "jailbreak_status":
            if result.ok or data:
                self._status_data = data
                self._tools = jailbreak_tools_inventory(self.settings.apple_tools_dir)
                self._update_tools_label()
                self._render_status()
        elif op_id == "activation_status":
            if result.ok:
                self._activation_data = data
                self._render_status()
        elif op_id == "fetch_tools":
            self._tools = jailbreak_tools_inventory(self.settings.apple_tools_dir)
            self._update_tools_label()
            self._render_status()
        elif op_id == "jailbreak_prepare":
            steps = data.get("next_steps") or []
            for line in steps:
                self._append_log("  • " + str(line))
        elif op_id == "deb_install":
            pass
        # Refresh read-only state after actions that can change the device/tools.
        if result.ok and op_id in {"jailbreak_prepare", "deb_install"}:
            QTimer.singleShot(150, self.refresh_status)
        self._worker = None
        self._current_op = ""
        self._set_busy(False)

    def refresh_status(self) -> None:
        if self._busy:
            return
        port = self.settings.adv_int("apple_ssh_port", 2222)
        self._run_op("jailbreak_status", {"ssh_port": str(port), "check_ssh": "1"},
                     "Jailbreak status")

    def check_activation(self) -> None:
        if self._busy:
            return
        self._run_op("activation_status", {}, "Activation status (Mode B)")

    def fetch_tools(self) -> None:
        if self._busy:
            return
        tools_dir = self.settings.apple_tools_dir
        self._run_op(
            "fetch_tools", {}, "Fetch verified tools",
            confirm_text=(
                "Download and SHA-256/size verify the pinned external tools into:\n"
                f"{tools_dir}\n\n"
                "• PlumeSign v2.7.3 (MIT, Apple-ID IPA signing)\n"
                "• primepwn Windows release (GPL-3.0, A4 pwn / A5-A6 image upload)\n"
                "• CydiaWebviewModifier deb (MIT)\n"
                f"• Dopamine v{DOPAMINE_META['version']} IPA (MIT, rootless iOS 15+ jailbreak)\n\n"
                "Nothing is bundled in TurboFlash. Continue?"))

    def _prepare_inputs(self) -> dict[str, str]:
        values: dict[str, str] = {"method": self.method_combo.currentText()}
        ipa = self.ipa_edit.text().strip().strip('"')
        if ipa:
            values["ipa_path"] = ipa
        return values

    def prepare_jailbreak(self) -> None:
        if self._busy:
            return
        inputs = self._prepare_inputs()
        method = inputs.get("method", "auto")
        if method == "everpwnage":
            inputs["sign"] = "auto"
        msg = (
            "Prepare the jailbreak for the connected device?\n\n"
            f"Method: {method}\n"
            f"• auto/dopamine signs (PlumeSign if needed) and sideloads Dopamine v{DOPAMINE_META['version']} "
            "IPA on supported iOS 15+ devices; open Dopamine on the device and tap Jailbreak "
            "(rootless semi-untethered; repeat after every reboot).\n"
            "• auto/carbon runs the Carbon WebKit exploit in device Safari; you must open the URL "
            "on the iPad and tap Run (retry 10-30x until Cydia appears).\n"
            "• everpwnage signs (PlumeSign) and sideloads EverPwnage v2.0.3, which installs an app.\n\n"
            "Only continue on a device you own or are authorized to service.")
        self._run_op("jailbreak_prepare", inputs, "Prepare jailbreak", confirm_text=msg)

    def install_tweak(self) -> None:
        if self._busy:
            return
        port = self.settings.adv_int("apple_ssh_port", 2222)
        inputs = {
            "preset": "cydia-webview",
            "ssh_port": str(port),
            "respring": "1" if self.respring_check.isChecked() else "0",
        }
        msg = (
            "Install the pinned, SHA-256-verified Cydia Webview Modifier "
            f"({CYDIA_WEBVIEW_PACKAGE}) on the jailbroken device over SSH "
            f"(root@127.0.0.1:{port})?\n\n"
            "This runs dpkg -i on the device and optionally resprings SpringBoard. "
            "Use only on a device you own or are authorized to service.")
        self._run_op("deb_install", inputs, "Install Cydia tweak", confirm_text=msg)

    def _copy_carbon_url(self) -> None:
        QGuiApplication.clipboard().setText(self._carbon_url)
        self.status_label.setText(f"Copied Carbon URL: {self._carbon_url}")

    def _browse_ipa(self) -> None:
        path, _flt = QFileDialog.getOpenFileName(
            self, "Select jailbreak IPA", self.ipa_edit.text().strip(),
            "IPA files (*.ipa);;All files (*)")
        if path:
            self.ipa_edit.setText(path)

    def _on_poll_toggled(self, checked: bool) -> None:
        if checked:
            self._poll_timer.start()
            self.refresh_status()
        else:
            self._poll_timer.stop()

    def _poll_tick(self) -> None:
        if self.poll_check.isChecked() and not self._busy:
            self.refresh_status()

    # ---------------------------------------------------------- close/cancel
    def _cancel_current(self) -> None:
        if self._worker is not None and self._worker.isRunning():
            self._worker.cancel()
            self.status_label.setText("Cancelling… (stops at the next safe checkpoint)")
            self._append_log("Cancellation requested.")

    def _on_close_clicked(self) -> None:
        if self._busy:
            self._cancel_current()
        else:
            self.reject()

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override
        if self._busy:
            self._cancel_current()
            event.ignore()
            return
        self._poll_timer.stop()
        super().closeEvent(event)

    def reject(self) -> None:
        if self._busy:
            self._cancel_current()
            return
        self._poll_timer.stop()
        super().reject()
