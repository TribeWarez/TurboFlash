"""Input, confirmation, and USB-write dialogs."""
from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from turboflash.core.models import OperationSpec, RiskLevel
from turboflash.core.settings import Settings
from turboflash.usb.writer import enumerate_usb_disks, validate_iso


class InputDialog(QDialog):
    """Generic form dialog.

    Field descriptors:
      ("line", name, label, default)
      ("combo", name, label, [options], default)
      ("check", name, label, bool)
      ("int", name, label, default, min, max)
    """

    def __init__(self, parent: QWidget | None, title: str, intro: str, fields: list[tuple], warning: str = ""):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(560)
        self._widgets: dict[str, QWidget] = {}
        layout = QVBoxLayout(self)
        intro_label = QLabel(intro)
        intro_label.setWordWrap(True)
        layout.addWidget(intro_label)
        if warning:
            warn = QLabel("⚠ " + warning)
            warn.setWordWrap(True)
            warn.setObjectName("warningLabel")
            layout.addWidget(warn)
        form = QFormLayout()
        for desc in fields:
            kind = desc[0]
            if kind == "line":
                _, name, label, default = desc[:4]
                w = QLineEdit(str(default))
                form.addRow(label, w)
            elif kind == "combo":
                _, name, label, options, default = desc[:5]
                w = QComboBox()
                w.addItems([str(o) for o in options])
                if str(default) in [str(o) for o in options]:
                    w.setCurrentText(str(default))
                form.addRow(label, w)
            elif kind == "check":
                _, name, label, value = desc[:4]
                w = QCheckBox()
                w.setChecked(bool(value))
                form.addRow(label, w)
            elif kind == "int":
                _, name, label, default, minimum, maximum = desc[:6]
                w = QSpinBox()
                w.setRange(int(minimum), int(maximum))
                w.setValue(int(default))
                form.addRow(label, w)
            else:
                continue
            self._widgets[name] = w
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)

    def values(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for name, w in self._widgets.items():
            if isinstance(w, QLineEdit):
                out[name] = w.text().strip()
            elif isinstance(w, QComboBox):
                out[name] = w.currentText()
            elif isinstance(w, QCheckBox):
                out[name] = "1" if w.isChecked() else "0"
            elif isinstance(w, QSpinBox):
                out[name] = str(w.value())
        return out


def confirm_operation(parent: QWidget | None, spec: OperationSpec, summary: str = "") -> bool:
    if spec.risk == RiskLevel.SAFE and not spec.requires_confirmation:
        return True
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Warning if spec.risk != RiskLevel.DESTRUCTIVE else QMessageBox.Critical)
    box.setWindowTitle(f"Confirm: {spec.title}")
    risk = "DESTRUCTIVE" if spec.risk == RiskLevel.DESTRUCTIVE else "CAUTION"
    text = f"{risk} operation\n\n{spec.description}"
    if summary:
        text += f"\n\n{summary}"
    if spec.experimental:
        text += "\n\nExperimental/portable workflow: verify on a device you own or are authorized to service."
    box.setText(text)
    box.setInformativeText("Only continue if you understand the effect and are authorized to service this device.")
    box.setStandardButtons(QMessageBox.Yes | QMessageBox.Cancel)
    box.setDefaultButton(QMessageBox.Cancel)
    return box.exec() == QMessageBox.Yes


class UsbWriteDialog(QDialog):
    """Dedicated dialog for the bootra1n raw USB writer."""

    def __init__(self, parent: QWidget | None, settings: Settings):
        super().__init__(parent)
        self.settings = settings
        self.setWindowTitle("Write bootra1n ISO to USB")
        self.setMinimumWidth(640)
        self._disks = []
        self._iso_info = None

        layout = QVBoxLayout(self)
        warn = QLabel("DESTRUCTIVE: every partition on the selected physical USB disk will be overwritten. "
                      "Only USB disks are listed; system/boot/disk 0 are refused by the writer.")
        warn.setWordWrap(True)
        warn.setObjectName("warningLabel")
        layout.addWidget(warn)

        form = QFormLayout()
        disk_row = QHBoxLayout()
        self.disk_combo = QComboBox()
        self.disk_combo.currentIndexChanged.connect(self._on_disk_changed)
        refresh_btn = QPushButton("Refresh")
        refresh_btn.clicked.connect(self.refresh_disks)
        disk_row.addWidget(self.disk_combo, 1)
        disk_row.addWidget(refresh_btn)
        disk_wrap = QWidget()
        disk_wrap.setLayout(disk_row)
        form.addRow("USB disk", disk_wrap)

        iso_row = QHBoxLayout()
        self.iso_edit = QLineEdit(settings.bootra1n_iso)
        self.iso_edit.editingFinished.connect(self._reset_verify_label)
        verify_btn = QPushButton("Verify ISO")
        verify_btn.clicked.connect(self.verify_iso)
        iso_row.addWidget(self.iso_edit, 1)
        iso_row.addWidget(verify_btn)
        iso_wrap = QWidget()
        iso_wrap.setLayout(iso_row)
        form.addRow("ISO file", iso_wrap)

        self.iso_status = QLabel("Not verified yet.")
        self.iso_status.setWordWrap(True)
        form.addRow("ISO status", self.iso_status)

        self.allow_unverified = QCheckBox("Allow custom/unverified ISO (only if you trust this file)")
        form.addRow("", self.allow_unverified)
        self.verify_check = QCheckBox("Read back and verify SHA-256 after writing")
        self.verify_check.setChecked(True)
        form.addRow("", self.verify_check)
        self.dry_run_check = QCheckBox("Dry run only (validate plan; do not write)")
        self.dry_run_check.setChecked(settings.adv_bool("dry_run_default", False))
        form.addRow("", self.dry_run_check)
        layout.addLayout(form)

        self.token_hint = QLabel("Select a disk to see the required confirmation token.")
        self.token_hint.setWordWrap(True)
        self.token_hint.setObjectName("warningLabel")
        layout.addWidget(self.token_hint)
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setPlaceholderText("Type ERASE:<number> or the disk serial")
        layout.addWidget(QLabel("Confirmation token"))
        layout.addWidget(self.confirm_edit)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Write ISO")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.refresh_disks()

    def refresh_disks(self) -> None:
        self._disks = enumerate_usb_disks()
        self.disk_combo.blockSignals(True)
        self.disk_combo.clear()
        if not self._disks:
            self.disk_combo.addItem("No physical USB disks detected", None)
            self.disk_combo.setEnabled(False)
        else:
            self.disk_combo.setEnabled(True)
            for d in self._disks:
                self.disk_combo.addItem(d.display_name(), d)
        self.disk_combo.blockSignals(False)
        self._on_disk_changed()

    def selected_disk(self):
        data = self.disk_combo.currentData()
        return data if data is not None else None

    def _on_disk_changed(self) -> None:
        disk = self.selected_disk()
        if disk is None:
            self.token_hint.setText("Select a physical USB disk. If your USB drive is not listed, check the connection and run as Administrator.")
            return
        serial_note = f" or serial {disk.serial}" if disk.serial else ""
        self.token_hint.setText(
            f"Target: {disk.display_name()}\nVolumes: {', '.join(disk.volumes) or 'none'}\n"
            f"Type exactly {disk.expected_confirm_token}{serial_note} to enable writing.")

    def _reset_verify_label(self) -> None:
        self._iso_info = None
        self.iso_status.setText("Not verified yet.")

    def verify_iso(self) -> bool:
        iso_path = self.iso_edit.text().strip()
        pinned = iso_path.lower() == self.settings.bootra1n_iso.lower()
        info = validate_iso(iso_path,
                            expected_sha256=self.settings.bootra1n_sha256 if pinned else "",
                            expected_size=self.settings.bootra1n_size if pinned else None)
        self._iso_info = info
        ok = info.size_ok and info.sha256_ok and info.is_hybrid
        if ok:
            self.iso_status.setText(
                f"OK — {info.size} bytes; SHA-256 {info.sha256}; hybrid MBR+ISO9660 image verified."
                + (" (pinned bootra1n)" if pinned else " (custom ISO: not pinned)"))
        else:
            self.iso_status.setText("FAILED — " + "; ".join(info.issues) + f" (computed SHA-256 {info.sha256 or 'n/a'})")
        self.iso_status.setStyleSheet("color: #7ee787;" if ok else "color: #ff7b72;")
        return ok

    def _on_accept(self) -> None:
        disk = self.selected_disk()
        if disk is None:
            QMessageBox.warning(self, "No disk", "No physical USB disk is selected.")
            return
        iso_path = self.iso_edit.text().strip()
        if not iso_path:
            QMessageBox.warning(self, "No ISO", "Select an ISO file.")
            return
        pinned = iso_path.lower() == self.settings.bootra1n_iso.lower()
        info = validate_iso(iso_path,
                            expected_sha256=self.settings.bootra1n_sha256 if pinned else "",
                            expected_size=self.settings.bootra1n_size if pinned else None)
        self._iso_info = info
        self.verify_iso()
        if not info.size_ok or not info.is_hybrid:
            QMessageBox.critical(self, "ISO validation failed", "The selected ISO failed validation:\n" + "\n".join(info.issues))
            return
        if (not info.sha256_ok or not pinned) and not self.allow_unverified.isChecked():
            QMessageBox.critical(
                self, "ISO not accepted",
                "The ISO SHA-256 does not match the pinned bootra1n hash, or it is a custom/unpinned file.\n"
                "Tick 'Allow custom/unverified ISO' if you trust this file.")
            return
        if not self.dry_run_check.isChecked():
            expected = {disk.expected_confirm_token}
            if disk.serial:
                expected.add(disk.serial)
                if len(disk.serial) >= 6:
                    expected.add(disk.serial[-6:])
            if self.confirm_edit.text().strip() not in expected:
                QMessageBox.warning(self, "Confirmation mismatch",
                                    f"Type {disk.expected_confirm_token} or the disk serial exactly.")
                return
            if QMessageBox.question(self, "Final confirmation",
                                    f"Erase ALL data on:\n{disk.display_name()}\nVolumes: {', '.join(disk.volumes) or 'none'}\n\n"
                                    f"and write:\n{iso_path}\n\nContinue?",
                                    QMessageBox.Yes | QMessageBox.Cancel,
                                    QMessageBox.Cancel) != QMessageBox.Yes:
                return
        self.accept()

    def values(self) -> dict[str, str]:
        disk = self.selected_disk()
        return {
            "disk_number": str(disk.number) if disk else "",
            "disk_serial": disk.serial if disk else "",
            "disk_size": str(disk.size_bytes) if disk else "",
            "iso_path": self.iso_edit.text().strip(),
            "confirm": self.confirm_edit.text().strip(),
            "allow_unverified": "1" if self.allow_unverified.isChecked() else "0",
            "verify": "1" if self.verify_check.isChecked() else "0",
            "dry_run": "1" if self.dry_run_check.isChecked() else "0",
        }
