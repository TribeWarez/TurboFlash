"""Input, confirmation, and USB-write dialogs."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)


def _form_row(form: QFormLayout, label_text: str, widget: QWidget) -> QLabel:
    """Add a form row with a buddy label and accessible name for keyboard/screen-reader use."""
    label = QLabel(label_text)
    label.setObjectName("fieldLabel")
    label.setBuddy(widget)
    form.addRow(label, widget)
    widget.setAccessibleName(label_text)
    return label


def _configure_dialog_buttons(buttons: QDialogButtonBox, ok_text: str = "OK",
                              cancel_text: str = "Cancel") -> None:
    ok = buttons.button(QDialogButtonBox.Ok)
    cancel = buttons.button(QDialogButtonBox.Cancel)
    if ok is not None:
        ok.setText(ok_text)
        ok.setDefault(True)
        ok.setAutoDefault(True)
        ok.setAccessibleName(ok_text)
    if cancel is not None:
        cancel.setText(cancel_text)
        cancel.setAutoDefault(True)
        cancel.setAccessibleName(cancel_text)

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
      ("folder", name, label, default)
      ("file", name, label, default)
    """

    def __init__(self, parent: QWidget | None, title: str, intro: str, fields: list[tuple], warning: str = ""):
        super().__init__(parent)
        self.setObjectName("inputDialog")
        self.setWindowTitle(title)
        self.setAccessibleName(title)
        self.setAccessibleDescription(intro)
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
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        first_field: QWidget | None = None
        for desc in fields:
            kind = desc[0]
            if kind == "line":
                _, name, label, default = desc[:4]
                w = QLineEdit(str(default))
                w.setClearButtonEnabled(True)
                _form_row(form, label, w)
            elif kind == "combo":
                _, name, label, options, default = desc[:5]
                w = QComboBox()
                w.addItems([str(o) for o in options])
                if str(default) in [str(o) for o in options]:
                    w.setCurrentText(str(default))
                _form_row(form, label, w)
            elif kind == "check":
                _, name, label, value = desc[:4]
                w = QCheckBox()
                w.setChecked(bool(value))
                w.setAccessibleName(label)
                form.addRow(label, w)
            elif kind == "int":
                _, name, label, default, minimum, maximum = desc[:6]
                w = QSpinBox()
                w.setRange(int(minimum), int(maximum))
                w.setValue(int(default))
                _form_row(form, label, w)
            elif kind in ("folder", "file"):
                _, name, label, default = desc[:4]
                edit = QLineEdit(str(default))
                edit.setClearButtonEnabled(True)
                edit.setAccessibleName(label)
                btn = QPushButton("Browse...")
                btn.setAccessibleName(f"Browse {label}")
                btn.setCursor(Qt.PointingHandCursor)
                row = QHBoxLayout()
                row.setContentsMargins(0, 0, 0, 0)
                row.addWidget(edit, 1)
                row.addWidget(btn)
                wrap = QWidget()
                wrap.setLayout(row)

                def _browse(_checked=False, _edit=edit, _kind=kind):
                    start = _edit.text().strip()
                    if _kind == "folder":
                        chosen = QFileDialog.getExistingDirectory(self, "Select folder", start)
                    else:
                        chosen, _flt = QFileDialog.getOpenFileName(self, "Select file", start)
                    if chosen:
                        _edit.setText(chosen)

                btn.clicked.connect(_browse)
                _form_row(form, label, wrap)
                if first_field is None:
                    first_field = edit
                self._widgets[name] = edit
                continue
            else:
                continue
            if first_field is None:
                first_field = w
            self._widgets[name] = w
        layout.addLayout(form)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        _configure_dialog_buttons(buttons)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        if first_field is not None:
            first_field.setFocus()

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


class PlanPreviewDialog(QDialog):
    """Read-only plan preview shown before destructive operations."""

    def __init__(self, parent: QWidget | None, title: str, lines: list[str],
                 intro: str = "Review the validated plan before continuing."):
        super().__init__(parent)
        self.setObjectName("planPreviewDialog")
        self.setWindowTitle(f"Plan preview: {title}")
        self.setAccessibleName(f"Plan preview: {title}")
        self.setAccessibleDescription(intro)
        self.setMinimumSize(720, 460)
        layout = QVBoxLayout(self)
        label = QLabel(intro)
        label.setWordWrap(True)
        layout.addWidget(label)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        self.text.setAccessibleName("Operation plan preview")
        self.text.setPlainText("\n".join(lines))
        layout.addWidget(self.text, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        _configure_dialog_buttons(buttons, ok_text="Continue")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.text.setFocus()


def show_plan_preview(parent: QWidget | None, title: str, lines: list[str]) -> bool:
    if not lines:
        return True
    dlg = PlanPreviewDialog(parent, title, lines)
    return dlg.exec() == QDialog.Accepted


class PackageSelectDialog(QDialog):
    """Interactive firmware-package discovery and candidate selection dialog.

    `discover_fn(folder)` must return candidate objects with `.index`,
    `.display_name()`, `.to_dict()`, `.rawprogram`, `.patch`, `.loader`,
    `.risk_flags`, `.warnings`, `.package_dir`.
    """

    def __init__(self, parent: QWidget | None, discover_fn, title: str, intro: str = "",
                 initial_folder: str = ""):
        super().__init__(parent)
        self._discover_fn = discover_fn
        self._candidates: list = []
        self.setObjectName("packageSelectDialog")
        self.setWindowTitle(title)
        self.setAccessibleName(title)
        self.setAccessibleDescription(intro)
        self.setMinimumSize(680, 520)
        layout = QVBoxLayout(self)
        if intro:
            intro_label = QLabel(intro)
            intro_label.setWordWrap(True)
            layout.addWidget(intro_label)

        folder_row = QHBoxLayout()
        self.folder_edit = QLineEdit(str(initial_folder))
        self.folder_edit.setAccessibleName("Firmware package folder")
        browse_btn = QPushButton("Browse...")
        browse_btn.setAccessibleName("Browse firmware package folder")
        scan_btn = QPushButton("Scan packages")
        scan_btn.setAccessibleName("Scan firmware package folder")

        def _browse() -> None:
            chosen = QFileDialog.getExistingDirectory(self, "Select firmware package folder",
                                                      self.folder_edit.text().strip())
            if chosen:
                self.folder_edit.setText(chosen)
                self.scan()

        browse_btn.clicked.connect(_browse)
        scan_btn.clicked.connect(self.scan)
        folder_row.addWidget(self.folder_edit, 1)
        folder_row.addWidget(browse_btn)
        folder_row.addWidget(scan_btn)
        layout.addLayout(folder_row)

        form = QFormLayout()
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        self.combo = QComboBox()
        self.combo.currentIndexChanged.connect(self._on_candidate_changed)
        _form_row(form, "Candidate", self.combo)
        layout.addLayout(form)

        self.risk_label = QLabel("")
        self.risk_label.setWordWrap(True)
        self.risk_label.setObjectName("warningLabel")
        layout.addWidget(self.risk_label)

        paths_form = QFormLayout()
        paths_form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        self.rawprogram_edit = QLineEdit()
        self.patch_edit = QLineEdit()
        self.loader_edit = QLineEdit()
        _form_row(paths_form, "rawprogram XML", self.rawprogram_edit)
        _form_row(paths_form, "patch XML (optional)", self.patch_edit)
        _form_row(paths_form, "Firehose loader (optional)", self.loader_edit)
        layout.addLayout(paths_form)

        self.allow_wipe = QCheckBox("Allow wipe/erase/format-named XML variants (explicit override)")
        self.allow_wipe.setAccessibleName("Allow wipe variant XML packages")
        layout.addWidget(self.allow_wipe)

        self.status_label = QLabel("Choose a folder and click Scan packages, or enter XML paths manually.")
        self.status_label.setWordWrap(True)
        layout.addWidget(self.status_label, 1)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        _configure_dialog_buttons(buttons)
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.folder_edit.setFocus()
        if initial_folder:
            self.scan()

    def scan(self) -> list:
        folder = self.folder_edit.text().strip().strip('"')
        self._candidates = []
        self.combo.blockSignals(True)
        self.combo.clear()
        self.combo.blockSignals(False)
        if not folder:
            self.status_label.setText("Enter or browse a firmware package folder first.")
            return []
        try:
            self._candidates = list(self._discover_fn(folder))
        except Exception as exc:
            self.status_label.setText(f"Discovery failed: {exc}")
            return []
        if not self._candidates:
            self.status_label.setText("No package candidates found.")
            return []
        self.combo.blockSignals(True)
        for cand in self._candidates:
            self.combo.addItem(cand.display_name(), cand.index)
        # Prefer the first candidate that is not marked as a wipe variant.
        default_idx = 0
        for i, cand in enumerate(self._candidates):
            if "wipe_variant" not in getattr(cand, "risk_flags", []):
                default_idx = i
                break
        self.combo.setCurrentIndex(default_idx)
        self.combo.blockSignals(False)
        self._on_candidate_changed(default_idx)
        return self._candidates

    def _selected_candidate(self):
        idx = self.combo.currentIndex()
        if 0 <= idx < len(self._candidates):
            return self._candidates[idx]
        return None

    def _on_candidate_changed(self, _idx: int = 0) -> None:
        cand = self._selected_candidate()
        if cand is None:
            return
        self.rawprogram_edit.setText(str(getattr(cand, "rawprogram", "") or ""))
        self.patch_edit.setText(str(getattr(cand, "patch", "") or ""))
        self.loader_edit.setText(str(getattr(cand, "loader", "") or ""))
        risk = list(getattr(cand, "risk_flags", []) or [])
        warnings = list(getattr(cand, "warnings", []) or [])
        details = [
            f"Folder: {getattr(cand, 'package_dir', '')}",
            f"Program entries: {getattr(cand, 'program_count', 0)}; patch entries: {getattr(cand, 'patch_count', 0)}",
            f"Risk flags: {', '.join(risk) if risk else 'none'}",
        ]
        if warnings:
            details.append("Warnings: " + " | ".join(warnings))
        if "wipe_variant" in risk:
            details.append("This candidate is a wipe/erase/format variant and is blocked unless explicitly allowed.")
            self.allow_wipe.setChecked(False)
        if "gpt_replace" in risk:
            details.append("This candidate replaces/references GPT partitions; a GPT backup is recommended.")
        self.risk_label.setText("\n".join(details))
        self.status_label.setText(
            f"{len(self._candidates)} candidate(s) found. Selected: {cand.display_name()}")

    def _on_accept(self) -> None:
        cand = self._selected_candidate()
        if cand is not None and "wipe_variant" in list(getattr(cand, "risk_flags", []) or []) \
                and not self.allow_wipe.isChecked():
            QMessageBox.warning(
                self, "Wipe variant blocked",
                "The selected candidate is marked as a wipe/erase/format variant. "
                "Tick the explicit override checkbox only if you intend to run it.")
            return
        self.accept()

    def values(self) -> dict[str, str]:
        cand = self._selected_candidate()
        return {
            "package": self.folder_edit.text().strip().strip('"'),
            "select": str(cand.index) if cand is not None else "",
            "rawprogram": self.rawprogram_edit.text().strip().strip('"'),
            "patch": self.patch_edit.text().strip().strip('"'),
            "loader": self.loader_edit.text().strip().strip('"'),
            "allow_wipe": "1" if self.allow_wipe.isChecked() else "0",
        }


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


class ModelPickerDialog(QDialog):
    """Searchable model/variant picker backed by a platform's full documented list."""

    def __init__(self, parent: QWidget | None, title: str, models: list[str],
                 intro: str = "Search the full documented model/variant list."):
        super().__init__(parent)
        self.setObjectName("modelPickerDialog")
        self.setWindowTitle(title)
        self.setAccessibleName(title)
        self.setAccessibleDescription(intro)
        self.setMinimumSize(520, 460)
        self._all_models = list(dict.fromkeys(str(m) for m in models if str(m).strip()))
        layout = QVBoxLayout(self)
        intro_label = QLabel(intro)
        intro_label.setWordWrap(True)
        layout.addWidget(intro_label)
        search_label = QLabel("Search models or variants")
        search_label.setObjectName("fieldLabel")
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Type a model code or variant name...")
        self.search_edit.setClearButtonEnabled(True)
        self.search_edit.setAccessibleName("Search models or variants")
        search_label.setBuddy(self.search_edit)
        layout.addWidget(search_label)
        layout.addWidget(self.search_edit)
        self.list_widget = QListWidget()
        self.list_widget.setObjectName("modelPickerList")
        self.list_widget.setAccessibleName("Documented models and variants")
        self.list_widget.setAlternatingRowColors(False)
        layout.addWidget(self.list_widget, 1)
        self.count_label = QLabel("")
        self.count_label.setObjectName("opHint")
        layout.addWidget(self.count_label)
        self.buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        _configure_dialog_buttons(self.buttons, ok_text="Use model")
        self.ok_button = self.buttons.button(QDialogButtonBox.Ok)
        if self.ok_button is not None:
            self.ok_button.setEnabled(False)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        layout.addWidget(self.buttons)
        self.search_edit.textChanged.connect(self._apply_filter)
        self.list_widget.currentRowChanged.connect(self._sync_ok)
        self.list_widget.itemDoubleClicked.connect(lambda _item: self._accept_if_selected())
        self._apply_filter("")
        self.search_edit.setFocus()

    def filtered_models(self) -> list[str]:
        needle = self.search_edit.text().strip().casefold()
        if not needle:
            return list(self._all_models)
        terms = [t for t in needle.split() if t]
        return [model for model in self._all_models
                if all(term in model.casefold() for term in terms)]

    def _apply_filter(self, _text: str = "") -> None:
        visible = self.filtered_models()
        self.list_widget.blockSignals(True)
        self.list_widget.clear()
        self.list_widget.addItems(visible)
        self.list_widget.blockSignals(False)
        if visible:
            self.list_widget.setCurrentRow(0)
        self._sync_ok()
        self.count_label.setText(
            f"{len(visible)} of {len(self._all_models)} documented model(s)/variant(s)")

    def _sync_ok(self, _row: int = -1) -> None:
        if self.ok_button is not None:
            self.ok_button.setEnabled(self.list_widget.currentItem() is not None)

    def selected_model(self) -> str:
        item = self.list_widget.currentItem()
        return item.text().strip() if item is not None else ""

    def _accept_if_selected(self) -> None:
        if self.selected_model():
            self.accept()

    def accept(self) -> None:
        if self.selected_model():
            super().accept()


class UsbWriteDialog(QDialog):
    """Dedicated dialog for the bootra1n raw USB writer."""

    def __init__(self, parent: QWidget | None, settings: Settings):
        super().__init__(parent)
        self.settings = settings
        self.setObjectName("usbWriteDialog")
        self.setWindowTitle("Write bootra1n ISO to USB")
        self.setAccessibleName("Write bootra1n ISO to USB")
        self.setAccessibleDescription(
            "Destructive raw USB writer: select a physical USB disk, verify the ISO and type the confirmation token.")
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
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        disk_row = QHBoxLayout()
        self.disk_combo = QComboBox()
        self.disk_combo.setAccessibleName("USB disk")
        self.disk_combo.currentIndexChanged.connect(self._on_disk_changed)
        refresh_btn = QPushButton("Refresh")
        refresh_btn.setAccessibleName("Refresh USB disk list")
        refresh_btn.setCursor(Qt.PointingHandCursor)
        refresh_btn.clicked.connect(self.refresh_disks)
        disk_row.addWidget(self.disk_combo, 1)
        disk_row.addWidget(refresh_btn)
        disk_wrap = QWidget()
        disk_wrap.setLayout(disk_row)
        _form_row(form, "USB disk", disk_wrap)

        iso_row = QHBoxLayout()
        self.iso_edit = QLineEdit(settings.bootra1n_iso)
        self.iso_edit.setAccessibleName("ISO file")
        self.iso_edit.setClearButtonEnabled(True)
        self.iso_edit.editingFinished.connect(self._reset_verify_label)
        verify_btn = QPushButton("Verify ISO")
        verify_btn.setAccessibleName("Verify ISO file")
        verify_btn.setCursor(Qt.PointingHandCursor)
        verify_btn.clicked.connect(self.verify_iso)
        iso_row.addWidget(self.iso_edit, 1)
        iso_row.addWidget(verify_btn)
        iso_wrap = QWidget()
        iso_wrap.setLayout(iso_row)
        _form_row(form, "ISO file", iso_wrap)

        self.iso_status = QLabel("Not verified yet.")
        self.iso_status.setObjectName("isoStatus")
        self.iso_status.setWordWrap(True)
        self.iso_status.setAccessibleName("ISO verification status")
        status_label = QLabel("ISO status")
        status_label.setBuddy(self.iso_status)
        form.addRow(status_label, self.iso_status)

        self.allow_unverified = QCheckBox("Allow custom/unverified ISO (only if you trust this file)")
        self.allow_unverified.setAccessibleName("Allow custom or unverified ISO")
        form.addRow("", self.allow_unverified)
        self.verify_check = QCheckBox("Read back and verify SHA-256 after writing")
        self.verify_check.setAccessibleName("Verify SHA-256 after writing")
        self.verify_check.setChecked(True)
        form.addRow("", self.verify_check)
        self.dry_run_check = QCheckBox("Dry run only (validate plan; do not write)")
        self.dry_run_check.setAccessibleName("Dry run only")
        self.dry_run_check.setChecked(settings.adv_bool("dry_run_default", False))
        form.addRow("", self.dry_run_check)
        layout.addLayout(form)

        self.token_hint = QLabel("Select a disk to see the required confirmation token.")
        self.token_hint.setWordWrap(True)
        self.token_hint.setObjectName("warningLabel")
        layout.addWidget(self.token_hint)
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setPlaceholderText("Type ERASE:<number> or the disk serial")
        self.confirm_edit.setAccessibleName("Confirmation token")
        confirm_label = QLabel("Confirmation token")
        confirm_label.setBuddy(self.confirm_edit)
        layout.addWidget(confirm_label)
        layout.addWidget(self.confirm_edit)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        _configure_dialog_buttons(buttons, ok_text="Write ISO")
        buttons.accepted.connect(self._on_accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.disk_combo.setFocus()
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
        self.iso_status.setProperty("state", "")
        self.iso_status.style().unpolish(self.iso_status)
        self.iso_status.style().polish(self.iso_status)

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
        self.iso_status.setProperty("state", "ok" if ok else "error")
        self.iso_status.style().unpolish(self.iso_status)
        self.iso_status.style().polish(self.iso_status)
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
