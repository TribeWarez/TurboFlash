"""Qt worker thread for running plugin operations."""
from __future__ import annotations

import threading

from PySide6.QtCore import QThread, Signal

from turboflash.core.audit import AuditLogger
from turboflash.core.models import OperationContext, OperationResult
from turboflash.core.settings import Settings
from turboflash.plugins.base import Plugin


class OperationWorker(QThread):
    progress = Signal(int, str)
    log = Signal(str)
    finished_result = Signal(object)

    def __init__(self, plugin: Plugin, op_id: str, inputs: dict[str, str], dry_run: bool,
                 settings: Settings, audit: AuditLogger, parent=None):
        super().__init__(parent)
        self.plugin = plugin
        self.op_id = op_id
        self.inputs = dict(inputs)
        self.dry_run = dry_run
        self.settings = settings
        self.audit = audit
        self._cancel = threading.Event()
        self.ctx: OperationContext | None = None

    def cancel(self) -> None:
        self._cancel.set()

    def _on_log(self, line: str) -> None:
        self.log.emit(line)
        self.audit.write(line, "INFO", self.plugin.id, self.op_id)

    def _on_progress(self, percent: int, message: str) -> None:
        self.progress.emit(int(percent), message)

    def run(self) -> None:  # noqa: D401 - QThread entry point
        self.ctx = OperationContext(
            plugin=self.plugin.id, operation=self.op_id, input=self.inputs, dry_run=self.dry_run,
            settings=self.settings, log_cb=self._on_log, progress_cb=self._on_progress,
            cancel_cb=self._cancel.is_set,
        )
        self.audit.write(f"START inputs={self.inputs} dry_run={self.dry_run}", "INFO", self.plugin.id, self.op_id)
        try:
            result = self.plugin.run(self.op_id, self.ctx)
        except Exception as exc:  # never let a worker die silently
            result = OperationResult.failure(f"Unexpected error: {exc}")
        self.audit.write("RESULT " + ("OK" if result.ok else "FAILED") + ": " + result.message,
                         "INFO" if result.ok else "ERROR", self.plugin.id, self.op_id)
        self.finished_result.emit(result)
