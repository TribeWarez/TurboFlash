import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from turboflash.app import main as app_main
from turboflash.core.audit import AuditLogger
from turboflash.core.models import (
    BackendKind,
    DeviceMode,
    DeviceSummary,
    OperationContext,
    OperationResult,
    OperationSpec,
    RiskLevel,
)
from turboflash.core.settings import load_settings
from turboflash.plugins.base import Plugin
from turboflash.ui.main_window import APP_STYLE, MainWindow
from turboflash.ui.pages import PluginPage


class DemoPlugin(Plugin):
    id = "demo"
    name = "Demo"
    description = "Demo plugin for UI integration tests."

    def detect(self):
        return [DeviceSummary(self.id, DeviceMode.ADB, "Demo phone", serial="SER123")]

    def operations(self):
        return [
            OperationSpec("ok_op", "Demo success", "Always succeeds.", self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec("fail_op", "Demo failure", "Always fails.", self.id, RiskLevel.SAFE, BackendKind.NATIVE),
        ]

    def run(self, op_id, ctx: OperationContext) -> OperationResult:
        ctx.log("demo log line")
        ctx.progress(50, "halfway")
        if op_id == "ok_op":
            return OperationResult.success("Demo succeeded", {"value": 42})
        return OperationResult.failure("Demo failed intentionally", {"reason": "test"})


def _ensure_app():
    return QApplication.instance() or QApplication([])


def test_plugin_page_runs_operations_and_shows_banners(qtbot, tmp_path, monkeypatch):
    app = _ensure_app()
    app.setStyle("Fusion")
    app.setStyleSheet(APP_STYLE)
    settings = load_settings(user_path="")
    audit = AuditLogger(log_dir=tmp_path / "logs")
    plugin = DemoPlugin(settings)
    page = PluginPage(plugin, settings, audit)
    qtbot.addWidget(page)
    monkeypatch.setattr(page, "_collect_inputs", lambda spec: ({}, False, False))
    outcomes = []
    page.operation_finished.connect(lambda pid, ok, msg: outcomes.append((pid, ok, msg)))
    specs = {s.id: s for s in plugin.operations()}

    page._on_run(specs["ok_op"])
    qtbot.waitUntil(lambda: len(outcomes) == 1, timeout=4000)
    assert outcomes[0] == ("demo", True, "Demo succeeded")
    assert not page.banner.isHidden() and page.banner.property("state") == "success"
    assert "Demo succeeded" in page.banner.text_label.text()
    assert "OK: Demo succeeded" in page.log_view.toPlainText()
    assert '"value": 42' in page.log_view.toPlainText()
    assert page.worker is None
    tail = "\n".join(audit.tail(10))
    assert "START inputs={} dry_run=False" in tail and "RESULT OK: Demo succeeded" in tail

    page._on_run(specs["fail_op"])
    qtbot.waitUntil(lambda: len(outcomes) == 2, timeout=4000)
    assert outcomes[1] == ("demo", False, "Demo failed intentionally")
    assert page.banner.property("state") == "error"
    assert "FAILED: Demo failed intentionally" in page.log_view.toPlainText()
    assert "RESULT FAILED" in "\n".join(audit.tail(10))

    page._clear_log()
    assert page.log_view.toPlainText() == ""
    page.banner.hide()
    page.refresh_devices()
    assert "ADB" in page.device_label.text() and "SER123" in page.device_label.text()


def test_dashboard_refresh_all_updates_cards(qtbot, tmp_path, monkeypatch):
    app = _ensure_app()
    app.setStyle("Fusion")
    app.setStyleSheet(APP_STYLE)
    settings = load_settings(user_path="")
    settings.user_config_path = str(tmp_path / "settings.json")
    settings.advanced["auto_refresh_on_open"] = False
    audit = AuditLogger(log_dir=tmp_path / "logs")
    window = MainWindow(settings=settings, audit=audit)
    qtbot.addWidget(window)
    window._refreshed = set(window.plugins.keys())
    for pid, plugin in window.plugins.items():
        if pid in ("samsung", "mediatek"):
            monkeypatch.setattr(plugin, "detect", lambda pid=pid: [
                DeviceSummary(pid, DeviceMode.ADB, f"{pid} demo phone", serial=f"{pid.upper()}1")])
        else:
            monkeypatch.setattr(plugin, "detect", lambda pid=pid: [
                DeviceSummary(pid, DeviceMode.NONE, f"No {pid} device")])

    window.dashboard.refresh_all()
    assert window.dashboard.card_devices.value_label.text() == "2"
    assert "Samsung: 1" in window.dashboard.card_devices.sub_label.text()
    assert "MediaTek: 1" in window.dashboard.card_devices.sub_label.text()
    assert "ADB" in window.dashboard.platform_cards["samsung"].status_label.text()
    assert "ADB" in window.dashboard.platform_cards["mediatek"].status_label.text()
    assert "No device found" in window.dashboard.platform_cards["apple"].status_label.text()


def test_app_version_flag(capsys):
    assert app_main(["--version"]) == 0
    out = capsys.readouterr().out
    assert "TurboFlash 0.3.0" in out


def test_app_smoke_test_flag(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    _ensure_app()
    assert app_main(["--smoke-test"]) == 0
    assert (tmp_path / "TurboFlash" / "logs").is_dir()
