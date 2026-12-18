import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from turboflash.core.audit import AuditLogger
from turboflash.core.settings import load_settings
from turboflash.ui.dialogs import InputDialog
from turboflash.ui.main_window import APP_STYLE, MainWindow


def get_app():
    return QApplication.instance() or QApplication([])


def test_main_window_builds_and_switches_pages(tmp_path, monkeypatch):
    app = get_app()
    app.setStyle("Fusion")
    app.setStyleSheet(APP_STYLE)
    settings = load_settings(user_path="")
    settings.user_config_path = str(tmp_path / "settings.json")
    settings.advanced["auto_refresh_on_open"] = False
    settings.paths["ramdisk_dir"] = str(tmp_path / "ramdisk")
    settings.paths["hacktivator_win"] = str(tmp_path / "hack")
    settings.paths["ultimate_sams_dir"] = str(tmp_path / "sams")
    settings.paths["qc_fire_dir"] = str(tmp_path / "qcf")
    (tmp_path / "sams").mkdir()
    (tmp_path / "qcf").mkdir()
    (tmp_path / "ramdisk").mkdir()
    (tmp_path / "hack").mkdir()
    (tmp_path / "ramdisk" / "ramdisk.ps1").write_text("# stub", encoding="utf-8")
    for rel in ("tools/irecovery/irecovery.exe", "drivers/gaster/win64/gaster.exe",
                "Library/iproxy.exe", "tools/SetDfuDriver.exe"):
        p = tmp_path / "ramdisk" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"stub")
    for name in ("ideviceinfo.exe", "idevice_id.exe", "imobiledevice.dll"):
        (tmp_path / "hack" / name).write_bytes(b"stub")
    for rel in ("adb.exe", "fastboot.exe"):
        (tmp_path / "sams" / rel).write_bytes(b"stub")
        (tmp_path / "qcf" / rel).write_bytes(b"stub")
    audit = AuditLogger(log_dir=tmp_path / "logs")
    window = MainWindow(settings=settings, audit=audit)
    # Avoid triggering device probes in this smoke test.
    window._refreshed = set(window.plugins.keys())
    assert window.nav.count() == 11
    assert list(window._row_by_key.keys()) == [
        "dashboard", "samsung", "qualcomm", "apple", "mediatek", "unisoc", "xiaomi", "huawei",
        "audit", "help", "settings",
    ]
    assert list(window.pages.keys()) == [
        "samsung", "qualcomm", "apple", "mediatek", "unisoc", "xiaomi", "huawei",
    ]
    dashboard = window.dashboard
    dashboard.refresh_source_health()
    dashboard.refresh_history()
    for row in range(window.nav.count()):
        window.nav.setCurrentRow(row)
        app.processEvents()
    window.open_page("settings")
    app.processEvents()
    assert window.stack.currentWidget() is window.settings_page
    window.show()
    app.processEvents()
    window.close()
    app.processEvents()


def test_settings_page_saves_and_reloads(tmp_path):
    get_app()
    settings = load_settings(user_path="")
    cfg = tmp_path / "settings.json"
    settings.user_config_path = str(cfg)
    audit = AuditLogger(log_dir=tmp_path / "logs")
    from turboflash.ui.pages import SettingsPage
    page = SettingsPage(settings, audit)
    page.samsung_port_edit.setText("COM7")
    page.samsung_wait_spin.setValue(1200)
    page.edl_memory_combo.setCurrentText("ufs")
    page._path_rows["_edl_loader"].set_value(str(tmp_path / "prog_firehose_ddr.elf"))
    page._path_rows["_edl_backup_dir"].set_value(str(tmp_path / "backups"))
    page.ssh_port_spin.setValue(2223)
    page.chk_dry_run.setChecked(True)
    assert page.save() is True
    assert cfg.is_file()
    reloaded = load_settings(user_path=cfg)
    assert reloaded.adv("samsung_default_port") == "COM7"
    assert reloaded.adv("samsung_at_wait_ms") == 1200
    assert reloaded.adv("edl_memory") == "ufs"
    assert reloaded.adv("edl_loader") == str(tmp_path / "prog_firehose_ddr.elf")
    assert reloaded.adv("edl_backup_dir") == str(tmp_path / "backups")
    assert reloaded.adv("apple_ssh_port") == 2223
    assert reloaded.adv("dry_run_default") is True
    # Empty required path must block saving.
    page._path_rows["ramdisk_dir"].set_value("")
    assert page.save() is False
    page.close()


def test_input_dialog_values():
    get_app()
    dlg = InputDialog(None, "Test", "Intro", [
        ("line", "port", "Port", "COM9"),
        ("combo", "mode", "Mode", ["system", "recovery"], "recovery"),
        ("check", "dry", "Dry run", True),
        ("int", "num", "Number", 7, 1, 10),
    ])
    vals = dlg.values()
    assert vals == {"port": "COM9", "mode": "recovery", "dry": "1", "num": "7"}
    dlg.close()
