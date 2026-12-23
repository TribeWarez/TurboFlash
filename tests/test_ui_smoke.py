import os
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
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
    settings.paths["apple_ramdisk_dir"] = str(tmp_path / "ramdisks")
    settings.paths["apple_tools_dir"] = str(tmp_path / "apple_tools")
    (tmp_path / "ramdisks").mkdir()
    (tmp_path / "apple_tools").mkdir()
    audit = AuditLogger(log_dir=tmp_path / "logs")
    window = MainWindow(settings=settings, audit=audit)
    # Avoid triggering device probes in this smoke test.
    window._refreshed = set(window.plugins.keys())
    from turboflash.ui.main_window import brand_logo_pixmap
    from turboflash.ui.themes import MATRIX, current_theme
    assert current_theme() is MATRIX
    assert window.windowFlags() & Qt.FramelessWindowHint
    assert window.title_bar.objectName() == "windowTitleBar"
    assert window.title_bar.min_button.objectName() == "windowControlButton"
    assert window.title_bar.max_button.objectName() == "windowControlButton"
    assert window.title_bar.close_button.objectName() == "windowCloseButton"
    assert window.title_bar.title_label.text().startswith("TurboFlash")
    assert window.logo_label.objectName() == "brandLogo"
    assert not window.logo_label.pixmap().isNull()
    logo = brand_logo_pixmap(48)
    assert not logo.isNull() and 40 <= logo.width() <= 48 and 40 <= logo.height() <= 48
    # Resize cursors live on dedicated edge grips; the window/root must keep the normal arrow cursor.
    root = window.centralWidget()
    assert root.cursor().shape() == Qt.ArrowCursor
    handle_shapes = [h.cursor().shape() for h in root._handles]
    assert handle_shapes.count(Qt.SizeHorCursor) == 2
    assert handle_shapes.count(Qt.SizeVerCursor) == 2
    assert handle_shapes.count(Qt.SizeFDiagCursor) == 2
    assert handle_shapes.count(Qt.SizeBDiagCursor) == 2
    assert window.nav.count() == 18  # 11 pages + 4 section headers + 3 dividers
    assert window.nav_section_titles == [
        "Overview", "Core Platforms", "Additional Chipsets & Brands", "System"]
    assert len(window._nav_divider_rows) == 3
    # Section/divider rows must not also paint item text under their custom widgets (causes underlines).
    for row in window._nav_section_rows + window._nav_divider_rows:
        item = window.nav.item(row)
        assert item.text() == ""
        assert window.nav.itemWidget(item) is not None
    assert list(window._row_by_key.keys()) == [
        "dashboard", "samsung", "qualcomm", "apple", "mediatek", "unisoc", "xiaomi", "huawei",
        "audit", "help", "settings",
    ]
    assert list(window.pages.keys()) == [
        "samsung", "qualcomm", "apple", "mediatek", "unisoc", "xiaomi", "huawei",
    ]
    assert window.global_search.placeholderText() == (
        "Search devices, chipsets, models, or flash types (e.g., EDL, MT6765, iPhone7,2)...")
    assert not window.search_summary_label.isVisible()
    assert window.search_summary_label.text() == ""
    dashboard = window.dashboard
    assert dashboard.subtitle_label.text() == (
        "Unified workspace for multi-brand and chipset device servicing.")
    dashboard.refresh_source_health()
    dashboard.refresh_history()
    for row in sorted(window._row_by_key.values()):
        window.nav.setCurrentRow(row)
        app.processEvents()
    window.open_page("settings")
    app.processEvents()
    assert window.stack.currentWidget() is window.settings_page
    window.show()
    app.processEvents()
    # Section headings and dividers must not be clipped by the nav item padding.
    from PySide6.QtWidgets import QLabel
    for row in window._nav_section_rows:
        wrap = window.nav.itemWidget(window.nav.item(row))
        label = wrap.findChild(QLabel)
        assert label is not None
        assert wrap.height() >= label.sizeHint().height()
    for row in window._nav_divider_rows:
        wrap = window.nav.itemWidget(window.nav.item(row))
        assert wrap.height() >= 1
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
    page._path_rows["_mtk_da_path"].set_value(str(tmp_path / "scaffold_da.bin"))
    page.mtk_da_addr_edit.setText("0x40000000")
    page._path_rows["_mtk_backup_dir"].set_value(str(tmp_path / "mtk_backups"))
    page._path_rows["_mtk_dll_dir"].set_value(str(tmp_path / "dlls"))
    page._path_rows["_sprd_dll_dir"].set_value(str(tmp_path / "sprd_dlls"))
    page._path_rows["_edl_dll_dir"].set_value(str(tmp_path / "edl_dlls"))
    page._path_rows["_apple_ic_info_file"].set_value(str(tmp_path / "IC-Info.sisv"))
    page.apple_ic_info_port_spin.setValue(18081)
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
    assert reloaded.adv("mtk_da_path") == str(tmp_path / "scaffold_da.bin")
    assert reloaded.adv("mtk_da_addr") == "0x40000000"
    assert reloaded.adv("mtk_backup_dir") == str(tmp_path / "mtk_backups")
    assert reloaded.adv("mtk_dll_dir") == str(tmp_path / "dlls")
    assert reloaded.adv("sprd_dll_dir") == str(tmp_path / "sprd_dlls")
    assert reloaded.adv("edl_dll_dir") == str(tmp_path / "edl_dlls")
    assert reloaded.adv("apple_ic_info_file") == str(tmp_path / "IC-Info.sisv")
    assert reloaded.adv("apple_ic_info_port") == 18081
    assert reloaded.adv("apple_ssh_port") == 2223
    assert reloaded.adv("dry_run_default") is True
    # Empty required ISO path blocks saving; optional Apple paths may be blank.
    page._path_rows["_bootra1n_iso"].set_value("")
    assert page.save() is False
    page._path_rows["_bootra1n_iso"].set_value(str(tmp_path / "bootra1n.iso"))
    assert "hacktivator_win" not in page._path_rows
    assert "ramdisk_dir" not in page._path_rows
    assert "bobik_win" not in page._path_rows
    page._path_rows["apple_ramdisk_dir"].set_value("")
    page._path_rows["apple_tools_dir"].set_value("")
    assert page.save() is True
    reloaded2 = load_settings(user_path=cfg)
    assert reloaded2.apple_ramdisk_dir.endswith("ramdisks")
    assert reloaded2.apple_tools_dir.endswith("apple_tools")
    page.close()


def test_input_dialog_values():
    get_app()
    dlg = InputDialog(None, "Test", "Intro", [
        ("line", "port", "Port", "COM9"),
        ("combo", "mode", "Mode", ["system", "recovery"], "recovery"),
        ("check", "dry", "Dry run", True),
        ("int", "num", "Number", 7, 1, 10),
        ("folder", "folder", "Folder", "C:/tmp"),
        ("file", "file", "File", "C:/tmp/a.bin"),
    ])
    vals = dlg.values()
    assert vals == {"port": "COM9", "mode": "recovery", "dry": "1", "num": "7",
                    "folder": "C:/tmp", "file": "C:/tmp/a.bin"}
    assert dlg.accessibleName() == "Test"
    assert dlg._widgets["port"].accessibleName() == "Port"
    assert dlg._widgets["num"].accessibleName() == "Number"
    assert dlg._widgets["folder"].accessibleName() == "Folder"
    dlg.close()


def test_package_select_and_plan_preview_dialogs(tmp_path):
    get_app()
    from tests.test_qcom_flash import make_package
    from turboflash.device.qcom_package import discover_packages
    from turboflash.ui.dialogs import PackageSelectDialog, PlanPreviewDialog
    pkg = make_package(tmp_path, with_sparse=False)
    dlg = PackageSelectDialog(None, discover_packages, "Select package", "Intro", initial_folder=str(pkg))
    vals = dlg.values()
    assert vals["select"] == "1"
    assert Path(vals["rawprogram"]).name == "rawprogram0.xml"
    assert Path(vals["patch"]).name == "patch0.xml"
    assert Path(vals["loader"]).name == "prog_firehose_ddr.elf"
    assert vals["allow_wipe"] == "0"
    dlg.close()
    preview = PlanPreviewDialog(None, "Test", ["line one", "line two"])
    assert "line one" in preview.text.toPlainText()
    assert "line two" in preview.text.toPlainText()
    preview.close()


def test_qualcomm_page_exposes_new_operations(tmp_path):
    get_app()
    settings = load_settings(user_path="")
    settings.advanced["auto_refresh_on_open"] = False
    audit = AuditLogger(log_dir=tmp_path / "logs")
    from turboflash.plugins.qualcomm import QualcommPlugin
    from turboflash.ui.pages import PluginPage
    plugin = QualcommPlugin(settings, edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("no transport")))
    page = PluginPage(plugin, settings, audit)
    ids = {op.id for op in plugin.operations()}
    assert {"edl_plan", "edl_backup_partition", "edl_flash_partition", "edl_flash_package",
            "edl_frp_erase", "fastboot_frp_erase", "fastboot_flash_partition",
            "fastboot_unlock"}.issubset(ids)
    page.close()


def test_plugin_page_risk_sorting_reorders_cards(tmp_path):
    get_app()
    settings = load_settings(user_path="")
    settings.advanced["auto_refresh_on_open"] = False
    audit = AuditLogger(log_dir=tmp_path / "logs")
    from turboflash.plugins.qualcomm import QualcommPlugin
    from turboflash.ui.filtering import RISK_ORDER
    from turboflash.ui.pages import PluginPage
    plugin = QualcommPlugin(settings, edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("no transport")))
    page = PluginPage(plugin, settings, audit)
    original = [card.spec.id for card in page.cards]
    assert page.risk_sort_combo.findData("risk_asc") >= 0
    assert page.risk_sort_combo.findData("risk_desc") >= 0

    page.set_risk_sort("risk_asc")
    risks = [RISK_ORDER[card.spec.risk] for card in page.cards]
    assert risks == sorted(risks)
    assert page.risk_sort_combo.currentData() == "risk_asc"

    page.set_risk_sort("risk_desc")
    risks = [RISK_ORDER[card.spec.risk] for card in page.cards]
    assert risks == sorted(risks, reverse=True)
    assert page.risk_sort_combo.currentData() == "risk_desc"

    page.set_risk_sort("default")
    assert [card.spec.id for card in page.cards] == original
    page.close()


def test_plugin_page_search_filters_by_device_flash_and_processor(tmp_path):
    get_app()
    settings = load_settings(user_path="")
    settings.advanced["auto_refresh_on_open"] = False
    audit = AuditLogger(log_dir=tmp_path / "logs")
    from turboflash.plugins.apple import ApplePlugin
    from turboflash.plugins.generic_adb import HuaweiPlugin
    from turboflash.plugins.qualcomm import QualcommPlugin
    from turboflash.ui.pages import PluginPage

    plugin = QualcommPlugin(settings, edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("no transport")))
    page = PluginPage(plugin, settings, audit)
    visible = page.set_search_filter("EDL", "Flash type")
    visible_ids = {card.spec.id for card in page.cards if not card.isHidden()}
    assert "edl_info" in visible_ids and "edl_flash_package" in visible_ids
    assert "adb_info" not in visible_ids and "fastboot_info" not in visible_ids
    assert visible == len(visible_ids)
    assert "of" in page.ops_count_label.text()
    adb_card = next(card for card in page.cards if card.spec.id == "adb_info")
    assert adb_card.isHidden()

    assert page.set_search_filter("iPhone", "Device type") == 0
    assert not page.ops_empty_label.isHidden()
    assert page.set_search_filter("Snapdragon", "Processor") == len(plugin.operations())
    assert page.ops_empty_label.isHidden()
    assert all(not card.isHidden() for card in page.cards)
    page.close()

    huawei_page = PluginPage(HuaweiPlugin(settings), settings, audit)
    assert huawei_page.set_search_filter("Kirin", "Processor") == len(HuaweiPlugin(settings).operations())
    assert huawei_page.set_search_filter("", "All fields") == len(huawei_page.cards)
    huawei_page.close()

    apple_page = PluginPage(ApplePlugin(settings), settings, audit)
    assert apple_page.set_search_filter("iPhone", "Device type") == len(apple_page.cards)
    assert apple_page.set_search_filter("DFU", "Flash type") < len(apple_page.cards)
    apple_page.close()


def test_global_search_bar_filters_platforms_and_operations(tmp_path):
    app = get_app()
    settings = load_settings(user_path="")
    settings.user_config_path = str(tmp_path / "settings.json")
    settings.advanced["auto_refresh_on_open"] = False
    audit = AuditLogger(log_dir=tmp_path / "logs")
    window = MainWindow(settings=settings, audit=audit)
    window._refreshed = set(window.plugins.keys())
    assert window.global_search.objectName() == "globalSearchEdit"
    assert window.global_search.completer() is not None
    assert window.search_completer.caseSensitivity() == Qt.CaseInsensitive
    assert window.search_completer.filterMode() == Qt.MatchContains
    model_terms = {term.casefold() for term in window.search_completer.model().stringList()}
    assert {"kirin", "ale-l21", "edl", "iphone7,2"}.issubset(model_terms)
    assert window.search_field_combo.findText("Device type") >= 0
    assert window.search_field_combo.findText("Flash type") >= 0
    assert window.search_field_combo.findText("Processor") >= 0
    assert window.search_field_combo.findText("Phone variant") >= 0
    assert "models" in window.pages["huawei"].supported_variants_label.text()
    assert "models" in window.pages["apple"].supported_variants_label.text()
    assert "ale-l21" in {m.casefold() for m in window.pages["huawei"]._variant_models()}
    assert "iphone7,2" in {m.casefold() for m in window.pages["apple"]._variant_models()}
    huawei_card = window.dashboard.platform_cards["huawei"]
    assert "models" in huawei_card.variants_label.text()
    assert "ALE-L21" in huawei_card.variants_label.toolTip()

    from turboflash.ui.filtering import search_suggestions
    assert "Kirin" in search_suggestions("Processor")
    assert "ALE-L21" in search_suggestions("Phone variant")
    assert "EDL/Firehose/Sahara" in search_suggestions("Flash type")
    assert search_suggestions("Processor", "kir") == ["Kirin", "Kirin 620"]
    device_suggestions = set(search_suggestions("Device type"))
    assert {"SM-G991B", "SM-A725F", "ALE-L21", "iPhone7,2", "iPad4,4",
            "MT6789", "SC9863A", "23021RAAEG"}.issubset(device_suggestions)

    window.search_field_combo.setCurrentText("Processor")
    app.processEvents()
    processor_terms = {term.casefold() for term in window.search_completer.model().stringList()}
    assert "kirin" in processor_terms and "ale-l21" not in processor_terms
    window.search_field_combo.setCurrentText("Device type")
    app.processEvents()
    type_terms = {term.casefold() for term in window.search_completer.model().stringList()}
    assert {"sm-g991b", "ale-l21", "iphone7,2", "mt6789", "sc9863a"}.issubset(type_terms)
    window.global_search.setText("SM-G991B")
    app.processEvents()
    assert len(window.pages["samsung"].visible_cards()) == len(window.pages["samsung"].cards)
    assert window.pages["huawei"].visible_cards() == []
    window.global_search.setText("ALE-L21")
    app.processEvents()
    assert len(window.pages["huawei"].visible_cards()) == len(window.pages["huawei"].cards)
    assert len(window.pages["qualcomm"].visible_cards()) == len(window.pages["qualcomm"].cards)
    assert window.pages["samsung"].visible_cards() == []
    window.global_search.setText("Pixel")
    app.processEvents()
    assert len(window.pages["qualcomm"].visible_cards()) == len(window.pages["qualcomm"].cards)
    assert window.pages["samsung"].visible_cards() == []
    window.global_search.setText("")
    window.search_field_combo.setCurrentText("Phone variant")
    app.processEvents()
    variant_terms = {term.casefold() for term in window.search_completer.model().stringList()}
    assert "ale-l21" in variant_terms and "iphone7,2" in variant_terms and "edl" not in variant_terms

    window.search_field_combo.setCurrentText("Processor")
    window.global_search.setText("Kirin")
    app.processEvents()
    assert window.search_summary_label.text().startswith(
        f"{len(window.pages['huawei'].plugin.operations())} operation")
    assert len(window.pages["huawei"].visible_cards()) == len(window.pages["huawei"].cards)
    assert window.pages["qualcomm"].visible_cards() == []
    assert not window.dashboard.platform_cards["huawei"].isHidden()
    assert window.dashboard.platform_cards["samsung"].isHidden()

    window.search_field_combo.setCurrentText("Flash type")
    window.global_search.setText("EDL")
    app.processEvents()
    qual_ids = {card.spec.id for card in window.pages["qualcomm"].cards if not card.isHidden()}
    assert "edl_info" in qual_ids and "adb_info" not in qual_ids
    assert window.pages["samsung"].visible_cards() == []
    assert not window.dashboard.platform_cards["qualcomm"].isHidden()
    assert window.dashboard.platform_cards["samsung"].isHidden()

    window._open_first_search_result()
    assert window.stack.currentWidget() is window.pages["qualcomm"]

    window.search_field_combo.setCurrentText("Phone variant")
    window.global_search.setText("ALE-L21")
    app.processEvents()
    assert len(window.pages["huawei"].visible_cards()) == len(window.pages["huawei"].cards)
    assert len(window.pages["qualcomm"].visible_cards()) == len(window.pages["qualcomm"].cards)
    assert not window.dashboard.platform_cards["huawei"].isHidden()
    assert not window.dashboard.platform_cards["qualcomm"].isHidden()
    assert window.dashboard.platform_cards["apple"].isHidden()

    window.search_field_combo.setCurrentText("Phone variant")
    window.global_search.setText("iPhone7,2")
    app.processEvents()
    assert len(window.pages["apple"].visible_cards()) == len(window.pages["apple"].cards)
    assert window.pages["samsung"].visible_cards() == []
    assert not window.dashboard.platform_cards["apple"].isHidden()
    assert window.dashboard.platform_cards["huawei"].isHidden()

    window.search_field_combo.setCurrentText("All fields")
    window.global_search.setText("")
    app.processEvents()
    assert window.search_summary_label.text() == ""
    assert not window.search_summary_label.isVisible()
    assert all(not card.isHidden() for page in window.pages.values() for card in page.cards)
    assert all(not card.isHidden() for card in window.dashboard.platform_cards.values())
    # Selecting a model from a platform's picker applies a Phone variant search.
    window.pages["huawei"].variant_chosen.emit("ALE-L21")
    app.processEvents()
    assert window.global_search.text() == "ALE-L21"
    assert window.search_field_combo.currentText() == "Phone variant"
    assert window.stack.currentWidget() is window.pages["huawei"]
    assert "ALE-L21" in window.dashboard.platform_cards["huawei"].variants_label.toolTip()
    window.close()
    app.processEvents()


def test_platform_page_header_sticky_sections_and_model_picker(tmp_path):
    app = get_app()
    settings = load_settings(user_path="")
    settings.advanced["auto_refresh_on_open"] = False
    audit = AuditLogger(log_dir=tmp_path / "logs")
    from PySide6.QtWidgets import QLabel, QScrollArea

    from turboflash.plugins.generic_adb import HuaweiPlugin
    from turboflash.plugins.qualcomm import QualcommPlugin
    from turboflash.ui.dialogs import ModelPickerDialog
    from turboflash.ui.pages import OPS_SECTION_ORDER, PluginPage, operation_section

    plugin = QualcommPlugin(
        settings, edl_transport_factory=lambda s: (_ for _ in ()).throw(AssertionError("no transport")))
    page = PluginPage(plugin, settings, audit)
    assert page.platform_badge.text() == "Ready"
    assert page.page_title_label.text() == "Qualcomm"
    chips = [lbl.text() for lbl in page.capability_chips.findChildren(QLabel, "capabilityChip")]
    assert "EDL / Firehose" in chips and "ADB/Fastboot" in chips

    assert page.sticky_header.objectName() == "deviceStickyHeader"
    for widget in (page.device_label, page.refresh_btn, page.progress,
                   page.status_label, page.cancel_btn, page.supported_variants_label,
                   page.variant_picker_btn):
        assert page.sticky_header.isAncestorOf(widget)
    scroll = page.findChild(QScrollArea, "opsScroll")
    assert scroll is not None and not scroll.isAncestorOf(page.sticky_header)

    specs = {op.id: op for op in plugin.operations()}
    assert operation_section(specs["adb_info"]) == "Info"
    assert operation_section(specs["edl_info"]) == "Recovery / EDL"
    assert operation_section(specs["edl_flash_partition"]) == "Flashing"
    assert operation_section(specs["edl_frp_erase"]) == "Destructive"
    assert [name for name, _count in page.ops_sections] == list(OPS_SECTION_ORDER)
    assert sum(count for _name, count in page.ops_sections) == len(page.visible_cards())
    headers = [lbl.text() for lbl in page.findChildren(QLabel, "opsSectionHeader")]
    assert f"Info ({dict(page.ops_sections)['Info']})" in headers
    assert any(h.startswith("Destructive (") for h in headers)

    for card in page.cards:
        assert card.focusPolicy() == Qt.StrongFocus
        assert card.spec.title in card.accessibleName()
        assert card.run_btn.accessibleName()
    page.close()

    huawei = PluginPage(HuaweiPlugin(settings), settings, audit)
    models = huawei._variant_models()
    assert "ale-l21" in {m.casefold() for m in models}
    dlg = ModelPickerDialog(huawei, "Huawei models & variants", models)
    assert dlg.list_widget.count() == len(models)
    assert dlg.search_edit.accessibleName() == "Search models or variants"
    dlg.search_edit.setText("ALE-L21")
    app.processEvents()
    shown = [dlg.list_widget.item(i).text().casefold() for i in range(dlg.list_widget.count())]
    assert shown and all("ale-l21" in name for name in shown)
    assert dlg.selected_model().casefold() in shown
    assert dlg.count_label.text().startswith("1 of") or "of" in dlg.count_label.text()
    dlg.close()
    huawei.close()


def test_settings_environment_table_and_path_actions(tmp_path, monkeypatch):
    app = get_app()
    settings = load_settings(user_path="")
    ramdisk = tmp_path / "ramdisk"
    tools = tmp_path / "apple_tools"
    ramdisk.mkdir()
    tools.mkdir()
    iso = tmp_path / "bootra1n.iso"
    iso.write_bytes(b"iso")
    settings.paths["apple_ramdisk_dir"] = str(ramdisk)
    settings.paths["apple_tools_dir"] = str(tools)
    settings.bootra1n["iso"] = str(iso)
    settings.user_config_path = str(tmp_path / "settings.json")
    from turboflash.ui import pages as pages_module
    from turboflash.ui.pages import SettingsPage

    page = SettingsPage(settings, AuditLogger(log_dir=tmp_path / "logs"))
    assert len(page.env_table.rows) == 4
    assert page.env_table.summary_label.text().startswith("3/3")
    assert page.env_table.rows[0]["badge"].text() == "Found"

    row = page._path_rows["apple_ramdisk_dir"]
    assert row.status_badge.text() == "Found"
    row.copy_btn.click()
    assert app.clipboard().text() == str(ramdisk)
    opened = []
    fake_desktop = type("FakeDesktop", (), {
        "openUrl": staticmethod(lambda url: opened.append(url.toLocalFile()) or True)})
    monkeypatch.setattr(pages_module, "QDesktopServices", fake_desktop)
    row.open_btn.click()
    assert len(opened) == 1 and Path(opened[0]) == ramdisk

    row.set_value("")
    assert row.status_badge.text() == "Optional"
    assert not row.copy_btn.isEnabled() and not row.open_btn.isEnabled()
    iso_row = page._path_rows["_bootra1n_iso"]
    iso_row.set_value("")
    assert iso_row.status_badge.text() == "Missing"
    page.close()


def test_dashboard_card_hierarchy_and_environment_table(tmp_path, monkeypatch):
    app = get_app()
    settings = load_settings(user_path="")
    settings.user_config_path = str(tmp_path / "settings.json")
    settings.advanced["auto_refresh_on_open"] = False
    ramdisk = tmp_path / "ramdisk"
    tools = tmp_path / "apple_tools"
    ramdisk.mkdir()
    tools.mkdir()
    iso = tmp_path / "bootra1n.iso"
    iso.write_bytes(b"iso")
    settings.paths["apple_ramdisk_dir"] = str(ramdisk)
    settings.paths["apple_tools_dir"] = str(tools)
    settings.bootra1n["iso"] = str(iso)
    audit = AuditLogger(log_dir=tmp_path / "logs")
    window = MainWindow(settings=settings, audit=audit)
    window._refreshed = set(window.plugins.keys())
    dashboard = window.dashboard

    from PySide6.QtWidgets import QLabel, QPushButton

    from turboflash.core.models import DeviceMode, DeviceSummary
    from turboflash.ui import pages as pages_module

    button_texts = [b.text() for b in dashboard.findChildren(QPushButton)]
    assert "Settings" not in button_texts
    assert "Audit log" not in button_texts
    assert "Help & safety" not in button_texts
    assert "Help _safety" not in " ".join(button_texts)

    assert dashboard.platform_cards["samsung"].capability_badge.text() == "Ready"
    assert dashboard.platform_cards["qualcomm"].capability_badge.text() == "Ready"
    assert dashboard.platform_cards["apple"].capability_badge.text() == "Ready"
    assert dashboard.platform_cards["mediatek"].capability_badge.text() == "Experimental"
    assert dashboard.platform_cards["unisoc"].capability_badge.text() == "Guides / Info Only"
    assert dashboard.platform_cards["huawei"].capability_badge.text() == "Guides / Info Only"
    chips = [lbl.text() for lbl in
             dashboard.platform_cards["qualcomm"].findChildren(QLabel, "capabilityChip")]
    assert "EDL / Firehose" in chips and "ADB/Fastboot" in chips

    card = dashboard.platform_cards["samsung"]
    assert card.status_label.text() == "Not scanned"
    card.set_scanning(True)
    assert "Scanning" in card.status_label.text()
    card.set_summaries([DeviceSummary("samsung", DeviceMode.ADB, "Samsung demo", serial="X")])
    assert "1 device connected" in card.status_label.text()
    assert "ADB" in card.status_label.text()

    assert dashboard.card_devices.value_label.text() == "0"
    assert dashboard.card_devices.sub_label.text() == "No USB devices detected"
    assert "USB/EDL" in dashboard.card_admin.title_label.text()
    assert dashboard.card_admin.value_label.text() in {"Enabled", "Limited"}
    assert dashboard.card_sources.value_label.text() == "3/3"
    assert not dashboard.card_sources.dot_label.isHidden()
    assert dashboard.card_sources.toolTip() == "Open Environment diagnostics"

    audit.write("Dashboard test event", "INFO", "test")
    dashboard.refresh_history()
    history = dashboard.card_history.value_label.text()
    assert "·" in history and "Just now" in history

    assert len(dashboard.env_rows) == 4
    first_row = dashboard.env_rows[0]
    assert first_row["badge"].text() == "Found"
    assert first_row["path_label"].text() == str(ramdisk)
    action_buttons = first_row["row"].findChildren(QPushButton, "iconActionButton")
    assert len(action_buttons) == 2
    action_buttons[0].click()
    assert app.clipboard().text() == str(ramdisk)
    opened = []
    fake_desktop = type("FakeDesktop", (), {
        "openUrl": staticmethod(lambda url: opened.append(url.toLocalFile()) or True)})
    monkeypatch.setattr(pages_module, "QDesktopServices", fake_desktop)
    action_buttons[1].click()
    assert len(opened) == 1 and Path(opened[0]) == ramdisk

    focused = []
    monkeypatch.setattr(dashboard.scroll, "ensureWidgetVisible",
                        lambda widget, x=0, y=0: focused.append(widget))
    dashboard.card_sources.clicked.emit()
    assert focused == [dashboard.env_card]
    window.close()
    app.processEvents()


def test_audit_page_levels_colors_and_validation():
    get_app()
    from turboflash.core.audit import AUDIT_LEVELS, normalize_audit_level, parse_audit_level
    from turboflash.ui.themes import DARK, LIGHT, MATRIX
    from turboflash.ui.widgets import audit_level_palette

    assert AUDIT_LEVELS == ("INFO", "WARNING", "ERROR", "CRITICAL")
    assert normalize_audit_level("warn") == "WARNING"
    assert parse_audit_level("[2026-12-19 10:00:00] [CRITICAL] [test] boom") == "CRITICAL"
    for theme in (DARK, LIGHT, MATRIX):
        palette = audit_level_palette(theme)
        assert palette["INFO"]["color"] == theme.info
        assert palette["WARNING"]["color"] == theme.warn
        assert palette["ERROR"]["color"] == theme.bad
        assert palette["CRITICAL"]["color"] == theme.red
        assert palette["CRITICAL"]["background"] == theme.bad_bg
        assert palette["ERROR"]["bold"] and palette["CRITICAL"]["bold"]


def test_audit_page_filters_and_colors_lines(tmp_path):
    app = get_app()
    from turboflash.ui.pages import AuditPage

    audit = AuditLogger(log_dir=tmp_path / "logs")
    audit.write("info message", "INFO", "test")
    audit.write("warning message", "WARN", "test")
    audit.write("error message", "ERROR", "test")
    audit.write("critical message", "CRITICAL", "test")
    page = AuditPage(audit)
    assert page.level_combo.findText("INFO") >= 0
    assert page.level_combo.findText("WARNING") >= 0
    assert page.level_combo.findText("ERROR") >= 0
    assert page.level_combo.findText("CRITICAL") >= 0
    assert "WARNING" in page.level_legend.text() and "CRITICAL" in page.level_legend.text()
    assert "info message" in page.view.toPlainText()
    assert "critical message" in page.view.toPlainText()
    assert page.highlighter is not None

    page.level_combo.setCurrentText("WARNING")
    app.processEvents()
    text = page.view.toPlainText()
    assert "warning message" in text and "info message" not in text and "error message" not in text
    page.level_combo.setCurrentText("CRITICAL")
    app.processEvents()
    assert "critical message" in page.view.toPlainText()
    assert "warning message" not in page.view.toPlainText()
    page.close()


def test_main_window_has_dockable_right_audit_log_panel(tmp_path):
    app = get_app()
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QDockWidget

    settings = load_settings(user_path="")
    settings.user_config_path = str(tmp_path / "settings.json")
    settings.advanced["auto_refresh_on_open"] = False
    audit = AuditLogger(log_dir=tmp_path / "logs")
    audit.write("dock initial entry", "INFO", "test")
    window = MainWindow(settings=settings, audit=audit)
    window._refreshed = set(window.plugins.keys())
    assert isinstance(window.log_dock, QDockWidget)
    assert window.dockWidgetArea(window.log_dock) == Qt.RightDockWidgetArea
    features = window.log_dock.features()
    assert features & QDockWidget.DockWidgetMovable
    assert features & QDockWidget.DockWidgetFloatable
    assert features & QDockWidget.DockWidgetClosable
    allowed = window.log_dock.allowedAreas()
    assert allowed & Qt.LeftDockWidgetArea and allowed & Qt.RightDockWidgetArea
    assert allowed & Qt.TopDockWidgetArea and allowed & Qt.BottomDockWidgetArea
    assert not window.log_dock.isHidden()
    assert "dock initial entry" in window.log_panel.view.toPlainText()

    audit.write("dock critical entry", "CRITICAL", "test")
    window.log_panel.refresh()
    assert "dock critical entry" in window.log_panel.view.toPlainText()
    window.log_panel.level_combo.setCurrentText("CRITICAL")
    app.processEvents()
    assert "dock critical entry" in window.log_panel.view.toPlainText()
    assert "dock initial entry" not in window.log_panel.view.toPlainText()

    window.log_toggle_btn.click()
    app.processEvents()
    assert window.log_dock.isHidden()
    assert window.log_toggle_btn.text() == "Log panel"
    window.log_toggle_btn.click()
    app.processEvents()
    assert not window.log_dock.isHidden()
    assert window.log_toggle_btn.text() == "Hide log"
    window.close()
    app.processEvents()


def test_apple_page_exposes_activation_bypass_operations(tmp_path):
    get_app()
    settings = load_settings(user_path="")
    settings.advanced["auto_refresh_on_open"] = False
    audit = AuditLogger(log_dir=tmp_path / "logs")
    from turboflash.plugins.apple import ApplePlugin
    from turboflash.ui.pages import PluginPage
    plugin = ApplePlugin(settings)
    page = PluginPage(plugin, settings, audit)
    ids = {op.id for op in plugin.operations()}
    assert {"activation_deactivate", "activation_bypass", "icloud_fix"}.issubset(ids)
    assert page.apple_flow_btn.text() == "Open guided flow…"
    assert "Guided owner-authorized workflow" in page.apple_flow_hint.text() or \
        "guided flow" in page.apple_flow_hint.text()
    page.close()


def test_apple_jailbreak_flow_dialog_builds_without_device(tmp_path):
    get_app()
    settings = load_settings(user_path="")
    settings.paths["apple_tools_dir"] = str(tmp_path / "tools")
    audit = AuditLogger(log_dir=tmp_path / "logs")
    from turboflash.device.apple_jailbreak import plan_jailbreak
    from turboflash.plugins.apple import ApplePlugin
    from turboflash.ui.apple_flow import AppleJailbreakDialog
    plugin = ApplePlugin(settings)
    dlg = AppleJailbreakDialog(None, plugin, settings, audit, auto_refresh=False)
    info = {"ProductType": "iPad2,2", "ProductVersion": "9.3.5", "BuildVersion": "13G36",
            "ActivationState": "Activated"}
    dlg._status_data = {
        "info": info, "plan": plan_jailbreak(info), "ssh_port": 2222,
        "ssh_reachable": False, "artifacts": {}, "packages": [],
        "apps_detected": ["cydia"], "cydia_installed": True,
        "cydia_tweak_installed": False, "untether_detected": "",
        "jailbroken": True,
    }
    dlg._render_status()
    assert "iPad2,2" in dlg.summary_label.text()
    assert "iocaste untether" in dlg.steps_label.text()
    assert "http://carbon.sep.lol/" in dlg.carbon_label.text()
    assert "PlumeSign: ✗" in dlg.tools_label.text()
    assert "Open guided flow" not in dlg.windowTitle()

    dlg.method_combo.setCurrentText("everpwnage")
    dlg.ipa_edit.setText("C:/tmp/EverPwnage.ipa")
    assert dlg._prepare_inputs() == {"method": "everpwnage",
                                     "ipa_path": "C:/tmp/EverPwnage.ipa"}
    dlg._copy_carbon_url()
    assert "http://carbon.sep.lol/" in dlg.status_label.text()
    assert dlg.prepare_btn.text() == "Prepare jailbreak"
    assert dlg.tweak_btn.text() == "Install pinned Cydia tweak"
    dlg.close()


def test_apple_jailbreak_flow_dialog_renders_dopamine_status(tmp_path):
    get_app()
    settings = load_settings(user_path="")
    settings.paths["apple_tools_dir"] = str(tmp_path / "tools")
    audit = AuditLogger(log_dir=tmp_path / "logs")
    from turboflash.device.apple_jailbreak import plan_jailbreak
    from turboflash.plugins.apple import ApplePlugin
    from turboflash.ui.apple_flow import AppleJailbreakDialog

    plugin = ApplePlugin(settings)
    dlg = AppleJailbreakDialog(None, plugin, settings, audit, auto_refresh=False)
    assert "dopamine" in [dlg.method_combo.itemText(i) for i in range(dlg.method_combo.count())]
    info = {"ProductType": "iPhone12,1", "ProductVersion": "16.5", "BuildVersion": "20F66",
            "ActivationState": "Activated"}
    dlg._status_data = {
        "info": info, "plan": plan_jailbreak(info), "ssh_port": 2222,
        "ssh_reachable": False, "artifacts": {}, "packages": [],
        "apps_detected": [], "cydia_installed": False,
        "cydia_tweak_installed": False, "untether_detected": "",
        "dopamine_detected": False, "dopamine_app_installed": False,
        "jailbroken": False,
    }
    dlg._render_status()
    assert "iPhone12,1" in dlg.summary_label.text()
    assert "Dopamine/rootless:" in dlg.summary_label.text()
    assert "Sideload Dopamine" in dlg.steps_label.text()
    assert "Dopamine on-device step" in dlg.carbon_label.text()
    assert "v3.0.13" in dlg.carbon_label.text()
    assert dlg.copy_url_btn.isHidden()
    dlg.method_combo.setCurrentText("dopamine")
    dlg.ipa_edit.setText("C:/tmp/Dopamine.ipa")
    assert dlg._prepare_inputs() == {"method": "dopamine",
                                     "ipa_path": "C:/tmp/Dopamine.ipa"}
    dlg.close()


def test_apple_jailbreak_flow_dialog_confirms_and_passes_confirm(tmp_path, monkeypatch):
    app = get_app()
    settings = load_settings(user_path="")
    settings.paths["apple_tools_dir"] = str(tmp_path / "tools")
    audit = AuditLogger(log_dir=tmp_path / "logs")
    import time

    from PySide6.QtWidgets import QMessageBox

    from turboflash.core.models import OperationResult
    from turboflash.ui.apple_flow import AppleJailbreakDialog

    captured = []

    class FakePlugin:
        id = "apple"
        name = "Apple"

        def run(self, op_id, ctx):
            captured.append((op_id, dict(ctx.input)))
            return OperationResult.success("fake ok", {})

    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.Yes)
    dlg = AppleJailbreakDialog(None, FakePlugin(), settings, audit, auto_refresh=False)
    dlg.method_combo.setCurrentText("carbon")
    dlg.prepare_jailbreak()
    for _ in range(200):
        app.processEvents()
        if not dlg._busy:
            break
        time.sleep(0.01)
    assert not dlg._busy
    assert captured and captured[0][0] == "jailbreak_prepare"
    assert captured[0][1].get("confirm") == "CONFIRM"
    assert captured[0][1].get("method") == "carbon"
    # Refresh triggered after prepare uses the read-only status op without confirm.
    for _ in range(60):
        app.processEvents()
        if any(op == "jailbreak_status" for op, _ in captured):
            break
        time.sleep(0.02)
    assert any(op == "jailbreak_status" for op, _ in captured)
    # Let the auto-refresh worker finish before closing the dialog.
    for _ in range(200):
        app.processEvents()
        if not dlg._busy:
            break
        time.sleep(0.01)
    dlg.close()
