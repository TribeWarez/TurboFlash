import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from turboflash.core.audit import AuditLogger
from turboflash.core.settings import DEFAULTS, load_settings
from turboflash.ui.themes import (
    DARK,
    DEFAULT_THEME,
    LIGHT,
    MATRIX,
    THEMES,
    apply_theme,
    build_stylesheet,
    current_theme,
    get_theme,
    normalize_theme,
    theme_choices,
)


def get_app():
    return QApplication.instance() or QApplication([])


def test_builtin_theme_registry_and_palettes():
    assert DEFAULT_THEME == "matrix"
    assert list(THEMES) == ["dark", "light", "matrix"]
    assert THEMES["dark"] is DARK
    assert THEMES["matrix"] is MATRIX
    assert DEFAULTS["advanced"]["theme"] == "matrix"
    assert "default" in MATRIX.label.lower()
    # Dark keeps the original dark palette values.
    assert DARK.bg == "#0f141b"
    assert DARK.sidebar_bg == "#0a0f15"
    assert DARK.primary_bg == "#1f6feb"
    assert DARK.run_bg == "#238636"
    assert "default" not in DARK.label.lower()
    # Light is a genuine light palette.
    assert LIGHT.is_light is True
    assert not DARK.is_light and not MATRIX.is_light
    assert LIGHT.bg.upper() == "#F3F5F8"
    # Matrix Mode is the default and uses the orange/purple TribeWarez terminal palette.
    assert "orange" in MATRIX.label.lower() and "purple" in MATRIX.label.lower()
    assert MATRIX.accent == "#ff6600"
    assert MATRIX.primary_bg == "#ff6600"
    assert MATRIX.purple == "#9933ff"
    assert MATRIX.run_bg == "#9933ff"
    assert MATRIX.subtle_accent_bg == "rgba(153,51,255,0.15)"
    assert get_theme("light") is LIGHT
    assert get_theme("matrix") is MATRIX
    assert get_theme("dark") is DARK
    assert get_theme("unknown") is MATRIX
    assert normalize_theme("LIGHT") == "light"
    assert normalize_theme("DARK") == "dark"
    assert normalize_theme(None) == "matrix"
    assert [t.key for t in theme_choices()] == ["dark", "light", "matrix"]


def test_stylesheets_use_active_palette():
    sheets = {}
    for key, theme in THEMES.items():
        qss = build_stylesheet(theme)
        sheets[key] = qss
        assert f"background-color: {theme.bg};" in qss
        assert theme.primary_bg in qss
        assert theme.sidebar_bg in qss
        assert "QCheckBox::indicator" in qss
        assert "QToolTip" in qss
        assert "QFrame#operationCard:focus" in qss
        assert "QListWidget#modelPickerList" in qss
        assert "QLabel#navSectionLabel" in qss
        assert "QFrame#deviceStickyHeader" in qss
    assert len(set(sheets.values())) == 3
    assert build_stylesheet("light") == sheets["light"]


def test_theme_preference_persists(tmp_path):
    cfg = tmp_path / "settings.json"
    s = load_settings(user_path=cfg)
    assert s.adv("theme") == "matrix"
    s.set_adv("theme", "dark")
    s.save_user_settings()
    reloaded = load_settings(user_path=cfg)
    assert reloaded.adv("theme") == "dark"
    reloaded.reset_user_settings()
    assert reloaded.adv("theme") == "matrix"


def test_apply_theme_updates_application_and_settings_combo(tmp_path):
    app = get_app()
    try:
        assert apply_theme(app, "light") == "light"
        assert current_theme() is LIGHT
        assert LIGHT.bg in app.styleSheet()
        assert apply_theme(app, "matrix") == "matrix"
        assert current_theme() is MATRIX
        assert MATRIX.bg in app.styleSheet()
        assert apply_theme(app, "dark") == "dark"
        assert current_theme() is DARK
        # Invalid keys fall back to the matrix default.
        assert apply_theme(app, "does-not-exist") == "matrix"
        assert current_theme() is MATRIX

        settings = load_settings(user_path="")
        settings.user_config_path = str(tmp_path / "settings.json")
        settings.paths["apple_ramdisk_dir"] = str(tmp_path / "ramdisks")
        settings.paths["apple_tools_dir"] = str(tmp_path / "apple_tools")
        audit = AuditLogger(log_dir=tmp_path / "logs")
        from turboflash.ui.pages import SettingsPage

        page = SettingsPage(settings, audit)
        idx = page.theme_combo.findData("matrix")
        assert idx >= 0
        # Selecting a theme previews it immediately.
        page.theme_combo.setCurrentIndex(idx)
        app.processEvents()
        assert current_theme() is MATRIX
        assert page.collect()["theme"] == "matrix"
        # Saving persists the selected theme.
        assert page.save() is True
        reloaded = load_settings(user_path=tmp_path / "settings.json")
        assert reloaded.adv("theme") == "matrix"
        page.close()
    finally:
        apply_theme(app, "matrix")
