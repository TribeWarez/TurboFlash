"""Built-in visual themes for TurboFlash.

``matrix`` (orange/purple terminal-inspired "Matrix Mode") is the default.
Two additional themes are available:

* ``dark``   - the original TurboFlash dark workspace.
* ``light``  - a bright, high-contrast workspace.

Use :func:`apply_theme` to switch the active theme for the running
``QApplication`` and :func:`current_theme` to read the palette from widgets
that need to paint or build inline rich text.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from PySide6.QtCore import QObject, Signal

if TYPE_CHECKING:  # pragma: no cover - typing only
    from PySide6.QtWidgets import QApplication

# Matrix Mode palette from the TribeWarez terminal reference implementation.
MATRIX_ORANGE = "#ff6600"
MATRIX_PURPLE = "#9933ff"
MATRIX_DIM = "rgba(153,51,255,0.15)"


@dataclass(frozen=True)
class Theme:
    key: str
    label: str
    description: str
    is_light: bool

    # Surfaces
    bg: str
    sidebar_bg: str
    surface: str
    surface_alt: str
    surface_hover: str
    input_bg: str
    log_bg: str
    popup_bg: str
    dialog_bg: str
    tooltip_bg: str
    tooltip_text: str
    tooltip_border: str

    # Typography
    text: str
    text_bright: str
    text_soft: str
    text_muted: str
    text_dim: str
    text_subtle: str
    text_desc: str
    text_field: str
    text_disabled: str

    # Lines
    border: str
    border_soft: str
    border_hover: str
    separator: str
    input_border: str
    checkbox_border: str

    # Accent / identity
    accent: str
    accent_hover: str
    accent_pressed: str
    accent_ink: str
    icon_box_bg: str
    icon_box_border: str
    subtle_accent_bg: str
    callout_border: str

    # Primary & run buttons
    primary_bg: str
    primary_hover: str
    primary_pressed: str
    primary_ink: str
    run_bg: str
    run_hover: str
    run_ink: str
    disabled_bg: str
    disabled_text: str

    # Ghost buttons
    ghost_bg: str
    ghost_text: str
    ghost_border: str
    ghost_hover_bg: str
    ghost_hover_border: str
    ghost_hover_text: str
    ghost_pressed_bg: str
    ghost_disabled_bg: str
    ghost_disabled_text: str
    ghost_disabled_border: str

    # Quick actions / navigation
    quick_bg: str
    quick_text: str
    quick_border: str
    quick_hover_bg: str
    quick_hover_border: str
    quick_hover_text: str
    nav_text: str
    nav_selected_bg: str
    nav_selected_text: str
    nav_hover_bg: str
    scroll_handle: str
    scroll_handle_hover: str
    hover_overlay: str

    # Status colors
    good: str
    good_bg: str
    good_border: str
    good_ink: str
    warn: str
    warn_bg: str
    warn_border: str
    warn_ink: str
    warn_toast_border: str
    bad: str
    bad_bg: str
    bad_border: str
    bad_ink: str
    info: str
    info_bg: str
    info_border: str
    info_ink: str

    # Badges
    badge_danger_bg: str
    badge_danger_ink: str
    badge_warn_bg: str
    badge_warn_ink: str
    badge_info_bg: str
    badge_info_ink: str
    badge_ok_bg: str
    badge_ok_ink: str

    # Misc semantic colors used by icons and device status
    purple: str
    blue: str
    orange: str
    green: str
    red: str
    yellow: str
    muted_mode: str
    icon_inactive: str


DARK = Theme(
    key="dark",
    label="Dark",
    description="The original TurboFlash dark workspace.",
    is_light=False,
    bg="#0f141b",
    sidebar_bg="#0a0f15",
    surface="#151c26",
    surface_alt="#0d131a",
    surface_hover="#1a2636",
    input_bg="#0d131a",
    log_bg="#090d12",
    popup_bg="#121922",
    dialog_bg="#121922",
    tooltip_bg="#1b2432",
    tooltip_text="#e6edf3",
    tooltip_border="#2c3a4d",
    text="#e6edf3",
    text_bright="#ffffff",
    text_soft="#c9d6e5",
    text_muted="#9aa8ba",
    text_dim="#7d8da1",
    text_subtle="#8b9bb0",
    text_desc="#a8b6c8",
    text_field="#dbe5f0",
    text_disabled="#6e7d8f",
    border="#243041",
    border_soft="#1f2a37",
    border_hover="#35506f",
    separator="#243041",
    input_border="#2b394b",
    checkbox_border="#40546b",
    accent="#58a6ff",
    accent_hover="#79c0ff",
    accent_pressed="#1f6feb",
    accent_ink="#ffffff",
    icon_box_bg="#16283d",
    icon_box_border="#2a4a6b",
    subtle_accent_bg="rgba(88,166,255,0.08)",
    callout_border="#365070",
    primary_bg="#1f6feb",
    primary_hover="#388bfd",
    primary_pressed="#1858b8",
    primary_ink="#ffffff",
    run_bg="#238636",
    run_hover="#2ea043",
    run_ink="#ffffff",
    disabled_bg="#27323f",
    disabled_text="#6e7d8f",
    ghost_bg="#18222f",
    ghost_text="#c9d6e5",
    ghost_border="#2b3b4f",
    ghost_hover_bg="#223044",
    ghost_hover_border="#3a506a",
    ghost_hover_text="#ffffff",
    ghost_pressed_bg="#131c27",
    ghost_disabled_bg="#151d27",
    ghost_disabled_text="#5f6f82",
    ghost_disabled_border="#1f2a37",
    quick_bg="#101720",
    quick_text="#c9d6e5",
    quick_border="#243041",
    quick_hover_bg="#1a2636",
    quick_hover_border="#35506f",
    quick_hover_text="#ffffff",
    nav_text="#9fb0c6",
    nav_selected_bg="#1b2d44",
    nav_selected_text="#ffffff",
    nav_hover_bg="#15212f",
    scroll_handle="#2a394c",
    scroll_handle_hover="#3c526d",
    hover_overlay="#ffffff18",
    good="#3fb950",
    good_bg="#12261a",
    good_border="#238636",
    good_ink="#7ee787",
    warn="#ffb86b",
    warn_bg="#2a1f12",
    warn_border="#5c4321",
    warn_ink="#ffcf80",
    warn_toast_border="#9e6a03",
    bad="#ff7b72",
    bad_bg="#2d1517",
    bad_border="#da3633",
    bad_ink="#ff9b9b",
    info="#58a6ff",
    info_bg="#132033",
    info_border="#1f3b5c",
    info_ink="#8cc8ff",
    badge_danger_bg="#5c1a1a",
    badge_danger_ink="#ff9b9b",
    badge_warn_bg="#4a3515",
    badge_warn_ink="#ffcf80",
    badge_info_bg="#17304d",
    badge_info_ink="#8cc8ff",
    badge_ok_bg="#173b24",
    badge_ok_ink="#7ee787",
    purple="#d2a8ff",
    blue="#58a6ff",
    orange="#ff9e64",
    green="#3fb950",
    red="#ff7b72",
    yellow="#ffb86b",
    muted_mode="#7d8da1",
    icon_inactive="#8fa1b8",
)

LIGHT = Theme(
    key="light",
    label="Light",
    description="A bright, high-contrast light workspace.",
    is_light=True,
    bg="#f3f5f8",
    sidebar_bg="#e8ecf2",
    surface="#ffffff",
    surface_alt="#f6f8fb",
    surface_hover="#eef3f9",
    input_bg="#ffffff",
    log_bg="#f8fafc",
    popup_bg="#ffffff",
    dialog_bg="#ffffff",
    tooltip_bg="#1f2937",
    tooltip_text="#f8fafc",
    tooltip_border="#374151",
    text="#1f2937",
    text_bright="#0b1220",
    text_soft="#374151",
    text_muted="#4b5563",
    text_dim="#667085",
    text_subtle="#5f6b7a",
    text_desc="#4b5563",
    text_field="#1f2937",
    text_disabled="#9aa4b2",
    border="#d5dce6",
    border_soft="#e2e8f0",
    border_hover="#8fb3d9",
    separator="#d5dce6",
    input_border="#b8c2cf",
    checkbox_border="#8c959f",
    accent="#0969da",
    accent_hover="#1a7fdb",
    accent_pressed="#0757b8",
    accent_ink="#ffffff",
    icon_box_bg="#e8f2fd",
    icon_box_border="#b6d4f5",
    subtle_accent_bg="rgba(9,105,218,0.10)",
    callout_border="#b6d4f5",
    primary_bg="#0969da",
    primary_hover="#1a7fdb",
    primary_pressed="#0757b8",
    primary_ink="#ffffff",
    run_bg="#1a7f37",
    run_hover="#2da44e",
    run_ink="#ffffff",
    disabled_bg="#e5e7eb",
    disabled_text="#9aa4b2",
    ghost_bg="#ffffff",
    ghost_text="#374151",
    ghost_border="#cfd8e3",
    ghost_hover_bg="#eef4fb",
    ghost_hover_border="#8fb3d9",
    ghost_hover_text="#0b1220",
    ghost_pressed_bg="#e2eaf4",
    ghost_disabled_bg="#f3f4f6",
    ghost_disabled_text="#9aa4b2",
    ghost_disabled_border="#e2e8f0",
    quick_bg="#f8fafc",
    quick_text="#374151",
    quick_border="#d5dce6",
    quick_hover_bg="#e8f2fd",
    quick_hover_border="#8fb3d9",
    quick_hover_text="#0b1220",
    nav_text="#475569",
    nav_selected_bg="#dbeafe",
    nav_selected_text="#0b3b70",
    nav_hover_bg="#e2e8f0",
    scroll_handle="#c1cad6",
    scroll_handle_hover="#94a3b8",
    hover_overlay="rgba(0,0,0,0.08)",
    good="#1a7f37",
    good_bg="#e8f5ec",
    good_border="#8bc29a",
    good_ink="#116329",
    warn="#9a6700",
    warn_bg="#fff6e5",
    warn_border="#e3b95c",
    warn_ink="#7a4d00",
    warn_toast_border="#d4a72c",
    bad="#cf222e",
    bad_bg="#ffebe9",
    bad_border="#e6a3a3",
    bad_ink="#a40e26",
    info="#0969da",
    info_bg="#e8f2fd",
    info_border="#a5c8f0",
    info_ink="#0a4b9c",
    badge_danger_bg="#ffebe9",
    badge_danger_ink="#a40e26",
    badge_warn_bg="#fff6e5",
    badge_warn_ink="#7a4d00",
    badge_info_bg="#e8f2fd",
    badge_info_ink="#0a4b9c",
    badge_ok_bg="#e8f5ec",
    badge_ok_ink="#116329",
    purple="#8250df",
    blue="#0969da",
    orange="#bc4c00",
    green="#1a7f37",
    red="#cf222e",
    yellow="#9a6700",
    muted_mode="#667085",
    icon_inactive="#6b7788",
)

MATRIX = Theme(
    key="matrix",
    label="Matrix Mode (orange/purple, default)",
    description="Default theme: a dark terminal-inspired Matrix Mode palette in neon orange and purple.",
    is_light=False,
    bg="#07040d",
    sidebar_bg="#0c0616",
    surface="#120a1f",
    surface_alt="#0d0717",
    surface_hover="#1e1333",
    input_bg="#0d0717",
    log_bg="#05030a",
    popup_bg="#120a1f",
    dialog_bg="#0f081a",
    tooltip_bg="#1b102d",
    tooltip_text="#f7edff",
    tooltip_border="#4b2f6b",
    text="#efe3ff",
    text_bright="#ffffff",
    text_soft="#d7c3f0",
    text_muted="#b9a3d4",
    text_dim="#907bb0",
    text_subtle="#a58bc4",
    text_desc="#c7b2e4",
    text_field="#e4d4fa",
    text_disabled="#685687",
    border="#33204d",
    border_soft="#261638",
    border_hover="#8a4bd1",
    separator="#33204d",
    input_border="#44285e",
    checkbox_border="#7b4bb0",
    accent=MATRIX_ORANGE,
    accent_hover="#ff8533",
    accent_pressed="#cc5200",
    accent_ink="#1b0b02",
    icon_box_bg="#241030",
    icon_box_border="#5a2880",
    subtle_accent_bg=MATRIX_DIM,
    callout_border="#5a2880",
    primary_bg=MATRIX_ORANGE,
    primary_hover="#ff8533",
    primary_pressed="#cc5200",
    primary_ink="#1b0b02",
    run_bg=MATRIX_PURPLE,
    run_hover="#ad5cff",
    run_ink="#ffffff",
    disabled_bg="#241833",
    disabled_text="#6f5c8c",
    ghost_bg="#1a102b",
    ghost_text="#d7c3f0",
    ghost_border="#3a2557",
    ghost_hover_bg="#26173a",
    ghost_hover_border=MATRIX_PURPLE,
    ghost_hover_text="#ffffff",
    ghost_pressed_bg="#130b21",
    ghost_disabled_bg="#140c22",
    ghost_disabled_text="#5e4c78",
    ghost_disabled_border="#261638",
    quick_bg="#120a1f",
    quick_text="#d7c3f0",
    quick_border="#33204d",
    quick_hover_bg="#241535",
    quick_hover_border=MATRIX_ORANGE,
    quick_hover_text="#ffffff",
    nav_text="#c7b2e4",
    nav_selected_bg="rgba(153,51,255,0.14)",
    nav_selected_text="#ffffff",
    nav_hover_bg="#241535",
    scroll_handle="#4b2f6b",
    scroll_handle_hover="#7d4fb0",
    hover_overlay="#ffffff18",
    good="#6ee7a0",
    good_bg="#0f2a1c",
    good_border="#2f9e5f",
    good_ink="#a7f3c4",
    warn="#ffb86b",
    warn_bg="#2c1a0d",
    warn_border="#8a4a14",
    warn_ink="#ffd0a1",
    warn_toast_border="#a85a12",
    bad="#ff6b8a",
    bad_bg="#2e1020",
    bad_border="#a83a5c",
    bad_ink="#ffb3c4",
    info=MATRIX_PURPLE,
    info_bg="#211333",
    info_border="#5b3688",
    info_ink="#dcc4ff",
    badge_danger_bg="#3a1024",
    badge_danger_ink="#ffb3c4",
    badge_warn_bg="#3a1e0b",
    badge_warn_ink="#ffd0a1",
    badge_info_bg="#28163f",
    badge_info_ink="#dcc4ff",
    badge_ok_bg="#0f2a1c",
    badge_ok_ink="#a7f3c4",
    purple=MATRIX_PURPLE,
    blue="#8ab4ff",
    orange=MATRIX_ORANGE,
    green="#6ee7a0",
    red="#ff6b8a",
    yellow="#ffb86b",
    muted_mode="#907bb0",
    icon_inactive="#8b6aa8",
)

THEMES: dict[str, Theme] = {
    "dark": DARK,
    "light": LIGHT,
    "matrix": MATRIX,
}
DEFAULT_THEME = "matrix"


class _ThemeBus(QObject):
    changed = Signal(str)


theme_bus = _ThemeBus()
theme_changed = theme_bus.changed


def normalize_theme(key: str | None) -> str:
    """Return a valid theme key, falling back to the default."""
    if isinstance(key, str):
        candidate = key.strip().lower()
        if candidate in THEMES:
            return candidate
    return DEFAULT_THEME


def get_theme(key: str | None = None) -> Theme:
    """Return the theme for *key*, or the default theme for invalid keys."""
    return THEMES[normalize_theme(key)]


# Backwards-friendly alias.
theme_for = get_theme

_current: Theme = THEMES[DEFAULT_THEME]


def current_theme() -> Theme:
    """Return the currently active theme palette."""
    return _current


def build_stylesheet(theme: Theme | str | None = None) -> str:
    """Build the full application QSS for a theme (or theme key)."""
    if not isinstance(theme, Theme):
        theme = _current if theme is None else get_theme(theme)
    t = theme
    from turboflash.ui.icons import checkbox_qss

    if t.key == "matrix":
        card_border = "rgba(180, 140, 255, 0.12)"
    elif t.is_light:
        card_border = "rgba(15, 23, 42, 0.10)"
    else:
        card_border = "rgba(255, 255, 255, 0.10)"

    qss = f"""
QMainWindow, QWidget {{ background-color: {t.bg}; color: {t.text}; font-family: "Segoe UI", "Inter", sans-serif; font-size: 10.5pt; }}
QWidget#windowRoot {{ background-color: {t.bg}; border: 1px solid {t.border_soft}; }}
QWidget#sidebar {{ background-color: {t.sidebar_bg}; border-right: 1px solid {t.border_soft}; }}
QFrame#windowTitleBar {{ background-color: {t.sidebar_bg}; border-bottom: 1px solid {t.border_soft}; }}
QLabel#windowTitleLabel {{ color: {t.text_soft}; font-size: 9pt; font-weight: 600; background: transparent; }}
QPushButton#windowControlButton, QPushButton#windowCloseButton {{ background-color: transparent; color: {t.text_muted}; border: none; border-radius: 4px; padding: 0; font-size: 11pt; font-weight: 700; }}
QPushButton#windowControlButton:hover {{ background-color: {t.ghost_hover_bg}; color: {t.text_bright}; }}
QPushButton#windowControlButton:pressed {{ background-color: {t.ghost_pressed_bg}; }}
QPushButton#windowCloseButton:hover {{ background-color: #c42b1c; color: #ffffff; }}
QPushButton#windowCloseButton:pressed {{ background-color: #a51d13; color: #ffffff; }}
QLabel#brandLogo {{ background: transparent; border: none; }}
QFrame#topBar {{ background-color: {t.surface}; border-bottom: 1px solid {t.border_soft}; }}
QDockWidget#auditLogDock {{ color: {t.text_bright}; }}
QDockWidget#auditLogDock::title {{ background-color: {t.surface}; padding: 8px 10px; border: 1px solid {t.border_soft}; text-align: left; }}
QWidget#auditDockPanel {{ background-color: {t.bg}; }}
QLineEdit#globalSearchEdit {{ padding: 5px 9px; font-size: 10.2pt; }}
QComboBox#riskSortCombo, QComboBox#searchFilterField {{ padding: 5px 9px; }}
QLabel#brandTitle {{ color: {t.text_bright}; font-size: 14pt; font-weight: 800; letter-spacing: 0.5px; background: transparent; }}
QLabel#brandSub {{ color: {t.text_dim}; font-size: 8.5pt; background: transparent; }}
QLabel#pageTitle {{ color: {t.text_bright}; font-size: 20pt; font-weight: 700; background: transparent; }}
QLabel#pageSubtitle {{ color: {t.text_muted}; background: transparent; }}
QLabel#sectionTitle {{ color: {t.text_bright}; font-size: 11.5pt; font-weight: 600; background: transparent; }}
QLabel#sectionSubtitle {{ color: {t.text_subtle}; font-size: 9pt; background: transparent; }}
QLabel#platformSummary {{ color: {t.text_desc}; font-size: 9.2pt; background: transparent; }}
QLabel#capabilityChip {{ color: {t.text_soft}; background-color: {t.subtle_accent_bg}; border: 1px solid {card_border}; border-radius: 8px; padding: 2px 7px; font-size: 7.7pt; font-weight: 600; }}
QFrame#deviceStickyHeader {{ background-color: {t.surface}; border: 1px solid {card_border}; border-radius: 8px; }}
QLabel#stickyHeaderTitle {{ color: {t.text_bright}; font-size: 9pt; font-weight: 700; background: transparent; }}
QLabel#opsSectionHeader {{ color: {t.text_muted}; font-size: 8.2pt; font-weight: 700; letter-spacing: 0.7px; background: transparent; padding: 5px 2px 3px 2px; border-bottom: 1px solid {t.border_soft}; }}
QListWidget#modelPickerList {{ background-color: {t.input_bg}; color: {t.text}; border: 1px solid {t.input_border}; border-radius: 6px; outline: none; padding: 3px; }}
QListWidget#modelPickerList::item {{ padding: 5px 8px; border-radius: 4px; }}
QListWidget#modelPickerList::item:selected {{ background-color: {t.nav_selected_bg}; color: {t.nav_selected_text}; }}
QListWidget#modelPickerList::item:hover {{ background-color: {t.nav_hover_bg}; color: {t.text_bright}; }}
QPushButton#variantLinkButton {{ background: transparent; border: none; color: {t.text_muted}; padding: 0; font-size: 8.4pt; font-weight: 500; text-align: left; }}
QPushButton#variantLinkButton:hover {{ color: {t.accent}; text-decoration: underline; }}
QPushButton#platformOpenButton {{ background-color: {t.ghost_bg}; color: {t.text_soft}; border: 1px solid {t.ghost_border}; padding: 5px 11px; font-weight: 600; }}
QPushButton#platformOpenButton:hover {{ background-color: {t.subtle_accent_bg}; border-color: {t.accent}; color: {t.text_bright}; }}
QPushButton#platformOpenButton:pressed {{ background-color: {t.ghost_pressed_bg}; }}
QLabel#platformStatus {{ font-size: 8.4pt; background: transparent; }}
QLabel#platformStatusDot {{ background: transparent; }}
QLabel#statDot {{ background: transparent; }}
QLabel#navSectionLabel {{ color: {t.text_muted}; font-size: 6.8pt; font-weight: 700; letter-spacing: 0.3px; background: transparent; padding: 2px 2px 2px 12px; text-decoration: none; }}
QFrame#navDivider {{ background-color: {t.separator}; border: none; max-height: 1px; }}
QFrame#envHeaderRow {{ background: transparent; border: none; border-bottom: 1px solid {t.border_soft}; }}
QLabel#envHeader {{ color: {t.text_muted}; font-size: 7.4pt; font-weight: 700; letter-spacing: 0.8px; background: transparent; }}
QFrame#envRow {{ background-color: {t.surface_alt}; border: 1px solid transparent; border-bottom: 1px solid {t.border_soft}; border-radius: 5px; }}
QFrame#envRow:hover {{ border-color: {card_border}; background-color: {t.surface_hover}; }}
QLabel#envModule {{ color: {t.text}; font-weight: 600; font-size: 9pt; background: transparent; }}
QLabel#envPath {{ color: {t.text_muted}; font-size: 8.6pt; background: transparent; }}
QPushButton#iconActionButton {{ background-color: transparent; border: 1px solid transparent; border-radius: 5px; padding: 0; }}
QPushButton#iconActionButton:hover {{ background-color: {t.subtle_accent_bg}; border-color: {t.accent}; }}
QPushButton#iconActionButton:disabled {{ background-color: transparent; border-color: transparent; }}
QLabel#safetyBannerText {{ color: {t.text_soft}; font-size: 9pt; background: transparent; }}
QLabel#deviceText {{ color: {t.text_soft}; background: transparent; }}
QLabel#opTitle {{ color: {t.text_bright}; font-size: 10.5pt; font-weight: 600; background: transparent; }}
QLabel#opDesc {{ color: {t.text_desc}; background: transparent; }}
QLabel#opHint {{ color: {t.text_dim}; font-size: 8.8pt; background: transparent; }}
QLabel#fieldLabel {{ color: {t.text_field}; font-weight: 600; background: transparent; }}
QLabel#statusText {{ color: {t.text_muted}; background: transparent; }}
QLabel#helpText {{ color: {t.text_soft}; background: transparent; }}
QLabel#warningLabel {{ color: {t.warn}; background-color: {t.warn_bg}; border: 1px solid {t.warn_border}; border-radius: 6px; padding: 8px; }}
QLabel#iconBox {{ background-color: {t.icon_box_bg}; border: 1px solid {t.icon_box_border}; border-radius: 10px; }}
QLabel#iconBoxSmall {{ background-color: {t.icon_box_bg}; border: 1px solid {t.icon_box_border}; border-radius: 8px; }}
QLabel#isoStatus[state="ok"] {{ color: {t.good}; }}
QLabel#isoStatus[state="error"] {{ color: {t.bad}; }}
QFrame#card, QFrame#operationCard, QFrame#callout, QFrame#sectionCard, QFrame#statCard, QFrame#platformCard {{ background-color: {t.surface}; border: 1px solid {card_border}; border-radius: 10px; }}
QFrame#operationCard:hover, QFrame#platformCard:hover, QFrame#statCard[clickable="true"]:hover {{ border-color: {t.border_hover}; }}
QFrame#statCard[clickable="true"]:focus, QFrame#operationCard:focus {{ border: 1px solid {t.accent}; }}
QListWidget#modelPickerList:focus {{ border: 1px solid {t.accent}; }}
QCheckBox:focus {{ border: 1px solid {t.accent}; border-radius: 4px; padding: 2px; }}
QFrame#callout {{ border-color: {t.callout_border}; background-color: {t.info_bg}; }}
QFrame#calloutBox {{ border-radius: 8px; }}
QFrame#calloutBox[state="info"] {{ background-color: {t.info_bg}; border: 1px solid {t.info_border}; }}
QFrame#calloutBox[state="warning"] {{ background-color: {t.warn_bg}; border: 1px solid {t.warn_border}; }}
QFrame#calloutBox[state="success"] {{ background-color: {t.good_bg}; border: 1px solid {t.good_border}; }}
QFrame#calloutBox[state="error"] {{ background-color: {t.bad_bg}; border: 1px solid {t.bad_border}; }}
QFrame#calloutBox[compact="true"] {{ background-color: {t.surface_alt}; border: none; border-left: 3px solid {t.info}; border-radius: 4px; }}
QFrame#toast {{ border-radius: 8px; }}
QFrame#toast[state="success"] {{ background-color: {t.good_bg}; border: 1px solid {t.good_border}; }}
QFrame#toast[state="error"] {{ background-color: {t.bad_bg}; border: 1px solid {t.bad_border}; }}
QFrame#toast[state="warning"] {{ background-color: {t.warn_bg}; border: 1px solid {t.warn_toast_border}; }}
QFrame#toast[state="info"] {{ background-color: {t.info_bg}; border: 1px solid {t.primary_bg}; }}
QPushButton#toastClose {{ background: transparent; border: none; color: {t.text_muted}; font-size: 13pt; font-weight: 700; border-radius: 4px; padding: 0; }}
QPushButton#toastClose:hover {{ background-color: {t.hover_overlay}; color: {t.text_bright}; }}
QFrame#separator {{ background-color: {t.separator}; max-height: 1px; border: none; }}
QLabel#statTitle {{ color: {t.text_dim}; font-size: 7.8pt; font-weight: 700; letter-spacing: 1px; background: transparent; }}
QLabel#statValue {{ color: {t.text}; font-size: 15pt; font-weight: 700; background: transparent; }}
QLabel#statSub {{ color: {t.text_subtle}; font-size: 8.3pt; background: transparent; }}
QLabel#platformStatus {{ color: {t.text_muted}; font-size: 9pt; background: transparent; }}
QPushButton {{ background-color: {t.primary_bg}; color: {t.primary_ink}; border: none; border-radius: 6px; padding: 7px 14px; font-weight: 600; }}
QPushButton:hover {{ background-color: {t.primary_hover}; }}
QPushButton:pressed {{ background-color: {t.primary_pressed}; }}
QPushButton:disabled {{ background-color: {t.disabled_bg}; color: {t.disabled_text}; }}
QPushButton:focus {{ border: 1px solid {t.text_bright}; }}
QPushButton#runButton {{ background-color: {t.run_bg}; color: {t.run_ink}; }}
QPushButton#runButton:hover {{ background-color: {t.run_hover}; }}
QPushButton#runButton:disabled {{ background-color: {t.disabled_bg}; color: {t.disabled_text}; }}
QPushButton#ghostButton {{ background-color: {t.ghost_bg}; color: {t.ghost_text}; border: 1px solid {t.ghost_border}; padding: 6px 11px; font-weight: 500; }}
QPushButton#ghostButton:hover {{ background-color: {t.ghost_hover_bg}; border-color: {t.ghost_hover_border}; color: {t.ghost_hover_text}; }}
QPushButton#ghostButton:pressed {{ background-color: {t.ghost_pressed_bg}; }}
QPushButton#ghostButton:disabled {{ background-color: {t.ghost_disabled_bg}; color: {t.ghost_disabled_text}; border-color: {t.ghost_disabled_border}; }}
QPushButton#ghostButton:focus, QPushButton#platformOpenButton:focus, QPushButton#iconActionButton:focus, QPushButton#variantLinkButton:focus, QPushButton#quickButton:focus, QPushButton#toastClose:focus, QPushButton#runButton:focus {{ border: 1px solid {t.text_bright}; }}
QPushButton#quickButton {{ background-color: {t.quick_bg}; color: {t.quick_text}; border: 1px solid {t.quick_border}; text-align: left; padding: 8px 11px; font-weight: 500; }}
QPushButton#quickButton:hover {{ background-color: {t.quick_hover_bg}; border-color: {t.quick_hover_border}; color: {t.quick_hover_text}; }}
QListWidget#navList {{ background-color: transparent; border: none; outline: none; color: {t.nav_text}; }}
QListWidget#navList::item {{ padding: 6px 10px; border-radius: 6px; margin: 1px 8px; border-left: 3px solid transparent; }}
QListWidget#navList::item:selected {{ background-color: {t.nav_selected_bg}; color: {t.nav_selected_text}; border-left: 3px solid {t.accent}; }}
QListWidget#navList::item:hover {{ background-color: {t.nav_hover_bg}; color: {t.text_bright}; }}
QPlainTextEdit {{ background-color: {t.log_bg}; color: {t.text_soft}; border: 1px solid {t.border_soft}; border-radius: 6px; padding: 7px; font-family: "Cascadia Mono", "Consolas", monospace; font-size: 9.3pt; selection-background-color: {t.primary_bg}; }}
QLineEdit, QComboBox, QSpinBox {{ background-color: {t.input_bg}; color: {t.text}; border: 1px solid {t.input_border}; border-radius: 5px; padding: 5px 7px; selection-background-color: {t.primary_bg}; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border: 1px solid {t.accent}; }}
QLineEdit:disabled, QComboBox:disabled, QSpinBox:disabled {{ color: {t.text_disabled}; }}
QComboBox QAbstractItemView {{ background-color: {t.popup_bg}; color: {t.text}; border: 1px solid {t.input_border}; selection-background-color: {t.nav_selected_bg}; outline: none; }}
QCheckBox {{ color: {t.text_field}; spacing: 8px; background: transparent; }}
QProgressBar {{ background-color: {t.input_bg}; border: 1px solid {t.border}; border-radius: 5px; text-align: center; color: {t.text}; min-height: 18px; }}
QProgressBar::chunk {{ background-color: {t.run_bg}; border-radius: 4px; }}
QScrollArea {{ background: transparent; border: none; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {t.scroll_handle}; min-height: 28px; border-radius: 4px; }}
QScrollBar::handle:vertical:hover {{ background: {t.scroll_handle_hover}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{ background: transparent; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: {t.scroll_handle}; min-width: 28px; border-radius: 4px; }}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{ width: 0; }}
QToolTip {{ background-color: {t.tooltip_bg}; color: {t.tooltip_text}; border: 1px solid {t.tooltip_border}; padding: 5px 7px; }}
QLabel#badgeDanger {{ background-color: {t.badge_danger_bg}; color: {t.badge_danger_ink}; border-radius: 4px; padding: 2px 7px; font-size: 7.8pt; font-weight: 700; }}
QLabel#badgeWarn {{ background-color: {t.badge_warn_bg}; color: {t.badge_warn_ink}; border-radius: 4px; padding: 2px 7px; font-size: 7.8pt; font-weight: 700; }}
QLabel#badgeInfo {{ background-color: {t.badge_info_bg}; color: {t.badge_info_ink}; border-radius: 4px; padding: 2px 7px; font-size: 7.8pt; font-weight: 700; }}
QLabel#badgeOk {{ background-color: {t.badge_ok_bg}; color: {t.badge_ok_ink}; border-radius: 4px; padding: 2px 7px; font-size: 7.8pt; font-weight: 700; }}
QMessageBox, QDialog {{ background-color: {t.dialog_bg}; }}
QDialog QLabel {{ color: {t.text}; background: transparent; }}
"""
    return qss + checkbox_qss(t)


def apply_theme(app: QApplication | None = None, key: str | None = None) -> str:
    """Activate a theme for the application and notify theme-aware widgets."""
    global _current
    from PySide6.QtWidgets import QApplication

    theme = get_theme(key)
    _current = theme
    application = app if app is not None else QApplication.instance()
    if application is not None:
        application.setStyleSheet(build_stylesheet(theme))
    theme_bus.changed.emit(theme.key)
    return theme.key


def theme_choices() -> list[Theme]:
    """Return themes in selector order."""
    return list(THEMES.values())
