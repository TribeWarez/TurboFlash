# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller one-folder build for TurboFlash (windowed, requireAdministrator manifest)."""
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
ICON = ROOT / "assets" / "turboflash.ico"

datas = [
    (str(ROOT / "manifests" / "sources.toml"), "manifests"),
    (str(ROOT / "manifests" / "tool_hashes.toml"), "manifests"),
    (str(ROOT / "assets" / "turboflash.png"), "assets"),
    (str(ROOT / "assets" / "turboflash.ico"), "assets"),
    (str(ROOT / "assets" / "icon_purple.webp"), "assets"),
    (str(ROOT / "assets" / "brands"), "assets/brands"),
    (str(ROOT / "assets" / "apple_bypass"), "assets/apple_bypass"),
    (str(ROOT / "LICENSE"), "."),
    (str(ROOT / "THIRD_PARTY_NOTICES.md"), "."),
    # PyUSB's PyInstaller hook bundles libusb-1.0.dll into the stack; include
    # the LGPL-2.1 license text alongside the notice.
    (str(ROOT / "packaging" / "libusb-1.0.COPYING"), "licenses"),
]

# PyInstaller's contrib usb hook collects libusb-1.0.dll found on the build
# machine and pyi_rth_usb makes the frozen app load that bundled copy. This is
# intentional for the portable one-folder build; source runs load the locally
# configured copy via Settings.usb_dll_dirs().
a = Analysis(
    [str(ROOT / "src" / "turboflash" / "__main__.py")],
    pathex=[str(ROOT / "src")],
    binaries=[],
    datas=datas,
    hiddenimports=["PySide6.QtSvg"],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "pytest", "tkinter", "unittest",
        "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtQml", "PySide6.QtQuick",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="TurboFlash",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON) if ICON.is_file() else None,
    version=str(ROOT / "packaging" / "version_info.txt"),
    manifest=str(ROOT / "packaging" / "TurboFlash.manifest"),
    uac_admin=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="TurboFlash",
)
