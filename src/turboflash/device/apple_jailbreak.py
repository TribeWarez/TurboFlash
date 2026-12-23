"""Apple jailbreak / sideload / DFU planning helpers (clean-room).

No GPL runtime binaries are bundled here. The pinned artifacts below are
fetched only when the user explicitly runs the corresponding TurboFlash
operation into a local tools directory.
"""
from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import plistlib
import re
import shutil
import struct
import tarfile
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.request import urlopen

from turboflash.device.apple_bypass import parse_ios_version


class JailbreakError(RuntimeError):
    pass


PLUMESIGN_META: dict[str, Any] = {
    "name": "PlumeSign (PlumeImpactor CLI)",
    "version": "2.7.3",
    "url": "https://github.com/claration/impactor/releases/download/v2.7.3/plumesign-windows-x86_64.exe",
    "sha256": "94664749fbbceb9a16bf89583f473dafb9b35c8d058a9d8665dc963b3453c6fc",
    "size": 10759168,
    "filename": "plumesign.exe",
    "license": "MIT",
}

PRIMEPWN_META: dict[str, Any] = {
    "name": "primepwn",
    "version": "LukeZGD/primepwn latest (2025-05-31)",
    "url": "https://github.com/LukeZGD/primepwn/releases/download/latest/primepwn_windows.zip",
    "sha256": "1c17e47f09f5da4423deb7a2925d9226cb8f7220889a4e1622170905672af826",
    "size": 1125706,
    "filename": "primepwn_windows.zip",
    "dest_dir": "primepwn",
    "license": "GPL-3.0",
    "files": {
        "primepwn.exe": ("d27c4694452f2e3e98904171319ac8e45181bed3a1c3c9794d63b95712818470", 327966),
        "irecovery.exe": ("471e719f1492dfbc5a476b7ac098431d90379d70198b15af4c5af5398a4f13c1", 333422),
        "libimobiledevice-glue-1.0.dll": (
            "1d33b9b6b0efa056a826391e37269d393bbfe4b0981487880417ff414bdea659", 529252),
        "libirecovery-1.0.dll": ("ccadec212d4c9937cd025327fc3103423c1af0f43616afa105964aefcfe1e846", 565788),
        "libplist-2.0.dll": ("0f465de041c0d0d3bf41722fc2f39bec4ca1ae50e94cac2c0f86227db055067f", 943552),
    },
}

EVERPWN_META: dict[str, Any] = {
    "name": "EverPwnage",
    "version": "2.0.3",
    "url": "https://github.com/LukeZGD/EverPwnage/releases/download/v2.0.3/EverPwnage-v2.0.3.ipa",
    "sha256": "09c4edf923bd78dba655a37af803d971c79096d21df3c81c12bf3f34ba0e8a80",
    "size": 16908118,
    "filename": "EverPwnage-v2.0.3.ipa",
    "bundle_id": "com.lukezgd.everpwnage",
    "license": "GPL-3.0",
}

# Upstream opa334/Dopamine pinned release (rootless semi-untethered jailbreak).
# Version/size/digest from the GitHub 3.0.13 release asset; bundle ID from the Xcode
# project (com.opa334.Dopamine). Downloaded only on explicit fetch/prepare request.
DOPAMINE_META: dict[str, Any] = {
    "name": "Dopamine",
    "version": "3.0.13",
    "url": "https://github.com/opa334/Dopamine/releases/download/3.0.13/Dopamine.ipa",
    "sha256": "3664edd737cc672af5d9036d2d1513fb1d50784f0c0cfd49cc6e651b8c665e14",
    "size": 55422988,
    "filename": "Dopamine.ipa",
    "dest_dir": "dopamine",
    "bundle_id": "com.opa334.Dopamine",
    "license": "MIT",
    "supported": "iOS 15.0-17.3.1 (arm64e); 15.0-18.7.1 + 26.0-26.0.1 (A12/A13); 15.0-18.7.1 (arm64)",
}

# A12/A13 products get the extended Dopamine range (up to iOS 18.7.1 and 26.0-26.0.1).
_DOPAMINE_A12_A13_PRODUCTS = {
    "iPhone11,2", "iPhone11,4", "iPhone11,6", "iPhone11,8",  # XS / XS Max / XR (A12)
    "iPhone12,1", "iPhone12,3", "iPhone12,5", "iPhone12,8",  # 11 / 11 Pro / 11 Pro Max / SE2 (A13)
    "iPad8,1", "iPad8,2", "iPad8,3", "iPad8,4", "iPad8,5", "iPad8,6", "iPad8,7", "iPad8,8",
    "iPad8,9", "iPad8,10", "iPad8,11", "iPad8,12",          # 2018 iPad Pro / Air 3 / mini 5 (A12X/A12)
    "iPad11,1", "iPad11,2", "iPad11,3", "iPad11,4", "iPad11,6", "iPad11,7",
    "iPad12,1", "iPad12,2",                                  # iPad 9 (A13)
}

CARBON_META: dict[str, Any] = {
    "name": "Carbon",
    "version": "8a7b36d (unversioned site)",
    "url": "http://carbon.sep.lol/",
    "cert_url": "http://carbon.sep.lol/beeg.mobileconfig",
    "supported": "32-bit iOS 8.0-9.3.6",
    "untether": "iocaste (iOS 9.3.5/9.3.6 via Cydia)",
    "license": "site/closed-source; user runs it in device Safari",
}

CYDIA_WEBVIEW_DEB_META: dict[str, Any] = {
    "name": "Cydia Webview Modifier",
    "version": "1.0",
    "url": "https://github.com/LukeZGD/CydiaWebviewModifier/releases/download/1.0/"
           "com.lukezgd.cydiawebviewmodifier_1.0_iphoneos-arm.deb",
    "sha256": "5bff624321c2109288330c46ac020884b93863675fbbd907ad0471fb644443d2",
    "size": 5232,
    "filename": "cydia_webview_modifier.deb",
    "license": "MIT",
}

# BootROM families by CPID (used for DFU planning and upload guidance).
DFU_CPID_FAMILIES: dict[str, dict[str, Any]] = {
    "0x8720": {"family": "A4-era (S5L8720)", "method": "primepwn", "pc_pwn": True,
               "exploit": "steaks4uce"},
    "0x8920": {"family": "A4-era (S5L8920)", "method": "primepwn", "pc_pwn": True,
               "exploit": "limera1n"},
    "0x8922": {"family": "A4-era (S5L8922)", "method": "primepwn", "pc_pwn": True,
               "exploit": "limera1n"},
    "0x8930": {"family": "A4 (S5L8930)", "method": "primepwn", "pc_pwn": True,
               "exploit": "SHAtter"},
    "0x8940": {"family": "A5 (S5L8940)", "method": "checkm8-a5", "pc_pwn": False,
               "exploit": "checkm8-a5 hardware"},
    "0x8942": {"family": "A5 (S5L8942)", "method": "checkm8-a5", "pc_pwn": False,
               "exploit": "checkm8-a5 hardware"},
    "0x8945": {"family": "A5X (S5L8945)", "method": "checkm8-a5", "pc_pwn": False,
               "exploit": "checkm8-a5 hardware"},
    "0x8947": {"family": "A5X (S5L8947)", "method": "checkm8-a5", "pc_pwn": False,
               "exploit": "checkm8-a5 hardware"},
    "0x8950": {"family": "A6 (S5L8950)", "method": "checkm8-a5", "pc_pwn": False,
               "exploit": "checkm8-a5 hardware"},
    "0x8955": {"family": "A6X (S5L8955)", "method": "checkm8-a5", "pc_pwn": False,
               "exploit": "checkm8-a5 hardware"},
    "0x8960": {"family": "A7 (S5L8960)", "method": "checkm8", "pc_pwn": True,
               "exploit": "gaster/checkm8"},
    "0x7000": {"family": "A8 (S5L7000)", "method": "checkm8", "pc_pwn": True,
               "exploit": "gaster/checkm8"},
    "0x7001": {"family": "A8X (S5L7001)", "method": "checkm8", "pc_pwn": True,
               "exploit": "gaster/checkm8"},
    "0x7002": {"family": "A8 (S5L7002)", "method": "checkm8", "pc_pwn": True,
               "exploit": "gaster/checkm8"},
}

A5A6_CPIDS = {"0x8940", "0x8942", "0x8945", "0x8947", "0x8950", "0x8955"}

_32BIT_PREFIXES = ("iPhone1,", "iPhone2,", "iPhone3,", "iPhone4,", "iPhone5,",
                   "iPad1,", "iPad2,", "iPad3,", "iPod1,", "iPod2,", "iPod3,",
                   "iPod4,", "iPod5,")
_A10_PRODUCTS = {"iPhone9,1", "iPhone9,2", "iPhone9,3", "iPhone9,4",
                 "iPad7,1", "iPad7,2", "iPad7,3", "iPad7,4", "iPad7,5", "iPad7,6"}


def _soc_family(product_type: str) -> str:
    p = (product_type or "").strip()
    if p in {"iPhone4,1", "iPad2,1", "iPad2,2", "iPad2,3", "iPad2,4", "iPad2,5",
             "iPad2,6", "iPad2,7", "iPod5,1"}:
        return "A5/A5X"
    if p in {"iPad3,1", "iPad3,2", "iPad3,3"}:
        return "A5X"
    if p in {"iPad3,4", "iPad3,5", "iPad3,6"}:
        return "A6X"
    if p.startswith("iPhone5,"):
        return "A6"
    if p in {"iPhone3,1", "iPhone3,2", "iPhone3,3", "iPad1,1", "iPod4,1"}:
        return "A4"
    if p.startswith(("iPhone6,", "iPhone7,")):
        return "A7/A8"
    if p.startswith("iPhone8,"):
        return "A9"
    if p in _A10_PRODUCTS:
        return "A10"
    if p.startswith("iPhone10,"):
        return "A11"
    if p.startswith("iPhone11,"):
        return "A12"
    if p.startswith("iPhone12,"):
        return "A13"
    return ""


def is_32bit_product(product_type: str) -> bool:
    return (product_type or "").strip().startswith(_32BIT_PREFIXES)


def _version_key(version: tuple[int, ...]) -> tuple[int, int, int, int]:
    padded = tuple(version[:4]) + (0,) * max(0, 4 - len(version))
    return padded  # type: ignore[return-value]


def _product_major(product_type: str) -> tuple[str, int] | None:
    m = re.match(r"^(iPhone|iPad|iPod)(\d+),", (product_type or "").strip())
    if not m:
        return None
    return m.group(1), int(m.group(2))


def dopamine_supported(product_type: str, version: tuple[int, ...] | None) -> tuple[bool, str]:
    """Return (supported, range_label) following Dopamine's upstream version support matrix.

    Upstream (DOEnvironmentManager.m): arm64e gets 15.0-17.3.1; A12/A13
    (Vortex/Tempest, Lightning/Thunder) extends to 18.7.1 and 26.0-26.0.1;
    older arm64 devices get 15.0-18.7.1.
    """
    label = DOPAMINE_META["supported"]
    if version is None:
        return False, label
    product = (product_type or "").strip()
    key = _version_key(version)
    if _version_key((15, 0)) <= key <= _version_key((17, 3, 1)):
        return True, label
    fam = _product_major(product)
    if fam is None:
        return False, label
    kind, major = fam
    is_a12_a13 = product in _DOPAMINE_A12_A13_PRODUCTS
    # iPhone 13,x+ and iPad 13,x+ are A14+ arm64e (no 18.7.1/26 support).
    is_newer_arm64e = (kind in {"iPhone", "iPad"} and major >= 13)
    is_legacy_arm64 = not is_a12_a13 and not is_newer_arm64e
    in_18 = _version_key((17, 3, 1)) < key <= _version_key((18, 7, 1))
    in_26 = _version_key((26, 0)) <= key <= _version_key((26, 0, 1))
    if is_a12_a13 and (in_18 or in_26):
        return True, label
    if is_legacy_arm64 and in_18:
        return True, label
    return False, label


def _untether_for(version: tuple[int, ...] | None, bits: str) -> str:
    if version is None or bits != "32-bit":
        return ""
    if (5, 0) <= version < (6, 0):
        return "aquila (iOS 5 untether)"
    if (6, 0) <= version < (7, 0):
        return "aquila (iOS 6 untether)"
    if (7, 0) <= version < (8, 0):
        return "aquila_7"
    if (8, 0) <= version <= (9, 3, 4):
        return "everuntether"
    if (9, 3, 5) <= version <= (9, 3, 6):
        return "iocaste"
    return ""


def plan_jailbreak(info: dict[str, str]) -> dict[str, Any]:
    """Return a non-destructive jailbreak/untether plan for a normal-mode device."""
    product = (info.get("ProductType") or "").strip()
    version_text = (info.get("ProductVersion") or "").strip()
    build = (info.get("BuildVersion") or "").strip()
    activation = (info.get("ActivationState") or "").strip()
    version = parse_ios_version(version_text)
    bits = "32-bit" if is_32bit_product(product) else ("64-bit" if product else "unknown")
    soc = _soc_family(product)
    out: dict[str, Any] = {
        "product_type": product,
        "ios_version": version_text,
        "build_version": build,
        "activation_state": activation,
        "bits": bits,
        "soc": soc,
        "supported": False,
        "method": "",
        "preferred": "",
        "recommended": "",
        "web_method": "",
        "web_url": "",
        "web_cert_url": "",
        "sideload_ipa": False,
        "untether": _untether_for(version, bits),
        "release_url": "",
        "release_sha256": "",
        "release_size": 0,
        "bundle_id": "",
        "alternatives": [],
        "requires_pwned_dfu": False,
        "requires_shsh": False,
        "notes": [],
    }
    if not product or version is None:
        out["notes"].append("Missing ProductType/ProductVersion; supply overrides or connect a device.")
        return out

    if bits == "32-bit":
        if (5, 0) <= version < (6, 0):
            out.update({
                "supported": True, "method": "g1lbertjb", "recommended": "g1lbertJB",
                "alternatives": ["aquila"],
                "notes": ["g1lbertJB CLI runs from the PC over usbmux; Aquila CLI is an alternative."],
            })
        elif (6, 0) <= version < (7, 0):
            out.update({
                "supported": True, "method": "aquila-app", "recommended": "aquila-app",
                "sideload_ipa": True, "alternatives": ["g1lbertJB"],
                "notes": ["Sideload the aquila-app IPA with PlumeSign/PlumeImpactor."],
            })
        elif (7, 0) <= version <= (9, 3, 6):
            out.update({
                "supported": True,
                "method": "everpwnage",
                "recommended": "EverPwnage v2.0.3",
                "sideload_ipa": True,
                "release_url": EVERPWN_META["url"],
                "release_sha256": EVERPWN_META["sha256"],
                "release_size": EVERPWN_META["size"],
                "bundle_id": EVERPWN_META["bundle_id"],
            })
            if version >= (8, 0):
                out.update({
                    "preferred": "carbon",
                    "web_method": "carbon",
                    "web_url": CARBON_META["url"],
                    "web_cert_url": CARBON_META["cert_url"],
                    "recommended": "Carbon web jailbreak (Safari)",
                    "alternatives": ["EverPwnage v2.0.3 IPA sideload"],
                })
                out["notes"].append(
                    "Carbon runs in device Safari (no computer/sideload required), so it avoids iOS 9 "
                    "sideload/online-auth (MIS) verification failures; after Cydia appears install "
                    "'iocaste untether' from Cydia on 9.3.5/9.3.6.")
            if (9, 1) <= version <= (9, 3, 4):
                out["alternatives"].append("JailbreakMe 4.0 rehost (web)")
            if version >= (9, 3, 5):
                out["notes"].append(
                    "iOS 9.3.5-9.3.6 uses the iocaste untether; EverPwnage includes iocaste.tar.")
            if version >= (9, 0):
                out["notes"].append(
                    "Known iOS 9 limitation: sideloaded developer apps can fail verification with "
                    "ApplicationVerificationFailed 0xe800800d because online-auth-agent/MIS lacks device "
                    "identity on iOS 9 (also noted in EverPwnage v2.0.3 release notes). Use Carbon web instead.")
            out["notes"].append(
                "On-device EverPwnage: sideload EverPwnage, open it, keep Install Untether enabled and tap Jailbreak.")
        elif (10, 0) <= version <= (10, 3, 4):
            if product.startswith("iPhone5,") and version >= (10, 3, 4):
                out.update({
                    "supported": True, "method": "p0insettia-plus",
                    "recommended": "p0insettia plus", "requires_pwned_dfu": True,
                    "requires_shsh": True,
                    "alternatives": ["socket (iOS 10 web jailbreak)"],
                    "notes": [
                        "iPhone 5 on 10.3.4: p0insettia plus uses checkm8 + iOS 7 iBoot; "
                        "user must supply iOS 7.1.x SHSH blobs.",
                    ],
                })
            else:
                out.update({
                    "supported": True, "method": "socket", "recommended": "Socket / TNS Sockport",
                    "alternatives": ["MeridianFix"],
                    "notes": ["32-bit iOS 10 web jailbreak (Socket); use MeridianFix for 64-bit iOS 10."],
                })
        else:
            out["notes"].append("No matching 32-bit jailbreak for this iOS version in the audited repos.")
        return out

    # 64-bit devices — Dopamine (rootless semi-untethered, iOS 15+)
    if _version_key(version) >= _version_key((15, 0)):
        supported, support_range = dopamine_supported(product, version)
        if supported:
            out.update({
                "supported": True,
                "method": "dopamine",
                "preferred": "dopamine",
                "recommended": f"Dopamine v{DOPAMINE_META['version']}",
                "sideload_ipa": True,
                "release_url": DOPAMINE_META["url"],
                "release_sha256": DOPAMINE_META["sha256"],
                "release_size": DOPAMINE_META["size"],
                "bundle_id": DOPAMINE_META["bundle_id"],
                "notes": [
                    f"Dopamine v{DOPAMINE_META['version']} is a rootless semi-untethered jailbreak "
                    f"({support_range}). Sideload the pinned IPA, open Dopamine on the device and tap Jailbreak.",
                    "Dopamine installs a rootless bootstrap under /var/jb (Procursus/Sileo/Zebra, ElleKit). "
                    "After every reboot, open the Dopamine app and tap Jailbreak again; there is no separate untether package.",
                    "Do not use the legacy Mode B A5 activation flow or Cydia Webview Modifier rootful tweak preset on iOS 15+.",
                    "Dopamine source is MIT-licensed (opa334/Dopamine); the IPA is downloaded only on explicit request and verified by SHA-256/size.",
                ],
            })
        else:
            out["notes"].append(
                "Dopamine does not list this device/iOS version in its support matrix "
                f"({support_range}).")
        return out

    # Older 64-bit devices
    if (10, 0) <= version <= (10, 3, 4):
        if product in _A10_PRODUCTS:
            out.update({
                "supported": True, "method": "meridianfix", "recommended": "MeridianFix",
                "alternatives": ["TNS Sockport"],
                "notes": ["MeridianFix (substrate for 10.3.2-10.3.3, substitute for 10.0-10.3.1)."],
            })
        else:
            out.update({
                "supported": True, "method": "tns-sockport", "recommended": "TNS Sockport",
                "alternatives": ["MeridianFix"],
                "notes": ["Web-based TNS Sockport jailbreak (sockport2 except A9 v0rtex)."],
            })
    else:
        out["notes"].append("No matching jailbreak in the audited repos for this 64-bit iOS version.")
    return out


def plan_dfu(info: dict[str, str]) -> dict[str, Any]:
    """Classify a DFU/recovery device and recommend the pwn method."""
    cpid = (info.get("CPID") or "").strip().lower()
    if cpid and not cpid.startswith("0x"):
        try:
            cpid = f"0x{int(cpid, 16):04x}"
        except ValueError:
            pass
    family = DFU_CPID_FAMILIES.get(cpid, {})
    pwnd = (info.get("PWND") or "").strip()
    mode = (info.get("MODE") or "").strip().upper() or "UNKNOWN"
    out: dict[str, Any] = {
        "mode": mode,
        "product": (info.get("PRODUCT") or "").strip(),
        "model": (info.get("MODEL") or "").strip(),
        "cpid": cpid,
        "ecid": (info.get("ECID") or "").strip(),
        "pwnd": pwnd,
        "pwned": bool(pwnd),
        "family": family.get("family", "Unknown"),
        "is_a5_a6": cpid in A5A6_CPIDS,
        "method": family.get("method", "unknown"),
        "exploit": family.get("exploit", ""),
        "can_pwn_from_pc": bool(family.get("pc_pwn", False)),
        "requires_external_hardware": False,
        "upload_supported": False,
        "instructions": [],
    }
    if out["pwned"]:
        out["upload_supported"] = True
        out["notes"] = [f"Device is already pwned ({pwnd}); use dfu-send-image to upload iBSS/iBEC."]
        return out
    method = out["method"]
    if method == "primepwn":
        out["upload_supported"] = True
        out["instructions"] = [
            "A4-era device: primepwn can pwn from the PC over USB (libusbK DFU driver).",
        ]
    elif method == "checkm8-a5":
        out["requires_external_hardware"] = True
        out["upload_supported"] = True
        out["instructions"] = [
            "A5/A5X/A6 device: no PC-only software exploit. Use external checkm8-a5 hardware "
            "(RP2040/Pi Pico, Arduino + USB Host Shield, or Wii a5mate) or a jailbroken kDFU path.",
            "After the hardware pwns the device, reconnect it to the PC; it should report PWND.",
        ]
    elif method == "checkm8":
        out["upload_supported"] = True
        out["instructions"] = [
            "A7+ device: use the native checkm8 ramdisk flow (ramdisk-boot --pwn-only).",
        ]
    else:
        out["instructions"] = ["Unsupported or unknown CPID; no pwn plan available."]
    return out


IOCASTE_META: dict[str, Any] = {
    "name": "iocaste untether",
    "package": "com.staturnz.iocaste",
    "version": "1.0",
    "repo": "https://lukezgd.github.io/repo",
    "url": "https://lukezgd.github.io/repo/debs/com.staturnz.iocaste_1.0_iphoneos-arm.deb",
}

CYDIA_WEBVIEW_PACKAGE = "com.lukezgd.cydiawebviewmodifier"


def jailbreak_tools_inventory(tools_dir: str | Path) -> dict[str, Any]:
    """Check local pinned tool presence/hash (no network or device access)."""
    root = Path(tools_dir)
    p_sha, p_size = PRIMEPWN_META["files"]["primepwn.exe"]
    checks = {
        "plumesign": (
            root / PLUMESIGN_META["filename"], PLUMESIGN_META["sha256"],
            PLUMESIGN_META["size"], "PlumeSign"),
        "primepwn": (
            root / PRIMEPWN_META["dest_dir"] / "primepwn.exe", p_sha, p_size, "primepwn.exe"),
        "cydia_webview": (
            root / CYDIA_WEBVIEW_DEB_META["filename"], CYDIA_WEBVIEW_DEB_META["sha256"],
            CYDIA_WEBVIEW_DEB_META["size"], "CydiaWebviewModifier deb"),
    }
    out: dict[str, Any] = {}
    for key, (path, sha, size, label) in checks.items():
        ok, detail = verify_pinned_file(path, sha, size, label)
        out[key] = {"ok": ok, "path": str(path), "detail": detail}
    cached_ipa = root / "everpwnage" / EVERPWN_META["filename"]
    ipa_ok, ipa_detail = verify_pinned_file(
        cached_ipa, EVERPWN_META["sha256"], EVERPWN_META["size"], "EverPwnage IPA")
    out["everpwnage_cached"] = {
        "ok": ipa_ok, "path": str(cached_ipa),
        "detail": ipa_detail if ipa_ok else "not cached (will download/verify on demand)",
    }
    cached_dopamine = root / DOPAMINE_META["dest_dir"] / DOPAMINE_META["filename"]
    dopamine_ok, dopamine_detail = verify_pinned_file(
        cached_dopamine, DOPAMINE_META["sha256"], DOPAMINE_META["size"], "Dopamine IPA")
    out["dopamine_cached"] = {
        "ok": dopamine_ok, "path": str(cached_dopamine),
        "detail": dopamine_detail if dopamine_ok else "not cached (will download/verify on demand)",
    }
    out["dopamine_ready"] = dopamine_ok
    out["all_ready"] = all(out[k]["ok"] for k in ("plumesign", "primepwn", "cydia_webview"))
    return out


def _flow_step(step_id: str, title: str, state: str, detail: str) -> dict[str, str]:
    return {"id": step_id, "title": title, "state": state, "detail": detail}


def build_jailbreak_flow_steps(status: dict[str, Any] | None,
                               activation: dict[str, Any] | None = None,
                               tools: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Build human-readable guided-flow steps from jailbreak_status data.

    States: done, action (user/device action needed), pending, blocked.
    Pure helper (no Qt/device access) so it can be tested and reused by UI/CLI.
    """
    status = status or {}
    info = status.get("info") or {}
    plan = status.get("plan") or {}
    apps = list(status.get("apps_detected") or [])
    artifacts = status.get("artifacts") or {}
    product = str(info.get("ProductType") or plan.get("product_type") or "").strip()
    version = str(info.get("ProductVersion") or plan.get("ios_version") or "").strip()
    build = str(info.get("BuildVersion") or plan.get("build_version") or "").strip()
    has_device = bool(product)
    is_dopamine = str(plan.get("method") or "") == "dopamine"
    steps: list[dict[str, str]] = []

    # 1. Device connection
    if has_device:
        steps.append(_flow_step(
            "device", "Device connected", "done",
            f"{product} • iOS {version or '?'}" + (f" ({build})" if build else "")))
    else:
        steps.append(_flow_step(
            "device", "Device connected", "action",
            "Connect the iPad/iPhone over USB, unlock it, then click Refresh status."))

    # 2. Activation / Mode B
    activation_state = str(
        (activation or {}).get("lockdown_activation_state")
        or plan.get("activation_state") or info.get("ActivationState") or "").strip()
    activated = activation_state.lower() in {"activated", "factoryactivated"}
    if is_dopamine:
        if not has_device:
            steps.append(_flow_step(
                "activation", "Activation", "pending",
                "Device must be connected to check ActivationState."))
        elif activated:
            steps.append(_flow_step(
                "activation", "Activation", "done",
                f"ActivationState={activation_state}. Device is activated; Mode B offline A5 flow is not applicable to iOS 15+."))
        else:
            steps.append(_flow_step(
                "activation", "Activation", "action",
                f"ActivationState={activation_state or 'unknown'}. Activate/unlock the device normally "
                "(Apple ID/GSX); the legacy Mode B offline A5 flow is not applicable to iOS 15+."))
    elif activation:
        effective = bool(activation.get("effective_activated"))
        hact = bool(activation.get("should_hactivate"))
        detail = (f"ActivationState={activation_state or '?'}; ShouldHactivate="
                  f"{str(hact).lower()}; effective_activated={str(effective).lower()}; "
                  f"Mode B={'active' if hact else 'not active'}.")
        if effective:
            steps.append(_flow_step("activation", "Activation (Mode B)", "done", detail))
        else:
            steps.append(_flow_step(
                "activation", "Activation (Mode B)", "action",
                detail + " Run Apple → 'Bypass activation lock (offline A5)' first."))
    elif not has_device:
        steps.append(_flow_step(
            "activation", "Activation (Mode B)", "pending",
            "Device must be connected to check ActivationState / ShouldHactivate."))
    elif activated:
        steps.append(_flow_step(
            "activation", "Activation (Mode B)", "done",
            "ActivationState=Activated. Click Check activation to verify MobileGestalt "
            "ShouldHactivate / Mode B."))
    else:
        steps.append(_flow_step(
            "activation", "Activation (Mode B)", "action",
            f"ActivationState={activation_state or 'unknown'}. Run Apple → 'Bypass activation "
            "lock (offline A5)' first (owner-authorized devices only)."))

    # 3. Local verified tools
    if tools is None:
        steps.append(_flow_step(
            "tools", "Verified tools fetched", "pending",
            "Local pinned tool inventory has not been checked yet."))
    elif is_dopamine:
        if (tools.get("dopamine_cached") or {}).get("ok"):
            steps.append(_flow_step(
                "tools", "Verified tools fetched", "done",
                f"Dopamine v{DOPAMINE_META['version']} IPA is present and SHA-256 verified."))
        else:
            steps.append(_flow_step(
                "tools", "Verified tools fetched", "action",
                "Dopamine IPA not cached. Click Fetch verified tools (includes pinned "
                f"Dopamine v{DOPAMINE_META['version']} IPA) or provide a local IPA path."))
    else:
        missing = [label for key, label in (
            ("plumesign", "PlumeSign"), ("primepwn", "primepwn"),
            ("cydia_webview", "CydiaWebviewModifier deb")) if not (tools.get(key) or {}).get("ok")]
        if not missing:
            steps.append(_flow_step(
                "tools", "Verified tools fetched", "done",
                "PlumeSign, primepwn and CydiaWebviewModifier deb are present and SHA-256 verified."))
        else:
            steps.append(_flow_step(
                "tools", "Verified tools fetched", "action",
                "Missing/unverified: " + ", ".join(missing) +
                ". Click Fetch verified tools (SHA-256 pinned downloads)."))

    # 4. Jailbreak → Cydia / Dopamine
    cydia = bool(status.get("cydia_installed")) or "cydia" in apps
    dopamine_active = bool(status.get("dopamine_detected")) or any(
        str(path).startswith("/var/jb") for path in artifacts)
    app_label = ", ".join(apps) if apps else ""
    if is_dopamine:
        if dopamine_active:
            steps.append(_flow_step(
                "jailbreak", "Dopamine jailbreak", "done",
                "Dopamine rootless jailbreak active (rootless bootstrap at /var/jb)."))
        elif "dopamine" in apps:
            steps.append(_flow_step(
                "jailbreak", "Dopamine jailbreak", "action",
                "Dopamine app detected. Open it on the device, keep the device unlocked and tap "
                "Jailbreak; wait for the respring/reboot to finish."))
        elif has_device:
            steps.append(_flow_step(
                "jailbreak", "Dopamine jailbreak", "action",
                f"Sideload Dopamine v{DOPAMINE_META['version']} IPA, then open Dopamine on the device and tap Jailbreak "
                "(rootless semi-untethered; repeat after every reboot)."))
        else:
            steps.append(_flow_step(
                "jailbreak", "Dopamine jailbreak", "pending", "Connect the device first."))
    elif cydia:
        steps.append(_flow_step(
            "jailbreak", "Jailbreak / Cydia", "done",
            "Cydia detected on the device" + (f" (apps: {app_label})" if app_label else "") + "."))
    elif not has_device:
        steps.append(_flow_step(
            "jailbreak", "Jailbreak / Cydia", "pending", "Connect the device first."))
    elif "everpwnage" in apps or "melder" in apps:
        steps.append(_flow_step(
            "jailbreak", "Jailbreak / Cydia", "action",
            "EverPwnage/Melder app detected. Open it on the device, keep Install Untether "
            "enabled and tap Jailbreak; retry if the exploit fails."))
    elif plan.get("web_url"):
        cert = plan.get("web_cert_url") or CARBON_META["cert_url"]
        steps.append(_flow_step(
            "jailbreak", "Jailbreak / Cydia", "action",
            f"Carbon web jailbreak: in device Safari (desktop mode off) open {plan['web_url']} "
            f"and tap Run. Retry 10-30x if Safari reloads/crashes; if prompted install certs "
            f"({cert}). Cydia appears on the home screen after success."))
    elif plan.get("recommended"):
        steps.append(_flow_step(
            "jailbreak", "Jailbreak / Cydia", "action",
            f"Recommended: {plan['recommended']} (method={plan.get('method') or '?'}). "
            "Follow the prepare/plan guidance."))
    else:
        steps.append(_flow_step(
            "jailbreak", "Jailbreak / Cydia", "pending",
            "No matching jailbreak method was found for this device/iOS in the audited repos."))

    # 5. Untether
    untether = str(status.get("untether_detected") or "").strip()
    if is_dopamine:
        if dopamine_active:
            steps.append(_flow_step(
                "untether", "Semi-untethered persistence", "done",
                "Dopamine is semi-untethered: after every reboot open the Dopamine app and tap "
                "Jailbreak again (no separate untether package)."))
        else:
            steps.append(_flow_step(
                "untether", "Semi-untethered persistence", "pending",
                "Available after the Dopamine jailbreak is active; re-open Dopamine after each reboot."))
    elif untether:
        steps.append(_flow_step(
            "untether", "Untether installed", "done", f"Untether detected: {untether}."))
    elif cydia:
        target = str(plan.get("untether") or "iocaste")
        if target == "iocaste":
            detail = (f"In Cydia: Sources → ensure {IOCASTE_META['repo']} is added, then Search "
                      f"\"{IOCASTE_META['name']}\" ({IOCASTE_META['package']}) and install it. "
                      "It may take ~5 minutes; do not exit Cydia, then reboot when prompted.")
        else:
            detail = (f"In Cydia install the {target} untether to make the jailbreak persist "
                      "across reboots.")
        steps.append(_flow_step("untether", "Untether installed", "action", detail))
    else:
        steps.append(_flow_step(
            "untether", "Untether installed", "pending", "Available after Cydia is installed."))

    # 6. OpenSSH / SSH reachability
    ssh = bool(status.get("ssh_reachable"))
    port = status.get("ssh_port") or 2222
    if ssh:
        steps.append(_flow_step(
            "openssh", "OpenSSH reachable", "done",
            f"SSH root@127.0.0.1:{port} (password alpine) is reachable via USB tunnel."))
    elif cydia or (is_dopamine and dopamine_active):
        extra = "" if "/usr/sbin/sshd" not in artifacts else " (sshd files exist but SSH is not reachable yet)"
        via = "Sileo/Zebra (rootless)" if is_dopamine else "Cydia"
        steps.append(_flow_step(
            "openssh", "OpenSSH reachable", "action",
            f"Install OpenSSH via {via} (root/alpine), respring/reboot if needed, then click "
            f"Refresh status{extra}."))
    else:
        steps.append(_flow_step(
            "openssh", "OpenSSH reachable", "pending", "Available after the jailbreak is active."))

    # 7. Optional pinned Cydia tweak
    tweak = bool(status.get("cydia_tweak_installed"))
    if is_dopamine:
        if tweak:
            steps.append(_flow_step(
                "tweak", "Rootless tweaks", "done",
                f"Legacy tweak package marker detected ({CYDIA_WEBVIEW_PACKAGE}); use rootless "
                "iphoneos-arm64 packages from Sileo/Zebra on Dopamine."))
        else:
            steps.append(_flow_step(
                "tweak", "Rootless tweaks", "pending",
                "Install rootless tweaks (iphoneos-arm64/ElleKit) from Sileo/Zebra; the legacy "
                "Cydia Webview Modifier preset is not part of the Dopamine flow."))
    elif tweak:
        steps.append(_flow_step(
            "tweak", "Cydia tweak", "done",
            f"Cydia Webview Modifier ({CYDIA_WEBVIEW_PACKAGE}) is installed."))
    elif ssh:
        steps.append(_flow_step(
            "tweak", "Cydia tweak", "action",
            "Click 'Install pinned Cydia tweak' to install Cydia Webview Modifier "
            f"({CYDIA_WEBVIEW_PACKAGE}) over SSH and respring."))
    else:
        steps.append(_flow_step(
            "tweak", "Cydia tweak", "pending", "Available after OpenSSH is reachable."))
    return steps


def _cpu_type_name(cputype: int, cpusubtype: int = 0) -> str:
    if cputype == 12:
        return "armv7s" if (cpusubtype & 0xFF) == 11 else "armv7"
    if cputype == 0x0100000C:
        return "arm64"
    if cputype == 0x01000007:
        return "x86_64"
    if cputype == 7:
        return "i386"
    return hex(cputype)


def _macho_architectures(data: bytes) -> list[str]:
    if len(data) < 8:
        return []
    be_magic = struct.unpack(">I", data[:4])[0]
    if be_magic in (0xCAFEBABE, 0xCAFEBABF):
        nfat = struct.unpack(">I", data[4:8])[0]
        archs: list[str] = []
        step = 20 if be_magic == 0xCAFEBABE else 32
        offset = 8
        for _ in range(min(nfat, 16)):
            if offset + 8 > len(data):
                break
            cputype, cpusubtype = struct.unpack(">II", data[offset:offset + 8])
            archs.append(_cpu_type_name(cputype, cpusubtype))
            offset += step
        return sorted(set(archs))
    le_magic = struct.unpack("<I", data[:4])[0]
    if le_magic in (0xFEEDFACE, 0xFEEDFACF):
        cputype, cpusubtype = struct.unpack("<II", data[4:12])
        return [_cpu_type_name(cputype, cpusubtype)]
    return []


def inspect_ipa(path: str | Path) -> dict[str, Any]:
    """Inspect an IPA archive (zip structure, Info.plist, embedded signature, arch)."""
    p = Path(path)
    if not p.is_file():
        raise JailbreakError(f"IPA not found: {p}")
    raw = p.read_bytes()
    if not zipfile.is_zipfile(p):
        raise JailbreakError("Not a valid IPA/zip archive.")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            names = zf.namelist()
            info_names = [n for n in names if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)]
            if not info_names:
                raise JailbreakError("IPA has no Payload/<App>.app/Info.plist.")
            info_name = info_names[0]
            app_prefix = info_name.rsplit("/", 1)[0] + "/"
            info_bytes = zf.read(info_name)
            try:
                plist = plistlib.loads(info_bytes)
            except Exception as exc:
                raise JailbreakError(f"Invalid app Info.plist: {exc}") from exc
            if not isinstance(plist, dict):
                raise JailbreakError("App Info.plist is not a dictionary.")
            executable = str(plist.get("CFBundleExecutable") or "")
            archs: list[str] = []
            if executable and (app_prefix + executable) in names:
                archs = _macho_architectures(zf.read(app_prefix + executable)[:4096])
            has_sig = any(n.startswith(app_prefix + "_CodeSignature/") for n in names)
            has_profile = (app_prefix + "embedded.mobileprovision") in names
            return {
                "valid": True,
                "path": str(p),
                "size": len(raw),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bundle_id": str(plist.get("CFBundleIdentifier") or ""),
                "bundle_name": str(plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or ""),
                "bundle_version": str(plist.get("CFBundleShortVersionString") or ""),
                "build_version": str(plist.get("CFBundleVersion") or ""),
                "minimum_os": str(plist.get("MinimumOSVersion") or ""),
                "executable": executable,
                "architectures": archs,
                "has_code_signature": has_sig,
                "has_provisioning_profile": has_profile,
                "signed": bool(has_sig and has_profile),
                "entry_count": len(names),
            }
    except JailbreakError:
        raise
    except Exception as exc:
        raise JailbreakError(f"Could not inspect IPA: {exc}") from exc


def _read_ar_members(raw: bytes) -> dict[str, bytes]:
    if not raw.startswith(b"!<arch>\n"):
        raise JailbreakError("Not an ar/deb archive.")
    members: dict[str, bytes] = {}
    pos = 8
    while pos + 60 <= len(raw):
        header = raw[pos:pos + 60]
        name = header[:16].decode("ascii", errors="replace").strip()
        size_text = header[48:58].decode("ascii", errors="replace").strip()
        try:
            size = int(size_text)
        except ValueError:
            break
        start = pos + 60
        data = raw[start:start + size]
        name = name.rstrip("/")
        if name and name != "//":
            members[name] = data
        pos = start + size + (size % 2)
    return members


def inspect_deb(path: str | Path) -> dict[str, Any]:
    """Inspect a Debian package (control metadata) for iOS tweak installation."""
    p = Path(path)
    if not p.is_file():
        raise JailbreakError(f"deb package not found: {p}")
    raw = p.read_bytes()
    members = _read_ar_members(raw)
    control_name = next((n for n in members if n.startswith("control.tar")), "")
    if not control_name:
        raise JailbreakError("deb archive has no control.tar* member.")
    control_data = members[control_name]
    try:
        if control_name.endswith(".gz"):
            control_data = gzip.decompress(control_data)
        elif control_name.endswith(".xz"):
            control_data = lzma.decompress(control_data)
        elif control_name.endswith(".bz2"):
            control_data = bz2.decompress(control_data)
        text = ""
        with tarfile.open(fileobj=io.BytesIO(control_data), mode="r:*") as tf:
            target = next((m for m in tf.getmembers()
                           if m.isfile() and m.name.lstrip("./") == "control"), None)
            if target is None:
                raise JailbreakError("control file not found in control archive.")
            fh = tf.extractfile(target)
            if fh is None:
                raise JailbreakError("Could not read deb control file.")
            text = fh.read().decode("utf-8", errors="replace")
    except JailbreakError:
        raise
    except Exception as exc:
        raise JailbreakError(f"Could not parse deb control archive: {exc}") from exc
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if line[:1] in {" ", "\t"} or ":" not in line:
            continue
        key, value = line.split(":", 1)
        fields[key.strip()] = value.strip()
    return {
        "valid": True,
        "path": str(p),
        "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "package": fields.get("Package", ""),
        "name": fields.get("Name", fields.get("Package", "")),
        "version": fields.get("Version", ""),
        "architecture": fields.get("Architecture", ""),
        "depends": fields.get("Depends", ""),
        "description": fields.get("Description", ""),
    }


def _sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def verify_pinned_file(path: str | Path, expected_sha256: str, expected_size: int,
                       label: str = "tool") -> tuple[bool, str]:
    """Verify a runtime-fetched tool against its pinned SHA-256/size."""
    p = Path(path)
    if not p.is_file():
        return False, f"{label} not found: {p}"
    try:
        digest, size = _sha256_file(p)
    except OSError as exc:
        return False, f"{label} could not be read: {exc}"
    if (not expected_size or size == expected_size) and (
            not expected_sha256 or digest.lower() == expected_sha256.lower()):
        return True, f"{label}: SHA-256 verified ({digest[:12]}, {size} bytes)."
    return False, (f"{label} failed hash pinning: expected {expected_sha256[:12]} / {expected_size} bytes, "
                   f"got {digest[:12]} / {size} bytes.")


def download_verified(url: str, dest: str | Path, expected_sha256: str, expected_size: int,
                      *, timeout: float = 60.0, log_cb: Callable[[str], None] | None = None,
                      opener: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Stream a URL to *dest* and verify size + SHA-256 before replacing it."""
    target = Path(dest)
    target.parent.mkdir(parents=True, exist_ok=True)
    part = target.with_name(target.name + ".part")
    fetch = opener or urlopen
    h = hashlib.sha256()
    total = 0
    if log_cb:
        log_cb(f"Downloading {url}")
    try:
        with fetch(url, timeout=timeout) as resp, part.open("wb") as out:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                h.update(chunk)
                total += len(chunk)
        digest = h.hexdigest()
        if expected_size and total != expected_size:
            raise JailbreakError(
                f"Downloaded size mismatch for {url}: expected {expected_size}, got {total}.")
        if expected_sha256 and digest.lower() != expected_sha256.lower():
            raise JailbreakError(
                f"Downloaded SHA-256 mismatch for {url}: expected {expected_sha256}, got {digest}.")
        part.replace(target)
        return {"path": str(target), "size": total, "sha256": digest, "url": url, "cached": False}
    except Exception:
        try:
            part.unlink()
        except OSError:
            pass
        raise


def ensure_download(url: str, dest: str | Path, expected_sha256: str, expected_size: int,
                    *, timeout: float = 60.0, log_cb: Callable[[str], None] | None = None,
                    opener: Callable[..., Any] | None = None) -> dict[str, Any]:
    """Reuse an existing verified file, otherwise download it."""
    target = Path(dest)
    if target.is_file():
        try:
            digest, size = _sha256_file(target)
            if ((not expected_size or size == expected_size)
                    and (not expected_sha256 or digest.lower() == expected_sha256.lower())):
                if log_cb:
                    log_cb(f"Using cached {target.name} (SHA-256 verified {digest[:12]}).")
                return {"path": str(target), "size": size, "sha256": digest, "url": url,
                        "cached": True}
        except OSError:
            pass
        if log_cb:
            log_cb(f"Cached {target.name} failed verification; re-downloading.")
    return download_verified(url, target, expected_sha256, expected_size, timeout=timeout,
                             log_cb=log_cb, opener=opener)


def extract_primepwn_zip(zip_path: str | Path, dest_dir: str | Path,
                         expected_files: dict[str, tuple[str, int]] | None = None) -> list[dict[str, Any]]:
    """Extract and verify the primepwn Windows release archive safely."""
    expected = expected_files if expected_files is not None else PRIMEPWN_META["files"]
    archive = Path(zip_path)
    dest = Path(dest_dir)
    if not archive.is_file():
        raise JailbreakError(f"primepwn archive not found: {archive}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix="tf-primepwn-", dir=str(dest.parent)))
    try:
        with zipfile.ZipFile(archive) as zf:
            for member in zf.infolist():
                name = member.filename
                base = Path(name).name
                if (member.is_dir() or "/" in name.replace("\\", "/").strip("/")
                        or name.startswith(("/", "\\")) or ".." in Path(name).parts):
                    raise JailbreakError(f"Unsafe path in primepwn archive: {name!r}")
                with zf.open(member) as src, (staging / base).open("wb") as out:
                    shutil.copyfileobj(src, out)
        for name, (sha, size) in expected.items():
            f = staging / name
            if not f.is_file():
                raise JailbreakError(f"primepwn archive missing expected file: {name}")
            digest, actual = _sha256_file(f)
            if actual != size or digest.lower() != sha.lower():
                raise JailbreakError(
                    f"primepwn extracted file failed verification: {name} "
                    f"(expected {sha[:12]}/{size}, got {digest[:12]}/{actual})")
        if dest.exists():
            shutil.rmtree(dest)
        staging.replace(dest)
        return [{"name": name, "path": str(dest / name), "sha256": sha, "size": size}
                for name, (sha, size) in expected.items()]
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def parse_plumesign_devices(output: str, udid: str) -> bool:
    return bool(udid and udid.lower() in (output or "").lower())


def detect_jailbreak_apps(app_list_output: str) -> list[str]:
    """Detect Cydia/Melder/EverPwnage markers from `ideviceinstaller -l` output."""
    text = (app_list_output or "").lower()
    found: list[str] = []
    if "com.saurik.cydia" in text or "cydia.app" in text:
        found.append("cydia")
    if "com.koutsie.melder" in text or "melder.app" in text or "melder" in text:
        found.append("melder")
    if "com.lukezgd.everpwnage" in text:
        found.append("everpwnage_app")
    if "com.opa334.dopamine" in text:
        found.append("dopamine")
    return found
