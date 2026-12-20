"""Search/filter and risk-sorting metadata for the TurboFlash UI.

The UI lets users sort each platform's operations by risk level and filter
operations/platform cards through the global search bar by device type, flash
type, or processor family.  This module keeps that taxonomy in one place so the
dashboard cards and per-platform operation lists stay consistent.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from turboflash.core.models import OperationSpec, RiskLevel

RISK_ORDER: dict[RiskLevel, int] = {
    RiskLevel.SAFE: 0,
    RiskLevel.CAUTION: 1,
    RiskLevel.DESTRUCTIVE: 2,
}

RISK_SORT_OPTIONS: tuple[tuple[str, str], ...] = (
    ("Default order", "default"),
    ("Risk: low → high", "risk_asc"),
    ("Risk: high → low", "risk_desc"),
)

FILTER_FIELDS: tuple[str, ...] = (
    "All fields",
    "Device type",
    "Flash type",
    "Processor",
    "Phone variant",
)

_FIELD_ALIASES = {
    "": "all",
    "all": "all",
    "all fields": "all",
    "device": "device_type",
    "device type": "device_type",
    "device_type": "device_type",
    "flash": "flash_type",
    "flash type": "flash_type",
    "flash_type": "flash_type",
    "processor": "processor",
    "processors": "processor",
    "cpu": "processor",
    "variant": "variant",
    "variants": "variant",
    "phone variant": "variant",
    "phone variants": "variant",
    "model": "variant",
    "device model": "variant",
}


@dataclass(frozen=True)
class PlatformSearchProfile:
    """Search vocabulary shared by a platform page and its dashboard card."""

    device_types: tuple[str, ...]
    flash_types: tuple[str, ...]
    processors: tuple[str, ...]
    variants: tuple[str, ...]
    variant_summary: str

    def all_terms(self) -> tuple[str, ...]:
        return self.device_types + self.flash_types + self.processors + self.variants


_SAMSUNG_MODELS = (
    "sm-a725f", "sm-a725fxxsbfyc1", "sm-g991b", "sm-g9910", "sm-g996b", "sm-g998b",
    "sm-g950f", "sm-g950fd", "sm-g955f", "sm-g930f", "sm-g935f", "sm-g960f", "sm-g965f",
    "sm-g970f", "sm-g973f", "sm-g975f", "sm-g980f", "sm-g981b", "sm-g986b", "sm-g988b",
    "sm-n950f", "sm-n960f", "sm-n970f", "sm-n975f", "sm-n986b", "sm-n985f",
    "sm-a515f", "sm-a525f", "sm-a535f", "sm-a125f", "sm-a325f", "sm-a536b", "sm-a047f",
    "sm-m515f", "sm-m325fv", "sm-s908b", "sm-s918b", "sm-s928b",
)
_QUALCOMM_MODELS = (
    "ale-l04", "ale-tl00", "ale-l21", "ale-l02", "ale-l23",
    "g013a", "g020m", "gd1yq", "gb7n6", "gvu6c", "gkws6",
    "a6003", "gm1900", "in2013", "le2113",
    "m1805e10a", "m1902f1g", "m2007j20cg", "m2101k7ag",
)
_APPLE_MODELS = (
    "iphone7,2", "ipad4,4", "ipad4,5", "ipad4,6",
    "ipad2,1", "ipad2,2", "ipad2,3", "ipad2,4", "ipad2,5", "ipad2,6", "ipad2,7",
    "ipad1,1", "iphone3,1", "iphone3,2", "iphone3,3", "ipod4,1",
    "iphone4,1", "ipod5,1", "iphone5,1", "iphone5,2", "iphone5,3", "iphone5,4",
    "ipad3,1", "ipad3,2", "ipad3,3", "ipad3,4", "ipad3,5", "ipad3,6",
    "iphone6,1", "iphone6,2", "iphone7,1", "iphone8,1", "iphone8,2", "iphone8,3", "iphone8,4",
    "iphone9,1", "iphone9,2", "iphone9,3", "iphone9,4",
    "ipad7,1", "ipad7,2", "ipad7,3", "ipad7,4", "ipad7,5", "ipad7,6",
)
_MEDIATEK_MODELS = (
    "mt6765", "mt6768", "mt6789", "mt6833", "mt6878", "mt6893", "mt6983", "mt6985",
)
_UNISOC_MODELS = (
    "sc9863a", "sc9832e", "ums512", "ums9230", "t606", "t612", "t616", "t618",
)
_XIAOMI_MODELS = (
    "m1805e10a", "m1902f1g", "m1908c3jg", "m2003j15sc", "m2007j20cg",
    "m2101k7ag", "2201117tg", "23021raaeg", "2211133g", "21081111rg",
    "23127pn0cg", "2312dra50g", "22101320g",
)
_HUAWEI_MODELS = (
    "ale-l21", "ale-l02", "ale-l04", "ale-l23", "ale-cl00", "ale-tl00", "ale-ul00",
    "cam-l21", "cam-l03", "cam-l22", "nem-l21", "nem-l22", "nem-l51",
    "bln-l21", "bln-l22", "bln-l24", "bln-l31", "bnd-l21", "bnd-l22", "bnd-l24",
    "bnd-l31", "bnd-al10", "bnd-tl10", "lld-l31", "lld-l21", "lld-l22", "lld-al00",
    "lld-al10", "lld-tl00", "ags2-l09", "ags2-w09", "ags2-w19", "pic-al00", "pic-tl00",
    "pic-cl00", "was-lx1", "was-lx1a", "was-lx2", "was-lx2j", "was-lx3", "was-la1",
    "was-al00", "was-tl10", "ane-lx1", "ane-lx2", "ane-lx3", "ane-al00", "ane-tl00",
    "pra-lx1", "pra-lx2", "pra-lx3", "pra-la1", "pra-al00", "vns-l21", "vns-l22",
    "vns-l23", "vns-l31", "vns-l53", "fla-lx1", "fla-lx1a", "fla-lx2", "fla-lx3",
    "fla-al10", "fla-tl10", "rne-l21", "rne-l22", "rne-l23", "rne-l01", "rne-l02",
    "rne-l03", "fig-lx1", "fig-lx2", "fig-lx3", "fig-la1", "fig-al00", "fig-tl10",
    "bah2-w19", "bah2-l09", "bah2-al00", "bah2-tl00", "cmr-w09", "cmr-al09",
    "gra-l09", "gra-ul00", "plk-l01", "frd-l09", "frd-l19", "duk-l09", "eva-l09",
    "eva-l19", "vtr-l09", "stf-l09", "mha-l29", "lon-l29", "hwi-al00", "pe-tl10",
    "pe-ul00", "els-nx9", "bvl-n49",
)

PLATFORM_PROFILES: dict[str, PlatformSearchProfile] = {
    "samsung": PlatformSearchProfile(
        device_types=("samsung", "galaxy", "android", "phone", "smartphone", "mobile", "tablet")
        + _SAMSUNG_MODELS,
        flash_types=("adb", "usb", "at", "com", "serial", "modem", "fastboot", "download", "odin"),
        processors=("samsung", "exynos", "snapdragon", "qualcomm", "arm"),
        variants=_SAMSUNG_MODELS + (
            "a725f", "g991b", "g950f", "galaxy a72", "galaxy s21", "galaxy s8",
            "galaxy a", "galaxy s", "galaxy note", "galaxy z", "exynos 1280", "exynos 2100",
        ),
        variant_summary=(
            "Samsung Galaxy phones (AT/COM modem + ADB; no fixed whitelist) — exact models: "
            "SM-A725F, SM-G991B, SM-G996B, SM-G998B, SM-G950F, SM-G930F, SM-G935F, SM-G960F, "
            "SM-G965F, SM-G975F, SM-N950F, SM-N960F, SM-A515F, SM-A525F, SM-A125F, SM-S908B, SM-S918B, SM-S928B"
        ),
    ),
    "qualcomm": PlatformSearchProfile(
        device_types=(
            "qualcomm", "android", "phone", "smartphone", "mobile", "tablet",
            "pixel", "xiaomi", "oneplus", "sony", "motorola", "nokia",
        ) + _QUALCOMM_MODELS,
        flash_types=(
            "adb", "fastboot", "edl", "firehose", "sahara", "9008", "usb",
            "frp", "unlock", "qr", "emergency download",
        ),
        processors=("qualcomm", "snapdragon", "msm", "sdm", "arm"),
        variants=_QUALCOMM_MODELS + (
            "p8 lite", "huawei p8 lite", "snapdragon android phones",
            "qualcomm edl devices", "pixel 3", "pixel 4", "pixel 5", "pixel 6", "pixel 7", "pixel 8",
            "oneplus 6", "oneplus 7", "oneplus 8", "oneplus 9",
        ),
        variant_summary=(
            "Snapdragon Android phones (ADB/Fastboot/EDL) — exact examples: ALE-L04 / ALE-TL00 (P8 Lite "
            "Snapdragon 615), ALE-L21 Fastboot path, Pixel G013A/G020M/GD1YQ/GB7N6/GVU6C/GKWS6, "
            "OnePlus A6003/GM1900/IN2013/LE2113, Xiaomi M1805E10A/M2007J20CG/M2101K7AG"
        ),
    ),
    "apple": PlatformSearchProfile(
        device_types=("apple", "iphone", "ipad", "ipod", "ios", "phone", "smartphone", "tablet", "mobile")
        + _APPLE_MODELS,
        flash_types=(
            "dfu", "recovery", "checkm8", "ramdisk", "ssh", "usb", "iso",
            "bootra1n", "lockdown", "afc", "sideload", "ipa", "jailbreak",
            "activation", "idevice", "deb",
        ),
        processors=(
            "apple", "arm", "soc", "bionic", "a4", "a5", "a6", "a7",
            "a8", "a9", "a10", "a11", "a12", "a13",
        ),
        variants=_APPLE_MODELS + (
            "iphone 6", "ipad mini 2", "ipad 2", "iphone 5", "ipad mini 2 wi-fi",
            "ipad mini 2 cellular", "iphone 3gs", "ipod touch",
        ),
        variant_summary=(
            "Exact Apple ProductTypes — verified/featured: iPhone7,2 (iPhone 6), iPad4,4/4,5/4,6 "
            "(iPad mini 2), iPad2,2 (iPad 2); extended: iPad1,1, iPhone3,1-3,3, iPhone4,1, iPhone5,1-5,4, "
            "iPad2,1-2,7, iPad3,1-3,6, iPhone6,x-9,x, iPad7,x, iPod4,1/5,1"
        ),
    ),
    "mediatek": PlatformSearchProfile(
        device_types=("mediatek", "mtk", "android", "phone", "smartphone", "mobile", "tablet")
        + _MEDIATEK_MODELS,
        flash_types=(
            "adb", "fastboot", "brom", "preloader", "da", "xflash", "com",
            "usb", "scatter", "sp flash tool", "meta", "download agent",
        ),
        processors=("mediatek", "mtk", "helio", "dimensity") + _MEDIATEK_MODELS,
        variants=_MEDIATEK_MODELS + (
            "mediatek android phones", "brom devices", "preloader devices", "xflash da devices",
            "redmi note 13", "tecno spark 10",
        ),
        variant_summary=(
            "MediaTek Android phones (BROM/PreLoader/DA; no fixed phone-model whitelist) — exact SoC "
            "identifiers: MT6765, MT6768, MT6789, MT6833, MT6878, MT6893, MT6983, MT6985"
        ),
    ),
    "unisoc": PlatformSearchProfile(
        device_types=("unisoc", "spreadtrum", "android", "phone", "smartphone", "mobile", "tablet")
        + _UNISOC_MODELS,
        flash_types=("adb", "fastboot", "fdl", "download", "com", "usb", "diag", "diagnostic"),
        processors=(
            "unisoc", "spreadtrum", "sc9863", "ums", "tiger", "sharkl",
        ) + _UNISOC_MODELS,
        variants=_UNISOC_MODELS + (
            "unisoc android phones", "spreadtrum android phones", "download-mode devices",
            "fdl scaffold", "nokia x30", "itel a60",
        ),
        variant_summary=(
            "Unisoc/Spreadtrum Android phones (ADB/Fastboot + download transport scaffold; no fixed "
            "phone-model whitelist) — exact SoC identifiers: SC9863A, SC9832E, UMS512, UMS9230, T606, T612, T616, T618"
        ),
    ),
    "xiaomi": PlatformSearchProfile(
        device_types=("xiaomi", "redmi", "poco", "miui", "android", "phone", "smartphone", "mobile", "tablet")
        + _XIAOMI_MODELS,
        flash_types=("adb", "fastboot", "edl", "miui", "recovery", "sideload"),
        processors=("qualcomm", "snapdragon", "mediatek", "dimensity", "mi"),
        variants=_XIAOMI_MODELS + (
            "xiaomi phones", "redmi phones", "poco phones", "redmi note", "miui devices",
            "poco f1", "poco x3 nfc", "poco x5 pro", "redmi note 12", "redmi note 13",
        ),
        variant_summary=(
            "Xiaomi/Redmi/POCO Android phones (ADB/Fastboot info + guides) — exact examples: "
            "M1805E10A, M1902F1G, M1908C3JG, M2003J15SC, M2007J20CG, M2101K7AG, 2201117TG, "
            "23021RAAEG, 2211133G, 21081111RG, 23127PN0CG, 2312DRA50G, 22101320G"
        ),
    ),
    "huawei": PlatformSearchProfile(
        device_types=(
            "huawei", "honor", "emui", "magic", "harmony", "android",
            "phone", "smartphone", "mobile", "tablet",
        ) + _HUAWEI_MODELS,
        flash_types=("adb", "fastboot", "com", "vcom", "testpoint", "potatonv", "update", "dload"),
        processors=("hisilicon", "kirin", "kirin 620", "qualcomm", "snapdragon", "huawei"),
        variants=_HUAWEI_MODELS + (
            "p8 lite", "huawei p8 lite", "kirin 620", "potatonv", "p9 lite", "p10 lite",
            "p20 lite", "mate 10 lite", "honor 7x", "honor 9 lite", "p smart 2018",
        ),
        variant_summary=(
            "Huawei/Honor exact models — P8 Lite: ALE-L21/L02/L04/L23/CL00/TL00/UL00; Y6II CAM-L21; "
            "Honor 5C/7 Lite NEM-L21; Honor 6X BLN-L21; P9 Lite VNS-L21; P10 Lite WAS-LX1; "
            "P20 Lite ANE-LX1; P8 Lite 2017 PRA-LX1; Honor 9 Lite LLD-L31; Honor 7X BND-L21; "
            "Mate 10 Lite RNE-L21; P Smart FIG-LX1; Y9 FLA-LX1; P8 GRA-L09; P9 EVA-L09; "
            "P10 VTR-L09; Honor 7 PLK-L01; Honor 8 FRD-L09; Honor 9 STF-L09; Mate 9 MHA-L29; "
            "MediaPad M5 CMR-W09; ELS-NX9; BVL-N49"
        ),
    ),
}


def normalize_filter_field(field: str) -> str:
    """Return canonical filter field key (``all``/``device_type``/``flash_type``/``processor``)."""
    key = (field or "").strip().lower()
    return _FIELD_ALIASES.get(key, "all")


def profile_for(plugin_id: str) -> PlatformSearchProfile:
    return PLATFORM_PROFILES.get(
        plugin_id,
        PlatformSearchProfile(
            (plugin_id,), ("usb",), ("generic", "arm"), (plugin_id,),
            f"{plugin_id} supported devices",
        ),
    )


def supported_variants_summary(plugin_id: str) -> str:
    """Human-readable supported phone variants summary for UI labels."""
    return profile_for(plugin_id).variant_summary


def risk_sort_key(spec: OperationSpec, mode: str, original_index: int = 0) -> tuple[int, int]:
    """Sort key for an operation card. Unknown modes keep the original order."""
    if mode == "risk_asc":
        return RISK_ORDER.get(spec.risk, 0), original_index
    if mode == "risk_desc":
        return -RISK_ORDER.get(spec.risk, 0), original_index
    return original_index, original_index


def operation_flash_types(plugin_id: str, spec: OperationSpec) -> tuple[str, ...]:
    """Derive flash/protocol tags for one operation from its id/title/description."""
    text = f"{spec.id} {spec.title} {spec.description}".lower()
    tags: list[str] = []

    def add(tag: str) -> None:
        if tag not in tags:
            tags.append(tag)

    if any(k in text for k in ("edl", "firehose", "sahara", "9008")):
        add("EDL/Firehose/Sahara")
    if "fastboot" in text:
        add("Fastboot")
    if "adb" in text:
        add("ADB")
    if plugin_id == "samsung" and any(k in text for k in ("modem", "com port", "at+", " at ", "at (")):
        add("AT/COM")
    if any(k in text for k in ("brom", "preloader", "download agent", "xflash", "mtk_", "sp flash tool", "scatter")):
        add("BROM/PreLoader/DA")
    if any(k in text for k in ("fdl", "sprd", "unisoc download", "download transport", "download-mode")):
        add("FDL/Download")
    if "scatter" in text or "offline" in text:
        add("Offline/Scatter")
    if any(k in text for k in ("dfu", "checkm8", "gaster")):
        add("DFU")
    if any(k in text for k in ("ramdisk", "ssh")):
        add("SSH/Ramdisk")
    if any(k in text for k in ("lockdown", "afc", "activation", "idevice", "sideload", "ipa", "jailbreak", "dpkg")):
        add("Lockdown/AFC")
    if any(k in text for k in ("bootra1n", "iso", "usb disk", "usb write")):
        add("USB/ISO")
    if "frp" in text:
        add("FRP")
    if "unlock" in text or "bootloader" in text:
        add("Bootloader")
    if spec.backend.value == "guide":
        add("Guide")
    if not tags:
        add("General")
    return tuple(tags)


def _tokens(query: str) -> list[str]:
    return [tok for tok in query.lower().replace("/", " ").replace("|", " ").split() if tok]


def _matches(tokens: Iterable[str], haystack: str) -> bool:
    tokens = list(tokens)
    if not tokens:
        return True
    text = haystack.lower()
    return all(tok in text for tok in tokens)


def operation_matches(plugin_id: str, plugin_name: str, spec: OperationSpec,
                      query: str, field: str = "All fields") -> bool:
    """Return True when *spec* matches the global/operation search query."""
    tokens = _tokens(query or "")
    if not tokens:
        return True
    canonical = normalize_filter_field(field)
    profile = profile_for(plugin_id)
    if canonical == "device_type":
        haystack = " ".join((plugin_id, plugin_name, *profile.device_types))
    elif canonical == "processor":
        haystack = " ".join((plugin_id, plugin_name, *profile.processors))
    elif canonical == "variant":
        haystack = " ".join((plugin_id, plugin_name, *profile.variants))
    elif canonical == "flash_type":
        haystack = " ".join((*operation_flash_types(plugin_id, spec), spec.id, spec.title))
    else:
        haystack = " ".join((
            plugin_id, plugin_name, spec.id, spec.title, spec.description,
            *profile.all_terms(), *operation_flash_types(plugin_id, spec),
        ))
    return _matches(tokens, haystack)


def plugin_matches(plugin_id: str, plugin_name: str, plugin_description: str,
                   specs: Iterable[OperationSpec], query: str, field: str = "All fields") -> bool:
    """Return True when a platform page/card matches the search query."""
    tokens = _tokens(query or "")
    if not tokens:
        return True
    canonical = normalize_filter_field(field)
    profile = profile_for(plugin_id)
    if canonical == "device_type":
        haystack = " ".join((plugin_id, plugin_name, *profile.device_types))
    elif canonical == "processor":
        haystack = " ".join((plugin_id, plugin_name, *profile.processors))
    elif canonical == "variant":
        haystack = " ".join((plugin_id, plugin_name, plugin_description, *profile.variants))
    elif canonical == "flash_type":
        op_tags = [tag for spec in specs for tag in operation_flash_types(plugin_id, spec)]
        haystack = " ".join((plugin_id, plugin_name, plugin_description, *profile.flash_types, *op_tags))
    else:
        op_text = " ".join(
            f"{spec.id} {spec.title} {spec.description} {' '.join(operation_flash_types(plugin_id, spec))}"
            for spec in specs
        )
        haystack = " ".join((
            plugin_id, plugin_name, plugin_description, *profile.all_terms(), op_text,
        ))
    return _matches(tokens, haystack)


def matching_operation_count(plugin_id: str, plugin_name: str,
                             specs: Iterable[OperationSpec], query: str,
                             field: str = "All fields") -> int:
    return sum(1 for spec in specs if operation_matches(plugin_id, plugin_name, spec, query, field))


_PRETTY_WORDS = {
    "iphone": "iPhone", "ipad": "iPad", "ipod": "iPod", "ios": "iOS",
    "adb": "ADB", "edl": "EDL", "dfu": "DFU", "usb": "USB", "frp": "FRP",
    "fdl": "FDL", "at": "AT", "com": "COM", "da": "DA", "mtk": "MTK",
    "brom": "BROM", "xflash": "XFlash", "emui": "EMUI", "miui": "MIUI",
    "poco": "POCO", "potatonv": "PotatoNV", "wi-fi": "Wi-Fi",
    "mediatek": "MediaTek", "hisilicon": "HiSilicon", "magic": "MagicOS",
    "harmony": "HarmonyOS", "soc": "SoC", "cpu": "CPU",
}

_EXTRA_FLASH_TAGS = (
    "EDL/Firehose/Sahara", "BROM/PreLoader/DA", "FDL/Download",
    "SSH/Ramdisk", "Lockdown/AFC", "Offline/Scatter", "USB/ISO", "AT/COM",
)


def _pretty_suggestion(term: str) -> str:
    term = term.strip()
    if not term:
        return ""
    if "," in term:
        for prefix in ("iphone", "ipad", "ipod"):
            if term.lower().startswith(prefix):
                return _PRETTY_WORDS[prefix] + term[len(prefix):]
    low = term.lower()
    if low in _PRETTY_WORDS:
        return _PRETTY_WORDS[low]
    if re.match(r"^(mt|msm|sdm|sc|ums)\d", low):
        return term.upper()
    if "-" in term and any(ch.isdigit() for ch in term) and term.split("-", 1)[0].isalpha():
        return term.upper()
    if "/" in term:
        return term
    if any(ch.isdigit() for ch in term) and re.fullmatch(r"[A-Za-z0-9_-]+", term):
        return term.upper()
    words = []
    for word in term.split():
        word_low = word.lower()
        if word_low in _PRETTY_WORDS:
            words.append(_PRETTY_WORDS[word_low])
        elif re.match(r"^(mt|msm|sdm|sc|ums)\d", word_low):
            words.append(word.upper())
        else:
            words.append(word[:1].upper() + word[1:])
    return " ".join(words)


def search_suggestions(field: str = "All fields", query: str = "") -> list[str]:
    """Return autocomplete suggestions for the global search bar's current filter field."""
    canonical = normalize_filter_field(field)
    terms: list[str] = []
    if canonical in ("all", "device_type"):
        terms.extend(pid for pid in PLATFORM_PROFILES)
    for profile in PLATFORM_PROFILES.values():
        if canonical in ("all", "device_type"):
            terms.extend(profile.device_types)
        if canonical in ("all", "flash_type"):
            terms.extend(profile.flash_types)
        if canonical in ("all", "processor"):
            terms.extend(profile.processors)
        if canonical in ("all", "variant"):
            terms.extend(profile.variants)
    if canonical in ("all", "flash_type"):
        terms.extend(_EXTRA_FLASH_TAGS)
    dedup: dict[str, str] = {}
    for term in terms:
        pretty = _pretty_suggestion(term)
        if not pretty:
            continue
        key = pretty.casefold()
        dedup.setdefault(key, pretty)
    values = sorted(dedup.values(), key=str.casefold)
    needle = (query or "").strip().casefold()
    if needle:
        values = [value for value in values if needle in value.casefold()]
    return values
