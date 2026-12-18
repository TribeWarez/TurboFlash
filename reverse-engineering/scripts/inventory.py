#!/usr/bin/env python3
"""Build reverse-engineering/inventory.json for TurboFlash targets (read-only)."""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path

import pefile

try:
    import dnfile
except Exception:  # pragma: no cover
    dnfile = None

ROOT = Path(r"G:\projects\TurboFlash")
OUT = ROOT / "reverse-engineering" / "inventory.json"

TARGET_GLOBS = [
    r"C:\UMTOnline\*\*.exe",
    r"C:\UMTOnline\*\*.dll",
    r"C:\UMTOnline\QcFire\data\mi\*.exe",
    r"C:\UMTOnline\QcFire\data\mi\*.dll",
    r"C:\UMT\unisoc_module\*.exe",
    r"C:\UMT\unisoc_module\*.dll",
    r"C:\UMT\unisoc_module\need_files\*.exe",
    r"C:\UMT\unisoc_module\need_files\*.dll",
    r"C:\UMT\iphone_ramdisk_module\*.exe",
    r"C:\UMT\iphone_ramdisk_module\*.dll",
    r"C:\UMT\iphone_ramdisk_module\Library\*.exe",
    r"C:\UMT\iphone_ramdisk_module\tools\**\*.exe",
    r"C:\UMT\iphone_ramdisk_module\drivers\gaster\**\*.exe",
    r"C:\UmtTeam\unisoc_module\*.exe",
    r"C:\UmtTeam\unisoc_module\*.dll",
    r"C:\UmtTeam\unisoc_module\need_files\*.exe",
    r"C:\UmtTeam\unisoc_module\need_files\*.dll",
    r"G:\Hacktivator\*.exe",
    r"G:\Hacktivator\*.dll",
    r"G:\Hacktivator\win-x64\*.exe",
    r"G:\Hacktivator\win-x64\*.dll",
    r"G:\Hacktivator\win-x86\*.exe",
    r"G:\Hacktivator\win-x86\*.dll",
]

ASSET_FILES = [
    r"C:\UMTOnline\UltimateSams\Data\FRPDATA.IMG",
    r"C:\UMTOnline\UltimateSams\PIT\SAMS_151226_065236.pit",
    r"C:\UMTOnline\UltimateSams\PIT\SAMS_SM-A725F_A725FXXSBFYC1.pit",
    r"C:\UMTOnline\UltimateGSM\FRP\UMTFRP01.UF2",
    r"C:\UMTOnline\UltimateGSM\FRP\UMTFRP02.UF2",
    r"C:\UMTOnline\QcFire\XiaomiBootPatch\Redmi_Y3.xbp",
    r"C:\UMTOnline\QcFire\XiaomiBootPatch\Redmi_Note8.xbp",
    r"C:\UMTOnline\QcFire\XiaomiBootPatch\Poco_F1.xbp",
    r"C:\UMTOnline\QcFire\XiaomiBootPatch\Mi_8_Lite.xbp",
    r"C:\UMT\unisoc_module\need_files\user_data.spd",
    r"C:\UMT\unisoc_module\need_files\rsa4096_vbmeta.pem",
    r"C:\UMT\unisoc_module\need_files\loader_setting.xml",
    r"C:\UmtTeam\unisoc_module\work_config\partition_definition.xml",
    r"G:\Hacktivator\a5.sql",
    r"G:\Hacktivator\com.apple.purplebuddy.plist",
    r"G:\Hacktivator\RaptorActivation.pem",
    r"D:\Bootable ISO's\bootra1n-x86_64-0.10.1-20200408.iso",
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def pe_info(path: Path) -> dict:
    info: dict = {}
    try:
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"],
        ])
        info["machine"] = pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
        info["timestamp"] = int(pe.FILE_HEADER.TimeDateStamp)
        info["timestamp_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(pe.FILE_HEADER.TimeDateStamp))
        try:
            info["subsystem"] = pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem, pe.OPTIONAL_HEADER.Subsystem)
        except Exception:
            pass
        info["dll"] = bool(pe.FILE_HEADER.Characteristics & 0x2000)
        info["is_dotnet"] = hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR")
        imports = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                imports.append(entry.dll.decode("ascii", "replace"))
        info["import_dlls"] = imports
        sections = []
        for s in pe.sections:
            sections.append({
                "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
                "vsize": s.Misc_VirtualSize,
                "raw_size": s.SizeOfRawData,
                "entropy": round(s.get_entropy(), 3),
            })
        info["sections"] = sections
        pe.close()
    except Exception as exc:
        info["pe_error"] = str(exc)

    if dnfile is not None:
        try:
            dn = dnfile.dnPE(str(path))
            if dn.net and dn.net.mdtables:
                info["is_dotnet"] = True
                md = dn.net.mdtables
                if md.Assembly and len(md.Assembly.rows):
                    row = md.Assembly.rows[0]
                    info["assembly_name"] = str(row.Name)
                    info["assembly_version"] = f"{row.MajorVersion}.{row.MinorVersion}.{row.BuildNumber}.{row.RevisionNumber}"
                info["type_count"] = len(md.TypeDef.rows) if md.TypeDef else 0
                info["method_count"] = len(md.MethodDef.rows) if md.MethodDef else 0
                info["resource_count"] = len(md.ManifestResource.rows) if md.ManifestResource else 0
                try:
                    info["mvid"] = str(dn.net.struct.Mvid)
                except Exception:
                    pass
                # Module runtime version is in the CLR header metadata root.
                try:
                    info["runtime_version"] = str(dn.net.metadata.struct.Version)
                except Exception:
                    pass
            dn.close()
        except Exception as exc:
            info["dotnet_error"] = str(exc)
    return info


def main() -> int:
    files: list[Path] = []
    for pattern in TARGET_GLOBS:
        for p in Path().glob(pattern) if False else __import__("glob").glob(pattern, recursive=True):
            pp = Path(p)
            if pp.is_file() and pp not in files:
                files.append(pp)
    for p in ASSET_FILES:
        pp = Path(p)
        if pp.is_file() and pp not in files:
            files.append(pp)

    entries = []
    for i, path in enumerate(sorted(files, key=lambda x: str(x).lower()), 1):
        try:
            st = path.stat()
            entry = {
                "path": str(path),
                "name": path.name,
                "size": st.st_size,
                "mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(st.st_mtime)),
                "sha256": sha256(path),
                "kind": "asset",
            }
            if path.suffix.lower() in {".exe", ".dll"}:
                entry["kind"] = "pe"
                entry.update(pe_info(path))
            elif path.suffix.lower() == ".iso":
                entry["kind"] = "iso"
            entries.append(entry)
        except Exception as exc:
            print(f"ERROR {path}: {exc}", file=sys.stderr)
        if i % 25 == 0:
            print(f"processed {i}/{len(files)}", file=sys.stderr)

    data = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "workspace": str(ROOT),
        "entry_count": len(entries),
        "entries": entries,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"wrote {OUT} ({len(entries)} entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
