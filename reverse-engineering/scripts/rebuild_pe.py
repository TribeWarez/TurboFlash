#!/usr/bin/env python3
"""Rebuild PE files from a memory image dump (late-attach process dump).

Two outputs:
  - <prefix>_full.exe: memory image laid out as a file (FileAlignment=0x1000, raw ptr == RVA)
  - <prefix>_code.exe: same, but non-CODE executable sections are marked non-executable so
    Ghidra focuses on the unpacked original CODE section (the protector's large runtime
    sections remain present as data).

Usage:
  python rebuild_pe.py --original C:\\path\\app.exe --dump image_dump.bin --out-dir OUT --prefix UltimateSams
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

import pefile

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def rebuild(original: str, dump_path: str, out_dir: Path, prefix: str) -> dict:
    pe = pefile.PE(original)
    image = bytearray(Path(dump_path).read_bytes())
    size_of_image = int(pe.OPTIONAL_HEADER.SizeOfImage)
    if len(image) < size_of_image:
        image.extend(b"\x00" * (size_of_image - len(image)))
    elif len(image) > size_of_image:
        image = image[:size_of_image]

    e_lfanew = int(pe.DOS_HEADER.e_lfanew)
    coff_off = e_lfanew + 4
    opt_off = coff_off + 20
    sections_off = opt_off + pe.FILE_HEADER.SizeOfOptionalHeader
    num_sections = pe.FILE_HEADER.NumberOfSections
    magic = struct.unpack_from("<H", image, opt_off)[0]
    pe32plus = magic == 0x20B

    # Optional header fields offsets.
    file_alignment_off = opt_off + 36
    size_of_headers_off = opt_off + 60
    checksum_off = opt_off + 64
    size_of_image_off = opt_off + 56
    ep_off = opt_off + 16

    def patch_headers(buf: bytearray) -> None:
        struct.pack_into("<I", buf, file_alignment_off, 0x1000)
        struct.pack_into("<I", buf, size_of_headers_off, 0x1000)
        struct.pack_into("<I", buf, checksum_off, 0)
        struct.pack_into("<I", buf, size_of_image_off, size_of_image)
        # Ensure header bytes between 0x400 and 0x1000 are zero (they are in the dump normally).
        for i in range(num_sections):
            off = sections_off + i * 40
            virtual_size, virtual_address, raw_size, raw_ptr = struct.unpack_from("<IIII", buf, off + 8)
            raw_len = align_up(max(virtual_size, 0x1000), 0x1000)
            raw_len = min(raw_len, size_of_image - virtual_address)
            struct.pack_into("<II", buf, off + 16, raw_len, virtual_address)

    sections_info = []
    for s in pe.sections:
        sections_info.append({
            "name": s.Name.rstrip(b"\x00").decode("ascii", "replace"),
            "rva": int(s.VirtualAddress), "vsize": int(s.Misc_VirtualSize),
            "characteristics": int(s.Characteristics),
            "file_raw_size": int(s.SizeOfRawData),
            "entropy_original_file": round(s.get_entropy(), 3),
        })
    pe.close()

    full = bytearray(image[:size_of_image])
    patch_headers(full)
    full_path = out_dir / f"{prefix}_full.exe"
    full_path.write_bytes(full)

    code = bytearray(full)
    for i, info in enumerate(sections_info):
        off = sections_off + i * 40
        if info["name"] != "CODE" and (info["characteristics"] & IMAGE_SCN_MEM_EXECUTE):
            # Keep readable/writable attributes but remove execute/code flags so Ghidra treats it as data.
            new_chars = (info["characteristics"] & ~(IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE)) | IMAGE_SCN_CNT_INITIALIZED_DATA
            struct.pack_into("<I", code, off + 36, new_chars)
            info["code_variant_characteristics"] = new_chars
    code_path = out_dir / f"{prefix}_code.exe"
    code_path.write_bytes(code)

    report = {
        "original": original, "dump": dump_path, "size_of_image": size_of_image,
        "original_ep_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint if False else None,
        "full_exe": str(full_path), "full_sha256": hashlib.sha256(full).hexdigest(), "full_size": len(full),
        "code_exe": str(code_path), "code_sha256": hashlib.sha256(code).hexdigest(), "code_size": len(code),
        "sections": sections_info,
    }
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--original", required=True)
    ap.add_argument("--dump", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--prefix", required=True)
    args = ap.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    report = rebuild(args.original, args.dump, out_dir, args.prefix)
    (out_dir / f"{args.prefix}_rebuild.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "sections"}, indent=2))
    for s in report["sections"]:
        print(f"  {s['name']:<8} rva=0x{s['rva']:x} vsize=0x{s['vsize']:x} chars=0x{s['characteristics']:x} -> {s.get('code_variant_characteristics')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
