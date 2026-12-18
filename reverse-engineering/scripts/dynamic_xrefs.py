#!/usr/bin/env python3
"""Find direct absolute pointer xrefs to ASCII strings inside the unpacked CODE range.

Works on the memory-image-based *_full.exe produced by rebuild_pe.py (raw ptr == RVA).
Usage: python dynamic_xrefs.py <full.exe> <strings_dump.txt> <code_end_rva> <keywords> <out.txt>
"""
from __future__ import annotations

import re
import struct
import sys
from pathlib import Path

EXE_BASE = 0x400000


def main() -> int:
    exe, strings_file, code_end, keywords, out = sys.argv[1:6]
    c1 = int(code_end, 0)
    c0 = 0x1000
    kw = [k.lower() for k in keywords.split(",") if k]
    b = Path(exe).read_bytes()
    code = b[c0:c1]
    rows = []
    for line in Path(strings_file).read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("A\t"):
            continue
        _, offs, s = line.split("\t", 2)
        rva = int(offs, 16)
        if not (c0 <= rva < c1) or len(s) < 5 or len(s) > 180:
            continue
        if not any(k in s.lower() for k in kw):
            continue
        if sum(ch.isprintable() for ch in s) / len(s) < 0.95:
            continue
        va = EXE_BASE + rva
        hits = [EXE_BASE + c0 + m.start() for m in re.finditer(re.escape(struct.pack("<I", va)), code)]
        rows.append((rva, va, s, hits))
    with open(out, "w", encoding="utf-8") as fh:
        for rva, va, s, hits in rows:
            fh.write(f"RVA=0x{rva:08x} VA=0x{va:08x} refs={[hex(h) for h in hits[:12]]} | {s}\n")
    print(f"wrote {out} ({len(rows)} strings, {sum(1 for r in rows if r[3])} with direct refs)")
    for rva, va, s, hits in rows:
        if hits:
            print(f"VA=0x{va:08x} refs={[hex(h) for h in hits[:5]]} | {s[:120]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
