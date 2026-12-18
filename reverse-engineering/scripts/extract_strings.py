#!/usr/bin/env python3
"""Extract ASCII/UTF-16 strings and (optionally) .NET metadata into a text file."""
from __future__ import annotations

import argparse
import re
import struct
from pathlib import Path

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract(path: Path, out: Path, min_ascii: int = 5, min_utf16: int = 4) -> None:
    data = path.read_bytes()
    out.parent.mkdir(parents=True, exist_ok=True)
    seen: set[tuple[str, str]] = set()
    lines: list[str] = []
    lines.append(f"# strings for {path} ({len(data)} bytes)\n")
    for m in ASCII_RE.finditer(data):
        s = m.group().decode("ascii", "replace")
        if len(s) < min_ascii:
            continue
        key = ("A", s)
        if key in seen:
            continue
        seen.add(key)
        lines.append(f"A\t0x{m.start():08x}\t{s}")
    for m in UTF16_RE.finditer(data):
        s = m.group().decode("utf-16le", "replace")
        if len(s) < min_utf16:
            continue
        key = ("U", s)
        if key in seen:
            continue
        seen.add(key)
        lines.append(f"U\t0x{m.start():08x}\t{s}")
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(lines) - 1} strings; {len(data)} bytes)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("input")
    ap.add_argument("output")
    args = ap.parse_args()
    extract(Path(args.input), Path(args.output))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
