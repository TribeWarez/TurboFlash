#!/usr/bin/env python3
"""Dump useful .NET metadata tables from an assembly using dnfile."""
from __future__ import annotations

import argparse
from pathlib import Path

import dnfile


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("assembly")
    ap.add_argument("output")
    args = ap.parse_args()

    pe = dnfile.dnPE(args.assembly)
    md = pe.net.mdtables
    lines: list[str] = []
    w = lines.append
    w(f"# .NET metadata dump for {args.assembly}")
    if md.Assembly:
        for r in md.Assembly.rows:
            w(f"Assembly: {r.Name} {r.MajorVersion}.{r.MinorVersion}.{r.BuildNumber}.{r.RevisionNumber}")

    w("\n## AssemblyRef")
    if md.AssemblyRef:
        for r in md.AssemblyRef.rows:
            w(f"  {r.Name} {r.MajorVersion}.{r.MinorVersion}.{r.BuildNumber}.{r.RevisionNumber}")

    w("\n## TypeRef")
    if md.TypeRef:
        for r in md.TypeRef.rows:
            w(f"  {r.TypeNamespace}.{r.TypeName}")

    w("\n## MemberRef (external/field/method references)")
    if md.MemberRef:
        for r in md.MemberRef.rows:
            cls = ""
            try:
                cls = str(r.Class.row.TypeNamespace) + "." + str(r.Class.row.TypeName)
            except Exception:
                try:
                    cls = str(r.Class.row.TypeName)
                except Exception:
                    cls = str(getattr(r.Class, "row", ""))
            w(f"  {cls}::{r.Name}")

    w("\n## TypeDef / methods")
    method_map = {}
    if md.MethodDef:
        for i, m in enumerate(md.MethodDef.rows):
            method_map[i + 1] = m
    if md.TypeDef:
        for t in md.TypeDef.rows:
            w(f"\nTYPE {t.TypeNamespace}.{t.TypeName} flags={getattr(t, 'Flags', '')}")
            for m in t.MethodList:
                row = m.row
                try:
                    rva = row.Rva
                except Exception:
                    rva = "?"
                w(f"  method {row.Name} rva=0x{rva:X}" if isinstance(rva, int) else f"  method {row.Name} rva={rva}")

    w("\n## Manifest resources")
    if md.ManifestResource:
        for r in md.ManifestResource.rows:
            w(f"  {r.Name} offset={r.Offset} flags={r.Flags} impl={r.Implementation}")

    w("\n## User strings")
    try:
        for s in pe.net.user_strings:
            w(f"  {s!r}")
    except Exception as e:
        w(f"  # user_strings failed: {e}")

    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {args.output} ({len(lines)} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
