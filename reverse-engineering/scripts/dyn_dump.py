#!/usr/bin/env python3
"""Launch a protected process normally, attach read-only after startup, and dump its memory image.

This is a late-attach dumper (no debugger flags), so anti-debug checks during unpacking are not
triggered by a debugger. It does not modify the target process.

Usage:
  python dyn_dump.py --exe C:\\path\\app.exe --cwd C:\\path --out reverse-engineering\\extracts\\dyn\\Samsung --wait 20
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import math
import re
import struct
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Optional

import pefile

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
MEM_IMAGE = 0x1000000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01

READABLE = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}

EnumWindowsProc = ctypes.WINFUNCTYPE(ctypes.c_bool, wt.HWND, wt.LPARAM)


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
        ("Alignment2", wt.DWORD),
    ]


class MODULEINFO(ctypes.Structure):
    _fields_ = [("lpBaseOfDll", ctypes.c_void_p), ("SizeOfImage", wt.DWORD), ("lpEntryPoint", ctypes.c_void_p)]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.LONG), ("th32ThreadID", wt.DWORD),
        ("th32OwnerProcessID", wt.DWORD), ("tpBasePri", wt.LONG), ("tpDeltaPri", wt.LONG), ("dwFlags", wt.DWORD),
    ]


kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
kernel32.Thread32First.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
kernel32.Thread32First.restype = wt.BOOL
kernel32.Thread32Next.argtypes = [wt.HANDLE, ctypes.POINTER(THREADENTRY32)]
kernel32.Thread32Next.restype = wt.BOOL
kernel32.OpenThread.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenThread.restype = wt.HANDLE
kernel32.SuspendThread.argtypes = [wt.HANDLE]
kernel32.SuspendThread.restype = wt.DWORD
kernel32.ResumeThread.argtypes = [wt.HANDLE]
kernel32.ResumeThread.restype = wt.DWORD


def suspend_process_threads(pid: int) -> list[int]:
    """Suspend all threads of the target process; returns thread handles (keep open)."""
    TH32CS_SNAPTHREAD = 0x00000004
    THREAD_SUSPEND_RESUME = 0x0002
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    handles: list[int] = []
    if not snap or snap == ctypes.c_void_p(-1).value:
        return handles
    try:
        te = THREADENTRY32()
        te.dwSize = ctypes.sizeof(THREADENTRY32)
        ok = kernel32.Thread32First(snap, ctypes.byref(te))
        while ok:
            if te.th32OwnerProcessID == pid:
                th = kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, te.th32ThreadID)
                if th:
                    kernel32.SuspendThread(th)
                    handles.append(int(th))
            ok = kernel32.Thread32Next(snap, ctypes.byref(te))
    finally:
        kernel32.CloseHandle(snap)
    return handles


def resume_threads(handles: list[int]) -> None:
    for th in handles:
        try:
            kernel32.ResumeThread(th)
            kernel32.CloseHandle(th)
        except Exception:
            pass


kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.OpenProcess.restype = wt.HANDLE
kernel32.CloseHandle.argtypes = [wt.HANDLE]
kernel32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.ReadProcessMemory.restype = wt.BOOL
kernel32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
kernel32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wt.BOOL
psapi.GetModuleBaseNameW.argtypes = [wt.HANDLE, wt.HMODULE, wt.LPWSTR, wt.DWORD]
psapi.GetModuleBaseNameW.restype = wt.DWORD
psapi.GetModuleInformation.argtypes = [wt.HANDLE, wt.HMODULE, ctypes.POINTER(MODULEINFO), wt.DWORD]
psapi.GetModuleInformation.restype = wt.BOOL
psapi.EnumProcessModulesEx.argtypes = [wt.HANDLE, ctypes.POINTER(wt.HMODULE), wt.DWORD, ctypes.POINTER(wt.DWORD), wt.DWORD]
psapi.EnumProcessModulesEx.restype = wt.BOOL


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def enum_windows(pid: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []

    def cb(hwnd, _lp):
        p = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(p))
        if p.value == pid:
            n = user32.GetWindowTextLengthW(hwnd)
            buf = ctypes.create_unicode_buffer(n + 1)
            user32.GetWindowTextW(hwnd, buf, n + 1)
            cls = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, cls, 256)
            rect = wt.RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(rect))
            out.append({
                "hwnd": int(hwnd), "visible": bool(user32.IsWindowVisible(hwnd)),
                "class": cls.value, "title": buf.value,
                "rect": [rect.left, rect.top, rect.right, rect.bottom],
            })
        return True

    user32.EnumWindows(EnumWindowsProc(cb), 0)
    return out


def close_window(hwnd: int) -> None:
    user32.PostMessageW(wt.HWND(hwnd), 0x0010, 0, 0)  # WM_CLOSE


def query_regions(h: int) -> list[dict[str, Any]]:
    regions: list[dict[str, Any]] = []
    addr = 0
    limit = 0x7FFFFFFFFFFF
    while addr < limit:
        mbi = MBI()
        res = kernel32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if not res:
            break
        base = int(mbi.BaseAddress or 0)
        size = int(mbi.RegionSize)
        if size <= 0:
            break
        regions.append({
            "base": base, "size": size, "end": base + size,
            "alloc_base": int(mbi.AllocationBase or 0),
            "alloc_protect": int(mbi.AllocationProtect), "protect": int(mbi.Protect),
            "state": int(mbi.State), "type": int(mbi.Type),
        })
        addr = base + size
        if len(regions) > 200000:
            break
    return regions


def read_mem(h: int, addr: int, size: int) -> Optional[bytes]:
    if size <= 0:
        return b""
    buf = (ctypes.c_char * size)()
    got = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(h, ctypes.c_void_p(addr), ctypes.cast(buf, ctypes.c_void_p), size, ctypes.byref(got))
    if not ok:
        return None
    return buf.raw[: got.value]


def list_modules(h: int, pid: int) -> list[dict[str, Any]]:
    arr = (wt.HMODULE * 2048)()
    needed = wt.DWORD()
    mods: list[dict[str, Any]] = []
    if not psapi.EnumProcessModulesEx(h, arr, ctypes.sizeof(arr), ctypes.byref(needed), 0x03):
        return mods
    count = min(needed.value // ctypes.sizeof(wt.HMODULE), 2048)
    for i in range(count):
        name = ctypes.create_unicode_buffer(1024)
        psapi.GetModuleBaseNameW(h, arr[i], name, 1024)
        mi = MODULEINFO()
        if not psapi.GetModuleInformation(h, arr[i], ctypes.byref(mi), ctypes.sizeof(mi)):
            continue
        mods.append({
            "name": name.value, "base": int(mi.lpBaseOfDll or 0), "size": int(mi.SizeOfImage),
            "entry": int(mi.lpEntryPoint or 0), "entry_rva": int(mi.lpEntryPoint or 0) - int(mi.lpBaseOfDll or 0),
        })
    return mods


def dump_analysis(exe: str, image: bytes, base: int, out: Path, extra_strings: list[str]) -> dict[str, Any]:
    pe = pefile.PE(exe)
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        rva = s.VirtualAddress
        vsize = max(s.Misc_VirtualSize, s.SizeOfRawData)
        chunk = image[rva: rva + vsize]
        nonzero = sum(1 for b in chunk if b) if len(chunk) < 4_000_000 else len(chunk) - chunk.count(0)
        sections.append({
            "name": name, "rva": rva, "vsize": vsize, "raw_size_file": s.SizeOfRawData,
            "dump_len": len(chunk), "nonzero": nonzero,
            "nonzero_ratio": round(nonzero / max(len(chunk), 1), 4),
            "entropy": round(entropy(chunk[: min(len(chunk), 2_000_000)]), 3),
            "first16": chunk[:16].hex(),
        })
    headings = []
    for pattern in extra_strings:
        pat = pattern.encode("utf-16le")
        for m in re.finditer(re.escape(pat), image):
            headings.append({"pattern": pattern, "encoding": "utf-16le", "offset": m.start()})
            if len(headings) > 60:
                break
        pat8 = pattern.encode("ascii")
        for m in re.finditer(re.escape(pat8), image):
            headings.append({"pattern": pattern, "encoding": "ascii", "offset": m.start()})
            if len(headings) > 120:
                break
    pe.close()
    return {"sections": sections, "pattern_hits": headings}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--wait", type=float, default=20.0, help="seconds to wait after launch before dumping")
    ap.add_argument("--require-window", action="store_true", help="wait until a visible titled window exists (still capped by --max-wait)")
    ap.add_argument("--max-wait", type=float, default=45.0)
    ap.add_argument("--trigger-title", default="", help="dump immediately when a visible window title contains this text")
    ap.add_argument("--dump-on-visible", action="store_true", help="dump immediately on the first visible titled window")
    ap.add_argument("--freeze", action="store_true", help="suspend all target threads while dumping")
    ap.add_argument("--patterns", default="FRP,Operation,Enable ADB,QcFire,Ultimate,Searching for,ADB,Samsung,Reset FRP,Edge,Chrome,Settings")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    exe_path = str(Path(args.exe).resolve())
    started = time.time()
    proc = subprocess.Popen([args.exe], cwd=args.cwd)
    pid = proc.pid
    print(f"launched pid={pid}: {exe_path}", flush=True)
    windows: list[dict[str, Any]] = []
    frozen_threads: list[int] = []
    try:
        deadline = started + max(args.wait, args.max_wait if args.require_window else args.wait)
        visible_seen_at = None
        trigger_hit = False
        poll = 0.1 if (args.trigger_title or args.dump_on_visible) else 0.4
        while time.time() < deadline:
            rc = proc.poll()
            if rc is not None:
                print(f"process exited early rc={rc}", flush=True)
                return 2
            windows = enum_windows(pid)
            vis = [w for w in windows if w["visible"] and w["title"] and w["class"] not in ("IME", "MSCTFIME UI")]
            now = time.time()
            if vis:
                if visible_seen_at is None:
                    visible_seen_at = now
                    print(f"visible window at t={now - started:.1f}s: {[(w['class'], w['title']) for w in vis][:4]}", flush=True)
                if args.trigger_title and any(args.trigger_title.lower() in w["title"].lower() for w in vis):
                    trigger_hit = True
                    break
                if args.dump_on_visible:
                    trigger_hit = True
                    break
                if args.require_window and now - visible_seen_at >= 2.0 and now - started >= args.wait:
                    break
            if not args.require_window and not args.trigger_title and not args.dump_on_visible and now - started >= args.wait:
                break
            time.sleep(poll)
        settle = float(__import__("os").environ.get("TURBOFLASH_DUMP_SETTLE", "0.4" if trigger_hit else "3"))
        if settle > 0 and visible_seen_at is not None:
            time.sleep(settle)
        if args.freeze:
            frozen_threads = suspend_process_threads(pid)
            print(f"suspended {len(frozen_threads)} threads", flush=True)
        windows = enum_windows(pid)
        print(f"dumping at t={time.time() - started:.1f}s; windows={[(w['class'], w['title'], w['visible']) for w in windows][:8]}", flush=True)

        h = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h:
            print("OpenProcess failed", ctypes.get_last_error(), flush=True)
            return 3
        try:
            mods = list_modules(h, pid)
            main_mod = next((m for m in mods if m["base"] and m["name"].lower() == Path(exe_path).name.lower()), None)
            if main_mod is None and mods:
                main_mod = mods[0]
            if main_mod is None:
                print("main module not found", flush=True)
                return 4
            base, size = int(main_mod["base"]), int(main_mod["size"])
            print(f"main module base=0x{base:x} size=0x{size:x} entry_rva=0x{main_mod['entry_rva']:x}", flush=True)
            regions = query_regions(h)
            image = bytearray(size)
            reader = None
            for r in regions:
                if r["end"] <= base or r["base"] >= base + size:
                    continue
                if r["state"] != MEM_COMMIT or (r["protect"] & PAGE_NOACCESS) or (r["protect"] & PAGE_GUARD):
                    continue
                if (r["protect"] & 0xFF) not in READABLE:
                    continue
                lo = max(r["base"], base)
                hi = min(r["end"], base + size)
                if reader is None:
                    reader = h
                data = read_mem(reader, lo, hi - lo)
                if data is not None:
                    image[lo - base: lo - base + len(data)] = data
            image_path = out / "image_dump.bin"
            image_path.write_bytes(image)
            image_sha = hashlib.sha256(image).hexdigest()
            print(f"wrote {image_path} ({len(image)} bytes, sha256={image_sha})", flush=True)

            # Save all committed regions as metadata; dump extra private executable regions too.
            extra_dir = out / "extra_regions"
            extra_dir.mkdir(exist_ok=True)
            committed = []
            extra_saved = []
            for r in regions:
                if r["state"] == MEM_COMMIT and not (r["protect"] & PAGE_NOACCESS) and not (r["protect"] & PAGE_GUARD) and (r["protect"] & 0xFF) in READABLE:
                    committed.append(r)
                    in_image = not (r["end"] <= base or r["base"] >= base + size)
                    executable = bool(r["protect"] & 0x10 or r["protect"] & 0x20 or r["protect"] & 0x40 or r["protect"] & 0x80)
                    if (not in_image) and executable and r["size"] <= 64 * 1024 * 1024 and len(extra_saved) < 40:
                        data = read_mem(h, r["base"], r["size"])
                        if data and any(data):
                            fname = f"{r['base']:016x}_{r['size']:x}.bin"
                            (extra_dir / fname).write_bytes(data)
                            extra_saved.append({"base": r["base"], "size": r["size"], "protect": r["protect"], "type": r["type"], "file": fname})

            patterns = [p for p in args.patterns.split(",") if p]
            analysis = dump_analysis(exe_path, bytes(image), base, out, patterns)
            meta = {
                "exe": exe_path, "cwd": args.cwd, "pid": pid, "dumped_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "launch_to_dump_seconds": round(time.time() - started, 2),
                "windows": windows, "modules": mods, "main_module": main_mod,
                "image_base": base, "image_size": size, "image_sha256": image_sha,
                "region_count": len(regions), "committed_region_count": len(committed),
                "extra_exec_regions": extra_saved, "analysis": analysis,
            }
            (out / "summary.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
            (out / "regions.json").write_text(json.dumps(regions, indent=1), encoding="utf-8")
            print("--- section stats ---")
            for s in analysis["sections"]:
                print(f"  {s['name']:<8} rva=0x{s['rva']:x} vsize=0x{s['vsize']:x} nonzero={s['nonzero_ratio']:.3f} H={s['entropy']:.2f} first={s['first16']}")
            print("--- pattern hits ---")
            for hit in analysis["pattern_hits"][:30]:
                print(f"  {hit['pattern']!r} {hit['encoding']} @+0x{hit['offset']:x}")
            print(f"extra executable regions saved: {len(extra_saved)}", flush=True)
            return 0
        finally:
            kernel32.CloseHandle(h)
    finally:
        if frozen_threads:
            resume_threads(frozen_threads)
        # Close windows politely, then terminate.
        if proc.poll() is None and not frozen_threads:
            for w in enum_windows(pid):
                if w["title"] and w["class"] not in ("IME", "MSCTFIME UI"):
                    try:
                        close_window(w["hwnd"])
                    except Exception:
                        pass
            try:
                proc.wait(timeout=1.5)
            except Exception:
                pass
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except Exception:
                proc.kill()
        print("process stopped", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
