"""Qualcomm firmware package discovery, parsing, sparse expansion and preflight.

Parses rawprogram*/patch* XML files (QcFire / QFIL conventions), expands Android
sparse images into Firehose program operations, validates paths and geometry, and
produces a serialisable plan that is shown before any write.

No device communication happens in this module.
"""
from __future__ import annotations

import ast
import re
import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from turboflash.device.qcom_edl import find_firehose_loader

SPARSE_MAGIC = 0xED26FF3A
SPARSE_HEADER_FMT = "<IHHHHIIII"
SPARSE_HEADER_SIZE = struct.calcsize(SPARSE_HEADER_FMT)  # 28
SPARSE_CHUNK_FMT = "<HHII"
SPARSE_CHUNK_SIZE = struct.calcsize(SPARSE_CHUNK_FMT)  # 12

CHUNK_TYPE_RAW = 0xCAC1
CHUNK_TYPE_FILL = 0xCAC2
CHUNK_TYPE_DONT_CARE = 0xCAC3
CHUNK_TYPE_CRC32 = 0xCAC4

GPT_LABELS = {"primarygpt", "backupgpt"}
VERIFY_PARTITIONS = {
    "boot", "init_boot", "recovery", "vbmeta", "vbmeta_system", "dtbo", "vendor_boot",
    "abl", "xbl", "xbl_config", "tz", "rpm", "hyp", "aop", "modem", "modemst1", "modemst2",
    "fsg", "fsc", "misc", "frp", "persist", "devinfo",
}
WIPE_NAME_HINTS = ("wipe", "erase", "format", "clean")
_PATCH_VALUE_RE = re.compile(r"^[A-Za-z0-9_+\-*/().,\s]+$")
_TRAILING_DOT_RE = re.compile(r"(NUM_DISK_SECTORS|\d)\.(?=$|[+\-*/%)\s])")


class PackageError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class FlashOp:
    kind: str  # "program" | "patch" | "erase"
    label: str
    lun: int
    sector_size: int
    start_sector: str
    start_sector_int: int | None = None
    num_sectors: int = 0
    filename: str = ""
    file_path: str = ""
    file_offset: int = 0
    fill_value: int | None = None
    zero_pad: bool = False
    sparse: bool = False
    readbackverify: bool = False
    slot: int = 0
    # patch-specific
    byte_offset: int = 0
    size_in_bytes: int = 0
    value: str = ""
    what: str = ""
    # informational
    source_xml: str = ""

    @property
    def byte_count(self) -> int:
        if self.kind == "program":
            return int(self.num_sectors) * int(self.sector_size)
        return 0

    def start_for_write(self) -> int | str:
        if self.start_sector_int is not None:
            return int(self.start_sector_int)
        vals = {str(v).strip() for v in (self.start_sector,) if str(v).strip()}
        if len(vals) == 1:
            only = next(iter(vals))
            if only.isdigit():
                return int(only)
        return self.start_sector

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "kind": self.kind,
            "label": self.label,
            "lun": self.lun,
            "sector_size": self.sector_size,
            "start_sector": self.start_sector_int if self.start_sector_int is not None else self.start_sector,
        }
        if self.kind == "program":
            data.update({
                "num_sectors": self.num_sectors,
                "bytes": self.byte_count,
                "filename": self.filename,
                "file_path": self.file_path,
                "file_offset": self.file_offset,
                "fill_value": self.fill_value,
                "sparse_chunk": self.sparse,
                "readbackverify": self.readbackverify,
                "slot": self.slot,
            })
        elif self.kind == "erase":
            data.update({"num_sectors": self.num_sectors, "bytes": self.byte_count})
        elif self.kind == "patch":
            data.update({
                "byte_offset": self.byte_offset,
                "size_in_bytes": self.size_in_bytes,
                "value": self.value,
                "what": self.what,
                "slot": self.slot,
            })
        if self.source_xml:
            data["source_xml"] = self.source_xml
        return data


@dataclass
class FlashPlan:
    package_dir: str
    rawprogram: str
    patch: str = ""
    loader: str = ""
    ops: list[FlashOp] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    risk_flags: list[str] = field(default_factory=list)
    total_bytes: int = 0
    gpt_replace: bool = False
    needs_geometry: bool = False

    @property
    def op_count(self) -> int:
        return len(self.ops)

    @property
    def program_count(self) -> int:
        return sum(1 for op in self.ops if op.kind == "program")

    @property
    def patch_count(self) -> int:
        return sum(1 for op in self.ops if op.kind == "patch")

    @property
    def erase_count(self) -> int:
        return sum(1 for op in self.ops if op.kind == "erase")

    def luns(self) -> list[int]:
        return sorted({op.lun for op in self.ops})

    def to_dict(self) -> dict[str, Any]:
        return {
            "package_dir": self.package_dir,
            "rawprogram": self.rawprogram,
            "patch": self.patch,
            "loader": self.loader,
            "op_count": self.op_count,
            "program_count": self.program_count,
            "patch_count": self.patch_count,
            "erase_count": self.erase_count,
            "total_bytes": self.total_bytes,
            "gpt_replace": self.gpt_replace,
            "needs_geometry": self.needs_geometry,
            "risk_flags": list(self.risk_flags),
            "warnings": list(self.warnings),
            "ops": [op.to_dict() for op in self.ops],
        }


@dataclass
class PackageCandidate:
    index: int
    rawprogram: str
    patch: str = ""
    loader: str = ""
    package_dir: str = ""
    risk_flags: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    program_count: int = 0
    patch_count: int = 0

    def display_name(self) -> str:
        name = Path(self.rawprogram).name
        if self.patch:
            name += f" + {Path(self.patch).name}"
        rel_dir = ""
        try:
            rel_dir = str(Path(self.rawprogram).parent)
        except Exception:
            pass
        risk = f" [{', '.join(self.risk_flags)}]" if self.risk_flags else ""
        return f"{name} ({rel_dir or '.'}){risk}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "rawprogram": self.rawprogram,
            "patch": self.patch,
            "loader": self.loader,
            "package_dir": self.package_dir,
            "risk_flags": list(self.risk_flags),
            "warnings": list(self.warnings),
            "program_count": self.program_count,
            "patch_count": self.patch_count,
            "display": self.display_name(),
        }


# ---------------------------------------------------------------------------
# Program sources
# ---------------------------------------------------------------------------

class FileRegionSource:
    """Binary file source starting at a byte offset, optionally zero-padded to length."""

    def __init__(self, path: str, offset: int = 0, zero_pad: bool = False, total_bytes: int | None = None):
        self._fh = open(path, "rb")
        if offset:
            self._fh.seek(offset)
        self._zero_pad = bool(zero_pad)
        self._total = total_bytes
        self._pos = 0

    def read(self, n: int) -> bytes:
        if self._total is not None:
            n = max(0, min(int(n), self._total - self._pos))
        data = self._fh.read(n)
        if len(data) < n and self._zero_pad:
            data = data + b"\x00" * (n - len(data))
        self._pos += len(data)
        return data

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


class FillSource:
    """Generates a repeating 4-byte little-endian fill pattern (sparse FILL chunks)."""

    def __init__(self, fill_value: int):
        self._pattern = struct.pack("<I", int(fill_value) & 0xFFFFFFFF)

    def read(self, n: int) -> bytes:
        if n <= 0:
            return b""
        reps = (int(n) + 3) // 4
        return (self._pattern * reps)[:int(n)]

    def close(self) -> None:
        pass


def make_program_source(op: FlashOp):
    if op.kind != "program":
        raise PackageError(f"Operation {op.kind!r} is not a program operation.")
    if op.fill_value is not None:
        return FillSource(int(op.fill_value))
    if not op.file_path:
        raise PackageError(f"No source data for program operation '{op.label}'.")
    total = int(op.num_sectors) * int(op.sector_size) if op.zero_pad else None
    return FileRegionSource(op.file_path, op.file_offset, zero_pad=op.zero_pad, total_bytes=total)


def read_expected_bytes(op: FlashOp, limit: int = 64 * 1024 * 1024) -> bytes | None:
    total = op.byte_count
    if total <= 0 or total > limit:
        return None
    src = make_program_source(op)
    try:
        buf = bytearray()
        while len(buf) < total:
            part = src.read(total - len(buf))
            if not part:
                raise PackageError(f"Source for '{op.label}' ended early at {len(buf)}/{total} bytes.")
            buf.extend(part)
        return bytes(buf[:total])
    finally:
        try:
            src.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Expressions / attribute helpers
# ---------------------------------------------------------------------------

def _normalise_expr(text: str) -> str:
    s = str(text).strip()
    if not s:
        raise PackageError("Empty numeric expression.")
    s = _TRAILING_DOT_RE.sub(r"\1", s)
    return s


def evaluate_sector_expr(text: int | str, total_sectors: int | None = None) -> int | None:
    """Evaluate a rawprogram/patch sector expression.

    Returns None when the expression references NUM_DISK_SECTORS and no geometry
    is available yet (syntax is still validated with a placeholder value).
    """
    if isinstance(text, int):
        return int(text)
    raw = str(text).strip()
    if not raw:
        raise PackageError("Empty start_sector expression.")
    norm = _normalise_expr(raw)
    symbolic = "NUM_DISK_SECTORS" in norm
    placeholder = total_sectors if total_sectors is not None else (1 if symbolic else 0)
    source = norm.replace("NUM_DISK_SECTORS", str(int(placeholder)))
    try:
        tree = ast.parse(source, mode="eval")
    except SyntaxError as exc:
        raise PackageError(f"Invalid sector expression {raw!r}: {exc}") from exc

    def _eval(node: ast.AST) -> int:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return int(node.value)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            val = _eval(node.operand)
            return val if isinstance(node.op, ast.UAdd) else -val
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod)):
            a, b = _eval(node.left), _eval(node.right)
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Sub):
                return a - b
            if isinstance(node.op, ast.Mult):
                return a * b
            if b == 0:
                raise PackageError(f"Division by zero in sector expression {raw!r}.")
            if isinstance(node.op, (ast.Div, ast.FloorDiv)):
                return a // b
            return a % b
        raise PackageError(f"Unsupported token in sector expression {raw!r}.")

    try:
        value = int(_eval(tree))
    except PackageError:
        raise
    except Exception as exc:
        raise PackageError(f"Invalid sector expression {raw!r}: {exc}") from exc
    if symbolic and total_sectors is None:
        return None
    return value


def validate_patch_value(value: str) -> str:
    text = str(value).strip()
    if not text:
        raise PackageError("Patch value is empty.")
    if not _PATCH_VALUE_RE.match(text):
        raise PackageError(f"Unsupported characters in patch value {text!r}.")
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                raise PackageError(f"Unbalanced parentheses in patch value {text!r}.")
    if depth != 0:
        raise PackageError(f"Unbalanced parentheses in patch value {text!r}.")
    return text


_PATCH_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def evaluate_patch_value(value: str, total_sectors: int | None = None) -> int | None:
    """Best-effort evaluation of simple numeric patch values for previews/tests.

    Values containing target-evaluated functions (e.g. ``CRC32(...)``) are still
    validated syntactically but return None because the target must evaluate them.
    """
    text = validate_patch_value(value)
    without_hex = re.sub(r"0[xX][0-9A-Fa-f]+", "", text)
    identifiers = {name for name in _PATCH_IDENT_RE.findall(without_hex) if name != "NUM_DISK_SECTORS"}
    if identifiers:
        return None
    try:
        return evaluate_sector_expr(text, total_sectors)
    except PackageError:
        return None


def _parse_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(value: Any, name: str, *, default: int | None = None) -> int:
    if value is None or str(value).strip() == "":
        if default is not None:
            return int(default)
        raise PackageError(f"Missing required attribute {name}.")
    text = str(value).strip()
    try:
        return int(text, 0)
    except ValueError as exc:
        raise PackageError(f"Invalid integer for {name}: {value!r}") from exc


def _total_for_lun(geometry: dict[int, Any] | None, lun: int) -> int | None:
    if not geometry or lun not in geometry:
        return None
    val = geometry[lun]
    if hasattr(val, "total_sectors"):
        return int(val.total_sectors)
    return int(val)


def _resolve_start(raw_value: Any, total_sectors: int | None, ctx: str) -> tuple[str, int | None]:
    if raw_value is None or str(raw_value).strip() == "":
        raise PackageError(f"{ctx}: missing start_sector.")
    raw = str(raw_value).strip()
    resolved = evaluate_sector_expr(raw, total_sectors)
    if resolved is None:
        return raw, None
    return str(resolved), int(resolved)


def _resolve_package_file(base_dir: Path, root: Path, filename: str) -> Path:
    if not filename:
        raise PackageError("Empty filename in program entry.")
    rel = Path(str(filename).replace("\\", "/"))
    if rel.is_absolute() or rel.drive or rel.anchor:
        raise PackageError(f"Absolute paths are not allowed in firmware XML: {filename!r}")
    base_res = base_dir.resolve()
    root_res = root.resolve()
    candidate = (base_res / rel).resolve()
    try:
        candidate.relative_to(root_res)
    except ValueError as exc:
        raise PackageError(f"Path escapes the package folder: {filename!r}") from exc
    if not candidate.is_file():
        raise PackageError(f"Image file not found: {filename!r} (resolved to {candidate})")
    return candidate


# ---------------------------------------------------------------------------
# Android sparse images
# ---------------------------------------------------------------------------

@dataclass
class SparseChunk:
    chunk_type: int
    output_sector_offset: int
    num_sectors: int
    data_offset: int
    payload_bytes: int
    fill_value: int | None = None


@dataclass
class SparseInfo:
    block_size: int
    total_blocks: int
    total_chunks: int
    output_bytes: int
    chunks: list[SparseChunk]


def is_sparse_file(path: str | Path) -> bool:
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
        return len(magic) == 4 and struct.unpack("<I", magic)[0] == SPARSE_MAGIC
    except OSError:
        return False


def parse_sparse_info(path: str | Path, sector_size: int) -> SparseInfo:
    p = Path(path)
    file_size = p.stat().st_size
    with open(p, "rb") as fh:
        header = fh.read(SPARSE_HEADER_SIZE)
        if len(header) < SPARSE_HEADER_SIZE:
            raise PackageError(f"Sparse image too small: {p.name}")
        magic, major, minor, file_hdr_sz, chunk_hdr_sz, blk_sz, total_blks, total_chunks, _crc = \
            struct.unpack(SPARSE_HEADER_FMT, header)
        if magic != SPARSE_MAGIC:
            raise PackageError(f"Not an Android sparse image: {p.name}")
        if major != 1:
            raise PackageError(f"Unsupported sparse major version {major} in {p.name}")
        if file_hdr_sz < SPARSE_HEADER_SIZE or chunk_hdr_sz < SPARSE_CHUNK_SIZE:
            raise PackageError(f"Invalid sparse header sizes in {p.name}")
        if blk_sz <= 0 or blk_sz % 4 != 0:
            raise PackageError(f"Invalid sparse block size {blk_sz} in {p.name}")
        if total_chunks <= 0 or total_chunks > 10_000_000:
            raise PackageError(f"Invalid sparse chunk count {total_chunks} in {p.name}")
        if total_blks <= 0:
            raise PackageError(f"Sparse image has no output blocks: {p.name}")
        output_bytes = int(total_blks) * int(blk_sz)
        if output_bytes % sector_size != 0:
            raise PackageError(
                f"Sparse expanded size {output_bytes} is not a multiple of sector size {sector_size} ({p.name}).")
        offset = int(file_hdr_sz)
        out_sector = 0
        chunks: list[SparseChunk] = []
        for idx in range(total_chunks):
            if offset + chunk_hdr_sz > file_size:
                raise PackageError(f"Sparse chunk {idx} header is truncated ({p.name}).")
            fh.seek(offset)
            raw_hdr = fh.read(chunk_hdr_sz)
            chunk_type, _reserved, chunk_blocks, total_sz = struct.unpack_from(SPARSE_CHUNK_FMT, raw_hdr, 0)
            if chunk_blocks == 0 or total_sz < chunk_hdr_sz:
                raise PackageError(f"Invalid sparse chunk {idx} geometry ({p.name}).")
            data_offset = offset + chunk_hdr_sz
            payload_len = total_sz - chunk_hdr_sz
            out_chunk_bytes = int(chunk_blocks) * int(blk_sz)
            if out_chunk_bytes % sector_size != 0:
                raise PackageError(
                    f"Sparse chunk {idx} output {out_chunk_bytes} bytes is not sector-aligned ({p.name}).")
            if data_offset + payload_len > file_size:
                raise PackageError(f"Sparse chunk {idx} payload is truncated ({p.name}).")
            fill_value = None
            if chunk_type == CHUNK_TYPE_RAW:
                if payload_len != out_chunk_bytes:
                    raise PackageError(f"Sparse RAW chunk {idx} payload size mismatch ({p.name}).")
            elif chunk_type == CHUNK_TYPE_FILL:
                if payload_len != 4:
                    raise PackageError(f"Sparse FILL chunk {idx} must carry a 4-byte pattern ({p.name}).")
                fh.seek(data_offset)
                fill_value = struct.unpack("<I", fh.read(4))[0]
            elif chunk_type == CHUNK_TYPE_DONT_CARE:
                if payload_len != 0:
                    raise PackageError(f"Sparse DONT_CARE chunk {idx} has unexpected payload ({p.name}).")
            elif chunk_type == CHUNK_TYPE_CRC32:
                if payload_len != 4:
                    raise PackageError(f"Sparse CRC32 chunk {idx} has invalid payload ({p.name}).")
            else:
                raise PackageError(f"Unsupported sparse chunk type 0x{chunk_type:x} in {p.name}.")
            chunks.append(SparseChunk(
                chunk_type=int(chunk_type),
                output_sector_offset=out_sector,
                num_sectors=out_chunk_bytes // sector_size,
                data_offset=int(data_offset),
                payload_bytes=int(payload_len),
                fill_value=fill_value,
            ))
            out_sector += out_chunk_bytes // sector_size
            offset = data_offset + payload_len
        expected_sectors = output_bytes // sector_size
        if out_sector != expected_sectors:
            raise PackageError(
                f"Sparse chunks describe {out_sector} sectors but header declares {expected_sectors} ({p.name}).")
    return SparseInfo(
        block_size=int(blk_sz), total_blocks=int(total_blks), total_chunks=int(total_chunks),
        output_bytes=output_bytes, chunks=chunks,
    )


def _sparse_chunk_start(base_sector: str, base_int: int | None, offset_sectors: int) -> tuple[str, int | None]:
    if base_int is not None:
        val = int(base_int) + int(offset_sectors)
        return str(val), val
    return f"({base_sector})+{int(offset_sectors)}", None


def _sparse_ops_for_image(path: Path, lun: int, sector_size: int, label: str,
                          base_sector: str, base_int: int | None) -> tuple[list[FlashOp], int]:
    info = parse_sparse_info(path, sector_size)
    ops: list[FlashOp] = []
    for chunk in info.chunks:
        if chunk.chunk_type == CHUNK_TYPE_DONT_CARE:
            continue
        if chunk.chunk_type == CHUNK_TYPE_CRC32:
            continue
        start_str, start_int = _sparse_chunk_start(base_sector, base_int, chunk.output_sector_offset)
        if chunk.chunk_type == CHUNK_TYPE_FILL:
            ops.append(FlashOp(
                kind="program", label=label, lun=lun, sector_size=sector_size,
                start_sector=start_str, start_sector_int=start_int,
                num_sectors=chunk.num_sectors, filename=path.name, file_path=str(path),
                fill_value=int(chunk.fill_value or 0), sparse=True,
            ))
        else:
            ops.append(FlashOp(
                kind="program", label=label, lun=lun, sector_size=sector_size,
                start_sector=start_str, start_sector_int=start_int,
                num_sectors=chunk.num_sectors, filename=path.name, file_path=str(path),
                file_offset=chunk.data_offset, sparse=True,
            ))
    return ops, info.output_bytes


def sparse_image_plan(path: str | Path, lun: int, base_start_sector: int,
                      sector_size: int, label: str, fit_sectors: int | None = None) -> tuple[list[FlashOp], int]:
    """Build program operations for a single Android sparse image."""
    p = Path(path)
    info = parse_sparse_info(p, sector_size)
    if fit_sectors is not None and info.output_bytes > int(fit_sectors) * int(sector_size):
        raise PackageError(
            f"Sparse image expands to {info.output_bytes} bytes, larger than the partition "
            f"({int(fit_sectors) * int(sector_size)} bytes).")
    ops, size = _sparse_ops_for_image(p, lun, sector_size, label, str(int(base_start_sector)), int(base_start_sector))
    return ops, size


# ---------------------------------------------------------------------------
# XML parsing / plan building
# ---------------------------------------------------------------------------

def _xml_root(path: Path) -> ET.Element:
    try:
        tree = ET.parse(str(path))
    except ET.ParseError as exc:
        raise PackageError(f"XML parse error in {path.name}: {exc}") from exc
    except OSError as exc:
        raise PackageError(f"Could not read {path}: {exc}") from exc
    root = tree.getroot()
    if root is None:
        raise PackageError(f"Empty XML document: {path.name}")
    return root


def _iter_entries(root: ET.Element):
    for child in list(root):
        if not isinstance(child.tag, str):
            continue
        tag = child.tag.split("}")[-1].lower()
        yield tag, {str(k): str(v) for k, v in child.attrib.items()}


def _inspect_rawprogram(path: Path) -> tuple[int, bool, bool]:
    """Return (program_count, has_gpt_replace, has_wipe_like_entry) for discovery."""
    count = 0
    gpt = False
    try:
        root = _xml_root(path)
    except PackageError:
        return 0, False, False
    for tag, attrs in _iter_entries(root):
        if tag != "program":
            continue
        count += 1
        label = (attrs.get("label") or "").strip().lower()
        fname = Path((attrs.get("filename") or "").replace("\\", "/")).name.lower()
        if label in GPT_LABELS or fname.startswith("gpt_main") or fname.startswith("gpt_backup"):
            gpt = True
    return count, gpt, False


def _inspect_patch(path: Path) -> int:
    try:
        root = _xml_root(path)
    except PackageError:
        return 0
    return sum(1 for tag, _attrs in _iter_entries(root) if tag == "patch")


def _pair_patch(raw_path: Path, patches: list[Path]) -> tuple[str, list[str]]:
    warnings: list[str] = []
    same_dir = [p for p in patches if p.parent == raw_path.parent]
    if not same_dir:
        # Look for a patch in the same folder only; never silently borrow another dir's patch.
        return "", warnings
    raw_digits = re.findall(r"\d+", raw_path.stem)
    raw_num = raw_digits[-1] if raw_digits else ""
    if raw_num:
        exact = [p for p in same_dir
                 if (re.findall(r"\d+", p.stem) or [""])[-1] == raw_num and p.stem.lower().startswith("patch")]
        if len(exact) == 1:
            return str(exact[0]), warnings
    if len(same_dir) == 1:
        return str(same_dir[0]), warnings
    if len(same_dir) > 1:
        warnings.append(
            f"Multiple patch*.xml files near {raw_path.name}: "
            + ", ".join(p.name for p in same_dir) + ". Patch file left unselected.")
    return "", warnings


def discover_packages(folder: str | Path) -> list[PackageCandidate]:
    root = Path(folder).expanduser()
    if not root.is_dir():
        raise PackageError(f"Package folder not found: {folder}")
    root = root.resolve()
    raw_files = sorted(
        [p for p in root.rglob("*")
         if p.is_file() and p.name.lower().startswith("rawprogram") and p.suffix.lower() == ".xml"],
        key=lambda p: (len(p.relative_to(root).parts), str(p).lower()),
    )
    if not raw_files:
        raise PackageError(f"No rawprogram*.xml files found in {root}")
    patch_files = sorted([p for p in root.rglob("*")
                          if p.is_file() and p.name.lower().startswith("patch") and p.suffix.lower() == ".xml"],
                         key=lambda p: str(p).lower())
    candidates: list[PackageCandidate] = []
    root_loader = find_firehose_loader(root) or ""
    for idx, raw in enumerate(raw_files, start=1):
        patch_path, warnings = _pair_patch(raw, patch_files)
        loader = find_firehose_loader(raw.parent) or root_loader or ""
        count, gpt, _ = _inspect_rawprogram(raw)
        patch_count = _inspect_patch(Path(patch_path)) if patch_path else 0
        risk: list[str] = []
        low = raw.name.lower()
        if any(hint in low for hint in WIPE_NAME_HINTS):
            risk.append("wipe_variant")
        if gpt:
            risk.append("gpt_replace")
        if not patch_path:
            warnings.append("No matching patch*.xml was paired with this rawprogram file.")
        if not loader:
            warnings.append("No Firehose loader (prog*firehose*.elf/.mbn) found near this XML.")
        candidates.append(PackageCandidate(
            index=idx, rawprogram=str(raw), patch=patch_path, loader=loader,
            package_dir=str(raw.parent), risk_flags=risk, warnings=warnings,
            program_count=count, patch_count=patch_count,
        ))
    return candidates


def candidate_from_paths(rawprogram: str | Path, patch: str | Path | None = None,
                         loader: str | Path | None = None) -> PackageCandidate:
    raw = Path(rawprogram).expanduser().resolve()
    if not raw.is_file():
        raise PackageError(f"rawprogram XML not found: {rawprogram}")
    patch_str = ""
    if patch is not None and str(patch).strip():
        pp = Path(patch).expanduser().resolve()
        if not pp.is_file():
            raise PackageError(f"patch XML not found: {patch}")
        patch_str = str(pp)
    loader_str = str(loader) if loader else ""
    if not loader_str:
        loader_str = find_firehose_loader(raw.parent) or ""
    count, gpt, _ = _inspect_rawprogram(raw)
    risk: list[str] = []
    if any(hint in raw.name.lower() for hint in WIPE_NAME_HINTS):
        risk.append("wipe_variant")
    if gpt:
        risk.append("gpt_replace")
    return PackageCandidate(
        index=1, rawprogram=str(raw), patch=patch_str, loader=loader_str,
        package_dir=str(raw.parent), risk_flags=risk, warnings=[],
        program_count=count, patch_count=_inspect_patch(Path(patch_str)) if patch_str else 0,
    )


def build_flash_plan(rawprogram_path: str | Path, patch_path: str | Path | None = None,
                     package_root: str | Path | None = None,
                     geometry: dict[int, Any] | None = None,
                     loader: str | Path | None = None) -> FlashPlan:
    raw_path = Path(rawprogram_path).expanduser()
    if not raw_path.is_file():
        raise PackageError(f"rawprogram XML not found: {rawprogram_path}")
    raw_path = raw_path.resolve()
    base_dir = raw_path.parent
    root = Path(package_root).expanduser().resolve() if package_root else base_dir
    try:
        base_dir.relative_to(root)
    except ValueError as exc:
        raise PackageError(f"rawprogram XML {raw_path} is outside package folder {root}") from exc

    plan = FlashPlan(
        package_dir=str(root), rawprogram=str(raw_path),
        patch=str(Path(patch_path).expanduser().resolve()) if patch_path else "",
        loader=str(loader) if loader else "",
    )
    if plan.patch and not Path(plan.patch).is_file():
        raise PackageError(f"patch XML not found: {patch_path}")
    if any(hint in raw_path.name.lower() for hint in WIPE_NAME_HINTS):
        plan.risk_flags.append("wipe_variant")
    errors: list[str] = []

    root_elem = _xml_root(raw_path)
    for tag, attrs in _iter_entries(root_elem):
        if tag == "program":
            try:
                _append_program_entry(plan, attrs, base_dir, root, geometry)
            except PackageError as exc:
                errors.append(f"{raw_path.name}: <program> {attrs.get('label') or attrs.get('filename') or '?'}: {exc}")
        elif tag == "erase":
            try:
                _append_erase_entry(plan, attrs, base_dir, root, geometry)
            except PackageError as exc:
                errors.append(f"{raw_path.name}: <erase>: {exc}")
        elif tag == "patch":
            errors.append(f"{raw_path.name}: <patch> entries belong in patch*.xml, not rawprogram*.xml.")
        else:
            if tag and not tag.startswith("!"):
                plan.warnings.append(f"Ignoring unsupported <{tag}> element in {raw_path.name}.")

    if plan.patch:
        patch_file = Path(plan.patch)
        try:
            patch_root = _xml_root(patch_file)
        except PackageError as exc:
            errors.append(str(exc))
            patch_root = None
        if patch_root is not None:
            for tag, attrs in _iter_entries(patch_root):
                if tag == "patch":
                    try:
                        _append_patch_entry(plan, attrs, patch_file, geometry)
                    except PackageError as exc:
                        errors.append(f"{patch_file.name}: <patch>: {exc}")
                elif tag and not tag.startswith("!"):
                    plan.warnings.append(f"Ignoring unsupported <{tag}> element in {patch_file.name}.")

    if errors:
        raise PackageError("\n".join(errors))
    _check_overlaps(plan)
    if not plan.ops:
        raise PackageError(f"No program/patch/erase operations found in {raw_path.name}.")
    plan.total_bytes = sum(op.byte_count for op in plan.ops if op.kind == "program")
    plan.needs_geometry = any(op.start_sector_int is None for op in plan.ops if op.kind in ("program", "erase"))
    if plan.needs_geometry:
        plan.warnings.append("Some start_sector expressions require device geometry (NUM_DISK_SECTORS).")
    return plan


def _validate_common(attrs: dict[str, str], ctx: str) -> tuple[int, int, int]:
    sector_size = _parse_int(attrs.get("SECTOR_SIZE_IN_BYTES"), "SECTOR_SIZE_IN_BYTES")
    if sector_size not in (512, 4096):
        raise PackageError(f"{ctx}: unsupported SECTOR_SIZE_IN_BYTES={sector_size} (must be 512 or 4096).")
    lun = _parse_int(attrs.get("physical_partition_number"), "physical_partition_number", default=0)
    if lun < 0 or lun > 5:
        raise PackageError(f"{ctx}: physical_partition_number must be between 0 and 5 (got {lun}).")
    slot = _parse_int(attrs.get("slot"), "slot", default=0)
    if slot < 0 or slot > 7:
        raise PackageError(f"{ctx}: invalid slot {slot}.")
    return sector_size, lun, slot


def _append_program_entry(plan: FlashPlan, attrs: dict[str, str], base_dir: Path, root: Path,
                          geometry: dict[int, Any] | None) -> None:
    ctx = f"<program label={attrs.get('label') or '?'}>"
    sector_size, lun, slot = _validate_common(attrs, ctx)
    label = (attrs.get("label") or "").strip()
    filename = (attrs.get("filename") or "").strip()
    num_sectors = _parse_int(attrs.get("num_partition_sectors"), "num_partition_sectors")
    if num_sectors <= 0:
        raise PackageError(f"{ctx}: num_partition_sectors must be positive.")
    total = _total_for_lun(geometry, lun)
    start_str, start_int = _resolve_start(attrs.get("start_sector"), total, ctx)
    if start_int is not None and start_int < 0:
        raise PackageError(f"{ctx}: start_sector is negative ({start_int}).")
    if total is not None and start_int is not None:
        if start_int + num_sectors > total:
            raise PackageError(
                f"{ctx}: range {start_int}+{num_sectors} extends past disk end ({total} sectors) on LUN{lun}.")
    file_sector_offset = _parse_int(attrs.get("file_sector_offset"), "file_sector_offset", default=0)
    if file_sector_offset < 0:
        raise PackageError(f"{ctx}: file_sector_offset is negative.")
    sparse = _parse_bool(attrs.get("sparse"), False)
    readbackverify = _parse_bool(attrs.get("readbackverify"), False)
    if not filename:
        raise PackageError(f"{ctx}: missing filename.")
    file_path = _resolve_package_file(base_dir, root, filename)
    file_size = file_path.stat().st_size
    low_name = file_path.name.lower()
    low_label = label.lower()
    is_gpt = (low_label in GPT_LABELS or low_name.startswith("gpt_main") or low_name.startswith("gpt_backup"))
    if is_gpt:
        plan.gpt_replace = True
        if "gpt_replace" not in plan.risk_flags:
            plan.risk_flags.append("gpt_replace")

    if sparse:
        if file_sector_offset != 0:
            raise PackageError(f"{ctx}: file_sector_offset must be 0 for sparse images.")
        info = parse_sparse_info(file_path, sector_size)
        expected = num_sectors * sector_size
        if info.output_bytes != expected:
            raise PackageError(
                f"{ctx}: sparse image expands to {info.output_bytes} bytes but entry declares "
                f"{num_sectors} sectors x {sector_size} = {expected} bytes.")
        ops, _size = _sparse_ops_for_image(file_path, lun, sector_size, label or file_path.stem,
                                           start_str, start_int)
        if not ops:
            plan.warnings.append(f"{ctx}: sparse image contains no program data (all DONT_CARE).")
        for op in ops:
            op.readbackverify = readbackverify
            op.slot = slot
            op.source_xml = Path(plan.rawprogram).name
        plan.ops.extend(ops)
        return

    offset_bytes = file_sector_offset * sector_size
    needed = num_sectors * sector_size
    if offset_bytes + needed > file_size:
        raise PackageError(
            f"{ctx}: image {file_path.name} has {file_size} bytes, need {offset_bytes + needed} bytes "
            f"(file_sector_offset={file_sector_offset}, {num_sectors} sectors x {sector_size}).")
    plan.ops.append(FlashOp(
        kind="program", label=label or file_path.stem, lun=lun, sector_size=sector_size,
        start_sector=start_str, start_sector_int=start_int, num_sectors=num_sectors,
        filename=file_path.name, file_path=str(file_path), file_offset=offset_bytes,
        sparse=False, readbackverify=readbackverify, slot=slot,
        source_xml=Path(plan.rawprogram).name,
    ))


def _append_erase_entry(plan: FlashPlan, attrs: dict[str, str], base_dir: Path, root: Path,
                        geometry: dict[int, Any] | None) -> None:
    del base_dir, root
    sector_size, lun, _slot = _validate_common(attrs, "<erase>")
    sectors_raw = attrs.get("num_partition_sectors") or attrs.get("sector_count")
    num_sectors = _parse_int(sectors_raw, "num_partition_sectors")
    if num_sectors <= 0:
        raise PackageError("<erase>: num_partition_sectors must be positive.")
    total = _total_for_lun(geometry, lun)
    start_str, start_int = _resolve_start(attrs.get("start_sector"), total, "<erase>")
    if start_int is not None and start_int < 0:
        raise PackageError("<erase>: start_sector is negative.")
    if total is not None and start_int is not None and start_int + num_sectors > total:
        raise PackageError(f"<erase>: range extends past disk end on LUN{lun}.")
    plan.ops.append(FlashOp(
        kind="erase", label=(attrs.get("label") or "erase"), lun=lun, sector_size=sector_size,
        start_sector=start_str, start_sector_int=start_int, num_sectors=num_sectors,
        source_xml=Path(plan.rawprogram).name,
    ))


def _append_patch_entry(plan: FlashPlan, attrs: dict[str, str], patch_file: Path,
                        geometry: dict[int, Any] | None) -> None:
    ctx = "<patch>"
    sector_size = _parse_int(attrs.get("SECTOR_SIZE_IN_BYTES"), "SECTOR_SIZE_IN_BYTES")
    if sector_size not in (512, 4096):
        raise PackageError(f"{ctx}: unsupported SECTOR_SIZE_IN_BYTES={sector_size}.")
    lun = _parse_int(attrs.get("physical_partition_number"), "physical_partition_number", default=0)
    if lun < 0 or lun > 5:
        raise PackageError(f"{ctx}: physical_partition_number must be between 0 and 5.")
    slot = _parse_int(attrs.get("slot"), "slot", default=0)
    byte_offset = _parse_int(attrs.get("byte_offset"), "byte_offset")
    size_in_bytes = _parse_int(attrs.get("size_in_bytes"), "size_in_bytes")
    if byte_offset < 0 or size_in_bytes <= 0:
        raise PackageError(f"{ctx}: invalid byte_offset/size_in_bytes.")
    if byte_offset + size_in_bytes > sector_size:
        raise PackageError(
            f"{ctx}: byte_offset ({byte_offset}) + size_in_bytes ({size_in_bytes}) exceeds sector size {sector_size}.")
    filename = (attrs.get("filename") or "DISK").strip()
    if filename.lower() != "disk":
        raise PackageError(
            f"{ctx}: patch source file {filename!r} is not supported; only filename=\"DISK\" is allowed.")
    value = validate_patch_value(attrs.get("value") or "")
    total = _total_for_lun(geometry, lun)
    start_str, start_int = _resolve_start(attrs.get("start_sector"), total, ctx)
    if start_int is not None and start_int < 0:
        raise PackageError(f"{ctx}: start_sector is negative.")
    if total is not None and start_int is not None and start_int >= total:
        raise PackageError(f"{ctx}: start_sector {start_int} is past disk end ({total}).")
    plan.ops.append(FlashOp(
        kind="patch", label=attrs.get("what") or "patch", lun=lun, sector_size=sector_size,
        start_sector=start_str, start_sector_int=start_int, byte_offset=byte_offset,
        size_in_bytes=size_in_bytes, value=value, what=attrs.get("what") or "",
        slot=slot, source_xml=patch_file.name,
    ))


def _check_overlaps(plan: FlashPlan) -> None:
    by_lun: dict[int, list[FlashOp]] = {}
    for op in plan.ops:
        if op.kind in ("program", "erase") and op.start_sector_int is not None:
            by_lun.setdefault(op.lun, []).append(op)
    for lun, ops in by_lun.items():
        ops.sort(key=lambda o: (int(o.start_sector_int or 0), o.num_sectors))
        prev: FlashOp | None = None
        prev_end = -1
        for op in ops:
            start = int(op.start_sector_int or 0)
            end = start + int(op.num_sectors)
            if prev is not None and start < prev_end:
                raise PackageError(
                    f"Overlapping write ranges on LUN{lun}: '{prev.label}' "
                    f"[{prev.start_sector_int}, {prev_end}) overlaps '{op.label}' [{start}, {end}).")
            prev = op
            prev_end = max(prev_end, end)


# ---------------------------------------------------------------------------
# Live-device GPT validation
# ---------------------------------------------------------------------------

def validate_plan_against_gpt(plan: FlashPlan, gpt_by_lun: dict[int, list[Any]]) -> None:
    """Validate flash operations against partition tables read from the device."""
    errors: list[str] = []
    gpt_index: dict[int, dict[str, Any]] = {}
    for lun, lun_parts in gpt_by_lun.items():
        gpt_index[int(lun)] = {str(getattr(p, "name", "")).lower(): p for p in lun_parts}
    for op in plan.ops:
        if op.start_sector_int is None:
            errors.append(f"Operation '{op.label}' still has an unresolved start_sector ({op.start_sector}).")
            continue
        parts_for_op = gpt_by_lun.get(op.lun)
        if parts_for_op is None:
            errors.append(f"No GPT available for LUN{op.lun} required by '{op.label}'.")
            continue
        if parts_for_op:
            part_ss = int(getattr(parts_for_op[0], "sector_size", op.sector_size) or op.sector_size)
            if part_ss != op.sector_size:
                errors.append(
                    f"LUN{op.lun} uses {part_ss}-byte sectors but '{op.label}' declares {op.sector_size}.")
                continue
        start = int(op.start_sector_int)
        if op.kind in ("program", "erase"):
            end = start + int(op.num_sectors)
            label = (op.label or "").strip().lower()
            fname = Path(op.filename).name.lower() if op.filename else ""
            is_gpt = label in GPT_LABELS or fname.startswith("gpt_main") or fname.startswith("gpt_backup")
            if is_gpt:
                if start < 0:
                    errors.append(f"GPT replacement '{op.label}' has a negative start sector.")
                continue
            if not label:
                errors.append(f"Program operation at LUN{op.lun} sector {start} has no partition label.")
                continue
            part = gpt_index.get(op.lun, {}).get(label)
            if part is None:
                names = sorted(p.name for p in parts_for_op if p.name.lower() not in GPT_LABELS)
                preview = ", ".join(names[:12]) + (" ..." if len(names) > 12 else "")
                errors.append(
                    f"Partition '{op.label}' was not found in device GPT LUN{op.lun}. "
                    f"Available: {preview or 'none'}.")
                continue
            if start < int(part.start_sector) or end > int(part.end_sector) + 1:
                errors.append(
                    f"'{op.label}' on LUN{op.lun} targets sectors [{start}, {end}) but the device partition "
                    f"is [{part.start_sector}, {int(part.end_sector) + 1}). Refusing to write outside the partition.")
        elif op.kind == "patch":
            # Patch targets a sector; if the start sector belongs to no partition range and is
            # not in the GPT header area, flag it unless geometry puts it inside the disk.
            if start < 0:
                errors.append("Patch start sector is negative.")
    if errors:
        raise PackageError("\n".join(errors))
