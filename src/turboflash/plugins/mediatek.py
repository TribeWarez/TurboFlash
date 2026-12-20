"""MediaTek plugin: generic scaffold operations plus native BROM/PreLoader/DA scaffold."""
from __future__ import annotations

import re
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

from turboflash.core.models import (
    BackendKind,
    OperationContext,
    OperationResult,
    OperationSpec,
    RiskLevel,
)
from turboflash.core.settings import Settings
from turboflash.device.mtk_brom import (
    MTK_VID,
    MtkAuthRequired,
    MtkBromClient,
    MtkDaClient,
    MtkError,
    MtkProtocolError,
    PyUsbMtkTransport,
    SerialMtkTransport,
    resolve_da,
    sha256_file,
)
from turboflash.device.mtk_scatter import ScatterError, parse_scatter_file
from turboflash.device.qcom_package import FileRegionSource, FillSource
from turboflash.plugins.generic_adb import MediaTekPlugin as _BaseMediaTekPlugin


class MediaTekPlugin(_BaseMediaTekPlugin):
    description = (
        "MediaTek ADB/Fastboot detection and info, native experimental BROM/PreLoader handshake, "
        "Download Agent upload, storage detection, partition backup/read/write via XFLASH DA protocol, "
        "BROM/Preloader/META guidance. Auth/SLA-protected targets are refused; external fallback launcher removed."
    )

    def __init__(self, settings: Settings, mtk_transport_factory=None):
        super().__init__(settings)
        self.mtk_transport_factory = mtk_transport_factory

    def operations(self) -> list[OperationSpec]:
        ops = super().operations()
        ops.extend([
            OperationSpec(
                "mtk_brom_info",
                "MediaTek BROM/PreLoader info",
                "Connect to a MediaTek BROM/PreLoader USB or COM device, perform the public handshake, "
                "read mode/hardware code and target-config security flags (SBC/SLA/DAA/CERT/MEM*). "
                "Read-only; does not upload a DA or modify the device. Auth/SLA-protected flags are reported.",
                self.id, RiskLevel.SAFE, BackendKind.NATIVE, experimental=True),
            OperationSpec(
                "mtk_scatter_info",
                "Parse SP Flash Tool scatter file (offline)",
                "Parse a user-supplied MediaTek SP Flash Tool scatter text file offline and report partition "
                "entries (addresses, sizes, regions, flags). Read-only/local only: no device access or flashing. "
                "NAND/NOR/PMT partition tables still lack a validated DA protocol and remain unsupported for device operations.",
                self.id, RiskLevel.SAFE, BackendKind.NATIVE),
            OperationSpec(
                "mtk_da_info",
                "MediaTek DA info (storage + GPT)",
                "Handshake, refuse SLA/DAA/auth-protected targets, upload a user-supplied Download Agent (DA) "
                "at the documented load address, jump to it, sync with the XFLASH DA protocol and detect storage "
                "type (eMMC/UFS/NAND/NOR). Partition-table reading is supported for eMMC/UFS GPT only; "
                "NAND/NOR PMT tables are explicitly unsupported. No vendor DA is bundled.",
                self.id, RiskLevel.CAUTION, BackendKind.NATIVE, experimental=True),
            OperationSpec(
                "mtk_backup_partition",
                "Back up MediaTek partition (read-only)",
                "Connect through BROM/PreLoader + DA, locate an eMMC/UFS GPT partition, read it via XFLASH "
                "READ_DATA and save a SHA-256 verified backup file. Read-only on the device. NAND/NOR PMT "
                "partition tables are explicitly unsupported.",
                self.id, RiskLevel.SAFE, BackendKind.NATIVE, experimental=True),
            OperationSpec(
                "mtk_write_partition",
                "Write MediaTek partition (DA)",
                "Connect through BROM/PreLoader + DA, validate the image against the live eMMC/UFS GPT partition "
                "bounds, back up the existing partition (unless skipped), write the image via XFLASH WRITE_DATA "
                "and optionally verify by streamed read-back (no size cap). Destructive: owner-authorized devices "
                "only; auth/SLA targets refused; NAND/NOR PMT partition tables are explicitly unsupported.",
                self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
            OperationSpec(
                "mtk_frp_erase",
                "Erase MediaTek FRP partition via DA (experimental)",
                "Connect through BROM/PreLoader + a user-supplied DA, refuse auth/SLA/DAA targets, locate the GPT "
                "'frp' partition, save a backup first, stream-write zeros with XFLASH WRITE_DATA, and optionally "
                "verify the partition reads back as all zero. Requires explicit CONFIRM + ERASE_FRP. No vendor DA "
                "or UMT exploit payload is bundled or downloaded; NAND/NOR/PMT unsupported.",
                self.id, RiskLevel.DESTRUCTIVE, BackendKind.NATIVE, requires_confirmation=True, experimental=True),
        ])
        return ops

    # ------------------------------------------------------------- helpers
    @staticmethod
    def _flag(ctx: OperationContext, key: str, default: str = "0") -> bool:
        return ctx.get(key, default).strip().lower() in {"1", "true", "yes", "on"}

    def _make_transport(self, ctx: OperationContext):
        if self.mtk_transport_factory is not None:
            return self.mtk_transport_factory(self.settings)
        port = ctx.get("port").strip()
        if port:
            return SerialMtkTransport(port)
        vid = int(ctx.get("vid").strip() or str(MTK_VID), 0)
        pid_raw = ctx.get("pid").strip()
        pid = int(pid_raw, 0) if pid_raw else None
        return PyUsbMtkTransport(dll_dirs=self.settings.usb_dll_dirs(), vid=vid, pid=pid)

    def _resolve_da_inputs(self, ctx: OperationContext) -> tuple[str, bytes, int]:
        da_path = ctx.get("da").strip().strip('"')
        if not da_path:
            da_path = str(self.settings.adv("mtk_da_path", "") or "").strip()
        if not da_path:
            raise MtkError(
                "Download Agent (DA) file is required (da=<path>). "
                "TurboFlash does not bundle vendor DA binaries.")
        addr_raw = ctx.get("da_addr").strip()
        if not addr_raw:
            addr_raw = str(self.settings.adv("mtk_da_addr", "") or "").strip()
        data, addr = resolve_da(da_path, addr_raw or None)
        return str(Path(da_path).expanduser().resolve()), data, addr

    def _default_backup_dir(self) -> Path:
        configured = str(self.settings.adv("mtk_backup_dir", "") or "").strip()
        if configured:
            return Path(configured).expanduser()
        if self.settings.manifest_path:
            root = Path(self.settings.manifest_path).resolve().parent.parent
        else:
            root = Path.cwd()
        return root / "backups" / "mtk"

    @staticmethod
    def _save_backup(data: bytes, part_name: str, backup_dir: Path | None, default_dir: Path,
                     prefix: str = "backup") -> dict[str, Any]:
        target = backup_dir if backup_dir is not None else default_dir
        target.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", part_name) or "partition"
        path = target / f"{prefix}_{time.strftime('%Y%m%d_%H%M%S')}_{safe}.bin"
        path.write_bytes(data)
        return {"path": str(path), "bytes": len(data), "sha256": sha256_file(path)}

    def _open_brom(self, ctx: OperationContext, transport):
        opener = getattr(transport, "open", None)
        if callable(opener):
            opener()
        brom = MtkBromClient(transport, log=ctx.log, progress=ctx.progress, cancel=ctx.cancelled)
        attempts = int(ctx.get("attempts").strip() or 5)
        brom.handshake(attempts=max(1, attempts))
        info = brom.identify()
        return brom, info

    def _connect_da(self, ctx: OperationContext, transport, da_data: bytes, da_addr: int):
        brom, info = self._open_brom(ctx, transport)
        brom.assert_not_auth_protected(info)
        ctx.log(f"Uploading Download Agent ({len(da_data)} bytes) to 0x{da_addr:08X}...")
        upload_info = brom.send_da(da_data, da_addr, sig_len=0)
        ctx.log(f"DA upload accepted: {upload_info}")
        brom.jump_da(da_addr)
        reopen = getattr(transport, "reopen", None)
        if callable(reopen):
            reopen(12.0)
        da = MtkDaClient(transport, log=ctx.log, progress=ctx.progress, cancel=ctx.cancelled)
        da.connect()
        storage = da.get_storage_info()
        ctx.log(f"Detected storage: {storage.storage_type} "
                f"({storage.capacity_bytes} bytes, sector {storage.sector_size})")
        return brom, info, da, storage

    @staticmethod
    def _partition_dict(part: Any) -> dict[str, Any]:
        return asdict(part)

    # ------------------------------------------------------------- operations
    def _op_mtk_scatter_info(self, ctx: OperationContext) -> OperationResult:
        scatter_raw = (ctx.get("scatter").strip() or ctx.get("scatter_path").strip()).strip('"')
        if not scatter_raw:
            return OperationResult.failure("Scatter file path is required (scatter=<path/to/scatter.txt>).")
        path = Path(scatter_raw).expanduser()
        try:
            partitions = parse_scatter_file(path)
        except (ScatterError, OSError) as exc:
            return OperationResult.failure(f"MediaTek scatter parse failed: {exc}", {"scatter": str(path)})
        data: dict[str, Any] = {
            "scatter": str(path),
            "partition_count": len(partitions),
            "partitions": [p.to_dict() for p in partitions],
            "device_partition_table_support": {
                "emmc_gpt": True,
                "ufs_gpt": True,
                "nand_pmt": False,
                "nor_pmt": False,
                "note": "NAND/NOR/PMT DA partition operations are explicitly unsupported; this operation is offline only.",
            },
        }
        names = ", ".join(p.name for p in partitions[:6])
        if len(partitions) > 6:
            names += ", ..."
        return OperationResult.success(
            f"Parsed MediaTek scatter file: {len(partitions)} partition entries ({names}).", data)

    def _op_mtk_brom_info(self, ctx: OperationContext) -> OperationResult:
        plan = {"port": ctx.get("port").strip() or "auto USB",
                "vid": ctx.get("vid").strip() or f"0x{MTK_VID:04x}",
                "pid": ctx.get("pid").strip() or "auto", "attempts": ctx.get("attempts").strip() or "5"}
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would handshake with the MediaTek BROM/PreLoader device and read target info; "
                "no device access performed.", plan)
        transport = None
        try:
            transport = self._make_transport(ctx)
            brom, info = self._open_brom(ctx, transport)
            data = info.to_dict()
            data["transport"] = plan
            msg = (f"MediaTek {info.mode} detected: hw_code=0x{info.hw_code:04x} "
                   f"hw_ver=0x{info.hw_version:04x} bl_ver={info.bl_version}")
            if info.auth_protected:
                msg += " | AUTH-PROTECTED flags present (SLA/DAA/CERT/MEM*): DA upload and read/write will be refused"
            return OperationResult.success(msg, data)
        except MtkAuthRequired as exc:
            return OperationResult.failure(str(exc), plan)
        except Exception as exc:
            return OperationResult.failure(f"MediaTek BROM/PreLoader info failed: {exc}", plan)
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    def _op_mtk_da_info(self, ctx: OperationContext) -> OperationResult:
        try:
            da_path, da_data, da_addr = self._resolve_da_inputs(ctx)
        except MtkError as exc:
            return OperationResult.failure(str(exc))
        plan = {"da": da_path, "da_bytes": len(da_data), "da_addr": f"0x{da_addr:08X}",
                "transport": ctx.get("port").strip() or "auto USB"}
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would handshake, upload the DA, sync with XFLASH DA, detect storage type and read GPT; "
                "no device access performed.", plan)
        transport = None
        try:
            transport = self._make_transport(ctx)
            _brom, info, da, storage = self._connect_da(ctx, transport, da_data, da_addr)
            da_version = da.get_da_version()
            pterr = ""
            parts = []
            try:
                parts = da.read_partition_table()
            except MtkAuthRequired:
                raise
            except MtkError as exc:
                pterr = str(exc)
                ctx.log(f"Partition table not available: {exc}")
            data = {
                "da": da_path, "da_addr": f"0x{da_addr:08X}",
                "brom": info.to_dict(), "da_version": da_version,
                "storage": storage.to_dict(),
                "partition_table_error": pterr,
                "partitions": [self._partition_dict(p) for p in parts],
            }
            msg = (f"MediaTek DA ready: storage={storage.storage_type} "
                   f"capacity={storage.capacity_bytes} bytes sector={storage.sector_size}; "
                   + (f"{len(parts)} GPT partitions" if parts else f"partition table unavailable ({pterr})"))
            return OperationResult.success(msg, data)
        except MtkAuthRequired as exc:
            return OperationResult.failure(f"MediaTek DA refused: {exc}", plan)
        except Exception as exc:
            return OperationResult.failure(f"MediaTek DA info failed: {exc}", plan)
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    def _op_mtk_backup_partition(self, ctx: OperationContext) -> OperationResult:
        partition = ctx.get("partition", "frp").strip() or "frp"
        try:
            da_path, da_data, da_addr = self._resolve_da_inputs(ctx)
        except MtkError as exc:
            return OperationResult.failure(str(exc))
        backup_dir_raw = ctx.get("backup_dir").strip()
        backup_dir = Path(backup_dir_raw) if backup_dir_raw else None
        plan = {"da": da_path, "da_addr": f"0x{da_addr:08X}", "partition": partition,
                "backup_dir": str(backup_dir) if backup_dir else str(self._default_backup_dir())}
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: would read the MediaTek partition through the DA and save a backup; "
                "no device access performed.", plan)
        transport = None
        try:
            transport = self._make_transport(ctx)
            _brom, _info, da, storage = self._connect_da(ctx, transport, da_data, da_addr)
            parts = da.read_partition_table()
            target = da.find_partition(partition, parts)
            if target is None:
                names = [p.name for p in parts]
                return OperationResult.failure(
                    f"Partition '{partition}' was not found in the MediaTek GPT.",
                    {"available": names[:80], **plan})
            ss = storage.sector_size
            offset = target.start_sector * ss
            length = target.num_sectors * ss
            ctx.log(f"Backup target: '{target.name}' sectors {target.start_sector}+{target.num_sectors} "
                    f"({length} bytes, sector_size={ss})")
            data = da.read_flash(
                offset, length,
                progress=lambda done, total: ctx.progress(5 + int(done * 85 / max(total, 1)),
                                                          f"Reading {done}/{total} bytes"))
            if len(data) != length:
                return OperationResult.failure(
                    f"Backup read returned {len(data)} bytes, expected {length}.")
            backup = self._save_backup(data, target.name, backup_dir, self._default_backup_dir(),
                                       prefix="backup")
            ctx.progress(100, "Backup complete")
            out = {"partition": self._partition_dict(target), "backup": backup, "storage": storage.to_dict(),
                   "da": da_path, "da_addr": f"0x{da_addr:08X}"}
            return OperationResult.success(
                f"Backed up MediaTek partition '{target.name}' ({length} bytes) to {backup['path']}.", out)
        except MtkAuthRequired as exc:
            return OperationResult.failure(f"MediaTek backup refused: {exc}", plan)
        except Exception as exc:
            return OperationResult.failure(f"MediaTek partition backup failed: {exc}", plan)
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    @staticmethod
    def _verify_mtk_write(da: MtkDaClient, offset: int, image_path: Path, padded_len: int,
                          sector_size: int, part_name: str, ctx: OperationContext) -> dict[str, Any]:
        """Stream-compare written bytes in sector-aligned chunks (no whole-partition RAM cap)."""
        import hashlib
        chunk = max(sector_size, (4 * 1024 * 1024 // sector_size) * sector_size)
        exp_hash = hashlib.sha256()
        got_hash = hashlib.sha256()
        matched = True
        mismatch_offset: int | None = None
        done = 0
        with image_path.open("rb") as fh:
            while done < padded_len:
                n = min(chunk, padded_len - done)
                raw = fh.read(n)
                expected = raw + b"\x00" * (n - len(raw))

                def _rb_progress(done_chunk: int, _total: int, base: int = done) -> None:
                    ctx.progress(
                        85 + int((base + done_chunk) * 10 / max(padded_len, 1)),
                        f"Read-back {base + done_chunk}/{padded_len} bytes")

                got = da.read_flash(offset + done, n, progress=_rb_progress)
                if len(got) != len(expected):
                    matched = False
                    if mismatch_offset is None:
                        mismatch_offset = done + min(len(got), len(expected))
                if matched and got != expected:
                    matched = False
                    for i in range(min(len(expected), len(got))):
                        if expected[i] != got[i]:
                            mismatch_offset = done + i
                            break
                exp_hash.update(expected)
                got_hash.update(got)
                done += n
        return {
            "performed": True, "bytes": done, "bytes_written": padded_len,
            "expected_sha256": exp_hash.hexdigest(), "readback_sha256": got_hash.hexdigest(),
            "ok": bool(matched and exp_hash.digest() == got_hash.digest()),
            "mismatch_offset": mismatch_offset, "chunk_bytes": chunk,
            "partition": part_name,
        }

    def _op_mtk_write_partition(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: pass confirm=CONFIRM after reviewing the destructive MediaTek write warning.")
        partition = ctx.get("partition", "").strip()
        if not partition or not re.match(r"^[A-Za-z0-9_.\-]+$", partition):
            return OperationResult.failure("A valid partition name is required (partition=<name>).")
        expected_token = "WRITE_" + re.sub(r"[^A-Z0-9]+", "_", partition.upper()).strip("_")
        token = ctx.get("write_token", "").strip().upper()
        if token != expected_token:
            return OperationResult.failure(
                f"Typed confirmation token required: set write_token={expected_token} to write partition '{partition}'.")
        image_raw = ctx.get("image", "").strip().strip('"')
        if not image_raw:
            return OperationResult.failure("Image file is required (image=<path>).")
        image_path = Path(image_raw).expanduser()
        if not image_path.is_file():
            return OperationResult.failure(f"Image file not found: {image_raw}")
        image_size = image_path.stat().st_size
        if image_size <= 0:
            return OperationResult.failure(f"Image file is empty: {image_raw}")
        try:
            da_path, da_data, da_addr = self._resolve_da_inputs(ctx)
        except MtkError as exc:
            return OperationResult.failure(str(exc))
        skip_backup = self._flag(ctx, "skip_backup")
        verify = ctx.get("verify", "1").strip().lower() not in {"0", "false", "no", "off", "none"}
        backup_dir_raw = ctx.get("backup_dir").strip()
        backup_dir = Path(backup_dir_raw) if backup_dir_raw else None
        plan = {"da": da_path, "da_addr": f"0x{da_addr:08X}", "partition": partition,
                "image": str(image_path), "image_bytes": image_size,
                "skip_backup": skip_backup, "verify": verify, "write_token_ok": True}
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: MediaTek partition write plan prepared; no device access performed.",
                {**plan, "steps": ["BROM/PreLoader handshake", "security-flag gate", "upload DA + jump",
                                   "XFLASH sync", "detect storage", "read GPT + validate partition bounds",
                                   "backup partition (unless skipped)", "write image via WRITE_DATA",
                                   "optional read-back verify"]})
        transport = None
        try:
            transport = self._make_transport(ctx)
            _brom, _info, da, storage = self._connect_da(ctx, transport, da_data, da_addr)
            parts = da.read_partition_table()
            target = da.find_partition(partition, parts)
            if target is None:
                names = [p.name for p in parts]
                return OperationResult.failure(
                    f"Partition '{partition}' was not found in the MediaTek GPT.",
                    {"available": names[:80], **plan})
            ss = storage.sector_size
            if target.sector_size != ss:
                return OperationResult.failure(
                    f"Partition '{target.name}' sector size {target.sector_size} != device {ss}.")
            part_bytes = target.num_sectors * ss
            if image_size > part_bytes:
                return OperationResult.failure(
                    f"Image is {image_size} bytes, larger than partition '{target.name}' ({part_bytes} bytes).")
            sectors = (image_size + ss - 1) // ss
            padded_len = sectors * ss
            offset = target.start_sector * ss
            ctx.log(f"Write target: '{target.name}' sectors {target.start_sector}+{target.num_sectors} "
                    f"({part_bytes} bytes, sector_size={ss}); image {image_size} bytes -> {padded_len} padded")
            backup_info: dict[str, Any] = {"skipped": bool(skip_backup)}
            if not skip_backup:
                old = da.read_flash(
                    offset, part_bytes,
                    progress=lambda done, total: ctx.progress(10 + int(done * 25 / max(total, 1)),
                                                              f"Backup {done}/{total} bytes"))
                if len(old) != part_bytes:
                    return OperationResult.failure(
                        f"Backup read returned {len(old)} bytes, expected {part_bytes}; aborting before write.")
                info = self._save_backup(old, target.name, backup_dir, self._default_backup_dir(),
                                         prefix="partition_backup")
                backup_info = {"skipped": False, **info}
                ctx.log(f"Backup saved: {info['path']} ({info['bytes']} bytes, sha256={info['sha256']})")
            source: Any = FileRegionSource(str(image_path), 0, zero_pad=True, total_bytes=padded_len)
            try:
                da.write_flash(
                    offset, padded_len, source,
                    progress=lambda done, total: ctx.progress(40 + int(done * 45 / max(total, 1)),
                                                              f"Writing {done}/{total} bytes"))
            finally:
                closer = getattr(source, "close", None)
                if callable(closer):
                    try:
                        closer()
                    except Exception:
                        pass
            verify_info: dict[str, Any] = {"performed": False}
            if verify:
                verify_info = self._verify_mtk_write(
                    da, offset, image_path, padded_len, ss, target.name, ctx)
                if not verify_info["ok"]:
                    return OperationResult.failure(
                        f"Read-back verification failed for '{target.name}' "
                        f"(expected {verify_info['expected_sha256']}, got {verify_info['readback_sha256']}).",
                        {"partition": self._partition_dict(target), "backup": backup_info,
                         "verify": verify_info, "storage": storage.to_dict()})
            ctx.progress(100, "Write complete")
            msg = (f"Wrote MediaTek partition '{target.name}' ({image_size} bytes, padded {padded_len}).")
            if not backup_info.get("skipped"):
                msg += f" Backup: {backup_info.get('path')}."
            if verify_info.get("performed"):
                msg += " Read-back verification: OK."
            return OperationResult.success(msg, {
                "partition": self._partition_dict(target), "backup": backup_info,
                "verify": verify_info, "storage": storage.to_dict(),
                "da": da_path, "da_addr": f"0x{da_addr:08X}",
                "image": str(image_path), "image_bytes": image_size, "padded_bytes": padded_len,
            })
        except MtkAuthRequired as exc:
            return OperationResult.failure(f"MediaTek write refused: {exc}", plan)
        except MtkProtocolError as exc:
            return OperationResult.failure(f"MediaTek partition write failed: {exc}", plan)
        except Exception as exc:
            return OperationResult.failure(f"MediaTek partition write failed: {exc}", plan)
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    @staticmethod
    def _verify_mtk_zeroed(da: MtkDaClient, offset: int, length: int, sector_size: int,
                           part_name: str, ctx: OperationContext) -> dict[str, Any]:
        """Stream read-back verification that every byte of a region is zero."""
        import hashlib
        chunk = max(sector_size, (4 * 1024 * 1024 // sector_size) * sector_size)
        expected_hash = hashlib.sha256()
        got_hash = hashlib.sha256()
        all_zero = True
        mismatch_offset: int | None = None
        done = 0
        while done < length:
            if ctx.cancelled():
                raise MtkError("Cancelled during MediaTek zero read-back verification.")
            n = min(chunk, length - done)
            zeros = b"\x00" * n
            base = done

            def _rb_progress(done_chunk: int, _total: int, base: int = base) -> None:
                ctx.progress(
                    85 + int((base + done_chunk) * 10 / max(length, 1)),
                    f"Read-back {base + done_chunk}/{length} bytes")

            got = da.read_flash(offset + done, n, progress=_rb_progress)
            if len(got) != n:
                all_zero = False
                if mismatch_offset is None:
                    mismatch_offset = done + min(len(got), n)
            if got and any(got):
                all_zero = False
                if mismatch_offset is None:
                    mismatch_offset = done + next(i for i, b in enumerate(got) if b)
            expected_hash.update(zeros)
            got_hash.update(got)
            done += n
        return {
            "performed": True, "bytes": length, "all_zero": bool(all_zero),
            "zero_ok": bool(all_zero),
            "expected_sha256": expected_hash.hexdigest(),
            "readback_sha256": got_hash.hexdigest(),
            "mismatch_offset": mismatch_offset, "chunk_bytes": chunk,
            "partition": part_name,
        }

    def _op_mtk_frp_erase(self, ctx: OperationContext) -> OperationResult:
        if not ctx.confirmed():
            return OperationResult.failure(
                "Confirmation required: pass confirm=CONFIRM after reviewing the destructive MediaTek FRP erase warning.")
        token = ctx.get("erase_token", "").strip().upper()
        if token != "ERASE_FRP":
            return OperationResult.failure(
                "Typed confirmation token required: set erase_token=ERASE_FRP to erase the MediaTek FRP partition.")
        partition = ctx.get("partition", "frp").strip() or "frp"
        if not re.match(r"^[A-Za-z0-9_.\-]+$", partition):
            return OperationResult.failure("A valid partition name is required (partition=frp).")
        try:
            da_path, da_data, da_addr = self._resolve_da_inputs(ctx)
        except MtkError as exc:
            return OperationResult.failure(str(exc))
        verify = ctx.get("verify", "1").strip().lower() not in {"0", "false", "no", "off", "none"}
        backup_dir_raw = ctx.get("backup_dir").strip()
        backup_dir = Path(backup_dir_raw) if backup_dir_raw else None
        plan = {
            "da": da_path, "da_addr": f"0x{da_addr:08X}", "partition": partition,
            "backup_dir": str(backup_dir) if backup_dir else str(self._default_backup_dir()),
            "verify": verify, "erase_token_ok": True,
            "steps": [
                "BROM/PreLoader handshake", "security-flag gate", "upload DA + jump",
                "XFLASH sync", "detect storage", "read GPT + locate FRP partition",
                "read and save FRP backup", "stream-write zeros via WRITE_DATA",
                "optional streamed zero read-back verify",
            ],
        }
        if ctx.dry_run:
            return OperationResult.success(
                "Dry run: MediaTek FRP erase plan prepared; no device access performed.", plan)
        transport = None
        try:
            transport = self._make_transport(ctx)
            _brom, _info, da, storage = self._connect_da(ctx, transport, da_data, da_addr)
            parts = da.read_partition_table()
            target = da.find_partition(partition, parts)
            if target is None:
                names = [p.name for p in parts]
                return OperationResult.failure(
                    f"Partition '{partition}' was not found in the MediaTek GPT. "
                    "Refusing to auto-select persist/misc; use --partition only with an explicit FRP label.",
                    {"available": names[:80], **plan})
            ss = storage.sector_size
            if target.sector_size != ss:
                return OperationResult.failure(
                    f"Partition '{target.name}' sector size {target.sector_size} != device {ss}.")
            part_bytes = target.num_sectors * ss
            offset = target.start_sector * ss
            ctx.log(f"FRP target: '{target.name}' sectors {target.start_sector}+{target.num_sectors} "
                    f"({part_bytes} bytes, sector_size={ss})")
            ctx.progress(18, "Backing up FRP partition")
            old = da.read_flash(
                offset, part_bytes,
                progress=lambda done, total: ctx.progress(18 + int(done * 25 / max(total, 1)),
                                                          f"Backup {done}/{total} bytes"))
            if len(old) != part_bytes:
                return OperationResult.failure(
                    f"Backup read returned {len(old)} bytes, expected {part_bytes}; aborting before erase.",
                    {"partition": self._partition_dict(target), **plan})
            backup_info = {
                "skipped": False,
                **self._save_backup(old, target.name, backup_dir, self._default_backup_dir(),
                                    prefix="frp_backup"),
            }
            ctx.log(f"Backup saved: {backup_info['path']} ({backup_info['bytes']} bytes, "
                    f"sha256={backup_info['sha256']})")
            ctx.progress(45, "Writing zeros to FRP partition")
            source = FillSource(0)
            try:
                da.write_flash(
                    offset, part_bytes, source,
                    progress=lambda done, total: ctx.progress(45 + int(done * 35 / max(total, 1)),
                                                              f"Zeroing {done}/{total} bytes"))
            finally:
                source.close()
            verify_info: dict[str, Any] = {"performed": False}
            if verify:
                ctx.progress(82, "Verifying FRP read-back is all zero")
                verify_info = self._verify_mtk_zeroed(da, offset, part_bytes, ss, target.name, ctx)
                if not verify_info["zero_ok"]:
                    return OperationResult.failure(
                        f"Read-back verification failed for zeroed FRP partition '{target.name}' "
                        f"(mismatch_offset={verify_info['mismatch_offset']}).",
                        {"partition": self._partition_dict(target), "backup": backup_info,
                         "verify": verify_info, "storage": storage.to_dict()})
            ctx.progress(100, "FRP erase complete")
            msg = f"Wrote zeros to MediaTek partition '{target.name}' ({part_bytes} bytes)."
            msg += f" Backup: {backup_info['path']}."
            if verify_info.get("performed"):
                msg += " Read-back verification: all zero OK."
            return OperationResult.success(msg, {
                "partition": self._partition_dict(target), "backup": backup_info,
                "verify": verify_info, "storage": storage.to_dict(),
                "da": da_path, "da_addr": f"0x{da_addr:08X}",
                "bytes_written": part_bytes, "method": "write_zero_fill",
            })
        except MtkAuthRequired as exc:
            return OperationResult.failure(f"MediaTek FRP erase refused: {exc}", plan)
        except MtkProtocolError as exc:
            return OperationResult.failure(f"MediaTek FRP erase failed: {exc}", plan)
        except Exception as exc:
            return OperationResult.failure(f"MediaTek FRP erase failed: {exc}", plan)
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass

    def run(self, op_id: str, ctx: OperationContext) -> OperationResult:
        if op_id == "mtk_scatter_info":
            return self._op_mtk_scatter_info(ctx)
        if op_id == "mtk_brom_info":
            return self._op_mtk_brom_info(ctx)
        if op_id == "mtk_da_info":
            return self._op_mtk_da_info(ctx)
        if op_id == "mtk_backup_partition":
            return self._op_mtk_backup_partition(ctx)
        if op_id == "mtk_write_partition":
            return self._op_mtk_write_partition(ctx)
        if op_id == "mtk_frp_erase":
            return self._op_mtk_frp_erase(ctx)
        return super().run(op_id, ctx)
