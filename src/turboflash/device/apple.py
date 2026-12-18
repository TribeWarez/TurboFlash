"""Apple helpers: irecovery parsing, libimobiledevice CLI wrappers, activation ctypes binding."""
from __future__ import annotations

import ctypes
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from turboflash.core.process import run_process

DEFAULT_IDEVICEINFO_KEYS = [
    "DeviceName",
    "ProductType",
    "ProductVersion",
    "BuildVersion",
    "SerialNumber",
    "UniqueDeviceID",
    "ActivationState",
    "InternationalMobileEquipmentIdentity",
]


def normalize_hex(value: str, width: int = 4) -> str:
    """Normalize strings like '7000' or '0x7000' to lowercase 0xXXXX; return original if invalid."""
    text = (value or "").strip()
    if not text:
        return ""
    try:
        return f"0x{int(text, 16):0{width}x}"
    except ValueError:
        return text


def parse_irecovery_output(text: str) -> dict[str, str]:
    """Parse `irecovery -q` KEY: VALUE output. Returns {} if no device fields are present."""
    data: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        m = re.match(r"^([A-Za-z0-9_]+)\s*:\s*(.*?)\s*$", line)
        if not m:
            continue
        key = m.group(1).upper()
        value = m.group(2).strip()
        data[key] = value
    # Some libirecovery builds wrap values like "CPID: 0x7000"; strip surrounding quotes.
    cleaned: dict[str, str] = {}
    for key, value in data.items():
        cleaned[key] = value.strip().strip('"').strip()
    if not any(k in cleaned for k in ("CPID", "PRODUCT", "MODEL", "ECID", "MODE", "PWND")):
        return {}
    if cleaned.get("CPID"):
        cleaned["CPID"] = normalize_hex(cleaned["CPID"], 4)
    for key in ("ECID", "BDID"):
        if cleaned.get(key) and not cleaned[key].lower().startswith("0x"):
            cleaned[key] = "0x" + cleaned[key]
    return cleaned


def get_irecovery_info(irecovery_path: str | None, cwd: str | None = None,
                       timeout: float = 8.0, cancel=None) -> dict[str, str]:
    if not irecovery_path or not Path(irecovery_path).is_file():
        return {}
    res = run_process([irecovery_path, "-q"], timeout=timeout, cwd=cwd, cancel=cancel)
    text = (res.stdout or "") + "\n" + (res.stderr or "")
    return parse_irecovery_output(text)


def parse_udid_list(text: str) -> list[str]:
    udids: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or "error" in line.lower() or "no device" in line.lower():
            continue
        # UDIDs are hex (or ending in a normal serial for some devices); keep first token.
        token = line.split()[0]
        if re.fullmatch(r"[0-9A-Fa-f\-]{8,64}", token):
            udids.append(token)
    return udids


def list_normal_udids(idevice_id_path: str | None, timeout: float = 8.0) -> list[str]:
    if not idevice_id_path or not Path(idevice_id_path).is_file():
        return []
    res = run_process([idevice_id_path, "-l"], timeout=timeout)
    if res.error or res.timed_out:
        return []
    return parse_udid_list(res.stdout)


def read_idevice_info(ideviceinfo_path: str | None, keys: list[str] | None = None,
                      udid: str | None = None, timeout: float = 8.0) -> dict[str, str]:
    """Read selected lockdown values with ideviceinfo.exe -k <key>."""
    if not ideviceinfo_path or not Path(ideviceinfo_path).is_file():
        return {}
    info: dict[str, str] = {}
    for key in (keys or DEFAULT_IDEVICEINFO_KEYS):
        args = [ideviceinfo_path, "-k", key]
        if udid:
            args += ["-u", udid]
        res = run_process(args, timeout=timeout)
        value = (res.stdout or "").strip()
        if res.ok and value and "error" not in value.lower():
            info[key] = value
    return info


# ---------------------------------------------------------------------------
# ctypes binding to Hacktivator's libimobiledevice build (owner-authorized use)
# ---------------------------------------------------------------------------

class ActivationError(RuntimeError):
    pass


def describe_activation_rc(rc: int) -> str:
    common = {
        0: "SUCCESS",
        -1: "INVALID_ARG",
        -2: "MUX_ERROR / SSL_ERROR (version-dependent)",
        -3: "NO_DEVICE / SSL_ERROR (version-dependent)",
        -5: "NO_DEVICE (version-dependent)",
        -256: "UNKNOWN_ERROR",
    }
    label = common.get(rc)
    return f"{label} (code {rc})" if label else f"error code {rc}"


class MobileActivationBinding:
    """Small ctypes wrapper around the exported mobileactivation_* functions.

    DLL: <hacktivator_win>/imobiledevice.dll
    Functions used: idevice_new, idevice_free, mobileactivation_client_start_service,
    mobileactivation_deactivate, mobileactivation_client_free.
    """

    def __init__(self, hacktivator_win_dir: str):
        if os.name != "nt":
            raise ActivationError("MobileActivation binding is only available on Windows.")
        self.win_dir = str(hacktivator_win_dir)
        dll_path = Path(self.win_dir) / "imobiledevice.dll"
        if not dll_path.is_file():
            raise ActivationError(f"imobiledevice.dll not found: {dll_path}")
        self._dll_dir = None
        if hasattr(os, "add_dll_directory"):
            self._dll_dir = os.add_dll_directory(self.win_dir)
        try:
            self.lib = ctypes.CDLL(str(dll_path))
        except OSError as exc:
            raise ActivationError(f"Could not load imobiledevice.dll: {exc}") from exc
        self._bind()

    def _bind(self) -> None:
        lib = self.lib
        lib.idevice_new.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p]
        lib.idevice_new.restype = ctypes.c_int
        lib.idevice_free.argtypes = [ctypes.c_void_p]
        lib.idevice_free.restype = ctypes.c_int
        lib.mobileactivation_client_start_service.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p,
        ]
        lib.mobileactivation_client_start_service.restype = ctypes.c_int
        lib.mobileactivation_deactivate.argtypes = [ctypes.c_void_p]
        lib.mobileactivation_deactivate.restype = ctypes.c_int
        lib.mobileactivation_client_free.argtypes = [ctypes.c_void_p]
        lib.mobileactivation_client_free.restype = ctypes.c_int

    def deactivate(self, udid: str | None = None, label: str = "TurboFlash") -> int:
        device = ctypes.c_void_p()
        udid_bytes = udid.encode("ascii") if udid else None
        rc = self.lib.idevice_new(ctypes.byref(device), udid_bytes)
        if rc != 0:
            return int(rc)
        try:
            client = ctypes.c_void_p()
            rc = self.lib.mobileactivation_client_start_service(device, ctypes.byref(client), label.encode("ascii"))
            if rc != 0:
                return int(rc)
            try:
                return int(self.lib.mobileactivation_deactivate(client))
            finally:
                try:
                    self.lib.mobileactivation_client_free(client)
                except Exception:
                    pass
        finally:
            try:
                self.lib.idevice_free(device)
            except Exception:
                pass

    def close(self) -> None:
        if self._dll_dir is not None:
            try:
                self._dll_dir.close()
            except Exception:
                pass
            self._dll_dir = None


def deactivate_activation(
    hacktivator_win_dir: str,
    udid: str | None = None,
    binding_factory: Callable[[str], Any] | None = None,
) -> tuple[bool, str, int]:
    """Deactivate the activation service on a connected normal-mode device.

    Returns (ok, message, rc). Requires explicit user confirmation at the plugin layer.
    """
    factory = binding_factory or MobileActivationBinding
    binding = None
    try:
        binding = factory(hacktivator_win_dir)
        rc = int(binding.deactivate(udid))
        if rc == 0:
            return True, "mobileactivation_deactivate returned SUCCESS.", rc
        return False, f"mobileactivation_deactivate failed: {describe_activation_rc(rc)}.", rc
    except ActivationError as exc:
        return False, str(exc), -1
    except Exception as exc:  # defensive: ctypes/OS errors
        return False, f"Activation binding failed: {exc}", -1
    finally:
        if binding is not None and hasattr(binding, "close"):
            try:
                binding.close()
            except Exception:
                pass
