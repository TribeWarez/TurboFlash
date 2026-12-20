"""Native Apple device helpers (lockdown values, DFU info, activation).

All operations are native Python over the Apple Mobile Device Service
(usbmux/lockdown/AFC/diagnostics/installation/mobileactivation) or PyUSB DFU /
recovery transport. No external helper executables or DLLs are invoked.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from turboflash.device import apple_native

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


def get_irecovery_info(irecovery_path: str | None = None, cwd: str | None = None,
                       timeout: float = 8.0, cancel=None) -> dict[str, str]:
    """Return DFU/recovery identity using native USB transport (path arg ignored)."""
    if cancel is not None and cancel():
        return {}
    return apple_native.native_dfu_info(timeout=timeout)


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


def list_normal_udids(idevice_id_path: str | None = None, timeout: float = 8.0) -> list[str]:
    """Enumerate normal-mode device UDIDs natively over usbmux."""
    return apple_native.native_list_udids(timeout=timeout)


def read_idevice_info(ideviceinfo_path: str | None = None, keys: list[str] | None = None,
                      udid: str | None = None, timeout: float = 8.0) -> dict[str, str]:
    """Read selected lockdown values natively over usbmux/lockdown."""
    try:
        return apple_native.native_read_values(keys or DEFAULT_IDEVICEINFO_KEYS, udid, timeout=timeout)
    except Exception:
        return {}


# ---------------------------------------------------------------------------
# Activation service bindings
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
    """Native mobileactivationd client exposed through the old binding shape."""

    def __init__(self, target: str | None = None, *, udid: str | None = None):
        # ``target`` is accepted for compatibility with pre-native callers and ignored.
        self.udid = udid

    def deactivate(self, udid: str | None = None) -> int:
        ok, _message, rc = apple_native.native_deactivate(udid or self.udid)
        if ok:
            return 0
        return int(rc) if rc != 0 else -1

    def close(self) -> None:
        return None


def deactivate_activation(
    target: str | None = None,
    udid: str | None = None,
    binding_factory: Callable[..., Any] | None = None,
) -> tuple[bool, str, int]:
    """Deactivate the activation service on a connected normal-mode device natively.

    Returns (ok, message, rc). Requires explicit user confirmation at the plugin layer.
    """
    binding = None
    try:
        if binding_factory is not None:
            try:
                binding = binding_factory(target)
            except TypeError:
                binding = binding_factory()
            rc = int(binding.deactivate(udid))
        else:
            ok, message, rc = apple_native.native_deactivate(udid)
            return ok, message, rc
        if rc == 0:
            return True, "mobileactivation_deactivate returned SUCCESS.", rc
        return False, f"mobileactivation_deactivate failed: {describe_activation_rc(rc)}.", rc
    except Exception as exc:
        if isinstance(exc, ActivationError):
            return False, str(exc), -1
        return False, f"Activation binding failed: {exc}", -1
    finally:
        if binding is not None and hasattr(binding, "close"):
            try:
                binding.close()
            except Exception:
                pass
