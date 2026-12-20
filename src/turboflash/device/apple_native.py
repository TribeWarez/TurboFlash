"""High-level native Apple operations used by the plugin and device helpers.

This module is a thin testable facade over :mod:`apple_mux`, :mod:`apple_usb`
and :mod:`apple_tunnel`. Every operation used by the Apple plugin is
implemented without external helper executables.
"""
from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from typing import Any

from turboflash.device import apple_mux, apple_usb
from turboflash.device.apple_tunnel import LocalUsbmuxProxy


def native_list_udids(timeout: float = 6.0) -> list[str]:
    try:
        return apple_mux.list_udids(timeout=timeout)
    except Exception:
        return []


def native_read_values(keys: Iterable[str], udid: str | None = None,
                       timeout: float = 10.0) -> dict[str, str]:
    return apple_mux.read_device_values(keys, udid, timeout=timeout)


def native_afc_put(udid: str | None, local_path: str, remote_path: str) -> None:
    apple_mux.afc_put(udid, local_path, remote_path)


def native_afc_remove(udid: str | None, remote_path: str) -> bool:
    return apple_mux.afc_remove(udid, remote_path)


def native_afc_listdir(udid: str | None, remote_path: str) -> list[str]:
    return apple_mux.afc_listdir(udid, remote_path)


def native_gestalt_value(udid: str | None, key: str = "ShouldHactivate",
                         timeout: float = 15.0) -> tuple[bool, str]:
    values = apple_mux.diagnostics_mobilegestalt(udid, [key], timeout=timeout)
    raw_value = values.get(key)
    if isinstance(raw_value, bool):
        output = "true" if raw_value else "false"
    elif raw_value is None:
        output = ""
    else:
        output = str(raw_value)
    return bool(raw_value is True or output.strip().lower() in {"true", "1", "<true/>"}), output


def native_diagnostics_restart(udid: str | None, timeout: float = 15.0) -> str:
    apple_mux.diagnostics_restart(udid, timeout=timeout)
    return "Restarting device."


def native_activation_state(udid: str | None, timeout: float = 12.0) -> str:
    return apple_mux.activation_state(udid, timeout=timeout)


def native_deactivate(udid: str | None, timeout: float = 15.0) -> tuple[bool, str, int]:
    return apple_mux.deactivate_mobileactivation(udid, timeout=timeout)


def native_activate_a4(udid: str | None, service_url: str,
                       progress_cb: Callable[[int, str], None] | None = None) -> dict[str, Any]:
    return apple_mux.activate_a4_tethered(udid, service_url, progress_cb=progress_cb)


def native_installed_apps(udid: str | None) -> list[str]:
    return apple_mux.installed_app_bundle_ids(udid)


def native_install_ipa(udid: str | None, ipa_path: str,
                       progress_cb: Callable[[int, str], None] | None = None) -> list[dict[str, Any]]:
    return apple_mux.install_ipa(udid, ipa_path, progress_cb=progress_cb)


def native_dfu_info(dll_dirs: Iterable[str] | None = None, timeout: float = 8.0) -> dict[str, str]:
    try:
        return apple_usb.get_usb_info(dll_dirs=dll_dirs, timeout=timeout)
    except Exception:
        return {}


def native_dfu_upload(path: str, dll_dirs: Iterable[str] | None = None,
                      progress_cb: Callable[[float], None] | None = None,
                      timeout: float = 60.0) -> None:
    apple_usb.upload_usb_file(path, dll_dirs=dll_dirs, progress_cb=progress_cb, timeout=timeout)


def native_dfu_command(command: str, dll_dirs: Iterable[str] | None = None,
                       timeout: float = 20.0) -> None:
    apple_usb.send_usb_command(command, dll_dirs=dll_dirs, timeout=timeout)


def native_dfu_pwn(dll_dirs: Iterable[str] | None = None,
                   progress_cb: Callable[[str], None] | None = None,
                   timeout: float = 75.0) -> bool:
    device = apple_usb.NativeAppleUsb.open(dll_dirs=dll_dirs, timeout_ms=int(timeout * 1000 / 75))
    try:
        return device.pwn(progress_cb=progress_cb)
    finally:
        device.close()


def native_dfu_wait_pwned(timeout: float = 75.0, poll: float = 0.4) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = native_dfu_info(timeout=3.0)
        if info.get("PWND"):
            return True
        time.sleep(poll)
    return False


def native_start_ssh_tunnel(port: int, *, udid: str | None = None,
                            log_cb=None) -> LocalUsbmuxProxy:
    proxy = LocalUsbmuxProxy(port, udid=udid, log_cb=log_cb)
    return proxy.start()
