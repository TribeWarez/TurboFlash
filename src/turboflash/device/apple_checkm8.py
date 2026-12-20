"""Native checkm8 (BootROM DFU) helpers.

The USB DFU protocol itself lives in :mod:`apple_usb`. This module keeps the
device-family planning separated and provides a hook for the exploit stage.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from turboflash.device.apple_usb import AppleUsbError

CHECKM8_CPIDS = {"0x8960", "0x7000", "0x7001", "0x7002", "0x8000", "0x8003",
                 "0x8010", "0x8011", "0x8012", "0x8015"}


def supports_checkm8(cpid: str) -> bool:
    return (cpid or "").lower() in CHECKM8_CPIDS


def checkm8_pwn(device: Any, progress_cb: Callable[[str], None] | None = None) -> bool:
    """Run the checkm8 stage sequence against an open DFU transport.

    The full exploit requires asynchronous libusb control-transfer cancellation
    timing that is not exposed by PyUSB's synchronous API. The native DFU
    transport therefore reports the limitation clearly rather than invoking a
    third-party helper executable.
    """
    raise AppleUsbError(
        "Native checkm8 exploitation requires asynchronous libusb transfers, which are "
        "not available in this transport. Use an externally pwned DFU device "
        "(checkm8-a5 hardware for A5/A6, or an existing pwned DFU workflow for A7+) "
        "and reconnect it; TurboFlash can then upload the ramdisk natively."
    )
