"""Small shared helpers for native PyUSB bulk transports."""
from __future__ import annotations

import errno


def is_usb_timeout(exc: BaseException) -> bool:
    """Return True for PyUSB/libusb timeout exceptions across platforms.

    Newer PyUSB raises ``USBTimeoutError`` while older releases raise a generic
    ``USBError`` whose errno/message carries the timeout. libusb's Windows
    backend can surface ``ERROR_SEM_TIMEOUT`` (121) or ``ETIMEDOUT``.
    """
    name = type(exc).__name__.lower()
    if "timeout" in name:
        return True
    code = getattr(exc, "errno", None)
    # Windows maps ETIMEDOUT to WSAETIMEDOUT (10060), while libusb/errno on
    # other platforms commonly uses 110 (ETIMEDOUT), 60 (macOS) or 121.
    if code in (110, 60, 121, 10060, errno.ETIMEDOUT, getattr(errno, "ETIME", 62)):
        return True
    text = str(exc).lower()
    return "timed out" in text or "timeout" in text
