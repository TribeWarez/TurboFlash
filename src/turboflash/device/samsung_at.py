"""Persistent Samsung modem AT session and response classification.

Implements a single-open serial session for recovered Samsung modem workflows.
No external binaries or network access are used; callers may inject a serial
factory for fake-transport tests.
"""
from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

AT_FRP_PRELUDE = "ATE0"
FRP_UNLOCK_AT_SEQUENCE: tuple[str, ...] = (
    "AT+SWATD=0",
    "AT+DEVCONINFO",
    "AT+VERSNAME=3,2,3",
    "AT+FRPUNLCK=3,0,0",
    "AT+FRPUNLCK=3,0,0",
    "AT+SWATD=0",
    "AT+ACTIVATE=0,0,0",
    "AT+SWATD=1",
)
FRP_TOKEN_RE = re.compile(
    r"(?<![A-Z0-9])(UNLOCKED|UNLOCK|LOCKED|LOCK|ACTIVATE|POWERON|COMPLETED)(?![A-Z0-9])"
)
_TERMINAL_ERROR_RE = re.compile(r"(?:^|\n)\s*(?:ERROR|COMMAND NOT SUPPORTED|NO CARRIER)\s*(?:\n|$)", re.IGNORECASE)
_TERMINAL_OK_RE = re.compile(r"(?:^|\n)\s*OK\s*(?:\n|$)", re.IGNORECASE)
_ECHO_STRIP_LIMIT = 4


class SamsungAtError(RuntimeError):
    pass


@dataclass
class AtResponse:
    command: str
    raw: str = ""
    lines: list[str] = field(default_factory=list)
    terminal: str = ""
    ok: bool = False
    error: str = ""
    matched_tokens: list[str] = field(default_factory=list)
    bytes_received: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "raw": self.raw,
            "lines": list(self.lines),
            "terminal": self.terminal,
            "ok": self.ok,
            "error": self.error,
            "matched_tokens": list(self.matched_tokens),
            "bytes_received": self.bytes_received,
        }


def strip_echo_lines(raw: str, command: str) -> list[str]:
    """Return response lines with the echoed command line removed."""
    lines = [line.strip() for line in (raw or "").replace("\r", "\n").split("\n") if line.strip()]
    cmd = (command or "").strip()
    cmd_upper = cmd.upper()
    cmd_no_at = cmd_upper[2:] if cmd_upper.startswith("AT") else cmd_upper
    out: list[str] = []
    for line in lines:
        upper = line.upper()
        if upper == cmd_upper or upper == cmd_no_at:
            continue
        if upper.startswith(cmd_upper) and len(upper) <= len(cmd_upper) + _ECHO_STRIP_LIMIT:
            continue
        out.append(line)
    return out


def classify_at_response(command: str, raw: str, error: str = "", timed_out: bool = False) -> AtResponse:
    """Classify a Samsung AT response without treating an echo as a token."""
    lines = strip_echo_lines(raw, command)
    filtered_raw = "\n".join(lines)
    upper = filtered_raw.upper()
    tokens: list[str] = []
    for match in FRP_TOKEN_RE.finditer(upper):
        token = match.group(1)
        if token not in tokens:
            tokens.append(token)

    if _TERMINAL_ERROR_RE.search(upper):
        terminal = "ERROR"
    elif _TERMINAL_OK_RE.search(upper):
        terminal = "OK"
    elif timed_out or (raw and not lines):
        terminal = "NO_PROMPT"
    else:
        terminal = "TIMEOUT"

    ok = terminal == "OK" and not error
    resp_error = error
    if not ok and not resp_error:
        if terminal == "ERROR":
            resp_error = "AT command returned ERROR"
        elif terminal == "NO_PROMPT":
            resp_error = "AT command returned no response prompt (OK/ERROR)"
        else:
            resp_error = "Timed out waiting for AT response"
    return AtResponse(
        command=command,
        raw=raw or "",
        lines=lines,
        terminal=terminal,
        ok=ok,
        error=resp_error,
        matched_tokens=tokens,
        bytes_received=len((raw or "").encode("utf-8", errors="replace")),
    )


def classify_frp_state(matched_tokens: list[str]) -> str:
    """Map response tokens to unlocked/locked/unknown."""
    tokens = {str(t).upper() for t in matched_tokens}
    unlocked = bool(tokens & {"UNLOCKED", "UNLOCK"})
    locked = bool(tokens & {"LOCKED", "LOCK"})
    if unlocked and not locked:
        return "unlocked"
    if locked and not unlocked:
        return "locked"
    if unlocked and locked:
        return "unknown"
    return "unknown"


class SamsungModemSession:
    """One-open serial session for Samsung modem AT commands."""

    def __init__(self, port: str, serial_factory: Callable[..., Any] | None = None,
                 baudrate: int = 115200):
        self.port = (port or "").strip()
        self.baudrate = int(baudrate)
        self.serial_factory = serial_factory
        self._ser: Any = None

    def open(self) -> None:
        if self._ser is not None:
            return
        if not self.port:
            raise SamsungAtError("A COM port is required (e.g. COM9).")
        try:
            if self.serial_factory is not None:
                self._ser = self.serial_factory(self.port, self.baudrate)
            else:
                import serial  # type: ignore
                self._ser = serial.Serial(
                    port=self.port, baudrate=self.baudrate, bytesize=8, parity="N",
                    stopbits=1, timeout=0.2, write_timeout=2.0,
                )
        except Exception as exc:
            raise SamsungAtError(f"Could not open Samsung modem port {self.port}: {exc}") from exc

    def close(self) -> None:
        if self._ser is None:
            return
        try:
            self._ser.close()
        except Exception:
            pass
        self._ser = None

    def __enter__(self) -> SamsungModemSession:
        self.open()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @staticmethod
    def normalize_command(command: str) -> str:
        cmd = (command or "").strip()
        if not cmd:
            raise SamsungAtError("Empty AT command.")
        if not cmd.upper().startswith("AT"):
            cmd = "AT" + cmd
        return cmd

    def send(self, command: str, wait: float = 1.5,
             cancel: Callable[[], bool] | None = None) -> AtResponse:
        if self._ser is None:
            raise SamsungAtError("Samsung modem session is not open.")
        cmd = self.normalize_command(command)
        try:
            reset_in = getattr(self._ser, "reset_input_buffer", None)
            if callable(reset_in):
                reset_in()
            self._ser.write((cmd + "\r\n").encode("ascii", errors="replace"))
            flush = getattr(self._ser, "flush", None)
            if callable(flush):
                flush()
        except Exception as exc:
            raise SamsungAtError(f"AT write failed on {self.port}: {exc}") from exc

        start = time.monotonic()
        wait_s = max(0.05, float(wait))
        deadline = start + wait_s
        max_deadline = start + max(5.0, wait_s)
        chunks: list[bytes] = []
        transport_error = ""
        timed_out = False
        while True:
            if cancel and cancel():
                raise SamsungAtError("Cancelled during Samsung AT session.")
            now = time.monotonic()
            if now >= deadline:
                timed_out = not chunks
                break
            try:
                chunk = self._ser.read(4096)
            except Exception as exc:
                transport_error = f"AT read failed on {self.port}: {exc}"
                break
            if chunk:
                chunks.append(bytes(chunk))
                raw_now = b"".join(chunks).decode("utf-8", errors="replace")
                partial = classify_at_response(cmd, raw_now)
                if partial.terminal in {"OK", "ERROR"}:
                    break
                deadline = min(max_deadline, max(deadline, now + 0.15))
            else:
                if not chunks:
                    time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
                elif time.monotonic() >= deadline:
                    break
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        if transport_error:
            return AtResponse(command=cmd, raw=raw, terminal="ERROR", ok=False,
                              error=transport_error, lines=strip_echo_lines(raw, cmd))
        return classify_at_response(cmd, raw, timed_out=timed_out)
