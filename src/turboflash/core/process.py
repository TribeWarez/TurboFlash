"""Safe subprocess helpers (argument lists only, no shell)."""
from __future__ import annotations

import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


@dataclass
class ProcessResult:
    cmd: list[str]
    returncode: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    cancelled: bool = False
    error: str = ""

    @property
    def output(self) -> str:
        return "\n".join(x for x in (self.stdout.strip(), self.stderr.strip()) if x)

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out and not self.cancelled and not self.error


def which(executable: str) -> str | None:
    return shutil.which(executable)


def run_process(
    args: Sequence[str | os.PathLike],
    timeout: float = 30.0,
    cwd: str | os.PathLike | None = None,
    env: Mapping[str, str] | None = None,
    cancel: Callable[[], bool] | None = None,
) -> ProcessResult:
    """Run a command without a shell and capture stdout/stderr.

    Returns a ProcessResult even on timeout, cancellation, missing executable, or OSError.
    """
    cmd = [str(a) for a in args]
    merged_env = os.environ.copy()
    if env:
        merged_env.update({str(k): str(v) for k, v in env.items()})
    creationflags = CREATE_NO_WINDOW if os.name == "nt" else 0
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=merged_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            creationflags=creationflags,
        )
    except (OSError, ValueError) as exc:
        return ProcessResult(cmd, None, error=str(exc))

    # Drain stdout/stderr on background threads so large outputs (e.g. pnputil /enum-drivers)
    # cannot fill the OS pipe buffer and deadlock while we wait for exit.
    out_chunks: list[str] = []
    err_chunks: list[str] = []

    def _drain(stream, chunks: list[str]) -> None:
        try:
            while True:
                data = stream.read(4096)
                if not data:
                    break
                chunks.append(data)
        except Exception:
            pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    deadline = time.monotonic() + timeout if timeout and timeout > 0 else None
    timed_out = False
    cancelled = False
    while proc.poll() is None:
        if cancel and cancel():
            cancelled = True
            proc.kill()
            break
        if deadline is not None and time.monotonic() > deadline:
            timed_out = True
            proc.kill()
            break
        time.sleep(0.05)

    try:
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2)
        except Exception:
            pass
    t_out.join(timeout=5)
    t_err.join(timeout=5)
    return ProcessResult(cmd, proc.returncode, "".join(out_chunks), "".join(err_chunks),
                         timed_out=timed_out, cancelled=cancelled)


def first_existing(*candidates: str | os.PathLike | None) -> str | None:
    for c in candidates:
        if not c:
            continue
        p = Path(c)
        if p.is_file():
            return str(p)
    return None
