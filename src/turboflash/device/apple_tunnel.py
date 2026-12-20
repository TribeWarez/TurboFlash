"""Native TCP-to-device port forwarder over usbmux (iproxy replacement)."""
from __future__ import annotations

import select
import socket
import threading

from turboflash.device.apple_mux import (
    AppleNativeError,
    _usbmux_connect,
    select_device,
)

DEFAULT_SSH_PORT = 22


class LocalUsbmuxProxy:
    """Listen on 127.0.0.1:<local_port> and relay each connection over usbmux."""

    def __init__(self, local_port: int, *, remote_port: int = DEFAULT_SSH_PORT,
                 udid: str | None = None, host: str = "127.0.0.1",
                 usbmux_address: tuple[str, int] | None = None, log_cb=None):
        self.host = host
        self.local_port = int(local_port)
        self.remote_port = int(remote_port)
        self.udid = udid
        self.usbmux_address = usbmux_address
        self.log_cb = log_cb
        self.pid = -1
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._clients: set[socket.socket] = set()
        self._lock = threading.Lock()
        self._running = False

    @property
    def port(self) -> int:
        if self._listener is not None:
            try:
                return int(self._listener.getsockname()[1])
            except OSError:
                pass
        return self.local_port

    def start(self) -> LocalUsbmuxProxy:
        if self._listener is not None:
            return self
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((self.host, self.local_port))
            listener.listen(16)
            listener.settimeout(0.5)
        except OSError:
            listener.close()
            raise
        self._listener = listener
        self._running = True
        self._thread = threading.Thread(target=self._accept_loop, daemon=True,
                                        name=f"turboflash-tunnel-{self.local_port}")
        self._thread.start()
        if self.log_cb:
            try:
                self.log_cb(f"Native usbmux tunnel listening on {self.host}:{self.port} -> device:{self.remote_port}")
            except Exception:
                pass
        return self

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            listener = self._listener
            if listener is None:
                break
            try:
                client, _addr = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_client, args=(client,), daemon=True,
                             name="turboflash-tunnel-conn").start()

    def _handle_client(self, client: socket.socket) -> None:
        device_sock: socket.socket | None = None
        try:
            device = select_device(self.udid, self.usbmux_address, timeout=6.0)
            device_sock = _usbmux_connect(device, self.remote_port, self.usbmux_address, timeout=6.0)
            device_sock.setblocking(False)
            client.setblocking(False)
            with self._lock:
                self._clients.add(client)
                self._clients.add(device_sock)
            sockets = [client, device_sock]
            while not self._stop_event.is_set():
                readable, _w, errored = select.select(sockets, [], sockets, 0.5)
                if errored:
                    break
                for src in readable:
                    try:
                        data = src.recv(65536)
                    except BlockingIOError:
                        continue
                    except OSError:
                        return
                    if not data:
                        return
                    dst = device_sock if src is client else client
                    try:
                        dst.setblocking(True)
                        dst.sendall(data)
                        dst.setblocking(False)
                    except OSError:
                        return
        except (OSError, AppleNativeError):
            pass
        finally:
            for sock in (client, device_sock):
                if sock is None:
                    continue
                with self._lock:
                    self._clients.discard(sock)
                try:
                    sock.close()
                except OSError:
                    pass

    def stop(self) -> None:
        self._stop_event.set()
        self._running = False
        listener = self._listener
        self._listener = None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        with self._lock:
            clients = list(self._clients)
            self._clients.clear()
        for sock in clients:
            try:
                sock.close()
            except OSError:
                pass
        thread = self._thread
        self._thread = None
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    # Compatibility surface used by the plugin lifecycle.
    def poll(self) -> int | None:
        return None if self._running else 0

    def terminate(self) -> None:
        self.stop()

    def kill(self) -> None:
        self.stop()

    def wait(self, timeout: float | None = None) -> int:
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        return 0

    def __enter__(self) -> LocalUsbmuxProxy:
        return self.start()

    def __exit__(self, *_exc) -> None:
        self.stop()
