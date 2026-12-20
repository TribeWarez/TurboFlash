import hashlib

from turboflash.core.models import OperationContext
from turboflash.core.settings import load_settings
from turboflash.device.samsung_at import (
    AT_FRP_PRELUDE,
    FRP_UNLOCK_AT_SEQUENCE,
    SamsungModemSession,
    classify_frp_state,
)
from turboflash.plugins.samsung import SamsungPlugin


class FakeSerial:
    def __init__(self, script, *, default=b"\r\nOK\r\n", raise_on_read=False):
        self.script = {k.upper(): v for k, v in script.items()}
        self.default = default
        self.writes = []
        self.closed = False
        self._pending = b""
        self.raise_on_read = raise_on_read

    def reset_input_buffer(self):
        return None

    def write(self, data):
        text = bytes(data).decode("ascii", errors="replace")
        self.writes.append(text)
        cmd = text.strip().upper()
        self._pending = bytes(self.script.get(cmd, self.default))

    def flush(self):
        return None

    def read(self, _n=4096):
        if self.raise_on_read:
            raise OSError("serial read failed")
        data, self._pending = self._pending, b""
        return data

    def close(self):
        self.closed = True


def make_ctx(op="frp_unlock_at", **inputs):
    return OperationContext(plugin="samsung", operation=op,
                            input={k: str(v) for k, v in inputs.items()},
                            settings=load_settings(user_path=""))


def make_plugin(fake_box):
    settings = load_settings(user_path="")
    settings.advanced["samsung_at_wait_ms"] = 300

    def factory(port, baudrate=115200):
        fake_box.append((port, baudrate, FakeSerial({})))
        return fake_box[-1][2]

    plugin = SamsungPlugin(settings, at_serial_factory=factory)
    return plugin


def test_samsung_modem_session_open_once_and_classification():
    box = []
    script = {
        "AT+FRPUNLCK=3,0,0": b"AT+FRPUNLCK=3,0,0\r\n+FRPUNLCK: UNLOCKED\r\nOK\r\n",
        "AT+SWATD=1": b"AT+SWATD=1\r\nACTIVATE\r\nCOMPLETED\r\nOK\r\n",
    }
    session = SamsungModemSession(
        "COM9", serial_factory=lambda port, baud: box.append(FakeSerial(script)) or box[-1])
    session.open()
    r1 = session.send("AT+FRPUNLCK=3,0,0", wait=0.05)
    assert r1.ok and r1.matched_tokens == ["UNLOCKED"]
    assert classify_frp_state(r1.matched_tokens) == "unlocked"
    r2 = session.send("AT+SWATD=1", wait=0.05)
    assert r2.ok and r2.matched_tokens == ["ACTIVATE", "COMPLETED"]
    assert len(box) == 1 and not box[0].closed
    session.close()
    assert box[0].closed


def test_frp_unlock_at_gates_and_dry_run():
    box = []
    plugin = make_plugin(box)
    res = plugin.run("frp_unlock_at", make_ctx(port="COM9", frp_token="FRP_AT"))
    assert not res.ok and "Confirmation required" in res.message and box == []
    res = plugin.run("frp_unlock_at", make_ctx(port="COM9", confirm="CONFIRM"))
    assert not res.ok and "FRP_AT" in res.message and box == []
    ctx = make_ctx(port="COM9", confirm="CONFIRM", frp_token="FRP_AT")
    ctx.dry_run = True
    res = plugin.run("frp_unlock_at", ctx)
    assert res.ok and "Dry run" in res.message and box == []
    assert res.data["sequence"] == [AT_FRP_PRELUDE, *FRP_UNLOCK_AT_SEQUENCE]


def test_frp_unlock_at_success_uses_one_persistent_session():
    box = []
    plugin = make_plugin(box)
    fake = FakeSerial({
        "AT+FRPUNLCK=3,0,0": b"AT+FRPUNLCK=3,0,0\r\nUNLOCKED\r\nOK\r\n",
    })
    original_factory = plugin.at_serial_factory
    plugin.at_serial_factory = lambda port, baud=115200: box.append(("COM9", baud, fake)) or fake
    res = plugin.run("frp_unlock_at", make_ctx(port="COM9", confirm="CONFIRM", frp_token="FRP_AT"))
    assert res.ok, res.message
    assert res.data["frp_state"] == "unlocked"
    assert len(res.data["responses"]) == 1 + len(FRP_UNLOCK_AT_SEQUENCE)
    assert [r["command"] for r in res.data["responses"]] == [AT_FRP_PRELUDE, *FRP_UNLOCK_AT_SEQUENCE]
    assert len(box) == 1 and fake.closed
    assert [w.strip() for w in fake.writes] == [AT_FRP_PRELUDE, *FRP_UNLOCK_AT_SEQUENCE]
    assert original_factory is not None


def test_frp_unlock_at_stops_on_error_and_missing_token_never_claims_success():
    box = []
    plugin = make_plugin(box)
    fake = FakeSerial({
        "AT+SWATD=0": b"AT+SWATD=0\r\nERROR\r\n",
        "AT+FRPUNLCK=3,0,0": b"AT+FRPUNLCK=3,0,0\r\nFRP LOCKED\r\nOK\r\n",
    })
    plugin.at_serial_factory = lambda port, baud=115200: box.append(("COM9", baud, fake)) or fake
    res = plugin.run("frp_unlock_at", make_ctx(port="COM9", confirm="CONFIRM", frp_token="FRP_AT"))
    assert not res.ok and "stopped at command 2/" in res.message
    assert len(res.data["responses"]) == 2

    box2 = []
    plugin2 = make_plugin(box2)
    fake2 = FakeSerial({
        "AT+FRPUNLCK=3,0,0": b"AT+FRPUNLCK=3,0,0\r\nFRP LOCKED\r\nOK\r\n",
    })
    plugin2.at_serial_factory = lambda port, baud=115200: box2.append(("COM9", baud, fake2)) or fake2
    res = plugin2.run("frp_unlock_at", make_ctx(port="COM9", confirm="CONFIRM", frp_token="FRP_AT"))
    assert not res.ok
    assert res.data["frp_state"] == "locked"
    assert res.data["payload_stage"]["supplied"] is False
    assert "No payload/helper" in res.message and "without claiming" in res.message
    assert fake2.closed

    box3 = []
    plugin3 = make_plugin(box3)
    fake3 = FakeSerial({})
    plugin3.at_serial_factory = lambda port, baud=115200: box3.append(("COM9", baud, fake3)) or fake3
    res = plugin3.run("frp_unlock_at", make_ctx(port="COM9", confirm="CONFIRM", frp_token="FRP_AT"))
    assert not res.ok and res.data["frp_state"] == "unknown"
    assert "without claiming unlock" in res.message


def test_frp_unlock_at_payload_sha_and_staging_only_with_local_file(tmp_path):
    box = []
    plugin = make_plugin(box)
    payload = tmp_path / "helper.dex"
    payload.write_bytes(b"dex\n035\x00" + b"local-test-payload" * 20)
    digest = hashlib.sha256(payload.read_bytes()).hexdigest()

    res = plugin.run("frp_unlock_at", make_ctx(
        port="COM9", confirm="CONFIRM", frp_token="FRP_AT",
        payload_path=str(payload), payload_kind="dex", payload_sha256="0" * 64))
    assert not res.ok and "SHA-256 mismatch" in res.message and box == []

    res = plugin.run("frp_unlock_at", make_ctx(
        port="COM9", confirm="CONFIRM", frp_token="FRP_AT",
        payload_path=str(payload), payload_kind="dex"))
    assert not res.ok and "payload_sha256" in res.message and box == []

    ctx = make_ctx(port="COM9", confirm="CONFIRM", frp_token="FRP_AT",
                   payload_path=str(payload), payload_kind="dex", payload_sha256=digest)
    ctx.dry_run = True
    res = plugin.run("frp_unlock_at", ctx)
    assert res.ok and res.data["payload"]["sha256"] == digest and box == []

    box2 = []
    plugin2 = make_plugin(box2)
    fake = FakeSerial({
        "AT+FRPUNLCK=3,0,0": b"AT+FRPUNLCK=3,0,0\r\nFRP LOCKED\r\nOK\r\n",
    })
    plugin2.at_serial_factory = lambda port, baud=115200: box2.append(("COM9", baud, fake)) or fake
    res = plugin2.run("frp_unlock_at", make_ctx(
        port="COM9", confirm="CONFIRM", frp_token="FRP_AT",
        payload_path=str(payload), payload_kind="dex", payload_sha256=digest))
    assert not res.ok
    assert res.data["frp_state"] == "locked"
    assert res.data["payload_stage"]["supplied"] is True
    assert res.data["payload_stage"]["staged"] is True
    assert len(res.data["payload_stage"]["responses"]) >= 3
    staged_writes = [w for w in fake.writes if "CAMEAUTO" in w]
    assert staged_writes and any("classes.dex" in w or "classes.txt" in w for w in staged_writes)
    assert "not claiming success" in res.message


def test_frp_unlock_at_timeout_and_serial_failure_close_session():
    fake = FakeSerial({}, default=b"")
    session = SamsungModemSession("COM9", serial_factory=lambda port, baud: fake)
    session.open()
    resp = session.send("AT", wait=0.05)
    session.close()
    assert not resp.ok and resp.terminal in {"NO_PROMPT", "TIMEOUT"}
    assert fake.closed

    box = []
    plugin = make_plugin(box)
    bad = FakeSerial({}, raise_on_read=True)
    plugin.at_serial_factory = lambda port, baud=115200: box.append(("COM9", baud, bad)) or bad
    res = plugin.run("frp_unlock_at", make_ctx(port="COM9", confirm="CONFIRM", frp_token="FRP_AT"))
    assert not res.ok and "serial read failed" in res.message
    assert bad.closed
