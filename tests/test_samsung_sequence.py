from turboflash.core.models import OperationContext
from turboflash.core.settings import load_settings
from turboflash.plugins import samsung as samsung_module
from turboflash.plugins.samsung import ADB_AT_SEQUENCE, SamsungPlugin


def make_ctx(**inputs):
    return OperationContext(plugin="samsung", operation="enable_adb_at",
                            input={k: str(v) for k, v in inputs.items()})


def test_recovered_at_sequence_matches_unpacked_binary():
    # Order recovered from UltimateSams.exe v1.2 CODE function VA 0x72a088 (RVA 0x32a088).
    assert ADB_AT_SEQUENCE == [
        "AT+KSTRINGB=0,3",
        "AT+DUMPCTRL=1,0",
        "AT+DEBUGLVC=0,5",
        "AT+SWATD=0",
        "AT+ACTIVATE=0,0,0",
        "AT+SWATD=1",
        "AT+DEBUGLVC=0,5",
    ]


def test_enable_adb_requires_confirmation(monkeypatch):
    called = []
    monkeypatch.setattr(samsung_module, "send_at_command", lambda port, cmd, wait=1.5: (called.append(cmd) or (True, "OK\r\n", "")))
    plugin = SamsungPlugin(load_settings())
    res = plugin.run("enable_adb_at", make_ctx(port="COM9"))
    assert not res.ok and "Confirmation required" in res.message
    assert called == []


def test_enable_adb_sends_sequence_in_order(monkeypatch):
    called = []

    def fake_send(port, cmd, wait=1.5):
        called.append((port, cmd))
        return True, f"\r\n{cmd}\r\nOK\r\n", ""

    monkeypatch.setattr(samsung_module, "send_at_command", fake_send)
    plugin = SamsungPlugin(load_settings())
    res = plugin.run("enable_adb_at", make_ctx(port="COM9", confirm="CONFIRM"))
    assert res.ok, res.message
    assert [c for _, c in called] == ADB_AT_SEQUENCE
    assert all(p == "COM9" for p, _ in called)
    assert len(res.data["results"]) == 7
    assert all(r["ok"] for r in res.data["results"])


def test_enable_adb_stops_on_first_failure(monkeypatch):
    called = []

    def fake_send(port, cmd, wait=1.5):
        called.append(cmd)
        if len(called) == 3:
            return False, "", "Access denied"
        return True, "OK\r\n", ""

    monkeypatch.setattr(samsung_module, "send_at_command", fake_send)
    plugin = SamsungPlugin(load_settings())
    res = plugin.run("enable_adb_at", make_ctx(port="COM9", confirm="CONFIRM"))
    assert not res.ok and "stopped at command 3/7" in res.message
    assert len(called) == 3


def test_enable_adb_requires_port(monkeypatch):
    monkeypatch.setattr(SamsungPlugin, "_first_modem_port", lambda self: "")
    plugin = SamsungPlugin(load_settings())
    res = plugin.run("enable_adb_at", make_ctx(confirm="CONFIRM"))
    assert not res.ok and "No Samsung modem COM port" in res.message


def test_enable_adb_dry_run(monkeypatch):
    seen = []
    monkeypatch.setattr(samsung_module, "send_at_command", lambda *a, **k: seen.append(1) or (True, "", ""))
    plugin = SamsungPlugin(load_settings())
    ctx = make_ctx(port="COM9", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("enable_adb_at", ctx)
    assert res.ok and res.data["sequence"] == ADB_AT_SEQUENCE and seen == []
