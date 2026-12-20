import base64
import json
import plistlib
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

import pytest

from turboflash.core.models import OperationContext
from turboflash.core.paths import resource_path
from turboflash.core.settings import load_settings
from turboflash.device.apple_bypass import (
    ICLOUD_FIX_TARGET_PATH,
    MOBILEGESTALT_TARGET_IOS8_10_2,
    MOBILEGESTALT_TARGET_IOS10_3,
    PATCHED_PLIST_LOCAL_URL,
    PATCHED_PLIST_REMOTE,
    activation_state_is_activated,
    build_icloud_fix_db,
    build_icloud_fix_url,
    build_offline_payload_db,
    build_sliver_url,
    clean_id_value,
    is_gestalt_true,
    load_patched_plist,
    mobilegestalt_target_path,
    parse_ios_version,
    patched_plist_key,
    plan_activation_bypass,
    render_payload_sql,
)
from turboflash.device.apple_icinfo import (
    IC_INFO_SIZE,
    LocalICInfoServer,
    load_ic_info_bytes,
)
from turboflash.device.apple_sliver import (
    LocalSliverServer,
    build_sliver_response,
    handle_sliver_post,
    load_sliver_record,
    parse_activation_info,
)
from turboflash.plugins import apple as apple_plugin_module
from turboflash.plugins.apple import ApplePlugin

PAYLOAD_SQL_TEMPLATE = """BEGIN TRANSACTION;
CREATE TABLE "asset" ("pid" INTEGER, "url" TEXT, "destination_url" TEXT);
INSERT INTO "asset" VALUES (1234567893,'BACKEND_URL','TARGET_PATH');
COMMIT;
"""

UDID40 = "1bd539c7ee6adaf2cddc4c369ba703289611aed9"


def make_ctx(plugin, op, **inputs):
    return OperationContext(plugin=plugin, operation=op, input={k: str(v) for k, v in inputs.items()})


@pytest.fixture
def bypass_settings(tmp_path, monkeypatch):
    settings = load_settings(user_path="")
    settings.paths["patched_plist_dir"] = ""
    settings.set_adv("apple_reboot_wait", 0)
    monkeypatch.setattr(apple_plugin_module, "wait_seconds", lambda seconds, cancel=None: True)
    return settings


def test_version_routing_and_target_paths():
    plan = plan_activation_bypass("7.1.2")
    assert plan.mode == "a4_tethered" and plan.restart_count == 0
    assert plan_activation_bypass("6.0").mode == "a4_tethered"

    plan = plan_activation_bypass("8.0")
    assert plan.mode == "a5_payload" and plan.restart_count == 2
    assert plan.clean_sidecars_before_put is False
    assert plan.target_path == MOBILEGESTALT_TARGET_IOS8_10_2
    assert plan_activation_bypass("10.2.1").target_path == MOBILEGESTALT_TARGET_IOS8_10_2

    plan = plan_activation_bypass("10.3")
    assert plan.mode == "a5_payload" and plan.restart_count == 1
    assert plan.clean_sidecars_before_put is True
    assert plan.target_path == MOBILEGESTALT_TARGET_IOS10_3
    assert plan_activation_bypass("10.3.4").target_path == MOBILEGESTALT_TARGET_IOS10_3
    assert mobilegestalt_target_path("garbage") == MOBILEGESTALT_TARGET_IOS8_10_2

    plan = plan_activation_bypass("12.1")
    assert plan.mode == "a5_payload" and plan.restart_count == 2
    assert plan.target_path == MOBILEGESTALT_TARGET_IOS8_10_2
    plan = plan_activation_bypass("garbage")
    assert plan.version is None and plan.mode == "a5_payload"
    assert parse_ios_version(" 10.3.4 (17A404)") == (10, 3, 4)


def test_icloud_url_template_sqlite_and_parsers(tmp_path):
    assert build_sliver_url("https://svc.test") == "https://svc.test/sliver.php"
    assert build_sliver_url("https://svc.test/") == "https://svc.test/sliver.php"
    assert build_icloud_fix_url("https://svc.test/", "123", "abc") == (
        "https://svc.test/checkm8wifi.php?ucid=123&udid=abc")
    with pytest.raises(ValueError):
        render_payload_sql("SELECT 1;", "https://svc.test/")
    template = tmp_path / "payload.sql"
    template.write_text(PAYLOAD_SQL_TEMPLATE, encoding="utf-8")
    db = tmp_path / "downloads.28.sqlitedb"
    url = build_icloud_fix_url("https://svc.test/", "123", "abc")
    build_icloud_fix_db(template, db, url)
    conn = sqlite3.connect(str(db))
    try:
        row = conn.execute("SELECT url, destination_url FROM asset").fetchone()
    finally:
        conn.close()
    assert row == (url, ICLOUD_FIX_TARGET_PATH)
    assert clean_id_value(" \r\n 12 34 \n") == "1234"
    assert is_gestalt_true("true") and is_gestalt_true("<true/>") and not is_gestalt_true("false")
    assert activation_state_is_activated("Activated")
    assert activation_state_is_activated("FactoryActivated")
    assert not activation_state_is_activated("Unactivated")


def test_offline_assets_build_db_and_plist_lookup(tmp_path):
    base = resource_path("assets", "apple_bypass")
    assert (base / "hacktiv8_payload.sql").is_file()
    assert (base / "patched_plists.zip").is_file()
    assert (base / "sliver_record.json").is_file()
    assert (base / "HACKTIV8_LICENSE.txt").is_file()
    with zipfile.ZipFile(base / "patched_plists.zip") as zf:
        names = zf.namelist()
        assert len(names) == 238 and "iPhone5,1/13E238/patched.plist" in names

    plist_bytes = load_patched_plist("iPhone5,1", "13E238", archive_path=base / "patched_plists.zip")
    assert plist_bytes is not None
    parsed = plistlib.loads(plist_bytes)
    assert parsed["CacheExtra"]["a6vjPkzcRjrsXmniFsm0dg"] is True
    assert parsed["CacheExtra"]["h9jDsbgj7xIVeIQ8S3/X3Q"] == "iPhone5,1"

    # Custom override folder layout.
    custom = tmp_path / "plists" / "iPhone9,3" / "14G60"
    custom.mkdir(parents=True)
    (custom / "patched.plist").write_bytes(b"<plist>custom</plist>")
    assert load_patched_plist("iPhone9,3", "14G60", plist_dir=tmp_path / "plists") == b"<plist>custom</plist>"
    assert load_patched_plist("../evil", "14G60", plist_dir=tmp_path / "plists") is None
    assert patched_plist_key("iPhone9,3", "14G60") == "iPhone9,3/14G60/patched.plist"
    assert patched_plist_key("../evil", "14G60") is None

    db = tmp_path / "offline.sqlitedb"
    target = MOBILEGESTALT_TARGET_IOS10_3
    build_offline_payload_db(base / "hacktiv8_payload.sql", db, target)
    conn = sqlite3.connect(str(db))
    try:
        row = conn.execute(
            'SELECT url, local_path, destination_url FROM asset WHERE pid=1234567893').fetchone()
        download_count = conn.execute("SELECT COUNT(*) FROM download").fetchone()[0]
    finally:
        conn.close()
    assert row == (PATCHED_PLIST_LOCAL_URL, target, f"file://{PATCHED_PLIST_LOCAL_URL}")
    assert download_count >= 1


def test_bypass_operations_require_confirmation(bypass_settings):
    plugin = ApplePlugin(bypass_settings)
    res = plugin.run("activation_bypass", make_ctx("apple", "activation_bypass"))
    assert not res.ok and "Confirmation required" in res.message
    res = plugin.run("icloud_fix", make_ctx("apple", "icloud_fix"))
    assert not res.ok and "Confirmation required" in res.message


def test_activation_bypass_dry_run_plans(bypass_settings, monkeypatch):
    calls = []
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_put",
                        lambda *a, **k: calls.append(a))
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_diagnostics_restart",
                        lambda *a, **k: calls.append(a))
    plugin = ApplePlugin(bypass_settings)

    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM", ios_version="10.3.4",
                   product_type="iPhone5,1", build_version="14G61")
    ctx.dry_run = True
    res = plugin.run("activation_bypass", ctx)
    assert res.ok and "Dry run" in res.message, res.message
    assert res.data["mode"] == "a5_payload"
    assert res.data["target_path"] == MOBILEGESTALT_TARGET_IOS10_3
    assert res.data["restart_count"] == 1 and res.data["clean_sidecars_before_put"] is True
    assert res.data["remote_path"] == "/Downloads/downloads.28.sqlitedb"
    assert res.data["patched_plist_remote"] == PATCHED_PLIST_REMOTE
    assert res.data["patched_plist_available"] is True
    assert res.data["fix_icloud"] is False
    assert "hacktiv8 template" in res.message and "patched.plist" in res.message
    assert res.data["template"].endswith("hacktiv8_payload.sql")

    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM", ios_version="7.0.4")
    ctx.dry_run = True
    res = plugin.run("activation_bypass", ctx)
    assert res.ok and res.data["mode"] == "a4_tethered"
    assert res.data["local_sliver"] is True
    assert res.data["sliver_url"].endswith("/sliver.php") and "local-port" in res.data["sliver_url"]

    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM", ios_version="7.0.4",
                   service_url="https://external.test")
    ctx.dry_run = True
    res = plugin.run("activation_bypass", ctx)
    assert res.ok and res.data["local_sliver"] is False
    assert res.data["sliver_url"] == "https://external.test/sliver.php"

    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM", ios_version="9.3.1",
                   product_type="iPhone5,1", build_version="NOPE")
    ctx.dry_run = True
    res = plugin.run("activation_bypass", ctx)
    assert res.ok and res.data["patched_plist_available"] is False
    assert "WARNING" in res.message
    assert calls == []


def test_activation_bypass_a5_full_offline_flow_with_icloud_fix(bypass_settings, monkeypatch, tmp_path):
    ops = []
    captured: dict[str, bytes] = {}
    afc_puts: list[str] = []

    values = {
        "ProductVersion": "9.3.1", "ProductType": "iPhone5,1",
        "BuildVersion": "13E238", "UniqueDeviceID": UDID40,
        "UniqueChipID": "1234567890ABCDEF",
    }
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_read_values",
                        lambda keys, udid=None, timeout=20.0: {k: values.get(k, "") for k in keys})
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_remove",
                        lambda udid, remote: ops.append(("rm", remote)) or True)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_listdir",
                        lambda udid, remote: ["downloads.28.sqlitedb", "patched.plist"])

    def fake_put(udid, local, remote):
        local_path = Path(local)
        ops.append(("put", remote))
        afc_puts.append(remote)
        if remote == PATCHED_PLIST_REMOTE:
            captured["plist"] = local_path.read_bytes()
        elif remote == "/Downloads/downloads.28.sqlitedb":
            key = "bypass_db" if "turboflash_bypass_" in str(local_path) else "icloud_db"
            captured[key] = local_path.read_bytes()

    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_put", fake_put)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_diagnostics_restart",
                        lambda udid=None: ops.append(("restart", udid)) or "Restarting device.")
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_gestalt_value",
                        lambda udid=None, key="ShouldHactivate", timeout=15.0: (True, "true"))

    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM",
                   service_url="https://svc.test/", fix_icloud="1",
                   reboot_wait="0", verify_wait="0", verify_interval="0", verify_attempts="2")
    res = plugin.run("activation_bypass", ctx)
    assert res.ok, res.message
    assert res.data["activated"] is True
    assert res.data["mode"] == "a5_payload" and res.data["target_path"] == MOBILEGESTALT_TARGET_IOS8_10_2
    assert res.data["product_type"] == "iPhone5,1" and res.data["build_version"] == "13E238"
    assert res.data["udid"] == UDID40
    assert res.data["patched_plist_available"] is True
    assert res.data["icloud_fix"]["url"] == (
        "https://svc.test/checkm8wifi.php?ucid=1234567890ABCDEF&udid=" + UDID40)

    # Both generated DBs and the model/build patched.plist were pushed via native AFC.
    assert set(captured) >= {"plist", "bypass_db", "icloud_db"}
    plist = plistlib.loads(captured["plist"])
    assert plist["CacheExtra"]["h9jDsbgj7xIVeIQ8S3/X3Q"] == "iPhone5,1"
    assert plist["CacheExtra"]["a6vjPkzcRjrsXmniFsm0dg"] is True

    def read_asset_blob_bg(blob: bytes, name: str) -> tuple[str, str, str]:
        tmp = tmp_path / name
        tmp.write_bytes(blob)
        conn = sqlite3.connect(str(tmp))
        try:
            return conn.execute(
                'SELECT url, local_path, destination_url FROM asset WHERE pid=1234567893').fetchone()
        finally:
            conn.close()

    bypass_url, bypass_local, bypass_dest = read_asset_blob_bg(captured["bypass_db"], "captured_bypass.sqlitedb")
    assert bypass_url == PATCHED_PLIST_LOCAL_URL
    assert bypass_local == MOBILEGESTALT_TARGET_IOS8_10_2
    assert bypass_dest == f"file://{PATCHED_PLIST_LOCAL_URL}"
    icloud_path = tmp_path / "captured_icloud.sqlitedb"
    icloud_path.write_bytes(captured["icloud_db"])
    conn = sqlite3.connect(str(icloud_path))
    try:
        icloud_url, icloud_local, icloud_dest = conn.execute(
            "SELECT url, local_path, destination_url FROM asset WHERE pid=1234567893").fetchone()
    finally:
        conn.close()
    assert icloud_url == res.data["icloud_fix"]["url"]
    assert icloud_local == ICLOUD_FIX_TARGET_PATH
    assert icloud_dest is None

    assert afc_puts == [PATCHED_PLIST_REMOTE, "/Downloads/downloads.28.sqlitedb",
                        "/Downloads/downloads.28.sqlitedb"]
    restarts = [op for op in ops if op[0] == "restart"]
    assert len(restarts) == 4  # 2 payload restarts + iCloud-fix restart + final reboot
    assert restarts[2][1] == UDID40 and restarts[3][1] is None


def test_activation_bypass_10_3_sidecar_cleanup_and_single_restart(bypass_settings, monkeypatch, tmp_path):
    override = tmp_path / "custom_plists"
    (override / "Test1,1" / "10B3").mkdir(parents=True)
    (override / "Test1,1" / "10B3" / "patched.plist").write_bytes(b"<plist/>")
    bypass_settings.paths["patched_plist_dir"] = str(override)
    ops = []
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_remove",
                        lambda udid, remote: ops.append(("rm", remote)) or False)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_put",
                        lambda udid, local, remote: ops.append(("put", remote)))
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_listdir",
                        lambda udid, remote: ["patched.plist", "downloads.28.sqlitedb"])
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_diagnostics_restart",
                        lambda udid=None: ops.append(("restart", udid)) or "Restarting device.")
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_gestalt_value",
                        lambda udid=None, key="ShouldHactivate", timeout=15.0: (True, "true"))
    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM",
                   ios_version="10.3.4", product_type="Test1,1", build_version="10B3",
                   udid=UDID40, fix_icloud="0", disable_reboot="1",
                   reboot_wait="0", verify_wait="0")
    res = plugin.run("activation_bypass", ctx)
    assert res.ok, res.message
    assert res.data["target_path"] == MOBILEGESTALT_TARGET_IOS10_3
    assert res.data["restart_count"] == 1 and res.data["final_reboot"] is False
    rm_idx = next(i for i, op in enumerate(ops) if op[0] == "rm")
    put_idx = next(i for i, op in enumerate(ops) if op[0] == "put")
    assert rm_idx < put_idx
    assert [op[1] for op in ops if op[0] == "put"] == [PATCHED_PLIST_REMOTE, "/Downloads/downloads.28.sqlitedb"]
    assert len([op for op in ops if op[0] == "restart"]) == 1


def test_activation_bypass_missing_plist_fails_real_run(bypass_settings, monkeypatch):
    calls = []
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_put",
                        lambda *a, **k: calls.append(a))
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_diagnostics_restart",
                        lambda *a, **k: calls.append(a))
    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM", ios_version="9.3.1",
                   product_type="iPhone5,1", build_version="NOPE", udid=UDID40)
    res = plugin.run("activation_bypass", ctx)
    assert not res.ok and "No patched.plist" in res.message
    assert calls == []


def test_activation_bypass_a4_local_sliver_flow(bypass_settings, monkeypatch):
    calls = []
    servers = []

    class FakeServer:
        def __init__(self, *a, **k):
            self.port = 51234
            self.request_count = 0
            self.last_info = {}
            servers.append(self)

        @property
        def url(self):
            return f"http://127.0.0.1:{self.port}/sliver.php"

        def start(self):
            return self

        def stop(self):
            pass

    def fake_activate(udid, service_url, progress_cb=None):
        calls.append((udid, service_url))
        return {"aggregate": "Successfully activated device.", "state": "Activated"}

    monkeypatch.setattr(apple_plugin_module, "LocalSliverServer", FakeServer)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_activate_a4", fake_activate)
    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM", ios_version="7.1.2")
    res = plugin.run("activation_bypass", ctx)
    assert res.ok, res.message
    assert res.data["local_sliver"] is True
    assert res.data["sliver_url"] == "http://127.0.0.1:51234/sliver.php"
    assert res.data["sliver_requests"] == 0
    assert servers and servers[0].port == 51234
    assert res.data["state_output"] == "Activated"
    assert res.data["activate_output"] == "Successfully activated device."
    assert calls == [(None, "http://127.0.0.1:51234/sliver.php")]


def test_activation_bypass_a4_external_override_and_unactivated_fail(bypass_settings, monkeypatch):
    calls = []

    def fake_activate(udid, service_url, progress_cb=None):
        calls.append((udid, service_url))
        return {"aggregate": "Failed to activate device.", "state": "Unactivated"}

    monkeypatch.setattr(apple_plugin_module.apple_native, "native_activate_a4", fake_activate)
    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "activation_bypass", confirm="CONFIRM", ios_version="7.1.2",
                   service_url="https://svc.test")
    res = plugin.run("activation_bypass", ctx)
    assert not res.ok and "did not report Activated" in res.message
    assert res.data["local_sliver"] is False
    assert calls == [(None, "https://svc.test/sliver.php")]


def _sliver_request_xml() -> bytes:
    inner = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0"><dict>\n'
        '<key>ActivationRandomness</key><string>ABCDEF0123456789</string>\n'
        '<key>DeviceClass</key><string>iPhone</string>\n'
        '<key>SerialNumber</key><string>DMPNQVDYG5W</string>\n'
        f'<key>UniqueDeviceID</key><string>{UDID40}</string>\n'
        '<key>InternationalMobileEquipmentIdentity</key><string>012345678901234</string>\n'
        '<key>ProductVersion</key><string>7.1.2</string>\n'
        '</dict></plist>'
    ).encode()
    outer = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<plist version="1.0"><dict>\n'
        '<key>activation-info</key>\n'
        f'<data>{base64.b64encode(inner).decode("ascii")}</data>\n'
        '</dict></plist>'
    )
    return outer.encode("utf-8")


def test_sliver_parser_and_local_server_http_roundtrip():
    record = load_sliver_record()
    raw = _sliver_request_xml()
    info = parse_activation_info(raw)
    assert info["UniqueDeviceID"] == UDID40
    assert info["SerialNumber"] == "DMPNQVDYG5W"
    assert info["DeviceClass"] == "iPhone"
    response = build_sliver_response(info, record).decode("utf-8")
    assert '<key>iphone-activation</key>' in response
    assert record["fairplay_key_data_b64"] in response

    status, body, _ = handle_sliver_post({}, b"", record)
    assert status == 200 and b"make sure device is connected" in body

    with LocalSliverServer() as server:
        assert server.url.startswith("http://127.0.0.1:") and server.url.endswith("/sliver.php")
        form = urllib.parse.urlencode({"activation-info-base64": base64.b64encode(raw).decode("ascii")})
        req = urllib.request.Request(server.url, data=form.encode("ascii"),
                                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            assert "text/html" in resp.headers.get("Content-Type", "")
            html = resp.read().decode("utf-8")
        assert server.request_count == 1
        assert server.last_info["UniqueDeviceID"] == UDID40
        assert '<script id="protocol" type="text/x-apple-plist">' in html
        start = html.index('<plist version="1.0">')
        end = html.index("</plist>") + len("</plist>")
        protocol = plistlib.loads(html[start:end].encode("utf-8"))
        activation = protocol["iphone-activation"]
        assert activation["unbrick"] is True and activation["show-settings"] is True
        rec = activation["activation-record"]
        assert rec["FairPlayKeyData"] == base64.b64decode(record["fairplay_key_data_b64"])
        assert rec["AccountTokenCertificate"] == base64.b64decode(record["account_token_certificate_b64"])
        assert rec["DeviceCertificate"] == base64.b64decode(record["device_certificate_b64"])
        token_text = rec["AccountToken"].decode("utf-8")
        assert UDID40 in token_text and "DMPNQVDYG5W" in token_text
        assert "012345678901234" in token_text
        assert "WildcardTicket" in token_text and record["wildcard_ticket_b64"] in token_text
        assert len(rec["AccountTokenSignature"]) == 128

        # Plain activation-info form field and invalid UDID validation.
        form2 = urllib.parse.urlencode({"activation-info": raw.decode("utf-8")})
        req2 = urllib.request.Request(server.url, data=form2.encode("utf-8"),
                                      headers={"Content-Type": "application/x-www-form-urlencoded"})
        with urllib.request.urlopen(req2, timeout=5) as resp2:
            assert resp2.status == 200
            assert b"script id=\"protocol\"" in resp2.read()
        status, body, _ = handle_sliver_post(
            {"activation-info-base64": [base64.b64encode(raw).decode("ascii")]},
            b"", record | {"wildcard_ticket_b64": "x"},
        )
        assert status == 200 and b"protocol" in body
        inner_short = (
            b'<plist version="1.0"><dict><key>SerialNumber</key><string>DMPNQVDYG5W</string>'
            b'<key>UniqueDeviceID</key><string>short</string></dict></plist>'
        )
        outer_short = (
            '<plist version="1.0"><dict><key>x</key><data>'
            + base64.b64encode(inner_short).decode("ascii") + '</data></dict></plist>'
        )
        status, body, _ = handle_sliver_post(
            {"activation-info": [outer_short]}, b"", record)
        assert status == 200 and b"Hmmm" in body


def test_local_icinfo_backend_sources_and_http_roundtrip(tmp_path):
    # Bundled sliver record derives a valid 1140-byte IC-Info.sisv.
    ic_info, source = load_ic_info_bytes()
    assert len(ic_info) == IC_INFO_SIZE
    assert source.endswith("sliver_record.json (bundled static record)")

    # Raw 1140-byte file override.
    raw_path = tmp_path / "IC-Info.sisv"
    raw_path.write_bytes(ic_info)
    raw_loaded, raw_source = load_ic_info_bytes(raw_path)
    assert raw_loaded == ic_info and raw_source == str(raw_path)

    # Synthetic activation_record.plist override (plist FairPlayKeyData bytes).
    fake_ic = bytes(range(256)) * 4 + bytes(116)
    assert len(fake_ic) == IC_INFO_SIZE
    container = ("-----BEGIN CONTAINER-----\n"
                 + base64.b64encode(fake_ic).decode("ascii")
                 + "\n-----END CONTAINER-----\n").encode("ascii")
    record = {"FairPlayKeyData": container, "AccountToken": b"x"}
    record_path = tmp_path / "activation_record.plist"
    record_path.write_bytes(plistlib.dumps(record, fmt=plistlib.FMT_XML))
    loaded, _src = load_ic_info_bytes(record_path)
    assert loaded == fake_ic

    # Binary plist override.
    bin_record = tmp_path / "activation_record_bin.plist"
    bin_record.write_bytes(plistlib.dumps(record, fmt=plistlib.FMT_BINARY))
    loaded_bin, _src = load_ic_info_bytes(bin_record)
    assert loaded_bin == fake_ic

    # sliver_record.json style override (base64 container).
    js_path = tmp_path / "record.json"
    js_path.write_text(json.dumps({"fairplay_key_data_b64": base64.b64encode(container).decode("ascii")}),
                       encoding="utf-8")
    loaded_js, _src = load_ic_info_bytes(js_path)
    assert loaded_js == fake_ic

    # HTTP backend serves the binary and records ucid/udid query parameters.
    with LocalICInfoServer(fake_ic, host="127.0.0.1", port=0) as server:
        url = f"{server.url}?ucid=123456&udid={UDID40}"
        with urllib.request.urlopen(url, timeout=5) as resp:
            assert resp.status == 200
            assert resp.headers.get("Content-Type") == "application/octet-stream"
            body = resp.read()
        assert body == fake_ic
        assert server.request_count == 1
        assert server.requests[0] == {"ucid": "123456", "udid": UDID40}
        assert server.service_base("192.0.2.10") == f"http://192.0.2.10:{server.port}/"
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://127.0.0.1:{server.port}/other", timeout=5)


def test_icloud_fix_local_backend_plugin_flow(bypass_settings, monkeypatch, tmp_path):
    calls = []
    captured = {}

    class FakeServer:
        def __init__(self, ic_info, host="0.0.0.0", port=18080, log_cb=None):
            self.ic_info = ic_info
            self.port = 51235
            self.request_count = 1
            self.requests = [{"ucid": "1234567890ABCDEF", "udid": UDID40}]

        def start(self):
            return self

        def service_base(self, advertise_host=None):
            return f"http://192.0.2.50:{self.port}/"

        def stop(self):
            calls.append("server_stop")

    monkeypatch.setattr(apple_plugin_module, "LocalICInfoServer", FakeServer)
    monkeypatch.setattr(apple_plugin_module, "detect_lan_ip", lambda: "192.0.2.50")
    values = {"UniqueChipID": "1234567890ABCDEF", "UniqueDeviceID": UDID40}

    def fake_read(keys, udid=None, timeout=20.0):
        return {k: values.get(k, "") for k in keys}

    def fake_put(udid, local, remote):
        captured["remote"] = remote
        captured["db"] = Path(local).read_bytes()

    monkeypatch.setattr(apple_plugin_module.apple_native, "native_read_values", fake_read)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_put", fake_put)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_remove", lambda *a, **k: True)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_diagnostics_restart",
                        lambda udid=None: "Restarting device.")
    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "icloud_fix", confirm="CONFIRM", disable_reboot="1", reboot_wait="0")
    res = plugin.run("icloud_fix", ctx)
    assert res.ok, res.message
    assert res.data["local_backend"] is True
    assert res.data["service_url"] == "http://192.0.2.50:51235/"
    assert res.data["url"] == (
        "http://192.0.2.50:51235/checkm8wifi.php?ucid=1234567890ABCDEF&udid=" + UDID40)
    assert res.data["ic_info_bytes"] == IC_INFO_SIZE
    assert res.data["ic_info_requests"] == 1
    assert calls[-1] == "server_stop"
    assert captured["remote"] == "/Downloads/downloads.28.sqlitedb"

    tmp = tmp_path / "captured_local_ic.sqlitedb"
    tmp.write_bytes(captured["db"])
    conn = sqlite3.connect(str(tmp))
    try:
        url, local_path, dest = conn.execute(
            "SELECT url, local_path, destination_url FROM asset WHERE pid=1234567893").fetchone()
    finally:
        conn.close()
    assert url == res.data["url"]
    assert local_path == ICLOUD_FIX_TARGET_PATH
    assert dest is None


def test_icloud_fix_local_backend_zero_requests_fails(bypass_settings, monkeypatch):
    class FakeServer:
        def __init__(self, ic_info, host="0.0.0.0", port=18080, log_cb=None):
            self.port = 51236
            self.request_count = 0
            self.requests = []

        def start(self):
            return self

        def service_base(self, advertise_host=None):
            return f"http://192.0.2.50:{self.port}/"

        def stop(self):
            pass

    monkeypatch.setattr(apple_plugin_module, "LocalICInfoServer", FakeServer)
    values = {"UniqueChipID": "123", "UniqueDeviceID": UDID40}
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_read_values",
                        lambda keys, udid=None, timeout=20.0: {k: values.get(k, "") for k in keys})
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_put", lambda *a, **k: None)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_remove", lambda *a, **k: True)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_diagnostics_restart",
                        lambda udid=None: "Restarting device.")
    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "icloud_fix", confirm="CONFIRM", disable_reboot="1", reboot_wait="0")
    res = plugin.run("icloud_fix", ctx)
    assert not res.ok and "received 0 requests" in res.message


def test_icloud_fix_dry_run_and_real_flow(bypass_settings, monkeypatch, tmp_path):
    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "icloud_fix", confirm="CONFIRM", ucid="123", udid="abc",
                   service_url="https://svc.test/")
    ctx.dry_run = True
    res = plugin.run("icloud_fix", ctx)
    assert res.ok and "Dry run" in res.message
    assert res.data["url"] == "https://svc.test/checkm8wifi.php?ucid=123&udid=abc"
    assert res.data["target_path"] == ICLOUD_FIX_TARGET_PATH
    assert res.data["local_backend"] is False

    ops = []
    captured = {}
    values = {"UniqueChipID": "1234567890ABCDEF", "UniqueDeviceID": UDID40}
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_read_values",
                        lambda keys, udid=None, timeout=20.0: {k: values.get(k, "") for k in keys})
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_diagnostics_restart",
                        lambda udid=None: ops.append(("restart", udid)) or "Restarting device.")

    def fake_put(udid, local, remote):
        ops.append(("put", remote))
        captured["bytes"] = Path(local).read_bytes()

    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_put", fake_put)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_afc_remove", lambda *a, **k: True)
    ctx = make_ctx("apple", "icloud_fix", confirm="CONFIRM", service_url="https://svc.test/",
                   disable_reboot="1", reboot_wait="0")
    res = plugin.run("icloud_fix", ctx)
    assert res.ok, res.message
    assert res.data["restarts"] == 1
    assert captured["bytes"]
    puts = [op for op in ops if op[0] == "put"]
    assert puts[0][1] == "/Downloads/downloads.28.sqlitedb"
    restarts = [op for op in ops if op[0] == "restart"]
    assert len(restarts) == 1 and restarts[0][1] == UDID40


def test_icloud_fix_missing_ids_fails_without_external_helpers(bypass_settings, monkeypatch):
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_read_values",
                        lambda keys, udid=None, timeout=20.0: {})
    plugin = ApplePlugin(bypass_settings)
    ctx = make_ctx("apple", "icloud_fix", confirm="CONFIRM")
    res = plugin.run("icloud_fix", ctx)
    assert not res.ok and "Failed to get Device IDs" in res.message
    assert not hasattr(bypass_settings, "bobik_win")
