import json
from pathlib import Path

from tests.test_mtk_brom import FakeMtkTransport, make_ctx, make_da_file
from turboflash.cli import main as cli_main
from turboflash.core.settings import load_settings
from turboflash.device.mtk_brom import TARGET_DAA, TARGET_SLA
from turboflash.plugins.mediatek import MediaTekPlugin


def test_mtk_frp_erase_gates_dry_run_and_auth_refusal(tmp_path):
    calls = []
    da = make_da_file(tmp_path)
    plugin = MediaTekPlugin(load_settings(user_path=""),
                            mtk_transport_factory=lambda s: calls.append(1) or FakeMtkTransport())
    res = plugin.run("mtk_frp_erase", make_ctx("mtk_frp_erase", da=str(da), da_addr="0x40000000"))
    assert not res.ok and "Confirmation required" in res.message and calls == []
    res = plugin.run("mtk_frp_erase", make_ctx(
        "mtk_frp_erase", da=str(da), da_addr="0x40000000", confirm="CONFIRM"))
    assert not res.ok and "ERASE_FRP" in res.message and calls == []
    ctx = make_ctx("mtk_frp_erase", da=str(da), da_addr="0x40000000",
                   confirm="CONFIRM", erase_token="ERASE_FRP")
    ctx.dry_run = True
    res = plugin.run("mtk_frp_erase", ctx)
    assert res.ok and "Dry run" in res.message and calls == []
    assert res.data["partition"] == "frp" and res.data["erase_token_ok"] is True

    fake_auth = FakeMtkTransport(target_config=TARGET_SLA | TARGET_DAA)
    plugin_auth = MediaTekPlugin(load_settings(user_path=""),
                                 mtk_transport_factory=lambda s: fake_auth)
    res = plugin_auth.run("mtk_frp_erase", make_ctx(
        "mtk_frp_erase", da=str(da), da_addr="0x40000000",
        confirm="CONFIRM", erase_token="ERASE_FRP"))
    assert not res.ok and ("SLA" in res.message or "authentication" in res.message.lower())
    assert fake_auth.da_received == b"" and fake_auth.writes == 0


def test_mtk_frp_erase_backup_zero_write_and_verify(tmp_path):
    da = make_da_file(tmp_path)
    fake = FakeMtkTransport()
    original = bytes((0x77 + i % 13) for i in range(4 * 512))
    fake.storage[0][200 * 512:204 * 512] = original
    plugin = MediaTekPlugin(load_settings(user_path=""),
                            mtk_transport_factory=lambda s: fake)
    res = plugin.run("mtk_frp_erase", make_ctx(
        "mtk_frp_erase", da=str(da), da_addr="0x40000000", partition="frp",
        backup_dir=str(tmp_path / "backups"), confirm="CONFIRM",
        erase_token="ERASE_FRP", verify="1"))
    assert res.ok, res.message
    backup = Path(res.data["backup"]["path"])
    assert backup.read_bytes() == original
    assert res.data["bytes_written"] == 4 * 512
    assert bytes(fake.storage[0][200 * 512:204 * 512]) == b"\x00" * (4 * 512)
    assert res.data["verify"]["performed"] is True
    assert res.data["verify"]["zero_ok"] is True
    assert res.data["verify"]["all_zero"] is True
    assert res.data["method"] == "write_zero_fill"
    assert fake.writes > 0 and fake.closed


def test_mtk_frp_erase_missing_partition_and_verify_failure(tmp_path, monkeypatch):
    da = make_da_file(tmp_path)
    fake = FakeMtkTransport(partitions=(("boot", 100, 8), ("persist", 150, 4)))
    plugin = MediaTekPlugin(load_settings(user_path=""),
                            mtk_transport_factory=lambda s: fake)
    res = plugin.run("mtk_frp_erase", make_ctx(
        "mtk_frp_erase", da=str(da), da_addr="0x40000000",
        confirm="CONFIRM", erase_token="ERASE_FRP"))
    assert not res.ok and "was not found" in res.message
    assert "persist" in res.message and "Refusing to auto-select" in res.message
    assert fake.writes == 0

    fake2 = FakeMtkTransport()
    fake2.storage[0][200 * 512:204 * 512] = b"\x5A" * (4 * 512)
    plugin2 = MediaTekPlugin(load_settings(user_path=""),
                             mtk_transport_factory=lambda s: fake2)
    monkeypatch.setattr(
        MediaTekPlugin, "_verify_mtk_zeroed",
        staticmethod(lambda *a, **k: {
            "performed": True, "bytes": 2048, "all_zero": False, "zero_ok": False,
            "expected_sha256": "0" * 64, "readback_sha256": "1" * 64,
            "mismatch_offset": 17, "chunk_bytes": 2048, "partition": "frp",
        }))
    res = plugin2.run("mtk_frp_erase", make_ctx(
        "mtk_frp_erase", da=str(da), da_addr="0x40000000",
        confirm="CONFIRM", erase_token="ERASE_FRP", verify="1"))
    assert not res.ok and "Read-back verification failed" in res.message
    assert res.data["verify"]["mismatch_offset"] == 17


def test_cli_mediatek_frp_erase_dry_run(tmp_path, capsys):
    da = make_da_file(tmp_path)
    rc = cli_main([
        "mediatek", "frp-erase", "--da", str(da), "--da-addr", "0x40000000",
        "--partition", "frp", "--confirm", "CONFIRM", "--erase-token", "ERASE_FRP", "--dry-run",
    ])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["ok"] is True and "Dry run" in out["message"]
