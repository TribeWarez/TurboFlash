from pathlib import Path

import pytest

from tests.test_apple_jailbreak import make_deb, make_ipa
from turboflash.core.models import OperationContext
from turboflash.core.process import ProcessResult
from turboflash.core.settings import load_settings
from turboflash.device.apple_jailbreak import CYDIA_WEBVIEW_PACKAGE, DOPAMINE_META
from turboflash.plugins import apple as apple_plugin_module
from turboflash.plugins.apple import ApplePlugin


def make_ctx(plugin, op, **inputs):
    return OperationContext(plugin=plugin, operation=op, input={k: str(v) for k, v in inputs.items()})


@pytest.fixture
def jb_settings(tmp_path, monkeypatch):
    settings = load_settings(user_path="")
    tools = tmp_path / "apple_tools"
    tools.mkdir()
    (tools / "plumesign.exe").write_bytes(b"stub")
    (tools / "primepwn").mkdir()
    (tools / "primepwn" / "primepwn.exe").write_bytes(b"stub")
    settings.paths["apple_tools_dir"] = str(tools)
    monkeypatch.setattr(apple_plugin_module, "verify_pinned_file",
                        lambda path, sha, size, label="tool": (True, f"{label}: test SHA-256 verified"))
    return settings


def ipad2_info(**overrides):
    info = {
        "ProductType": "iPad2,2", "ProductVersion": "9.3.5", "BuildVersion": "13G36",
        "SerialNumber": "DN6G52U7DKNV", "UniqueDeviceID": "c9c1833bd723d00364a27eac8b1f716bc87d2f77",
        "UniqueChipID": "3895537073486", "ActivationState": "Activated",
        "InternationalMobileEquipmentIdentity": "012803006913332",
    }
    info.update(overrides)
    return info


def test_fetch_tools_dry_run_and_real(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    called = []

    def fake_ensure(url, dest, sha, size, **kwargs):
        called.append((url, str(dest), sha, size))
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_bytes(b"downloaded")
        return {"path": str(dest), "url": url, "sha256": sha, "size": size, "cached": False}

    monkeypatch.setattr(apple_plugin_module, "ensure_download", fake_ensure)
    monkeypatch.setattr(apple_plugin_module, "extract_primepwn_zip",
                        lambda zip_path, dest_dir: [{"name": "primepwn.exe", "path": str(Path(dest_dir) / "primepwn.exe")}])
    ctx = make_ctx("apple", "fetch_tools", components="plumesign,primepwn")
    ctx.dry_run = True
    res = plugin.run("fetch_tools", ctx)
    assert res.ok and "Dry run" in res.message and called == []

    ctx = make_ctx("apple", "fetch_tools", components="plumesign,primepwn,cydia-webview")
    res = plugin.run("fetch_tools", ctx)
    assert res.ok, res.message
    assert len(called) == 3
    assert str(Path(jb_settings.apple_tools_dir) / "plumesign.exe") == called[0][1]
    assert res.data["results"]["primepwn"]["archive"]["url"].endswith("primepwn_windows.zip")

    ctx = make_ctx("apple", "fetch_tools", components="bogus")
    res = plugin.run("fetch_tools", ctx)
    assert not res.ok and "Unknown tool component" in res.message


def test_sideload_ipa_dry_run_and_signed_install(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    signed = make_ipa(tmp_path / "signed.ipa", signed=True)
    ctx = make_ctx("apple", "sideload_ipa", ipa_path=str(signed))
    res = plugin.run("sideload_ipa", ctx)
    assert not res.ok and "Confirmation required" in res.message

    ctx = make_ctx("apple", "sideload_ipa", ipa_path=str(signed), confirm="CONFIRM", sign="auto")
    ctx.dry_run = True
    res = plugin.run("sideload_ipa", ctx)
    assert res.ok and res.data["sign_needed"] is False
    assert res.data["ideviceinstaller_available"] is True
    assert res.data["native_installer_available"] is True

    calls = []

    def fake_native_install(udid, path, progress_cb=None):
        calls.append((udid, path))
        return [{"Status": "Complete"}]

    monkeypatch.setattr(apple_plugin_module.apple_native, "native_install_ipa", fake_native_install)
    ctx = make_ctx("apple", "sideload_ipa", ipa_path=str(signed), confirm="CONFIRM",
                   sign="auto", udid="UDID-1")
    res = plugin.run("sideload_ipa", ctx)
    assert res.ok, res.message
    assert calls and calls[0][0] == "UDID-1" and calls[0][1] == str(signed)
    assert res.data["signed_by_plumesign"] is False
    assert res.data["installer"] == "native-installation-proxy"


def test_sideload_ipa_unsigned_with_plumesign(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    unsigned = make_ipa(tmp_path / "unsigned.ipa", signed=False)
    signed_ipa = make_ipa(tmp_path / "signed_fixture.ipa", signed=True)
    signed_bytes = signed_ipa.read_bytes()
    calls = []
    installed = []

    def fake_run(ctx_, args, **kwargs):
        calls.append(args)
        if args[1:3] == ["account", "devices"]:
            return ProcessResult(args, 0, "No registered devices", "")
        if args[1:3] == ["account", "register-device"]:
            return ProcessResult(args, 0, "Registered", "")
        if args[1] == "sign":
            out = Path(args[args.index("-o") + 1])
            out.write_bytes(signed_bytes)
            return ProcessResult(args, 0, "Signed", "")
        return ProcessResult(args, 0, "", "")

    monkeypatch.setattr(plugin, "_run_logged", fake_run)
    monkeypatch.setattr(apple_plugin_module.apple_native, "native_install_ipa",
                        lambda udid, path, progress_cb=None: installed.append((udid, path)) or [{"Status": "Complete"}])
    ctx = make_ctx("apple", "sideload_ipa", ipa_path=str(unsigned), confirm="CONFIRM",
                   sign="auto", udid="UDID-2", device_name="iPad2,2")
    res = plugin.run("sideload_ipa", ctx)
    assert res.ok, res.message
    assert res.data["signed_by_plumesign"] is True
    assert any(a[1:3] == ["account", "register-device"] for a in calls)
    sign_calls = [a for a in calls if len(a) > 1 and a[1] == "sign"]
    assert sign_calls and "--apple-id" in sign_calls[0] and "UDID-2" in sign_calls[0]
    assert installed and installed[0][0] == "UDID-2"
    assert installed[0][1].endswith("signed.ipa")

    # Unsigned IPA without PlumeSign in auto mode fails cleanly.
    (Path(jb_settings.apple_tools_dir) / "plumesign.exe").unlink()
    ctx = make_ctx("apple", "sideload_ipa", ipa_path=str(unsigned), confirm="CONFIRM",
                   sign="auto", udid="UDID-2")
    res = plugin.run("sideload_ipa", ctx)
    assert not res.ok and "PlumeSign not found" in res.message


def test_jailbreak_status_detects_plan_and_artifacts(jb_settings, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: ipad2_info())
    monkeypatch.setattr(plugin, "_detect_installed_jailbreak_apps", lambda ctx, udid="": [])
    ctx = make_ctx("apple", "jailbreak_status", check_ssh="0")
    res = plugin.run("jailbreak_status", ctx)
    assert res.ok and res.data["jailbroken"] is False
    assert res.data["plan"]["method"] == "everpwnage"
    assert res.data["plan"]["untether"] == "iocaste"
    assert res.data["plan"]["preferred"] == "carbon"
    assert "recommended=Carbon" in res.message

    monkeypatch.setattr(plugin, "_detect_installed_jailbreak_apps", lambda ctx, udid="": ["cydia"])
    res_apps = plugin.run("jailbreak_status", make_ctx("apple", "jailbreak_status", check_ssh="0"))
    assert res_apps.ok and res_apps.data["jailbroken"] is True and res_apps.data["cydia_installed"] is True

    monkeypatch.setattr(plugin, "_detect_installed_jailbreak_apps", lambda ctx, udid="": [])
    monkeypatch.setattr(plugin, "_test_ssh", lambda port, timeout=4.0: True)
    monkeypatch.setattr(plugin, "_run_ssh",
                        lambda port, cmd, timeout=30.0: (0, "FOUND:/everuntether\nFOUND:/usr/sbin/sshd\n", ""))
    ctx = make_ctx("apple", "jailbreak_status", check_ssh="1")
    res = plugin.run("jailbreak_status", ctx)
    assert res.ok and res.data["jailbroken"] is True
    assert res.data["untether_detected"] == "everuntether"
    assert res.data["artifacts"]["/usr/sbin/sshd"] is True

    monkeypatch.setattr(plugin, "_run_ssh",
                        lambda port, cmd, timeout=30.0: (0, "FOUND:/usr/bin/iocaste\nFOUND:/usr/sbin/sshd\n", ""))
    res_iocaste = plugin.run("jailbreak_status", make_ctx("apple", "jailbreak_status", check_ssh="1"))
    assert res_iocaste.ok and res_iocaste.data["untether_detected"] == "iocaste"

    monkeypatch.setattr(plugin, "_run_ssh",
                        lambda port, cmd, timeout=30.0: (
                            0, f"FOUND:/usr/bin/iocaste\nPKG:{CYDIA_WEBVIEW_PACKAGE}\n", ""))
    res_tweak = plugin.run("jailbreak_status", make_ctx("apple", "jailbreak_status", check_ssh="1"))
    assert res_tweak.ok and res_tweak.data["cydia_tweak_installed"] is True
    assert CYDIA_WEBVIEW_PACKAGE in res_tweak.data["packages"]


def test_jailbreak_prepare_dry_run_and_real(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    ever = make_ipa(tmp_path / "EverPwnage.ipa", bundle_id="com.lukezgd.everpwnage", signed=True)
    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: ipad2_info())

    ctx = make_ctx("apple", "jailbreak_prepare", ipa_path=str(ever))
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "Confirmation required" in res.message

    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: ipad2_info(ActivationState="Unactivated"))
    ctx = make_ctx("apple", "jailbreak_prepare", method="everpwnage", ipa_path=str(ever), confirm="CONFIRM")
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "not activated" in res.message

    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: ipad2_info())
    ctx = make_ctx("apple", "jailbreak_prepare", method="everpwnage", ipa_path=str(ever),
                   confirm="CONFIRM", sign="none")
    ctx.dry_run = True
    res = plugin.run("jailbreak_prepare", ctx)
    assert res.ok and res.data["plan"]["method"] == "everpwnage"
    assert res.data["method"] == "everpwnage"
    assert res.data["ipa_meta"]["bundle_id"] == "com.lukezgd.everpwnage"
    assert res.data["would_download"] is False
    assert "Carbon" in res.data["warning"]

    called = {}

    def fake_sideload(ctx_, ipa_path, udid, sign_mode):
        called.update(ipa_path=ipa_path, udid=udid, sign_mode=sign_mode)
        return {"bundle_id": "com.lukezgd.everpwnage", "udid": udid, "signed_by_plumesign": False}

    monkeypatch.setattr(plugin, "_execute_sideload", fake_sideload)
    ctx = make_ctx("apple", "jailbreak_prepare", method="everpwnage", ipa_path=str(ever),
                   confirm="CONFIRM", sign="none")
    res = plugin.run("jailbreak_prepare", ctx)
    assert res.ok, res.message
    assert called == {"ipa_path": str(ever), "udid": ipad2_info()["UniqueDeviceID"], "sign_mode": "none"}
    assert res.data["next_steps"] and "EverPwnage installed" in res.message
    assert "expected untether=iocaste" in res.message

    # Not applicable target fails early.
    monkeypatch.setattr(plugin, "_read_device_info",
                        lambda ctx: {"ProductType": "iPhone7,2", "ProductVersion": "10.3.4",
                                     "BuildVersion": "14G61", "ActivationState": "Activated"})
    ctx = make_ctx("apple", "jailbreak_prepare", method="everpwnage", ipa_path=str(ever), confirm="CONFIRM")
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "not applicable" in res.message


def test_jailbreak_prepare_carbon_web_flow(jb_settings, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: ipad2_info())
    ctx = make_ctx("apple", "jailbreak_prepare", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("jailbreak_prepare", ctx)
    assert res.ok and res.data["method"] == "carbon"
    assert res.data["web_url"] == "http://carbon.sep.lol/"
    assert any("iocaste untether" in s for s in res.data["next_steps"])
    assert "Carbon web jailbreak" in res.message

    ctx = make_ctx("apple", "jailbreak_prepare", confirm="CONFIRM")
    res = plugin.run("jailbreak_prepare", ctx)
    assert res.ok and "Carbon web jailbreak" in res.message
    assert "http://carbon.sep.lol/" in res.message and "iocaste" in res.message

    # Carbon is not applicable to 64-bit iOS 10.
    monkeypatch.setattr(plugin, "_read_device_info",
                        lambda ctx: {"ProductType": "iPhone7,2", "ProductVersion": "10.3.4",
                                     "BuildVersion": "14G61", "ActivationState": "Activated"})
    ctx = make_ctx("apple", "jailbreak_prepare", method="carbon", confirm="CONFIRM")
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "not applicable" in res.message


def test_sideload_ipa_reports_ios9_verification_limitation(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    signed = make_ipa(tmp_path / "signed.ipa", signed=True)
    monkeypatch.setattr(
        apple_plugin_module.apple_native, "native_install_ipa",
        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("ApplicationVerificationFailed 0xe800800d")))
    ctx = make_ctx("apple", "sideload_ipa", ipa_path=str(signed), confirm="CONFIRM",
                   sign="none", udid="UDID-1")
    res = plugin.run("sideload_ipa", ctx)
    assert not res.ok and "Known iOS 9 issue" in res.message
    assert "carbon.sep.lol" in res.message


def test_dfu_status_and_pwn_handling(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    a5 = {"MODE": "DFU", "CPID": "0x8940", "PRODUCT": "iPad2,2", "MODEL": "k94ap", "PWND": ""}
    monkeypatch.setattr(plugin, "_probe_dfu", lambda timeout=8.0, cancel=None: a5)
    res = plugin.run("dfu_status", make_ctx("apple", "dfu_status"))
    assert res.ok and res.data["plan"]["method"] == "checkm8-a5"
    assert res.data["plan"]["requires_external_hardware"] is True
    assert res.data["primepwn_available"] is True

    ctx = make_ctx("apple", "dfu_pwn", wait_dfu="0")
    res = plugin.run("dfu_pwn", ctx)
    assert not res.ok and "Confirmation required" in res.message

    ctx = make_ctx("apple", "dfu_pwn", wait_dfu="0", confirm="CONFIRM")
    res = plugin.run("dfu_pwn", ctx)
    assert not res.ok and "checkm8-a5" in res.message

    pwned_a5 = dict(a5, PWND="checkm8-a5")
    monkeypatch.setattr(plugin, "_probe_dfu", lambda timeout=8.0, cancel=None: pwned_a5)
    res = plugin.run("dfu_pwn", ctx)
    assert res.ok and "already pwned" in res.message

    # A4-era uses primepwn.
    a4 = {"MODE": "DFU", "CPID": "0x8930", "PRODUCT": "iPad1,1", "MODEL": "k48ap", "PWND": ""}
    monkeypatch.setattr(plugin, "_probe_dfu", lambda timeout=8.0, cancel=None: a4)
    monkeypatch.setattr(apple_plugin_module, "is_admin", lambda: True)
    monkeypatch.setattr(plugin, "_switch_to_libusbk", lambda ctx_: None)
    monkeypatch.setattr(plugin, "_probe_pwnd", lambda timeout=8.0: True)
    runs = []

    def fake_run(ctx_, args, **kwargs):
        runs.append((args, kwargs))
        return ProcessResult(args, 0, "pwned", "")

    monkeypatch.setattr(plugin, "_run_logged", fake_run)
    res = plugin.run("dfu_pwn", ctx)
    assert res.ok and "primepwn pwned" in res.message
    assert runs and runs[0][0][0].endswith("primepwn.exe")


def test_dfu_send_image(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    image = tmp_path / "pwnediBSS.dfu"
    image.write_bytes(b"iBSS image bytes")
    pwned = {"MODE": "DFU", "CPID": "0x8940", "PRODUCT": "iPad2,2", "MODEL": "k94ap", "PWND": "checkm8-a5"}
    monkeypatch.setattr(plugin, "_probe_dfu", lambda timeout=8.0, cancel=None: pwned)
    ctx = make_ctx("apple", "dfu_send_image", image_path=str(image))
    res = plugin.run("dfu_send_image", ctx)
    assert not res.ok and "Confirmation required" in res.message

    ctx = make_ctx("apple", "dfu_send_image", image_path=str(image), confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("dfu_send_image", ctx)
    assert res.ok and res.data["image"]["size"] == len(b"iBSS image bytes")

    runs = []
    monkeypatch.setattr(plugin, "_run_logged",
                        lambda ctx_, args, **kwargs: runs.append(args) or ProcessResult(args, 0, "sent", ""))
    res = plugin.run("dfu_send_image", make_ctx("apple", "dfu_send_image", image_path=str(image), confirm="CONFIRM"))
    assert res.ok and runs and runs[0][1] == str(image)

    not_pwned = dict(pwned, PWND="")
    monkeypatch.setattr(plugin, "_probe_dfu", lambda timeout=8.0, cancel=None: not_pwned)
    res = plugin.run("dfu_send_image", make_ctx("apple", "dfu_send_image", image_path=str(image), confirm="CONFIRM"))
    assert not res.ok and "not in pwned DFU" in res.message


def test_deb_install_local_and_preset(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    deb = make_deb(tmp_path / "tweak.deb", package="com.test.tweak", version="1.0")
    ctx = make_ctx("apple", "deb_install", deb_path=str(deb))
    res = plugin.run("deb_install", ctx)
    assert not res.ok and "Confirmation required" in res.message

    ctx = make_ctx("apple", "deb_install", deb_path=str(deb), confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("deb_install", ctx)
    assert res.ok and res.data["deb"]["package"] == "com.test.tweak"

    uploaded = []
    ssh_calls = []

    def fake_run_ssh(port, cmd, timeout=30.0):
        ssh_calls.append(cmd)
        return (0, "Setting up com.test.tweak (1.0) ...", "")

    monkeypatch.setattr(plugin, "_test_ssh", lambda port, timeout=4.0: True)
    monkeypatch.setattr(plugin, "_ssh_upload_file",
                        lambda port, local, remote: uploaded.append((local, remote)))
    monkeypatch.setattr(plugin, "_run_ssh", fake_run_ssh)
    ctx = make_ctx("apple", "deb_install", deb_path=str(deb), confirm="CONFIRM", respring="1")
    res = plugin.run("deb_install", ctx)
    assert res.ok, res.message
    assert uploaded and uploaded[0][1] == "/tmp/tf-com.test.tweak.deb"
    assert any("dpkg -i" in c for c in ssh_calls)
    assert any("killall -9 SpringBoard" in c for c in ssh_calls)

    # Preset cydia-webview downloads the pinned MIT deb when absent.
    downloaded = []

    def fake_ensure(url, dest, sha, size, **kwargs):
        downloaded.append((url, str(dest), sha, size))
        Path(dest).write_bytes(deb.read_bytes())
        return {"path": str(dest), "url": url, "sha256": sha, "size": size, "cached": False}

    monkeypatch.setattr(apple_plugin_module, "ensure_download", fake_ensure)
    ctx = make_ctx("apple", "deb_install", preset="cydia-webview", confirm="CONFIRM")
    res = plugin.run("deb_install", ctx)
    assert res.ok, res.message
    assert downloaded and downloaded[0][0].endswith("cydiawebviewmodifier_1.0_iphoneos-arm.deb")
    assert res.data["deb"]["package"] == "com.test.tweak"


def iphone11_info(**overrides):
    info = {
        "ProductType": "iPhone12,1", "ProductVersion": "16.5", "BuildVersion": "20F66",
        "SerialNumber": "F4K000000001", "UniqueDeviceID": "00008101-0011223344556677",
        "UniqueChipID": "1234567890", "ActivationState": "Activated",
    }
    info.update(overrides)
    return info


def test_fetch_tools_dopamine_component(jb_settings, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    called = []

    def fake_ensure(url, dest, sha, size, **kwargs):
        called.append((url, str(dest), sha, size))
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_bytes(b"dopamine")
        return {"path": str(dest), "url": url, "sha256": sha, "size": size, "cached": False}

    monkeypatch.setattr(apple_plugin_module, "ensure_download", fake_ensure)
    ctx = make_ctx("apple", "fetch_tools", components="dopamine")
    ctx.dry_run = True
    res = plugin.run("fetch_tools", ctx)
    expected_dest = Path(jb_settings.apple_tools_dir) / "dopamine" / "Dopamine.ipa"
    assert res.ok and "Dry run" in res.message and called == []
    assert res.data["jobs"]["dopamine"]["url"] == DOPAMINE_META["url"]
    assert res.data["jobs"]["dopamine"]["path"] == str(expected_dest)
    assert res.data["jobs"]["dopamine"]["sha256"] == DOPAMINE_META["sha256"]
    assert res.data["jobs"]["dopamine"]["size"] == DOPAMINE_META["size"]

    # "all" includes the Dopamine component.
    ctx = make_ctx("apple", "fetch_tools", components="all")
    ctx.dry_run = True
    res_all = plugin.run("fetch_tools", ctx)
    assert res_all.ok and "dopamine" in res_all.data["components"]

    ctx = make_ctx("apple", "fetch_tools", components="dopamine")
    res = plugin.run("fetch_tools", ctx)
    assert res.ok, res.message
    assert called and called[0][0] == DOPAMINE_META["url"]
    assert called[0][1] == str(expected_dest)
    assert called[0][2] == DOPAMINE_META["sha256"]
    assert called[0][3] == DOPAMINE_META["size"]
    assert res.data["results"]["dopamine"]["url"] == DOPAMINE_META["url"]


def test_jailbreak_status_detects_dopamine_rootless(jb_settings, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: iphone11_info())

    # App installed but not yet jailbroken.
    monkeypatch.setattr(plugin, "_detect_installed_jailbreak_apps", lambda ctx, udid="": ["dopamine"])
    res_app = plugin.run("jailbreak_status", make_ctx("apple", "jailbreak_status", check_ssh="0"))
    assert res_app.ok and res_app.data["plan"]["method"] == "dopamine"
    assert res_app.data["dopamine_app_installed"] is True
    assert res_app.data["dopamine_detected"] is False
    assert res_app.data["jailbroken"] is False
    assert "recommended=Dopamine" in res_app.message

    # Rootless bootstrap markers over SSH.
    monkeypatch.setattr(plugin, "_detect_installed_jailbreak_apps", lambda ctx, udid="": [])
    monkeypatch.setattr(plugin, "_test_ssh", lambda port, timeout=4.0: True)
    monkeypatch.setattr(
        plugin, "_run_ssh",
        lambda port, cmd, timeout=30.0: (
            0,
            "FOUND:/var/jb\nFOUND:/var/jb/basebin/jbctl\n"
            "FOUND:/var/jb/Applications/Sileo.app\nFOUND:/var/jb/usr/lib/systemhook.dylib\n",
            "",
        ))
    res = plugin.run("jailbreak_status", make_ctx("apple", "jailbreak_status", check_ssh="1"))
    assert res.ok, res.message
    assert res.data["dopamine_detected"] is True
    assert res.data["jailbroken"] is True
    assert res.data["artifacts"]["/var/jb"] is True
    assert res.data["artifacts"]["/var/jb/basebin/jbctl"] is True
    assert res.data["artifacts"]["/var/jb/Applications/Sileo.app"] is True


def test_jailbreak_prepare_dopamine_dry_run_and_real(jb_settings, tmp_path, monkeypatch):
    plugin = ApplePlugin(jb_settings)
    dopamine_ipa = make_ipa(tmp_path / "Dopamine.ipa", bundle_id="com.opa334.Dopamine",
                            signed=True, arch="arm64")
    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: iphone11_info())

    ctx = make_ctx("apple", "jailbreak_prepare", method="dopamine", ipa_path=str(dopamine_ipa))
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "Confirmation required" in res.message

    monkeypatch.setattr(plugin, "_read_device_info",
                        lambda ctx: iphone11_info(ActivationState="Unactivated"))
    ctx = make_ctx("apple", "jailbreak_prepare", method="dopamine", ipa_path=str(dopamine_ipa),
                   confirm="CONFIRM")
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "not activated" in res.message

    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: iphone11_info())
    # auto routes iOS 15+ supported devices to Dopamine.
    ctx = make_ctx("apple", "jailbreak_prepare", ipa_path=str(dopamine_ipa),
                   confirm="CONFIRM", sign="none")
    ctx.dry_run = True
    res = plugin.run("jailbreak_prepare", ctx)
    assert res.ok, res.message
    assert res.data["plan"]["method"] == "dopamine"
    assert res.data["method"] == "dopamine"
    assert res.data["ipa_meta"]["bundle_id"] == "com.opa334.Dopamine"
    assert res.data["would_download"] is False
    assert res.data["rootless"] is True and res.data["semi_untethered"] is True
    assert res.data["license"] == "MIT"
    assert res.data["next_steps"] and any("/var/jb" in s for s in res.data["next_steps"])
    assert "Dopamine" in res.message and "rootless semi-untethered" in res.message

    # Cached path missing -> dry-run reports would_download.
    ctx = make_ctx("apple", "jailbreak_prepare", method="dopamine", confirm="CONFIRM")
    ctx.dry_run = True
    res = plugin.run("jailbreak_prepare", ctx)
    assert res.ok and res.data["would_download"] is True
    assert res.data["ipa_path"].endswith(str(Path("dopamine") / "Dopamine.ipa"))

    called = {}

    def fake_sideload(ctx_, ipa_path, udid, sign_mode):
        called.update(ipa_path=ipa_path, udid=udid, sign_mode=sign_mode)
        return {"bundle_id": "com.opa334.Dopamine", "udid": udid,
                "signed_by_plumesign": False}

    monkeypatch.setattr(plugin, "_execute_sideload", fake_sideload)
    ctx = make_ctx("apple", "jailbreak_prepare", method="dopamine", ipa_path=str(dopamine_ipa),
                   confirm="CONFIRM", sign="none")
    res = plugin.run("jailbreak_prepare", ctx)
    assert res.ok, res.message
    assert called == {"ipa_path": str(dopamine_ipa),
                      "udid": iphone11_info()["UniqueDeviceID"], "sign_mode": "none"}
    assert "Dopamine installed" in res.message
    assert any("tap Jailbreak" in s for s in res.data["next_steps"])

    # Wrong bundle ID is rejected for the Dopamine flow.
    wrong = make_ipa(tmp_path / "Wrong.ipa", bundle_id="com.example.other", signed=True)
    ctx = make_ctx("apple", "jailbreak_prepare", method="dopamine", ipa_path=str(wrong),
                   confirm="CONFIRM", sign="none")
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "Expected Dopamine bundle ID" in res.message

    # Cached/downloaded IPA is used when no local ipa_path is supplied.
    downloaded = []

    def fake_ensure(url, dest, sha, size, **kwargs):
        downloaded.append((url, str(dest), sha, size))
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        Path(dest).write_bytes(dopamine_ipa.read_bytes())
        return {"path": str(dest), "url": url, "sha256": sha, "size": size, "cached": False}

    monkeypatch.setattr(apple_plugin_module, "ensure_download", fake_ensure)
    ctx = make_ctx("apple", "jailbreak_prepare", method="dopamine", confirm="CONFIRM", sign="none")
    res = plugin.run("jailbreak_prepare", ctx)
    assert res.ok, res.message
    assert downloaded and downloaded[0][0] == DOPAMINE_META["url"]
    assert downloaded[0][1].endswith(str(Path("dopamine") / "Dopamine.ipa"))
    assert called["ipa_path"] == downloaded[0][1]

    # Dopamine method is rejected on legacy 32-bit targets; carbon on iOS 15+ is rejected.
    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: ipad2_info())
    ctx = make_ctx("apple", "jailbreak_prepare", method="dopamine", confirm="CONFIRM")
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "not applicable" in res.message
    monkeypatch.setattr(plugin, "_read_device_info", lambda ctx: iphone11_info())
    ctx = make_ctx("apple", "jailbreak_prepare", method="carbon", confirm="CONFIRM")
    res = plugin.run("jailbreak_prepare", ctx)
    assert not res.ok and "not applicable" in res.message
