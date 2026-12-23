import hashlib
import io
import plistlib
import struct
import tarfile
import zipfile
from pathlib import Path

import pytest

from turboflash.device import apple_jailbreak as aj


def make_ipa(path, *, bundle_id="com.example.demo", signed=True, arch="armv7"):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if arch == "armv7":
        exe = struct.pack("<IIII", 0xFEEDFACE, 12, 9, 0) + b"\x00" * 32
    else:
        exe = struct.pack("<IIII", 0xFEEDFACF, 0x0100000C, 0, 0) + b"\x00" * 32
    info = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleDisplayName": "Demo",
        "CFBundleShortVersionString": "1.2",
        "CFBundleVersion": "3",
        "MinimumOSVersion": "7.0",
        "CFBundleExecutable": "Demo",
    }
    with zipfile.ZipFile(p, "w") as zf:
        zf.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info))
        zf.writestr("Payload/Demo.app/Demo", exe)
        if signed:
            zf.writestr("Payload/Demo.app/_CodeSignature/CodeResources", b"sig")
            zf.writestr("Payload/Demo.app/embedded.mobileprovision", b"profile")
    return p


def _ar_member(name: str, data: bytes) -> bytes:
    header = (f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}`\n").encode("ascii")
    assert len(header) == 60
    return header + data + (b"\n" if len(data) % 2 else b"")


def make_deb(path, *, package="com.test.tweak", version="1.0", arch="iphoneos-arm"):
    p = Path(path)
    control = (
        f"Package: {package}\nVersion: {version}\nArchitecture: {arch}\n"
        "Description: Test tweak\n"
    ).encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("./control")
        info.size = len(control)
        tf.addfile(info, io.BytesIO(control))
    ar = b"!<arch>\n" + _ar_member("debian-binary", b"2.0\n")
    ar += _ar_member("control.tar.gz", buf.getvalue())
    p.write_bytes(ar)
    return p


def test_plan_jailbreak_routing():
    ipad2 = aj.plan_jailbreak({"ProductType": "iPad2,2", "ProductVersion": "9.3.5",
                               "BuildVersion": "13G36", "ActivationState": "Activated"})
    assert ipad2["supported"] and ipad2["method"] == "everpwnage"
    assert ipad2["sideload_ipa"] is True and ipad2["untether"] == "iocaste"
    assert ipad2["preferred"] == "carbon" and ipad2["web_url"] == "http://carbon.sep.lol/"
    assert "Carbon" in ipad2["recommended"]
    assert ipad2["release_sha256"] == aj.EVERPWN_META["sha256"]
    assert any("ApplicationVerificationFailed" in n for n in ipad2["notes"])

    ipad2_8 = aj.plan_jailbreak({"ProductType": "iPad2,2", "ProductVersion": "8.4.1"})
    assert ipad2_8["untether"] == "everuntether" and ipad2_8["preferred"] == "carbon"
    ipad2_7 = aj.plan_jailbreak({"ProductType": "iPad2,2", "ProductVersion": "7.1.2"})
    assert ipad2_7["untether"] == "aquila_7" and ipad2_7["preferred"] == ""
    assert not ipad2_7["web_url"]

    iphone5 = aj.plan_jailbreak({"ProductType": "iPhone5,2", "ProductVersion": "10.3.4"})
    assert iphone5["method"] == "p0insettia-plus" and iphone5["requires_pwned_dfu"]
    assert iphone5["requires_shsh"]

    iphone7 = aj.plan_jailbreak({"ProductType": "iPhone9,3", "ProductVersion": "10.3.3"})
    assert iphone7["method"] == "meridianfix" and iphone7["supported"]
    iphone6 = aj.plan_jailbreak({"ProductType": "iPhone7,2", "ProductVersion": "10.3.4"})
    assert iphone6["method"] == "tns-sockport" and iphone6["supported"]

    ios5 = aj.plan_jailbreak({"ProductType": "iPad2,2", "ProductVersion": "5.1.1"})
    assert ios5["method"] == "g1lbertjb"
    ios6 = aj.plan_jailbreak({"ProductType": "iPad2,2", "ProductVersion": "6.1.6"})
    assert ios6["method"] == "aquila-app" and ios6["sideload_ipa"]

    unsupported = aj.plan_jailbreak({"ProductType": "iPhone7,2", "ProductVersion": "14.8"})
    assert not unsupported["supported"]


def test_plan_jailbreak_dopamine_routing_and_metadata():
    assert aj.DOPAMINE_META["version"] == "3.0.13"
    assert aj.DOPAMINE_META["bundle_id"] == "com.opa334.Dopamine"
    assert len(aj.DOPAMINE_META["sha256"]) == 64
    assert aj.DOPAMINE_META["license"] == "MIT"
    assert aj.DOPAMINE_META["url"].endswith("/3.0.13/Dopamine.ipa")

    iphone11 = aj.plan_jailbreak({"ProductType": "iPhone12,1", "ProductVersion": "26.0.1"})
    assert iphone11["supported"] and iphone11["method"] == "dopamine"
    assert iphone11["soc"] == "A13"
    assert iphone11["preferred"] == "dopamine"
    assert iphone11["recommended"] == "Dopamine v3.0.13"
    assert iphone11["sideload_ipa"] is True
    assert iphone11["release_url"] == aj.DOPAMINE_META["url"]
    assert iphone11["release_sha256"] == aj.DOPAMINE_META["sha256"]
    assert iphone11["release_size"] == aj.DOPAMINE_META["size"]
    assert iphone11["bundle_id"] == "com.opa334.Dopamine"
    assert iphone11["untether"] == ""
    assert any("/var/jb" in n for n in iphone11["notes"])
    assert any("semi-untethered" in n for n in iphone11["notes"])

    # A12/A13 extended range: 15.0-18.7.1 plus 26.0-26.0.1.
    assert aj.plan_jailbreak({"ProductType": "iPhone11,2", "ProductVersion": "18.7.1"})["supported"]
    assert aj.plan_jailbreak({"ProductType": "iPad8,11", "ProductVersion": "18.7.1"})["supported"]
    assert not aj.plan_jailbreak({"ProductType": "iPhone12,1", "ProductVersion": "18.7.2"})["supported"]
    assert not aj.plan_jailbreak({"ProductType": "iPhone11,2", "ProductVersion": "26.1"})["supported"]
    assert not aj.plan_jailbreak({"ProductType": "iPhone11,2", "ProductVersion": "14.8"})["supported"]

    # A14+ arm64e (iPhone 13+) stops at 17.3.1.
    assert aj.plan_jailbreak({"ProductType": "iPhone14,5", "ProductVersion": "17.3.1"})["supported"]
    un13 = aj.plan_jailbreak({"ProductType": "iPhone14,5", "ProductVersion": "17.4"})
    assert not un13["supported"] and un13["method"] == ""
    assert not aj.plan_jailbreak({"ProductType": "iPhone14,5", "ProductVersion": "18.7.1"})["supported"]
    assert not aj.plan_jailbreak({"ProductType": "iPhone14,5", "ProductVersion": "26.0.1"})["supported"]

    # Legacy arm64 products support 15.0-18.7.1; below 15.0 remains unsupported.
    assert aj.plan_jailbreak({"ProductType": "iPhone9,3", "ProductVersion": "15.0"})["supported"]
    assert aj.plan_jailbreak({"ProductType": "iPhone8,1", "ProductVersion": "18.7.1"})["supported"]
    assert not aj.plan_jailbreak({"ProductType": "iPhone7,2", "ProductVersion": "14.8"})["supported"]
    assert not aj.plan_jailbreak({"ProductType": "iPad2,2", "ProductVersion": "15.0"})["supported"]


def test_plan_dfu_families_and_checkm8_a5():
    a4 = aj.plan_dfu({"CPID": "0x8930", "MODE": "DFU"})
    assert a4["method"] == "primepwn" and a4["can_pwn_from_pc"] and a4["exploit"] == "SHAtter"

    a5 = aj.plan_dfu({"CPID": "8940", "MODE": "DFU"})
    assert a5["method"] == "checkm8-a5" and a5["is_a5_a6"]
    assert a5["requires_external_hardware"] and not a5["can_pwn_from_pc"]
    assert a5["upload_supported"]

    a6 = aj.plan_dfu({"CPID": "0x8950", "MODE": "DFU", "PWND": "checkm8-a5"})
    assert a6["pwned"] and a6["upload_supported"]

    a7 = aj.plan_dfu({"CPID": "0x8960", "MODE": "DFU"})
    assert a7["method"] == "checkm8"


def _flow_status(**overrides):
    info = {"ProductType": "iPad2,2", "ProductVersion": "9.3.5", "BuildVersion": "13G36",
            "ActivationState": "Activated"}
    data = {
        "info": info, "plan": aj.plan_jailbreak(info), "ssh_port": 2222,
        "ssh_reachable": False, "artifacts": {}, "packages": [],
        "apps_detected": [], "cydia_installed": False,
        "cydia_tweak_installed": False, "untether_detected": "", "jailbroken": False,
    }
    data.update(overrides)
    return data


def test_build_jailbreak_flow_steps_tracks_full_flow(tmp_path):
    missing_tools = aj.jailbreak_tools_inventory(tmp_path / "no_tools")
    assert missing_tools["all_ready"] is False
    assert not missing_tools["plumesign"]["ok"]

    tools_ok = {k: {"ok": True} for k in ("plumesign", "primepwn", "cydia_webview",
                                          "everpwnage_cached")}
    tools_ok["all_ready"] = True

    # No device yet.
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps({}, tools=missing_tools)}
    assert steps["device"]["state"] == "action"
    assert steps["activation"]["state"] == "pending"
    assert steps["tools"]["state"] == "action"
    assert steps["jailbreak"]["state"] == "pending"

    # Activated iPad 2 on iOS 9.3.5, no Cydia yet -> Carbon guidance.
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(
        _flow_status(), tools=missing_tools)}
    assert steps["device"]["state"] == "done"
    assert steps["activation"]["state"] == "done"
    assert steps["tools"]["state"] == "action" and "PlumeSign" in steps["tools"]["detail"]
    assert steps["jailbreak"]["state"] == "action"
    assert "http://carbon.sep.lol/" in steps["jailbreak"]["detail"]
    assert steps["untether"]["state"] == "pending"
    assert steps["openssh"]["state"] == "pending"

    # Activation check can mark Mode B inactive.
    act = {"lockdown_activation_state": "Unactivated", "should_hactivate": False,
           "effective_activated": False}
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(
        _flow_status(), activation=act, tools=tools_ok)}
    assert steps["activation"]["state"] == "action"
    assert "ShouldHactivate=false" in steps["activation"]["detail"]

    # Cydia present, untether missing -> iocaste Cydia guidance; tools complete.
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(
        _flow_status(cydia_installed=True, apps_detected=["cydia"]), tools=tools_ok)}
    assert steps["tools"]["state"] == "done"
    assert steps["jailbreak"]["state"] == "done"
    assert steps["untether"]["state"] == "action"
    assert "iocaste untether" in steps["untether"]["detail"]
    assert aj.IOCASTE_META["repo"] in steps["untether"]["detail"]
    assert steps["openssh"]["state"] == "action"
    assert steps["tweak"]["state"] == "pending"

    # Untether installed but SSH not yet reachable -> OpenSSH action.
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(
        _flow_status(cydia_installed=True, apps_detected=["cydia"],
                     untether_detected="iocaste"), tools=tools_ok)}
    assert steps["untether"]["state"] == "done"
    assert steps["openssh"]["state"] == "action"
    assert "OpenSSH" in steps["openssh"]["detail"]

    # SSH reachable -> tweak install action.
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(
        _flow_status(cydia_installed=True, apps_detected=["cydia"],
                     untether_detected="iocaste", ssh_reachable=True), tools=tools_ok)}
    assert steps["openssh"]["state"] == "done"
    assert steps["tweak"]["state"] == "action"

    # Everything complete including pinned tweak.
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(
        _flow_status(cydia_installed=True, apps_detected=["cydia"],
                     untether_detected="iocaste", ssh_reachable=True,
                     cydia_tweak_installed=True), tools=tools_ok)}
    assert all(step["state"] == "done" for step in steps.values())


def test_jailbreak_tools_inventory_includes_dopamine(tmp_path, monkeypatch):
    inv = aj.jailbreak_tools_inventory(tmp_path)
    assert inv["dopamine_cached"]["ok"] is False and inv["dopamine_ready"] is False

    data = b"fake-dopamine-ipa"
    monkeypatch.setitem(aj.DOPAMINE_META, "size", len(data))
    monkeypatch.setitem(aj.DOPAMINE_META, "sha256", hashlib.sha256(data).hexdigest())
    path = tmp_path / aj.DOPAMINE_META["dest_dir"] / aj.DOPAMINE_META["filename"]
    path.parent.mkdir(parents=True)
    path.write_bytes(data)
    inv2 = aj.jailbreak_tools_inventory(tmp_path)
    assert inv2["dopamine_cached"]["ok"] is True and inv2["dopamine_ready"] is True
    assert inv2["dopamine_cached"]["path"] == str(path)


def test_build_jailbreak_flow_steps_dopamine(tmp_path):
    info = {"ProductType": "iPhone12,1", "ProductVersion": "16.5", "BuildVersion": "20F66",
            "ActivationState": "Activated"}
    status = {
        "info": info, "plan": aj.plan_jailbreak(info), "ssh_port": 2222,
        "ssh_reachable": False, "artifacts": {}, "packages": [],
        "apps_detected": [], "cydia_installed": False, "cydia_tweak_installed": False,
        "untether_detected": "", "dopamine_detected": False, "jailbroken": False,
    }
    missing = aj.jailbreak_tools_inventory(tmp_path / "missing")
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(status, tools=missing)}
    assert len(steps) == 7
    assert steps["activation"]["title"] == "Activation" and steps["activation"]["state"] == "done"
    assert "Mode B" in steps["activation"]["detail"]
    assert steps["tools"]["state"] == "action" and "Dopamine" in steps["tools"]["detail"]
    assert steps["jailbreak"]["state"] == "action" and "Sideload Dopamine" in steps["jailbreak"]["detail"]
    assert steps["untether"]["state"] == "pending"
    assert "Semi-untethered" in steps["untether"]["title"]
    assert steps["openssh"]["state"] == "pending"
    assert steps["tweak"]["title"] == "Rootless tweaks" and steps["tweak"]["state"] == "pending"

    tools_ok = {"dopamine_cached": {"ok": True}, "all_ready": True}
    status_app = dict(status, apps_detected=["dopamine"])
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(status_app, tools=tools_ok)}
    assert steps["tools"]["state"] == "done"
    assert steps["jailbreak"]["state"] == "action" and "Dopamine app detected" in steps["jailbreak"]["detail"]

    status_active = dict(status_app, dopamine_detected=True,
                         artifacts={"/var/jb": True, "/usr/sbin/sshd": True})
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(status_active, tools=tools_ok)}
    assert steps["jailbreak"]["state"] == "done"
    assert steps["untether"]["state"] == "done"
    assert steps["openssh"]["state"] == "action" and "Sileo/Zebra" in steps["openssh"]["detail"]
    assert steps["tweak"]["state"] == "pending"

    status_ssh = dict(status_active, ssh_reachable=True)
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(status_ssh, tools=tools_ok)}
    assert steps["openssh"]["state"] == "done"
    assert steps["tweak"]["state"] == "pending"

    # Unactivated device: no Mode B requirement for iOS 15+ Dopamine.
    unact_info = dict(info, ActivationState="Unactivated")
    unact = dict(status, info=unact_info, plan=aj.plan_jailbreak(unact_info))
    steps = {s["id"]: s for s in aj.build_jailbreak_flow_steps(unact, tools=tools_ok)}
    assert steps["activation"]["state"] == "action" and "Mode B" in steps["activation"]["detail"]


def test_inspect_ipa_signed_unsigned_and_arch(tmp_path):
    signed = make_ipa(tmp_path / "signed.ipa", signed=True, arch="armv7")
    meta = aj.inspect_ipa(signed)
    assert meta["valid"] and meta["bundle_id"] == "com.example.demo"
    assert meta["signed"] and meta["has_code_signature"] and meta["has_provisioning_profile"]
    assert meta["architectures"] == ["armv7"]
    assert meta["bundle_version"] == "1.2" and meta["size"] > 0

    unsigned = make_ipa(tmp_path / "unsigned.ipa", signed=False, arch="arm64")
    meta2 = aj.inspect_ipa(unsigned)
    assert not meta2["signed"] and not meta2["has_code_signature"]
    assert meta2["architectures"] == ["arm64"]

    bad = tmp_path / "bad.ipa"
    bad.write_bytes(b"not a zip")
    with pytest.raises(aj.JailbreakError):
        aj.inspect_ipa(bad)
    with pytest.raises(aj.JailbreakError):
        aj.inspect_ipa(tmp_path / "missing.ipa")


def test_inspect_deb_metadata(tmp_path):
    assert aj.detect_jailbreak_apps(
        "CFBundleIdentifier, CFBundleVersion, CFBundleDisplayName\n"
        "com.saurik.Cydia, \"1.1.36\", \"Cydia\"\n"
        "com.koutsie.melder, \"1.0\", \"Melder\"\n"
        "com.lukezgd.everpwnage.GJ93G6R3BD, \"1\", \"EverPwnage\"\n"
    ) == ["cydia", "melder", "everpwnage_app"]
    assert aj.detect_jailbreak_apps(
        "CFBundleIdentifier\ncom.opa334.Dopamine\n"
    ) == ["dopamine"]
    assert aj.detect_jailbreak_apps("com.example.app, \"1\", \"Demo\"\n") == []
    deb = make_deb(tmp_path / "tweak.deb", package="com.lukezgd.cydiawebviewmodifier",
                   version="1.0", arch="iphoneos-arm")
    meta = aj.inspect_deb(deb)
    assert meta["valid"] and meta["package"] == "com.lukezgd.cydiawebviewmodifier"
    assert meta["version"] == "1.0" and meta["architecture"] == "iphoneos-arm"
    bad = tmp_path / "bad.deb"
    bad.write_bytes(b"not ar")
    with pytest.raises(aj.JailbreakError):
        aj.inspect_deb(bad)


def test_download_verified_and_cached(tmp_path, monkeypatch):
    data = b"verified payload bytes"
    sha = hashlib.sha256(data).hexdigest()
    calls = []

    class Resp:
        def __init__(self, payload):
            self._io = io.BytesIO(payload)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):
            return self._io.read(n)

    def fake_urlopen(url, timeout=0):
        calls.append((url, timeout))
        return Resp(data)

    monkeypatch.setattr(aj, "urlopen", fake_urlopen)
    dest = tmp_path / "tool.bin"
    meta = aj.download_verified("https://example.invalid/tool", dest, sha, len(data))
    assert meta["sha256"] == sha and dest.read_bytes() == data and len(calls) == 1

    cached = aj.ensure_download("https://example.invalid/tool", dest, sha, len(data))
    assert cached["cached"] is True and len(calls) == 1

    with pytest.raises(aj.JailbreakError):
        aj.download_verified("https://example.invalid/bad", tmp_path / "bad.bin", "0" * 64, len(data))
    assert not (tmp_path / "bad.bin").exists()
    with pytest.raises(aj.JailbreakError):
        aj.download_verified("https://example.invalid/bad2", tmp_path / "bad2.bin", sha, len(data) + 1)


def test_extract_primepwn_zip_verification_and_traversal(tmp_path):
    def zip_with(names):
        p = tmp_path / "fake.zip"
        with zipfile.ZipFile(p, "w") as zf:
            for n in names:
                zf.writestr(n, b"data-" + n.encode())
        return p

    good = zip_with(["primepwn.exe", "dll.dll"])
    expected = {
        "primepwn.exe": (hashlib.sha256(b"data-primepwn.exe").hexdigest(), len(b"data-primepwn.exe")),
        "dll.dll": (hashlib.sha256(b"data-dll.dll").hexdigest(), len(b"data-dll.dll")),
    }
    out = tmp_path / "out"
    files = aj.extract_primepwn_zip(good, out, expected_files=expected)
    assert {f["name"] for f in files} == {"primepwn.exe", "dll.dll"}
    assert (out / "primepwn.exe").read_bytes() == b"data-primepwn.exe"

    bad_hash = {"primepwn.exe": ("0" * 64, 5), "dll.dll": expected["dll.dll"]}
    with pytest.raises(aj.JailbreakError):
        aj.extract_primepwn_zip(good, tmp_path / "out2", expected_files=bad_hash)

    traversal = zip_with(["../evil.exe"])
    with pytest.raises(aj.JailbreakError):
        aj.extract_primepwn_zip(traversal, tmp_path / "out3", expected_files={})

    tool = tmp_path / "tool.bin"
    tool.write_bytes(b"abc")
    ok, msg = aj.verify_pinned_file(tool, hashlib.sha256(b"abc").hexdigest(), 3, "tool")
    assert ok and "verified" in msg
    ok2, msg2 = aj.verify_pinned_file(tool, "0" * 64, 3, "tool")
    assert not ok2 and "hash pinning" in msg2
    ok3, msg3 = aj.verify_pinned_file(tmp_path / "missing.bin", "0" * 64, 3, "tool")
    assert not ok3 and "not found" in msg3
