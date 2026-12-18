from turboflash.device.adb import parse_adb_devices
from turboflash.device.apple import normalize_hex, parse_irecovery_output, parse_udid_list
from turboflash.device.fastboot import parse_fastboot_devices, parse_fastboot_getvar
from turboflash.plugins.apple import extract_pwnd, resolve_product
from turboflash.plugins.samsung import parse_at_response
from turboflash.usb.writer import parse_usb_disks_json


def test_parse_at_response_devconinfo():
    raw = (
        "\r\nAT+DEVCONINFO\r\n"
        "+DEVCONINFO: MN:SM-A725F,VER:A725FXXSBFYC1,CSC:EUX,IMEI:123456789012345\r\n"
        "\r\nOK\r\n"
    )
    parsed = parse_at_response(raw)
    assert parsed["Model"] == "SM-A725F"
    assert parsed["Software"] == "A725FXXSBFYC1"
    assert parsed["Product"] == "EUX"
    assert parsed["IMEI"] == "123456789012345"


def test_parse_at_response_simple_lines_and_ignores_echo():
    raw = "AT\r\nOK\r\nMN: SM-G991B\r\nSN: R5CTEST123\r\nUNIQ_ID: 2C05211F\r\n"
    parsed = parse_at_response(raw)
    assert parsed == {"Model": "SM-G991B", "Serial": "R5CTEST123", "UniqueId": "2C05211F"}


def test_parse_adb_devices():
    text = (
        "* daemon not running; starting now at tcp:5037\n"
        "List of devices attached\n"
        "R5CTEST123\tdevice product:o1sxxx model:SM_G991B device:o1s transport_id:1\n"
        "0x112233\tunauthorized usb:1-1 transport_id:2\n"
        "0123456789abcdef\tsideload\n"
    )
    devs = parse_adb_devices(text)
    assert [d.serial for d in devs] == ["R5CTEST123", "0x112233", "0123456789abcdef"]
    assert devs[0].state == "device"
    assert devs[0].model == "SM_G991B"
    assert devs[0].product == "o1sxxx"
    assert devs[1].state == "unauthorized"
    assert devs[2].state == "sideload"


def test_parse_fastboot_devices_and_getvar():
    assert parse_fastboot_devices("abc123\tfastboot\nxyz\tfastbootd\n") == ["abc123", "xyz"]
    raw = (
        "(bootloader) product: lisa\n"
        "(bootloader) serialno: 0xABC\n"
        "(bootloader) current-slot: a\n"
        "(bootloader) unlocked: no\n"
        "all: Done\n"
        "Finished. Total time: 0.031s\n"
    )
    parsed = parse_fastboot_getvar(raw)
    assert parsed["product"] == "lisa"
    assert parsed["serialno"] == "0xABC"
    assert parsed["unlocked"] == "no"
    assert "Finished. Total time" not in parsed


def test_parse_irecovery_output():
    raw = (
        "CPID: 7000\n"
        "CPRV: 11\n"
        "BDID: 0C\n"
        "ECID: 00142CA92008A426\n"
        "PRODUCT: iPhone7,2\n"
        "MODEL: n61ap\n"
        "PWND: [gaster]\n"
        "MODE: DFU\n"
    )
    info = parse_irecovery_output(raw)
    assert info["CPID"] == "0x7000"
    assert info["ECID"] == "0x00142CA92008A426"
    assert info["PRODUCT"] == "iPhone7,2"
    assert info["MODEL"] == "n61ap"
    assert info["MODE"] == "DFU"
    assert parse_irecovery_output("ERROR: Unable to connect to device") == {}


def test_udid_list_and_normalization():
    assert parse_udid_list("00008101-001A2B3C4D5E001E\nNo device found\n") == ["00008101-001A2B3C4D5E001E"]
    assert normalize_hex("7000") == "0x7000"
    assert normalize_hex("0x8960") == "0x8960"
    assert normalize_hex("bogus") == "bogus"


def test_pwnd_and_product_resolution():
    assert extract_pwnd("USB\\VID_05AC&PID_1227\\CPID:7000&PWND:[gaster]&ECID:123")
    assert not extract_pwnd("USB\\VID_05AC&PID_1227\\CPID:7000&ECID:123")
    assert resolve_product({"PRODUCT": "iPhone7,2"}) == "iPhone7,2"
    assert resolve_product({"MODEL": "j85ap"}) == "iPad4,4"
    assert resolve_product({"CPID": "0x7000"}) == "iPhone7,2"
    assert resolve_product({"CPID": "0x8960"}) == ""  # ambiguous between three iPad mini 2 variants
    assert resolve_product({"MODEL": "j85ap"}, requested="iPad4,4") == "iPad4,4"


def test_parse_usb_disks_json_single_and_array():
    single = '{"number": 1, "model": "USB Disk", "serial": "ABC", "size_bytes": 1000, "bus_type": "USB", "is_system": false, "is_boot": false, "volumes": ["E:"], "pnp_device_id": "USB\\\\VID_1", "interface_type": "USB"}'
    disks = parse_usb_disks_json(single)
    assert len(disks) == 1 and disks[0].number == 1 and disks[0].volumes == ["E:"]
    assert parse_usb_disks_json("[]") == []
    assert parse_usb_disks_json("") == []
