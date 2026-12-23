"""Apple SoC table used by the native checkm8/unlock flow.

Offsets, CPIDs and checkm8 vulnerability flags are ported from the
tr4mpass chip database (`include/device/chip_db_table*.h`), which in
turn sources its exploit offsets from gaster (github.com/0x7ff/gaster).
The A12+ rows are intentionally non-vulnerable placeholders used only for
marketing/chip-name reporting.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ChipInfo:
    cpid: int
    name: str
    marketing: str
    checkm8_vulnerable: int = 0
    config_large_leak: int = 0
    config_overwrite_pad: int = 0
    config_hole: int = 0
    insecure_memory_base: int = 0
    patch_addr: int = 0
    memcpy_addr: int = 0
    aes_crypto_cmd: int = 0
    boot_tramp_end: int = 0
    gUSBSerialNumber: int = 0
    dfu_handle_request: int = 0
    usb_core_do_transfer: int = 0
    dfu_handle_bus_reset: int = 0
    handle_interface_request: int = 0
    usb_create_string_descriptor: int = 0
    usb_serial_number_string_descriptor: int = 0
    ttbr0_addr: int = 0
    tlbi: int = 0
    nop_gadget: int = 0
    ret_gadget: int = 0
    func_gadget: int = 0
    write_ttbr0: int = 0
    ttbr0_vrom_off: int = 0
    ttbr0_sram_off: int = 0
    payload_dest_armv7: int = 0


CHIP_TABLE: tuple[ChipInfo, ...] = (
    ChipInfo(
        cpid=0x8950,
        name='A6',
        marketing='iPhone 5 / iPhone 5c',
        checkm8_vulnerable=0x1,
        config_large_leak=0x293,
        config_overwrite_pad=0x640,
        insecure_memory_base=0x10000000,
        memcpy_addr=0x9acc,
        aes_crypto_cmd=0x7301,
        gUSBSerialNumber=0x10061f80,
        dfu_handle_request=0x10061a24,
        usb_core_do_transfer=0x7621,
        dfu_handle_bus_reset=0x10061a3c,
        handle_interface_request=0x8161,
        usb_create_string_descriptor=0x7c55,
        usb_serial_number_string_descriptor=0x100600d8,
        payload_dest_armv7=0x10079800,
    ),
    ChipInfo(
        cpid=0x8955,
        name='A6X',
        marketing='iPad (4th gen)',
        checkm8_vulnerable=0x1,
        config_large_leak=0x293,
        config_overwrite_pad=0x640,
        insecure_memory_base=0x10000000,
        memcpy_addr=0x9b0c,
        aes_crypto_cmd=0x7341,
        gUSBSerialNumber=0x10061f80,
        dfu_handle_request=0x10061a24,
        usb_core_do_transfer=0x7661,
        dfu_handle_bus_reset=0x10061a3c,
        handle_interface_request=0x81a1,
        usb_create_string_descriptor=0x7c95,
        usb_serial_number_string_descriptor=0x100600d8,
        payload_dest_armv7=0x10079800,
    ),
    ChipInfo(
        cpid=0x8947,
        name='S5L8947',
        marketing='Apple TV 3rd gen (rev A) (A5 Rev B)',
        checkm8_vulnerable=0x1,
        config_large_leak=0x272,
        config_overwrite_pad=0x660,
        insecure_memory_base=0x34000000,
        memcpy_addr=0x9a3c,
        aes_crypto_cmd=0x7061,
        gUSBSerialNumber=0x3402ddf8,
        dfu_handle_request=0x3402d92c,
        usb_core_do_transfer=0x79ed,
        dfu_handle_bus_reset=0x3402d944,
        handle_interface_request=0x7bc9,
        usb_create_string_descriptor=0x72a9,
        usb_serial_number_string_descriptor=0x3402c2da,
        payload_dest_armv7=0x34039800,
    ),
    ChipInfo(
        cpid=0x7002,
        name='S1P',
        marketing='Apple Watch Series 1 / Series 2',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x500,
        insecure_memory_base=0x46018000,
        memcpy_addr=0x89f4,
        aes_crypto_cmd=0x6341,
        gUSBSerialNumber=0x46005958,
        dfu_handle_request=0x46005898,
        usb_core_do_transfer=0x6e59,
        dfu_handle_bus_reset=0x460058b0,
        handle_interface_request=0x7081,
        usb_create_string_descriptor=0x6745,
        usb_serial_number_string_descriptor=0x4600034a,
        payload_dest_armv7=0x46007800,
    ),
    ChipInfo(
        cpid=0x8002,
        name='S1P/S2/T1',
        marketing='Watch Series 1/2 / MacBook Pro Touch Bar (T1)',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x5c0,
        config_hole=0x5,
        insecure_memory_base=0x48818000,
        memcpy_addr=0xb6f8,
        aes_crypto_cmd=0x86dd,
        gUSBSerialNumber=0x48802ab8,
        dfu_handle_request=0x48806344,
        usb_core_do_transfer=0x9411,
        dfu_handle_bus_reset=0x4880635c,
        handle_interface_request=0x95f1,
        usb_create_string_descriptor=0x8ca5,
        usb_serial_number_string_descriptor=0x4880037a,
        payload_dest_armv7=0x48806e00,
    ),
    ChipInfo(
        cpid=0x8004,
        name='S3',
        marketing='Apple Watch Series 3',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x5c0,
        config_hole=0x5,
        insecure_memory_base=0x48818000,
        memcpy_addr=0xa884,
        aes_crypto_cmd=0x786d,
        gUSBSerialNumber=0x48802ae8,
        dfu_handle_request=0x48806384,
        usb_core_do_transfer=0x85a1,
        dfu_handle_bus_reset=0x4880639c,
        handle_interface_request=0x877d,
        usb_create_string_descriptor=0x7e35,
        usb_serial_number_string_descriptor=0x488003ca,
        payload_dest_armv7=0x48806e00,
    ),
    ChipInfo(
        cpid=0x8960,
        name='A7',
        marketing='iPhone 5s / iPad Air / iPad mini 2 / iPad mini 3',
        checkm8_vulnerable=0x1,
        config_large_leak=0x1f00,
        config_overwrite_pad=0x5c0,
        insecure_memory_base=0x180380000,
        patch_addr=0x100005ce0,
        memcpy_addr=0x10000ed50,
        aes_crypto_cmd=0x10000b9a8,
        boot_tramp_end=0x1800e1000,
        gUSBSerialNumber=0x180086cdc,
        dfu_handle_request=0x180086c70,
        usb_core_do_transfer=0x10000cc78,
        dfu_handle_bus_reset=0x180086ca0,
        handle_interface_request=0x10000cfb4,
        usb_create_string_descriptor=0x10000bfec,
        usb_serial_number_string_descriptor=0x180080562,
    ),
    ChipInfo(
        cpid=0x7000,
        name='A8',
        marketing='iPod touch 6G / iPad mini 4',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x500,
        insecure_memory_base=0x180380000,
        patch_addr=0x100007e98,
        memcpy_addr=0x100010e70,
        aes_crypto_cmd=0x10000da90,
        boot_tramp_end=0x1800e1000,
        gUSBSerialNumber=0x1800888c8,
        dfu_handle_request=0x180088878,
        usb_core_do_transfer=0x10000ebb4,
        dfu_handle_bus_reset=0x180088898,
        handle_interface_request=0x10000eee4,
        usb_create_string_descriptor=0x10000e074,
        usb_serial_number_string_descriptor=0x18008062a,
    ),
    ChipInfo(
        cpid=0x7001,
        name='A8X',
        marketing='iPad Air 2',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x500,
        insecure_memory_base=0x180380000,
        patch_addr=0x10000ad04,
        memcpy_addr=0x100013f10,
        aes_crypto_cmd=0x100010a90,
        boot_tramp_end=0x1800e1000,
        gUSBSerialNumber=0x180088e48,
        dfu_handle_request=0x180088df8,
        usb_core_do_transfer=0x100011bb4,
        dfu_handle_bus_reset=0x180088e18,
        handle_interface_request=0x100011ee4,
        usb_create_string_descriptor=0x100011074,
        usb_serial_number_string_descriptor=0x180080c2a,
    ),
    ChipInfo(
        cpid=0x8000,
        name='A9',
        marketing='iPhone 6s / 6s Plus / SE (Samsung 14 nm, APL0898)',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x500,
        insecure_memory_base=0x180380000,
        patch_addr=0x10000812c,
        memcpy_addr=0x100011030,
        aes_crypto_cmd=0x10000daa0,
        boot_tramp_end=0x1800e1000,
        gUSBSerialNumber=0x180087958,
        dfu_handle_request=0x1800878f8,
        usb_core_do_transfer=0x10000ee78,
        dfu_handle_bus_reset=0x180087928,
        handle_interface_request=0x10000f1b0,
        usb_create_string_descriptor=0x10000e354,
        usb_serial_number_string_descriptor=0x1800807da,
        ttbr0_addr=0x1800c8000,
        ttbr0_vrom_off=0x400,
    ),
    ChipInfo(
        cpid=0x8003,
        name='A9',
        marketing='iPhone 6s / 6s Plus / SE (TSMC 16 nm, APL1022)',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x500,
        insecure_memory_base=0x180380000,
        patch_addr=0x10000812c,
        memcpy_addr=0x100011030,
        aes_crypto_cmd=0x10000daa0,
        boot_tramp_end=0x1800e1000,
        gUSBSerialNumber=0x180087958,
        dfu_handle_request=0x1800878f8,
        usb_core_do_transfer=0x10000ee78,
        dfu_handle_bus_reset=0x180087928,
        handle_interface_request=0x10000f1b0,
        usb_create_string_descriptor=0x10000e354,
        usb_serial_number_string_descriptor=0x1800807da,
        ttbr0_addr=0x1800c8000,
        ttbr0_vrom_off=0x400,
    ),
    ChipInfo(
        cpid=0x8001,
        name='A9X',
        marketing='iPad Pro (1st gen)',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x5c0,
        config_hole=0x6,
        insecure_memory_base=0x180000000,
        patch_addr=0x100007668,
        memcpy_addr=0x1000106f0,
        aes_crypto_cmd=0x10000c9d4,
        boot_tramp_end=0x180044000,
        gUSBSerialNumber=0x180047578,
        dfu_handle_request=0x18004c378,
        usb_core_do_transfer=0x10000dda4,
        dfu_handle_bus_reset=0x18004c3a8,
        handle_interface_request=0x10000e0b4,
        usb_create_string_descriptor=0x10000d280,
        usb_serial_number_string_descriptor=0x18004486a,
        ttbr0_addr=0x180050000,
        tlbi=0x100000404,
        nop_gadget=0x10000cd60,
        ret_gadget=0x100000118,
        func_gadget=0x10000cd40,
        write_ttbr0=0x1000003b4,
        ttbr0_vrom_off=0x400,
        ttbr0_sram_off=0x600,
    ),
    ChipInfo(
        cpid=0x8010,
        name='A10',
        marketing='iPhone 7/7+ / iPod touch 7 / iPad 6 / iPad 7',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x5c0,
        config_hole=0x5,
        insecure_memory_base=0x1800b0000,
        patch_addr=0x1000074ac,
        memcpy_addr=0x100010730,
        aes_crypto_cmd=0x10000c8f4,
        boot_tramp_end=0x1800b0000,
        gUSBSerialNumber=0x180083cf8,
        dfu_handle_request=0x180088b48,
        usb_core_do_transfer=0x10000dc98,
        dfu_handle_bus_reset=0x180088b78,
        handle_interface_request=0x10000dfb8,
        usb_create_string_descriptor=0x10000d150,
        usb_serial_number_string_descriptor=0x1800805da,
        ttbr0_addr=0x1800a0000,
        tlbi=0x100000434,
        nop_gadget=0x10000cc6c,
        ret_gadget=0x10000015c,
        func_gadget=0x10000cc4c,
        write_ttbr0=0x1000003e4,
        ttbr0_vrom_off=0x400,
        ttbr0_sram_off=0x600,
    ),
    ChipInfo(
        cpid=0x8011,
        name='A10X',
        marketing='iPad Pro 10.5" / iPad Pro 12.9" (2nd gen) / Apple TV 4K',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x540,
        config_hole=0x6,
        insecure_memory_base=0x1800b0000,
        patch_addr=0x100007630,
        memcpy_addr=0x100010950,
        aes_crypto_cmd=0x10000c994,
        boot_tramp_end=0x1800b0000,
        gUSBSerialNumber=0x180083d28,
        dfu_handle_request=0x180088a58,
        usb_core_do_transfer=0x10000dd64,
        dfu_handle_bus_reset=0x180088a88,
        handle_interface_request=0x10000e08c,
        usb_create_string_descriptor=0x10000d234,
        usb_serial_number_string_descriptor=0x18008062a,
        ttbr0_addr=0x1800a0000,
        tlbi=0x100000444,
        nop_gadget=0x10000cd0c,
        ret_gadget=0x100000148,
        func_gadget=0x10000ccec,
        write_ttbr0=0x1000003f4,
        ttbr0_vrom_off=0x400,
        ttbr0_sram_off=0x600,
    ),
    ChipInfo(
        cpid=0x8015,
        name='A11',
        marketing='iPhone 8 / iPhone 8 Plus / iPhone X',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x540,
        config_hole=0x6,
        insecure_memory_base=0x18001c000,
        patch_addr=0x10000624c,
        memcpy_addr=0x10000e9d0,
        aes_crypto_cmd=0x100009e9c,
        boot_tramp_end=0x18001c000,
        gUSBSerialNumber=0x180003a78,
        dfu_handle_request=0x180008638,
        usb_core_do_transfer=0x10000b9a8,
        dfu_handle_bus_reset=0x180008668,
        handle_interface_request=0x10000bccc,
        usb_create_string_descriptor=0x10000ae80,
        usb_serial_number_string_descriptor=0x1800008fa,
        ttbr0_addr=0x18000c000,
        tlbi=0x1000004ac,
        nop_gadget=0x10000a9c4,
        ret_gadget=0x100000148,
        func_gadget=0x10000a9ac,
        write_ttbr0=0x10000045c,
        ttbr0_vrom_off=0x400,
        ttbr0_sram_off=0x600,
    ),
    ChipInfo(
        cpid=0x8012,
        name='T2',
        marketing='Apple T2 Security Chip',
        checkm8_vulnerable=0x1,
        config_overwrite_pad=0x540,
        config_hole=0x6,
        insecure_memory_base=0x18001c000,
        patch_addr=0x100004854,
        memcpy_addr=0x10000ea30,
        aes_crypto_cmd=0x1000082ac,
        boot_tramp_end=0x18001c000,
        gUSBSerialNumber=0x180003af8,
        dfu_handle_request=0x180008b08,
        usb_core_do_transfer=0x10000bd20,
        dfu_handle_bus_reset=0x180008b38,
        handle_interface_request=0x10000bffc,
        usb_create_string_descriptor=0x10000b1cc,
        usb_serial_number_string_descriptor=0x18000082a,
        ttbr0_addr=0x18000c000,
        tlbi=0x100000494,
        nop_gadget=0x100008db8,
        ret_gadget=0x10000012c,
        func_gadget=0x100008da0,
        write_ttbr0=0x100000444,
        ttbr0_vrom_off=0x400,
        ttbr0_sram_off=0x600,
    ),
    ChipInfo(
        cpid=0x8020,
        name='A12',
        marketing='iPhone XS / iPhone XR',
    ),
    ChipInfo(
        cpid=0x8027,
        name='A12Z',
        marketing='iPad Pro (4th gen)',
    ),
    ChipInfo(
        cpid=0x8030,
        name='A13',
        marketing='iPhone 11 / iPhone 11 Pro',
    ),
    ChipInfo(
        cpid=0x8101,
        name='A14',
        marketing='iPhone 12 / iPad Air (4th gen)',
    ),
    ChipInfo(
        cpid=0x8103,
        name='M1',
        marketing='iPad Pro (5th gen) / MacBook (M1)',
    ),
    ChipInfo(
        cpid=0x8110,
        name='A15',
        marketing='iPhone 13 / iPhone SE (3rd gen)',
    ),
    ChipInfo(
        cpid=0x8112,
        name='M2',
        marketing='iPad Pro (6th gen) / MacBook (M2)',
    ),
    ChipInfo(
        cpid=0x8120,
        name='A16',
        marketing='iPhone 14 Pro / iPhone 14 Pro Max',
    ),
    ChipInfo(
        cpid=0x8130,
        name='A17P',
        marketing='iPhone 15 Pro / iPhone 15 Pro Max',
    ),
)

_BY_CPID: dict[int, ChipInfo] = {chip.cpid: chip for chip in CHIP_TABLE}


def chip_lookup(cpid: int) -> ChipInfo | None:
    """Return the chip row for *cpid* (None when unknown)."""
    try:
        return _BY_CPID.get(int(cpid))
    except (TypeError, ValueError):
        return None


def chip_lookup_hex(value: str | int) -> ChipInfo | None:
    """Lookup accepting ints, "0x8015" or bare hex strings."""
    if isinstance(value, str):
        text = value.strip().lower().removeprefix('0x')
        if not text:
            return None
        try:
            return chip_lookup(int(text, 16))
        except ValueError:
            return None
    return chip_lookup(value)


def chip_name(cpid: int) -> str:
    chip = chip_lookup(cpid)
    return chip.name if chip else "Unknown"


def chip_is_checkm8_vulnerable(cpid: int) -> bool:
    chip = chip_lookup(cpid)
    return bool(chip and chip.checkm8_vulnerable)


# 32-bit ARMv7 payload family (gaster CPID_IS_ARMV7).
ARMV7_CPIDS: frozenset[int] = frozenset({
    0x8947, 0x7002, 0x8002, 0x8004, 0x8950, 0x8955,
})


def is_armv7_cpid(cpid: int) -> bool:
    return int(cpid) in ARMV7_CPIDS


def uses_payload_a9(cpid: int) -> bool:
    """A9 (0x8000) and A9X (0x8003) payload header family."""
    return int(cpid) in (0x8000, 0x8003)
