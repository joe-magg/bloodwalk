#!/usr/bin/env python3
"""Samples for linux_arm_zimage, android_bootimg, uboot. Stdlib only, deterministic. Each file name starts with
the format it belongs to (tests/formats.toml)."""
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def put(name, data):
    assert len(data) < 256 * 1024, (name, len(data))
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


def prefix(n, fill=0xAA):
    return bytes([fill]) * n


# ------------------------------------------------------- linux_arm_zimage
ZIMAGE_NOP_LE = 0xE1A00000
ZIMAGE_NOP_BE = 0x0000A0E1
ZIMAGE_MAGICS = (b"\x18\x28\x6f\x01", b"\x01\x6f\x28\x18")


def zimage(start=0, nops=(ZIMAGE_NOP_LE,) * 8, magic=0, magic_bytes=None,
           tail=b"\xaa" * 12, truncate=None):
    hdr = bytearray(36)
    for i, nop in enumerate(nops):
        struct.pack_into("<I", hdr, i * 4, nop)
    if magic_bytes is None:
        magic_bytes = ZIMAGE_MAGICS[magic]
    data = prefix(start) + bytes(hdr) + magic_bytes + tail
    if truncate is not None:
        data = data[:truncate]
    return data


put("linux_arm_zimage_le.bin", zimage())
put("linux_arm_zimage_be.bin", zimage(nops=(ZIMAGE_NOP_BE,) * 8, magic=1))
put("linux_arm_zimage_le_embedded.bin", zimage(start=17, magic=1))
put("linux_arm_zimage_be_embedded.bin", zimage(start=9, magic=0,
                                                nops=(ZIMAGE_NOP_BE,) * 8))
put("linux_arm_zimage_nop_diff.bin",
    zimage(nops=(ZIMAGE_NOP_LE,) * 3 + (ZIMAGE_NOP_LE + 1,) +
                   (ZIMAGE_NOP_LE,) * 4))
put("linux_arm_zimage_nop_unknown.bin",
    zimage(nops=(0xE1A00001,) * 8))
put("linux_arm_zimage_nop_zero.bin", zimage(nops=(0,) * 8))
put("linux_arm_zimage_bad_magic.bin",
    zimage(magic_bytes=b"\x18\x28\x6f\x02"))
put("linux_arm_zimage_magic_too_early.bin",
    ZIMAGE_MAGICS[0] + zimage()[:32])
put("linux_arm_zimage_magic_at_35.bin",
    b"\xAA" * 35 + ZIMAGE_MAGICS[0] + bytes(32))
put("linux_arm_zimage_truncated_magic.bin", zimage(truncate=39))


# ----------------------------------------------------------- android_bootimg
def android_bootimg(start=0, kernel_size=0x1000, kernel_load=0x8000,
                    ramdisk_size=0x2000, ramdisk_load=0x10000000,
                    magic=b"ANDROID!", tail=b"", truncate=None):
    body = magic + struct.pack("<IIII", kernel_size, kernel_load,
                               ramdisk_size, ramdisk_load)
    data = prefix(start) + body + tail
    if truncate is not None:
        data = data[:truncate]
    return data


put("android_bootimg_ok.bin", android_bootimg(tail=b"\xcc" * 8))
put("android_bootimg_embedded.bin", android_bootimg(start=9, tail=b"\xdd" * 4))
put("android_bootimg_max_fields.bin",
    android_bootimg(kernel_size=0xFFFFFFFF, kernel_load=0xFFFFFFFF,
                    ramdisk_size=0xFFFFFFFF, ramdisk_load=0xFFFFFFFF))
put("android_bootimg_zero_fields.bin",
    android_bootimg(kernel_size=0, kernel_load=0, ramdisk_size=0,
                    ramdisk_load=0))
put("android_bootimg_embedded_max.bin",
    android_bootimg(start=21, kernel_size=0xFFFFFFFF,
                    kernel_load=0xDEADBEEF, ramdisk_size=0xFFFFFFFF,
                    ramdisk_load=0xCAFEBABE))
put("android_bootimg_bad_magic.bin", android_bootimg(magic=b"ANDROID?"))
put("android_bootimg_wrong_case.bin", android_bootimg(magic=b"android!"))
put("android_bootimg_truncated_23.bin", android_bootimg(truncate=23))
put("android_bootimg_truncated_16.bin", android_bootimg(truncate=16))
put("android_bootimg_embedded_truncated.bin",
    android_bootimg(start=9, truncate=9 + 23))
put("android_bootimg_magic_only.bin", prefix(5) + b"ANDROID!")


# ------------------------------------------------------------------- uboot
def uboot(start=0, version=b"2020.04", nul=True, tail=b"", magic=b"U-Boot "):
    data = prefix(start) + magic + version
    if nul:
        data += b"\x00"
    return data + tail


put("uboot_ok.bin", uboot(tail=b"\xcc" * 4))
put("uboot_embedded.bin", uboot(start=12, version=b"2018.01", tail=b"\xaa" * 3))
put("uboot_single_digit.bin", uboot(version=b"0"))
put("uboot_no_nul_eof.bin", uboot(version=b"1.2", nul=False))
put("uboot_long_ascii.bin", uboot(version=b"2" + b"A" * 120))
put("uboot_unicode.bin", uboot(version=b"2" + ("é" * 110).encode("utf-8")))
put("uboot_non_digit.bin", uboot(version=b"A2020"))
put("uboot_below_zero.bin", uboot(version=b"/2020"))
put("uboot_above_nine.bin", uboot(version=b":2020"))
put("uboot_empty_version.bin", uboot(version=b""))
put("uboot_no_version_eof.bin", uboot(version=b"", nul=False))
put("uboot_invalid_utf8.bin", uboot(version=b"2\xff\xfe"))
put("uboot_invalid_utf8_eof.bin", uboot(version=b"2\xff", nul=False))
put("uboot_bad_magic.bin", uboot(version=b"2020", magic=b"U-Bootx"))
put("uboot_truncated_magic.bin", b"U-Boot")

print(f"generated boot samples in {OUT}")
