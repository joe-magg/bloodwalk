#!/usr/bin/env python3
"""Generate small deterministic samples for the vendor signature group.

Usage: vendor.py OUTDIR
Covers tplink, tplink_rtos, jboot_arm, jboot_stag, jboot_sch2, binhdr, rtk,
autel (including extraction payloads), and cfe.
"""
import os
import struct
import sys
import zlib


def u16le(v):
    return struct.pack("<H", v)


def u32le(v):
    return struct.pack("<I", v)


def u16be(v):
    return struct.pack(">H", v)


def u32be(v):
    return struct.pack(">I", v)


def pad(n, fill=0xEE):
    return bytes([fill]) * n


# ---------------------------------------------------------------- tplink

TPLINK_MAGIC = (
    b"\x01\x00\x00\x00TP-LINK Technologies\x00\x00\x00\x00ver. 1.0"
)


def tplink_header(reserved=(0, 0, 0, 0), load=0x8000ABCD, entry=0xDEADBEEF):
    b = bytearray(512)
    b[: len(TPLINK_MAGIC)] = TPLINK_MAGIC
    base = 0x40
    struct.pack_into("<I", b, base + 8, reserved[0])
    struct.pack_into("<I", b, base + 28, reserved[1])
    struct.pack_into("<I", b, base + 48, reserved[2])
    struct.pack_into("<I", b, base + 52, load)
    struct.pack_into("<I", b, base + 56, entry)
    struct.pack_into("<I", b, base + 94, reserved[3])
    return bytes(b)


# ----------------------------------------------------------- tplink_rtos

def tplink_rtos_header(
    magic2=0x494D4730, data_size=0x1234, model=0xC123, major=0x0A, minor=0x1F
):
    b = bytearray(32)
    b[0:4] = b"\x00\x14\x2f\xc0"
    struct.pack_into(">I", b, 20, magic2)
    struct.pack_into(">I", b, 24, data_size)
    struct.pack_into(">H", b, 28, model)
    b[30] = major
    b[31] = minor
    return bytes(b)


# -------------------------------------------------------------- jboot_arm

def jboot_arm_header(
    version=2,
    reserved1=0,
    reserved2=0,
    reserved3=0,
    reserved4=0,
    reserved5=0,
    reserved6=0,
    reserved7=0,
    reserved8=0,
    lpvs=1,
    mbz=0,
    header_id=0x4842,
):
    b = bytearray(80)
    b[0:10] = b"arm-rom-01"
    struct.pack_into("<HH", b, 12, 0x1234, 0x5678)  # drange, image_checksum
    struct.pack_into("<I", b, 16, reserved1)
    struct.pack_into("<I", b, 20, reserved2)
    struct.pack_into("<H", b, 24, reserved3)
    b[26] = lpvs
    b[27] = mbz
    struct.pack_into("<I", b, 28, 0x01020304)  # timestamp
    struct.pack_into("<I", b, 32, 0x1A2B)      # erase_start
    struct.pack_into("<I", b, 36, 0xBC)        # erase_size
    struct.pack_into("<I", b, 40, 0xF0)        # data_start
    struct.pack_into("<I", b, 44, 0xDEAD)      # data_size
    struct.pack_into("<I", b, 48, reserved4)
    struct.pack_into("<I", b, 52, reserved5)
    struct.pack_into("<I", b, 56, reserved6)
    struct.pack_into("<I", b, 60, reserved7)
    struct.pack_into("<H", b, 64, header_id)
    struct.pack_into("<H", b, 66, version)
    struct.pack_into("<H", b, 68, reserved8)
    return bytes(b)


# ------------------------------------------------------------- jboot_stag

def jboot_stag(cmark=0xFF, ident=0x04, magic=0x2B24, image_size=32, tail=4):
    b = bytearray(16 + image_size + tail)
    b[0] = cmark
    b[1] = ident
    struct.pack_into("<H", b, 2, magic)
    struct.pack_into("<I", b, 4, 0x12345678)
    struct.pack_into("<I", b, 8, image_size)
    struct.pack_into("<H", b, 12, 0x1111)
    struct.pack_into("<H", b, 14, 0x2222)
    return bytes(b)


# -------------------------------------------------------------- jboot_sch2

def jboot_sch2(
    compression=2,
    version=2,
    header_size=40,
    magic=b"\x24\x21",
    kernel=b"\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f",
    header_crc=None,
    kernel_crc=None,
    tail=0,
    corrupt_header_crc=False,
    corrupt_kernel_crc=False,
    corrupt_kernel_byte=False,
):
    k = bytes(kernel)
    if corrupt_kernel_byte and len(k) > 0:
        k2 = bytearray(k)
        k2[0] ^= 1
        k = bytes(k2)
    if kernel_crc is None:
        kernel_crc = zlib.crc32(k) & 0xFFFFFFFF
    if corrupt_kernel_crc:
        kernel_crc ^= 1

    h = bytearray(40)
    h[0:2] = magic
    h[2] = compression
    h[3] = version
    struct.pack_into("<I", h, 4, 0x1A2B3C)    # ram_entry_address
    struct.pack_into("<I", h, 8, len(k))      # kernel_image_size
    struct.pack_into("<I", h, 12, kernel_crc)  # kernel_image_crc
    struct.pack_into("<I", h, 16, 0x44332211)  # ram_start_address
    struct.pack_into("<I", h, 20, 0x88776655)  # rootfs_flash_address
    struct.pack_into("<I", h, 24, 0x01000000)  # rootfs_size
    struct.pack_into("<I", h, 28, 0xDDCCBBAA)  # rootfs_crc
    struct.pack_into("<H", h, 36, header_size)
    struct.pack_into("<H", h, 38, 4)          # cmd_line_size
    if header_crc is None:
        tmp = bytearray(h)
        tmp[32:36] = b"\x00\x00\x00\x00"
        header_crc = zlib.crc32(tmp) & 0xFFFFFFFF
    if corrupt_header_crc:
        header_crc ^= 1
    struct.pack_into("<I", h, 32, header_crc)
    return bytes(h) + k + pad(tail)


# ----------------------------------------------------------------- binhdr

def binhdr_header(
    board=b"ABCD",
    reserved1=0,
    major=2,
    minor=5,
    magic=b"U2ND",
    hw=2,
    reserved2=0,
    reserved3=0,
):
    b = bytearray(30)
    b[0:4] = board
    struct.pack_into("<I", b, 4, reserved1)
    struct.pack_into("<I", b, 8, 0x12345678)
    b[12] = major
    b[13] = minor
    b[14:18] = magic
    b[18] = hw
    b[19:22] = struct.pack("<I", reserved2)[:3]
    struct.pack_into("<Q", b, 22, reserved3)
    return bytes(b)


# -------------------------------------------------------------------- rtk

def rtk(image_size, header_field=28, payload=8):
    b = bytearray(32 + payload)
    b[0:4] = b"RTK0"
    struct.pack_into("<I", b, 4, image_size)
    struct.pack_into("<I", b, 16, header_field)
    return bytes(b)


# ------------------------------------------------------------------ autel

# Decode lookup table from binwalk 3.1.0 extractors/autel.rs:
# decoded = ((encoded + adds[i]) ^ xors[i]) & 0xff, index resets each block.
AUTEL_ADDS = bytes.fromhex(
    "36603bbf2d601b982c7673d20d1b148b1c1113e014910e0c12111df6731c9b"
    "0c1f141b8e601291170d0d17131b53929112600d9f6014141b09600d9f608e"
    "1f9b07e0141b1c1113604cd0504e601b188c60110ce00e11970e10600d9b14"
    "1d17181b0a608c0e1110900b0d60110c601c1b1b12601f600d17e01b8e1b18"
    "0c60540e1b0a9b09113860520d1b148b1c9113767314910e0c92111d601c1b"
    "8c1f941b0e531211170d0d97931b60139f0e19118e101b0ee0110ce01c1b0d"
    "0b601b1ee0921f1d608c1f188c601b1d1f9a0e1b8c121760150e11090c9b12"
    "601b941d17189b0a601c0e1f1c121f0c0d601f600d1b12171a1b9c604fd34c"
    "4d4bceb6603bbfad"
)
AUTEL_XORS = bytes.fromhex(
    "9381c10082908100b48d8100a485c000a685c100a100c184a18cc000b284"
    "0084a588c100a4850084a594c184b2890000a694c100a681c184a094c000"
    "b400c100a600c084a095c184a400c084a090c100b28dc100a18d0084a589"
    "c100a18dc084b285c000b485c000a38dc084b28dc084828dc184b58cc100"
    "a600c084b785c084b28c0084a085c084a089c100a100c084a5840084a700"
    "c184b090c100b400c084a089c184a5910000b289c100a094c100b488c100"
    "b2900084a08dc184a58c0000a581c000a1910084a58cc000a1910084a78c"
    "8184a589c100a18dc000b285c000b485c0848281c184b490c184a08dc184"
    "b58cc100a68d0084a085000081850000"
)
assert len(AUTEL_ADDS) == 256 and len(AUTEL_XORS) == 256


def autel_encode(plain):
    out = bytearray()
    for start in range(0, len(plain), 256):
        block = plain[start : start + 256]
        for j, p in enumerate(block):
            enc = (((p ^ AUTEL_XORS[j]) - AUTEL_ADDS[j]) & 0xFF)
            out.append(enc)
    return bytes(out)


def autel_header(data_size, header_size=32, copyright=b"Copyright Autel"):
    b = bytearray(32)
    b[0:8] = b"ECC0101\x00"
    struct.pack_into("<I", b, 8, data_size)
    struct.pack_into("<I", b, 12, header_size)
    b[16 : 16 + len(copyright)] = copyright
    return bytes(b)


# ------------------------------------------------------------------- stuff

def main():
    if len(sys.argv) != 2:
        sys.exit("usage: vendor.py OUTDIR")
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)

    files = {}

    # TP-Link firmware header
    tl = tplink_header()
    files["tplink_off0.bin"] = tl
    files["tplink_off17.bin"] = pad(17, 0xAA) + tl
    files["tplink_zero_hex.bin"] = tplink_header(load=0, entry=9)
    files["tplink_reserved1.bin"] = tplink_header(reserved=(1, 0, 0, 0))
    files["tplink_reserved2.bin"] = tplink_header(reserved=(0, 1, 0, 0))
    files["tplink_reserved3.bin"] = tplink_header(reserved=(0, 0, 1, 0))
    files["tplink_reserved4.bin"] = tplink_header(reserved=(0, 0, 0, 1))
    files["tplink_trunc511.bin"] = tl[:511]
    files["tplink_bad_magic.bin"] = b"\x02" + tl[1:]

    # TP-Link RTOS firmware header
    tr = tplink_rtos_header()
    files["tplink_rtos_off0.bin"] = tr
    files["tplink_rtos_off11.bin"] = pad(11, 0x99) + tr
    files["tplink_rtos_bad_magic2.bin"] = tplink_rtos_header(magic2=0x494D4731)
    files["tplink_rtos_trunc31.bin"] = tr[:31]
    files["tplink_rtos_zero.bin"] = tplink_rtos_header(
        data_size=0, model=0, major=0, minor=0
    )
    files["tplink_rtos_size_max.bin"] = tplink_rtos_header(
        data_size=0xFFFFFFFF
    )

    # JBOOT ARM header
    ja = jboot_arm_header()
    files["jboot_arm_off0.bin"] = ja
    files["jboot_arm_off13.bin"] = pad(13, 0xEE) + ja
    files["jboot_arm_reserved1.bin"] = jboot_arm_header(reserved1=1)
    files["jboot_arm_reserved2.bin"] = jboot_arm_header(reserved2=1)
    files["jboot_arm_reserved3.bin"] = jboot_arm_header(reserved3=1)
    files["jboot_arm_reserved4.bin"] = jboot_arm_header(reserved4=1)
    files["jboot_arm_reserved8.bin"] = jboot_arm_header(reserved8=1)
    files["jboot_arm_lpvs2.bin"] = jboot_arm_header(lpvs=2)
    files["jboot_arm_mbz1.bin"] = jboot_arm_header(mbz=1)
    files["jboot_arm_header_id.bin"] = jboot_arm_header(header_id=0x4843)
    files["jboot_arm_version1.bin"] = jboot_arm_header(version=1)
    files["jboot_arm_version3.bin"] = jboot_arm_header(version=3)
    files["jboot_arm_version4.bin"] = jboot_arm_header(version=4)
    files["jboot_arm_version5.bin"] = jboot_arm_header(version=5)
    files["jboot_arm_trunc79.bin"] = ja[:79]
    # Magic pattern below MAGIC_OFFSET (48): oracle and port must both reject.
    files["jboot_arm_underflow_off0.bin"] = (
        b"\x00" * 16 + b"\x42\x48" + pad(62, 0xEE)
    )
    files["jboot_arm_underflow_off47.bin"] = (
        pad(47, 0xEE) + b"\x00" * 16 + b"\x42\x48" + pad(80, 0xEE)
    )

    # JBOOT STAG header
    st_f = jboot_stag(cmark=0xFF, ident=0x04)
    st_u = jboot_stag(cmark=0x04, ident=0x04)
    files["jboot_stag_factory_off0.bin"] = st_f
    files["jboot_stag_factory_off9.bin"] = pad(9, 0xEE) + st_f
    files["jboot_stag_sysupgrade_off3.bin"] = pad(3, 0xEE) + st_u
    files["jboot_stag_small16.bin"] = jboot_stag(image_size=16, tail=4)
    files["jboot_stag_small15.bin"] = jboot_stag(image_size=15, tail=4)
    files["jboot_stag_boundary.bin"] = jboot_stag(image_size=32, tail=0)
    files["jboot_stag_trunc15.bin"] = st_f[:15]
    files["jboot_stag_bad_magic.bin"] = (
        b"\x05" + st_f[1:]
    )

    # JBOOT SCH2 header
    k = bytes(range(0x10, 0x20))
    for comp in range(4):
        s = jboot_sch2(compression=comp, kernel=k, tail=3)
        files[f"jboot_sch2_comp{comp}_off0.bin"] = s
        files[f"jboot_sch2_comp{comp}_off7.bin"] = pad(7, 0xEE) + s
    files["jboot_sch2_bad_version.bin"] = jboot_sch2(version=1, kernel=k)
    files["jboot_sch2_bad_hsize.bin"] = jboot_sch2(header_size=41, kernel=k)
    files["jboot_sch2_bad_comp.bin"] = jboot_sch2(
        compression=4, magic=b"\x24\x21", kernel=k
    )
    files["jboot_sch2_bad_hcrc.bin"] = jboot_sch2(
        kernel=k, corrupt_header_crc=True
    )
    files["jboot_sch2_bad_kcrc.bin"] = jboot_sch2(
        kernel=k, corrupt_kernel_crc=True
    )
    files["jboot_sch2_bad_kdata.bin"] = jboot_sch2(
        kernel=k, corrupt_kernel_byte=True
    )
    files["jboot_sch2_trunc_header.bin"] = jboot_sch2(kernel=k)[:39]
    files["jboot_sch2_trunc_kernel.bin"] = jboot_sch2(kernel=k)[:-5]
    files["jboot_sch2_zero_kernel.bin"] = jboot_sch2(kernel=b"")

    # BIN header
    bh = binhdr_header()
    files["binhdr_off0.bin"] = bh
    files["binhdr_off5.bin"] = pad(5, 0xEE) + bh
    files["binhdr_hw0.bin"] = binhdr_header(hw=0)
    files["binhdr_hw3.bin"] = binhdr_header(hw=3)
    files["binhdr_reserved1.bin"] = binhdr_header(reserved1=1)
    files["binhdr_reserved2.bin"] = binhdr_header(reserved2=1)
    files["binhdr_reserved3.bin"] = binhdr_header(reserved3=1)
    files["binhdr_hw4.bin"] = binhdr_header(hw=4)
    files["binhdr_board_nul.bin"] = binhdr_header(board=b"A\x00CD")
    files["binhdr_board_utf8.bin"] = binhdr_header(board=b"A\xffCD")
    files["binhdr_trunc29.bin"] = bh[:29]
    files["binhdr_underflow_magic_at_13.bin"] = (
        pad(13, 0xEE) + b"U2ND" + pad(26, 0xEE)
    )
    files["binhdr_underflow_magic_at_0.bin"] = b"U2ND" + pad(26, 0xEE)

    # RTK header (short at offset 0 unless -a)
    files["rtk_off0.bin"] = rtk(image_size=40)
    files["rtk_embedded_off16.bin"] = pad(16, 0xEE) + rtk(image_size=40)
    files["rtk_bad_size_minus1.bin"] = rtk(image_size=39)
    files["rtk_bad_size_plus1.bin"] = rtk(image_size=41)
    files["rtk_trunc31.bin"] = rtk(image_size=40)[:31]
    files["rtk_only_magic.bin"] = b"RTK0"
    files["rtk_field_size.bin"] = rtk(image_size=40, header_field=100)

    # Autel obfuscated firmware
    plain300 = bytes((i * 7 + 3) & 0xFF for i in range(300))
    enc300 = autel_encode(plain300)
    aut = autel_header(len(enc300)) + enc300
    files["autel_off0.bin"] = aut
    files["autel_off4.bin"] = pad(4, 0xEE) + aut
    plain20 = b"Autel sample payload!"
    enc20 = autel_encode(plain20)
    files["autel_small_off2.bin"] = pad(2, 0xEE) + autel_header(len(enc20)) + enc20
    files["autel_bad_hsize31.bin"] = autel_header(1, header_size=31) + b"A"
    files["autel_bad_hsize33.bin"] = autel_header(1, header_size=33) + b"A"
    files["autel_bad_copyright.bin"] = autel_header(1, copyright=b"Copyright Autem") + b"A"
    files["autel_bad_copyright_long.bin"] = autel_header(
        1, copyright=b"Copyright AutelX") + b"A"
    files["autel_trunc_header31.bin"] = autel_header(1)[:31]
    files["autel_trunc_payload.bin"] = autel_header(300) + enc300[:100]
    files["autel_zero_payload.bin"] = autel_header(0)

    # CFE bootloader
    cfe = b"CFE1CFE1"
    files["cfe_magic_at_28.bin"] = pad(28, 0xAA) + cfe
    files["cfe_magic_at_35.bin"] = pad(35, 0xAA) + cfe
    files["cfe_magic_at_27.bin"] = pad(27, 0xAA) + cfe
    files["cfe_magic_at_0.bin"] = cfe + pad(20, 0xAA)
    files["cfe_magic_at_28_tail.bin"] = pad(28, 0xAA) + cfe + pad(13, 0x55)
    files["cfe_magic_at_4_trunc.bin"] = pad(4, 0xAA) + cfe[:4]

    for name in sorted(files):
        data = files[name]
        assert 0 < len(data) < 256 * 1024, (name, len(data))
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
