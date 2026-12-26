#!/usr/bin/env python3
"""Generate deterministic fixtures for the platform signature group.

Usage: platform.py OUTDIR
Covers uefi_pi_volume, uefi_capsule, pchrom, qnx_ifs, dtb, android_sparse,
wince, srecord and srecord_generic, with valid files at offset 0 and embedded,
plus files just past each rejection rule. Standard library only.
"""
import os
import struct
import sys


def write(out, name, data):
    p = os.path.join(out, name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)


def prefix(n, b=0xA5):
    return bytes([b]) * n


# ---------------------------------------------------------------- UEFI volume
def uefi_volume(base=0, volume_size=160, header_size=24, revision=2,
                reserved=0, header_crc=0x1A2B, magic_field=0x11223344,
                actual_len=None, magic_at=40):
    end = base + (volume_size if actual_len is None else actual_len)
    buf = bytearray(prefix(end))
    struct.pack_into("<QIIHHHBB", buf, base,
                     volume_size, magic_field, 0, header_size,
                     header_crc, 0, reserved, revision)
    if magic_at + 4 <= len(buf):
        buf[base + magic_at:base + magic_at + 4] = b"_FVH"
    else:
        buf += b"_FVH"
    return bytes(buf)


def uefi_capsule(guid, off=0, extra=8, header_size=28, total_size=None,
                 flags=0, truncate_to=None):
    avail = 28 + extra
    if total_size is None:
        total_size = avail
    body = bytearray(guid)
    body += struct.pack("<III", header_size, flags, total_size)
    body += bytes([0x55]) * extra
    buf = prefix(off) + bytes(body)
    if truncate_to is not None:
        buf = buf[:truncate_to]
    return buf


GUIDS = [
    bytes([0xBD, 0x86, 0x66, 0x3B, 0x76, 0x0D, 0x30, 0x40,
           0xB7, 0x0E, 0xB5, 0x51, 0x9E, 0x2F, 0xC5, 0xA0]),
    bytes([0x8B, 0xA6, 0x3C, 0x4A, 0x23, 0x77, 0xFB, 0x48,
           0x80, 0x3D, 0x57, 0x8C, 0xC1, 0xFE, 0xC4, 0x4D]),
    bytes([0xB9, 0x82, 0x91, 0x53, 0xB5, 0xAB, 0x91, 0x43,
           0xB6, 0x9A, 0xE3, 0xA9, 0x43, 0xF7, 0x2F, 0xCC]),
]


# -------------------------------------------------------------------- PCH ROM
def pchrom_header(base=0, r0=0, fcba=3, nc=0, frba=4, magic_at=16):
    buf = bytearray(prefix(base + 24))
    struct.pack_into("<I", buf, base, r0)
    buf[base + magic_at:base + magic_at + 4] = bytes([0x5A, 0xA5, 0xF0, 0x0F])
    buf[base + magic_at + 4] = fcba
    buf[base + magic_at + 5] = nc
    struct.pack_into("<H", buf, base + magic_at + 6, frba)
    return buf


# -------------------------------------------------------------------- QNX IFS
def qnx(base=0, stored_size=64, tail=16, flags1=0x5A, flags2=0,
        header_size=64, machine=0x1234, zero0=0, zero1=0, zero2=0, zero3=0,
        version=1):
    buf = bytearray(prefix(base + 64 + tail, 0x55))
    for i in range(64):
        buf[base + i] = 0
    buf[base:base + 6] = bytes([0xEB, 0x7E, 0xFF, 0x00]) + struct.pack("<H", version)
    buf[base + 6] = flags1
    buf[base + 7] = flags2
    struct.pack_into("<HH", buf, base + 8, header_size, machine)
    struct.pack_into("<I", buf, base + 12, 0x11223344)
    struct.pack_into("<I", buf, base + 36, stored_size)
    struct.pack_into("<H", buf, base + 48, 0)
    struct.pack_into("<H", buf, base + 50, zero0)
    struct.pack_into("<III", buf, base + 52, zero1, zero2, zero3)
    return bytes(buf)


# ----------------------------------------------------------------------- DTB
def dtb(base=0, total_size=56, struct_offset=40, strings_offset=48,
        mem_offset=40, version=17, compat=16, cpu_id=0x12345678,
        strings_size=8, struct_size=8, tail=0):
    end = base + 64 + tail
    buf = bytearray(prefix(end, 0x55))
    struct.pack_into(">IIIIIIIIII", buf, base,
                     0xD00DFEED, total_size, struct_offset, strings_offset,
                     mem_offset, version, compat, cpu_id, strings_size,
                     struct_size)
    return bytes(buf)


FDT_BEGIN = 1
FDT_END = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_EOF = 9


def fdt_tree(entries, base=0, total_size=None, fill=0x55):
    """Build a device tree blob from explicit FDT tokens.

    entries: ("begin", name), ("end",), ("prop", name, data), ("nop",),
    ("eof",). Names are raw bytes/str and may contain '/', '..' or be empty.
    """
    st = bytearray()
    ss = bytearray()
    for e in entries:
        if e[0] == "begin":
            nb = e[1].encode() if isinstance(e[1], str) else e[1]
            st += struct.pack(">I", FDT_BEGIN) + nb + b"\0"
            st += b"\0" * ((-(len(nb) + 1)) % 4)
        elif e[0] == "end":
            st += struct.pack(">I", FDT_END)
        elif e[0] == "nop":
            st += struct.pack(">I", FDT_NOP)
        elif e[0] == "eof":
            st += struct.pack(">I", FDT_EOF)
        elif e[0] == "prop":
            nb = e[1].encode() if isinstance(e[1], str) else e[1]
            data = e[2] if len(e) > 2 else b""
            noff = len(ss)
            ss += nb + b"\0"
            st += struct.pack(">III", FDT_PROP, len(data), noff)
            st += data + b"\0" * ((-len(data)) % 4)
    struct_offset = 48
    strings_offset = struct_offset + len(st)
    real_total = strings_offset + len(ss)
    total = real_total if total_size is None else total_size
    b = bytearray(prefix(base, fill))
    b += struct.pack(">IIIIIIIIII", 0xD00DFEED, total, struct_offset,
                     strings_offset, 40, 17, 16, 0x12345678,
                     len(ss), len(st))
    b += bytes(8)
    b += st
    b += ss
    return bytes(b)


# -------------------------------------------------------------------- WinCE
def wince(base=0, blocks=None, base_addr=0x10000, image_size=0x2000,
          eof_size=0, eof_checksum=0, tail=0):
    if blocks is None:
        blocks = [(base_addr + k, bytes([0xA0 + k]) * 4, 0x1000 + k)
                  for k in range(6)]
    total = 15 + sum(12 + len(d) for _, d, _ in blocks) + 12 + tail
    buf = bytearray(prefix(base + total))
    buf[base:base + 7] = b"B000FF\n"
    struct.pack_into("<II", buf, base + 7, base_addr, image_size)
    pos = base + 15
    for addr, data, csum in blocks:
        struct.pack_into("<III", buf, pos, addr, len(data), csum)
        pos += 12
        buf[pos:pos + len(data)] = data
        pos += len(data)
    struct.pack_into("<III", buf, pos, 0, eof_size, eof_checksum)
    pos += 12
    if tail:
        buf[pos:pos + tail] = bytes([0xCC]) * tail
    return bytes(buf)


# ----------------------------------------------------------- Android sparse
SPARSE_RAW = 0xCAC1
SPARSE_FILL = 0xCAC2
SPARSE_DONT = 0xCAC3
SPARSE_CRC = 0xCAC4


def sparse(base=0, block_size=4, block_count=0, total_chunks=0,
           chunks=(), major=1, minor=0, header_size=28, chunk_header_size=12,
           magic=b"\x3A\xFF\x26\xED", truncate_header=None, tail=b""):
    hdr = struct.pack("<IHHHHIIII", 0, major, minor, header_size,
                      chunk_header_size, block_size, block_count,
                      total_chunks, 0)
    hdr = magic + hdr[4:]
    body = bytearray()
    for ctype, reserved, blocks, total_size, payload in chunks:
        body += struct.pack("<HHII", ctype, reserved, blocks, total_size)
        body += payload
    data = prefix(base) + hdr + bytes(body) + tail
    if truncate_header is not None:
        data = data[:base + truncate_header]
    return data


# ------------------------------------------------------------------- SREC
SREC_MAGIC = b"S00600004844521B"


def srec_records(footer=b"S9030000FC", eol=b"\n", data_line=None):
    if data_line is None:
        data_line = b"S1070000DEADBEEFC0"
    return (SREC_MAGIC + eol + data_line + eol + footer + eol)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: platform.py OUTDIR")
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)

    # ---- UEFI PI volume
    write(out, "uefi_pi/valid_base0.bin", uefi_volume(base=0, volume_size=160,
          header_crc=0x1A2B, revision=2))
    write(out, "uefi_pi/valid_embedded.bin", uefi_volume(base=13, volume_size=160,
          header_crc=0xBEEF, revision=2))
    write(out, "uefi_pi/valid_crc_and_magic_field_ignored.bin",
          uefi_volume(base=4, volume_size=160, revision=2, header_crc=0x0000,
                      magic_field=0xDEADBEEF))
    write(out, "uefi_pi/valid_header_size_zero.bin",
          uefi_volume(base=0, volume_size=160, header_size=0, revision=2))
    write(out, "uefi_pi/valid_revision1.bin",
          uefi_volume(base=0, volume_size=160, header_crc=0xCAFE, revision=1))
    write(out, "uefi_pi/valid_revision1_embedded.bin",
          uefi_volume(base=11, volume_size=160, revision=1))
    write(out, "uefi_pi/reject_rev0.bin", uefi_volume(base=0, revision=0))
    write(out, "uefi_pi/reject_rev3.bin", uefi_volume(base=0, revision=3))
    write(out, "uefi_pi/reject_reserved.bin", uefi_volume(base=0, reserved=1))
    write(out, "uefi_pi/reject_header_eq_volume.bin",
          uefi_volume(base=0, volume_size=160, header_size=160))
    write(out, "uefi_pi/reject_header_gt_volume.bin",
          uefi_volume(base=0, volume_size=160, header_size=200))
    write(out, "uefi_pi/reject_volume_beyond_eof.bin",
          uefi_volume(base=8, volume_size=160, actual_len=100))
    write(out, "uefi_pi/reject_volume_huge_ce.bin",
          uefi_volume(base=100, volume_size=0xFFFFFFFFFFFFFFCE,
                      header_size=72, actual_len=100))
    write(out, "uefi_pi/reject_volume_huge_8000.bin",
          uefi_volume(base=100, volume_size=0x8000000000000000,
                      header_size=72, actual_len=100))
    write(out, "uefi_pi/reject_magic_too_early.bin",
          uefi_volume(base=0, volume_size=160, magic_at=20))
    write(out, "uefi_pi/reject_magic_at_39.bin",
          uefi_volume(base=0, volume_size=160, magic_at=39, actual_len=160))

    # ---- UEFI capsule
    write(out, "uefi_capsule/valid_guid0_base0.bin",
          uefi_capsule(GUIDS[0], off=0, extra=8, header_size=28))
    write(out, "uefi_capsule/valid_guid1_embedded.bin",
          uefi_capsule(GUIDS[1], off=17, extra=20, header_size=28))
    write(out, "uefi_capsule/valid_guid2_embedded.bin",
          uefi_capsule(GUIDS[2], off=5, extra=12, header_size=28))
    write(out, "uefi_capsule/valid_header_size_27.bin",
          uefi_capsule(GUIDS[0], off=0, extra=12, header_size=27))
    write(out, "uefi_capsule/reject_total_lt_available.bin",
          uefi_capsule(GUIDS[0], off=16, extra=100, header_size=28, total_size=36))
    write(out, "uefi_capsule/reject_total_gt_available.bin",
          uefi_capsule(GUIDS[0], off=16, extra=8, header_size=28, total_size=40))
    write(out, "uefi_capsule/reject_header_eq_total.bin",
          uefi_capsule(GUIDS[0], off=16, extra=8, header_size=36, total_size=36))
    write(out, "uefi_capsule/reject_header_gt_total.bin",
          uefi_capsule(GUIDS[0], off=16, extra=8, header_size=40, total_size=36))
    write(out, "uefi_capsule/reject_truncated.bin",
          uefi_capsule(GUIDS[0], off=16, extra=8, header_size=28,
                       truncate_to=16 + 27))
    write(out, "uefi_capsule/reject_unregistered_guid.bin",
          uefi_capsule(bytes([0x00]) + GUIDS[0][1:], off=0, extra=8))

    # ---- PCH ROM
    # Non-zero region entry wraps base > limit, yet limit (0x1010000) beats
    # the flmagic entry's 0x1000000; reported size = 16 + 0x1010000.
    pch = pchrom_header(base=0, r0=0x10001FFF, fcba=3, nc=0, frba=4)
    pch_size = 16 + ((((0x10001FFF & 0x1FFF0000) >> 4) | 0xFFFF) + 1)
    pch_path = os.path.join(out, "pchrom", "valid_wrap_region.bin")
    os.makedirs(os.path.dirname(pch_path), exist_ok=True)
    with open(pch_path, "wb") as f:
        f.write(pch)
        f.truncate(pch_size)
    for name, hdr in [("valid_embedded.bin", pchrom_header(base=0x100)),
                      ("valid_nc1.bin", pchrom_header(nc=1))]:
        pch_path = os.path.join(out, "pchrom", name)
        with open(pch_path, "wb") as f:
            f.write(bytes(hdr))
            f.truncate(len(hdr) - 8 + 0x1000000)
    write(out, "pchrom/reject_fcba.bin", bytes(pchrom_header(fcba=4)))
    write(out, "pchrom/reject_nc.bin", bytes(pchrom_header(nc=2)))
    write(out, "pchrom/reject_frba.bin", bytes(pchrom_header(frba=5)))
    early = bytearray(prefix(64))
    early[8:12] = bytes([0x5A, 0xA5, 0xF0, 0x0F])
    early[12] = 3
    early[14:16] = struct.pack("<H", 4)
    write(out, "pchrom/reject_magic_too_early.bin", bytes(early))
    at15 = bytearray(prefix(64))
    at15[15:19] = bytes([0x5A, 0xA5, 0xF0, 0x0F])
    at15[19] = 3
    at15[21:23] = struct.pack("<H", 4)
    write(out, "pchrom/reject_magic_at_15.bin", bytes(at15))
    write(out, "pchrom/reject_truncated_header.bin",
          bytes(pchrom_header())[:16 + 7])

    # ---- QNX IFS
    write(out, "qnx/valid_base0.bin", qnx(base=0, stored_size=64, tail=16))
    write(out, "qnx/valid_embedded.bin", qnx(base=13, stored_size=32, tail=8))
    write(out, "qnx/valid_stored_eq_remaining.bin",
          qnx(base=4, stored_size=72, tail=8))
    write(out, "qnx/valid_stored_zero.bin",
          qnx(base=0, stored_size=0, tail=0))
    write(out, "qnx/valid_flags1_ignored.bin",
          qnx(base=0, stored_size=64, flags1=0xFF, header_size=0, machine=0))
    write(out, "qnx/reject_flags2.bin", qnx(base=0, stored_size=64, flags2=1))
    write(out, "qnx/reject_zero0.bin", qnx(base=0, stored_size=64, zero0=1))
    write(out, "qnx/reject_zero1.bin", qnx(base=0, stored_size=64, zero1=1))
    write(out, "qnx/reject_zero2.bin", qnx(base=0, stored_size=64, zero2=1))
    write(out, "qnx/reject_zero3.bin", qnx(base=0, stored_size=64, zero3=1))
    write(out, "qnx/reject_stored_gt_remaining.bin",
          qnx(base=4, stored_size=73, tail=8))
    write(out, "qnx/reject_truncated_header.bin",
          qnx(base=0, stored_size=64, tail=0)[:63])
    write(out, "qnx/reject_bad_version.bin",
          qnx(base=0, stored_size=64, version=2))

    # ---- DTB
    write(out, "dtb/valid_base0.bin", dtb(base=0))
    write(out, "dtb/valid_embedded.bin",
          dtb(base=19, total_size=72, struct_offset=56, strings_offset=64,
              mem_offset=40, strings_size=8, struct_size=8, tail=0))
    write(out, "dtb/valid_offset_42_bitwise.bin",
          dtb(base=8, total_size=56, struct_offset=42, strings_offset=46,
              mem_offset=40, strings_size=4, struct_size=4, tail=0))
    write(out, "dtb/valid_total_beyond_file.bin",
          dtb(base=0, total_size=1000, tail=0))
    write(out, "dtb/reject_version.bin", dtb(base=0, version=16))
    write(out, "dtb/reject_compat.bin", dtb(base=0, compat=15))
    write(out, "dtb/reject_struct_align_44.bin",
          dtb(base=0, struct_offset=44, strings_offset=48))
    write(out, "dtb/reject_mem_align_44.bin", dtb(base=0, mem_offset=44))
    write(out, "dtb/reject_mem_below40.bin", dtb(base=0, mem_offset=32))
    write(out, "dtb/reject_struct_below40.bin",
          dtb(base=0, struct_offset=32, strings_offset=48))
    write(out, "dtb/reject_strings_below40.bin", dtb(base=0, strings_offset=36))
    write(out, "dtb/reject_struct_end_beyond.bin",
          dtb(base=0, struct_size=40, strings_size=8))
    write(out, "dtb/reject_strings_end_beyond.bin",
          dtb(base=0, strings_size=16, struct_size=8))
    write(out, "dtb/reject_truncated_header.bin", dtb(base=4)[:4 + 39])

    # Valid trees with nested nodes, empty properties, NOPs and repeated names.
    basic = [
        ("begin", ""),
        ("prop", "model", b"test\0"),
        ("prop", "empty", b""),
        ("prop", "four", b"ABCD"),
        ("nop",),
        ("begin", "cpus"),
        ("begin", "cpu@0"),
        ("prop", "reg", b"\x00\x00\x00\x01"),
        ("end",),
        ("end",),
        ("end",),
        ("eof",),
    ]
    write(out, "dtb/tree_basic.bin", fdt_tree(basic))
    write(out, "dtb/tree_basic_embedded.bin", fdt_tree(basic, base=37))
    write(out, "dtb/tree_basic_embshort.bin", fdt_tree(basic, base=3))

    deep_entries = [("begin", "")]
    for i in range(40):
        deep_entries.append(("begin", f"n{i}"))
        deep_entries.append(("nop",))
    deep_entries.append(("prop", "leaf", b"deep data\n"))
    for i in range(41):
        deep_entries.append(("end",))
    deep_entries.append(("eof",))
    write(out, "dtb/tree_deep.bin", fdt_tree(deep_entries))

    deeper = [("begin", "")]
    for i in range(1030):
        deeper.append(("begin", "n"))
    deeper.append(("prop", "leaf", b"deep"))
    for i in range(1031):
        deeper.append(("end",))
    deeper.append(("eof",))
    write(out, "dtb/tree_deeper.bin", fdt_tree(deeper))

    repeats = [
        ("begin", ""),
        ("begin", "dup"),
        ("prop", "one", b"1"),
        ("end",),
        ("begin", "dup"),
        ("prop", "two", b"22"),
        ("prop", "zero", b""),
        ("end",),
        ("begin", "empty_name"),
        ("begin", ""),
        ("prop", "under_empty", b"ok"),
        ("end",),
        ("end",),
        ("nop",),
        ("nop",),
        ("end",),
        ("eof",),
    ]
    write(out, "dtb/tree_repeated_names.bin", fdt_tree(repeats))

    weird = [
        ("begin", ""),
        ("begin", "a/b"),
        ("prop", "../esc", b"escaped"),
        ("end",),
        ("begin", ".."),
        ("prop", "up", b"parent"),
        ("end",),
        ("begin", "a"),
        ("prop", "b/c", b"slash"),
        ("end",),
        ("begin", "/abs"),
        ("prop", "p", b"abs"),
        ("end",),
        ("begin", "x/../../out"),
        ("prop", "q", b"out"),
        ("end",),
        ("prop", "emptyname", b"e"),
        ("end",),
        ("eof",),
    ]
    write(out, "dtb/tree_weird_names.bin", fdt_tree(weird))

    # Trees that scan as DTB but fail extraction: duplicate property, empty
    # property name, missing EOF, unknown token, and total_size too short.
    dup = [
        ("begin", ""),
        ("prop", "dup", b"a"),
        ("prop", "dup", b"b"),
        ("end",),
        ("eof",),
    ]
    write(out, "dtb/tree_duplicate_prop.bin", fdt_tree(dup))
    emptyname = [("begin", ""), ("prop", "", b"x"), ("end",), ("eof",)]
    write(out, "dtb/tree_empty_prop_name.bin", fdt_tree(emptyname))
    noeof = [("begin", ""), ("prop", "x", b"y"), ("end",)]
    write(out, "dtb/tree_no_eof.bin", fdt_tree(noeof))
    unknown = [("begin", ""), ("prop", "before", b"1"), ("end",), ("eof",)]
    ub = bytearray(fdt_tree(unknown))
    # Struct starts at 48; begin 8 bytes, prop 12+4=16; replace the END token
    # at offset 72 by the unknown id 7.
    ub[48 + 8 + 16 + 3] = 7
    write(out, "dtb/tree_unknown_token.bin", bytes(ub))
    short_total = fdt_tree(basic, total_size=52)
    write(out, "dtb/tree_total_short.bin", short_total)
    write(out, "dtb/tree_prop_past_total.bin",
          fdt_tree([("begin", ""), ("prop", "p", b"ABCDE"), ("end",),
                    ("eof",)], total_size=72))
    write(out, "dtb/tree_strings_at_eof.bin", fdt_tree([("eof",)]))
    deep_bad = [("begin", "")]
    for i in range(1200):
        deep_bad.append(("begin", "n"))
    # No closing tokens or EOF: both parsers stop at damaged nesting.
    write(out, "dtb/tree_deep_no_eof.bin", fdt_tree(deep_bad))

    # ---- WinCE
    write(out, "wince/valid_base0.bin", wince(base=0))
    write(out, "wince/valid_embedded.bin",
          wince(base=17, base_addr=0x1A2B, image_size=0x2000,
                blocks=[(0x1A2B + k, bytes([0x30 + k]) * (k + 1),
                         0x77770000 + k) for k in range(6)], tail=20))
    write(out, "wince/valid_eof_fields_ignored.bin",
          wince(base=0, eof_size=999, eof_checksum=12345))
    write(out, "wince/valid_zero_size_block.bin",
          wince(base=0, blocks=[(0x10000, b"A", 1), (0x10001, b"", 2),
                                (0x10002, b"CC", 3), (0x10003, b"DDD", 4),
                                (0x10004, b"EEEE", 5), (0x10005, b"FFFFF", 6)]))
    write(out, "wince/reject_five_blocks.bin",
          wince(base=0, blocks=[(0x10000 + k, bytes([0xA0 + k]) * 4, 0)
                                for k in range(5)]))
    write(out, "wince/reject_address_mismatch.bin",
          wince(base=0, base_addr=0x10000,
                blocks=[(0x20000 + k, b"X", 0) for k in range(6)]))
    write(out, "wince/reject_no_eof.bin",
          wince(base=0, blocks=[(0x10000 + k, b"X", 0) for k in range(6)],
                tail=0)[:-12])
    write(out, "wince/reject_truncated_header.bin",
          wince(base=8)[:8 + 14])
    write(out, "wince/duplicate_address.bin",
          wince(base=0, blocks=[(0x10000, b"AAAA", 0),
                                (0x10000, b"BBBB", 0)] +
                                [(0x10002 + k, b"CC", 0) for k in range(4)]))

    # ---- Android sparse
    mixed = ((SPARSE_RAW, 0, 1, 16, bytes([0xAA, 0xBB, 0xCC, 0xDD])),
             (SPARSE_FILL, 0, 1, 16, bytes([0x11, 0x22, 0x33, 0x44])),
             (SPARSE_DONT, 0, 1, 12, b""),
             (SPARSE_CRC, 0, 0, 16, bytes([0xDE, 0xAD, 0xBE, 0xEF])))
    write(out, "android_sparse/valid_mixed_base0.bin",
          sparse(base=0, block_size=4, block_count=3, total_chunks=4,
                 chunks=mixed))
    write(out, "android_sparse/valid_mixed_embedded.bin",
          sparse(base=9, block_size=4, block_count=3, total_chunks=4,
                 chunks=mixed))
    write(out, "android_sparse/valid_raw_embedded.bin",
          sparse(base=7, block_size=4, block_count=2, total_chunks=1,
                 chunks=((SPARSE_RAW, 0, 2, 20, bytes(range(8))),)))
    write(out, "android_sparse/valid_fill_repeat.bin",
          sparse(base=0, block_size=16, block_count=2, total_chunks=1,
                 chunks=((SPARSE_FILL, 0, 2, 16, bytes([1, 2, 3, 4])),)))
    write(out, "android_sparse/valid_crc_only.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_CRC, 0, 0, 16, b"\xDE\xAD\xBE\xEF"),)))
    write(out, "android_sparse/valid_zero_chunks_header_only.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=0))
    write(out, "android_sparse/valid_zero_chunks_trailing_junk.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=0,
                 tail=b"\x01\x02\x03\x04\x05"))
    write(out, "android_sparse/valid_block_size_zero.bin",
          sparse(base=0, block_size=0, block_count=0, total_chunks=0))
    write(out, "android_sparse/valid_dontcare_zero_blocks.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 0, 12, b""),)))
    write(out, "android_sparse/valid_raw_zero_blocks.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_RAW, 0, 0, 12, b""),)))
    write(out, "android_sparse/valid_unsparsed_at_16gib.bin",
          sparse(base=0, block_size=4096, block_count=4194304,
                 total_chunks=0))
    write(out, "android_sparse/hit_extra_chunk_budget_break.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 1, 12, b""),
                         (SPARSE_DONT, 0, 1, 12, b""))))

    write(out, "android_sparse/reject_truncated_header.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=0,
                 truncate_header=27))
    write(out, "android_sparse/reject_major.bin",
          sparse(base=0, block_size=4, major=2))
    write(out, "android_sparse/reject_minor.bin",
          sparse(base=0, block_size=4, minor=1))
    write(out, "android_sparse/reject_header_size.bin",
          sparse(base=0, block_size=4, header_size=27))
    write(out, "android_sparse/reject_chunk_header_size.bin",
          sparse(base=0, block_size=4, chunk_header_size=11))
    write(out, "android_sparse/reject_block_size_align.bin",
          sparse(base=0, block_size=6))
    write(out, "android_sparse/reject_unsparsed_gt_16gib.bin",
          sparse(base=0, block_size=0xFFFFFFFC, block_count=0xFFFFFFFF,
                 total_chunks=0))
    write(out, "android_sparse/reject_unsparsed_over_by_one.bin",
          sparse(base=0, block_size=4096, block_count=4194305,
                 total_chunks=0))
    write(out, "android_sparse/reject_reserved_nonzero.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((SPARSE_DONT, 1, 1, 12, b""),)))
    write(out, "android_sparse/reject_unknown_chunk_type.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((0xCAC5, 0, 1, 12, b""),)))
    write(out, "android_sparse/reject_chunk_count_mismatch.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=2,
                 chunks=((SPARSE_DONT, 0, 1, 12, b""),)))
    write(out, "android_sparse/reject_chunk_header_truncated.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 1, 12, b""),))[:-1])
    write(out, "android_sparse/reject_size_beyond_eof.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 1, 100, b""),)))
    write(out, "android_sparse/reject_chunk_totalsize_zero.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 1, 0, b""),)))
    write(out, "android_sparse/reject_chunk_totalsize_11.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 1, 11, b""),)))
    write(out, "android_sparse/reject_fill_no_payload.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((SPARSE_FILL, 0, 1, 12, b""),)))
    write(out, "android_sparse/reject_fill_payload_3.bin",
          sparse(base=0, block_size=8, block_count=1, total_chunks=1,
                 chunks=((SPARSE_FILL, 0, 1, 15, bytes([1, 2, 3])),)))
    write(out, "android_sparse/reject_fill_payload_8.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((SPARSE_FILL, 0, 1, 20, b"12345678"),)))
    write(out, "android_sparse/reject_dontcare_payload.bin",
          sparse(base=0, block_size=4, block_count=2, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 2, 16, b"WXYZ"),)))
    write(out, "android_sparse/reject_dontcare_payload_blocks0.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 0, 100, bytes(88)),)))
    write(out, "android_sparse/reject_crc_no_payload.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_CRC, 0, 0, 12, b""),)))
    write(out, "android_sparse/reject_crc_payload_8.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_CRC, 0, 0, 20, bytes(8)),)))
    write(out, "android_sparse/reject_chunk_blocks_exceed_header.bin",
          sparse(base=0, block_size=4, block_count=1, total_chunks=1,
                 chunks=((SPARSE_DONT, 0, 2, 12, b""),)))
    write(out, "android_sparse/reject_chunk_blocks_cumulative.bin",
          sparse(base=0, block_size=4, block_count=2, total_chunks=2,
                 chunks=((SPARSE_DONT, 0, 1, 12, b""),
                         (SPARSE_DONT, 0, 2, 12, b""))))
    write(out, "android_sparse/reject_raw_payload_short.bin",
          sparse(base=0, block_size=4, block_count=2, total_chunks=1,
                 chunks=((SPARSE_RAW, 0, 2, 16, b"1234"),)))
    write(out, "android_sparse/reject_raw_payload_oversized.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_RAW, 0, 0, 100, bytes(88)),)))
    write(out, "android_sparse/reject_crc_blocks_exceed_header.bin",
          sparse(base=0, block_size=4, block_count=0, total_chunks=1,
                 chunks=((SPARSE_CRC, 0, 1, 16, b"\xDE\xAD\xBE\xEF"),)))

    # ---- Srecord (long and short generic)
    write(out, "srec/valid_off0_short_wins.bin", srec_records(eol=b"\n"))
    write(out, "srec/valid_embedded_lf.bin",
          prefix(5, 0xAA) + srec_records(eol=b"\n"))
    write(out, "srec/valid_embedded_crlf.bin",
          prefix(3, 0x11) + srec_records(eol=b"\r\n"))
    write(out, "srec/valid_footer_s8.bin",
          prefix(2, 0x66) + srec_records(footer=b"S804000000FB", eol=b"\n"))
    write(out, "srec/valid_footer_s7.bin",
          prefix(2, 0x66) + srec_records(footer=b"S70500000000FA", eol=b"\n"))
    write(out, "srec/valid_trailing_after_footer.bin",
          srec_records(eol=b"\n") + prefix(20, 0xCC))
    write(out, "srec/valid_bad_records_and_checksum.bin",
          SREC_MAGIC + b"\nGARBAGE-NOT-A-RECORD\nS9030000FC\n")
    write(out, "srec/valid_footer_arbitrary_tail.bin",
          SREC_MAGIC + b"\nS999not-hex\n")
    write(out, "srec/generic_off0.bin", b"S0XX\nS9030000FC\n")
    write(out, "srec/generic_nonzero.bin",
          prefix(4, 0xAA) + b"S0XX\nS9030000FC\n")
    write(out, "srec/reject_missing_newline.bin",
          SREC_MAGIC + b"\nS9030000FC")
    write(out, "srec/reject_cr_only.bin",
          SREC_MAGIC + b"\nS9030000FC\rX")
    write(out, "srec/reject_cr_at_eof.bin",
          SREC_MAGIC + b"\nS9030000FC\r")
    write(out, "srec/reject_cr_before_later_footer.bin",
          SREC_MAGIC + b"\nS9\rX\nS9030000FC\n")
    write(out, "srec/reject_no_footer.bin",
          SREC_MAGIC + b"\nS1070000DEADBEEFC0\n")


if __name__ == "__main__":
    main()
