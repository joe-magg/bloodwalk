#!/usr/bin/env python3
"""Samples for dahua_zip, arj and qcow: valid headers covering every field
branch, embedded copies, and one rejection per validation check. Stdlib only,
deterministic, small files."""
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
MADE = []


def emit(name, data, embed=True):
    assert data and len(data) + 70 < 256 * 1024, (name, len(data))
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)
    MADE.append(name)
    if embed:
        prefix = b"\xaa" * 53
        suffix = b"\xcc" * 17
        base, dot, ext = name.rpartition(".")
        ename = (base + "_embed." + ext) if dot else (name + "_embed")
        with open(os.path.join(OUT, ename), "wb") as f:
            f.write(prefix + data + suffix)
        MADE.append(ename)


# ---------------------------------------------------------------- zip helpers
def zip_local(name, payload, magic=b"PK\x03\x04", version=20, flags=0, comp=0,
              csize=None, usize=None):
    if csize is None:
        csize = len(payload)
    if usize is None:
        usize = len(payload)
    return (magic + struct.pack("<HHHHHIIIHH", version, flags, comp,
                                0, 0, 0, csize, usize, len(name), 0)
            + name + payload)


def zip_central(name, payload_len, local_off=0, version=20, flags=0, comp=0):
    return (struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, version, version,
                        flags, comp, 0, 0, 0, payload_len, payload_len,
                        len(name), 0, 0, 0, 0, 0, local_off)
            + name)


def zip_eocd(entries, cd_size, cd_offset, comment_len=0):
    return struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, entries, entries,
                       cd_size, cd_offset, comment_len)


def dahua_make(name=b"a.txt", payload=b"hello", version=20, comp=0,
               flags=0, comment=b""):
    local = zip_local(name, payload, b"DH\x03\x04", version, flags, comp)
    cd = zip_central(name, len(payload), 0, version, flags, comp)
    eocd = zip_eocd(1, len(cd), len(local), len(comment))
    return local + cd + eocd + comment


# ---------------------------------------------------------------- dahua_zip
emit("dahua_zip_valid.zip", dahua_make())
emit("dahua_zip_version_deflate.zip",
     dahua_make(name=b"b.bin", payload=b"payload", version=52, comp=8,
                comment=b"comment"))
emit("dahua_zip_comp20.bin", dahua_make(comp=20))
# No end record: walk stops at the invalid successor header.
dahua_fallback = (zip_local(b"a.txt", b"hello", b"DH\x03\x04") + b"\xff" * 8)
emit("dahua_zip_no_eocd.bin", dahua_fallback)
emit("dahua_zip_bad_flags.bin", dahua_make(flags=0x0080), embed=False)
emit("dahua_zip_bad_method.bin", dahua_make(comp=7), embed=False)
emit("dahua_zip_truncated.bin", dahua_make()[:29], embed=False)
emit("dahua_zip_no_eocd_eof.bin", zip_local(b"a", b"hello", b"DH\x03\x04"),
     embed=False)
_dahua_over = bytearray(dahua_make())
struct.pack_into("<H", _dahua_over, len(_dahua_over) - 2, 100)
emit("dahua_zip_comment_overrun.bin", bytes(_dahua_over), embed=False)


# ---------------------------------------------------------------- arj
def arj_header(extra=34, archiver=11, min_version=1, host_os=0, flags=0,
               method=0, file_type=0, date=1700000000, csize=12,
               usize=100, name=b"file.txt", total=None):
    if total is None:
        total = max(24, extra + 4 + len(name) + 1)
    h = bytearray(total)
    h[0:2] = b"\x60\xea"
    struct.pack_into("<H", h, 2, 24)  # basic header size (unused)
    h[4] = extra
    h[5] = archiver
    h[6] = min_version
    h[7] = host_os
    h[8] = flags
    h[9] = method
    h[10] = file_type
    h[11] = 0
    struct.pack_into("<III", h, 12, date & 0xFFFFFFFF, csize & 0xFFFFFFFF,
                     usize & 0xFFFFFFFF)
    if extra + 4 <= total:
        n = name[:max(0, total - extra - 5)]
        h[extra + 4:extra + 4 + len(n)] = n
        if extra + 4 + len(n) < total:
            h[extra + 4 + len(n)] = 0
    return bytes(h)


for osid in range(10):
    flags = [0, 0x01, 0x04, 0x10, 0x20, 0x05, 0x14, 0x24, 0x31, 0x35][osid]
    arj = arj_header(archiver=(1, 2, 11, 16, 9, 10, 11, 12, 15, 16)[osid],
                     min_version=(1, 1, 1, 16, 3, 3, 4, 4, 15, 1)[osid],
                     host_os=osid, flags=flags, method=osid % 5,
                     file_type=osid % 5, date=osid * 100000000,
                     csize=osid * 7, usize=osid * 1000,
                     name=(b"name%d.txt" % osid))
    emit("arj_valid_os%d.bin" % osid, arj)
emit("arj_no_name.bin", arj_header(extra=24, total=24), embed=False)
emit("arj_max_sizes.bin",
     arj_header(csize=0x7FFFFFFF, usize=0x7FFFFFFF, date=0xFFFFFFFF,
                name=b"max.bin"), embed=False)
emit("arj_invalid_utf8_name.bin",
     arj_header(name=b"\xff\xfe\x80", extra=34), embed=False)
emit("arj_invalid_utf8_after_nul.bin",
     arj_header(name=b"ok\x00\xff\xfe", extra=34), embed=False)
emit("arj_extra_equals_file.bin", arj_header(extra=60, total=60), embed=False)

emit("arj_bad_version0.bin", arj_header(archiver=0), embed=False)
emit("arj_bad_version17.bin", arj_header(archiver=17), embed=False)
emit("arj_bad_min0.bin", arj_header(min_version=0), embed=False)
emit("arj_bad_min17.bin", arj_header(min_version=17), embed=False)
emit("arj_version_below_min.bin", arj_header(archiver=10, min_version=11),
     embed=False)
emit("arj_bad_os.bin", arj_header(host_os=10), embed=False)
emit("arj_bad_method.bin", arj_header(method=5), embed=False)
emit("arj_bad_type.bin", arj_header(file_type=5), embed=False)
emit("arj_bad_comp_size.bin", arj_header(csize=0x80000000), embed=False)
emit("arj_bad_uncomp_size.bin", arj_header(usize=0x80000000), embed=False)
emit("arj_truncated_header.bin", arj_header()[:23], embed=False)
emit("arj_header_past_eof.bin", arj_header(extra=40, total=24), embed=False)


# ---------------------------------------------------------------- qcow
def qcow_v1(bits=9, enc=0, storage=0x400, level1=0x200):
    return struct.pack(">IIQIIQBBHIQ", 0x514649FB, 1,
                       0, 0, 0, storage, bits, 0, 0, enc, level1)


def qcow_v2(bits=16, enc=1, storage=0x400, level1=0, refcount=0,
            snapshot=0):
    return struct.pack(">IIQIIQIIQQIIQ", 0x514649FB, 2,
                       0, 0, bits, storage, enc, 0, level1, refcount, 0, 0,
                       snapshot)


def qcow_v3(bits=12, enc=2, storage=0x400, level1=0, refcount=0,
            snapshot=0):
    return struct.pack(">IIQIIQIIQQIIQQQQII", 0x514649FB, 3,
                       0, 0, bits, storage, enc, 0, level1, refcount, 0, 0,
                       snapshot, 0, 0, 0, 0, 104)


emit("qcow_v1_none.bin", qcow_v1(bits=9, enc=0, level1=0x200), embed=False)
emit("qcow_v1_aes.bin", qcow_v1(bits=21, enc=1, level1=0x600000), embed=False)
emit("qcow_v2_aes.bin", qcow_v2(bits=16, enc=1, level1=0x20000,
                                refcount=0x30000, snapshot=0x40000), embed=False)
emit("qcow_v2_none.bin", qcow_v2(bits=12, enc=0, level1=0x1000,
                                 refcount=0, snapshot=0), embed=False)
emit("qcow_v2_high_offsets.bin",
     qcow_v2(bits=9, enc=0, level1=0xFFFFFFFFFFFFFE00,
             refcount=0xFFFFFFFFFFFFFE00, snapshot=0xFFFFFFFFFFFFFE00),
     embed=False)
emit("qcow_v3_luks.bin", qcow_v3(bits=12, enc=2, level1=0x1000,
                                 refcount=0x2000, snapshot=0x3000,
                                 storage=0xFFFFFFFFFFFFFF00), embed=False)
emit("qcow_v3_none.bin", qcow_v3(bits=21, enc=0, level1=0x200000,
                                 refcount=0x400000, snapshot=0,
                                 storage=0x123456789ABCDEF0), embed=False)
emit("qcow_v3_zero_storage.bin", qcow_v3(bits=9, enc=0, storage=0,
                                         level1=0, refcount=0, snapshot=0),
     embed=False)

# The parser reads the header from the start of the file, even with -a; this
# valid header followed by junk and another magic exercises that.
late = qcow_v3(bits=12, enc=0) + b"\x55" * 53 + b"QFI\xfb" + b"\x00" * 32
emit("qcow_magic_late.bin", late, embed=False)
# A qcow after unrelated junk is rejected: upstream parses from offset zero.
emit("qcow_junk_prefix.bin", b"\xaa" * 53 + qcow_v3(), embed=False)

emit("qcow_bad_version.bin", qcow_v3()[:4] + struct.pack(">I", 4) + qcow_v3()[8:],
     embed=False)
emit("qcow_short_base.bin", b"QFI\xfb\x00\x00\x01", embed=False)
emit("qcow_v1_short.bin", qcow_v1()[:47], embed=False)
emit("qcow_v2_short.bin", qcow_v2()[:71], embed=False)
emit("qcow_v3_short.bin", qcow_v3()[:103], embed=False)
emit("qcow_bits_low.bin", qcow_v2(bits=8, enc=0), embed=False)
emit("qcow_bits_high.bin", qcow_v2(bits=22, enc=0), embed=False)
emit("qcow_bad_encryption.bin", qcow_v2(enc=3), embed=False)
emit("qcow_v1_misaligned.bin", qcow_v1(bits=9, enc=0, level1=0x201),
     embed=False)
emit("qcow_v2_level1_misaligned.bin",
     qcow_v2(bits=12, enc=0, level1=0x1001), embed=False)
emit("qcow_v2_refcount_misaligned.bin",
     qcow_v2(bits=12, enc=0, refcount=0x1001), embed=False)
emit("qcow_v3_snapshot_misaligned.bin",
     qcow_v3(bits=12, enc=0, snapshot=0x1001), embed=False)

print("generated %d files in %s" % (len(MADE), OUT))
