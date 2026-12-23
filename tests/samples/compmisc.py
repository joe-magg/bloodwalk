#!/usr/bin/env python3
"""Generate differential samples for lz4, lzop, zstd, lzfse and dmg.

Usage: python3 tests/samples/compmisc.py OUTDIR

Hand-built frames are deterministic and use only the standard library; real
zstd/lzop files are added when those tools are installed.
"""
import os
import shutil
import struct
import subprocess
import sys
import zlib

OUT = sys.argv[1] if len(sys.argv) > 1 else "/tmp/opencode/s-compmisc"
os.makedirs(OUT, exist_ok=True)
MADE = []


def emit(name, data):
    assert len(data) < 256 * 1024, (name, len(data))
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(data)
    MADE.append(name)


def embed(body, prefix=7, suffix=5):
    return b"\x11" * prefix + body + b"\x22" * suffix


# ---------------------------------------------------------------- xxHash32
P1 = 2654435761
P2 = 2246822519
P3 = 3266489917
P4 = 668265263
P5 = 374761393
M32 = 0xFFFFFFFF


def rotl(x, r):
    return ((x << r) | (x >> (32 - r))) & M32


def xxh32(data, seed=0):
    n = len(data)
    i = 0
    if n >= 16:
        v1 = (seed + P1 + P2) & M32
        v2 = (seed + P2) & M32
        v3 = seed & M32
        v4 = (seed - P1) & M32
        while i + 16 <= n:
            for which, off in enumerate((0, 4, 8, 12)):
                lane = struct.unpack_from("<I", data, i + off)[0]
                if which == 0:
                    v1 = (rotl((v1 + lane * P2) & M32, 13) * P1) & M32
                elif which == 1:
                    v2 = (rotl((v2 + lane * P2) & M32, 13) * P1) & M32
                elif which == 2:
                    v3 = (rotl((v3 + lane * P2) & M32, 13) * P1) & M32
                else:
                    v4 = (rotl((v4 + lane * P2) & M32, 13) * P1) & M32
            i += 16
        h = (rotl(v1, 1) + rotl(v2, 7) + rotl(v3, 12) + rotl(v4, 18)) & M32
    else:
        h = (seed + P5) & M32
    h = (h + n) & M32
    while i + 4 <= n:
        h = (h + struct.unpack_from("<I", data, i)[0] * P3) & M32
        h = (rotl(h, 17) * P4) & M32
        i += 4
    while i < n:
        h = (h + data[i] * P5) & M32
        h = (rotl(h, 11) * P1) & M32
        i += 1
    h ^= h >> 15
    h = (h * P2) & M32
    h ^= h >> 13
    h = (h * P3) & M32
    h ^= h >> 16
    return h & M32


assert xxh32(b"") == 0x02CC5D05
assert xxh32(b"hello") == 0xFB0077F9

# --------------------------------------------------------------------- lz4
LZ4_MAGIC = b"\x04\x22\x4d\x18"


def lz4_frame(blocks, flags=0x60, bd=0x40, content_size=None, dict_id=None,
              content_checksum=None, content_checksum_present=None,
              trailing=b"", bad_crc=None):
    if content_checksum_present is None:
        content_checksum_present = bool(flags & 0x04)
    desc = bytes([flags, bd])
    if content_size is not None:
        desc += struct.pack("<Q", content_size)
    if dict_id is not None:
        desc += struct.pack("<I", dict_id)
    crc = (xxh32(desc, 0) >> 8) & 0xFF
    if bad_crc is not None:
        crc = bad_crc
    out = LZ4_MAGIC + desc + bytes([crc])
    for raw, data, csum in blocks:
        out += struct.pack("<I", raw) + data
        if csum is not None:
            out += csum
    if content_checksum_present and content_checksum is not None:
        out += content_checksum
    return out + trailing


def lz4_blocks(with_csum=False, empty_last_only=False):
    cs = b"\x91\x92\x93\x94" if with_csum else None
    if empty_last_only:
        return [(0, b"", cs)]
    return [(5, b"ABCDE", cs), (0, b"", cs)]


lz4_valid = lz4_frame(lz4_blocks())
emit("lz4_valid_min.bin", lz4_valid)
emit("lz4_embed.bin", embed(lz4_valid))
emit("lz4_valid_empty_last.bin", lz4_frame(lz4_blocks(empty_last_only=True)))
emit("lz4_valid_checksums.bin",
     lz4_frame(lz4_blocks(True), flags=0x74, content_checksum=b"\x99\xaa\xbb\xcc"))
emit("lz4_valid_opt_fields.bin",
     lz4_frame([(2, b"ab", None), (0, b"", None)], flags=0x69,
               content_size=10, dict_id=0x11223344))
emit("lz4_valid_highbit.bin",
     lz4_frame([(0x80000005, b"ABCDE", None), (0, b"", None)]))
emit("lz4_valid_flags_80.bin", lz4_frame(lz4_blocks(), flags=0x80))
emit("lz4_reject_bad_crc.bin", lz4_frame(lz4_blocks(), bad_crc=0x00))
emit("lz4_reject_flags_reserved.bin", lz4_frame(lz4_blocks(), flags=0x62))
emit("lz4_reject_bd_reserved80.bin", lz4_frame(lz4_blocks(), bd=0x80))
emit("lz4_reject_bd_reserved01.bin", lz4_frame(lz4_blocks(), bd=0x01))
emit("lz4_trunc_hdr5.bin", lz4_valid[:5])
emit("lz4_trunc_hdr6.bin", lz4_valid[:6])
emit("lz4_reject_no_last.bin",
     lz4_frame([(3, b"abc", None)]))
emit("lz4_reject_jump.bin",
     lz4_frame([(100, b"abc", None)]))
emit("lz4_reject_opt_bad_crc.bin",
     lz4_frame([(2, b"ab", None), (0, b"", None)], flags=0x69,
               content_size=10, dict_id=0x11223344, bad_crc=0x00))
# Content checksum flag set but the four bytes are not present in the file:
# upstream still adds 4 to the reported size.
emit("lz4_content_csum_absent.bin",
     lz4_frame([(3, b"abc", None), (0, b"", None)], flags=0x64,
               content_checksum_present=False))

# -------------------------------------------------------------------- lzop
LZOP_MAGIC = b"\x89LZO\x00\x0d\x0a\x1a\x0a"


def lzop_file(blocks, version=0x1040, needed=0x0940, method=1, flags=0,
              filter_present=False, name=b"", version_needed=None,
              eof=0, header_checksum=0, truncate=None):
    if version_needed is not None:
        needed = version_needed
    out = bytearray(LZOP_MAGIC)
    out += struct.pack(">HHH", version, 0x2080, needed)
    out += bytes([method, 3])
    out += struct.pack(">I", flags)
    if filter_present:
        out += struct.pack(">I", 1)
    out += struct.pack(">III", 0o644, 0, 0)
    out += bytes([len(name)]) + name
    out += struct.pack(">I", header_checksum)
    for uncomp, comp, check, payload in blocks:
        out += struct.pack(">III", uncomp, comp, check)
        out += payload
    out += struct.pack(">I", eof)
    data = bytes(out)
    if truncate is not None:
        data = data[:truncate]
    return data


def lzop_blocks():
    return [(16, 4, 1, b"aaaa"), (8, 3, 2, b"bbb")]


lzop_valid = lzop_file(lzop_blocks())
emit("lzop_valid_min.lzo", lzop_valid)
emit("lzop_embed.lzo", embed(lzop_valid, prefix=9))
emit("lzop_valid_filter_name.lzo",
     lzop_file(lzop_blocks(), method=2, flags=0x800, filter_present=True,
               name=b"abc"))
emit("lzop_valid_flags_checksum_quirk.lzo",
     lzop_file(lzop_blocks(), method=3, flags=0x202))
emit("lzop_valid_uncomp_max.lzo",
     lzop_file([(67108864, 2, 1, b"aa"), (8, 2, 2, b"bb")]))
emit("lzop_reject_method.lzo", lzop_file(lzop_blocks(), method=4))
emit("lzop_reject_version_new.lzo", lzop_file(lzop_blocks(), version=0x1041))
emit("lzop_reject_version_needed.lzo",
     lzop_file(lzop_blocks(), version=0x0940, version_needed=0x0941))
emit("lzop_reject_one_block.lzo",
     lzop_file([(16, 4, 1, b"aaaa")]))
emit("lzop_reject_bad_eof.lzo", lzop_file(lzop_blocks(), eof=1))
emit("lzop_reject_zero_csum.lzo",
     lzop_file([(16, 4, 0, b"aaaa"), (8, 3, 2, b"bbb")]))
emit("lzop_reject_uncomp_too_big.lzo",
     lzop_file([(67108865, 2, 1, b"aa"), (8, 2, 2, b"bb")]))
emit("lzop_reject_trunc_header.lzo", lzop_valid[:20])
emit("lzop_reject_header_past_eof.lzo",
     lzop_file(lzop_blocks(), name=b"x" * 255, truncate=60))
emit("lzop_reject_trunc_block.lzo", lzop_valid[:38 + 11])
emit("lzop_reject_trunc_marker.lzo",
     lzop_file(lzop_blocks())[:-2])

# Real lzop output: deterministic header mtime and checksum.
def lzop_real(data, level=1, stdin=False):
    if shutil.which("lzop") is None:
        return None
    if stdin:
        p = subprocess.run(["lzop", "-c", f"-{level}"], input=data,
                           capture_output=True)
        if p.returncode != 0:
            return None
        raw = bytearray(p.stdout)
        # Header mtime is the current time when compressing stdin; pin it and
        # recompute the LZO header Adler-32 so the file stays deterministic.
        flags = struct.unpack_from(">I", raw, 17)[0]
        p2 = 25 if (flags & 0x800) else 21
        struct.pack_into(">I", raw, p2 + 4, 1234567890)
        name_len = raw[p2 + 12]
        checksum_off = p2 + 13 + name_len
        chk = zlib.adler32(bytes(raw[9:checksum_off])) & 0xFFFFFFFF
        struct.pack_into(">I", raw, checksum_off, chk)
        return bytes(raw)
    # Compress a file with a fixed timestamp and fixed basename.
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "in.bin")
        with open(src, "wb") as f:
            f.write(data)
        os.utime(src, (1234567890, 1234567890))
        p = subprocess.run(["lzop", "-c", f"-{level}", "in.bin"], cwd=td,
                           capture_output=True)
        if p.returncode != 0:
            return None
        return p.stdout


lzop_data = b"\x00" * 300000
lzop_mixed = (b"bloodwalk lzop parity test\n" * 8000) + bytes(range(256)) * 1000
for name, kw in [
    ("lzop_real_l1_stdin.lzo", dict(data=lzop_mixed, level=1, stdin=True)),
    ("lzop_real_l9_file.lzo", dict(data=lzop_mixed, level=9, stdin=False)),
]:
    raw = lzop_real(**kw)
    if raw is None:
        print("SKIP", name)
    else:
        emit(name, raw)
        if name == "lzop_real_l1_stdin.lzo":
            emit("lzop_real_embed.lzo", embed(raw, prefix=13))

# -------------------------------------------------------------------- zstd
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


def zstd_block(last, btype, size_field, payload=b""):
    bits = size_field * 8 + btype * 2 + (1 if last else 0)
    return struct.pack("<I", bits)[:3] + payload


def zstd_frame(blocks, desc=0x20, window=None, dict=b"", fcs=b"",
               checksum=b"", trailing=b""):
    out = bytearray(ZSTD_MAGIC)
    out.append(desc)
    if not (desc & 0x20):
        out.append(0x00 if window is None else window)
    out += dict + fcs
    for last, btype, size_field, payload in blocks:
        out += zstd_block(last, btype, size_field, payload)
    out += checksum + trailing
    return bytes(out)


zstd_valid = zstd_frame([
    (False, 0, 5, b"ABCDE"),
    (True, 0, 3, b"PQR"),
])
emit("zstd_valid_min.zst", zstd_valid)
emit("zstd_embed.zst", embed(zstd_valid, prefix=6))
emit("zstd_valid_checksum.zst",
     zstd_frame([(False, 0, 5, b"ABCDE"), (True, 0, 3, b"PQR")],
                desc=0x24, fcs=b"\x08", checksum=b"\x01\x02\x03\x04"))
emit("zstd_valid_nonsingle.zst",
     zstd_frame([(False, 0, 4, b"ABCD"), (True, 0, 2, b"PQ")],
                desc=0x00, window=0x00))
emit("zstd_valid_dict_fcs.zst",
     zstd_frame([(False, 0, 2, b"ab"), (True, 0, 1, b"c")],
                desc=0x42, window=0x00,
                dict=b"\x01\x02", fcs=b"\x03\x00"))
emit("zstd_valid_rle.zst",
     zstd_frame([(False, 1, 100, b"\x77"), (True, 1, 50, b"\x88")],
                desc=0x20, fcs=b"\x03"))
emit("zstd_reject_unused_bit3.zst",
     zstd_frame([(False, 0, 5, b"ABCDE"), (True, 0, 3, b"PQR")],
                desc=0x28, fcs=b"\x08"))
emit("zstd_reject_unused_bit4.zst",
     zstd_frame([(False, 0, 5, b"ABCDE"), (True, 0, 3, b"PQR")],
                desc=0x30, fcs=b"\x08"))
emit("zstd_reject_reserved_type.zst",
     zstd_frame([(False, 3, 5, b"ABCDE"), (True, 0, 3, b"PQR")],
                desc=0x20, fcs=b"\x08"))
emit("zstd_reject_one_block.zst",
     zstd_frame([(True, 0, 3, b"PQR")], desc=0x20, fcs=b"\x03"))
emit("zstd_reject_no_last.zst",
     zstd_frame([(False, 0, 5, b"ABCDE")], desc=0x20, fcs=b"\x05"))
emit("zstd_reject_jump.zst",
     zstd_frame([(False, 0, 100, b"ABCDE")], desc=0x20, fcs=b"\x05"))
emit("zstd_reject_trunc_hdr.zst", zstd_valid[:5])
# Skippable frame magic followed by a real frame: binwalk has no skippable
# signature, so only the zstd frame at offset 8 should be reported.
skippable = struct.pack("<II", 0x184D2A50, 4) + b"SKIP"
emit("zstd_skippable_then_frame.zst", skippable + zstd_valid)


def zstd_real(data, level, args, stdin=True):
    if shutil.which("zstd") is None:
        return None
    argv = ["zstd", "-q", "-c", f"-{level}"] + list(args)
    if stdin:
        p = subprocess.run(argv, input=data, capture_output=True)
    else:
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "in.bin")
            with open(src, "wb") as f:
                f.write(data)
            p = subprocess.run(argv + ["in.bin"], cwd=td, capture_output=True)
    if p.returncode != 0:
        return None
    return p.stdout


zstd_pattern = (b"\x00" * 300000)
zstd_mixed = (b"bloodwalk zstd parity: " * 10000 + bytes(range(256)) * 1200)
for name, kw in [
    ("zstd_real_stdin_l1.zst",
     dict(data=zstd_pattern, level=1, args=[], stdin=True)),
    ("zstd_real_stdin_l19_nocheck.zst",
     dict(data=zstd_mixed, level=19, args=["--no-check"], stdin=True)),
    ("zstd_real_stdin_streamsize.zst",
     dict(data=zstd_mixed, level=3,
          args=[f"--stream-size={len(zstd_mixed)}"], stdin=True)),
    ("zstd_real_file_l3.zst",
     dict(data=zstd_mixed, level=3, args=[], stdin=False)),
    ("zstd_real_long.zst",
     dict(data=zstd_mixed, level=5, args=["--long=10"], stdin=True)),
]:
    raw = zstd_real(**kw)
    if raw is None:
        print("SKIP", name)
    else:
        emit(name, raw)
        if name == "zstd_real_stdin_l1.zst":
            emit("zstd_real_embed.zst", embed(raw, prefix=11))

# ------------------------------------------------------------------- lzfse
def lzfse_uncompressed(n_raw, payload=None):
    if payload is None:
        payload = b"U" * n_raw
    return b"bvx-" + struct.pack("<I", n_raw) + payload


def lzfse_lzvn(n_raw, n_payload, payload=None):
    if payload is None:
        payload = b"V" * n_payload
    return b"bvxn" + struct.pack("<II", n_raw, n_payload) + payload


def lzfse_v1(n_lit, n_lmd, header_size=770, payload=None, truncate=None):
    hdr = b"bvx1" + struct.pack(
        "<IIIIII I Q I HHH",
        256, n_lit + n_lmd, 4, 4, n_lit, n_lmd,
        0, 0, 0, 0, 0, 0,
    )
    assert len(hdr) == 50
    hdr += b"\x00" * (header_size - 50)
    if payload is None:
        payload = b"L" * (n_lit + n_lmd)
    out = hdr + payload
    if truncate is not None:
        out = out[:truncate]
    return out


def lzfse_v2(n_lit, n_lmd, header_size=32, extra_lit=0, extra_lmd=0,
             state_fields=0, payload=None):
    packed1 = (n_lit << 20) | (extra_lit << 40)
    packed2 = (n_lmd << 40) | (extra_lmd << 60)
    hdr = b"bvx2" + struct.pack(
        "<IQQII", 16, packed1, packed2, header_size, state_fields)
    hdr += b"\x00" * (header_size - 32)
    if payload is None:
        payload = b"Z" * (n_lit + n_lmd)
    return hdr + payload


LZFSE_EOF = b"bvx$"

lzfse_min = lzfse_uncompressed(4) + LZFSE_EOF
emit("lzfse_valid_bvxmin.bin", lzfse_min)
emit("lzfse_embed.bin", embed(lzfse_min, prefix=8))
emit("lzfse_valid_bvxn.bin", lzfse_lzvn(2, 2) + LZFSE_EOF)
emit("lzfse_valid_bvx1.bin", lzfse_v1(1, 2) + LZFSE_EOF)
emit("lzfse_valid_bvx2.bin", lzfse_v2(1, 2, header_size=40) + LZFSE_EOF)
emit("lzfse_valid_chain.bin",
     lzfse_uncompressed(4) + lzfse_lzvn(2, 2) + lzfse_v1(1, 2)
     + lzfse_v2(1, 2, header_size=40) + LZFSE_EOF)
# Payload-count fields are masked to 20 bits; higher bits are ignored.
emit("lzfse_valid_v2_mask_highbits.bin",
     lzfse_v2(1, 2, extra_lit=1, extra_lmd=1) + LZFSE_EOF)
# The parser trusts the block's header_size field even if it is zero.
emit("lzfse_valid_v2_header_zero.bin",
     lzfse_v2(16, 16, header_size=32, payload=b"")[:32] + LZFSE_EOF)
emit("lzfse_reject_no_eof.bin", lzfse_uncompressed(4))
emit("lzfse_reject_unknown_mid.bin",
     lzfse_uncompressed(4) + b"bvx#" + LZFSE_EOF)
emit("lzfse_reject_trunc_bvxmin_hdr.bin", lzfse_uncompressed(4)[:7])
emit("lzfse_reject_trunc_bvxn_hdr.bin", lzfse_lzvn(2, 2)[:11])
emit("lzfse_reject_trunc_bvx1_hdr.bin", lzfse_v1(1, 2)[:49])
emit("lzfse_reject_trunc_bvx2_hdr.bin", lzfse_v2(1, 2)[:31])
emit("lzfse_reject_trunc_payload.bin",
     b"bvx-" + struct.pack("<I", 100) + b"\x00\x00" + LZFSE_EOF)
emit("lzfse_reject_stall_v2.bin",
     lzfse_v2(0, 0, header_size=32, payload=b"") + LZFSE_EOF)
emit("lzfse_reject_huge.bin",
     b"bvx-" + struct.pack("<I", 0xFFFFFFFF) + LZFSE_EOF)
emit("lzfse_eof_only.bin", LZFSE_EOF)

# --------------------------------------------------------------------- dmg
def dmg_footer(data_len=32, xml_len=1024, header_size=512, version=4,
               magic=b"koly", flags=0, xml_offset_field=0,
               extra_checksums=False):
    f = bytearray(512)
    f[0:4] = magic
    struct.pack_into(">I", f, 4, version)
    struct.pack_into(">I", f, 8, header_size)
    struct.pack_into(">I", f, 12, flags)
    struct.pack_into(">Q", f, 32, data_len)
    struct.pack_into(">Q", f, 216, xml_offset_field)
    struct.pack_into(">Q", f, 224, xml_len)
    if extra_checksums:
        struct.pack_into(">I", f, 80, 2)
        struct.pack_into(">I", f, 84, 32)
        struct.pack_into(">I", f, 88, 0x12345678)
        struct.pack_into(">I", f, 352, 2)
        struct.pack_into(">I", f, 356, 32)
        struct.pack_into(">I", f, 360, 0x9ABCDEF0)
        struct.pack_into(">I", f, 488, 1)
        struct.pack_into(">Q", f, 492, 7)
        struct.pack_into(">I", f, 500, 1)
        struct.pack_into(">I", f, 504, 2)
        struct.pack_into(">I", f, 508, 3)
    return bytes(f)


def xml_window(blkx=True, valid_utf8=True):
    text = (b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<plist version="1.0"><dict>'
            + (b"<key>blkx</key>" if blkx else b"<key>other</key>")
            + b"<array></array></dict></plist>")
    out = bytearray(text + b" " * (1024 - len(text)))
    assert len(out) == 1024
    if not valid_utf8:
        out[500] = 0xFF
    return bytes(out)


def dmg_file(prefix=b"", data_len_field=32, xml_len_field=1024,
             xml_start=None, footer_start=None, xml_win=None,
             data_block=b"D" * 32, gap=b"", tail=b"", **fk):
    if xml_win is None:
        xml_win = xml_window()
    if xml_start is None:
        xml_start = len(prefix) + len(data_block)
    if footer_start is None:
        footer_start = xml_start + len(xml_win) + len(gap)
    total = max(footer_start + 512 + len(tail), xml_start)
    buf = bytearray(b"P" * total)
    data_start = xml_start - len(data_block)
    if data_start < 0:
        raise ValueError("data block before start")
    buf[data_start:xml_start] = data_block
    buf[:len(prefix)] = prefix
    xml_room = min(len(xml_win), max(0, total - xml_start))
    buf[xml_start:xml_start + xml_room] = xml_win[:xml_room]
    if gap:
        gap_start = xml_start + len(xml_win)
        gap_room = min(len(gap), max(0, total - gap_start))
        buf[gap_start:gap_start + gap_room] = gap[:gap_room]
    footer = dmg_footer(data_len=data_len_field, xml_len=xml_len_field, **fk)
    buf[footer_start:footer_start + 512] = footer
    if tail:
        buf[footer_start + 512:footer_start + 512 + len(tail)] = tail
    return bytes(buf)


dmg_valid = dmg_file()
assert len(dmg_valid) == 1568
emit("dmg_valid_min.dmg", dmg_valid)
emit("dmg_valid_embedded.dmg",
     dmg_file(prefix=b"Q" * 100, xml_start=132, data_len_field=32))
emit("dmg_valid_gap.dmg", dmg_file(gap=b"G" * 64))
emit("dmg_valid_tail.dmg", dmg_file(tail=b"T" * 37))
emit("dmg_valid_unusual_fields.dmg",
     dmg_file(flags=0x00000001, xml_offset_field=999999,
              extra_checksums=True))
emit("dmg_reject_xml_len_over.dmg", dmg_file(xml_len_field=1025))
emit("dmg_reject_data_len_over.dmg", dmg_file(data_len_field=2048))
# usize addition wraps in the release oracle: max xml_length + 32 <= 1056.
emit("dmg_valid_xml_len_overflow.dmg",
     dmg_file(data_len_field=32, xml_len_field=(1 << 64) - 1))
emit("dmg_reject_data_len_overflow.dmg",
     dmg_file(data_len_field=(1 << 64) - 1, xml_len_field=1024))
# data_len (33) + xml_len (1024) == footer offset (1057), but XML starts at 32.
emit("dmg_reject_xml_before_data.dmg",
     dmg_file(data_len_field=33, footer_start=1057))
emit("dmg_reject_no_blkx.dmg", dmg_file(xml_win=xml_window(blkx=False)))
emit("dmg_reject_no_xml.dmg", dmg_file(xml_win=b"P" * 1024))
emit("dmg_reject_short_xml_window.dmg",
     dmg_file(data_len_field=32, xml_len_field=1024, xml_start=600,
              footer_start=1056, xml_win=xml_window()))
emit("dmg_reject_bad_utf8.dmg", dmg_file(xml_win=xml_window(valid_utf8=False)))
emit("dmg_reject_footer_trunc.dmg", dmg_valid[:-1])
emit("dmg_reject_bad_header_size.dmg", dmg_file(header_size=256))
emit("dmg_reject_bad_version.dmg", dmg_file(version=3))
emit("dmg_reject_bad_magic.dmg", dmg_file(magic=b"kolx"))
# First "<?xml" window has no blkx; a later window does.
first_xml = xml_window(blkx=False)
second_xml = xml_window(blkx=True)
gap_between = b"G" * (1100 - len(first_xml))
two_xml = (b"P" * 32 + first_xml + gap_between + second_xml
           + dmg_footer(data_len=32, xml_len=1024))
emit("dmg_valid_two_xml.dmg", two_xml)

print(f"generated {len(MADE)} samples in {OUT}")
