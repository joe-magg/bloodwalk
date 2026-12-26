#!/usr/bin/env python3
"""Generate deterministic LZMA / XZ / Arcadyan samples for parity testing.

Usage: python3 tests/samples/lzma_xz.py OUTDIR

Only the Python standard library is required. Optional xz CLI samples are
generated when xz supports the filter; otherwise skipped.
"""
import os
import sys

# This file is named lzma.py, so remove its own directory from sys.path before
# importing any stdlib module (shutil imports lzma lazily in some versions).
_here = os.path.dirname(os.path.abspath(__file__))
sys.path = [p for p in sys.path if os.path.abspath(p or ".") != _here]

import hashlib
import random
import shutil
import struct
import subprocess
import zlib
import lzma


def write(out, name, data):
    path = os.path.join(out, name)
    with open(path, "wb") as f:
        f.write(data)
    assert len(data) < 256 * 1024, (name, len(data))
    return path


def payload(n, seed):
    rng = random.Random(seed)
    out = bytearray()
    words = [b"bloodwalk lzma sample line\n", b"0123456789abcdef", b"\x00\x00\x00\x00",
             b"\xff\xff\xff\xff", b"the quick brown fox jumps over the lazy dog\n"]
    while len(out) < n:
        k = rng.randrange(6)
        if k < 3:
            out += words[k] * rng.randint(1, 4)
        elif k == 3:
            out += bytes([rng.randrange(256) for _ in range(rng.randint(1, 30))])
        else:
            out += bytes([rng.randrange(16)]) * rng.randint(1, 40)
    return bytes(out[:n])


def vli(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def crc64(data):
    poly = 0xC96C5795D7870F42
    tab = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        tab.append(c)
    c = 0xFFFFFFFFFFFFFFFF
    for b in data:
        c = (c >> 8) ^ tab[(c ^ b) & 0xFF]
    return c ^ 0xFFFFFFFFFFFFFFFF


def check_bytes(check_id, data):
    if check_id == 0:
        return b""
    if check_id == 1:
        return struct.pack("<I", zlib.crc32(data) & 0xFFFFFFFF)
    if check_id == 4:
        return struct.pack("<Q", crc64(data))
    if check_id == 10:
        return hashlib.sha256(data).digest()
    # Unsupported check ids still occupy check_size bytes; liblzma skips them.
    size = 4 if check_id <= 3 else 8 if check_id <= 6 else 16 if check_id <= 9 else 32 if check_id <= 12 else 64
    return bytes((i * 37 + 11) & 0xFF for i in range(size))


def lzma2_prop_for_dict(d):
    for p in range(40):
        ds = (2 | (p & 1)) << (p // 2 + 11)
        if ds == d:
            return p
    raise ValueError("dict size has no LZMA2 property: %r" % (d,))


def filter_desc(fid, props=b""):
    return vli(fid) + vli(len(props)) + props


def xz_block(block_data, check_id, raw, filters_desc, has_csize=True, has_usize=True):
    # raw = compressed block data (LZMA2 stream), filters_desc = list of
    # (filter_id, props_bytes) in block header order.
    flags = (len(filters_desc) - 1) & 3
    if has_csize:
        flags |= 0x40
    if has_usize:
        flags |= 0x80
    body = bytearray()
    body.append(flags)
    if has_csize:
        body += vli(len(raw))
    if has_usize:
        body += vli(len(block_data))
    for fid, props in filters_desc:
        body += filter_desc(fid, props)
    # Header size includes the size byte, flags/fields/padding, and CRC32.
    total = 4 + 1 + len(body) + 4
    total = (total + 3) & ~3
    hdr = bytearray()
    hdr.append(total // 4 - 1)
    hdr += body
    hdr += b"\x00" * (total - 4 - len(hdr))
    hdr += struct.pack("<I", zlib.crc32(hdr) & 0xFFFFFFFF)
    assert len(hdr) == total
    pad = (-len(raw)) & 3
    check = check_bytes(check_id, block_data)
    unpadded = len(hdr) + len(raw) + len(check)
    return bytes(hdr) + raw + b"\x00" * pad + check, unpadded


def xz_stream(blocks, check_id):
    # blocks: list of (block_data, raw, filters_desc, has_csize, has_usize)
    out = bytearray()
    flags = bytes([0, check_id])
    out += b"\xfd7zXZ\x00" + flags + struct.pack("<I", zlib.crc32(flags) & 0xFFFFFFFF)
    records = []
    for block_data, raw, fdesc, hc, hu in blocks:
        b, unpadded = xz_block(block_data, check_id, raw, fdesc, hc, hu)
        out += b
        records.append((unpadded, len(block_data)))
    idx = bytearray(b"\x00" + vli(len(records)))
    for unp, unc in records:
        idx += vli(unp) + vli(unc)
    idx += b"\x00" * ((-len(idx)) & 3)
    idx += struct.pack("<I", zlib.crc32(idx) & 0xFFFFFFFF)
    out += idx
    footer_flags = flags
    backward = len(idx) // 4 - 1
    foot = bytearray(struct.pack("<I", backward) + footer_flags)
    foot = struct.pack("<I", zlib.crc32(foot) & 0xFFFFFFFF) + foot + b"YZ"
    out += foot
    return bytes(out)


def raw_compress(data, filters):
    return lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters)


def arcadyan_wrap(stream, prefix=b"\x30\x05\x11\x20", min_len=0x400):
    # D is the deobfuscated container; stream starts at D[4].
    d = bytearray(prefix[:4].ljust(4, b"\x00"))
    d += stream
    if len(d) < min_len:
        d += b"\x00" * (min_len - len(d))
    # Inverse of deobfuscate: shuffle blocks and apply nibble/pair swap.
    nib = lambda b: ((b & 0x0F) << 4) | ((b & 0xF0) >> 4)
    f = bytearray()
    f += d[0:4]
    f += d[104:136]
    f += d[36:104]
    for k in range(16):
        f.append(nib(d[4 + k * 2 + 1]))
        f.append(nib(d[4 + k * 2]))
    f += d[136:]
    assert len(f) == len(d)
    return bytes(f)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: lzma.py OUTDIR")
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)

    # --- LZMA-Alone -----------------------------------------------------
    base_payload = payload(4096, 1)
    for i, (lc, lp, pb, dict_size) in enumerate([
        (3, 0, 2, 1 << 23),
        (0, 0, 0, 1 << 16),
        (4, 0, 4, 1 << 20),
        (0, 4, 4, 1 << 18),
        (2, 2, 1, 1 << 22),
        (1, 3, 3, 1 << 19),
        (4, 0, 0, 1 << 24),
    ]):
        data = payload(512 + i * 137, 10 + i)
        filt = [{"id": lzma.FILTER_LZMA1, "preset": 6, "lc": lc, "lp": lp, "pb": pb,
                 "dict_size": dict_size}]
        s = lzma.compress(data, format=lzma.FORMAT_ALONE, filters=filt)
        write(out, f"lzma_alone_v{i}.lzma", s)
    s = lzma.compress(base_payload, format=lzma.FORMAT_ALONE,
                      filters=[{"id": lzma.FILTER_LZMA1, "preset": 6, "dict_size": 1 << 23}])
    # Embedded at nonzero offset with prefix and suffix.
    write(out, "lzma_alone_embed.bin", b"PREFIX-1234" + s + b"SUFFIX" * 10)
    # Trailing garbage (ignored by the decoder).
    write(out, "lzma_alone_trailing.bin", s + b"TRAILING-GARBAGE" * 4)
    # Known size patched into the header, with the encoder's end marker kept.
    known = bytearray(s)
    known[5:13] = struct.pack("<Q", len(base_payload))
    write(out, "lzma_alone_known.lzma", bytes(known))
    for tag, size in [("small", 255), ("big", len(base_payload) + 64),
                      ("wrong", len(base_payload) - 64),
                      ("huge", 1 << 32)]:
        x = bytearray(s)
        x[5:13] = struct.pack("<Q", size)
        write(out, f"lzma_alone_size_{tag}.bin", bytes(x))
    for tag, data_len, declared in [("255", 255, 255),
                                     ("256", 256, 256),
                                     ("ffffffff", 256, 0xFFFFFFFF)]:
        x = bytearray(lzma.compress(
            payload(data_len, 200 + data_len), format=lzma.FORMAT_ALONE,
            filters=[{"id": lzma.FILTER_LZMA1, "preset": 6,
                      "dict_size": 1 << 23}]))
        x[5:13] = struct.pack("<Q", declared)
        write(out, f"lzma_known_size_{tag}.bin", bytes(x))
    # Header reject conditions.
    bad_null = bytearray(s)
    bad_null[13] = 1
    write(out, "lzma_bad_null.bin", bytes(bad_null))
    bad_prop = bytearray(s)
    bad_prop[0] = 0x5E
    write(out, "lzma_bad_prop.bin", bytes(bad_prop))
    bad_dict = bytearray(s)
    bad_dict[1:5] = struct.pack("<I", 0x1234)
    write(out, "lzma_bad_dict.bin", bytes(bad_dict))
    # Valid stream with a dictionary not in the signature magic table.
    nonmagic = lzma.compress(payload(600, 77), format=lzma.FORMAT_ALONE,
                             filters=[{"id": lzma.FILTER_LZMA1, "preset": 6, "dict_size": 1 << 17}])
    write(out, "lzma_nonmagic_dict.lzma", nonmagic)
    # Truncations.
    for tag, cut in [("hdr", 10), ("hdr13", 13), ("rc", 16), ("mid", len(s) // 2),
                     ("tail", len(s) - 1)]:
        write(out, f"lzma_trunc_{tag}.bin", s[:cut])
    # Bit flips in header/body.
    for tag, pos in [("body", len(s) // 2), ("last", len(s) - 1)]:
        x = bytearray(s)
        x[pos] ^= 0x01
        write(out, f"lzma_flip_{tag}.bin", bytes(x))
    # Header lookalike: valid header + non-stream bytes.
    fake = bytearray(s[:14]) + bytearray(64)
    write(out, "lzma_lookalike.bin", bytes(fake))
    # Unknown-size stream with no end marker is not produced by Python; use
    # 7z if available to make a known-size, no-EOS LZMA raw stream.
    seven = shutil.which("7z") or shutil.which("7za")
    if seven:
        try:
            raw7 = payload(1000, 99)
            tmp = os.path.join(out, "_7z_tmp")
            os.makedirs(tmp, exist_ok=True)
            open(os.path.join(tmp, "in.bin"), "wb").write(raw7)
            arc = os.path.join(tmp, "a.7z")
            if os.path.exists(arc):
                os.remove(arc)
            subprocess.run([seven, "a", "-t7z", "-m0=lzma", "-mx=9", arc,
                            os.path.join(tmp, "in.bin")], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ad = open(arc, "rb").read()
            nhoff = struct.unpack("<Q", ad[12:20])[0]
            packed = ad[32:32 + nhoff]
            hdr = bytes([0x5D]) + struct.pack("<I", 1 << 23) + struct.pack("<Q", len(raw7))
            write(out, "lzma_noeos.lzma", hdr + packed)
            shutil.rmtree(tmp)
        except Exception:
            shutil.rmtree(os.path.join(out, "_7z_tmp"), ignore_errors=True)

    # --- XZ -------------------------------------------------------------
    for tag, cid in [("none", 0), ("crc32", 1), ("crc64", 4), ("sha256", 10)]:
        data = payload(1500, 20 + cid)
        x = lzma.compress(data, format=lzma.FORMAT_XZ, check=cid,
                          filters=[{"id": lzma.FILTER_LZMA2, "preset": 6}])
        write(out, f"xz_{tag}.xz", x)
    # Unsupported check ids (liblzma accepts them without verifying the check).
    lz2 = {"id": lzma.FILTER_LZMA2, "preset": 6, "dict_size": 1 << 23}
    lz2_prop = bytes([lzma2_prop_for_dict(1 << 23)])
    for tag, cid in [("unsupported2", 2), ("unsupported15", 15)]:
        data = payload(700, 50 + cid)
        raw = raw_compress(data, [lz2])
        write(out, f"xz_{tag}.xz", xz_stream([(data, raw, [(lzma.FILTER_LZMA2, lz2_prop)], True, True)], cid))
    data = payload(2500, 31)
    x = lzma.compress(data, format=lzma.FORMAT_XZ, check=1,
                      filters=[{"id": lzma.FILTER_LZMA2, "preset": 6}])
    write(out, "xz_embed.bin", b"\x11\x22\x33" + x + b"\x44" * 20)
    write(out, "xz_trailing.bin", x + b"JUNK" * 8)
    for tag, cut in [("hdr", 8), ("mid", len(x) // 2),
                     ("footer", len(x) - 1)]:
        write(out, f"xz_trunc_{tag}.bin", x[:cut])
    for tag, pos in [("hdrflag", 6), ("block", 20), ("check", len(x) - 20),
                     ("footer", len(x) - 2)]:
        y = bytearray(x)
        y[pos] ^= 0x01
        write(out, f"xz_flip_{tag}.bin", bytes(y))
    # Header magic corrupted but header CRC still valid: upstream signature
    # parser only checks header CRC and footer CRC, so it still reports XZ.
    y = bytearray(x)
    y[0] = 0x00
    write(out, "xz_bad_magic.xz", bytes(y))
    # Valid header but no valid footer.
    write(out, "xz_header_only.bin", x[:12])
    # Header CRC bad.
    y = bytearray(x)
    y[8] ^= 1
    write(out, "xz_bad_headercrc.bin", bytes(y))
    # Block header CRC bad (signature still accepts; extraction fails).
    y = bytearray(x)
    y[17] ^= 0xFF
    write(out, "xz_bad_blockhdr.bin", bytes(y))
    # Empty XZ stream.
    write(out, "xz_empty.xz", lzma.compress(b"", format=lzma.FORMAT_XZ, check=4))

    # XZ filters supported by Python's lzma module.
    def filter_payload(kind):
        if kind == "x86":
            b = bytearray()
            for i in range(60):
                b += bytes([0x90, 0xE8, 0x10, 0x00, 0x00, 0x00, 0x90, 0xE9,
                            0xF0, 0xFF, 0xFF, 0xFF, 0x55, 0x48, 0x89, 0xE5])
            return bytes(b)
        if kind == "arm":
            b = bytearray()
            for i in range(80):
                b += bytes([(i * 4) & 0xFF, 0x00, 0x00, 0xEB, 0x00, 0x00, 0xA0, 0xE1])
            return bytes(b)
        if kind == "armthumb":
            b = bytearray()
            for i in range(80):
                b += bytes([0x00, 0xF0, 0x12, 0xF8, 0x00, 0xBF])
            return bytes(b)
        if kind == "powerpc":
            b = bytearray()
            for i in range(80):
                b += bytes([0x48, 0x00, 0x00, 0x01, 0x48, 0x12, 0x34, 0x05])
            return bytes(b)
        if kind == "ia64":
            b = bytearray()
            for i in range(80):
                b += bytes([0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
            return bytes(b)
        if kind == "sparc":
            b = bytearray()
            for i in range(80):
                b += bytes([0x40, 0x00, 0x10, 0x00, 0x7F, 0xC0, 0x00, 0x04])
            return bytes(b)
        return payload(1200, 44)

    filt_map = {
        "x86": [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2, "preset": 6}],
        "arm": [{"id": lzma.FILTER_ARM}, {"id": lzma.FILTER_LZMA2, "preset": 6}],
        "armthumb": [{"id": lzma.FILTER_ARMTHUMB}, {"id": lzma.FILTER_LZMA2, "preset": 6}],
        "powerpc": [{"id": lzma.FILTER_POWERPC}, {"id": lzma.FILTER_LZMA2, "preset": 6}],
        "ia64": [{"id": lzma.FILTER_IA64}, {"id": lzma.FILTER_LZMA2, "preset": 6}],
        "sparc": [{"id": lzma.FILTER_SPARC}, {"id": lzma.FILTER_LZMA2, "preset": 6}],
        "delta4": [{"id": lzma.FILTER_DELTA, "dist": 4},
                   {"id": lzma.FILTER_LZMA2, "preset": 6}],
        "x86_delta": [{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_DELTA, "dist": 2},
                      {"id": lzma.FILTER_LZMA2, "preset": 6}],
    }
    for name, filters in filt_map.items():
        data = filter_payload("x86" if name.startswith("x86") else name)
        try:
            x = lzma.compress(data, format=lzma.FORMAT_XZ, check=4, filters=filters)
            write(out, f"xz_filter_{name}.xz", x)
        except Exception:
            pass

    # Multi-block XZ containers, with mixed filters and declared/undeclared
    # sizes, constructed from raw LZMA2 streams.
    for cid, cname in [(0, "none"), (1, "crc32"), (4, "crc64"), (10, "sha256")]:
        blocks = []
        d1 = payload(1300, 100 + cid)
        r1 = raw_compress(d1, [lz2])
        blocks.append((d1, r1, [(lzma.FILTER_LZMA2, lz2_prop)], True, True))
        d2 = filter_payload("x86")
        r2 = raw_compress(d2, [{"id": lzma.FILTER_X86}, lz2])
        blocks.append((d2, r2, [(lzma.FILTER_X86, b""), (lzma.FILTER_LZMA2, lz2_prop)], False, True))
        d3 = filter_payload("delta4")
        r3 = raw_compress(d3, [{"id": lzma.FILTER_DELTA, "dist": 4}, lz2])
        blocks.append((d3, r3, [(lzma.FILTER_DELTA, bytes([3])), (lzma.FILTER_LZMA2, lz2_prop)], True, False))
        write(out, f"xz_multiblock_{cname}.xz", xz_stream(blocks, cid))

    # LZMA2 dictionary code 40 (4 GiB - 1) exceeds the 4 GiB memory limit.
    # Build a normal block, then encode it with the code-40 property byte.
    d = payload(800, 55)
    r = raw_compress(d, [lz2])
    write(out, "xz_dict40.xz",
          xz_stream([(d, r, [(lzma.FILTER_LZMA2, bytes([40]))], True, True)], 1))

    # --- Arcadyan obfuscated LZMA --------------------------------------
    arc_stream = lzma.compress(payload(900, 66), format=lzma.FORMAT_ALONE,
                               filters=[{"id": lzma.FILTER_LZMA1, "preset": 6,
                                         "dict_size": 1 << 23}])
    # Ensure header is prop 0x5D / dict 0x00800000 -> magic 00 D5 08 00.
    assert arc_stream[0] == 0x5D and arc_stream[1:5] == b"\x00\x00\x80\x00"
    cont = arcadyan_wrap(arc_stream)
    assert cont[0x68:0x6C] == b"\x00\xD5\x08\x00"
    write(out, "arcadyan.bin", cont)
    write(out, "arcadyan_embed.bin", b"\xAA" * 17 + cont + b"\xBB" * 9)
    # Too small (< = 0x100 available) even though it carries the magic.
    small = bytearray(cont[:0x100])
    small[0x68:0x6C] = b"\x00\xD5\x08\x00"
    write(out, "arcadyan_small.bin", bytes(small))
    write(out, "arcadyan_min101.bin",
          arcadyan_wrap(arc_stream, min_len=0x101))
    write(out, "arcadyan_header_only.bin",
          arcadyan_wrap(arc_stream[:14], min_len=0x200))
    write(out, "arcadyan_magic_at_0.bin",
          b"\x00\xD5\x08\x00" + bytes(0x100))
    write(out, "arcadyan_magic_at_67.bin",
          b"\xAA" * 0x67 + b"\x00\xD5\x08\x00" + bytes(0x100))
    # Valid magic but corrupt stream.
    bad = bytearray(cont)
    bad[0x90] ^= 0xFF
    write(out, "arcadyan_badstream.bin", bytes(bad))
    # Magic present but container has no valid deobfuscated stream.
    junk = bytearray(0x400)
    for i in range(len(junk)):
        junk[i] = (i * 53 + 7) & 0xFF
    junk[0x68:0x6C] = b"\x00\xD5\x08\x00"
    write(out, "arcadyan_junk.bin", bytes(junk))

    # --- Streams that no compressor writes, and joined ones ---------------
    hello = "fd377a585a000004e6d6b44604c00a06210116000000000000000000aa308ea601000568656c6c6f0a000000a56097f194f6fde0000126063a933b0a1fb6f37d010000000004595a"
    hello_bad = bytearray.fromhex(hello)
    hello_bad[58] ^= 1
    xzt = "fd377a585a0000016922de360200210116000000742fe5a3e0004300185d00341949ee8def8c690decdf3006ed7e2e3fceaeb23000000000553a345a000130445106718e9042990d010000000001595a"
    joined = xzt + xzt
    joined_bad = bytearray.fromhex(joined)
    joined_bad[len(xzt) // 2 + 30] ^= 0xFF
    streams = {
        # LZMA2 must start with a dictionary reset; rejected.
        "xz_lzma2_no_dict_reset.xz":
            "fd377a585a0000016922de360200210100000000372797d602000468656c6c6f0000000086a6103600011905bce8eccb9042990d010000000001595a",
        # Uncompressed LZMA2 chunk resets the dictionary; accepted, 35 bytes out.
        "xz_lzma2_uncomp_chunk_reset_ok.xz":
            "fd377a585a0000016922de360200210100000000372797d60100063031323334353601000278797ac0001800166c003098886643526e32559158d79258051cbcdafb83f800000000fd92df3c00013e2324df24c39042990d010000000001595a",
        # Match reaching behind the dictionary reset; rejected.
        "xz_lzma2_match_behind_reset_bad.xz":
            "fd377a585a0000016922de360200210100000000372797d601000f3031323334353637383941424344454601000278797ac00005000600008c647e000000000002a0598b00013719dfbdead49042990d010000000001595a",
        # Chunk after the reset does not set new properties; rejected.
        "xz_lzma2_no_new_props_bad.xz":
            "fd377a585a0000016922de360200210100000000372797d6e00005000a5d00309888983ecbdeccd74101000278797aa00002000700339a9a0ac19d800000000036d94b480001350cb63b018b9042990d010000000001595a",
        # An uncompressed chunk only, in a padded block header.
        "xz_stored.xz": hello,
        # The same with a wrong check.
        "xz_stored_bad_check.xz": hello_bad.hex(),
        "xz_joined_two.xz": joined,
        # Damaged data in the second stream.
        "xz_joined_two_bad_second.xz": joined_bad.hex(),
    }
    for name, hexdata in streams.items():
        write(out, name, bytes.fromhex(hexdata))
    write(out, "xz_second_half.bin",
          b"A" * 5000 + bytes.fromhex(xzt) + b"\x01\x02\x03")

    # Optional ARM64 / RISC-V filters using the system xz CLI if present.
    xz = shutil.which("xz")
    if xz:
        for name, opt in [("arm64", "--arm64"), ("riscv", "--riscv")]:
            try:
                if name == "arm64":
                    data = b"".join(bytes([0x00, 0x00, 0x00, 0x94, 0x21, 0x00, 0x00, 0x90,
                                           0x00, 0x00, 0x00, 0x14]) for _ in range(100))
                else:
                    data = b"".join(bytes([0xEF, 0x00, 0x00, 0x00, 0x17, 0x01, 0x00, 0x00]) for _ in range(100))
                p = subprocess.run([xz, "--format=xz", "--check=crc64", opt,
                                    "--lzma2=preset=6", "-c"], input=data,
                                   capture_output=True, timeout=10)
                if p.returncode == 0 and p.stdout:
                    write(out, f"xz_filter_{name}.xz", p.stdout)
            except Exception:
                pass


if __name__ == "__main__":
    main()
