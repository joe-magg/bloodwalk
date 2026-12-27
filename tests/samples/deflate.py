#!/usr/bin/env python3
"""Generate deterministic samples for the deflate tag signatures.

Covers gzip, zlib, gpg_signed, bzip2, compressd: valid streams at offset 0,
embedded streams (for --search-all on short signatures) and inputs just past
each reject condition. Stdlib only; every file is below 256 KiB.
"""
import bz2, gzip, os, random, struct, sys, zlib

def stored_block(data, final=True):
    n = len(data)
    return bytes([
        1 if final else 0,
        n & 0xFF, (n >> 8) & 0xFF,
        (~n) & 0xFF, ((~n) >> 8) & 0xFF,
    ]) + data

def raw_deflate(data):
    c = zlib.compressobj(level=9, wbits=-15)
    return c.compress(data) + c.flush()

def bzip2_with_fake_start(seed=1):
    """A valid stream of two blocks, the first of which contains, as data, the bits that a
    block starts with. Its symbols are chosen, and what they decode to is worked out."""
    rnd = random.Random(seed)
    magic = f"{0x314159265359:048b}"
    n_symbols = 258
    # Lengths 8 (254 symbols) and 9 (4), which is a complete code.
    lens = [8] * 254 + [9] * 4
    code, codes = 0, {}
    for length in (8, 9):
        for s in range(n_symbols):
            if lens[s] == length:
                codes[f"{code:0{length}b}"] = s
                code += 1
        code <<= 1
    back = {s: c for c, s in codes.items()}
    def block(want):
        while True:
            symbols = [rnd.randrange(2, 257) for _ in range(300)]
            if want:
                # Read the magic number, and random bits after it, as symbols.
                bits = magic + "".join(rnd.choice("01") for _ in range(40))
                found = []
                while len(bits) > 20:
                    n = 8 if bits[:8] in codes else 9
                    found.append(codes[bits[:n]])
                    bits = bits[n:]
                if 257 in found or found[-1] < 2:
                    continue
                symbols = symbols[:100] + found + symbols[100:]
            symbols.append(257)
            break
        order, last, run, digit = list(range(256)), [], 0, 1
        for s in symbols:
            if s < 2:
                run += digit << s
                digit *= 2
                continue
            last += [order[0]] * run
            run, digit = 0, 1
            if s < 257:
                order.insert(0, order.pop(s - 1))
                last.append(order[0])
        # The inverse transform must be one cycle, or a compressor could not have written it.
        rows = sorted(range(len(last)), key=lambda i: (last[i], i))
        out, row = [], rows[0]
        for _ in last:
            out.append(last[row])
            row = rows[row]
        plain, i, same = bytearray(), 0, 0
        while i < len(out):
            same = same + 1 if plain and i and out[i] == out[i - 1] and same else 1
            plain.append(out[i])
            i += 1
            if same == 4:
                if i == len(out):
                    return block(want)
                plain += bytes([out[i - 1]]) * out[i]
                i, same = i + 1, 0
        crc = 0xFFFFFFFF
        for b in plain:
            crc ^= b << 24
            for _ in range(8):
                crc = (crc << 1 ^ (0x04C11DB7 if crc >> 31 else 0)) & 0xFFFFFFFF
        crc ^= 0xFFFFFFFF
        selectors = -(-len(symbols) // 50)
        bits = magic + f"{crc:032b}" + "0" + f"{0:024b}" + "1" * 272 + f"{2:03b}" + f"{selectors:015b}" + "0" * selectors
        for _ in range(2):
            now = 8
            bits += f"{now:05b}"
            for length in lens:
                bits += "10" * (length - now) + "0"
                now = length
        return bits + "".join(back[s] for s in symbols), crc, bytes(plain)
    a, crc_a, plain_a = block(True)
    b, crc_b, plain_b = block(False)
    total = ((crc_a << 1 | crc_a >> 31) & 0xFFFFFFFF) ^ crc_b
    bits = "".join(f"{x:08b}" for x in b"BZh1") + a + b + f"{0x177245385090:048b}{total:032b}"
    bits += "0" * (-len(bits) % 8)
    data = int(bits, 2).to_bytes(len(bits) // 8, "big")
    return data, plain_a + plain_b

def dynamic_block(literals, distances):
    """A dynamic block of eight 'a' that declares this many codes. Only 'a', the end
    marker and the first two distances have one."""
    lengths = [0] * (literals + distances)
    for i in (97, 256, literals, literals + 1):
        lengths[i] = 1
    bits = ["1", "01"]  # last block, dynamic; numbers are written from their lowest bit
    number = lambda v, n: bits.append(f"{v:0{n}b}"[::-1])
    number(literals - 257, 5)
    number(distances - 1, 5)
    number(18 - 4, 4)
    for symbol in (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1):
        number({0: 1, 1: 2, 18: 2}.get(symbol, 0), 3)
    i = 0
    while i < len(lengths):
        run = next((k for k in range(i, len(lengths)) if lengths[k]), len(lengths)) - i
        if run >= 11:
            run = min(run, 138)
            bits.append("11")
            number(run - 11, 7)
        else:
            run = 1
            bits.append("10" if lengths[i] else "0")
        i += run
    bits.append("0" * 8 + "1")
    text = "".join(bits)
    return bytes(int(text[k:k + 8][::-1], 2) for k in range(0, len(text), 8))

def gzip_header(flags=0, mtime=0, xfl=0, osid=3, extra=b"", name=None, comment=None):
    h = bytearray(b"\x1f\x8b\x08")
    h.append(flags)
    h += struct.pack("<I", mtime)
    h += bytes([xfl, osid])
    if flags & 0x04:
        h += struct.pack("<HH", 0x1234, len(extra)) + extra
    if flags & 0x08:
        h += (name if name is not None else b"sample") + b"\x00"
    if flags & 0x10:
        h += (comment if comment is not None else b"note") + b"\x00"
    if flags & 0x02:
        h += b"\x00\x00"
    return bytes(h)

def gzip_member(payload, header=None, trailer=True):
    if header is None:
        header = gzip_header()
    body = header + raw_deflate(payload)
    if trailer:
        body += struct.pack("<II", zlib.crc32(payload) & 0xFFFFFFFF, len(payload) & 0xFFFFFFFF)
    return body

def write(outdir, name, data):
    assert len(data) < 256 * 1024
    with open(os.path.join(outdir, name), "wb") as f:
        f.write(data)

def main():
    if len(sys.argv) != 2:
        sys.exit("usage: deflate.py OUTDIR")
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    payload = b"hello deflate world\n" * 8

    # ---- gzip ----
    write(outdir, "gzip_valid0.gz", gzip.compress(payload, mtime=0))
    gz_embed = gzip_member(b"embedded gzip\n")
    write(outdir, "gzip_embedded.bin", b"\x00\xaa\x55\xfe" + gz_embed + b"\x11\x22\x33\x44")
    hdr_all = gzip_header(0x1E, mtime=1234567890, xfl=2, osid=0,
                          extra=b"\x01\x02\x03", name=b"name.txt", comment=b"a comment")
    write(outdir, "gzip_all_fields.gz", gzip_member(b"all fields\n", hdr_all))
    for osid, label in [(0, "fat"), (13, "acorn"), (255, "unknown")]:
        write(outdir, f"gzip_os_{label}.gz", gzip_member(b"os\n", gzip_header(osid=osid)))
    write(outdir, "gzip_os_all.bin", b"".join(gzip_member(b"os\n", gzip_header(osid=n)) for n in range(256)))
    write(outdir, "gzip_os_14_invalid.bin", gzip_member(b"x", gzip_header(osid=14)))
    h = gzip_header(mtime=0)
    write(outdir, "gzip_wrong_method.bin", b"\x1f\x8b\x07\x00\x00\x00\x00\x00\x00\x03" + raw_deflate(b"x"))
    write(outdir, "gzip_reserved_flag.bin", gzip_member(b"x", gzip_header(flags=0x20)))
    write(outdir, "gzip_unknown_os.bin", gzip_member(b"x", gzip_header(osid=0x80)))
    write(outdir, "gzip_truncated_header.bin", b"\x1f\x8b\x08\x00\x00\x00")
    write(outdir, "gzip_truncated_extra.bin", gzip_header(flags=0x04)[:12] + b"\x01\x02")
    bad_extra = bytearray(gzip_header(flags=0x04))
    struct.pack_into("<H", bad_extra, 12, 100)
    write(outdir, "gzip_extra_overrun.gz",
          bytes(bad_extra) + raw_deflate(b"x") + struct.pack("<II", zlib.crc32(b"x") & 0xFFFFFFFF, 1))
    write(outdir, "gzip_bad_name.bin", gzip_header(flags=0x08)[:10] + b"no-nul-here")
    write(outdir, "gzip_comment_no_nul.bin", gzip_header(flags=0x10)[:10] + b"no-nul")
    # An invalid UTF-8 name is read as "" and advances the header by one byte.
    for flag, label in ((0x08, "name"), (0x10, "comment")):
        body = b"quirk"
        write(outdir, f"gzip_bad_utf8_{label}.gz",
              gzip_header(flags=flag)[:10] + b"\xff" + raw_deflate(body)
              + struct.pack("<II", zlib.crc32(body) & 0xFFFFFFFF, len(body)))
    write(outdir, "gzip_crc_flag.gz",
          gzip_member(b"crc flag\n", gzip_header(flags=0x02)))
    write(outdir, "gzip_empty_deflate.bin", h[:10] + stored_block(b"") + struct.pack("<II", 0, 0))
    write(outdir, "gzip_bad_block_type.bin", h[:10] + b"\x07" + b"\x00" * 8)
    write(outdir, "gzip_truncated_deflate.bin", (h[:10] + raw_deflate(b"abcdef")[:-1]) + b"\x00" * 12)
    write(outdir, "gzip_trailing_bad_trailer.bin", h[:10] + raw_deflate(b"trailer ignored") + b"\xff\xff\xff\xff\x00\x00\x00\x00")
    # At most 286 literal and 30 distance codes may be declared.
    for literals, distances in ((257, 2), (286, 30), (287, 2), (288, 2), (257, 31), (257, 32)):
        write(outdir, f"gzip_codes_{literals}_{distances}.gz", h[:10] + dynamic_block(literals, distances) + bytes(8))
    # miniz_oxide accepts wrapping-window corruptions that strict inflaters reject:
    # single-byte flips at offsets 55/56 of the upstream gzip fixture.
    upstream_gz = bytes.fromhex(
        "1f8b080844f4246700036c73622d72656c656173650073f10c0e09f2748af774b10d4d2acd2b29e572818a04"
        "b9fab83a06bbda1a19e91998c0459dfd5d5cfd1c7d5d6db31273732be1c22eaec1ce419e"
        "01219efe7eb64a108314c01af54c157c428295b800ea364ea068000000"
    )
    for off in (55, 56):
        m = bytearray(upstream_gz)
        m[off] = 12
        write(outdir, f"gzip_corrupt_accept_{off}.gz", bytes(m))

    # ---- zlib ----
    zbody = zlib.compress(payload, 9)
    assert len(zbody) > 2
    for hdr, label in [(b"\x78\x9c", "9c"), (b"\x78\xda", "da"), (b"\x78\x5e", "5e")]:
        write(outdir, f"zlib_valid_{label}.z", hdr + zbody[2:])
    write(outdir, "zlib_embedded.bin", b"\x00\x11\x22\x33" + b"\x78\x9c" + zbody[2:] + b"\x99\x88")
    bad_adler = zbody[:-1] + bytes([zbody[-1] ^ 1])
    write(outdir, "zlib_bad_adler.z", bad_adler)
    write(outdir, "zlib_bad_magic.z", b"\x78\x01" + zbody[2:])
    write(outdir, "zlib_truncated_deflate.z", b"\x78\x9c" + raw_deflate(payload)[:10] + b"\x00")
    write(outdir, "zlib_empty.z", b"\x78\x9c" + stored_block(b"") + b"\x00\x00\x00\x01")
    write(outdir, "zlib_missing_checksum.z", b"\x78\x9c" + raw_deflate(b"no checksum"))
    # Checksum verified: trailing data is ignored, multiple blocks stream, and
    # a large decompressed payload exercises Adler-32 across decode pieces.
    write(outdir, "zlib_valid_trailing.z", zbody + b"\xde\xad\xbe\xef\x00")
    multi = (b"\x78\x9c" + stored_block(b"abc", final=False)
             + stored_block(b"de", final=True)
             + struct.pack(">I", zlib.adler32(b"abcde") & 0xFFFFFFFF))
    write(outdir, "zlib_multi_block.z", multi)
    large_plain = b"abcdefghij" * 20000
    write(outdir, "zlib_large.z", zlib.compress(large_plain, 9))

    # ---- gpg_signed ----
    raw = raw_deflate(b"gpg signed payload\n")
    write(outdir, "gpg_valid0.bin", b"\xa3\x01" + raw)
    write(outdir, "gpg_embedded.bin", b"\x00\x55\xaa" + b"\xa3\x01" + raw + b"\xde\xad\xbe\xef")
    write(outdir, "gpg_empty.bin", b"\xa3\x01" + stored_block(b"") + b"\x00\x00\x00\x00")
    write(outdir, "gpg_truncated.bin", b"\xa3\x01" + raw[:-1] + b"\x00" * 12)
    write(outdir, "gpg_garbage.bin", b"\xa3\x01\xff\xff\xff\xff")
    write(outdir, "gpg_short.bin", b"\xa3\x01\x00")
    write(outdir, "gpg_trailing.bin",
          b"\xa3\x01" + raw_deflate(b"gpg with trailing\n")
          + b"\x12\x34\x56\x78\x99")

    # ---- bzip2 ----
    bz = bz2.compress(payload, 9)
    write(outdir, "bzip2_valid0.bz2", bz)
    write(outdir, "bzip2_embedded.bin", b"\x00\xff\x00" + bz + b"\xaa\xbb\xcc")
    for lvl in range(1, 10):
        write(outdir, f"bzip2_level{lvl}.bz2", bz2.compress(b"level %d\n" % lvl, lvl))
    write(outdir, "bzip2_empty.bz2", bz2.compress(b"", 9))
    write(outdir, "bzip2_trailing.bz2", bz + b"\x55" * 13)
    write(outdir, "bzip2_bad_level.bz2", b"BZh0" + bz[4:])
    bad_block_crc = bytearray(bz)
    bad_block_crc[10] ^= 1
    write(outdir, "bzip2_bad_block_crc.bz2", bytes(bad_block_crc))
    bad_body = bytearray(bz)
    bad_body[22] ^= 0x40
    write(outdir, "bzip2_bad_body.bz2", bytes(bad_body))
    bad_eof = bytearray(bz)
    bad_eof[-2] ^= 1
    write(outdir, "bzip2_bad_eof.bz2", bytes(bad_eof))
    bad_eos = bytearray(bz)
    bad_eos[-10] ^= 1
    write(outdir, "bzip2_bad_eos.bz2", bytes(bad_eos))
    fake, _ = bzip2_with_fake_start()
    write(outdir, "bzip2_fake_block_start.bz2", fake)
    many = bz2.compress(random.Random(2).randbytes(200000) + b"some text, " * 9000, 1)
    write(outdir, "bzip2_many_blocks.bz2", many)
    write(outdir, "bzip2_many_blocks_cut.bz2", many[:150000])
    write(outdir, "bzip2_garbage.bin", b"\x42\x5a\x68\x39\x31\x41\x59\x26\x53\x59" + bytes(range(40)))

    # ---- compressd ----
    write(outdir, "compressd_valid0.Z", b"\x1f\x9d\x90compressed payload\n")
    write(outdir, "compressd_embedded.bin", b"\x00\x11\x22" + b"\x1f\x9d\x90payload")
    write(outdir, "compressd_short.Z", b"\x1f\x9d\x90")
    write(outdir, "compressd_bad_magic.bin", b"\x1f\x9d\x91payload")
    write(outdir, "compressd_two_bytes.bin", b"\x1f\x9d")

    # ---- streams that no compressor writes ----
    gz = "1f8b0800000000000003"
    tr = "0000000000000000"
    lone = "ede3b1000000608000b0e52f55811c230010"
    stored_data = bytes(i % 251 for i in range(65535))
    stored = (stored_block(stored_data, final=False)
              + stored_block(b"", final=False)
              + stored_block(stored_data, final=False)
              + stored_block(stored_data, final=True))
    damaged = bytearray(stored)
    damaged[len(damaged) - 65535 - 2] = 1
    streams = {
        # Non-complete Huffman table that libbzip2 still decodes to the payload.
        "bzip2_permissive_huffman.bz2":
            "425a6838314159265359cb26ec090000035980001040000040020401002000221868100760c16177245385090cb26ec090",
        # Randomised block; libbzip2 applies BZ2_rNums XOR masks before RLE1.
        "bzip2_randomised_block.bz2":
            "425a6833314159265359783ee1f8800000500040000001200021008283177245385090783ee1f8",
        # Inverse BWT with several cycles; the walk starts where libbzip2's ends.
        "bzip2_bwt_not_one_cycle.bz2":
            "425a6838314159265359bef394268000018128000000a00008200031eaaaa7ffffeaaaaaaa7fffffff8dfffff016c4177245385090bef3942626",
        # Randomised by hand: first byte to flip is the block's last.
        "bzip2_randomised_last_byte.bz2":
            "425a68373141592653593ddb5879800049c002fc0000000000c000393ffa9ea54ff6a33fff55555553ffffffff5553fdaaaaaaaa9ffe87fffbdfea94fdfa939fffea8a9ffffffe53efbfbefefbefefec2ee48a70a1207bb6b0f2",
        # Lone distance code of 12 bits, on its own symbol path.
        "gzip_lone_distance_onpath.gz": gz + lone + tr,
        # Leaves the lone-distance path after bit 10; reads as symbol 0 (first way).
        "gzip_lone_distance_offpath_a.gz":
            gz + "ede3b1000000608000b0e52f55811c63000a" + tr,
        # Leaves the lone-distance path after bit 10; reads as symbol 0 (second way).
        "gzip_lone_distance_offpath_b.gz":
            gz + "ede3b1000000608000b0e52f55811c630014" + tr,
        # Lone distance code stream rejected by the decoder.
        "gzip_lone_distance_reject.gz":
            gz + "ede3b1000000608000b0e52f55811c630005" + tr,
        # Four stored blocks across the end of a piece, valid.
        "gzip_stored_blocks_valid.gz":
            (bytes.fromhex(gz) + stored + bytes(8)).hex(),
        # Four stored blocks with the last block's length complement damaged.
        "gzip_stored_blocks_damaged.gz":
            (bytes.fromhex(gz) + bytes(damaged) + bytes(8)).hex(),
    }
    # The end of the file in the middle of a stream, before and after its first output.
    for cut in (10, 15, 16, 17):
        streams[f"gzip_lone_distance_cut_{cut}.gz"] = gz + lone[:2 * cut]
    for name, hexdata in streams.items():
        write(outdir, name, bytes.fromhex(hexdata))

if __name__ == "__main__":
    main()
