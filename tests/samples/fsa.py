#!/usr/bin/env python3
"""Generate small sample files for FSA signatures: squashfs, cramfs, romfs, ext.

Usage: fsa.py OUTDIR

Stdlib only; deterministic.  Real mkfs/mksquashfs tools are used when present
and skipped otherwise.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile

OUT = None


def write(name, data):
    assert len(data) < 256 * 1024, (name, len(data))
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


def p16(x, le=True):
    return struct.pack("<H" if le else ">H", x & 0xFFFF)


def p32(x, le=True):
    return struct.pack("<I" if le else ">I", x & 0xFFFFFFFF)


def p64(x, le=True):
    return struct.pack("<Q" if le else ">Q", x & 0xFFFFFFFFFFFFFFFF)


def put(buf, off, data):
    buf[off:off + len(data)] = data


# ---------------------------------------------------------------- squashfs

SQ_METIME = 0x672699BF  # 2024-11-02 21:29:35 UTC


def sq_v4(major=4, little=True, magic=b"hsqs", prefix=0, image_size=300,
          file_len=None, inode_count=42, mtime=SQ_METIME, block_size=131072,
          block_log=17, compression=1, uid_start=200, uid_entry=0,
          uid_entry_width=8):
    hsize = 56
    if file_len is None:
        file_len = max(image_size, uid_start + uid_entry_width, 132)
    total = prefix + file_len
    b = bytearray(b"\xaa" * prefix + b"\x00" * file_len)
    put(b, prefix, magic)
    put(b, prefix + 4, p32(inode_count, little))
    put(b, prefix + 8, p32(mtime, little))
    put(b, prefix + 12, p32(block_size, little))
    put(b, prefix + 16, p32(3, little))          # fragment_count
    put(b, prefix + 20, p16(compression, little))
    put(b, prefix + 22, p16(block_log, little))
    put(b, prefix + 24, p16(0xC0, little))       # flags
    put(b, prefix + 26, p16(1, little))          # id_count
    if major == 4:
        put(b, prefix + 28, p16(4, little))
        put(b, prefix + 30, p16(0, little))
        put(b, prefix + 32, p64(0x20, little))   # root_inode_ref
        put(b, prefix + 40, p64(image_size, little))
        put(b, prefix + 48, p64(uid_start, little))
    else:
        # 3.1.0 parses the v3 layout for v1..v3 as well.
        put(b, prefix + 4, p32(inode_count, little))
        put(b, prefix + 8, p32(image_size, little))   # bytes_used_2
        put(b, prefix + 12, p32(uid_start, little))   # uid_start_2
        put(b, prefix + 28, p16(major, little))
        put(b, prefix + 30, p16(0, little))
        put(b, prefix + 32, p16(0, little))           # block_size_1
        put(b, prefix + 34, p16(block_log, little))
        put(b, prefix + 36, bytes([0]))               # flags
        put(b, prefix + 37, bytes([1]))               # uid_count
        put(b, prefix + 38, bytes([0]))               # guid_count
        put(b, prefix + 39, p32(mtime, little))
        put(b, prefix + 43, p64(0, little))           # root_inode_ref
        put(b, prefix + 51, p32(block_size, little))
        put(b, prefix + 55, p32(0, little))           # fragment_entry_count
        put(b, prefix + 59, p32(0, little))
        put(b, prefix + 63, p64(image_size, little))
        put(b, prefix + 71, p64(uid_start, little))
        put(b, prefix + 79, p64(0, little))
        put(b, prefix + 87, p64(0, little))
        put(b, prefix + 95, p64(0, little))
        put(b, prefix + 103, p64(0, little))
        put(b, prefix + 111, p64(0, little))
    assert (prefix + uid_start + uid_entry_width) <= total or uid_entry == 0
    if uid_entry != 0 or uid_entry_width == 8:
        if prefix + uid_start + uid_entry_width <= total:
            put(b, prefix + uid_start,
                p64(uid_entry, little) if uid_entry_width == 8 else p32(uid_entry, little))
    return bytes(b)


def make_squashfs():
    # Registered magic byte strings on an otherwise valid v4 header;
    # hsqs is the normal image (sq_v4_le.bin).
    for tag, magic in [
        ("sqsh", b"sqsh"), ("sqlz", b"sqlz"),
        ("qshs", b"qshs"), ("tqsh", b"tqsh"), ("hsqt", b"hsqt"),
        ("shsq", b"shsq"),
    ]:
        write(f"sq_magic_{tag}.bin", sq_v4(magic=magic))

    # Non-zero offsets.
    write("sq_v4_le_embed.bin", sq_v4(prefix=37))
    write("sq_v4_be_embed.bin", sq_v4(little=False, magic=b"sqsh", prefix=23))

    # Versions 1..4 in both byte orders. Versions 1 and 2 take their image
    # size and UID table offset from the *_2 fields, not the v3 layout fields.
    for major in (1, 2, 3):
        write(f"sq_v{major}_le.bin", sq_v4(major=major, little=True,
                                          magic=b"hsqs", block_size=65536, block_log=16))
        write(f"sq_v{major}_be.bin", sq_v4(major=major, little=False,
                                          magic=b"sqsh", block_size=65536, block_log=16))
    for major in (1, 2):
        for little, tag, magic in ((True, "le", b"hsqs"), (False, "be", b"sqsh")):
            good = bytearray(sq_v4(major=major, little=little, magic=magic,
                                   block_size=65536, block_log=16,
                                   uid_entry=0, uid_entry_width=4))
            # Bogus v3-layout image_size (+63) and uid_start (+71) are ignored.
            put(good, 63, p64(1, little))
            put(good, 71, p64(2, little))
            write(f"sq_v{major}_{tag}_fields2_ok.bin", bytes(good))
            # *_2 image_size at +8 wins over a sane v3-layout size.
            badsize = bytearray(sq_v4(major=major, little=little, magic=magic,
                                      block_size=65536, block_log=16,
                                      uid_entry=0, uid_entry_width=4))
            put(badsize, 8, p32(120, little))
            write(f"sq_v{major}_{tag}_bytes_used_120.bin", bytes(badsize))
            past = bytearray(sq_v4(major=major, little=little, magic=magic,
                                   block_size=65536, block_log=16,
                                   uid_entry=0, uid_entry_width=4))
            put(past, 8, p32(301, little))
            write(f"sq_v{major}_{tag}_bytes_used_past_eof.bin", bytes(past))
            # *_2 uid_start at +12 wins; 119 is not past the 119-byte header.
            baduid = bytearray(sq_v4(major=major, little=little, magic=magic,
                                     block_size=65536, block_log=16,
                                     uid_entry=0, uid_entry_width=4))
            put(baduid, 12, p32(119, little))
            write(f"sq_v{major}_{tag}_uid_start_119.bin", bytes(baduid))
            # First UID entry is a u32 for v1/v2; out of range rejects.
            badentry = bytearray(sq_v4(major=major, little=little, magic=magic,
                                       block_size=65536, block_log=16,
                                       uid_entry=301, uid_entry_width=4))
            write(f"sq_v{major}_{tag}_uid_entry_301.bin", bytes(badentry))
    write("sq_v4_le.bin", sq_v4())
    write("sq_v4_be.bin", sq_v4(little=False, magic=b"sqsh"))

    # Compression names: unknown (0) plus rejected ids.
    write("sq_comp_unknown.bin", sq_v4(compression=0))
    for cid in range(2, 7):
        write(f"sq_comp_{cid}.bin", sq_v4(compression=cid))
    write("sq_comp_bad7.bin", sq_v4(compression=7))
    write("sq_comp_bad65535.bin", sq_v4(compression=65535))

    # Block size / block log boundaries.
    for name, bs, bl in [
        ("bs1", 1, 0), ("bs4096", 4096, 12), ("bs65536", 65536, 16),
        ("bs1048576", 1048576, 20), ("bs_nonpow2", 131073, 17),
    ]:
        write(f"sq_{name}.bin", sq_v4(block_size=bs, block_log=bl))
    write("sq_block_size_zero.bin", sq_v4(block_size=0, block_log=0))
    write("sq_block_log_high.bin", sq_v4(block_size=4096, block_log=13))
    write("sq_block_log_low.bin", sq_v4(block_size=65536, block_log=15))

    # image_size boundaries.
    write("sq_image_120.bin", sq_v4(image_size=120, uid_start=100))
    write("sq_image_121.bin", sq_v4(image_size=121, uid_start=100, file_len=200))
    write("sq_image_gt_avail.bin", sq_v4(image_size=301, uid_start=200, file_len=300))
    write("sq_short120.bin", sq_v4()[:120])

    # UID table pointer and entry checks (v4 u64).
    write("sq_uid_start_56.bin", sq_v4(uid_start=56))
    write("sq_uid_start_57.bin", sq_v4(uid_start=57, uid_entry=0))
    write("sq_uid_start_past_eof.bin", sq_v4(uid_start=290, uid_entry=0, file_len=300))
    write("sq_uid_start_300.bin",
          sq_v4(uid_start=300, uid_entry=0, image_size=300, file_len=300))
    write("sq_uid_entry_56.bin", sq_v4(uid_entry=56))
    write("sq_uid_entry_57.bin", sq_v4(uid_entry=57))
    write("sq_uid_entry_eq_size.bin", sq_v4(uid_entry=300))
    write("sq_uid_entry_gt_size.bin", sq_v4(uid_entry=301))
    write("sq_uid_entry_short.bin", sq_v4(uid_start=300, image_size=304,
                                          file_len=304, uid_entry=0))

    # UID entry checks for v3 (u32).
    write("sq_v3_uid_entry_119.bin", sq_v4(major=3, uid_start=200, uid_entry=119,
                                           uid_entry_width=4))
    write("sq_v3_uid_entry_120.bin", sq_v4(major=3, uid_start=200, uid_entry=120,
                                           uid_entry_width=4))
    write("sq_v3_uid_entry_300.bin", sq_v4(major=3, uid_start=200, uid_entry=300,
                                           uid_entry_width=4))
    write("sq_v3_uid_entry_301.bin", sq_v4(major=3, uid_start=200, uid_entry=301,
                                           uid_entry_width=4))
    write("sq_v3_uid_start_119.bin", sq_v4(major=3, uid_start=119, uid_entry=0,
                                           uid_entry_width=4))
    write("sq_v3_uid_start_120.bin", sq_v4(major=3, uid_start=120, uid_entry=0,
                                           uid_entry_width=4))
    v3 = bytearray(sq_v4(major=3, block_size=65536, block_log=16,
                         uid_entry=0, uid_entry_width=4))
    put(v3, 63, p64(1, True))
    put(v3, 71, p64(2, True))
    write("sq_v3_le_fields2_ignored.bin", bytes(v3))

    # Version rejections.
    v0 = bytearray(sq_v4())
    put(v0, 28, p16(0, True))
    write("sq_version_0.bin", bytes(v0))
    v5 = bytearray(sq_v4())
    put(v5, 28, p16(5, True))
    write("sq_version_5.bin", bytes(v5))
    v9be = bytearray(sq_v4())
    put(v9be, 28, p16(9, False))
    write("sq_version_9be.bin", bytes(v9be))

    # Wrapping uid_table_start = offset + uid_start (Rust release wraps).
    wrap = bytearray(sq_v4(prefix=100, image_size=300, uid_start=0, file_len=300))
    put(wrap, 100 + 48, p64((1 << 64) - 100 + 80, True))
    put(wrap, 80, b"\x00" * 8)
    write("sq_uid_wrap.bin", bytes(wrap))

    # Real mksquashfs v4 images for the available compressors/block sizes.
    mk = shutil.which("mksquashfs")
    if mk:
        src = tempfile.mkdtemp(prefix="fsa-sq-")
        try:
            os.makedirs(os.path.join(src, "sub"))
            with open(os.path.join(src, "a.txt"), "wb") as f:
                f.write(b"hello squashfs\n")
            with open(os.path.join(src, "sub", "b.bin"), "wb") as f:
                f.write(bytes(range(64)))
            run = os.path.join(src, "run")
            with open(run, "wb") as f:
                f.write(b"#!/bin/sh\necho hi\n")
            os.chmod(run, 0o755)
            os.symlink("a.txt", os.path.join(src, "link"))
            os.utime(src, (0, 0))
            for root, dirs, files in os.walk(src):
                for n in dirs + files:
                    p = os.path.join(root, n)
                    if not os.path.islink(p):
                        os.utime(p, (0, 0))
            combos = [
                ("gzip", "4096"), ("lzo", "65536"), ("lz4", "131072"),
                ("xz", "131072"), ("zstd", "131072"), ("lzma", "65536"),
            ]
            for comp, bs in combos:
                out = os.path.join(tempfile.gettempdir(), f"fsa-sq-{os.getpid()}-{comp}.sqsh")
                try:
                    p = subprocess.run(
                        [mk, src, out, "-noappend", "-no-xattrs", "-all-time", "0",
                         "-mkfs-time", "0", "-comp", comp, "-b", bs,
                         "-quiet", "-no-progress"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                    if p.returncode == 0 and os.path.exists(out):
                        data = open(out, "rb").read()
                        if len(data) < 256 * 1024:
                            write(f"sq_real_{comp}.sqsh", data)
                finally:
                    if os.path.exists(out):
                        os.unlink(out)
        finally:
            shutil.rmtree(src, ignore_errors=True)


# ------------------------------------------------------------------ cramfs

def cramfs_image(size, endian="little", file_count=2, magic_ok=True,
                 checksum_flip=False, body=b""):
    le = endian == "little"
    if len(body) < size:
        body = body + b"\x00" * (size - len(body))
    b = bytearray(body[:size])
    put(b, 0, p32(0x28CD3D45, le) if magic_ok else p32(0x12345678, le))
    put(b, 4, p32(size, le))
    put(b, 16, b"Compressed ROMFS")
    put(b, 44, p32(file_count, le))
    # checksum field is zero while computing crc over the whole image
    put(b, 32, b"\x00\x00\x00\x00")
    import zlib
    crc = zlib.crc32(b) & 0xFFFFFFFF
    if checksum_flip:
        crc ^= 1
    put(b, 32, p32(crc, le))
    return bytes(b)


def make_cramfs():
    base = cramfs_image(64, "little", file_count=2)
    write("cr_le_64.bin", base)
    write("cr_be_64.bin", cramfs_image(64, "big", file_count=2))
    write("cr_bad_crc.bin", cramfs_image(64, "little", file_count=2,
                                         checksum_flip=True))
    write("cr_size_48.bin", cramfs_image(48, "little"))
    write("cr_size_49.bin", cramfs_image(49, "little"))
    # reported size larger than file
    big = bytearray(cramfs_image(64, "little"))
    put(big, 4, p32(4096, True))
    write("cr_size_gt_avail.bin", bytes(big))
    # embedded at a non-zero offset
    prefix = b"\x5a" * 17
    write("cr_le_embed.bin", prefix + cramfs_image(64, "little"))
    write("cr_be_embed.bin", b"\x5a" * 9 + cramfs_image(64, "big"))
    # wrong magic
    write("cr_bad_magic.bin", cramfs_image(64, "little", magic_ok=False))
    # Magic string at offset 0: parser offset would underflow.
    short = bytearray(64)
    put(short, 0, b"Compressed ROMFS")
    write("cr_magic_at_zero.bin", bytes(short))
    write("cr_magic_at_10.bin", b"\x5a" * 10 + b"Compressed ROMFS" + bytes(40))
    # truncated header after magic match
    write("cr_trunc.bin", cramfs_image(64, "little")[:40])

    # Real mkfs.cramfs images (both byte orders) when available.
    mk = shutil.which("mkfs.cramfs")
    if mk:
        src = tempfile.mkdtemp(prefix="fsa-cr-")
        try:
            os.makedirs(os.path.join(src, "sub"))
            with open(os.path.join(src, "a.txt"), "wb") as f:
                f.write(b"hello cramfs\n")
            with open(os.path.join(src, "sub", "b.txt"), "wb") as f:
                f.write(b"nested\n")
            os.symlink("a.txt", os.path.join(src, "link"))
            os.chmod(os.path.join(src, "a.txt"), 0o755)
            for endian in ("little", "big"):
                out = os.path.join(tempfile.gettempdir(), f"fsa-cr-{os.getpid()}-{endian}.img")
                try:
                    p = subprocess.run(
                        [mk, "-N", endian, "-n", "vol", "-e", "1", src, out],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                    if p.returncode == 0 and os.path.exists(out):
                        data = open(out, "rb").read()
                        if len(data) < 256 * 1024:
                            write(f"cr_real_{endian}.img", data)
                finally:
                    if os.path.exists(out):
                        os.unlink(out)
        finally:
            shutil.rmtree(src, ignore_errors=True)


# ------------------------------------------------------------------- romfs

def align16(x):
    return (x + 15) & ~15


class REnt:
    def __init__(self, name, typ, data=b"", info=0, executable=False):
        self.name = name
        self.typ = typ
        self.data = data
        self.info = info
        self.executable = executable
        self.children = None
        self.off = 0


def romfs_build(volume, entries, image_size=None, crc=True):
    vol = volume.encode() if isinstance(volume, str) else volume
    img = bytearray(16 + align16(len(vol) + 1))
    put(img, 0, b"-rom1fs-")
    put(img, 16, vol)
    end_hdr = len(img)
    next_free = end_hdr

    def allocate(ents):
        nonlocal next_free
        base = next_free
        off = base
        for e in ents:
            e.off = off
            nb = e.name.encode()
            data_off = 16 + align16(len(nb) + 1)
            off += align16(data_off + len(e.data))
        next_free = off
        for e in ents:
            if e.typ == 1 and e.children is not None:
                e.info = allocate(e.children)
        return base

    allocate(entries)
    total = next_free
    if total % 4:
        total += 4 - (total % 4)
    if len(img) < total:
        img.extend(b"\x00" * (total - len(img)))
    size = total if image_size is None else image_size
    put(img, 8, struct.pack(">I", size))

    def emit(ents):
        for i, e in enumerate(ents):
            nxt = ents[i + 1].off if i + 1 < len(ents) else 0
            raw = (nxt & 0xFFFFFFF0) | (e.typ & 7) | (8 if e.executable else 0)
            eo = e.off
            put(img, eo, struct.pack(">I", raw))
            put(img, eo + 4, struct.pack(">I", e.info))
            put(img, eo + 8, struct.pack(">I", len(e.data)))
            put(img, eo + 12, b"\x00\x00\x00\x00")
            nb = e.name.encode()
            put(img, eo + 16, nb)
            do = eo + 16 + align16(len(nb) + 1)
            put(img, do, e.data)
            if e.typ == 1 and e.children is not None:
                emit(e.children)

    emit(entries)
    if crc:
        crc_len = min(512, size)
        if crc_len % 4:
            crc_len -= crc_len % 4
        s = 0
        for i in range(0, crc_len, 4):
            s = (s + struct.unpack(">I", img[i:i + 4])[0]) & 0xFFFFFFFF
        # checksum field (bytes 12..16) must make the sum zero
        put(img, 12, struct.pack(">I", (-s) & 0xFFFFFFFF))
        s = 0
        for i in range(0, crc_len, 4):
            s = (s + struct.unpack(">I", img[i:i + 4])[0]) & 0xFFFFFFFF
        assert s == 0, (hex(s), crc_len)
    if image_size is not None:
        img = img[:image_size]
    return bytes(img)


def make_romfs():
    def rich_tree():
        d = REnt("d", 1)
        sub = REnt("sub", 1)
        sub.children = [
            REnt("deep.txt", 2, b"deep data\n"),
        ]
        d.children = [
            REnt("f", 2, b"hello\n"),
            REnt("run", 2, b"#!/bin/sh\n", executable=True),
            REnt("lrel", 3, b"f"),
            REnt("lup", 3, b"../top.txt"),
            sub,
        ]
        return [
            REnt(".", 1, info=0),
            REnt("..", 1, info=0),
            d,
            REnt("top.txt", 2, b"top\x00"),
            REnt("run", 2, b"#!/bin/sh\necho hi\n", executable=True),
            REnt("lrel", 3, b"d/f"),
            REnt("labs", 3, b"/d/f"),
            REnt("lsub", 3, b"d/sub/deep.txt"),
            REnt("cdev", 5, info=(1 << 16) | 3),
            REnt("bdev", 4, info=(8 << 16) | 0),
            REnt("fifo", 7),
            REnt("sock", 6),
            REnt("hard", 0, b"d/f"),
        ]

    write("romfs_rich.bin", romfs_build("vol", rich_tree()))
    write("romfs_rich_embed.bin", b"\x5a" * 17 + romfs_build("vol", rich_tree()))

    minimal = [REnt("x", 2, b"")]  # zero-length regular file
    write("romfs_minimal.bin", romfs_build("vol", minimal))
    empty_d = REnt("d", 1)
    empty_d.children = [REnt("f", 2, b"in empty volume\n")]
    write("romfs_empty_volume.bin", romfs_build("", [
        REnt("a.txt", 2, b"hello\n"), empty_d,
    ]))
    write("romfs_volume_dir.bin", romfs_build("sub/vol", rich_tree()))
    write("romfs_volume_up.bin", romfs_build("../vol", rich_tree()))
    write("romfs_big_over512.bin", romfs_build("vol", [
        REnt("big", 2, bytes((i * 7) % 256 for i in range(600))),
    ]))
    # Symlink target ".." from a subdirectory resolves back to the volume root.
    nested = REnt("d", 1)
    nested.children = [REnt("up", 3, b"..")]
    write("romfs_symlink_dots.bin", romfs_build("vol", [nested]))

    # Deep (non-cyclic) directory nesting.
    leaf = REnt("leaf.txt", 2, b"bottom\n")
    cur = leaf
    for i in range(70):
        d = REnt(f"d{i}", 1)
        d.children = [cur]
        cur = d
    write("romfs_deep.bin", romfs_build("vol", [cur]))

    # Reject conditions.
    good = romfs_build("vol", [REnt("x", 2, b"data")])
    bad = bytearray(good)
    bad[12] ^= 1
    write("romfs_bad_crc.bin", bytes(bad))

    # The checksum holds over whole words, but the size is no multiple of 4.
    odd = bytearray(good)
    odd[8:16] = struct.pack(">II", len(good) - 2, 0)
    total = sum(struct.unpack(f">{len(odd) // 4}I", odd))
    odd[12:16] = struct.pack(">I", -total & 0xFFFFFFFF)
    write("romfs_size_not_words.bin", bytes(odd))

    small = bytearray(good)
    put(small, 8, struct.pack(">I", 16))
    write("romfs_size_16.bin", bytes(small))
    toolarge = bytearray(good)
    put(toolarge, 8, struct.pack(">I", len(good) + 4))
    write("romfs_size_gt_avail.bin", bytes(toolarge))
    odd = bytearray(good)
    put(odd, 8, struct.pack(">I", 18))
    write("romfs_size_18.bin", bytes(odd[:18]))

    # Header only: no root entries.
    hdr = bytearray(b"-rom1fs-" + struct.pack(">II", 32, 0) + b"vol" + b"\x00" * 13)
    # 16 + 16 = 32 bytes; volume padded to 16 bytes.
    s = sum(struct.unpack(">I", hdr[i:i + 4])[0] for i in range(0, 32, 4)) & 0xFFFFFFFF
    put(hdr, 12, struct.pack(">I", (-s) & 0xFFFFFFFF))
    write("romfs_no_entries.bin", bytes(hdr))

    # Entry with empty name.
    en = bytearray(hdr) + b"\x00" * 32
    put(en, 8, struct.pack(">I", len(en)))
    s = sum(struct.unpack(">I", en[i:i + 4])[0] for i in range(0, min(512, len(en)), 4)) & 0xFFFFFFFF
    put(en, 12, b"\x00\x00\x00\x00")
    s = sum(struct.unpack(">I", en[i:i + 4])[0] for i in range(0, min(512, len(en)), 4)) & 0xFFFFFFFF
    put(en, 12, struct.pack(">I", (-s) & 0xFFFFFFFF))
    write("romfs_empty_name.bin", bytes(en))

    # Out-of-bounds entry data.
    oob = bytearray(romfs_build("vol", [REnt("x", 2, b"abcd")]))
    # root entry at 32; size field at root+8
    put(oob, 32 + 8, struct.pack(">I", 0xFFFFFF00))
    write("romfs_entry_oob.bin", bytes(oob))

    # Symlink target is not valid UTF-8.
    write("romfs_bad_symlink_utf8.bin",
          romfs_build("vol", [REnt("l", 3, b"\xff\xfe")]))

    # Only ignored / unsupported entries in the root list.
    write("romfs_only_dot.bin", romfs_build("vol", [REnt(".", 1, info=0)]))
    write("romfs_only_device.bin", romfs_build("vol", [
        REnt("cdev", 5, info=(1 << 16) | 3),
        REnt("fifo", 7),
    ]))


# --------------------------------------------------------------------- ext

def ext_magic_bytes(state, errors, minor=0):
    return struct.pack("<HHHH", 0xEF53, state, errors, minor)[:8]


def ext_build(base=0, length=None, blocks_count=6, inodes_count=100,
              reserved=1, free_blocks=4, first_data=0, log_block=1,
              state=1, errors=1, minor=0, creator_os=0, rev_level=1,
              file_length=None, magic_override=None):
    if length is None:
        # All of it: a hit that ends past the file is dropped, whatever it says.
        size = blocks_count * (1024 << log_block)
        length = size if 2048 <= size <= 1 << 16 else 2048
    total = base + length if file_length is None else file_length
    b = bytearray(b"\x33" * total)
    put(b, base + 1024, b"\x00" * min(1024, max(0, total - (base + 1024))))
    sb = base + 1024
    put(b, sb, p32(inodes_count, True))
    put(b, sb + 4, p32(blocks_count, True))
    put(b, sb + 8, p32(reserved, True))
    put(b, sb + 12, p32(free_blocks, True))
    put(b, sb + 16, p32(90, True))  # free_inodes_count
    put(b, sb + 20, p32(first_data, True))
    put(b, sb + 24, p32(log_block, True))
    if magic_override is not None:
        pat = magic_override
    else:
        pat = struct.pack("<HHHH", 0xEF53, state, errors, minor)[:8]
    put(b, sb + 56, pat)
    put(b, sb + 72, p32(creator_os, True))
    put(b, sb + 76, p32(rev_level, True))
    put(b, sb + 80, p16(1000, True))
    put(b, sb + 82, p16(1000, True))
    return bytes(b)


def make_ext():
    # All six registered state/errors magic patterns.
    for state in (1, 2, 3):
        for errors in (1, 2, 3):
            write(f"ext_magic_s{state}_e{errors}.bin",
                  ext_build(state=state, errors=errors))

    write("ext_embed.bin", ext_build(base=13))
    write("ext_os_hurd.bin", ext_build(creator_os=1))
    write("ext_os_masix.bin", ext_build(creator_os=2))
    write("ext_os_freebsd.bin", ext_build(creator_os=3))
    write("ext_os_lites.bin", ext_build(creator_os=4))
    write("ext_log0.bin", ext_build(log_block=0))
    write("ext_log2.bin", ext_build(log_block=2))
    write("ext_first_data_1.bin", ext_build(first_data=1))
    write("ext_rev0.bin", ext_build(rev_level=0))
    write("ext_blocks_max.bin", ext_build(blocks_count=0xFFFFFFFF, log_block=2))
    write("ext_blocks_one.bin", ext_build(blocks_count=1))

    # Reject boundaries.
    write("ext_os_5.bin", ext_build(creator_os=5))
    write("ext_rev_2.bin", ext_build(rev_level=2))
    write("ext_first_data_2.bin", ext_build(first_data=2))
    write("ext_log_3.bin", ext_build(log_block=3))
    write("ext_short_2047.bin", ext_build(length=2047))
    # magic pattern at file offset 56 (below the 1080 requirement)
    off0 = bytearray(ext_build(base=0, length=2048))
    put(off0, 56, ext_magic_bytes(1, 1, 0))
    # remove/garble the normal magic so only the bogus early one exists
    put(off0, 1080, b"\x00" * 8)
    write("ext_magic_before_base.bin", bytes(off0))
    x = bytearray(ext_build(length=2048))
    put(x, 1080, b"\x00" * 8)
    put(x, 1079, ext_magic_bytes(1, 1, 0))
    write("ext_magic_at_1079.bin", bytes(x))
    # magic at 1080 but not enough 2048 bytes after image start
    full = ext_build(base=13, length=2048)
    write("ext_embed_short.bin", full[:-1])

    # Real mkfs.ext2/3/4 images at different block sizes/revisions, truncated
    # to 128 KiB because the parser only reads the first 2048 bytes.
    src = tempfile.mkdtemp(prefix="fsa-ext-")
    try:
        os.makedirs(os.path.join(src, "dir"))
        with open(os.path.join(src, "a.txt"), "wb") as f:
            f.write(b"hello ext\n")
        with open(os.path.join(src, "dir", "b"), "wb") as f:
            f.write(b"x\n")
        for fs, bs in [("ext2", 1024), ("ext2", 2048), ("ext2", 4096),
                       ("ext3", 1024), ("ext3", 2048), ("ext3", 4096),
                       ("ext4", 1024), ("ext4", 2048), ("ext4", 4096)]:
            mk = shutil.which(f"mkfs.{fs}")
            if not mk:
                continue
            out = os.path.join(tempfile.gettempdir(),
                               f"fsa-ext-{os.getpid()}-{fs}-{bs}.img")
            try:
                cmd = [
                    mk, "-q", "-F", "-b", str(bs), "-I", "128",
                    "-O", "none,^has_journal,^metadata_csum,^64bit",
                    "-E", "lazy_itable_init=0,nodiscard,root_owner=0:0",
                    "-U", "00000000-0000-0000-0000-000000000000",
                    "-L", "vol", "-d", src, out, "240k",
                ]
                p = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=30)
                if p.returncode == 0 and os.path.exists(out):
                    data = open(out, "rb").read()
                    write(f"ext_real_{fs}_{bs}.img", data)
            finally:
                if os.path.exists(out):
                    os.unlink(out)
        # revision 0 ext2 image
        mk = shutil.which("mkfs.ext2")
        if mk:
            out = os.path.join(tempfile.gettempdir(),
                               f"fsa-ext-{os.getpid()}-ext2-r0.img")
            try:
                cmd = [
                    mk, "-q", "-F", "-b", "1024", "-I", "128",
                    "-E", "lazy_itable_init=0,nodiscard,root_owner=0:0,revision=0",
                    "-U", "00000000-0000-0000-0000-000000000000",
                    "-d", src, out, "240k",
                ]
                p = subprocess.run(cmd, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=30)
                if p.returncode == 0 and os.path.exists(out):
                    data = open(out, "rb").read()
                    write("ext_real_ext2_r0.img", data)
            finally:
                if os.path.exists(out):
                    os.unlink(out)
    finally:
        shutil.rmtree(src, ignore_errors=True)


def main():
    global OUT
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    OUT = sys.argv[1]
    os.makedirs(OUT, exist_ok=True)
    make_squashfs()
    make_cramfs()
    make_romfs()
    make_ext()


if __name__ == "__main__":
    main()
