#!/usr/bin/env python3
"""Samples for logfs. Stdlib only, deterministic. Each file name starts with
the format it belongs to (tests/formats.toml)."""
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)

MAGIC = b"\x7a\x3a\x8e\x5c\xb9\xd5\xbf\x67"
MAGIC_OFFSET = 0x18


def put(name, data):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


def logfs(base=0, size=112, pad0=0, pad1=0, magic=MAGIC, magic_at=MAGIC_OFFSET,
          length=None, crc=0x12345678):
    """A LogFS image after `base` junk bytes, magic at magic_at from base.

    The superblock fields are big endian; only pad0 and pad1 are validated by
    the parser, while the CRC and the other levels are ignored.
    """
    total = base + (length if length is not None else max(size, 112))
    b = bytearray(b"\x5a" * total)
    b[base + magic_at:base + magic_at + 8] = magic
    sb = base + MAGIC_OFFSET
    if sb + 88 <= len(b) and magic_at == MAGIC_OFFSET:
        struct.pack_into(">I", b, sb + 8, crc)
        # six level/shift bytes at sb+12, then pad0 (u32), pad1 (u16), size (u64)
        b[sb + 12:sb + 18] = bytes([0, 0, 0, 0, 0, 0])
        struct.pack_into(">I", b, sb + 18, pad0)
        struct.pack_into(">H", b, sb + 22, pad1)
        struct.pack_into(">Q", b, sb + 24, size)
        # Fields after the size are arbitrary and ignored.
        struct.pack_into(">I", b, sb + 32, 0x1000)
        struct.pack_into(">I", b, sb + 36, 4)
        struct.pack_into(">QQQQQQ", b, sb + 40, 1, 2, 3, 4, 5, 6)
    return bytes(b)


# Valid superblocks: at offset 0, embedded, zero and larger declared sizes.
put("logfs_valid.bin", logfs(size=112))
put("logfs_valid_4096.bin", logfs(size=4096))
put("logfs_valid_embed.bin", logfs(base=37, size=256))
put("logfs_valid_size0.bin", logfs(size=0))
put("logfs_valid_size_4294967296.bin", logfs(size=0x100000000, length=112))
put("logfs_valid_size_max.bin",
    logfs(size=(1 << 64) - 1, length=112))
put("logfs_valid_ignored_fields.bin", logfs(size=512, crc=0xFFFFFFFF))
# Declared size larger than the file: the scan drops such a hit.
put("logfs_size_gt_avail.bin", logfs(size=2048, length=112))

# Rejections: nonzero padding, magic below its rewind, wrong magic, truncation.
put("logfs_reject_pad0.bin", logfs(size=256, pad0=1))
put("logfs_reject_pad1.bin", logfs(size=256, pad1=1))
put("logfs_reject_magic_at_zero.bin", logfs(size=256, magic_at=0))
put("logfs_reject_magic_below_rewind.bin", logfs(size=256, magic_at=0x10))
put("logfs_reject_magic_at_23.bin", logfs(size=256, magic_at=0x17))
put("logfs_reject_wrong_magic.bin",
    logfs(size=256, magic=b"\x7a\x3a\x8e\x5c\xb9\xd5\xbf\x66"))
put("logfs_reject_truncated_111.bin", logfs(size=111, length=111))
