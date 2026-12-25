#!/usr/bin/env python3
"""Generate JFFS2, YAFFS, UBI, UBIFS and BTRFS samples.

    python3 tests/samples/fsb.py OUTDIR

Every sample is deterministic and under 256 KiB. Files cover each signature
at offset 0, embedded at a non-zero offset, and at/just past each reject
condition (CRCs, padding, magic, size boundaries, endianness, sibling
sizes). Real mkfs tools are used only when installed and can produce a small
deterministic image.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib


def write(outdir, name, data):
    assert len(data) < 256 * 1024, (name, len(data))
    with open(os.path.join(outdir, name), "wb") as f:
        f.write(data)


def prefix(n, fill=0xAA):
    return bytes([fill]) * n


# ---- JFFS2 ----------------------------------------------------------------

def jffs2_raw_crc(data):
    """CRC-32 reflected 0xEDB88320, initial 0, no final XOR."""
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0xEDB88320 if crc & 1 else 0)
    return crc & 0xFFFFFFFF


def jffs2_node(size, big, ntype=0xE001, crc_xor=0, magic=0x1985):
    e = ">" if big else "<"
    h = bytearray(struct.pack(e + "HHII", magic, ntype, size, 0))
    crc = (jffs2_raw_crc(h[:8]) ^ crc_xor) & 0xFFFFFFFF
    struct.pack_into(e + "I", h, 8, crc)
    return bytes(h)


def jffs2_roundup(n):
    return (n + 3) & ~3


def jffs2_chain(big=False, ntype=0xE001, sizes=(16, 20, 12),
                crc_xor_at=None, trailing=b""):
    out = bytearray()
    for idx, size in enumerate(sizes):
        out += jffs2_node(size, big, ntype,
                          crc_xor=1 if idx == crc_xor_at else 0)
        target = sum(jffs2_roundup(s) for s in sizes[:idx + 1])
        while len(out) < target:
            out.append(0x41)
    out += trailing
    return bytes(out)


def gen_jffs2(outdir):
    # Every registered magic pattern: directory (0xE001), inode (0xE002),
    # cleanmarker (0x2003), in both endiannesses.
    for big, tag in ((False, "le"), (True, "be")):
        for ntype in (0xE001, 0xE002, 0x2003):
            write(outdir, f"jffs2_{tag}_type_{ntype:04x}_ok.bin",
                  jffs2_chain(big=big, ntype=ntype))

    le = jffs2_chain()
    be = jffs2_chain(big=True)
    write(outdir, "jffs2_embedded_le.bin", prefix(51, 0xCC) + le + prefix(17, 0xFF))
    write(outdir, "jffs2_embedded_be.bin", prefix(19, 0xCC) + be)

    # Node sizes are rounded up to 4-byte boundaries: 13->16, 18->20, 15->16.
    write(outdir, "jffs2_pad_rounding.bin",
          jffs2_chain(sizes=(13, 18, 15)))

    # Trailing bytes after the last valid node are not part of the image.
    write(outdir, "jffs2_trailing_bytes.bin",
          jffs2_chain(trailing=prefix(97, 0xFF)))

    # Gaps up to MAX_PAGE_SIZE (0x20000) past the known end are accepted.
    for gap in (0x10000, 0x10001, 0x20000):
        gap_ok = bytearray()
        gap_ok += jffs2_node(16, False)
        gap_ok += bytes(4)
        gap_ok += bytes(gap)
        gap_ok += jffs2_node(12, False)
        gap_ok += jffs2_node(12, False)
        write(outdir, f"jffs2_gap_{gap:x}_ok.bin", bytes(gap_ok))

    # One byte beyond MAX_PAGE_SIZE: upstream stops scanning before later nodes.
    gap_bad = bytearray()
    gap_bad += jffs2_node(16, False)
    gap_bad += bytes(4)
    gap_bad += bytes(0x20001)
    gap_bad += jffs2_node(12, False)
    gap_bad += jffs2_node(12, False)
    write(outdir, "jffs2_gap_20001_reject.bin", bytes(gap_bad))

    # Reject conditions.
    write(outdir, "jffs2_bad_first_crc.bin",
          jffs2_chain(crc_xor_at=0))
    write(outdir, "jffs2_bad_second_crc.bin",
          jffs2_chain(crc_xor_at=1))
    write(outdir, "jffs2_bad_be_crc.bin",
          jffs2_chain(big=True, crc_xor_at=0))
    write(outdir, "jffs2_two_nodes.bin",
          jffs2_chain(sizes=(16, 16)))
    write(outdir, "jffs2_bad_magic.bin",
          jffs2_node(16, False, magic=0x1986) + bytes(32))

    # First node claims a size that rounds past EOF.
    past = bytearray(jffs2_node(1000, False))
    past += bytes(52)
    write(outdir, "jffs2_first_past_eof.bin", bytes(past))

    # Truncated first header.
    write(outdir, "jffs2_short_header.bin", jffs2_node(16, False)[:11])


# ---- YAFFS ----------------------------------------------------------------

YAFFS_ECC_MAGICS = [
    b"\x00\x00\x10\x00",
    b"\x00\x10\x00\x00",
    b"\xFF\xFF\x00\x00\x10\x00",
    b"\xFF\xFF\x00\x10\x00\x00",
]


def yaffs_put_u16(buf, off, val, big):
    struct.pack_into((">" if big else "<") + "H", buf, off, val)


def yaffs_put_u32(buf, off, val, big):
    struct.pack_into((">" if big else "<") + "I", buf, off, val)


def yaffs_obj(buf, off, obj_type, big, parent_id=1, checksum=0xFFFF):
    yaffs_put_u32(buf, off, obj_type, big)
    yaffs_put_u32(buf, off + 4, parent_id, big)
    yaffs_put_u16(buf, off + 8, checksum, big)


def yaffs_image(page_size=512, spare_size=16, big=False, ecc=0,
                file_blocks=0, total_blocks=3, length=None,
                bad_ecc=False, bad_parent_at=None, bad_checksum_at=None,
                first_type=None):
    """Build an image with objects in consecutive blocks.

    When file_blocks > 0 the first object is a file whose file_size needs that
    many data blocks; otherwise every object is a directory. A valid object
    header is also placed in block 2 for upstream's spare-size probe.
    """
    block = page_size + spare_size
    if length is None:
        length = max(33793, total_blocks * block)
    buf = bytearray(length)
    # Spare-area ECC magic at the start of the spare area of block 0.
    magic = YAFFS_ECC_MAGICS[ecc % len(YAFFS_ECC_MAGICS)]
    if bad_ecc:
        magic = b"\x12\x34\x56\x78"[:len(magic)]
    buf[page_size:page_size + len(magic)] = magic

    blocks = total_blocks
    for i in range(blocks):
        off = i * block
        if off + 10 > length:
            break
        if i == 0:
            if first_type is not None:
                otype = first_type
            else:
                otype = 1 if file_blocks > 0 else 3
        else:
            otype = 3
        parent = 1
        checksum = 0xFFFF
        if bad_parent_at == i:
            parent = 0
        if bad_checksum_at == i:
            checksum = 0
        yaffs_obj(buf, off, otype, big, parent, checksum)
        if i == 0 and file_blocks > 0:
            # File header: 268-byte prefix then mode..file_size (u32 at +24).
            file_size = (file_blocks - 1) * page_size + 1 if file_blocks > 0 else 0
            if off + 268 + 24 + 4 <= length:
                yaffs_put_u32(buf, off + 268 + 24, file_size, big)
    return bytes(buf)


def gen_yaffs(outdir):
    page_sizes = (512, 1024, 2048, 4096, 8192, 16384)
    spare_sizes = (16, 32, 64, 128, 256, 512)
    # Every page/spare combination in both endiannesses. Cycle all four ECC
    # magic patterns across the matrix.
    idx = 0
    for big, tag in ((False, "le"), (True, "be")):
        for page in page_sizes:
            for spare in spare_sizes:
                ecc = idx % len(YAFFS_ECC_MAGICS)
                idx += 1
                data = yaffs_image(page, spare, big=big, ecc=ecc)
                write(outdir, f"yaffs_{tag}_p{page}_s{spare}_ok.bin", data)

    # File object size calculation: first file needs 2 data blocks, plus two
    # directory blocks => 5 blocks total. Block 2 also satisfies the spare probe.
    write(outdir, "yaffs_file_blocks.bin",
          yaffs_image(512, 16, big=False, file_blocks=2, total_blocks=5))

    write(outdir, "yaffs_file_blocks_be.bin",
          yaffs_image(512, 16, big=True, file_blocks=2, total_blocks=5))

    ok = yaffs_image(2048, 64, big=False)
    write(outdir, "yaffs_embedded_le.bin", prefix(37, 0xCC) + ok)
    okb = yaffs_image(4096, 128, big=True)
    write(outdir, "yaffs_embedded_be.bin", prefix(23, 0xCC) + okb)

    # Exact minimum-data boundary: available data must be > 33792.
    at_limit = yaffs_image(512, 16, big=False, length=33792)
    past_limit = yaffs_image(512, 16, big=False, length=33793)
    write(outdir, "yaffs_minlen_33792_reject.bin", at_limit)
    write(outdir, "yaffs_minlen_33793_ok.bin", past_limit)

    # Reject conditions.
    write(outdir, "yaffs_no_ecc_magic.bin",
          yaffs_image(512, 16, big=False, bad_ecc=True))
    write(outdir, "yaffs_bad_second_object.bin",
          yaffs_image(512, 16, big=False, bad_parent_at=1))
    write(outdir, "yaffs_bad_checksum.bin",
          yaffs_image(512, 16, big=False, bad_checksum_at=1))
    write(outdir, "yaffs_bad_spare_probe.bin",
          yaffs_image(512, 16, big=False, bad_parent_at=2))
    # Only block 0 is valid in the image walk: image_size <= 2 blocks.
    write(outdir, "yaffs_too_few_blocks.bin",
          yaffs_image(512, 16, big=False, total_blocks=1))
    # First file claims a huge size so computed image exceeds available data.
    huge = bytearray(yaffs_image(512, 16, big=False, file_blocks=1))
    yaffs_put_u32(huge, 292, 1000000, False)
    write(outdir, "yaffs_huge_file.bin", bytes(huge))


# ---- UBI ------------------------------------------------------------------

def ubi_crc(data):
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def ubi_ec(ec_magic=b"UBI#\x01\x00\x00\x00", vol_off=64, data_off=64,
           ec=0, seq=0, pad1=0, pad2=0, pad3=0, pad4=0, pad5=0,
           crc_xor=0):
    h = bytearray(64)
    h[:len(ec_magic)] = ec_magic
    if pad1:
        h[5:8] = struct.pack(">I", pad1)[1:]
    struct.pack_into(">Q", h, 8, ec)
    struct.pack_into(">II", h, 16, vol_off, data_off)
    struct.pack_into(">I", h, 24, seq)
    struct.pack_into(">QQQQ", h, 28, pad2, pad3, pad4, pad5)
    crc = (ubi_crc(h[:60]) ^ crc_xor) & 0xFFFFFFFF
    struct.pack_into(">I", h, 60, crc)
    return bytes(h)


def ubi_vol(pad1=0, pad2=0, pad3=0, pad4=0, crc_xor=0,
            magic=b"UBI!\x01", volume_id=1):
    h = bytearray(64)
    h[:len(magic)] = magic
    struct.pack_into(">I", h, 8, volume_id)
    struct.pack_into(">I", h, 16, pad1)
    struct.pack_into(">I", h, 36, pad2)
    struct.pack_into(">Q", h, 48, pad3)
    struct.pack_into(">I", h, 56, pad4)
    crc = (ubi_crc(h[:60]) ^ crc_xor) & 0xFFFFFFFF
    struct.pack_into(">I", h, 60, crc)
    return bytes(h)


def ubi_image(vol_offsets=(128, 256, 384), length=None, ec=None, vols=None):
    if ec is None:
        ec = ubi_ec()
    if vols is None:
        vols = {}
    if length is None:
        length = max(vol_offsets) + 64 if vol_offsets else 256
    buf = bytearray(length)
    buf[:64] = ec
    for pos in vol_offsets:
        v = vols.get(pos, ubi_vol())
        end = min(len(buf), pos + 64)
        buf[pos:end] = v[:end - pos]
    return bytes(buf)


def gen_ubi(outdir):
    write(outdir, "ubi_ok.bin", ubi_image((128, 256, 384), length=448))
    write(outdir, "ubi_embedded.bin",
          prefix(41, 0xCC) + ubi_image((128, 256, 384), length=448))

    # Varying LEB sizes.
    write(outdir, "ubi_leb256.bin",
          ubi_image((128, 384, 640), length=800))
    write(outdir, "ubi_leb2048.bin",
          ubi_image((2048, 4096, 6144), length=6208))

    # Missing block: headers at +128, +256, +384, +896 give intervals
    # 128, 128, 512; block_count=4 and most common LEB 128 => size 512.
    write(outdir, "ubi_missing_block.bin",
          ubi_image((128, 256, 384, 896), length=1024))

    # The EC magic is only the five bytes "UBI#\x01": later version/padding
    # bytes are not matched or checked, only covered by the CRC.
    pad1_nonzero = ubi_ec(ec_magic=b"UBI#\x01\x02\x00\x00")
    write(outdir, "ubi_ec_pad1_nonzero_ok.bin",
          ubi_image((128, 256), length=448, ec=pad1_nonzero))
    # A different version byte is not a registered magic.
    write(outdir, "ubi_magic_version2_nomatch.bin",
          ubi_image((128, 256), length=448,
                    ec=ubi_ec(ec_magic=b"UBI#\x02\x00\x00\x00")))

    # EC header CRC covers bytes 0..60 and must match.
    write(outdir, "ubi_bad_ec_crc.bin",
          ubi_image((128, 256, 384), length=448, ec=ubi_ec(crc_xor=1)))
    # EC padding fields 2..5 are ignored when the CRC is valid.
    write(outdir, "ubi_ec_pad2_nonzero_ok.bin",
          ubi_image((128, 256, 384), length=448, ec=ubi_ec(pad2=1)))
    write(outdir, "ubi_ec_pad5_nonzero_ok.bin",
          ubi_image((128, 256, 384), length=448, ec=ubi_ec(pad5=1)))
    # EC offsets must be >= 64 and strictly inside available data.
    write(outdir, "ubi_bad_data_offset.bin",
          ubi_image((128, 256), length=448, ec=ubi_ec(data_off=63)))
    write(outdir, "ubi_bad_volume_offset.bin",
          ubi_image((128, 256), length=448, ec=ubi_ec(vol_off=63)))
    write(outdir, "ubi_offset_at_eof.bin",
          ubi_image((128, 256), length=448, ec=ubi_ec(data_off=448)))

    # Volume header CRC validation: invalid last header leaves only two
    # valid headers 128 and 256 => 2 * 128 = 256.
    vols = {384: ubi_vol(crc_xor=1)}
    write(outdir, "ubi_bad_volume_crc.bin",
          ubi_image((128, 256, 384), length=448, vols=vols))
    # Invalid middle header leaves 128 and 384 => distance 256, count 2.
    vols = {256: ubi_vol(crc_xor=1)}
    write(outdir, "ubi_bad_middle_crc.bin",
          ubi_image((128, 256, 384), length=600, vols=vols))
    # Nonzero padding in the last volume header invalidates it.
    vols = {384: ubi_vol(pad4=1)}
    write(outdir, "ubi_bad_volume_pad.bin",
          ubi_image((128, 256, 384), length=448, vols=vols))

    # No volume headers, or only one valid volume header => no image size.
    write(outdir, "ubi_no_volumes.bin",
          ubi_image((), length=200))
    write(outdir, "ubi_one_volume.bin",
          ubi_image((128,), length=256))


# ---- UBIFS ----------------------------------------------------------------

def ubifs_image(leb_size=1024, leb_count=2, node_type=6, group_type=1,
                pad1=0, pad2=0, crc_xor=0, magic=b"\x31\x18\x10\x06",
                length=4096, corrupt_span_at=None):
    sb = bytearray(4096)
    sb[0:4] = magic
    sb[20] = node_type
    sb[21] = group_type
    struct.pack_into("<I", sb, 22, pad1)
    struct.pack_into("<I", sb, 36, leb_size)
    struct.pack_into("<I", sb, 40, leb_count)
    struct.pack_into("<H", sb, 86, pad2)
    crc = (ubi_crc(sb[8:4096]) ^ crc_xor) & 0xFFFFFFFF
    struct.pack_into("<I", sb, 4, crc)
    if corrupt_span_at is not None:
        sb[corrupt_span_at] ^= 1
    out = bytearray(length)
    out[:min(4096, length)] = sb[:min(4096, length)]
    return bytes(out)


def gen_ubifs(outdir):
    write(outdir, "ubifs_ok.bin",
          ubifs_image(2048, 2, length=4096))
    write(outdir, "ubifs_leb4096_one.bin",
          ubifs_image(4096, 1, length=4096))
    write(outdir, "ubifs_varied_size.bin",
          ubifs_image(2048, 3, length=6144))
    write(outdir, "ubifs_group2_ok.bin",
          ubifs_image(1024, 2, group_type=2, length=4096))
    write(outdir, "ubifs_embedded.bin",
          prefix(29, 0xCC) + ubifs_image(1024, 2, length=4096))

    # Reject conditions.
    write(outdir, "ubifs_bad_crc.bin",
          ubifs_image(2048, 2, crc_xor=1))
    # Corrupt a byte near the end of the 4096-byte CRC-covered span.
    write(outdir, "ubifs_corrupt_crc_span.bin",
          ubifs_image(2048, 2, corrupt_span_at=4090))
    write(outdir, "ubifs_bad_node_type.bin",
          ubifs_image(2048, 2, node_type=7))
    write(outdir, "ubifs_bad_group_type.bin",
          ubifs_image(2048, 2, group_type=3))
    write(outdir, "ubifs_pad1_nonzero.bin",
          ubifs_image(2048, 2, pad1=1))
    write(outdir, "ubifs_pad2_nonzero.bin",
          ubifs_image(2048, 2, pad2=1))
    write(outdir, "ubifs_bad_magic.bin",
          ubifs_image(2048, 2, magic=b"\x31\x18\x10\x07"))
    # One byte short of the 4096-byte superblock/CRC span.
    write(outdir, "ubifs_truncated_4095.bin",
          ubifs_image(2048, 2, length=4095))


# ---- BTRFS ----------------------------------------------------------------

def crc32c(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if crc & 1 else 0)
    return crc ^ 0xFFFFFFFF


def btrfs_image(start=0, total_bytes=65536, bytes_used=8192,
                sector_size=4096, node_size=16384, leaf_size=16384,
                stripe_size=65536, crc_xor=0, magic=b"_BHRfS_M",
                prefix_fill=None, length=None):
    if length is None:
        length = start + 0x11000
    buf = bytearray(length)
    if prefix_fill is not None and start > 0:
        buf[:start] = bytes([prefix_fill]) * start
    sb = start + 0x10000
    buf[sb + 0x40:sb + 0x48] = magic
    struct.pack_into("<Q", buf, sb + 0x70, total_bytes)
    struct.pack_into("<Q", buf, sb + 0x78, bytes_used)
    struct.pack_into("<I", buf, sb + 0x90, sector_size)
    struct.pack_into("<I", buf, sb + 0x94, node_size)
    struct.pack_into("<I", buf, sb + 0x98, leaf_size)
    struct.pack_into("<I", buf, sb + 0x9C, stripe_size)
    crc = (crc32c(bytes(buf[sb + 0x20:sb + 0x1000])) ^ crc_xor) & 0xFFFFFFFF
    struct.pack_into("<I", buf, sb, crc)
    return bytes(buf)


def gen_btrfs(outdir):
    write(outdir, "btrfs_ok.bin", btrfs_image())
    write(outdir, "btrfs_embedded.bin",
          btrfs_image(start=0x80, total_bytes=0x11000, prefix_fill=0xCC))
    write(outdir, "btrfs_variant.bin",
          btrfs_image(total_bytes=32768, bytes_used=4096,
                      sector_size=4096, node_size=8192, leaf_size=8192,
                      stripe_size=32768))

    # Reject conditions.
    write(outdir, "btrfs_bad_crc.bin", btrfs_image(crc_xor=1))
    bad_body = bytearray(btrfs_image())
    bad_body[0x10000 + 0x90] ^= 1
    write(outdir, "btrfs_corrupt_sector_size.bin", bytes(bad_body))
    good = btrfs_image()
    write(outdir, "btrfs_truncated_superblock.bin", good[:-1])
    write(outdir, "btrfs_truncated_to_magic.bin", good[:0x10048])
    # Magic present, but its file offset is one byte less than 0x10040.
    below = bytearray(0x1003F)
    below += b"_BHRfS_M"
    write(outdir, "btrfs_magic_below_rewind.bin", bytes(below))


# ---- real-tool samples (optional) ----------------------------------------

def _run(argv, timeout=20):
    try:
        return subprocess.run(argv, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL,
                              timeout=timeout).returncode
    except (OSError, subprocess.TimeoutExpired):
        return 1


def _make_root(tmp):
    root = os.path.join(tmp, "root")
    os.mkdir(root)
    with open(os.path.join(root, "hello.txt"), "wb") as f:
        f.write(b"hello world\n")
    os.utime(os.path.join(root, "hello.txt"), (1700000000, 1700000000))
    os.utime(root, (1700000000, 1700000000))
    return root


def gen_tools(outdir):
    mk_jffs2 = shutil.which("mkfs.jffs2")
    if mk_jffs2:
        with tempfile.TemporaryDirectory(prefix="fsb-jffs2-") as tmp:
            root = _make_root(tmp)
            for big, tag in ((False, "le"), (True, "be")):
                path = os.path.join(tmp, f"jffs2_{tag}.bin")
                args = [mk_jffs2, "-r", root, "-o", path,
                        "-e", "0x1000", "-p", "0x1000", "-f", "-q"]
                if big:
                    args.append("-b")
                if _run(args) == 0 and os.path.exists(path):
                    data = open(path, "rb").read()
                    if len(data) < 256 * 1024:
                        write(outdir, f"jffs2_tool_{tag}.bin", data)

    mk_ubifs = shutil.which("mkfs.ubifs")
    if mk_ubifs:
        with tempfile.TemporaryDirectory(prefix="fsb-ubifs-") as tmp:
            root = _make_root(tmp)
            path = os.path.join(tmp, "ubifs.bin")
            rc = _run([mk_ubifs, "-r", root, "-o", path,
                       "-m", "2048", "-e", "16384", "-c", "30", "-x", "none"])
            if rc == 0 and os.path.exists(path):
                data = bytearray(open(path, "rb").read())
                if len(data) < 256 * 1024 and len(data) >= 4096:
                    # mkfs.ubifs embeds a random UUID in the superblock.
                    # Zero it and recompute the superblock CRC to keep the
                    # sample deterministic.
                    data[108:124] = bytes(16)
                    struct.pack_into("<I", data, 4, ubi_crc(data[8:4096]))
                    write(outdir, "ubifs_tool.bin", bytes(data))


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: fsb.py OUTDIR")
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    gen_jffs2(outdir)
    gen_yaffs(outdir)
    gen_ubi(outdir)
    gen_ubifs(outdir)
    gen_btrfs(outdir)
    gen_tools(outdir)


if __name__ == "__main__":
    main()
