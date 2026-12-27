#!/usr/bin/env python3
"""Generate fwheader samples: uimage, trx, packimg, dlob, seama, chk.

    python3 tests/samples/fwheader.py OUTDIR

Every sample is deterministic and under 256 KiB. Files cover each signature at
offset 0, embedded at a non-zero offset, and just past its reject conditions
(plus uImage extractor naming and TRX partition layout cases).
"""
import os
import struct
import sys
import zlib


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def write(outdir, name, data):
    assert len(data) < 256 * 1024, (name, len(data))
    with open(os.path.join(outdir, name), "wb") as f:
        f.write(data)


def prefix(n, fill=0xAA):
    return bytes([fill]) * n


# ---- uImage ---------------------------------------------------------------

def uimage(payload=b"uimage payload", name=b"test", os=5, cpu=5, image=2,
           comp=0, timestamp=1700000000, load=0x80000000, entry=0x80000000,
           data_size=None, data_crc=None, bad_header_crc=False,
           bad_data_crc=False, magic=b"\x27\x05\x19\x56"):
    if data_size is None:
        data_size = len(payload)
    if data_crc is None:
        data_crc = crc32(payload)
        if bad_data_crc:
            data_crc ^= 1
    name_field = name[:32].ljust(32, b"\x00")
    hdr = bytearray(struct.pack(">4s6I4B32s", magic, 0, timestamp, data_size,
                                load, entry, data_crc, os, cpu, image, comp,
                                name_field))
    hcrc = crc32(bytes(hdr))
    if bad_header_crc:
        hcrc ^= 1
    struct.pack_into(">I", hdr, 4, hcrc)
    return bytes(hdr) + payload


def gen_uimage(outdir):
    ok = uimage()
    okli = uimage(magic=b"OKLI")
    write(outdir, "uimage_ok.bin", ok)
    # Every number that has a name, and the first ones that have none.
    write(outdir, "uimage_names.bin", b"".join(
        uimage(**{field: n}) for field, last in (("os", 30), ("cpu", 28), ("image", 45), ("comp", 7)) for n in range(last + 1)))
    write(outdir, "uimage_embedded.bin", prefix(13) + ok)
    write(outdir, "uimage_okli.bin", okli)
    write(outdir, "uimage_okli_embedded.bin", prefix(9) + okli)
    write(outdir, "uimage_okli_bad_header_crc.bin",
          uimage(magic=b"OKLI", bad_header_crc=True))
    write(outdir, "uimage_bad_header_crc.bin", uimage(bad_header_crc=True))
    write(outdir, "uimage_bad_header_crc_embedded.bin",
          prefix(13) + uimage(bad_header_crc=True))
    write(outdir, "uimage_bad_header_and_data_crc.bin",
          uimage(bad_header_crc=True, bad_data_crc=True))
    write(outdir, "uimage_bad_data_crc.bin", uimage(bad_data_crc=True))
    write(outdir, "uimage_bad_data_crc_embedded.bin",
          prefix(13) + uimage(bad_data_crc=True))
    write(outdir, "uimage_zero_data.bin", uimage(payload=b"", data_size=0,
                                                  data_crc=0))
    write(outdir, "uimage_zero_data_bad_crc.bin",
          uimage(payload=b"", data_size=0, data_crc=1))
    write(outdir, "uimage_unknown_os.bin", uimage(os=30))
    write(outdir, "uimage_unknown_cpu.bin", uimage(cpu=9))
    write(outdir, "uimage_unknown_image.bin", uimage(image=45))
    write(outdir, "uimage_unknown_comp.bin", uimage(comp=7))
    write(outdir, "uimage_arm_gzip.bin",
          uimage(cpu=2, comp=1, load=0xDEADBEEF, entry=0x1A2B3C4D))
    write(outdir, "uimage_short_header.bin", ok[:63])
    write(outdir, "uimage_truncated_data.bin", ok[:-1])
    write(outdir, "uimage_bad_magic.bin", b"OKLJ" + ok[4:])

    write(outdir, "uimage_name_spaces.bin", uimage(name=b"my image name"))
    write(outdir, "uimage_name_empty.bin", uimage(name=b""))
    write(outdir, "uimage_name_slash.bin", uimage(name=b"dir/img"))
    write(outdir, "uimage_name_dotdot.bin", uimage(name=b"../escape"))
    write(outdir, "uimage_name_traversal.bin", uimage(name=b"a/../b"))
    write(outdir, "uimage_name_leading_slash.bin", uimage(name=b"/abs"))
    write(outdir, "uimage_name_dot.bin", uimage(name=b"."))
    write(outdir, "uimage_name_invalid_utf8.bin", uimage(name=b"\xff\xfe"))
    write(outdir, "uimage_timestamp_max.bin", uimage(timestamp=0xFFFFFFFF))


# ---- TRX ------------------------------------------------------------------

def trx(version=2, total=64, parts=(32, 0, 0, 0), flags=0, file_len=None,
        bad_crc=False, bad_payload_crc=False):
    parts = tuple(parts) + (0,) * (4 - len(parts))
    n = max(32, total if file_len is None else file_len)
    buf = bytearray(n)
    struct.pack_into("<4sIIHH4I", buf, 0, b"HDR0", total, 0, flags, version,
                     *parts[:4])
    if 12 <= total <= n:
        csum = crc32(bytes(buf[12:total])) ^ 0xFFFFFFFF
    else:
        csum = 0
    if bad_crc:
        csum ^= 1
    struct.pack_into("<I", buf, 8, csum)
    if bad_payload_crc:
        buf[n - 1] ^= 1
    return bytes(buf)


def gen_trx(outdir):
    v1_one = trx(version=1, total=64, parts=(32, 0, 0, 0))
    v2_all = trx(version=2, total=64, parts=(32, 40, 48, 56))
    write(outdir, "trx_v1_zero.bin", trx(version=1, total=64, parts=(0, 0, 0, 0)))
    write(outdir, "trx_v1_one.bin", v1_one)
    write(outdir, "trx_v1_all.bin",
          trx(version=1, total=64, parts=(32, 40, 48, 999)))
    write(outdir, "trx_v2_zero.bin", trx(version=2, total=64, parts=(0, 0, 0, 0)))
    write(outdir, "trx_v2_one.bin", trx(version=2, total=64, parts=(32, 0, 0, 0)))
    write(outdir, "trx_v2_all.bin", v2_all)
    write(outdir, "trx_v1_embedded.bin", prefix(11) + v1_one)
    write(outdir, "trx_v2_embedded.bin", prefix(17) + v2_all)

    write(outdir, "trx_bad_checksum.bin", trx(version=2, total=64,
                                              parts=(32, 40, 0, 0), bad_crc=True))
    write(outdir, "trx_bad_payload_crc.bin",
          trx(version=2, total=64, parts=(32, 40, 0, 0), bad_payload_crc=True))
    write(outdir, "trx_total_32.bin", trx(version=2, total=32))
    write(outdir, "trx_total_fits_but_truncated.bin",
          trx(version=2, total=80, parts=(32, 40, 0, 0), file_len=64))
    write(outdir, "trx_bad_version0.bin", trx(version=0, total=64))
    write(outdir, "trx_bad_version3.bin", trx(version=3, total=64))
    write(outdir, "trx_p1_oob.bin", trx(version=2, total=64, parts=(65, 0, 0, 0)))
    write(outdir, "trx_p2_oob.bin", trx(version=2, total=64, parts=(32, 65, 0, 0)))
    write(outdir, "trx_p3_oob.bin", trx(version=2, total=64, parts=(32, 40, 65, 0)))
    write(outdir, "trx_v2_p4_oob.bin",
          trx(version=2, total=64, parts=(32, 40, 0, 500)))
    write(outdir, "trx_part_at_end.bin", trx(version=2, total=64, parts=(32, 64, 0, 0)))
    write(outdir, "trx_out_of_order_first.bin",
          trx(version=2, total=64, parts=(40, 32, 0, 0)))
    write(outdir, "trx_out_of_order_late.bin",
          trx(version=2, total=64, parts=(32, 48, 40, 0)))
    write(outdir, "trx_part_at_total.bin",
          trx(version=2, total=64, parts=(64, 0, 0, 0)))
    write(outdir, "trx_short_header.bin", trx(version=2, total=64)[:31])


# ---- PackImg --------------------------------------------------------------

def packimg(data_size=8, actual_data=8, buf_len=None,
            magic=b"--PaCkImGs--"):
    joined = 32 + actual_data
    n = joined if buf_len is None else buf_len
    buf = bytearray(n)
    buf[:12] = magic[:12].ljust(12, b"\x00")
    if n >= 20:
        struct.pack_into("<I", buf, 12, 0)
        struct.pack_into("<I", buf, 16, data_size)
    return bytes(buf)


def gen_packimg(outdir):
    ok = packimg(8, 8)
    write(outdir, "packimg_ok.bin", ok)
    write(outdir, "packimg_embedded.bin", prefix(5) + ok)
    write(outdir, "packimg_zero_data.bin", packimg(0, 0))
    write(outdir, "packimg_oversized_by_one.bin", packimg(9, 8))
    write(outdir, "packimg_one_byte_short.bin", packimg(8, 8, buf_len=39))
    write(outdir, "packimg_short_structure.bin", packimg(8, 8, buf_len=19))


# ---- DLOB -----------------------------------------------------------------

def dlob(p1_meta=4, p1_data=0, p2_magic=0x5EA3A417, p2_meta=8, p2_data=512,
         buf_len=None, magic=0x5EA3A417):
    p2_off = 12 + p1_meta
    header = p2_off + 28 + p2_meta
    n = header + p2_data if buf_len is None else buf_len
    buf = bytearray(n)
    if n >= 12:
        struct.pack_into(">III", buf, 0, magic, p1_meta, p1_data)
    if p2_off >= 0 and p2_off + 12 <= n:
        struct.pack_into(">III", buf, p2_off, p2_magic, p2_meta, p2_data)
    return bytes(buf)


def gen_dlob(outdir):
    ok = dlob()
    write(outdir, "dlob_ok.bin", ok)
    write(outdir, "dlob_embedded.bin", prefix(6) + ok)
    write(outdir, "dlob_p1_data_nonzero.bin", dlob(p1_data=1))
    write(outdir, "dlob_p2_magic_mismatch.bin", dlob(p2_magic=0x5EA3A418))
    write(outdir, "dlob_header_eq_data.bin", dlob(p2_data=52))
    write(outdir, "dlob_header_gt_data.bin", dlob(p2_data=40))
    write(outdir, "dlob_available_short.bin", ok[:-1])
    write(outdir, "dlob_p2_oob.bin", dlob(p1_meta=0xFFFFFFFF, buf_len=128))
    write(outdir, "dlob_zero_data_size.bin", dlob(p2_data=0))
    write(outdir, "dlob_short_part1.bin", ok[:11])


# ---- SEAMA ----------------------------------------------------------------

def seama(big=True, desc_size=8, data_size=32, buf_len=None,
          magic=None):
    endian = ">" if big else "<"
    if magic is None:
        magic = b"\x5e\xa3\xa4\x17" if big else b"\x17\xa4\xa3\x5e"
    header_size = 28 + desc_size
    n = header_size + data_size if buf_len is None else buf_len
    buf = bytearray(n)
    if n >= 28:
        struct.pack_into(endian + "IIIQQ", buf, 0, 0, desc_size, data_size, 0, 0)
    if n >= 6:
        buf[:6] = magic + b"\x00\x00"
    return bytes(buf)


def gen_seama(outdir):
    be = seama(big=True, desc_size=8, data_size=32)
    write(outdir, "seama_be_ok.bin", be)
    write(outdir, "seama_be_embedded.bin", prefix(9) + be)
    le = seama(big=False, desc_size=0, data_size=16)
    write(outdir, "seama_le_ok.bin", le)
    write(outdir, "seama_le_embedded.bin", prefix(5) + le)
    # Little-endian description_size is a multiple of 65536 because the magic
    # pattern fixes bytes 4 and 5 to zero; stay below 256 KiB.
    write(outdir, "seama_le_desc.bin",
          seama(big=False, desc_size=0x10000, data_size=16))
    be_zero = seama(big=True, desc_size=0, data_size=0)
    write(outdir, "seama_be_zero_data.bin", be_zero)
    write(outdir, "seama_be_one_byte_short.bin", be[:-1])
    write(outdir, "seama_be_desc_oob.bin",
          seama(big=True, desc_size=1000, data_size=32, buf_len=100))
    write(outdir, "seama_le_desc_oob.bin",
          seama(big=False, desc_size=0x20000, data_size=16, buf_len=100))
    write(outdir, "seama_be_short_header.bin", be[:27])
    write(outdir, "seama_bad_magic.bin", b"\x5e\xa3\xa4\x18\x00\x00" +
          b"\x00" * 64)


# ---- CHK ------------------------------------------------------------------

def chk(header_size=64, board=b"XR500", kernel_size=512, rootfs_size=256,
        file_len=None, board_raw=None):
    n = header_size + kernel_size + rootfs_size if file_len is None else file_len
    buf = bytearray(max(n, header_size))
    struct.pack_into(">IIQIIIIII", buf, 0, 0x2A23245E, header_size, 0,
                     0x11223344, 0x55667788, rootfs_size, kernel_size,
                     0x99AABBCC, 0xDDEEFF00)
    raw = board if board_raw is None else board_raw
    if header_size > 40 and raw:
        room = header_size - 40
        buf[40:40 + min(len(raw), room)] = raw[:room]
    return bytes(buf[:n])


def gen_chk(outdir):
    ok = chk()
    write(outdir, "chk_ok.bin", ok)
    write(outdir, "chk_embedded.bin", prefix(13) + ok)
    write(outdir, "chk_header41.bin",
          chk(header_size=41, board=b"A"))
    write(outdir, "chk_header100.bin",
          chk(header_size=100, board=b"LONG_BOARD_ID"))
    write(outdir, "chk_header40.bin", chk(header_size=40, board=b""))
    write(outdir, "chk_header101.bin", chk(header_size=101, board=b"X"))
    write(outdir, "chk_board_empty.bin", chk(board=b""))
    write(outdir, "chk_board_invalid_utf8.bin",
          chk(board_raw=b"\xff\xfe"))
    write(outdir, "chk_zero_data.bin", chk(kernel_size=0, rootfs_size=0))
    write(outdir, "chk_truncated_data.bin", ok[:-1])
    write(outdir, "chk_truncated_header.bin", ok[:63])
    write(outdir, "chk_short_structure.bin", ok[:39])


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: fwheader.py OUTDIR")
    outdir = sys.argv[1]
    os.makedirs(outdir, exist_ok=True)
    gen_uimage(outdir)
    gen_trx(outdir)
    gen_packimg(outdir)
    gen_dlob(outdir)
    gen_seama(outdir)
    gen_chk(outdir)


if __name__ == "__main__":
    main()
