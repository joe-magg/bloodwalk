#!/usr/bin/env python3
"""Generate archive-format samples for differential testing against Binwalk 3.1.0.

Covers zip, tarball, cpio, rar, cab, 7zip and deb: valid archives at offset 0
and embedded at a non-zero offset, boundary cases, and reject conditions.
Real archives are produced with tar/zip/cpio/7z/ar when installed.
"""
import bz2, gzip, io, lzma, os, shutil, struct, subprocess, sys, tarfile, tempfile, zlib

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
M64 = (1 << 64) - 1
MADE = []


def emit(name, data, embed=True):
    assert data and len(data) < 256 * 1024, (name, len(data))
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(data)
    MADE.append(name)
    if embed and len(data) + 70 < 256 * 1024:
        prefix = b"\xaa" * 53
        suffix = b"\xcc" * 17
        base, dot, ext = name.rpartition(".")
        ename = (base + "_embed." + ext) if dot else (name + "_embed")
        epath = os.path.join(OUT, ename)
        with open(epath, "wb") as f:
            f.write(prefix + data + suffix)
        MADE.append(ename)


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


# ---------------------------------------------------------------- zip
def zip_local(name=b"a.txt", payload=b"hello", flags=0, comp=0, version=20,
              csize=None, usize=None):
    if csize is None:
        csize = len(payload)
    if usize is None:
        usize = len(payload)
    return (struct.pack("<IHHHHHIIIHH", 0x04034B50, version, flags, comp,
                        0, 0, 0, csize, usize, len(name), 0)
            + name + payload)


def zip_central(name, payload_len, local_off, flags=0, comp=0):
    return (struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, flags, comp,
                        0, 0, 0, payload_len, payload_len, len(name), 0, 0,
                        0, 0, 0, local_off)
            + name)


def zip_eocd(entries, cd_size, cd_offset, comment_len=0, disk=0, cd_disk=0,
             total=None):
    if total is None:
        total = entries
    return struct.pack("<IHHHHIIH", 0x06054B50, disk, cd_disk, entries, total,
                       cd_size, cd_offset, comment_len)


def zip_make(name=b"a.txt", payload=b"hello", comment=b"", comment_len=None,
             entries=1, total=None, disk=0, cd_disk=0, flags=0, comp=0,
             version=20, csize=None, usize=None):
    local = zip_local(name, payload, flags, comp, version, csize, usize)
    cd = zip_central(name, len(payload), 0, flags, comp)
    if comment_len is None:
        comment_len = len(comment)
    eocd = zip_eocd(entries, len(cd), len(local), comment_len, disk, cd_disk,
                    total)
    return local + cd + eocd + comment


emit("zip_minimal.zip", zip_make())
emit("zip_comment.zip", zip_make(comment=b"archive-comment", comment_len=15))
emit("zip_comment_overrun.bin",
     zip_make(comment=b"", comment_len=100), embed=False)
emit("zip_no_eocd.bin", zip_make()[:-22], embed=False)
emit("zip_truncated_eocd.bin", zip_make()[:-10], embed=False)
emit("zip_zero_entries.zip", zip_make(entries=0, total=0), embed=False)
emit("zip_mismatch_entries.zip", zip_make(entries=1, total=2), embed=False)
emit("zip_disk_nonzero.zip", zip_make(disk=1), embed=False)
emit("zip_cddisk_nonzero.zip", zip_make(cd_disk=1), embed=False)
emit("zip_two_archives.bin",
     zip_make(name=b"one.txt", payload=b"first")
     + zip_make(name=b"two.txt", payload=b"second", entries=1),
     embed=False)
emit("zip_stray_local.bin",
     zip_local(name=b"stray", payload=b"stray-data") + b"JUNK" * 12
     + zip_make(name=b"real.txt", payload=b"real-data"), embed=False)
eocd_in_payload = zip_eocd(1, 0, 0, 0) + b"X" * 20
emit("zip_eocd_in_payload.bin",
     zip_local(name=b"x", payload=eocd_in_payload) + b"GARBAGE" * 8,
     embed=False)
emit("zip_flags_0080.bin", zip_make(flags=0x0080), embed=False)
emit("zip_flags_8000.bin", zip_make(flags=0x8000), embed=False)
emit("zip_flags_data_desc.zip", zip_make(flags=0x0008), embed=False)
emit("zip_comp7.bin", zip_make(comp=7), embed=False)
emit("zip_comp20.bin", zip_make(comp=20), embed=False)
emit("zip_comp98.zip", zip_make(comp=98), embed=False)
emit("zip_comp21.bin", zip_make(comp=21), embed=False)
emit("zip_short_local.bin", zip_local()[:29], embed=False)
# Files with names that are not UTF-8, or in such directories, count as extracted
# but are then reported as unreadable.
import io, zipfile
_b = io.BytesIO()
with zipfile.ZipFile(_b, "w") as _z:
    for _n in ("aXb.txt", "plain.txt", "dXr/in.txt", "dXr/sub/deep.txt", "ok/dXr/dXr/x.txt"):
        _z.writestr(zipfile.ZipInfo(_n, (2020, 1, 1, 0, 0, 0)), "hello " + _n)
emit("zip_name_not_utf8.zip", _b.getvalue().replace(b"aXb", b"a\xaab").replace(b"dXr", b"d\xaar"), embed=False)

# Newer Binwalk: version in the description, more compression methods, and
# archives without an end-of-central-directory record.
emit("zip_version_73.zip", zip_make(version=73))
for _method in (93, 94, 95, 96, 97, 99):
    emit("zip_comp%d.zip" % _method, zip_make(comp=_method))
for _method in (1, 2, 3, 4, 5, 6, 8, 9, 10, 12, 14, 18, 19):
    emit("zip_comp%d.zip" % _method, zip_make(comp=_method))
emit("zip_flags_ftest.zip", zip_make(flags=0x0001))
emit("zip_no_eocd_fallback.bin",
     zip_local(name=b"a.txt", payload=b"hello") + b"\xff" * 8)
emit("zip_no_eocd_multi.bin",
     b"".join(zip_local(name=("f%d" % _i).encode(), payload=b"xy",
                        version=30)
              for _i in range(4)) + b"\xff" * 8)
emit("zip_no_eocd_uncompressed.bin",
     zip_local(name=b"a.txt", payload=b"hello", csize=0) + b"\xff" * 8)
emit("zip_no_eocd_exact.bin",
     b"".join(zip_local(name=("f%d" % _i).encode(), payload=b"xy")
              for _i in range(6)), embed=False)
emit("zip_no_eocd_many.bin",
     b"".join(zip_local(name=b"e", payload=b"z") for _i in range(200)),
     embed=False)
# Without an end record behind a lot of other data (more than half the file).
emit("zip_no_eocd_late.bin",
     b"\xaa" * 65536 + zip_local(name=b"a.txt", payload=b"hello")
     + b"\xee" * 8, embed=False)


# ---------------------------------------------------------------- tar
def tar_header(name=b"file.txt", size=4, magic=b"ustar\x00",
               version=b"00", checksum="std", size_field=None):
    h = bytearray(512)
    def put(off, bs):
        h[off:off + len(bs)] = bs
    put(0, name)
    put(100, b"0000644\x00")
    put(108, b"0000000\x00")
    put(116, b"0000000\x00")
    if size_field is not None:
        put(124, size_field)
    else:
        put(124, ("%011o" % size).encode()[-11:])
    put(136, b"00000000000\x00")
    put(156, b"0")
    put(148, b"        ")
    put(257, magic)
    if version is not None:
        put(263, version)
    c = sum(h)
    if checksum == "std":
        cs = ("%06o\x00 " % c).encode()
    elif checksum == "garbage_tail":
        cs = ("%06o" % c).encode() + b"A "
    elif checksum == "eight_digits":
        cs = ("%08o" % c).encode()
    elif checksum == "leading_space":
        cs = (" %06o\x00" % c).encode()
    elif checksum == "bad":
        cs = ("%06o\x00 " % (c + 1)).encode()
    else:
        raise ValueError(checksum)
    put(148, cs[:8])
    return bytes(h)


def tar_pad(data):
    return data + b"\x00" * ((-len(data)) % 512)


def tar_entry(name=b"file.txt", payload=b"", magic=b"ustar\x00",
              checksum="std", size_field=None, size=None):
    if size is None:
        size = len(payload)
    return tar_header(name, size, magic, checksum=checksum,
                      size_field=size_field) + tar_pad(payload)


END = b"\x00" * 1024
emit("tar_minimal.tar", tar_entry(payload=b"ABCD") + END)
emit("tar_gnu_magic.tar",
     tar_entry(payload=b"gnu", magic=b"ustar  \x00") + END)
emit("tar_mixed_magic.tar",
     tar_entry(name=b"a", payload=b"") + tar_entry(name=b"b", payload=b"",
              magic=b"ustar  \x00")
     + tar_entry(name=b"c", payload=b"", magic=b"ustarXY") + END)
emit("tar_10_headers.tar",
     b"".join(tar_entry(name=("e%d" % i).encode(), payload=b"")
              for i in range(10)) + END)
emit("tar_9_headers.tar",
     b"".join(tar_entry(name=("e%d" % i).encode(), payload=b"")
              for i in range(9)) + END)
emit("tar_size_edges.tar",
     b"".join(tar_entry(name=("s%d" % n).encode(), payload=b"X" * n)
              for n in (0, 1, 511, 512, 513)) + END)
emit("tar_base256_size.tar",
     tar_entry(name=b"large", size_field=b"\x80" + b"\x00" * 10)
     + b"\x00" * 512 + END)
_big_tar = os.path.join(OUT, "tar_f32_large.tar")
with open(_big_tar, "wb") as _f:
    _f.write(tar_header(name=b"big.bin", size=0o100000001))
    _f.truncate(16777728)
emit("tar_checksum_garbage_tail.tar",
     tar_entry(payload=b"AB", checksum="garbage_tail") + END)
emit("tar_checksum_eight_digits.tar",
     tar_entry(payload=b"CD", checksum="eight_digits") + END)
emit("tar_bad_checksum.bin", tar_entry(payload=b"AB", checksum="bad") + END,
     embed=False)
emit("tar_checksum_leading_space.bin",
     tar_entry(payload=b"AB", checksum="leading_space") + END, embed=False)
emit("tar_truncated_mid_data.bin",
     tar_header(size=1024) + b"A" * 600, embed=False)
emit("tar_truncated_partial_next.tar",
     tar_entry(name=b"one", payload=b"") + tar_header(name=b"two")[:100])
emit("tar_bad_next_magic.tar",
     tar_entry(name=b"one", payload=b"")
     + tar_entry(name=b"two", payload=b"", magic=b"xxxxx\x00") + END)


# ---------------------------------------------------------------- cpio
def cpio_entry(magic=b"070701", name=b"file.txt", data=b"",
               name_field=None, size_field=None):
    if name_field is None:
        name_field = ("%08x" % (len(name) + 1)).encode()
    if size_field is None:
        size_field = ("%08x" % len(data)).encode()
    h = bytearray(110)
    h[0:6] = magic
    h[54:62] = size_field
    h[94:102] = name_field
    raw = bytes(h) + name + b"\x00"
    raw += b"\x00" * ((-len(raw)) % 4)
    raw += data
    raw += b"\x00" * ((-len(data)) % 4)
    return raw


def cpio_archive(magic, entries, trailer=True):
    out = b"".join(cpio_entry(magic, n, d) for n, d in entries)
    if trailer:
        out += cpio_entry(magic, b"TRAILER!!!", b"")
    return out


emit("cpio_newc.cpio",
     cpio_archive(b"070701", [(b"file.txt", b"hello"), (b"dir", b"")]))
emit("cpio_crc.cpio",
     cpio_archive(b"070702", [(b"file.bin", b"1234567"),
                              (b"empty", b"")]))
emit("cpio_padding.cpio",
     cpio_archive(b"070701", [(b"a", b""), (b"ab", b"1"),
                              (b"abc", b"12"), (b"abcd", b"123"),
                              (b"abcde", b"1234")]))
emit("cpio_plus_hex.cpio",
     cpio_entry(b"070701", b"file.txt", b"X",
                name_field=b"+0000009", size_field=b"+0000001")
     + cpio_entry(b"070701", b"TRAILER!!!", b""))
emit("cpio_uppercase_hex.cpio",
     cpio_entry(b"070701", b"abcdefghij", b"0123456789",
                name_field=b"0000000B", size_field=b"0000000A")
     + cpio_entry(b"070701", b"TRAILER!!!", b""))
emit("cpio_empty_name.cpio",
     cpio_entry(b"070701", b"", b"", name_field=b"00000001")
     + cpio_entry(b"070701", b"TRAILER!!!", b""))
emit("cpio_trailer_only.bin", cpio_entry(b"070701", b"TRAILER!!!", b""),
     embed=False)
emit("cpio_no_trailer.bin", cpio_entry(b"070701", b"file.txt", b"data"),
     embed=False)
emit("cpio_trailer_unpadded.cpio",
     cpio_archive(b"070701", [(b"file.txt", b"")])[:-1], embed=False)
emit("cpio_bad_magic_second.bin",
     cpio_entry(b"070701", b"file.txt", b"")
     + cpio_entry(b"070703", b"TRAILER!!!", b""), embed=False)
emit("cpio_bad_hex_size.bin",
     cpio_entry(b"070701", b"file.txt", b"",
                size_field=b"zzzzzzzz"), embed=False)
emit("cpio_bad_hex_name.bin",
     cpio_entry(b"070701", b"file.txt", b"",
                name_field=b"0000000g"), embed=False)
_hex16 = b"0123456789abcdef"
emit("cpio_hex_size_G.bin",
     cpio_entry(b"070701", b"file.txt", _hex16,
                size_field=b"0000000G")
     + cpio_entry(b"070701", b"TRAILER!!!", b""), embed=False)
emit("cpio_hex_size_g.bin",
     cpio_entry(b"070701", b"file.txt", _hex16,
                size_field=b"0000000g")
     + cpio_entry(b"070701", b"TRAILER!!!", b""), embed=False)
emit("cpio_zero_name.bin",
     cpio_entry(b"070701", b"file.txt", b"",
                name_field=b"00000000"), embed=False)
emit("cpio_invalid_utf8_name.bin",
     cpio_entry(b"070701", b"\xff\xfe", b"", name_field=b"00000003")
     + cpio_entry(b"070701", b"TRAILER!!!", b""), embed=False)
emit("cpio_short_header.bin", cpio_entry(b"070701", b"file.txt", b"")[:110],
     embed=False)
emit("cpio_truncated_mid_entry.bin",
     cpio_entry(b"070701", b"file", b"",
                size_field=b"00000100") + b"A" * 50, embed=False)


# ---------------------------------------------------------------- rar
RAR4_EOF = b"\xc4\x3d\x7b\x00\x40\x07\x00"
RAR5_EOF = b"\x1d\x77\x56\x51\x03\x05\x04\x00"


def rar_bytes(ver_field, marker=None, pad=5, trailing=b""):
    hdr = b"Rar!\x1a\x07" + bytes([ver_field]) + b"\x00" * pad
    if marker:
        hdr += marker
    return hdr + trailing


emit("rar_v4.rar", rar_bytes(0, RAR4_EOF, 5, b"\x99" * 4))
emit("rar_v5.rar", rar_bytes(1, RAR5_EOF, 10, b"\x88" * 3))
emit("rar_v4_no_eof.rar", rar_bytes(0, None, 10, b"\x77" * 6))
emit("rar_v4_v5_marker_only.rar", rar_bytes(0, RAR5_EOF, 4), embed=False)
emit("rar_v4_earliest.rar",
     b"Rar!\x1a\x07\x00" + b"\x00" * 13 + RAR4_EOF + b"\x00" * 10
     + RAR4_EOF + b"\x11" * 2)
emit("rar_bad_version2.bin", rar_bytes(2, RAR4_EOF, 5), embed=False)
emit("rar_truncated_6.bin", b"Rar!\x1a\x07", embed=False)


# ---------------------------------------------------------------- cab
def cab_header(size=40, reserved1=0, reserved2=0, reserved3=0, minor=3,
               major=1, folders=1, files=2, flags=0, ident=7, set_number=0,
               extra_size=0, cb_folder=0, cb_data=0, first_file_offset=40):
    return struct.pack("<IIIIIIBBHHHHHHBB", 0x4643534D, reserved1, size,
                       reserved2, first_file_offset, reserved3, minor, major,
                       folders, files, flags, ident, set_number, extra_size,
                       cb_folder, cb_data)


def cab_extra(data_offset=40, data_size=10):
    return struct.pack("<IIIII", 0, data_offset, data_size, 0, 0)


emit("cab_minimal.cab", cab_header(size=40))
emit("cab_extra.cab",
     cab_header(size=40, flags=4, extra_size=20) + cab_extra(40, 10)
     + b"Z" * 10)
emit("cab_flags4_extra_not20.cab",
     cab_header(size=40, flags=4, extra_size=0), embed=False)
emit("cab_flags0_extra20.cab",
     cab_header(size=40, flags=0, extra_size=20), embed=False)
emit("cab_flags4_bad_offset.bin",
     cab_header(size=40, flags=4, extra_size=20) + cab_extra(41, 10)
     + b"Z" * 10, embed=False)
emit("cab_reserved1.bin", cab_header(reserved1=1), embed=False)
emit("cab_reserved2.bin", cab_header(reserved2=1), embed=False)
emit("cab_reserved3.bin", cab_header(reserved3=1), embed=False)
emit("cab_bad_major.bin", cab_header(major=2), embed=False)
emit("cab_bad_minor.bin", cab_header(minor=4), embed=False)
emit("cab_size_too_big.bin", cab_header(size=41), embed=False)
emit("cab_truncated_39.bin", cab_header()[:39], embed=False)


# ---------------------------------------------------------------- 7zip
def make_7z_header(major, minor, off_field, size_field, next_crc,
                   start_crc=None):
    tail = struct.pack("<QQI", off_field & M64, size_field & M64,
                       next_crc & M64)
    if start_crc is None:
        start_crc = crc32(tail)
    return (b"7z\xbc\xaf\x27\x1c" + bytes([major, minor])
            + struct.pack("<I", start_crc) + tail)


def make_7z(major, minor, off_field, next_data):
    next_crc = crc32(next_data)
    hdr = make_7z_header(major, minor, off_field, len(next_data), next_crc)
    return hdr + b"\xaa" * off_field + next_data


def make_7z_wrap(prefix_len=0):
    off_field = M64 - 15  # 0xfffffffffffffff0
    hdr = make_7z_header(0, 4, off_field, 1, 0)
    blob = b"\xbb" * prefix_len + hdr
    start = (prefix_len + 32 + off_field) & M64
    next_crc = crc32(blob[start:start + 1])
    hdr = make_7z_header(0, 4, off_field, 1, next_crc)
    return b"\xbb" * prefix_len + hdr


emit("7z_minimal.7z", make_7z(0, 4, 0, b"\x11\x22\x33\x44"))
emit("7z_nonzero_offset.7z", make_7z(1, 2, 10, b"\xde\xad\xbe\xef\x01"))
emit("7z_zero_next.7z", make_7z(0, 4, 0, b""))
emit("7z_wrap_offset.bin", make_7z_wrap(0), embed=False)
emit("7z_wrap_offset_embed.bin", make_7z_wrap(53) + b"\xcc" * 17,
     embed=False)
emit("7z_wrap_size.bin",
     make_7z_header(0, 4, 0, M64 - 31, 0), embed=False)
bad = bytearray(make_7z(0, 4, 0, b"\x11\x22"))
bad[8] ^= 1
emit("7z_bad_start_crc.bin", bytes(bad), embed=False)
bad = bytearray(make_7z(0, 4, 0, b"\x11\x22\x33"))
bad[34] ^= 1
emit("7z_bad_next_crc.bin", bytes(bad), embed=False)
emit("7z_truncated_start.bin", make_7z(0, 4, 0, b"\x11\x22")[:31],
     embed=False)
emit("7z_truncated_next.bin",
     make_7z_header(0, 4, 0, 10, 0) + b"\x11" * 5, embed=False)
emit("7z_next_oob.bin", make_7z_header(0, 4, 0x1000, 1, 0), embed=False)


# ---------------------------------------------------------------- deb
DEB_MAGIC = b"!<arch>\ndebian-binary   "


def deb_raw(length, ctrl_field, data_off=None, data_field=None):
    v = bytearray(length)
    if length >= 24:
        v[0:24] = DEB_MAGIC
    if length >= 130:
        v[120:130] = ctrl_field
    if data_off is not None and data_field is not None and data_off + 10 <= length:
        v[data_off:data_off + 10] = data_field
    return bytes(v)


def deb_standard(ctrl_field=b"        20", data_field=b"        64",
                 length=276):
    return deb_raw(length, ctrl_field, 200, data_field)


emit("deb_minimal.deb", deb_standard())
emit("deb_unicode_nbsp.deb",
     deb_standard(b"\xc2\xa0" * 3 + b"20" + b"  "))
emit("deb_unicode_emspace.deb",
     deb_standard(b"\xe2\x80\x83" * 2 + b"20" + b"  "), embed=False)
emit("deb_vtab.deb", deb_standard(b"\x0b20       "), embed=False)
emit("deb_unicode_nonws.bin",
     deb_standard(b"\xe2\x80\x8b" * 2 + b"20" + b"  "), embed=False)
emit("deb_plus.deb", deb_standard(b"       +20"), embed=False)
emit("deb_minus_zero.bin", deb_standard(b"       -0 "), embed=False)
emit("deb_non_numeric.bin", deb_standard(b"        ab"), embed=False)
emit("deb_blank.bin", deb_standard(b"          "), embed=False)
emit("deb_invalid_utf8.bin",
     deb_standard(b"\xff\xfe" + b"20" + b"      "), embed=False)
emit("deb_control_past_data.bin",
     deb_raw(300, b"9999999999"), embed=False)
emit("deb_data_non_numeric.bin",
     deb_standard(data_field=b"        xx"), embed=False)
emit("deb_total_too_big.bin", deb_standard(length=275), embed=False)
emit("deb_truncated_header.bin", deb_raw(129, b"        20"), embed=False)
emit("deb_odd_control.bin",
     deb_raw(201 + 10 + 2 + 10, b"        21", 201, b"        10"),
     embed=False)
emit("deb_odd_data.bin",
     deb_raw(192 + 20 + 11 + 1, b"        20", 200, b"        11"),
     embed=False)


# ---------------------------------------------------------------- real tools
def make_tree(root, long_name=False):
    os.chmod(root, 0o755)
    ed = os.path.join(root, "empty_dir")
    os.makedirs(ed, exist_ok=True)
    os.chmod(ed, 0o755)
    fp = os.path.join(root, "file.txt")
    with open(fp, "wb") as f:
        f.write(b"hello world\n")
    os.chmod(fp, 0o644)
    ep = os.path.join(root, "exec.sh")
    with open(ep, "wb") as f:
        f.write(b"#!/bin/sh\necho hi\n")
    os.chmod(ep, 0o755)
    os.symlink("file.txt", os.path.join(root, "link"))
    os.link(fp, os.path.join(root, "hardlink.txt"))
    if long_name:
        d = os.path.join(root, "long_" + "a" * 120)
        os.makedirs(d)
        os.chmod(d, 0o755)
        lp = os.path.join(d, "nested.txt")
        with open(lp, "wb") as f:
            f.write(b"long path\n")
        os.chmod(lp, 0o644)
    for d, dirs, files in os.walk(root, topdown=False):
        for n in dirs + files:
            p = os.path.join(d, n)
            try:
                os.utime(p, (1700000000, 1700000000), follow_symlinks=False)
            except (NotImplementedError, OSError):
                pass


TOOL_ENV = {**os.environ, "TZ": "UTC", "LC_ALL": "C"}


def run_tool(argv, cwd=None, stdout=None):
    p = subprocess.run(argv, cwd=cwd, stdout=stdout or subprocess.PIPE,
                       stderr=subprocess.PIPE, env=TOOL_ENV)
    return p.returncode, p.stdout, p.stderr


with tempfile.TemporaryDirectory(prefix="archive-gen-") as td:
    src = os.path.join(td, "src")
    os.makedirs(src)
    make_tree(src, long_name=True)
    src_short = os.path.join(td, "src_short")
    os.makedirs(src_short)
    make_tree(src_short, long_name=False)

    if shutil.which("tar"):
        common = ["--sort=name", "--mtime=@0", "--owner=0", "--group=0",
                  "--numeric-owner"]
        pax = "--pax-option=delete=atime,delete=ctime"
        out = os.path.join(td, "gnu.tar")
        rc, _, _ = run_tool(["tar", "--format=gnu", *common, "-cf", out,
                             "-C", src, "."])
        if rc == 0:
            emit("tar_real_gnu.tar", open(out, "rb").read())
        out = os.path.join(td, "posix.tar")
        rc, _, _ = run_tool(["tar", "--format=posix", *common, pax, "-cf",
                             out, "-C", src, "."])
        if rc == 0:
            emit("tar_real_posix.tar", open(out, "rb").read())
        out = os.path.join(td, "ustar.tar")
        rc, _, _ = run_tool(["tar", "--format=ustar", *common, "-cf", out,
                             "-C", src_short, "."])
        if rc == 0:
            emit("tar_real_ustar.tar", open(out, "rb").read())

    if shutil.which("zip"):
        out = os.path.join(td, "real.zip")
        names = ["file.txt", "exec.sh", "link", "hardlink.txt", "empty_dir",
                 "long_" + "a" * 120]
        rc, _, _ = run_tool(["zip", "-q", "-r", "-y", "-X", out, *names],
                            cwd=src)
        if rc == 0:
            emit("zip_real.zip", open(out, "rb").read())

    if shutil.which("cpio"):
        for fmt, name in (("newc", "cpio_real_newc.cpio"),
                          ("crc", "cpio_real_crc.cpio")):
            cmd = ("find . -mindepth 1 -printf '%P\\n' | LC_ALL=C sort | "
                   "cpio -o --reproducible -H " + fmt + " --quiet")
            p = subprocess.run(cmd, shell=True, cwd=src,
                               capture_output=True, env=TOOL_ENV)
            if p.returncode == 0 and p.stdout:
                emit(name, p.stdout)

    if shutil.which("7z"):
        out = os.path.join(td, "real.7z")
        names = ["file.txt", "exec.sh", "link", "hardlink.txt", "empty_dir",
                 "long_" + "a" * 120]
        rc, _, _ = run_tool(["7z", "a", "-y", "-bd", out, *names], cwd=src)
        if rc == 0 and os.path.exists(out):
            emit("7z_real.7z", open(out, "rb").read())

    if shutil.which("ar"):
        def mktar_bytes(name, body):
            b = io.BytesIO()
            with tarfile.open(fileobj=b, mode="w") as tf:
                ti = tarfile.TarInfo(name)
                ti.size = len(body)
                ti.mode = 0o644
                ti.mtime = 0
                tf.addfile(ti, io.BytesIO(body))
            return b.getvalue()

        control_tar = mktar_bytes("control", b"Package: x\nVersion: 1\n")
        data_tar = mktar_bytes("data", b"hello\n")

        def ar_deb(members):
            with tempfile.TemporaryDirectory() as ad:
                names = []
                for mname, mdata in members:
                    names.append(mname)
                    with open(os.path.join(ad, mname), "wb") as f:
                        f.write(mdata)
                out = os.path.join(ad, "out.deb")
                rc, _, _ = run_tool(["ar", "rcD", out, *names], cwd=ad)
                if rc != 0 or not os.path.exists(out):
                    return None
                raw = bytearray(open(out, "rb").read())
            pos = 8
            while pos + 60 <= len(raw):
                nf = bytes(raw[pos:pos + 16]).rstrip(b" ")
                if nf.endswith(b"/"):
                    nf = nf[:-1]
                raw[pos:pos + 16] = nf.ljust(16, b" ")
                try:
                    sz = int(bytes(raw[pos + 48:pos + 58]).strip() or b"0")
                except ValueError:
                    break
                pos += 60 + sz + (sz % 2)
            return bytes(raw)

        for suffix, comp in (("gz", gzip.compress), ("xz", lzma.compress),
                             ("bz2", bz2.compress)):
            members = [("debian-binary", b"2.0\n"),
                       ("control.tar." + suffix, comp(control_tar)),
                       ("data.tar." + suffix, comp(data_tar))]
            data = ar_deb(members)
            if data and data.startswith(DEB_MAGIC):
                emit("deb_real_%s.deb" % suffix, data)

print("generated %d files in %s" % (len(MADE), OUT))
