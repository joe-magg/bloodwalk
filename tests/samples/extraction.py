#!/usr/bin/env python3
"""Files that exercise extraction as such rather than one format: tools that fail
halfway, that need more data than the signature claims, or whose failure counts
as success, and hits that turn out not to fit after their data was decoded."""
import gzip, io, lzma, os, struct, sys, tarfile, zipfile, zlib

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
RAR4_END = b"\xC4\x3D\x7B\x00\x40\x07\x00"


def save(name, data):
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)


def rar_block(kind, flags, fields=b"", data=b""):
    head = struct.pack("<BHH", kind, flags, 7 + len(fields)) + fields
    return struct.pack("<H", zlib.crc32(head) & 0xFFFF) + head + data


def rar4(files):
    """A RAR 4 archive of stored files: (name, data, whether its checksum is right)."""
    blocks = [b"Rar!\x1a\x07\0", rar_block(0x73, 0, bytes(6))]
    for name, data, good in files:
        fields = struct.pack("<IIBIIBBHI", len(data), len(data), 3, zlib.crc32(data) ^ (not good), 0x50000000, 20, 0x30, len(name), 0o100644)
        blocks.append(rar_block(0x74, 0x8000, fields + name, data))
    return b"".join(blocks) + RAR4_END


def tar(*members):
    f = io.BytesIO()
    with tarfile.open(fileobj=f, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name, kind, value in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            if kind == tarfile.REGTYPE:
                info.size = len(value)
                t.addfile(info, io.BytesIO(value))
            else:
                info.linkname = value
                t.addfile(info)
    return f.getvalue()


text = b"The quick brown fox jumps over the lazy dog.\n" * 9
gz = gzip.compress(text, mtime=0)

# The first end marker is inside a file: extraction fails, then succeeds with
# everything up to the end of the input.
save("rar_end_marker_in_data.rar", rar4([(b"a.txt", text, True), (b"b.bin", text + RAR4_END + text, True)]))
save("rar_end_marker_in_data_embed.bin", b"\x55" * 700 + rar4([(b"a.txt", text + RAR4_END + text, True)]) + b"\x55" * 300)
# unrar leaves the good file but its exit code is not an accepted one.
save("rar_second_damaged.rar", rar4([(b"a.txt", text, True), (b"b.txt", text, False)]))
# tar exits with 2, which is accepted.
save("tar_link_to_nothing.tar", tar(("a.txt", tarfile.REGTYPE, text), ("b.txt", tarfile.LNKTYPE, "missing")))
save("tar_link_to_nothing_embed.bin", b"\x55" * 700 + tar(("a.txt", tarfile.REGTYPE, text), ("b.txt", tarfile.LNKTYPE, "missing")) + b"\x55" * 300)
# The second stream is whole, but the file ends before its trailer: no hit, so
# what was decoded must not stay.
save("gzip_then_cut.bin", gz + b"\x55" * 100 + gz[:-8])
save("gzip_then_cut_7.bin", gz + b"\x55" * 100 + gz[:-1])
save("gzip_then_whole.bin", gz + b"\x55" * 100 + gz)
save("gzip_cut.gz", gz[:-8])
# Two signatures at one offset, of which the more confident counts: a kernel that starts
# with a boot sector, and has a partition table in it.
kernel = bytearray(b"\xb8\xc0\x07\x8e\xd8\xb8\x00\x90\x8e\xc0\xb9\x00\x01\x29\xf6\x29" + bytes(498) + b"!HdrS" + bytes(1529))
kernel[446:462] = struct.pack("<BxxxBxxxII", 0, 0x83, 1, 3)
kernel[510:512] = b"\x55\xaa"
save("kernel_with_partitions.bin", kernel)
# bloodwalk decodes the next few streams before the scan gets to them. It never gets to
# those in the ZIP archive, so what they gave must not stay.
xz = lambda i: lzma.compress(bytes([i]) + text, check=lzma.CHECK_CRC32)
archive = io.BytesIO()
with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as z:
    for i in range(6):
        z.writestr(zipfile.ZipInfo(f"{i}.xz"), xz(i))
save("xz_then_zip_of_xz.bin", b"".join(xz(i) + bytes(16) for i in range(4)) + archive.getvalue())
