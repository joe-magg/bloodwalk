#!/usr/bin/env python3
"""Generate disk-filesystem signature samples for Binwalk 3.1.0 parity.

Covers ntfs, fat, apfs, iso9660, mbr and efigpt: valid headers at offset 0
and embedded, boundaries, reject conditions, wrapping arithmetic, and
tool-built images when the tools are installed. Each output file is under
256 KiB and generation is deterministic.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)
LIMIT = 256 * 1024
MASK64 = (1 << 64) - 1


def write(name, data):
    data = bytes(data)
    assert len(data) < LIMIT, f"{name}: {len(data)} bytes exceeds limit"
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


def u16(b, o, v):
    struct.pack_into("<H", b, o, v & 0xFFFF)


def u32(b, o, v):
    struct.pack_into("<I", b, o, v & 0xFFFFFFFF)


def u64(b, o, v):
    struct.pack_into("<Q", b, o, v & MASK64)


def swap16(v):
    return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF)


def swap32(v):
    return (((v & 0xFF) << 24) | (((v >> 8) & 0xFF) << 16)
            | (((v >> 16) & 0xFF) << 8) | ((v >> 24) & 0xFF))


# ---------------------------------------------------------------- NTFS
def ntfs_boot(bps=512, sector_count=7, unused=(0, 0, 0, 0, 0),
              media=0xF8, extra_unknown=0):
    b = bytearray(48)
    b[0:3] = b"\xeb\x52\x90"
    b[3:11] = b"NTFS    "
    u16(b, 11, bps)
    b[13] = 8
    u16(b, 14, unused[0])
    b[16:19] = struct.pack("<I", unused[1] & 0xFFFFFF)[:3]
    u16(b, 19, unused[2])
    b[21] = media
    u16(b, 22, unused[3])
    u16(b, 24, 63)
    u16(b, 26, 255)
    u32(b, 28, 0)
    u32(b, 32, unused[4])
    u32(b, 36, extra_unknown)
    u64(b, 40, sector_count)
    return b


def ntfs_sample(name, prefix=0, length=None, **kw):
    hdr = ntfs_boot(**kw)
    if length is None:
        bps = kw.get("bps", 512)
        sc = kw.get("sector_count", 7)
        size = (bps * ((sc + 1) & MASK64)) & MASK64
        length = max(prefix + 48, prefix + size if size < LIMIT else prefix + 4096)
    b = bytearray(prefix + length)
    b[prefix:prefix + 48] = hdr
    write(name, b)


ntfs_sample("ntfs_valid.bin", length=4096)
ntfs_sample("ntfs_valid_4096.bin", bps=4096, sector_count=1, length=8192)
ntfs_sample("ntfs_embed.bin", prefix=1024, length=4096)
ntfs_sample("ntfs_other_fields.bin", length=4096, media=0x11, extra_unknown=0x77)
for idx in range(5):
    unused = [0, 0, 0, 0, 0]
    unused[idx] = 1
    ntfs_sample(f"ntfs_unused{idx + 1}.bin", length=4096, unused=tuple(unused))
ntfs_sample("ntfs_zero_sectors.bin", bps=512, sector_count=0, length=512)
ntfs_sample("ntfs_zero_bps.bin", bps=0, sector_count=7, length=512)
ntfs_sample("ntfs_wrap_count.bin", bps=512, sector_count=MASK64, length=512)
b = bytearray(47)
b[:47] = ntfs_boot()[:47]
write("ntfs_truncated.bin", b)

# ---------------------------------------------------------------- FAT
def fat_boot(opcode1=0xEB, bps=512, spc=1, reserved=1, fat_count=2,
             total16=2, media=0xF8, fat_size16=2, total32=0):
    b = bytearray(512)
    b[0] = opcode1
    b[1] = 0x58
    b[2] = 0x90
    b[3:11] = b"TESTFAT "
    u16(b, 11, bps)
    b[13] = spc
    u16(b, 14, reserved)
    b[16] = fat_count
    u16(b, 17, 512)
    u16(b, 19, total16)
    b[21] = media
    u16(b, 22, fat_size16)
    u16(b, 24, 63)
    u16(b, 26, 255)
    u32(b, 28, 0)
    u32(b, 32, total32)
    b[510] = 0x55
    b[511] = 0xAA
    return b


def fat_sample(name, prefix=0, length=None, **kw):
    boot = fat_boot(**kw)
    bps = kw.get("bps", 512)
    total16 = kw.get("total16", 2)
    total32 = kw.get("total32", 0)
    sectors = total16 if total16 else total32
    declared = sectors * bps
    if length is None:
        length = max(prefix + 512, prefix + declared)
    b = bytearray(length)
    b[prefix:prefix + 512] = boot
    write(name, b)


fat_sample("fat12_offset0.bin", length=1024, opcode1=0xE9, bps=512, spc=1,
           reserved=1, total16=2, media=0xF0, fat_size16=2)
fat_sample("fat32_offset0.bin", length=32768, opcode1=0xEB, bps=512, spc=4,
           reserved=32, total16=0, media=0xF8, fat_size16=0, total32=64)
fat_sample("fat12_embed.bin", prefix=4096, length=4096 + 1024, bps=512,
           total16=2, fat_size16=2)
fat_sample("fat32_embed.bin", prefix=8192, length=8192 + 4096, bps=512,
           spc=8, reserved=8, total16=0, fat_size16=0, total32=8)
# 512-byte file: skipped by the short-magic path (len > 512 required) but
# found by --search-all.
fat_sample("fat_len512.bin", length=512, total16=1, bps=512, fat_size16=2)
fat_sample("fat_len513.bin", length=513, total16=1, bps=512, fat_size16=2)

# bps=512 is fat_len512.bin.
for bps in (1024, 2048, 4096):
    fat_sample(f"fat_sector_{bps}.bin", length=bps, total16=1, bps=bps,
               fat_size16=2, reserved=1)
for spc in (1, 2, 4, 8, 16, 32, 64, 128):
    fat_sample(f"fat_spc_{spc}.bin", length=1024, total16=2, bps=512, spc=spc,
               fat_size16=2)
# reserved=1 and media=0xF8 are fat_spc_1.bin.
for reserved in (2, 3, 0xFFFF):
    fat_sample(f"fat_reserved_{reserved}.bin", length=1024, total16=2,
               bps=512, reserved=reserved, fat_size16=2)
for media in (0xF0, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE):
    fat_sample(f"fat_media_{media:02x}.bin", length=1024, total16=2,
               bps=512, media=media, fat_size16=2)
fat_sample("fat_total16_precedence.bin", length=2048, total16=4, total32=100,
           bps=512, fat_size16=2)
fat_sample("fat_fat_size16_nonzero.bin", length=4096, total16=0, total32=8,
           bps=512, fat_size16=1)

fat_sample("fat_reject_opcode.bin", length=1024, opcode1=0x90)
fat_sample("fat_reject_bps.bin", length=8192, bps=513, total16=8)
fat_sample("fat_reject_spc.bin", length=1024, spc=3)
fat_sample("fat_reject_reserved.bin", length=1024, reserved=0)
fat_sample("fat_reject_fatcount1.bin", length=1024, fat_count=1)
fat_sample("fat_reject_fatcount3.bin", length=1024, fat_count=3)
fat_sample("fat_reject_media.bin", length=1024, media=0xF1)
fat_sample("fat_reject_media_ff.bin", length=1024, media=0xFF)
fat_sample("fat_reject_total_zero.bin", length=1024, total16=0, total32=0,
           fat_size16=0)

if shutil.which("mkfs.fat"):
    tool_specs = [
        ("fat_tool_12_s512.bin", ["-F", "12", "-S", "512", "-s", "1", "-R", "1"]),
        ("fat_tool_12_s1024.bin", ["-F", "12", "-S", "1024", "-s", "2", "-R", "2"]),
        ("fat_tool_12_s2048.bin", ["-F", "12", "-S", "2048", "-s", "4", "-R", "3"]),
        ("fat_tool_12_s4096.bin", ["-F", "12", "-S", "4096", "-s", "8", "-R", "4"]),
        ("fat_tool_32.bin", ["-F", "32", "-S", "512", "-s", "1", "-R", "32"]),
    ]
    embedded_fat = None
    for name, args in tool_specs:
        path = os.path.join(OUT, name)
        if os.path.exists(path):
            os.remove(path)
        p = subprocess.run(
            ["mkfs.fat", "-C", "--invariant", "-i", "12345678", "-n", "TEST",
             *args, path, "128"], capture_output=True)
        if p.returncode != 0 or not os.path.exists(path) or os.path.getsize(path) >= LIMIT:
            if os.path.exists(path):
                os.remove(path)
            print(f"SKIP {name}")
            continue
        print(f"gen {name} ({os.path.getsize(path)}b)")
        if embedded_fat is None:
            embedded_fat = open(path, "rb").read()
    if embedded_fat is not None:
        write("fat_tool_embed.bin", b"\x00" * 4097 + embedded_fat)
else:
    print("SKIP mkfs.fat not installed")

if shutil.which("mkfs.ntfs"):
    tmp = os.path.join(OUT, "_ntfs_tmp.img")
    with open(tmp, "wb") as f:
        f.truncate(128 * 1024)
    p = subprocess.run(["mkfs.ntfs", "-F", "-Q", "-T", "-s", "512", "-q", tmp],
                       capture_output=True)
    if p.returncode == 0 and os.path.getsize(tmp) < LIMIT:
        os.replace(tmp, os.path.join(OUT, "ntfs_tool.bin"))
        print("gen ntfs_tool.bin")
    else:
        if os.path.exists(tmp):
            os.remove(tmp)
        print("SKIP mkfs.ntfs (minimum NTFS volume is larger than 256 KiB)")
else:
    print("SKIP mkfs.ntfs not installed")

# ---------------------------------------------------------------- APFS
def apfs_file(name, start, block_size, block_count, features=0, ro=0,
              incompat=0, test_type=0, max_fs=512, length=None):
    if length is None:
        size = (block_size * block_count) & MASK64
        length = max(start + 0xB8, start + size)
    need = max(length, start + 0xB8)
    b = bytearray(need)
    m = start + 0x20
    b[m:m + 4] = b"NXSB"
    u32(b, m + 4, block_size)
    u64(b, m + 8, block_count)
    u64(b, m + 0x10, features)
    u64(b, m + 0x18, ro)
    u64(b, m + 0x20, incompat)
    u32(b, m + 0x90, test_type)
    u32(b, m + 0x94, max_fs)
    write(name, b[:length])


apfs_file("apfs_valid.bin", 0, 4096, 4, max_fs=512)
apfs_file("apfs_embed.bin", 256, 512, 8, max_fs=1)
apfs_file("apfs_trunc512.bin", 0, 4096, 4, length=16384 - 512)
apfs_file("apfs_trunc_other.bin", 0, 4096, 4, length=16384 - 513)
apfs_file("apfs_trunc_1000.bin", 0, 4096, 4, length=16384 - 1000)
apfs_file("apfs_header_short.bin", 0, 4096, 4, length=0x20 + 0x98 - 1)
# NXSB at offset 0: below the 0x20 rewind offset, rejected by the parser.
b = bytearray(512)
b[0:4] = b"NXSB"
u32(b, 4, 512)
u64(b, 8, 1)
u64(b, 0x10, 0)
u64(b, 0x18, 0)
u64(b, 0x20, 0)
u32(b, 0x90, 0)
u32(b, 0x94, 512)
write("apfs_magic_at_0.bin", b)
# NXSB at offset 0x1f: the largest offset below the 0x20 rewind.
b = bytearray(512)
b[0x1f:0x23] = b"NXSB"
write("apfs_magic_at_1f.bin", b)

for v in (1, 2, 3):
    apfs_file(f"apfs_features_{v}.bin", 0, 512, 2, features=v)
for v in (1, 2, 3, 0x100, 0x101, 0x102, 0x103):
    apfs_file(f"apfs_incompat_{v:x}.bin", 0, 512, 2, incompat=v)
apfs_file("apfs_maxfs_51200.bin", 0, 512, 2, max_fs=51200)
apfs_file("apfs_reject_features4.bin", 0, 512, 2, features=4)
apfs_file("apfs_reject_ro1.bin", 0, 512, 2, ro=1)
apfs_file("apfs_reject_incompat104.bin", 0, 512, 2, incompat=0x104)
apfs_file("apfs_reject_test1.bin", 0, 512, 2, test_type=1)
apfs_file("apfs_reject_maxfs0.bin", 0, 512, 2, max_fs=0)
apfs_file("apfs_reject_maxfs51201.bin", 0, 512, 2, max_fs=51201)
apfs_file("apfs_reject_block_size0.bin", 0, 0, 2, length=1024)
apfs_file("apfs_reject_block_count0.bin", 0, 512, 0, length=1024)
# Wrapping u64 multiply: 0x80000000 * 0x200000000 == 0 (mod 2^64).
apfs_file("apfs_wrap_zero.bin", 0, 0x80000000, 0x200000000, length=512)
# Wrapping u64 multiply that lands on 4096 bytes.
inv = pow(4095, -1, 1 << 64)
bc = (4096 * inv) & MASK64
apfs_file("apfs_wrap_4096.bin", 0, 4095, bc, length=4096)

# ---------------------------------------------------------------- ISO9660
def iso_image(base=0, volume_size=10, block_size=2048, set_size=1,
              sequence=1, path_table_size=8):
    b = bytearray(base + 32908)
    m = base + 32768
    b[m:m + 8] = b"\x01CD001\x01\x00"
    sb = base + 32840
    # unused1..unused5 are zero.
    u32(b, sb + 8, volume_size)
    u32(b, sb + 12, swap32(volume_size))
    u16(b, sb + 48, set_size)
    u16(b, sb + 50, swap16(set_size))
    u16(b, sb + 52, sequence)
    u16(b, sb + 54, swap16(sequence))
    u16(b, sb + 56, block_size)
    u16(b, sb + 58, swap16(block_size))
    u32(b, sb + 60, path_table_size)
    u32(b, sb + 64, swap32(path_table_size))
    return b


write("iso_valid.bin", iso_image())
write("iso_embed.bin", b"\x00" * 4096 + iso_image())
write("iso_block512.bin", iso_image(volume_size=40, block_size=512,
                                    set_size=2, sequence=1,
                                    path_table_size=16))
write("iso_block4096.bin", iso_image(volume_size=5, block_size=4096,
                                     set_size=1, sequence=2,
                                     path_table_size=12))
write("iso_magic_below.bin", b"\x01CD001\x01\x00" + b"\x00" * 100)
write("iso_magic_at_32767.bin",
      b"\x00" * 32767 + b"\x01CD001\x01\x00" + bytes(68))

iso = iso_image()
sb = 32840
for i, off in enumerate((0, 16, 24, 32, 40), 1):
    x = bytearray(iso)
    x[sb + off] = 1
    write(f"iso_unused{i}.bin", x)

for name, field_off, value in [
    ("iso_mismatch_volume.bin", 8, 11),
    ("iso_mismatch_set.bin", 48, 2),
    ("iso_mismatch_sequence.bin", 52, 2),
    ("iso_mismatch_block.bin", 56, 4096),
    ("iso_mismatch_path.bin", 60, 9),
]:
    x = bytearray(iso)
    if field_off in (8, 60):
        u32(x, sb + field_off, value)
    else:
        u16(x, sb + field_off, value)
    write(name, x)
write("iso_truncated_desc.bin", iso[:-1])

if shutil.which("xorriso") or shutil.which("mkisofs"):
    tmpdir = tempfile.mkdtemp(prefix="_iso_src_", dir=OUT)
    try:
        with open(os.path.join(tmpdir, "a.txt"), "wb") as f:
            f.write(b"hello\n")
        iso_path = os.path.join(OUT, "iso_tool.bin")
        env = os.environ.copy()
        env["SOURCE_DATE_EPOCH"] = "0"
        if shutil.which("xorriso"):
            argv = ["xorriso", "-as", "mkisofs", "-no-pad",
                    "--modification-date=2000010100000000",
                    "--set_all_file_dates", "2000010100000000",
                    "-o", iso_path, "-quiet", "-volid", "TEST", tmpdir]
        else:
            argv = ["mkisofs", "-no-pad", "-o", iso_path, "-quiet",
                    "-volid", "TEST", tmpdir]
        p = subprocess.run(argv, capture_output=True, env=env)
        if p.returncode != 0 or not os.path.exists(iso_path) or os.path.getsize(iso_path) >= LIMIT:
            if os.path.exists(iso_path):
                os.remove(iso_path)
            print("SKIP iso tool image")
        else:
            data = open(iso_path, "rb").read()
            print(f"gen iso_tool.bin ({len(data)}b)")
            write("iso_tool_embed.bin", b"\x00" * 4097 + data)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
else:
    print("SKIP xorriso/mkisofs not installed")

# ---------------------------------------------------------------- MBR
def mbr_image(entries, length):
    b = bytearray(length)
    for slot, (status, os_type, lba_start, lba_size) in enumerate(entries):
        e = 446 + slot * 16
        b[e] = status
        b[e + 4] = os_type
        u32(b, e + 8, lba_start)
        u32(b, e + 12, lba_size)
    b[510] = 0x55
    b[511] = 0xAA
    return b


write("mbr_valid.bin", mbr_image([(0x00, 0x83, 1, 3)], 2048))
write("mbr_multi.bin", mbr_image([
    (0x80, 0x07, 1, 3),
    (0x00, 0x0B, 4, 2),
    (0x01, 0x83, 5, 1),
    (0x00, 0x99, 7, 2),
], 5120))
write("mbr_start0_mixed.bin", mbr_image([
    (0x00, 0x83, 0, 8),
    (0x80, 0x83, 1, 3),
], 4096))
# A type without a size, and a size without a type, both count.
write("mbr_half_empty.bin", mbr_image([(0x00, 0x83, 2, 0), (0x00, 0x00, 1, 3)], 2048))
write("mbr_only_start0.bin", mbr_image([(0x00, 0x83, 0, 9)], 5120))
write("mbr_oob.bin", mbr_image([(0x00, 0x83, 1, 4)], 2048))
write("mbr_oob_by_one.bin", mbr_image([(0x00, 0x83, 1, 3)], 2047))
write("mbr_oob_plus_valid.bin", mbr_image([
    (0x00, 0x83, 1, 10),
    (0x00, 0x0C, 4, 2),
], 4096))
write("mbr_tiny_size.bin", mbr_image([(0x00, 0x83, 1, 1)], 2048))
write("mbr_min_size.bin", mbr_image([(0x00, 0x83, 1, 2)], 2048))
write("mbr_empty.bin", mbr_image([], 2048))
write("mbr_invalid_status.bin", mbr_image([(0x01, 0x83, 1, 3)], 2048))
b = mbr_image([(0x00, 0x83, 1, 3)], 2048)
b[510:512], b[100:102] = bytes(2), b[510:512]
write("mbr_magic_elsewhere.bin", b)
b = mbr_image([(0x00, 0x83, 1, 3)], 8192)
b[4096 + 510:4096 + 512] = b[510:512]
write("mbr_second_magic.bin", b)
write("mbr_embed.bin", b"\x00" * 1024 + mbr_image([(0x00, 0x83, 1, 3)], 2048))

os_groups = [
    [0x07, 0x0B, 0x0C, 0x43],
    [0x4D, 0x4E, 0x81, 0x83],
    [0x8E, 0x96, 0xB1, 0xB2],
    [0xB3, 0xEE, 0xEF, 0x99],
]
for gi, types in enumerate(os_groups):
    entries = []
    for i, t in enumerate(types):
        entries.append((0x80 if i == 0 else 0x00, t, i + 1, 1))
    write(f"mbr_types{gi}.bin", mbr_image(entries, 2560))

# ---------------------------------------------------------------- EFI GPT
def gpt_image(name, base=0, length=None, revision=0x00010000,
              header_size=92, header_crc=None, reserved=0, my_lba=1,
              alternate_lba=10, entry_lba=2, entry_count=1,
              entry_size=128, entries=(), entries_crc=None,
              entry_phys=None):
    if length is None:
        length = base + 2560
    if entry_phys is None:
        entry_phys = base + ((entry_lba * 512) & MASK64)
    entries_bytes = bytearray(max(0, entry_count * entry_size))
    for i, ent in enumerate(entries):
        if i >= entry_count or entry_size < 56:
            continue
        p1, p2, start_lba, end_lba = ent
        off = i * entry_size
        u64(entries_bytes, off, p1)
        u64(entries_bytes, off + 8, p2)
        u64(entries_bytes, off + 16, 0xCCCCCC00)
        u64(entries_bytes, off + 24, 0xDDDDDD00)
        u64(entries_bytes, off + 32, start_lba)
        u64(entries_bytes, off + 40, end_lba)
        u64(entries_bytes, off + 48, 0)
    need = max(length, base + 520, entry_phys + len(entries_bytes))
    b = bytearray(need)
    gpt = base + 512
    b[base + 510:base + 520] = b"\x55\xaaEFI PART"
    u32(b, gpt + 8, revision)
    u32(b, gpt + 12, header_size)
    u32(b, gpt + 16, 0)
    u32(b, gpt + 20, reserved)
    u64(b, gpt + 24, my_lba)
    u64(b, gpt + 32, alternate_lba)
    u64(b, gpt + 40, 2)
    u64(b, gpt + 48, 6)
    u64(b, gpt + 56, 0x1111222233334444)
    u64(b, gpt + 64, 0x5555666677778888)
    u64(b, gpt + 72, entry_lba)
    u32(b, gpt + 80, entry_count)
    u32(b, gpt + 84, entry_size)
    if entries_bytes:
        b[entry_phys:entry_phys + len(entries_bytes)] = entries_bytes
    if entries_crc is None:
        entries_crc = zlib.crc32(entries_bytes) & 0xFFFFFFFF
    u32(b, gpt + 88, entries_crc)
    if header_crc is None:
        header_crc = zlib.crc32(b[gpt:gpt + 92]) & 0xFFFFFFFF
    u32(b, gpt + 16, header_crc)
    write(name, b[:length])


one = (0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB, 2, 4)
gpt_image("gpt_valid.bin", entries=[one])
gpt_image("gpt_valid_embed.bin", base=1024, entries=[one])
gpt_image("gpt_multi_entries.bin", length=6144, entry_count=3,
          entries=[(0, 0, 0, 0),
                   (0xAAAAAAAAAAAAAAAA, 0, 2, 4),
                   (0xBBBBBBBBBBBBBBBB, 0xCCCCCCCCCCCCCCCC, 4, 10)])
gpt_image("gpt_start_eq_end.bin", entries=[(0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB, 4, 4)])
gpt_image("gpt_type_partial.bin", entries=[(0xAAAAAAAAAAAAAAAA, 0, 2, 4)])
gpt_image("gpt_zero_entries.bin", entries=[])
gpt_image("gpt_no_entries_count0.bin", entry_count=0, entries_crc=0)
gpt_image("gpt_entry_size0.bin", entry_count=1, entry_size=0, entries_crc=0)
gpt_image("gpt_bad_revision.bin", revision=0x00020000, entries=[one])
gpt_image("gpt_bad_reserved.bin", reserved=1, entries=[one])
gpt_image("gpt_bad_entries_crc.bin", entries=[one], entries_crc=0x12345678)
# Fields 3.1.0 does not validate: header CRC, header size, my_lba, alternate.
gpt_image("gpt_bad_header_crc.bin", header_crc=0x12345678, entries=[one])
gpt_image("gpt_header_size_0.bin", header_size=0, entries=[one])
gpt_image("gpt_header_size_91.bin", header_size=91, entries=[one])
gpt_image("gpt_header_size_513.bin", header_size=513, entries=[one])
gpt_image("gpt_header_size_max.bin", header_size=0xFFFFFFFF, entries=[one])
gpt_image("gpt_mylba_2.bin", my_lba=2, entries=[one])
gpt_image("gpt_alt_eq_my.bin", alternate_lba=1, entries=[one])
gpt_image("gpt_entries_oob.bin", entry_lba=100, entries=[one])
gpt_image("gpt_entries_wrap.bin", entry_lba=(1 << 55) - 1, entry_count=8, entry_phys=1024, entries_crc=0)
gpt_image("gpt_entries_truncated.bin", length=1152, entry_count=2, entries=[one])
gpt_image("gpt_size_clamped.bin", length=2000, entries=[one])
gpt_image("gpt_too_short_header.bin", length=603, entries=[])
# 64-bit wrapping lba_to_offset: (2^55 + 2) * 512 == 1024 mod 2^64.
wrap_lba = (1 << 55) + 2
gpt_image("gpt_wrap_entry_lba.bin", entry_lba=wrap_lba, entries=[one],
          entry_phys=1024)
gpt_image("gpt_wrap_partition_lba.bin", entries=[
    (0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB, wrap_lba, wrap_lba + 2)])
# Magic at offset 0 (below the 510-byte MBR offset) must be rejected.
b = bytearray(1024)
b[0:10] = b"\x55\xaaEFI PART"
write("gpt_magic_below.bin", b)

print("done")
