#!/usr/bin/env python3
"""Samples for the exec signature group: elf, pe, linux_kernel,
linux_boot_image, linux_arm64_boot_image, ecos, wind_kernel,
vxworks_symtab (plus its JSON extractor).  Stdlib only, deterministic."""
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def put(name, data):
    assert len(data) < 256 * 1024, (name, len(data))
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


# ------------------------------------------------------------------- ELF
# OS ABI 3 and type 2 are elf64_le.bin.
ELF_OSABI = list(range(0, 3)) + list(range(4, 19)) + [97, 102, 202, 255]
ELF_TYPES = [0, 1, 3, 4]
ELF_MACHINES = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,
    52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69,
    70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87,
    88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 101, 102, 103, 104,
    105, 106, 107, 108, 109, 110, 111, 112, 113, 114, 115, 116, 117, 118,
    119, 120, 131, 132, 134, 135, 136, 137, 138, 139, 140, 141, 142, 144,
    160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173,
    174, 175, 176, 177, 178, 179, 180, 181, 183, 185, 186, 187, 188, 189,
    190, 191, 195, 197, 199, 200, 201, 202, 203, 204, 210, 211, 212, 213,
    214, 215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 243, 244, 245,
    246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 256, 257, 258, 259,
]
assert len(ELF_OSABI) == 22 and len(ELF_MACHINES) == 190


def elf_header(cls=2, endian=1, osabi=3, ty=2, machine=62,
               ident_ver=1, abiversion=0, pad1=0, pad2=0, hdr_ver=1,
               magic=b"\x7fELF"):
    e = ">" if endian == 2 else "<"
    ident = (magic + bytes([cls, endian, ident_ver, osabi, abiversion])
             + struct.pack("<I", pad1) + struct.pack("<I", pad2)[:3])
    return ident + struct.pack(e + "HHI", ty, machine, hdr_ver)


# Valid at offset 0, both classes and both endiannesses.
put("elf64_le.bin", elf_header(2, 1, 3, 2, 62))
put("elf32_le.bin", elf_header(1, 1, 0, 1, 3))
put("elf64_be.bin", elf_header(2, 2, 9, 3, 183))
put("elf32_be_embedded.bin", b"\xaa" * 13 + elf_header(1, 2, 4, 4, 40))

# Every OS ABI, type, and machine value.
for n in ELF_OSABI:
    put(f"elf_osabi_{n}.bin", elf_header(2, 1, n, 2, 62))
for n in ELF_TYPES:
    put(f"elf_type_{n}.bin", elf_header(2, 1, 3, n, 62))

machines = bytearray(b"\xaa" * 8)
for m in ELF_MACHINES:
    machines += elf_header(2, 1, 3, 2, m)
put("elf_machines_all.bin", bytes(machines))

# Rejected class, endianness, ident/header version, OS ABI, type, machine.
put("elf_bad_class_0.bin", elf_header(0, 1, 3, 2, 62))
put("elf_bad_class_3.bin", elf_header(3, 1, 3, 2, 62))
put("elf_bad_endian_0.bin", elf_header(2, 0, 3, 2, 62))
put("elf_bad_endian_3.bin", elf_header(2, 3, 3, 2, 62))
put("elf_bad_ident_ver_2.bin", elf_header(2, 1, 3, 2, 62, ident_ver=2))
put("elf_bad_hdr_ver_2.bin", elf_header(2, 1, 3, 2, 62, hdr_ver=2))
put("elf_pad1_nonzero.bin", elf_header(2, 1, 3, 2, 62, pad1=1))
put("elf_pad2_nonzero.bin", elf_header(2, 1, 3, 2, 62, pad2=1))
put("elf_abiversion_nonzero.bin", elf_header(2, 1, 3, 2, 62, abiversion=0x99))
put("elf_bad_magic.bin", elf_header(2, 1, 3, 2, 62, magic=b"\x7fELG"))
for n in [19, 20, 96, 254]:
    put(f"elf_bad_osabi_{n}.bin", elf_header(2, 1, n, 2, 62))
for n in [5, 6, 0xFFFF]:
    put(f"elf_bad_type_{n}.bin", elf_header(2, 1, 3, n, 62))
# Unknown machines are accepted and named "Unknown".
for m in [126, 127, 260, 0xFFFF, 0x1234]:
    put(f"elf_unknown_machine_{m}.bin", elf_header(2, 1, 3, 2, m))
put("elf_unknown_machine_embedded.bin",
    b"\xaa" * 17 + elf_header(1, 2, 3, 2, 0x4321))
put("elf_trunc_23.bin", elf_header(2, 1, 3, 2, 62)[:23])


# -------------------------------------------------------------------- PE
PE_STUB1 = b"\x4d\x5a\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
PE_STUB2 = b"\x4d\x5a" + b"\x00" * 14


def pe_file(stub=PE_STUB2, machine=0x14C, lfanew=64, res1=0, res14=0,
            oemid=0, pe_magic=b"PE\x00\x00", pe_trunc=0):
    dos = bytearray(64)
    dos[:len(stub)] = stub
    struct.pack_into("<H", dos, 28, res1)
    struct.pack_into("<H", dos, 36, oemid)
    struct.pack_into("<H", dos, 58, res14)
    struct.pack_into("<I", dos, 60, lfanew)
    pe = pe_magic + struct.pack("<H", machine) + b"\x00" * 18
    if pe_trunc:
        pe = pe[:-pe_trunc]
    # DOS header is 64 bytes; the candidate PE header sits immediately after
    # it.  Invalid e_lfanew values point elsewhere (or past EOF).
    return bytes(dos) + pe


put("pe_stub1.bin", pe_file(PE_STUB1, 0x14C, 64))
put("pe_stub2_embedded.bin", b"\xaa" * 16 + pe_file(PE_STUB2, 0x8664, 64))
put("pe_machine_unknown0.bin", pe_file(PE_STUB2, 0, 64))
put("pe_oemid_nonzero.bin", pe_file(PE_STUB2, 0x1C0, 64, oemid=0x1234))

# Every 3.1.0 PE machine table entry.
PE_MACHINES = [
    0, 0x184, 0x284, 0x1D3, 0x8664, 0x1C0, 0xAA64, 0x1C4, 0xEBC, 0x14C,
    0x200, 0x6232, 0x6264, 0x9041, 0x266, 0x366, 0x466, 0x1F0, 0x1F1,
    0x5032, 0x5064, 0x5128, 0x1A2, 0x1A3, 0x1A6, 0x1A8, 0x1C2, 0x169,
]
pm = bytearray()
for m in PE_MACHINES:
    pm += pe_file(PE_STUB2, m, 64)
put("pe_machines_all.bin", bytes(pm))

# Header offset / DOS header rejections.
put("pe_bad_res1.bin", pe_file(PE_STUB2, 0x14C, 64, res1=1))
for at in range(30, 58, 2):
    word = bytearray(pe_file(PE_STUB2, 0x14C, 64))
    word[at] = 1
    put(f"pe_word_{at}.bin", bytes(word))
put("pe_bad_res14.bin", pe_file(PE_STUB2, 0x14C, 64, res14=1))
put("pe_lfanew_past_eof.bin", pe_file(PE_STUB2, 0x14C, 1000))
put("pe_lfanew_huge.bin", pe_file(PE_STUB2, 0x14C, 0xFFFFFFFF))
put("pe_lfanew_zero.bin", pe_file(PE_STUB2, 0x14C, 0))
put("pe_pe_trunc1.bin", pe_file(PE_STUB2, 0x14C, 64, pe_trunc=1))
put("pe_bad_pe_magic.bin", pe_file(PE_STUB2, 0x14C, 64, pe_magic=b"PX\x00\x00"))
put("pe_bad_machine.bin", pe_file(PE_STUB2, 0x1234, 64))
put("pe_magic_short15.bin", PE_STUB2[:15] + b"\x00")


# ---------------------------------------------------------- linux_kernel
LK_PAT = bytes(x for d in range(10) for x in (0, 0x30 + d)) + b"\x00"
assert len(LK_PAT) == 21
LK_MAGIC = b"Linux version "


def lk_version(length, p15=".", p17=".", p18=None, gcc=True, at=True,
               newline=True, bad_utf8=False):
    b = bytearray(LK_MAGIC + b"4.9.")
    if p18 is not None:
        b.append(ord(p18))
    b[15] = ord(p15)
    b[17] = ord(p17)
    if at:
        b += b" (u@h) "
    else:
        b += b" (uxh) "
    if gcc:
        b += b"(gcc ) "
    if bad_utf8:
        b += b"\xff"
    if len(b) > length - 1:
        raise ValueError("version fixture too long")
    b += b"A" * (length - 1 - len(b))
    b += b"\n" if newline else b"X"
    assert len(b) == length
    return bytes(b)


def lk_file(version, off, total=102401, symtabs=()):
    buf = bytearray(b"\xaa" * total)
    buf[off:off + len(version)] = version
    buf[off + len(version)] = 0
    for pos in symtabs:
        buf[pos:pos + len(LK_PAT)] = LK_PAT
    return bytes(buf)


V = lk_version(130)
put("lk_valid_offset0.bin", lk_file(V, 0))
put("lk_valid_embedded.bin", lk_file(V, 37))
put("lk_utf8.bin", lk_file(b"Linux version 4.9.(u@h) (gcc ) "
                           + ("中" * 20).encode("utf-8") + b"\n", 0))
put("lk_nbsp.bin", lk_file(V[:-1] + b"\xc2\xa0\n", 0))
put("lk_trailspace.bin", lk_file(V[:-1] + b"  \n", 0))
put("lk_valid_symtab.bin", lk_file(V, 37, 102401, (1000,)))
put("lk_two_symtabs.bin", lk_file(V, 32, 102401, (1000, 4000)))
put("lk_min_len76.bin", lk_file(lk_version(76), 0))
put("lk_min_len75.bin", lk_file(lk_version(75), 0))
put("lk_size_102400.bin", lk_file(V, 0, 102400))
put("lk_size_102401_emb.bin", lk_file(V, 500, 102401))
put("lk_bad_period15.bin", lk_file(lk_version(130, p15="X"), 0))
put("lk_period18_only.bin", lk_file(lk_version(130, p17="X", p18="."), 0))
put("lk_periods_both.bin", lk_file(lk_version(130, p17=".", p18="."), 0))
put("lk_ok_period17_p18X.bin", lk_file(lk_version(130, p18="X"), 0))
put("lk_bad_periods_17_18.bin", lk_file(lk_version(130, p17="X", p18="X"), 0))
put("lk_missing_gcc.bin", lk_file(lk_version(130, gcc=False), 0))
put("lk_missing_at.bin", lk_file(lk_version(130, at=False), 0))
put("lk_no_newline.bin", lk_file(lk_version(130, newline=False), 0))
put("lk_bad_utf8.bin", lk_file(lk_version(130, bad_utf8=True), 0))


# ------------------------------------------------------ linux_boot_image
LBI_MAGIC = bytes([0xB8, 0xC0, 0x07, 0x8E, 0xD8, 0xB8, 0x00, 0x90,
                   0x8E, 0xC0, 0xB9, 0x00, 0x01, 0x29, 0xF6, 0x29])


def lbi(off, magic=LBI_MAGIC, hdrs=b"!HdrS", trunc=0):
    b = bytearray(b"\xaa" * off)
    b += magic
    b += b"\x00" * (514 - len(magic))
    b += hdrs
    if trunc:
        del b[-trunc:]
    return bytes(b)


put("lbi_offset0.bin", lbi(0))
put("lbi_embedded.bin", lbi(23))
put("lbi_bad_hdrs_last.bin", lbi(0, hdrs=b"!HdrX"))
put("lbi_bad_magic.bin", lbi(0, magic=LBI_MAGIC[:-1] + b"\x2a"))
put("lbi_trunc_518.bin", lbi(0, trunc=1))
put("lbi_hdrs_at_end.bin", LBI_MAGIC + b"\x00" * 498)


# -------------------------------------------- linux_arm64_boot_image
ARM64_MAGIC = b"\x00" * 8 + b"ARMd"


def arm64(start=0, flags=0, image_size=4660, pe_offset=0x40, pe=b"PE",
          reserved=(0, 0, 0), magic=b"ARMd", trunc_to=None):
    hdr = bytearray(64)
    struct.pack_into("<Q", hdr, 16, image_size)
    struct.pack_into("<Q", hdr, 24, flags)
    struct.pack_into("<Q", hdr, 32, reserved[0])
    struct.pack_into("<Q", hdr, 40, reserved[1])
    struct.pack_into("<Q", hdr, 48, reserved[2])
    hdr[56:60] = magic
    struct.pack_into("<I", hdr, 60, pe_offset)
    body = bytearray(hdr)
    if pe_offset < 0x1000:
        need = pe_offset + len(pe)
        if len(body) < need:
            body += b"\x00" * (need - len(body))
        body[pe_offset:pe_offset + len(pe)] = pe
    data = b"\xaa" * start + bytes(body)
    if trunc_to is not None:
        data = data[:trunc_to]
    return data


put("arm64_le.bin", arm64(0, 0, 4660, 0x40))
put("arm64_be_embedded.bin", arm64(16, 1, 8192, 0x42))
put("arm64_low_flags_f.bin", arm64(0, 0xF, 512, 0x42))
put("arm64_low_flags_e.bin", arm64(0, 0xE, 1024, 0x42))
put("arm64_reserved1.bin", arm64(0, 0, 4660, 0x40, reserved=(1, 0, 0)))
put("arm64_reserved2.bin", arm64(0, 0, 4660, 0x40, reserved=(0, 1, 0)))
put("arm64_reserved3.bin", arm64(0, 0, 4660, 0x40, reserved=(0, 0, 1)))
put("arm64_flag_bit4.bin", arm64(0, 0x10, 4660, 0x40))
put("arm64_flag_high.bin", arm64(0, 0x8000000000000000, 4660, 0x40))
put("arm64_pe_oob.bin", arm64(0, 0, 4660, 0x1000))
put("arm64_pe_bad.bin", arm64(0, 0, 4660, 0x40, pe=b"PF"))
put("arm64_bad_magic.bin", arm64(0, 0, 4660, 0x40, magic=b"ARMx"))
put("arm64_trunc60.bin", arm64(0, 0, 4660, 0x40, trunc_to=60))
put("arm64_magic_at_zero.bin", ARM64_MAGIC)
put("arm64_magic_at_47.bin", b"\xaa" * 47 + ARM64_MAGIC + bytes(40))


# ------------------------------------------------------------------ eCos
ECOS = [
    b"\x00\x68\x1a\x40\x00\x00\x00\x00\x7f\x00\x5a\x33",
    b"\x00\x68\x1a\x40\x7f\x00\x5a\x33",
    b"\x40\x1a\x68\x00\x00\x00\x00\x00\x33\x5a\x00\x7f",
    b"\x40\x1a\x68\x00\x33\x5a\x00\x7f",
]
for i, pat in enumerate(ECOS):
    put(f"ecos_{i}_offset0.bin", pat)
    put(f"ecos_{i}_embedded.bin", b"\xaa" * 13 + pat + b"\xbb" * 5)
put("ecos_bad_nop.bin", b"\x00\x68\x1a\x40\x00\x00\x00\x01\x7f\x00\x5a\x33")
put("ecos_short_trunc.bin", ECOS[1][:7])


# ----------------------------------------------------------- wind_kernel
def wind(prefix, version_bytes, nul=True):
    b = b"\xaa" * prefix + b"WIND version " + version_bytes
    if nul:
        b += b"\x00" + b"\xbb" * 4
    return b


put("wind_offset0.bin", wind(0, b"3.1.0"))
put("wind_embedded.bin", wind(19, b"2.0"))
put("wind_unterminated_eof.bin", wind(0, b"1.2", nul=False))
put("wind_empty_nul.bin", wind(0, b""))
put("wind_invalid_utf8.bin", wind(0, b"\xff"))
put("wind_bad_magic.bin", b"WIND versions 1.0\x00")


# ---------------------------------------------------- vxworks_symtab
def put_u32(buf, at, v, big):
    buf[at:at + 4] = struct.pack(">I" if big else "<I", v)


def vx_table(start, big, count, first_type=0x500, mix_types=True,
             group_nonzero=False, zero_name_idx=None, zero_value_idx=None,
             bad_type_idx=None):
    buf = bytearray(b"\xaa" * start)
    for k in range(count):
        t = first_type if k == 0 else (
            [0x500, 0x700, 0x900][k % 3] if mix_types else first_type)
        if bad_type_idx == k:
            t = 0x600
        name = k + 1
        value = 0x11223344 if k == 0 else 0x100 + k
        if zero_name_idx == k:
            name = 0
        if zero_value_idx == k:
            value = 0
        group = 0 if k == 0 else (0x12345678 if group_nonzero else 0)
        buf += struct.pack(">IIII" if big else "<IIII", name, value, t, group)
    return bytes(buf)


for big, tag in [(False, "le"), (True, "be")]:
    for ty in [0x500, 0x700, 0x900]:
        put(f"vx_{tag}_{ty:03x}_250.bin",
            vx_table(0, big, 250, ty, mix_types=True, group_nonzero=True))
put("vx_le_500_embedded.bin",
    vx_table(11, False, 250, 0x500, mix_types=True, group_nonzero=True))
put("vx_le_249.bin", vx_table(0, False, 249, 0x500))
put("vx_le_250_bad_last.bin",
    vx_table(0, False, 250, 0x500, bad_type_idx=249))
put("vx_le_250_zero_first_name.bin",
    vx_table(0, False, 250, 0x500, zero_name_idx=0))
put("vx_le_250_zero_value.bin",
    vx_table(0, False, 250, 0x500, zero_value_idx=10))
put("vx_be_250_bad_type.bin",
    vx_table(0, True, 250, 0x700, bad_type_idx=100))
put("vx_bad_first_type.bin", vx_table(0, False, 250, 0x600))
put("vx_le_260.bin", vx_table(0, False, 260, 0x900, mix_types=False))
put("vx_le_251_bad_type_at_250.bin",
    vx_table(0, False, 251, 0x500, bad_type_idx=250))
put("vx_le_251_zero_name_at_250.bin",
    vx_table(0, False, 251, 0x500, zero_name_idx=250))
put("vx_magic_at_7.bin",
    b"\xaa" * 7 + b"\x00\x05\x00\x00\x00\x00\x00\x00")
put("vx_magic_at_0.bin",
    b"\x00\x05\x00\x00\x00\x00\x00\x00" + b"\xaa" * 8)
put("vx_magic_only_short.bin", b"\xaa" * 8 + b"\x00\x05\x00\x00\x00\x00\x00\x00")

print(f"generated exec samples in {OUT}")
