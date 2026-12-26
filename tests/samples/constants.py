#!/usr/bin/env python3
"""Samples for aes_tables, md5, pkcs_der_hash, dpapi, dxbc, matter_ota, csman.
Stdlib only, deterministic. Each file name starts with the format it belongs to
(tests/formats.toml)."""
import os
import struct
import sys
import zlib

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def put(name, data):
    assert len(data) < 256 * 1024, (name, len(data))
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


# ---------------------------------------------------------------- aes_tables
def gmul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def inv_gf(a):
    if a == 0:
        return 0
    r, b, e = 1, a, 254
    while e:
        if e & 1:
            r = gmul(r, b)
        b = gmul(b, b)
        e >>= 1
    return r


def rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


SBOX = []
for _x in range(256):
    _s = inv_gf(_x)
    SBOX.append((_s ^ rotl8(_s, 1) ^ rotl8(_s, 2) ^ rotl8(_s, 3)
                 ^ rotl8(_s, 4) ^ 0x63) & 0xFF)
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

AES_FORWARD = b"".join(bytes([gmul(SBOX[x], 2), SBOX[x], SBOX[x],
                               gmul(SBOX[x], 3)]) for x in range(4))
AES_REVERSE = b"".join(bytes([gmul(INV_SBOX[x], 14), gmul(INV_SBOX[x], 9),
                               gmul(INV_SBOX[x], 13),
                               gmul(INV_SBOX[x], 11)]) for x in range(4))
AES_RCON = bytes([1, 2, 4, 8, 16, 32, 64, 128, 0x1B, 0x36])
AES_RCON32 = b"".join(struct.pack("<I", v) for v in AES_RCON)
AES_ACC = [
    bytes(gmul(SBOX[x], 3) for x in range(16)),
    bytes(gmul(SBOX[x], 2) for x in range(16)),
]
AES_ACC += [bytes(gmul(x, c) for x in range(24)) for c in (2, 3, 9, 11, 13, 14)]

put("aes_tables_forward_zero.bin", AES_FORWARD)
put("aes_tables_forward_emb.bin", b"\x11" * 7 + AES_FORWARD + b"tail")
put("aes_tables_forward_short15.bin", AES_FORWARD[:15])
put("aes_tables_forward_bad.bin", AES_FORWARD[:15] + bytes([AES_FORWARD[15] ^ 1]))
put("aes_tables_reverse_zero.bin", AES_REVERSE)
put("aes_tables_reverse_emb.bin", b"\x22" * 5 + AES_REVERSE + b"\xaa")
put("aes_tables_reverse_short15.bin", AES_REVERSE[:15])
put("aes_tables_reverse_bad.bin", bytes([AES_REVERSE[0] ^ 1]) + AES_REVERSE[1:])
put("aes_tables_rcon10_zero.bin", AES_RCON)
put("aes_tables_rcon32_zero.bin", AES_RCON32)
put("aes_tables_rcon10_emb.bin", b"\x33" * 3 + AES_RCON + b"x")
put("aes_tables_rcon32_emb.bin", b"\x44" * 9 + AES_RCON32)
put("aes_tables_rcon_short.bin", AES_RCON[:9])
put("aes_tables_rcon32_short.bin", AES_RCON32[:39])
for _i, _pat in enumerate(AES_ACC):
    put("aes_tables_acc%d_zero.bin" % _i, _pat)
    put("aes_tables_acc%d_short.bin" % _i, _pat[:-1])
    if _i in (0, 1, 2, 7):
        put("aes_tables_acc%d_emb.bin" % _i, b"\x55" * (_i + 2) + _pat + b"z")
put("aes_tables_acc_bad.bin", AES_ACC[3][:-1] + bytes([AES_ACC[3][-1] ^ 1]))
put("aes_tables_garbage.bin", b"not an aes table")

# ---------------------------------------------------------------- md5
MD5_BIG = bytes.fromhex("d76aa478e8c7b756242070dbc1bdceee")
MD5_LITTLE = bytes.fromhex("78a46ad756b7c7e8db702024eecebdc1")
put("md5_big_zero.bin", MD5_BIG)
put("md5_big_emb.bin", b"\x01" * 9 + MD5_BIG + b"tail")
put("md5_little_zero.bin", MD5_LITTLE)
put("md5_little_emb.bin", b"\x02" * 4 + MD5_LITTLE + b"\xff")
put("md5_short15.bin", MD5_BIG[:15])
put("md5_bad.bin", bytes([MD5_BIG[0] ^ 0x80]) + MD5_BIG[1:])
put("md5_little_short15.bin", MD5_LITTLE[:15])
put("md5_little_bad.bin", MD5_LITTLE[:15] + bytes([MD5_LITTLE[15] ^ 1]))

# ---------------------------------------------------------------- pkcs_der_hash
DER_HASHES = [
    ("md5", "3020300c06082a864886f70d020505000410"),
    ("sha1", "3021300906052b0e03021a05000414"),
    ("sha256", "3031300d060960864801650304020105000420"),
    ("sha384", "3041300d060960864801650304020205000430"),
    ("sha512", "3051300d0609608648016503040203050004"),
]
for _i, (_name, _hex) in enumerate(DER_HASHES):
    _magic = bytes.fromhex(_hex)
    put("pkcs_der_hash_%s_zero.bin" % _name, _magic)
    put("pkcs_der_hash_%s_digest.bin" % _name,
        _magic + bytes(range(1, 17)) + b"tail")
    put("pkcs_der_hash_%s_emb.bin" % _name,
        b"\xaa" * (_i + 3) + _magic + b"tail")
    put("pkcs_der_hash_%s_short.bin" % _name, _magic[:-1])
put("pkcs_der_hash_bad.bin", b"\x30\x22" + b"\x00" * 20)

# ---------------------------------------------------------------- dpapi
# The DPAPI header is never accepted; these exercise its magic and header fields.
DPAPI_MAGIC = bytes.fromhex(
    "01000000d08c9ddf0115d1118c7a00c04fc297eb")
_dp_rest = struct.pack("<I", 1) + b"\x11" * 16 + struct.pack("<II", 0, 0) + b"\x00"
put("dpapi_zero.bin", DPAPI_MAGIC + _dp_rest)
put("dpapi_emb.bin", b"\xcc" * 6 + DPAPI_MAGIC + _dp_rest)
put("dpapi_magic_only.bin", DPAPI_MAGIC)
put("dpapi_short.bin", DPAPI_MAGIC[:19])
put("dpapi_bad_magic.bin", bytes([DPAPI_MAGIC[0] ^ 1]) + DPAPI_MAGIC[1:] + _dp_rest)

# ---------------------------------------------------------------- dxbc
def dxbc(chunk_ids, total_size=None, one=1, chunk_count=None, extra=b""):
    count = len(chunk_ids) if chunk_count is None else chunk_count
    table_end = 32 + 4 * len(chunk_ids)
    offsets = []
    chunks = b""
    at = table_end
    for cid in chunk_ids:
        assert len(cid) == 4
        offsets.append(at)
        chunks += cid
        at += len(cid)
    if total_size is None:
        total_size = table_end + len(chunks)
    header = (b"DXBC" + struct.pack("<QQIII", 0x1122334455667788,
                                    0x99AABBCCDDEEFF00, one, total_size, count))
    table = b"".join(struct.pack("<I", x) for x in offsets)
    return header + table + chunks + extra


put("dxbc_nochunks_zero.bin", dxbc([]))
put("dxbc_shdr_zero.bin", dxbc([b"SHDR"]))
put("dxbc_shex_zero.bin", dxbc([b"SHEX", b"ISGN"]))
put("dxbc_unknown_zero.bin", dxbc([b"XXXX"]))
put("dxbc_both_zero.bin", dxbc([b"SHEX", b"SHDR"]))
put("dxbc_shdr_emb.bin", b"\x01" * 7 + dxbc([b"SHDR", b"RDEF"])) 
put("dxbc_maxchunks_zero.bin",
    dxbc([b"SHDR"] * 32, total_size=32 + 4 * 32 + 4 * 32))
put("dxbc_size0_zero.bin", dxbc([b"SHDR"], total_size=0))
put("dxbc_size_max_zero.bin", dxbc([b"SHDR"], total_size=0xFFFFFFFF))
put("dxbc_size_past_eof.bin", dxbc([b"SHDR"], total_size=0x10000))
put("dxbc_bad_one.bin", dxbc([b"SHDR"], one=0))
put("dxbc_toomany_chunks.bin", dxbc([b"SHDR"], chunk_count=33))
put("dxbc_short_header.bin", dxbc([b"SHDR"])[:31])
put("dxbc_missing_table.bin", dxbc([b"SHDR"])[:34])
_bad_off = bytearray(dxbc([b"SHDR"]))
struct.pack_into("<I", _bad_off, 32, 0xFFFF)
put("dxbc_bad_chunk_offset.bin", bytes(_bad_off))
_zero_off = bytearray(dxbc([b"SHDR"]))
struct.pack_into("<I", _zero_off, 32, 0)
put("dxbc_offset_zero_zero.bin", bytes(_zero_off))
put("dxbc_bad_magic.bin", b"DXBD" + dxbc([b"SHDR"])[4:])

# ---------------------------------------------------------------- matter_ota
MATTER_MAGIC = bytes.fromhex("1ef1ee1b")


def tlv_uint(tag, width_code, value):
    control = (1 << 5) | (4 | width_code)
    return bytes([control, tag]) + value.to_bytes(1 << width_code, "little")


def tlv_str(tag, width_code, text, declared=None):
    control = (1 << 5) | (12 | width_code)
    n = len(text) if declared is None else declared
    return bytes([control, tag]) + n.to_bytes(1 << width_code, "little") + text


def tlv_octet(tag, width_code, data, declared=None):
    control = (1 << 5) | (16 | width_code)
    n = len(data) if declared is None else declared
    return bytes([control, tag]) + n.to_bytes(1 << width_code, "little") + data


def matter(tlv, payload=b"", total_size=None, header_size=None,
           prefix=b"", suffix=b""):
    if header_size is None:
        header_size = len(tlv)
    if total_size is None:
        total_size = 16 + header_size + len(payload)
    hdr = MATTER_MAGIC + struct.pack("<QI", total_size, header_size)
    return prefix + hdr + tlv + payload + suffix


DIGEST = bytes.fromhex(
    "f09693eb113fe630bac50b5e99386a704ba4a363133e55f9735d322ddb8e78ef")
_basic_tlv = (tlv_uint(0, 1, 0x1234) + tlv_uint(1, 1, 0x1234)
              + tlv_uint(2, 2, 110) + tlv_str(3, 0, b"1.2.120.0")
              + tlv_uint(4, 2, 8) + tlv_uint(8, 0, 1)
              + tlv_octet(9, 0, DIGEST))
put("matter_ota_basic_zero.bin", matter(_basic_tlv, b"PAYLOAD\n"))
put("matter_ota_basic_emb.bin",
    matter(_basic_tlv, b"PAYLOAD\n", prefix=b"\x01\x02\x03", suffix=b"tail"))
# Every unsigned width, both string widths, and both octet-string widths.
_widths_tlv = (b"\x15"  # anonymous struct
               + tlv_uint(0, 0, 0x12) + tlv_uint(1, 3, 0x0102030405060708)
               + tlv_str(3, 1, b"v\xc3\xa9") + tlv_uint(4, 0, 3)
               + tlv_octet(9, 1, b"\x00\xff\x10") + tlv_uint(8, 1, 2)
               + b"\x18")  # end of container
put("matter_ota_widths_zero.bin", matter(_widths_tlv, b"abc"))
# Duplicate tags: the last value wins.
_dup_tlv = (tlv_uint(0, 0, 1) + tlv_uint(0, 1, 0xBEEF)
            + tlv_octet(9, 0, b"\x01\x02") + tlv_octet(9, 0, b"\x03\x04\x05")
            + tlv_uint(4, 1, 0) + tlv_uint(8, 0, 0))
put("matter_ota_dup_zero.bin", matter(_dup_tlv))
# A later tag of a different type replaces the field in the latest-value map,
# so the field falls back to its default.
_mixed_tlv = (tlv_uint(0, 1, 0x1234) + tlv_str(0, 0, b"vendor")
              + tlv_uint(1, 1, 0x5678) + bytes([0x35, 1])
              + tlv_str(3, 0, b"1.2") + tlv_uint(3, 0, 7)
              + tlv_uint(4, 1, 8) + tlv_str(4, 0, b"nine")
              + tlv_uint(8, 0, 1) + tlv_octet(8, 0, b"x")
              + tlv_octet(9, 0, b"\x01\x02") + tlv_uint(9, 0, 9))
put("matter_ota_dup_mixed_zero.bin", matter(_mixed_tlv))
# String stops at its first NUL; invalid UTF-8 becomes the empty string.
put("matter_ota_nulstr_zero.bin",
    matter(tlv_str(3, 0, b"1.2\x00ignored") + tlv_uint(4, 0, 0)))
put("matter_ota_badutf8_zero.bin",
    matter(tlv_str(3, 0, b"\xff\xfe") + tlv_uint(4, 0, 0)))
# Empty TLV block and no payload is accepted when the sizes agree.
put("matter_ota_min_zero.bin", matter(b""))
# Known tags 2,5,6,7 are accepted and ignored.
_ignored_tlv = (tlv_uint(2, 2, 0x01020304) + tlv_uint(5, 3, 0x1122334455667788)
                + tlv_uint(6, 0, 7) + tlv_str(7, 1, b"https://example.invalid")
                + tlv_uint(4, 0, 0))
put("matter_ota_ignored_fields.bin", matter(_ignored_tlv))
# Anonymous unsigned element: valid but ignored.
put("matter_ota_anon_uint.bin",
    matter(bytes([4 | 1]) + b"\x34\x12" + tlv_uint(4, 0, 0)))
# Every failure branch.
put("matter_ota_short_header.bin", MATTER_MAGIC + b"\x10\x00\x00")
put("matter_ota_bad_magic.bin", b"\x1e\xf1\xee\x1c" + matter(b"")[4:])
put("matter_ota_header_past_end.bin",
    MATTER_MAGIC + struct.pack("<QI", 16, 20) + b"\x00" * 4)
put("matter_ota_bad_type.bin", matter(bytes([0x00])))
put("matter_ota_bad_tag_control.bin", matter(bytes([0x40, 0x00])))
put("matter_ota_bad_tag.bin",
    matter(bytes([(1 << 5) | 4, 10, 0])))
put("matter_ota_trunc_uint.bin",
    matter(bytes([(1 << 5) | 7, 0, 1, 2, 3])))
put("matter_ota_bad_string_len.bin",
    matter(bytes([(1 << 5) | 12, 3, 5]) + b"ab"))
put("matter_ota_bad_octet_len.bin",
    matter(bytes([(1 << 5) | 16, 9, 4]) + b"abc"))
put("matter_ota_sizes_mismatch.bin",
    matter(_basic_tlv, b"PAYLOAD\n", total_size=16 + len(_basic_tlv) + 7))
# payload_size + header sizes wrap to total_size in release arithmetic.
_frac_tlv = tlv_uint(4, 3, (1 << 64) - 16 - 10)
put("matter_ota_wrap_size.bin", matter(_frac_tlv, total_size=0))

# ---------------------------------------------------------------- csman
def csman_entries(entries, little=True, end=b"\x00\x00\x00\x00"):
    fmt = "<IH" if little else ">IH"
    out = b"".join(struct.pack(fmt, k, len(v)) + v for k, v in entries)
    return out + end


def csman_header(little, compressed_size, decompressed_size, prefix=b""):
    if little:
        return (prefix + b"CS"
                + struct.pack("<HIII", 0, compressed_size, 0, decompressed_size))
    return (prefix + b"SC"
            + struct.pack(">HIII", 0, compressed_size, 0, decompressed_size))


def csman_raw(entries, little=True, suffix=b"", prefix=b"", end=b"\x00\x00\x00\x00"):
    data = csman_entries(entries, little, end)
    hdr = csman_header(little, len(data), len(data))
    return hdr + data + suffix if not prefix else prefix + hdr + data + suffix


def csman_comp(entries, little=True, second=b"\xda", trailer=b"",
               suffix=b"", prefix=b""):
    data = csman_entries(entries, little)
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = co.compress(data) + co.flush()
    stream = b"\x78" + second + deflated + trailer
    hdr = csman_header(little, len(stream), len(stream) + 1)
    return (hdr + stream + suffix) if not prefix else prefix + hdr + stream + suffix


_cs_entries = [(0x12345678, b"test"), (0x0000000A, b"hello world"),
               (0xFFFFFFFF, b"")]

put("csman_raw_le_zero.bin", csman_raw(_cs_entries, True))
put("csman_raw_be_zero.bin", csman_raw(_cs_entries, False))
put("csman_raw_le_emb.bin",
    csman_raw(_cs_entries[:2], True, suffix=b"tail", prefix=b"\xaa" * 5))
put("csman_raw_be_emb.bin",
    csman_raw(_cs_entries[:1], False, suffix=b"x", prefix=b"\xbb" * 3))
# Duplicate keys get file names with _1, _2 suffixes on extraction.
put("csman_dup_le_zero.bin", csman_raw(
    [(7, b"a"), (7, b"b"), (7, b"c"), (8, b"")], True))
put("csman_comp_le_zero.bin", csman_comp(_cs_entries, True))
put("csman_comp_be_zero.bin", csman_comp(_cs_entries, False))
put("csman_comp_le_emb.bin",
    csman_comp(_cs_entries[:2], True, prefix=b"\x10" * 4, suffix=b"tail"))
# Only the first zlib byte is checked (0x78); the second is skipped.
put("csman_comp_second_zero.bin", csman_comp(_cs_entries[:1], True, second=b"\x00"))
put("csman_comp_trailer.bin",
    csman_comp(_cs_entries[:1], True, trailer=b"\x01\x02\x03\x04"))
# Header size field is ignored beyond compressed != decompressed.
put("csman_comp_sizes_neq.bin", csman_comp(_cs_entries[:1], True))
put("csman_comp_dup_zero.bin", csman_comp([(7, b"a"), (7, b"b")], True))
# Entries span more than one 128 KiB decode piece; one crosses the boundary.
put("csman_comp_pieces_zero.bin", csman_comp(
    [(1, b"A" * 65535), (2, b"z" * 65535), (3, b"Q" * 65535)]))
# Five-byte EOF: four zero bytes plus one ignored byte.
put("csman_eof5_zero.bin", csman_raw(
    [(1, b"x")], True, end=b"\x00\x00\x00\x00\x7f"))
# Exactly ten zero bytes: a zero-key zero-size entry followed by EOF.
put("csman_zero_entry_zero.bin", csman_raw([], True, end=b"\x00" * 10))
# Failures.
put("csman_bad_magic.bin", b"XX" + csman_raw(_cs_entries, True)[2:])
put("csman_short_header.bin", csman_raw(_cs_entries, True)[:15])
put("csman_bad_comp_magic.bin", b"CS" + struct.pack("<HIII", 0, 20, 0, 21)
    + b"\x79\xda" + b"\x00" * 18)
put("csman_bad_deflate.bin", b"CS" + struct.pack("<HIII", 0, 8, 0, 9)
    + b"\x78\xda" + b"\xff" * 6)
# DEFLATE match before the start of the output: upstream decodes into a
# non-wrapping buffer and rejects it.
put("csman_comp_far_distance.bin",
    bytes.fromhex("435300001200000000000030136900c97800ab0833116261285f2df06160ca60009d"))
put("csman_raw_trunc_entries.bin",
    b"CS" + struct.pack("<HIII", 0, 20, 0, 20) + b"\x00" * 8)
put("csman_no_eof.bin", csman_raw([(1, b"ab")], True, end=b""))
put("csman_six_zero_eof.bin", csman_raw([(1, b"ab")], True, end=b"\x00" * 6))
put("csman_trunc_value.bin",
    b"CS" + struct.pack("<HIII", 0, 8, 0, 8) + struct.pack("<IH", 3, 5) + b"ab")
put("csman_only_garbage_entries.bin", csman_raw([], True, end=b"\x01\x02\x03\x04"))
put("csman_comp_tiny.bin", b"CS" + struct.pack("<HIII", 0, 1, 0, 2) + b"\x78")

print("wrote", len(os.listdir(OUT)), "files to", OUT)
