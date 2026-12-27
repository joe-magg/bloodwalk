#!/usr/bin/env python3
"""Samples for the crypto signature group (openssl, pem*, rsa, luks,
crc32, sha256, aes_sbox, copyright, pjl).  Stdlib only, deterministic."""
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def put(name, data):
    assert len(data) < 256 * 1024, (name, len(data))
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


# ---------------------------------------------------------------- openssl
SALT = b"Salted__"


def ossl(prefix, salt8, suffix=b""):
    return prefix + SALT + salt8 + suffix


put("ossl_zero.bin", ossl(b"", bytes(8)))
put("ossl_ascii.bin", ossl(b"", b"ABCDEFGH"))
put("ossl_valid_zero.bin", ossl(b"", bytes(range(0x80, 0x88))))
put("ossl_valid_emb.bin", ossl(b"pre", b"\x00ABC\x00\x7e\x7f\x80", b"tail"))
put("ossl_salt_one_nz.bin", ossl(b"", b"\x00" * 7 + b"\x01"))
put("ossl_salt_print_nul.bin", ossl(b"", b"\x0a\x7e\x00A\x7a 09"))
put("ossl_salt_tab.bin", ossl(b"", b"\x09" * 8))
put("ossl_salt_7f.bin", ossl(b"", b"\x7f" * 8))
put("ossl_salt_all_print.bin", ossl(b"", b"\x7e" * 8))
put("ossl_zero_suffix.bin", ossl(b"", bytes(8), b"\x80\x81\x82"))
put("ossl_15.bin", SALT + b"\xaa\xbb\xcc\xdd\xee\xff\x01")
put("ossl_badmagic.bin", SALT[:6] + b"\x00\x00" + bytes(8))


# ---------------------------------------------------------------- pem
def pem(name, begin, end, body_lines, prefix=b"", suffix=b"",
        nl=b"\n", trail=b"\n"):
    b = prefix
    b += b"-----BEGIN " + begin + b"-----" + nl
    for line in body_lines:
        b += line + nl
    b += b"-----END " + end + b"-----"
    b += trail
    b += suffix
    put(name, b)


CERT = b"CERTIFICATE"
PUB = b"PUBLIC KEY"
PUBS = [
    b"PUBLIC KEY",
    b"RSA PUBLIC KEY",
    b"DSA PUBLIC KEY",
    b"ECDSA PUBLIC KEY",
]
PRIVS = [
    b"PRIVATE KEY",
    b"EC PRIVATE KEY",
    b"RSA PRIVATE KEY",
    b"DSA PRIVATE KEY",
    b"OPENSSH PRIVATE KEY",
    b"ANY PRIVATE KEY",
    b"ENCRYPTED PRIVATE KEY",
    b"TSS2 PRIVATE KEY",
]

# Whole-file and embedded valid blocks (declined vs extracted).
pem("pem_cert_whole.pem", CERT, CERT, [b"aGVsbG8="])
pem("pem_cert_emb.pem", CERT, CERT, [b"aGVsbG8="],
    prefix=b"\x01\x02\x03", suffix=b"\xee")
pem("pem_pub_emb.pem", PUB, PUB, [b"AQID"], prefix=b"\x01\x02")
for i, name in enumerate(PUBS):
    # The extractor only knows END markers of the original key types.
    # PUBLIC KEY whole-file is pem_pub_whole.pem.
    pem(f"pem_pub{i}_emb.pem", name, PUB, [b"AQID"],
        prefix=bytes([0x10 + i, 0x30 + i]), suffix=b"\xfe")
for i, name in enumerate(PRIVS):
    end = name if name in (b"PRIVATE KEY", b"EC PRIVATE KEY",
                           b"RSA PRIVATE KEY", b"DSA PRIVATE KEY",
                           b"OPENSSH PRIVATE KEY") else b"PRIVATE KEY"
    pem(f"pem_priv{i}_emb.pem", name, end, [b"AQID"],
        prefix=bytes([0x20 + i, 0x40 + i]), suffix=b"\xff")
# New key types with their own END marker are not recognised by the extractor.
pem("pem_priv_enc_ownend.pem", b"ENCRYPTED PRIVATE KEY",
    b"ENCRYPTED PRIVATE KEY", [b"AQID"])
pem("pem_cert_crlf.pem", CERT, CERT, [b"aGVsbG8="], nl=b"\r\n", trail=b"\r\n")
pem("pem_cert_blank.pem", CERT, CERT, [b"aGVs", b"", b"bG8="])
pem("pem_cert_comment.pem", CERT, CERT, [b"AQID", b"-- comment"])
put("pem_cert_noend.pem",
    b"-----BEGIN CERTIFICATE-----\naGVsbG8=\n")

# Size/marker edge cases.
put("pem_cert_end_cr_eof.pem",
    b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\r")
put("pem_cert_unicode_ws_trail.pem",
    b"-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n\xc2\xa0")

# Base64 acceptance/rejection edge cases.
b64_cases = [
    ("pem_b64_mod1.pem", b"A"),
    ("pem_b64_mod3.pem", b"ABC"),
    ("pem_b64_mod4.pem", b"AQID"),
    ("pem_b64_pad1_ok.pem", b"AAE="),
    ("pem_b64_pad1_bad.pem", b"AAB="),
    ("pem_b64_pad2_ok.pem", b"AQ=="),
    ("pem_b64_pad2_bad.pem", b"AB=="),
    ("pem_b64_pad3.pem", b"A==="),
    ("pem_b64_padmid.pem", b"AA=A"),
    ("pem_b64_bang.pem", b"!!!!"),
    ("pem_b64_empty.pem", b""),
    ("pem_b64_every_digit.pem", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
]
for name, body in b64_cases:
    pem(name, CERT, CERT, [body])



# ---------------------------------------------------------------- rsa
RSA_DEFS = [
    (b"\x84\x8c\x03", 1024, 3, 142, 11, 12, 0x04),
    (b"\x85\x01\x0c\x03", 2048, 4, 271, 12, 13, 0x08),
    (b"\x85\x01\x8c\x03", 3072, 4, 399, 12, 13, 0x0c),
    (b"\x85\x02\x0c\x03", 4096, 4, 527, 12, 13, 0x10),
    (b"\x85\x04\x0c\x03", 8192, 4, 1039, 12, 13, 0x20),
]


def rsa_build(d, prefix=b"", suffix=b"", keyid=0x0102030405060708,
              usage=1, b0=None, b1=0x00, term=0xd2, length=None):
    magic, bits, kid_off, term_off, usage_off, valid_off, first = d
    total = term_off + 1 if length is None else length
    if b0 is None:
        b0 = first
    body = bytearray(total)
    body[:len(magic)] = magic
    struct.pack_into(">Q", body, kid_off, keyid)
    if usage_off < total:
        body[usage_off] = usage
    if valid_off + 1 < total:
        body[valid_off] = b0
        body[valid_off + 1] = b1
    if term_off < total:
        body[term_off] = term
    return prefix + bytes(body) + suffix


for i, d in enumerate(RSA_DEFS):
    put(f"rsa_{d[1]}_zero.bin", rsa_build(d))
for d in RSA_DEFS[:2]:
    put(f"rsa_{d[1]}_emb.bin", rsa_build(d, prefix=b"\x11\x22\x33", suffix=b"\x77"))
put("rsa_1024_maxid.bin", rsa_build(RSA_DEFS[0], keyid=0xffffffffffffffff, usage=2))
put("rsa_2048_alt_f9.bin",
    rsa_build(RSA_DEFS[1], usage=2, b0=0x07, b1=0xf9))
put("rsa_1024_badterm.bin", rsa_build(RSA_DEFS[0], term=0xd1))
put("rsa_2048_usage0.bin", rsa_build(RSA_DEFS[1], usage=0))
put("rsa_2048_usage3.bin", rsa_build(RSA_DEFS[1], usage=3))
put("rsa_2048_b0first_b1ff.bin",
    rsa_build(RSA_DEFS[1], usage=1, b0=0x08, b1=0xff))
put("rsa_2048_alt_f8.bin",
    rsa_build(RSA_DEFS[1], usage=1, b0=0x07, b1=0xf8))
put("rsa_1024_trunc1.bin",
    rsa_build(RSA_DEFS[0], length=142, prefix=b"\x01\x02"))
put("rsa_1024_magic_only.bin", RSA_DEFS[0][0])


# ---------------------------------------------------------------- luks
LUKS_MAGIC = b"LUKS\xba\xbe"


def luks(version, header_size, alg=b"aes", mode=b"xts-plain64",
         hashfn=b"sha256", extra=0, prefix=b"", suffix=b""):
    total = len(prefix) + 104 + extra
    b = bytearray(total)
    off = len(prefix)
    b[:off] = prefix
    b[off:off + 6] = LUKS_MAGIC
    struct.pack_into(">H", b, off + 6, version)
    struct.pack_into(">Q", b, off + 8, header_size)
    if version == 1:
        b[off + 8:off + 8 + len(alg)] = alg
        b[off + 40:off + 40 + len(mode)] = mode
    b[off + 72:off + 72 + len(hashfn)] = hashfn
    return bytes(b) + suffix


put("luks_v1_zero.bin", luks(1, 0))
put("luks_v1_32fields.bin",
    luks(1, 0, alg=b"A" * 32, mode=b"B" * 32, hashfn=b"C" * 32))
put("luks_v1_utf8.bin",
    luks(1, 0, alg=b"aes\xc3\xa9", mode=b"xts-\xf0\x9f\x94\x92",
         hashfn=b"sha\xc2\xb2"))
put("luks_v1_hash32_extra.bin",
    luks(1, 0, hashfn=b"h" * 32, extra=16))
put("luks_v1_no_alg.bin", luks(1, 0, alg=b"\x00garbage"))
put("luks_v1_no_mode.bin", luks(1, 0, mode=b"\x00garbage"))
put("luks_v1_no_hash.bin", luks(1, 0, hashfn=b"\x00garbage"))
put("luks_v1_bad_utf8_hash.bin", luks(1, 0, hashfn=b"sha\xff"))
put("luks_v1_short103.bin", luks(1, 0)[:103])
put("luks_v0.bin", luks(0, 0))
put("luks_v3.bin", luks(3, 4096, extra=4096))
put("luks_v2_ok.bin", luks(2, 4033, extra=3930))
put("luks_v2_emb.bin", luks(2, 4100, extra=4000, prefix=b"\x33" * 13))
put("luks_v2_4032.bin", luks(2, 4032, extra=4096))
put("luks_v2_eq_len.bin", luks(2, 4200, extra=4096))


# ---------------------------------------------------------------- crc32 / sha256
CRC_BIG = bytes.fromhex("0000000077073096EE0E612C990951BA")
CRC_LITTLE = bytes.fromhex("00000000963007772C610EEEBA510999")
SHA_BIG = bytes.fromhex("428a2f9871374491b5c0fbcfe9b5dba5")
SHA_LITTLE = bytes.fromhex("982f8a4291443771cffbc0b5a5dbb5e9")

put("crc32_big_zero.bin", CRC_BIG)
put("crc32_little_zero.bin", CRC_LITTLE)
put("crc32_little_emb.bin", b"\x77" * 5 + CRC_LITTLE + b"\xaa")
put("crc32_short15.bin", CRC_BIG[:15])
bad_crc = bytearray(CRC_BIG)
bad_crc[15] ^= 1

put("sha256_big_zero.bin", SHA_BIG)
put("sha256_little_zero.bin", SHA_LITTLE)
put("sha256_little_emb.bin", b"\x55" * 4 + SHA_LITTLE + b"\xbb")
put("sha256_short15.bin", SHA_BIG[:15])
bad_sha = bytearray(SHA_BIG)
bad_sha[0] ^= 0x80


# ---------------------------------------------------------------- aes_sbox
AES_FWD = bytes.fromhex("637c777bf26b6fc5")
AES_REV = bytes.fromhex("52096ad53036a538")
put("aes_fwd_zero.bin", AES_FWD)
put("aes_fwd_emb.bin", b"\x12" * 5 + AES_FWD + b"tail")
put("aes_rev_zero.bin", AES_REV)
put("aes_short7.bin", AES_FWD[:7])
bad_aes = bytearray(AES_FWD)
bad_aes[7] ^= 1


# ---------------------------------------------------------------- copyright
put("copy_zero.bin", b"Copyright (C) 2024 ACME Corp.\x00")
put("copy_emb.bin", b"\xaa" * 5 + b"Copyright (C) 2024 ACME Corp.\x00" + b"tail")
put("copy_lower.bin", b"copyright 2024 ACME\x00")
put("copy_upper.bin", b"COPYRIGHT ACME\x00")
put("copy_len10.bin", b"CopyrightX\x00")
put("copy_len9_lower.bin", b"copyright\x00")
put("copy_bad_before_nul.bin", b"Copyright a\xff\x00")
put("copy_utf8.bin",
    b"Copyright \xc3\xa9\xe2\x82\xac\xf0\x9f\x94\x92\x00")
put("copy_trunc_utf8.bin",
    b"copyright " + ("\u00e9" * 100).encode("utf-8") + b"\x00")
put("copy_eof.bin", b"copyright: no nul to eof")
put("copy_long_eof.bin", b"Copyright " + b"z" * 300)
put("copy_truncmb.bin", b"Copyright \xf0\x9f\x94\x00")
_copy_long = b"Copyright " + (
    "\u20ac" * ((4 * 1024 * 1024) // 3 + 4)).encode()
with open(os.path.join(OUT, "copy_long_pages.bin"), "wb") as f:
    f.write(_copy_long)


# ---------------------------------------------------------------- pjl
PJL_MAGIC = b"\x1b%-12345X@PJL"


def pjl(payload, prefix=b"", suffix=b""):
    return prefix + PJL_MAGIC + payload + suffix


put("pjl_emb.bin", pjl(b" USTATUS\r\n\x00", prefix=b"\xc3" * 8))
put("pjl_bare.bin", PJL_MAGIC)
put("pjl_nul.bin", pjl(b"\x00"))
put("pjl_bad_utf8.bin", pjl(b" INFO \xff\x00"))
put("pjl_utf8.bin", pjl(b" INFO \xc3\xa9\xf0\x9f\x94\x92\x00"))
put("pjl_bad_after_nul.bin", pjl(b" OK\x00\xff"))
put("pjl_lines.bin", pjl(b" A\rB\nC\r\nD\n\rE\r\r\n\x00"))
put("pjl_long.bin", pjl(b" " + b"X" * 300 + b"\x00"))
put("pjl_short_magic.bin", b"\x00\x00" + PJL_MAGIC[:12])

print("wrote", len(os.listdir(OUT)), "files to", OUT)
