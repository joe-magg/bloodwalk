#!/usr/bin/env python3
"""Samples for the encrypted firmware group: mh01, dlink_tlv, dlke, shrs,
encrpted_img, dkbs, encfw, dms and openssl. Stdlib only and deterministic.
Encryption is done with a small AES implementation so every file really
decrypts under Binwalk's delink library."""
import hashlib
import hmac
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def put(name, data):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


def pad(data, block=16):
    n = block - (len(data) % block)
    return data + bytes([n]) * n


# ------------------------------------------------------------------ AES
def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _ginv(x):
    if x == 0:
        return 0
    r, b, e = 1, x, 254
    while e:
        if e & 1:
            r = _gmul(r, b)
        b = _gmul(b, b)
        e >>= 1
    return r


def _rot8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


SBOX = []
for _x in range(256):
    _i = _ginv(_x)
    SBOX.append(_i ^ _rot8(_i, 1) ^ _rot8(_i, 2) ^ _rot8(_i, 3) ^ _rot8(_i, 4) ^ 0x63)


def _sub_word(w):
    return (SBOX[(w >> 24) & 0xFF] << 24) | (SBOX[(w >> 16) & 0xFF] << 16) | (
        SBOX[(w >> 8) & 0xFF] << 8) | SBOX[w & 0xFF]


def _expand(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = w[i - 1]
        if i % nk == 0:
            t = ((t << 8) & 0xFFFFFFFF) | (t >> 24)
            t = _sub_word(t) ^ (rcon << 24)
            rcon = _gmul(rcon, 2)
        elif nk > 6 and i % nk == 4:
            t = _sub_word(t)
        w.append(w[i - nk] ^ t)
    return b"".join(x.to_bytes(4, "big") for x in w), nr


def _enc_block(rk, nr, block):
    s = list(block)

    def add(r):
        for i in range(16):
            s[i] ^= rk[16 * r + i]

    add(0)
    for rnd in range(1, nr + 1):
        for i in range(16):
            s[i] = SBOX[s[i]]
        ns = [0] * 16
        for r in range(4):
            for c in range(4):
                ns[4 * c + r] = s[4 * ((c + r) % 4) + r]
        s[:] = ns
        if rnd != nr:
            for c in range(4):
                a = [s[4 * c + r] for r in range(4)]
                s[4 * c] = _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3]
                s[4 * c + 1] = a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3]
                s[4 * c + 2] = a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3)
                s[4 * c + 3] = _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)
        add(rnd)
    return bytes(s)


def cbc_encrypt(key, iv, data, padded=True):
    if padded:
        data = pad(data)
    else:
        assert len(data) % 16 == 0
    rk, nr = _expand(key)
    prev = iv
    out = bytearray()
    for off in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[off:off + 16], prev))
        c = _enc_block(rk, nr, blk)
        out += c
        prev = c
    return bytes(out)


assert _expand(bytes(range(16)))[0]
assert _enc_block(*_expand(bytes(range(16))), bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
assert _enc_block(*_expand(bytes(range(32))), bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "8ea2b7ca516745bfeafc49904b496089"


def evp(password, salt, digest):
    h = hashlib.new(digest, password + salt).digest()
    km = h
    while len(km) < 48:
        h = hashlib.new(digest, h + password + salt).digest()
        km += h
    return km


def openssl_encrypt(password, data, salt, digest="sha256", iv=None, aes128=False):
    km = evp(password, salt, digest)
    key = km[:16] if aes128 else km[:32]
    use_iv = iv if iv is not None else km[32:48]
    return b"Salted__" + salt + cbc_encrypt(key, use_iv, data, True)


def salt(n):
    return bytes(((0x91 + (n * 37 + i * 11) % 0x60) & 0xFF) for i in range(8))


# Key material from delink
MH01_KEYS = [
    ("044b4e59846ecee953662ff2238fcc23", "E15 v1.00 - v1.20"),
    ("927fc5786df1a9557524a0289e1e3f3b", "E15 > v1.20"),
    ("4d5ee2c8b5d0fdd9a9a2d351ba897752", "E30 v1.00 - v1.10"),
    ("238a29b9432f688e30b701548c753146", "E30 > v1.10"),
    ("a4f7c17c3e0aa4532c2024ce6ac5f17c", "R12 v1.00 - v1.10"),
    ("6b5a65dbc1ebc492ac6d8efbbb59ae09", "R12 > v1.10"),
    ("70070e579f97548a96a7794d4d779376", "R15 v1.00 - v1.20"),
    ("7b4df82f7f042b9d0b40971be0ff53c4", "R15 > v1.20"),
    ("6276ccf4c1d8d6f54b481095e78ff97f", "R18"),
    ("1ae6c79be7d069ca74df7670bdfc4952", "M18"),
    ("b4517d9b98e04d9f075f5e78c743e097", "M30 v1.02 - v1.10"),
    ("05c79b73cf88619d7b9725505cfd718f", "M30 > v1.10"),
    ("6b29f1d663a21b35fb45b69a42649f5e", "M32 v1.00 - 1.10"),
    ("1bfb1004e29f9eb76dbe26eb0dd87cd1", "M32 > v1.10"),
    ("c5f8a1e22f808abc84f2e4a6fa5f10bb", "M60 v1.10"),
    ("6420da70a975455e4ddd6b8fa5b652e7", "M60 > v1.10"),
]
R95_PASSWORDS = [
    "CAD1C42B11F1982FFA94B6A24C260A43",
    "A11E331C15CE73ABA8E06171A11D2FB6",
    "BE81AE1B6F523AC7164C4FD67B6BD8FD",
    "91A9A3AF2218F4EA60AC37D5835EB318",
]
DAP1610_PASSWORD = "2c3b6fa78bd60b41bb0796fef4b058b0"
SHRS_KEY = bytes.fromhex("c05fbf1936c99429ce2a0781f08d6ad8")
ENCRPTED_IV = bytes.fromhex("4a253169516c38243d6c6d2d3b384145")
ENCRPTED_KEY = bytes.fromhex("6865392d342b4d212964363d6d7e7765312c7132613364316e26322a5a5e2538")
ENCIMG_SIGNS = [
    "wapac25_dlink.2015_dap1665",
    "wrgac43s_dlink.2015_dir822c1",
    "wrgac65_dlink.2015_dir842",
    "wrgac05_dlob.hans_dir850l",
    "wrgac25_dlink.2013gui_dir850l",
]
ENCIMG_PBF = [
    b"5gHW13MScSB4Xqqr8Mg8xl0zlQXCfykXEfCHXytwsC6F0zsedwZc+9vDbCjE3ge4Ts0682B35XQG\nP2tuxxuLMlvCJ266ZlnggPy917jwESpnfXmMiZRNcSviifjxTlg",
    b"vzoLuJSCIFc3UwLZ6Is4Tyu95dFg9MssBIuS1CVMEQG+0pUeE99jnR+vLlLd9unrlvhwEvRdn99R\nEYmbe6y0HeABq/NtIXwf3+odwHhmJL1ceW16UsU3xgR7QH0CO9c",
    b"k5NI1+bvWEfZ6ohtpUOwynOdUcivqwEZqQehHMEmEPQ5izL+cabn8bNHZXHjkp6WCl9yn9CIkiI1\nmTFu21TEEPo66JBFv9BMmb+IKQgnO8OuF4bz4frGPdN67gYLuOs",
    b"db6zOuf7GJWGI64bm0DXpZ1rn4hFmPTxoVhq0hvXHdfaGFLdubM4/QvuVHdKee7vh6tC/sBL2t8h\n9GtlNghPDnf9wPrYOLk0BO5nlYankuVBe4sWaltHEHh7NToCSdq",
    b"2q02Oz+DDDKjLmMENiZN+3M8VucG4rYfKNpsEntCcsep1jdFIs3wnXySKRGNCGmfzYHzJEPD3GbX\ne/AF4zbvpjuPlmq58fHuph587JdKHrtAUlrli4/FkiKXBfDFbn2",
    b"XYWFilP+ZyydvsXAJSgKeF/p15q05g68xQYoRZeD726UAbRb846kO7TeNw8eZa6ucKxYrhxNbzjP\nbpgFJ7Yxa6sBeujdJ7fzufEbNF3kUafxFiESBRQI6qQbszYOvJI",
]
ENCIMG_MAGICS = [b"\x5e\xa3\xa4\x17", b"\xd0\x0d\xfe\xed", b"\x5d\x00\x00\x80"]


def _material_hash():
    h = hashlib.sha256()
    for k, n in MH01_KEYS:
        h.update(k.encode() + b"\x00" + n.encode() + b"\x00")
    for p in R95_PASSWORDS:
        h.update(p.encode() + b"\x00")
    h.update(DAP1610_PASSWORD.encode() + b"\x00")
    h.update(ENCRPTED_IV + ENCRPTED_KEY + SHRS_KEY + b"".join(ENCIMG_PBF))
    return h.hexdigest()


assert _material_hash() == "64d0f311562320280f769594efc5971061c6ecbce54e0e99bbc0ed9687b1413c"


def encimg_xor(image_sign, seed):
    out = bytearray()
    x, si = 1, 0
    for b in seed:
        out.append(b ^ x ^ image_sign[si])
        x += 1
        si += 1
        if x > 0xFB:
            x = 0
        if si >= len(image_sign):
            si = 0
    return bytes(out)


# ------------------------------------------------------------------ mh01
def mh01_make(password, seed, iv=None, iv_extra=b"0", signature=b"SIGNATURE-DATA",
              plaintext=None, bad_padding=False, unknown_key=False):
    if iv is None:
        iv = bytes(((seed + i * 13) & 0xFF) for i in range(16))
    if plaintext is None:
        plaintext = b"MH01" + b"decrypted firmware payload " + str(seed).encode() * 3
    pw = b"unknown-key-0000000000000000000000" if unknown_key else password.encode()
    s = salt(seed)
    if bad_padding:
        # Valid Salted__ header and block length, but the last byte cannot be valid padding.
        cipher = b"Salted__" + s + bytes([(seed + i) & 0xFF for i in range(32)])
    else:
        cipher = openssl_encrypt(pw, plaintext, s, "sha256", iv=iv, aes128=True)
    iv_hex = iv.hex().encode()
    iv_bytes = iv_hex + iv_extra
    iv_size = len(iv_bytes)
    sig_offset_field = 32 + iv_size + len(cipher) - 16
    header = (b"MH01" + struct.pack("<III", sig_offset_field, len(signature), 0x11223344)
              + b"MH01" + struct.pack("<III", iv_size, len(cipher), 0x55667788))
    return header + iv_bytes + cipher + signature


for i, (key, name) in enumerate(MH01_KEYS):
    put(f"mh01_key_{i:02d}.bin", mh01_make(key, i + 1))
put("mh01_embedded.bin", b"\xaa" * 13 + mh01_make(MH01_KEYS[0][0], 20))
put("mh01_iv_trim.bin", mh01_make(MH01_KEYS[1][0], 21, iv_extra=b"\n"))
put("mh01_iv32_carve.bin", mh01_make(MH01_KEYS[0][0], 22, iv_extra=b""))

# Damaged MH01: bad second magic, invalid IV hex, invalid padding, wrong key, truncated.
_bad = bytearray(mh01_make(MH01_KEYS[0][0], 30))
_bad[16:20] = b"XH01"
_bad[65:73] = b"NOSALTED"
put("mh01_bad_magic2.bin", bytes(_bad))
_bad = bytearray(mh01_make(MH01_KEYS[0][0], 31))
_bad[32] = ord("z")
put("mh01_bad_ivhex.bin", bytes(_bad))
put("mh01_bad_padding.bin", mh01_make(MH01_KEYS[0][0], 32, bad_padding=True))
put("mh01_wrong_key.bin", mh01_make(MH01_KEYS[0][0], 33, unknown_key=True))
put("mh01_truncated.bin", mh01_make(MH01_KEYS[0][0], 34)[:50])
put("mh01_short.bin", b"MH01" + bytes(20))
_bad = bytearray(mh01_make(MH01_KEYS[0][0], 35))
_bad[32] = 0xFF
put("mh01_bad_iv_utf8.bin", bytes(_bad))
_bad = bytearray(mh01_make(MH01_KEYS[0][0], 36))
struct.pack_into("<I", _bad, 20, 0xFFFFFFFF)
put("mh01_huge_iv.bin", bytes(_bad))
_bad = bytearray(mh01_make(MH01_KEYS[0][0], 37))
struct.pack_into("<II", _bad, 4, 0xFFFFFFFF, 0xFFFFFFFF)
put("mh01_max_fields.bin", bytes(_bad))


# ------------------------------------------------------------------ dlink_tlv
def dlink_tlv_make(model, board, seed, with_checksum=True, bad_checksum=False,
                   bad_type=False, plaintext=b"TLV firmware payload", bad_padding=False,
                   wrong_key=False, truncate=0, nul=True):
    model_b = model + (b"\x00" if nul else b"")
    board_b = board + (b"\x00" if nul else b"")
    s = salt(seed)
    pw = hmac.new(board, model, hashlib.sha1).hexdigest().encode()
    if wrong_key:
        pw = b"not-the-derived-password"
    if bad_padding:
        blob = b"Salted__" + s + bytes([(seed + i * 3) & 0xFF for i in range(48)])
    else:
        blob = openssl_encrypt(pw, plaintext, s, "md5")
    data_size = len(blob)
    tlv = struct.pack("<II", 2 if bad_type else 1, data_size)
    header = bytearray(0x74)
    header[0:4] = b"\x64\x80\x19\x40"
    header[4:4 + len(model_b)] = model_b
    header[0x24:0x24 + len(board_b)] = board_b
    header[0x6c:0x74] = tlv
    if with_checksum:
        digest = hashlib.md5(bytes(header[0x6c:0x74]) + blob).hexdigest().encode()
        if bad_checksum:
            digest = b"0" * 32
        header[0x4c:0x6c] = digest
    out = bytes(header) + blob
    if truncate:
        out = out[:-truncate]
    return out


put("dlink_tlv_valid.bin", dlink_tlv_make(b"DIR-822", b"DIR822B1", 40))
put("dlink_tlv_nochecksum.bin", dlink_tlv_make(b"DIR-842", b"DIR842C1", 41, with_checksum=False))
put("dlink_tlv_embedded.bin", b"\x5a" * 17 + dlink_tlv_make(b"DIR-878", b"DIR878A1", 42))
_fullnames = dlink_tlv_make(b"M" * 32, b"B" * 32, 51, nul=False)
put("dlink_tlv_fullnames.bin", _fullnames + bytes(65537 - len(_fullnames)))
def drop_salted(data):
    i = data.find(b"Salted__")
    if i >= 0:
        return data[:i] + b"NOSALTED" + data[i + 8:]
    return data


put("dlink_tlv_bad_checksum.bin", drop_salted(dlink_tlv_make(b"DIR-822", b"DIR822B1", 43, bad_checksum=True)))
put("dlink_tlv_bad_utf8_model.bin",
    drop_salted(dlink_tlv_make(b"\xff\xfe", b"DIR822B1", 55)))
put("dlink_tlv_bad_utf8_board.bin",
    drop_salted(dlink_tlv_make(b"DIR-822", b"\x80", 56)))
put("dlink_tlv_bad_type.bin", drop_salted(dlink_tlv_make(b"DIR-822", b"DIR822B1", 44, bad_type=True)))
put("dlink_tlv_empty_model.bin", drop_salted(dlink_tlv_make(b"", b"DIR822B1", 45)))
put("dlink_tlv_empty_board.bin", drop_salted(dlink_tlv_make(b"DIR-822", b"", 46)))
put("dlink_tlv_bad_padding.bin", dlink_tlv_make(b"DIR-822", b"DIR822B1", 47, bad_padding=True))
put("dlink_tlv_wrong_key.bin", dlink_tlv_make(b"DIR-822", b"DIR822B1", 48, wrong_key=True))
put("dlink_tlv_truncated.bin", drop_salted(dlink_tlv_make(b"DIR-822", b"DIR822B1", 49, truncate=1)))
put("dlink_tlv_short_hdr.bin", b"\x64\x80\x19\x40" + bytes(60))
_h = bytearray(0x74)
_h[0:4] = b"\x64\x80\x19\x40"
_h[4] = 0x4D
_h[0x24] = 0x42
struct.pack_into("<II", _h, 0x6C, 1, 0)
put("dlink_tlv_zero_data.bin", bytes(_h))
struct.pack_into("<II", _h, 0x6C, 1, 0xFFFFFFFF)
put("dlink_tlv_data_size_max.bin", bytes(_h))


# ------------------------------------------------------------------ dlke
def jboot_arm(rom_id, data_size, block_size=0, version=2, header_id=0x4842,
              lpvs=1, mbz=0, reserved2=0, reserved8=0):
    h = bytearray(80)
    h[0:12] = rom_id
    struct.pack_into("<HH", h, 12, 0x1234, 0x5678)          # drange, image_checksum
    struct.pack_into("<I", h, 16, block_size)               # block_size (0x10)
    struct.pack_into("<I", h, 20, reserved2)                # reserved2
    struct.pack_into("<H", h, 24, 0)                        # reserved3
    h[26] = lpvs
    h[27] = mbz
    struct.pack_into("<IIII", h, 28, 0x01020304, 0x11111111, 0x22222222, 0x33333333)
    struct.pack_into("<I", h, 44, data_size)                # data_size (0x2c)
    struct.pack_into("<HH", h, 64, header_id, version)
    struct.pack_into("<H", h, 68, reserved8)
    return bytes(h)


def dlke_make(key_str, magic, seed, version=2, header2_rom=b"DLKPAYLOAD01",
              bad_padding=False, wrong_key=False, second_magic=True,
              truncated=0, bad_second_magic=False):
    block_size = 80
    chunks = bytearray()
    for ci in range(2):
        iv = bytes(((seed * 7 + ci * 19 + i * 3) & 0xFF) for i in range(16))
        if bad_padding:
            ct = bytes([(seed + ci + i) & 0xFF for i in range(64)])
        else:
            pt = (f"DLKE chunk {ci} seed {seed} " .encode() * 3)[:48]
            concat = b"\x00" * (48 - len(pt))
            pt = pt + concat
            key_s = "unknown-key-0000000000000000000000" if wrong_key else key_str
            ct = cbc_encrypt(key_s.encode(), iv, pt, padded=True)
            assert len(ct) == 64
        chunks += iv + ct
    sig = b"SIGNATURE" + bytes([seed & 0xFF]) * 6
    h1 = jboot_arm(magic, len(sig), block_size=0, version=version)
    h2 = jboot_arm(header2_rom if second_magic else b"NOTDLK000000", len(chunks),
                   block_size=block_size - 0x20, version=version)
    if bad_second_magic:
        h2 = bytearray(h2)
        h2[0:3] = b"XXX"
        h2 = bytes(h2)
    out = h1 + sig + h2 + bytes(chunks)
    if truncated:
        out = out[:-truncated]
    return out


for i, (key, name) in enumerate(MH01_KEYS):
    magic = b"DLK6E8202001" if i % 2 == 0 else b"DLK6E6110002"
    put(f"dlke_key_{i:02d}.bin", dlke_make(key, magic, 60 + i, version=i % 5))
put("dlke_embedded.bin", b"\x77" * 11 + dlke_make(MH01_KEYS[2][0], b"DLK6E8202001", 90))
put("dlke_bad_version.bin", dlke_make(MH01_KEYS[0][0], b"DLK6E8202001", 91, version=5))
put("dlke_bad_reserved.bin", jboot_arm(b"DLK6E8202001", 0, reserved2=1) + bytes(20))
put("dlke_bad_header_id.bin", jboot_arm(b"DLK6E8202001", 0, header_id=0x1234) + bytes(20))
put("dlke_bad_second_magic.bin", dlke_make(MH01_KEYS[0][0], b"DLK6E8202001", 93, bad_second_magic=True))
put("dlke_bad_padding.bin", dlke_make(MH01_KEYS[0][0], b"DLK6E8202001", 94, bad_padding=True))
put("dlke_wrong_key.bin", dlke_make(MH01_KEYS[0][0], b"DLK6E8202001", 95, wrong_key=True))
put("dlke_truncated.bin", dlke_make(MH01_KEYS[0][0], b"DLK6E8202001", 96)[:40])
put("dlke_short.bin", b"DLK6E8202001" + bytes(40))
_sig = b"SIGNATURE"
_h1 = jboot_arm(b"DLK6E8202001", len(_sig))
_h2 = jboot_arm(b"DLKPAYLOAD01", 0)
put("dlke_zero_data.bin", _h1 + _sig + _h2)
put("dlke_both_zero.bin",
    jboot_arm(b"DLK6E8202001", 0) + jboot_arm(b"DLKPAYLOAD01", 0))
put("dlke_size_max.bin",
    jboot_arm(b"DLK6E8202001", 0xFFFFFFFF) + bytes(80))
_key = MH01_KEYS[0][0].encode()
_chunks = b""
for _ci, _pt in enumerate((b"ABC", b"")):
    _iv = bytes(((_ci * 17 + j * 3) & 0xFF) for j in range(16))
    _chunks += _iv + cbc_encrypt(_key, _iv, _pt, padded=True)
put("dlke_empty_chunk.bin",
    jboot_arm(b"DLK6E8202001", len(_sig)) + _sig
    + jboot_arm(b"DLKPAYLOAD01", len(_chunks), block_size=0)
    + _chunks)


# ------------------------------------------------------------------ shrs
def shrs_make(plaintext, seed, key=SHRS_KEY, data_size=None, truncate=0):
    iv = bytes(((seed + i * 5) & 0xFF) for i in range(16))
    pt = plaintext
    if len(pt) % 16:
        pt = pt + bytes(16 - len(pt) % 16)
    ct = cbc_encrypt(key, iv, pt, padded=False)
    size = len(ct) if data_size is None else data_size
    header = bytearray(0x6DC)
    header[0:4] = b"SHRS"
    struct.pack_into(">II", header, 4, 0x11223344, size)
    header[12:28] = iv
    out = bytes(header) + ct
    if truncate:
        out = out[:-truncate]
    return out


put("shrs_valid.bin", shrs_make(b"\x27\x05\x19\x56" + b"shrs firmware payload", 100))
put("shrs_min.bin", shrs_make(b"\x27\x05\x19\x56" + b"\x01" * 12, 101))
put("shrs_embedded.bin", b"\x33" * 19 + shrs_make(b"\x27\x05\x19\x56" + b"embedded image", 102))
put("shrs_bad_magic_plain.bin", shrs_make(b"NOTMAGIC" + b"bad plaintext", 103))
put("shrs_wrong_key.bin", shrs_make(b"\x27\x05\x19\x56" + b"wrong key data", 104, key=bytes([0x11]) * 16))
put("shrs_bad_len.bin", shrs_make(b"\x27\x05\x19\x56" + b"odd length", 105, data_size=31))
put("shrs_zero_size.bin", shrs_make(b"\x27\x05\x19\x56" + b"zero size", 106, data_size=0))
put("shrs_truncated.bin", shrs_make(b"\x27\x05\x19\x56" + b"truncated payload", 107, truncate=5))
put("shrs_short.bin", b"SHRS" + bytes(20))
put("shrs_size_max.bin",
    shrs_make(b"\x27\x05\x19\x56" + b"size max", 108,
              data_size=0xFFFFFFFF))


# ------------------------------------------------------------------ encrpted_img
def encrpted_make(pt, seed, key=ENCRPTED_KEY, chunk=131072, truncate=0):
    ct = bytearray()
    for off in range(0, len(pt), chunk):
        part = pt[off:off + chunk]
        if len(part) % 16:
            part = part + bytes(16 - len(part) % 16)
        ct += cbc_encrypt(key, ENCRPTED_IV, part, padded=False)
    out = b"encrpted_img" + bytes([seed & 0xFF]) * 4 + bytes(ct)
    if truncate:
        out = out[:-truncate]
    return out


put("encrpted_img_valid.bin", encrpted_make(b"UBI" + b"single chunk", 110))
put("encrpted_img_min16.bin",
    encrpted_make(b"UBI" + b"0123456789abc", 116))
_big = bytearray()
for i in range(131072):
    _big.append((i * 37 + 11) & 0xFF)
_big[0:3] = b"UBI"
put("encrpted_img_twochunks.bin", encrpted_make(bytes(_big) + b"second chunk", 111))
put("encrpted_img_embedded.bin", b"\x44" * 7 + encrpted_make(b"UBI" + b"embedded", 112))
put("encrpted_img_bad_magic_plain.bin", encrpted_make(b"NOT" + b"bad magic", 113))
put("encrpted_img_wrong_key.bin", encrpted_make(b"UBI" + b"wrong key", 114, key=bytes([0x22]) * 32))
put("encrpted_img_truncated.bin", encrpted_make(b"UBI" + b"truncated", 115, truncate=5))
put("encrpted_img_short.bin", b"encrpted_img" + bytes(3))
put("encrpted_img_empty_ct.bin", b"encrpted_img" + bytes(4))


# ------------------------------------------------------------------ dkbs
def dkbs_make(seed, size_field, layout="big", board=b"BOARD", version=b"1.02",
              boot=b"spi", data_size=16, bad_utf8=False, header_len=0xA0):
    header = bytearray(0xA0)
    header[0:len(board)] = board
    header[7:12] = b"_dkbs_"
    header[0x28:0x28 + len(version)] = version
    if bad_utf8:
        header[0x28] = 0xFF
    header[0x70:0x70 + len(boot)] = boot
    if layout == "little":
        header[0x68:0x6c] = struct.pack("<I", size_field)
    else:
        header[0x68:0x6c] = struct.pack(">I", size_field)
    payload = bytes(((seed + i * 7) & 0xFF) for i in range(data_size))
    out = bytes(header[:header_len]) + payload
    return out


put("dkbs_big.bin", dkbs_make(120, 16, "big", data_size=16))
put("dkbs_little.bin", dkbs_make(121, 0x101, "little", data_size=0x101))
put("dkbs_embedded.bin", b"\x66" * 21 + dkbs_make(122, 8, "big", data_size=8))
put("dkbs_size_zero.bin", dkbs_make(123, 0, "big"))
put("dkbs_empty_board.bin", dkbs_make(124, 16, "big", board=b"\x00"))
put("dkbs_empty_version.bin", dkbs_make(125, 16, "big", version=b"\x00"))
put("dkbs_empty_boot.bin", dkbs_make(126, 16, "big", boot=b"\x00"))
put("dkbs_bad_utf8.bin", dkbs_make(127, 16, "big", bad_utf8=True))
put("dkbs_truncated_data.bin", dkbs_make(128, 32, "big", data_size=31))
put("dkbs_truncated_header.bin", dkbs_make(129, 16, "big", header_len=0x60))
put("dkbs_magic_at_zero.bin", b"_dkbs_" + bytes(200))
put("dkbs_magic_at_6.bin", b"\xAA" * 6 + b"_dkbs_" + bytes(200))
put("dkbs_size_max_little.bin",
    dkbs_make(131, 0xFFFFFFFF, "little", data_size=1))


# ------------------------------------------------------------------ encfw
ENCIMG_ENCFW_MAGICS = [
    (b"\xdf\x8c\x39\x0d", "dir822"),
    (b"\x35\x66\x6f\x68", "dap1665"),
    (b"\xf5\x2a\xa0\xb4", "dir842"),
    (b"\xe3\x13\x00\x5b", "dir850a"),
    (b"\x0a\x14\xe4\x24", "dir850b"),
]


def encfw_make(magic, pbf_index, seed, plaintext_magic=ENCIMG_MAGICS[0],
               bad_padding=False, truncate=0, no_cipher=False):
    assert len(magic) == 4
    head = bytearray(0xA0)
    head[0:4] = magic
    head[4] = 0
    sign = magic.split(b"\x00")[0]
    pbf = ENCIMG_PBF[pbf_index]
    key = encimg_xor(sign, pbf[0x20:0x40])
    iv = encimg_xor(sign, pbf[0x60:0x70])
    if no_cipher:
        ct = b""
    else:
        pt = plaintext_magic + bytes([(seed + i) & 0xFF for i in range(12)])
        if bad_padding:
            ct = bytes([(seed + i * 5) & 0xFF for i in range(32)])
        else:
            ct = cbc_encrypt(key, iv, pt, padded=False)
    out = bytes(head) + ct
    if truncate:
        out = out[:-truncate]
    return out


for i in range(6):
    magic, model = ENCIMG_ENCFW_MAGICS[i % 5]
    put(f"encfw_{model}_k{i}.bin", encfw_make(magic, i, 140 + i))
# Not a whole number of AES blocks, although the first one is right.
put("encfw_uneven.bin", encfw_make(ENCIMG_ENCFW_MAGICS[0][0], 0, 140) + bytes(1))


def encfw_sign_make(sign, pbf_index, seed):
    head = bytearray(0xA0)
    head[0:len(sign)] = sign
    if len(sign) < len(head):
        head[len(sign)] = 0
    pbf = ENCIMG_PBF[pbf_index]
    key = encimg_xor(sign, pbf[0x20:0x40])
    iv = encimg_xor(sign, pbf[0x60:0x70])
    pt = ENCIMG_MAGICS[0] + bytes((seed + i) & 0xFF for i in range(12))
    return bytes(head) + cbc_encrypt(key, iv, pt, padded=False)


_enfw_magic = ENCIMG_ENCFW_MAGICS[0][0]
put("encfw_sign20.bin",
    encfw_sign_make(_enfw_magic + b"abcdefghijklmnop", 1, 160))
put("encfw_sign40.bin",
    encfw_sign_make(_enfw_magic + bytes((0x41 + i) for i in range(36)),
                    2, 161))
put("encfw_embedded.bin", b"\x12" * 9 + encfw_make(ENCIMG_ENCFW_MAGICS[0][0], 0, 150))
put("encfw_wrong_key.bin", encfw_make(ENCIMG_ENCFW_MAGICS[1][0], 1, 151, bad_padding=True))
put("encfw_bad_magic.bin", encfw_make(ENCIMG_ENCFW_MAGICS[2][0], 2, 152,
                                      plaintext_magic=b"XXXX"))
put("encfw_truncated.bin", encfw_make(ENCIMG_ENCFW_MAGICS[3][0], 3, 153, truncate=5))
put("encfw_prefix_only.bin", encfw_make(ENCIMG_ENCFW_MAGICS[4][0], 4, 154, no_cipher=True))
put("encfw_short.bin", b"\xdf\x8c\x39")


# ------------------------------------------------------------------ dms
def dms_swap(data):
    out = bytearray()
    for off in range(0, len(data) - len(data) % 4, 4):
        out += data[off + 2:off + 4] + data[off:off + 2]
    return bytes(out)


def dms_make(payload, magic_p1=0x4D47, magic_p2=0x3C31303E, image_size=None):
    if image_size is None:
        image_size = 16 + len(payload)
    h = bytearray(16 + len(payload))
    struct.pack_into(">HHII", h, 0, 0, magic_p1, magic_p2, 0x11223344)
    struct.pack_into(">I", h, 12, image_size)
    h[16:] = payload
    return dms_swap(bytes(h))


put("dms_valid.bin", dms_make(bytes([i & 0xFF for i in range(0x100)])))
put("dms_min.bin", dms_make(bytes(0xF0)))
put("dms_trailing.bin", dms_make(bytes([0x5A] * 0xF0)) + b"\x01\x02\x03")
put("dms_embedded.bin", b"\x99" * 13 + dms_make(bytes(range(0xF0))))
_bad = bytearray(dms_make(bytes(0xF0)))
_bad[4:8] = b"1><1"
put("dms_bad_magic.bin", bytes(_bad))
put("dms_bad_p1.bin", dms_make(bytes(0xF0), magic_p1=0x4D46))
put("dms_size_max.bin", dms_make(bytes(0xF0), image_size=0xFFFFFFFF))
put("dms_short.bin", dms_make(bytes(0xF0))[:255])
put("dms_magic_only.bin", b"0><1")
put("dms_magic_at_3.bin", b"\xAA" * 3 + b"0><1" + bytes(252))


# ------------------------------------------------------------------ openssl
for i, pw in enumerate(R95_PASSWORDS):
    pt = b"\xd0\x0d\xfe\xed" + f"r95 password {i} firmware" .encode() * 2
    put(f"openssl_r95_k{i}.bin", openssl_encrypt(pw.encode(), pt, salt(160 + i), "sha256"))

_pt = b"\xd0\x0d\xfe\xed" + b"offset 512 image" * 3
put("openssl_r95_512.bin", bytes(512) + openssl_encrypt(R95_PASSWORDS[1].encode(), _pt, salt(170), "sha256"))
put("openssl_r95_min.bin",
    openssl_encrypt(R95_PASSWORDS[0].encode(), b"\xd0\x0d\xfe\xed", salt(173), "sha256"))

_dap = bytearray(b"DAP-1610 firmware image " * 12)
assert len(_dap) >= 0x106
_dap = bytearray(0x120)
_dap[0x101:0x106] = b"ustar"
put("openssl_dap1610.bin", openssl_encrypt(DAP1610_PASSWORD.encode(), bytes(_dap), salt(171), "sha256"))
_dap_min = bytearray(0x106)
_dap_min[0x101:0x106] = b"ustar"
put("openssl_dap1610_min.bin",
    openssl_encrypt(DAP1610_PASSWORD.encode(), bytes(_dap_min), salt(174), "sha256"))
put("openssl_bad_padding.bin", b"Salted__" + salt(172) + bytes(48))
put("openssl_short.bin", b"Salted__" + bytes(3))
