"""Streams at limits of the decoders that compressors do not reach by themselves.

Written symbol by symbol. Each is on one side of a check that nothing else tests: the
file names say which. Whether they are valid is for Binwalk to tell.
"""
import bz2, lzma, os, random, struct, sys, zlib


class Encoder:
    """An LZMA encoder for given symbols, with lc=3, lp=0, pb=2."""

    def __init__(self):
        self.probs, self.state, self.count, self.last = {}, 0, 0, 0
        self.restart()

    def restart(self):
        self.low, self.range, self.cache, self.pending, self.out = 0, 0xFFFFFFFF, 0, 1, bytearray()

    def shift(self):
        if self.low < 0xFF000000 or self.low > 0xFFFFFFFF:
            carry = self.low >> 32
            self.out += bytes([(self.cache + carry) & 255] + [(255 + carry) & 255] * (self.pending - 1))
            self.pending, self.cache = 0, self.low >> 24 & 255
        self.pending += 1
        self.low = (self.low & 0x00FFFFFF) << 8

    def normalize(self):
        while self.range < 1 << 24:
            self.range = self.range << 8 & 0xFFFFFFFF
            self.shift()

    def bit(self, key, bit):
        p = self.probs.get(key, 1024)
        bound = (self.range >> 11) * p
        if bit:
            self.low += bound
            self.range -= bound
            self.probs[key] = p - (p >> 5)
        else:
            self.range = bound
            self.probs[key] = p + ((2048 - p) >> 5)
        self.normalize()

    def tree(self, key, bits, value):
        node = 1
        for i in reversed(range(bits)):
            self.bit((key, node), value >> i & 1)
            node = node << 1 | value >> i & 1

    def low_first(self, key, bits, value):
        node = 1
        for i in range(bits):
            self.bit((key, node), value >> i & 1)
            node = node << 1 | value >> i & 1

    def literal(self, byte):
        """Only where the symbol before was one too."""
        assert self.state < 7
        self.bit(("match", self.state, self.count & 3), 0)
        self.tree(("literal", self.last >> 5), 8, byte)
        self.state = max(0, self.state - 3)
        self.count, self.last = self.count + 1, byte

    def short_repeat(self):
        for key, bit in ((("match", self.state, self.count & 3), 1), (("rep", self.state), 1), (("rep0", self.state), 0), (("long", self.state, self.count & 3), 0)):
            self.bit(key, bit)
        self.state = 9 if self.state < 7 else 11
        self.count += 1

    def match(self, distance, length):
        """`distance` is 1 for the last byte; 2**32 marks the end."""
        at = self.count & 3
        self.bit(("match", self.state, at), 1)
        self.bit(("rep", self.state), 0)
        n = length - 2
        self.bit("length", n >= 8)
        if n < 8:
            self.tree(("short", at), 3, n)
        else:
            self.bit("length 2", n >= 16)
            self.tree(("middle", at), 3, n - 8) if n < 16 else self.tree("long lengths", 8, n - 16)
        d = distance - 1
        slot = d if d < 4 else (d.bit_length() - 1) * 2 + (d >> d.bit_length() - 2 & 1)
        self.tree(("slot", min(n, 3)), 6, slot)
        if slot >= 4:
            footer = (slot >> 1) - 1
            rest = d - ((2 | slot & 1) << footer)
            if slot < 14:
                self.low_first(("special", slot), footer, rest)
            else:
                for i in reversed(range(4, footer)):
                    self.range >>= 1
                    if rest >> i & 1:
                        self.low += self.range
                    self.normalize()
                self.low_first("align", 4, rest & 15)
        self.state = 7 if self.state < 7 else 10
        self.count += length

    def finish(self):
        for _ in range(5):
            self.shift()
        return bytes(self.out)


def alone(size, encoder):
    return b"\x5d" + struct.pack("<IQ", 1 << 23, size) + encoder.finish()


def far_match(distance):
    """One literal, and then matches at `distance`, up to 300 bytes."""
    e = Encoder()
    e.literal(65)
    e.match(distance, 273)
    e.match(1, 26)
    return alone(300, e)


def smallest_chunk():
    """A second LZMA2 chunk of 5 compressed bytes, the least possible."""
    e = Encoder()
    text = b"abcdefgh"
    for b in text:
        e.literal(b)
    e.match(1, 2)
    first = e.finish()
    e.restart()
    e.short_repeat()
    second = e.finish()
    assert len(second) == 5
    raw = text + b"hhh"
    chunk = lambda control, n, coded, props=b"": bytes([control]) + struct.pack(">HH", n - 1, len(coded) - 1) + props + coded
    return xz(chunk(0xE0, 10, first, b"\x5d") + chunk(0x80, 1, second) + b"\0", text + b"hhh")


def xz(lzma2, plain):
    """An .xz file with one block, a dictionary of 1 MiB, and CRC-32."""
    with_crc = lambda b: b + struct.pack("<I", zlib.crc32(b))
    block = with_crc(b"\x02\x00\x21\x01\x10" + bytes(3)) + lzma2
    size = len(block) + 4
    block += bytes(-len(block) % 4) + struct.pack("<I", zlib.crc32(plain))
    assert size < 128 and len(plain) < 128
    index = b"\0\x01" + bytes([size, len(plain)])
    index = with_crc(index + bytes(-len(index) % 4))
    end = struct.pack("<I", len(index) // 4 - 1) + b"\0\x01"
    return b"\xfd7zXZ\0" + with_crc(b"\0\x01") + block + index + struct.pack("<I", zlib.crc32(end)) + end + b"YZ"


def filter_past_header():
    """The first block names a filter whose properties would reach beyond the header."""
    good = bytearray(lzma.compress(b"filter properties " * 40, check=lzma.CHECK_CRC32))
    size = (good[12] + 1) * 4
    head = bytearray(good[12:12 + size - 4])
    head[1:4] = b"\x01\x03\x64"  # two filters, the first of them Delta
    good[12:12 + size] = head + struct.pack("<I", zlib.crc32(head))
    return bytes(good)


def full_last_byte(extra):
    """Raw deflate whose last symbol ends with `extra` unused bits, at the end of the file."""
    bits = "110"  # last block, fixed codes
    for _ in range(20):
        bits += format(0x30 + 65, "08b")
    while (len(bits) + 7 + extra) % 8:
        bits += format(0x190 + 200 - 144, "09b")
    bits += "0" * 7
    bits += "0" * extra
    return bytes(int(bits[i:i + 8][::-1], 2) for i in range(0, len(bits), 8))


def selector_too_large():
    """The first selector of a bzip2 block is as large as the number of tables. A decoder that
    does not mind would take it for the first table, which is the right one here."""
    for seed in range(100):
        data = bz2.compress(random.Random(seed).randbytes(40))
        bits = "".join(format(b, "08b") for b in data)
        at = 32 + 48 + 32 + 1 + 24
        at += 16 + 16 * bits[at:at + 16].count("1")
        tables = int(bits[at:at + 3], 2)
        at += 18
        if bits[at] == "0":
            break
    bits = bits[:at] + "1" * tables + bits[at:]
    return bytes(int(bits[i:i + 8].ljust(8, "0"), 2) for i in range(0, len(bits), 8))


def call_at_end():
    """The last five bytes are a call that the x86 filter changed."""
    raw = random.Random(9).randbytes(500) + b"\xe8\x10\x00\x00\x00"
    return lzma.compress(raw, check=lzma.CHECK_CRC32, filters=[{"id": lzma.FILTER_X86}, {"id": lzma.FILTER_LZMA2, "preset": 6}])


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    nothing = Encoder()
    nothing.match(1 << 32, 2)
    for name, data in {
        "lzma_match_at_start.lzma": far_match(1), "lzma_match_before_start.bin": far_match(2),
        "lzma_only_end_marker.bin": alone(2**64 - 1, nothing),
        "xz_chunk_of_5_bytes.xz": smallest_chunk(), "xz_filter_past_header.xz": filter_past_header(), "xz_x86_call_at_end.xz": call_at_end(),
        "gpg_full_last_byte.bin": b"\xa3\x01" + full_last_byte(0), "gpg_7_unused_bits.bin": b"\xa3\x01" + full_last_byte(7),
        "bzip2_selector_too_large.bz2": selector_too_large(),
    }.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)


if __name__ == "__main__":
    main()
