#!/usr/bin/env python3
"""DEFLATE and bzip2 streams across encoder settings.

Small memory levels make zlib emit many small blocks that switch between
stored, static and dynamic Huffman coding; a decoder that carries tables from
one block to the next wrongly passes everything else and fails here.
"""
import bz2, os, random, sys, zlib

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
r = random.Random(5)
words = [r.randbytes(r.randrange(1, 9)).hex().encode() for _ in range(900)]
text = b" ".join(r.choice(words) for _ in range(2200)) * 6


def block(n):
    unit = r.randbytes(r.randrange(100, 39000))
    return [text[:n], (unit * (n // len(unit) + 1))[:n], bytes(r.choices(b"ab\0", k=n)),
            b"".join(r.choice([r.randbytes(40), text[k:k + 90], bytes(60)]) for k in range(0, n, 64))[:n]]


def save(name, data):
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)


for window in (9, 10, 12, 15):
    for memory in (1, 2, 4, 9):
        for strategy in range(5):
            for kind, data in enumerate(block(r.choice([2000, 30000, 90000]))):
                c = zlib.compressobj(r.randrange(1, 10), zlib.DEFLATED, -window, memory, strategy)
                raw = b""
                for k in range(0, len(data), 20000):
                    raw += c.compress(data[k:k + 20000])
                    if r.random() < 0.3:
                        raw += c.flush(r.choice([zlib.Z_SYNC_FLUSH, zlib.Z_FULL_FLUSH, zlib.Z_PARTIAL_FLUSH]))
                raw += c.flush()
                tail = zlib.crc32(data).to_bytes(4, "little") + len(data).to_bytes(4, "little")
                save(f"w{window}-m{memory}-s{strategy}-{kind}.gz", b"\x1f\x8b\x08\0\0\0\0\0\0\x03" + raw + tail)

for level in range(1, 10):
    for kind, data in enumerate(block(r.choice([1, 5000, 80000]))):
        save(f"l{level}-{kind}.bz2", bz2.compress(data, level))

# A randomised block, which bzip2 has not written since 0.9: from a certain byte on, one in
# every few hundred is changed. Compress what is changed back into the text.
gaps = [619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724]
plain = r.randbytes(sum(gaps) - 50)
stored, at = bytearray(plain), 0
for gap in gaps[:-1]:
    stored[at + gap - 2] ^= 1
    at += gap
assert not any(len(set(b[i:i + 4])) == 1 for b in (plain, stored) for i in range(len(b) - 3))  # a run would be shortened
want, blob = bz2.compress(plain), bytearray(bz2.compress(bytes(stored)))
blob[10:14] = want[10:14]  # the checksum of the block, then the bit that says randomised
blob[14] |= 0x80
bits = f"{int.from_bytes(blob):0{8 * len(blob)}b}"
end = bits.rindex(f"{0x177245385090:048b}") + 48  # the checksum of the whole: the same for one block
bits = bits[:end] + f"{int.from_bytes(want[10:14]):032b}" + bits[end + 32:]
save("l9-randomised.bz2", int(bits, 2).to_bytes(len(blob)))
