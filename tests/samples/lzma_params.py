#!/usr/bin/env python3
"""LZMA and XZ streams across encoder settings: every lc/lp/pb, dictionaries
smaller than the data (so the window wraps), known and unknown sizes, filters,
check types, several blocks and streams, and damaged copies of each kind."""
import lzma, os, random, sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
r = random.Random(11)
here = os.path.dirname(os.path.abspath(__file__))
text = open(os.path.join(here, "archive.py"), "rb").read() * 40


def data(kind, n):
    unit = r.randbytes(r.randrange(50, 9000))
    return [text[:n], (unit * (n // len(unit) + 1))[:n], bytes(n),
            b"".join(r.choice([r.randbytes(30), text[k:k + 80], b"\xe8" + r.randbytes(3) + b"\0"]) for k in range(0, n, 50))[:n]][kind]


def save(name, blob, damage=0):
    with open(os.path.join(out, name), "wb") as f:
        f.write(blob)
    for i in range(damage):
        b = bytearray(blob)
        if i % 3 == 2:
            del b[r.randrange(14, len(b)):]
        else:
            b[r.randrange(5, len(b))] ^= 1 << r.randrange(8)
        with open(os.path.join(out, f"{name}.bad{i}"), "wb") as f:
            f.write(b)


i = 0
for pb in range(5):
    for lp in range(5):
        for lc in range(5 - lp):
            f = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << r.choice([16, 17, 20, 23]), "lc": lc, "lp": lp, "pb": pb,
                 "mode": r.choice([lzma.MODE_FAST, lzma.MODE_NORMAL]), "nice_len": r.choice([5, 32, 273])}
            d = data(i % 4, r.choice([300, 40_000, 400_000]))
            s = lzma.compress(d, format=lzma.FORMAT_ALONE, filters=[f])
            if i % 2:  # known size as well as an end marker
                s = s[:5] + len(d).to_bytes(8, "little") + s[13:]
            save(f"lzma-{pb}{lp}{lc}", r.randbytes(i % 3 * 5) + s + r.randbytes(i % 2 * 9), damage=2 if i % 3 == 0 else 0)
            i += 1

X = [None, lzma.FILTER_X86, lzma.FILTER_ARM, lzma.FILTER_ARMTHUMB, lzma.FILTER_POWERPC, lzma.FILTER_SPARC, lzma.FILTER_IA64, lzma.FILTER_DELTA]
for j, first in enumerate(X * 3):
    chain = [{"id": lzma.FILTER_LZMA2, "preset": r.randrange(7), "dict_size": 1 << r.choice([12, 16, 21])}]
    if first == lzma.FILTER_DELTA:
        chain.insert(0, {"id": first, "dist": r.choice([1, 2, 4, 255, 256])})
    elif first:
        chain.insert(0, {"id": first})
    check = [lzma.CHECK_NONE, lzma.CHECK_CRC32, lzma.CHECK_CRC64, lzma.CHECK_SHA256][j % 4]
    parts = [lzma.compress(data(r.randrange(4), r.choice([0, 200, 70_000, 300_000])), format=lzma.FORMAT_XZ, check=check, filters=chain) for _ in range(1 + j % 5 // 4)]
    save(f"xz-{j}", b"".join(parts), damage=2 if j % 2 else 0)
