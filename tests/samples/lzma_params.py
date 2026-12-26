#!/usr/bin/env python3
"""LZMA and XZ streams across encoder settings: every header Binwalk looks for, every lc/lp/pb, dictionaries
smaller than the data (so the window wraps), known and unknown sizes, filters,
check types, several blocks and streams, and damaged copies of each kind."""
import lzma, os, random, shutil, subprocess, sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
r = random.Random(11)
words = [r.randbytes(r.randrange(1, 9)).hex().encode() for _ in range(900)]
text = b" ".join(r.choice(words) for _ in range(2200)) * 40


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


# Binwalk looks for these four property bytes with these dictionary sizes only.
i = 0
for lc, lp, pb in ((3, 0, 2), (2, 2, 2), (1, 2, 2), (0, 2, 2)):
    for dictionary in (1 << 28, 1 << 29, 1 << 24, 1 << 25, 1 << 26, 1 << 23, 1 << 22, 1 << 21, 1 << 20, 1 << 19, 1 << 17, 1 << 16):
        # Encoding with less than the header says: the encoder allocates all of it.
        f = {"id": lzma.FILTER_LZMA1, "dict_size": min(dictionary, 1 << 23), "lc": lc, "lp": lp, "pb": pb,
             "mode": r.choice([lzma.MODE_FAST, lzma.MODE_NORMAL]), "nice_len": r.choice([5, 32, 273])}
        d = data(i % 4, r.choice([3000, 40_000, 400_000]))
        s = lzma.compress(d, format=lzma.FORMAT_ALONE, filters=[f])
        s = s[:1] + dictionary.to_bytes(4, "little") + s[5:]
        if i % 2:  # known size as well as an end marker
            s = s[:5] + len(d).to_bytes(8, "little") + s[13:]
        save(f"lzma-{s[0]:x}-{dictionary:x}", r.randbytes(i % 3 * 5) + s + r.randbytes(i % 2 * 9), damage=2 if i % 3 == 0 else 0)
        i += 1

# The other properties occur inside XZ.
for pb in range(5):
    for lp in range(5):
        for lc in range(5 - lp):
            f = {"id": lzma.FILTER_LZMA2, "dict_size": 1 << r.choice([12, 16, 17, 20]), "lc": lc, "lp": lp, "pb": pb,
                 "mode": r.choice([lzma.MODE_FAST, lzma.MODE_NORMAL]), "nice_len": r.choice([5, 32, 273])}
            s = lzma.compress(data(i % 4, r.choice([300, 40_000, 400_000])), format=lzma.FORMAT_XZ, filters=[f])
            save(f"xz-{lc}{lp}{pb}", s, damage=2 if i % 3 == 0 else 0)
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

save("lzma-one_byte", lzma.compress(b"x", format=lzma.FORMAT_ALONE))
save("xz-one_byte", lzma.compress(b"x"))

# Machine code, mostly: instructions that each filter changes, with random operands.
branches = {
    "x86": [(b"\xe8", 3, b"\0"), (b"\xe9", 3, b"\xff"), (b"\x0f\x84", 3, b"\xff"), (b"\xe8", 4, b"")],
    "arm": [(b"", 3, b"\xeb")],
    "armthumb": [(b"", 1, b"\xf0", 1, b"\xf8"), (b"", 1, b"\xf7", 1, b"\xff")],
    "powerpc": [(b"\x48", 2, b"\x01"), (b"\x4b", 2, b"\xfd")],
    "sparc": [(b"\x40\x20", 2, b""), (b"\x7f\xe0", 2, b"")],
    "arm64": [(b"", 3, b"\x94"), (b"", 3, b"\x97"), (b"", 3, b"\x90"), (b"", 3, b"\xf0")],
    "riscv": [(b"\xef", 3, b""), (b"\x97", 3, b"\xe7\x80", 2, b""), (b"\x17\x05", 2, b"\x13\x05", 2, b""), (b"\x17", 7, b"")],
    "ia64": [(b"\x10", 15, b""), (b"\x16", 15, b""), (b"\x1d", 15, b"")],
}
for name, forms in branches.items():
    code = b""
    while len(code) < 12000:
        for part in r.choice(forms) if r.random() < 0.7 else (4,):
            code += part if isinstance(part, bytes) else r.randbytes(part)
    # The xz program, because Python does not know the last two architectures.
    p = subprocess.run([shutil.which("xz") or "false", "-c", "--" + name, "--lzma2=preset=1"], input=code, capture_output=True)
    if p.returncode == 0:
        save(f"xz-{name}", p.stdout)
