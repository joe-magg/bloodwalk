#!/usr/bin/env python3
"""Samples for bmp. Stdlib only, deterministic. Each file name starts with
the format it belongs to (tests/formats.toml)."""
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def put(name, data):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)


def u32le(x):
    return struct.pack("<I", x & 0xFFFFFFFF)


def bmp_file(dib_size=40, dib_actual=None, payload=b"DATA", declared=None,
             bits_offset=None, magic=b"BM"):
    if dib_actual is None:
        dib_actual = dib_size if 4 <= dib_size <= 124 else 40
    dib = (u32le(dib_size) + b"\x00" * max(0, dib_actual - 4))[:dib_actual]
    if bits_offset is None:
        bits_offset = 14 + dib_actual
    if declared is None:
        declared = 14 + len(dib) + len(payload)
    return magic + u32le(declared) + b"\x00\x00\x00\x00" + u32le(bits_offset) + dib + payload


def main():
    # ---- BMP: all four accepted DIB header sizes ----
    for size, name in ((12, "core12"), (40, "info40"), (108, "v4108"), (124, "v5124")):
        put(f"bmp_{name}_offset0.bmp", bmp_file(dib_size=size))
    put("bmp_core12_embedded.bmp", b"\x41" * 7 + bmp_file(dib_size=12) + b"tail")

    # Pixel data may start at the end of the DIB header, after padding, or at
    # the very end of the file (no pixel bytes).
    put("bmp_offset_at_eof.bmp",
        bmp_file(dib_size=40, payload=b"",
                 bits_offset=14 + 40, declared=14 + 40))
    put("bmp_offset_with_padding.bmp",
        bmp_file(dib_size=40, payload=b"\x00\x00\x00XY",
                 bits_offset=14 + 40 + 3))

    # Each validation check that rejects.
    put("bmp_reject_bad_magic.bmp", bmp_file(dib_size=40, magic=b"BN"))
    put("bmp_reject_dib_short.bmp",
        b"BM" + u32le(17) + b"\x00\x00\x00\x00" + u32le(14) + b"\x28\x00\x00")
    put("bmp_reject_dib_size_41.bmp", bmp_file(dib_size=41))
    put("bmp_reject_size_zero.bmp", bmp_file(dib_size=40, declared=0))
    put("bmp_reject_size_past_eof.bmp",
        bmp_file(dib_size=40, declared=14 + 40 + 4 + 1))
    put("bmp_reject_offset_zero.bmp", bmp_file(dib_size=40, bits_offset=0))
    put("bmp_reject_offset_past_eof.bmp",
        bmp_file(dib_size=40, bits_offset=14 + 40 + 4 + 1))
    put("bmp_reject_offset_inside_dib.bmp",
        bmp_file(dib_size=40, bits_offset=14 + 40 - 1))


if __name__ == "__main__":
    main()
