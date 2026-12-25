#!/usr/bin/env python3
"""Samples for mh01, dlink_tlv, dlke, shrs, encrpted_img, dkbs, encfw, dms. Stdlib only, deterministic. Each file name starts with
the format it belongs to (tests/formats.toml)."""
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def put(name, data):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)
