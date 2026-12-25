#!/usr/bin/env python3
"""Samples for aes_tables, md5, pkcs_der_hash, dpapi, dxbc, matter_ota, csman. Stdlib only, deterministic. Each file name starts with
the format it belongs to (tests/formats.toml)."""
import os
import struct
import sys

OUT = sys.argv[1]
os.makedirs(OUT, exist_ok=True)


def put(name, data):
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(data)
