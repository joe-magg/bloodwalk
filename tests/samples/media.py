#!/usr/bin/env python3
"""Generate deterministic media-format samples for the oracle parity tests.

Covers png, jpeg, gif, svg, riff, pdf and pcapng: valid at offset 0, embedded
at a nonzero offset, and inputs just on either side of each reject condition.
"""
import os
import struct
import sys


def u32be(x):
    return struct.pack(">I", x & 0xFFFFFFFF)


def u32le(x):
    return struct.pack("<I", x & 0xFFFFFFFF)


def chunk(typ, payload):
    return u32be(len(payload)) + typ + payload + b"\x00\x00\x00\x00"


def png_body(extra_chunks=b"", trailing=b""):
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr = chunk(b"IHDR", b"\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00")
    iend = chunk(b"IEND", b"")
    return sig + ihdr + extra_chunks + iend + trailing


def jpeg_marker(marker_id, payload=b""):
    return b"\xff" + bytes([marker_id]) + struct.pack(">H", len(payload) + 2) + payload


def jpeg_jfif(rest=b"", tail=b"\xff\xd9"):
    # APP0 length 16: two length bytes plus 14 payload bytes (5 JFIF + 9 pad).
    return (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + b"A" * 9 + rest + tail)


def jpeg_exif(rest=b"", tail=b"\xff\xd9"):
    return b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00" + b"B" * 8 + rest + tail


def jpeg_dqt(rest=b"", tail=b"\xff\xd9"):
    return b"\xff\xd8" + jpeg_marker(0xDB, b"\x01" * 65) + rest + tail


def jpeg_sos(scan, header_extra=b"\x01\x02\x03\x04\x05\x06"):
    return b"\xff\xda" + struct.pack(">H", len(header_extra) + 2) + header_extra + scan


def gif89a(flags=0, gct=b"", blocks=None):
    if blocks is None:
        blocks = (b"\x2c" + b"\x00\x00\x00\x00\x02\x00\x03\x00\x00"
                  + b"\x02\x02\x4c\x01\x00")
    return (b"GIF89a" + struct.pack("<HH", 2, 3) + bytes([flags, 0, 0])
            + gct + blocks + b"\x3b")


def gif87a(flags=0, gct=b"", blocks=None):
    if blocks is None:
        blocks = (b"\x2c" + b"\x00\x00\x00\x00\x02\x00\x03\x00\x00"
                  + b"\x02\x02\x4c\x01\x00")
    return (b"GIF87a" + struct.pack("<HH", 10, 20) + bytes([flags, 0, 0])
            + gct + blocks + b"\x3b")


def riff_body(chunk_type=b"WEBP", payload=b"", declared=None, magic1=b"RIFF"):
    if declared is None:
        declared = 4 + len(payload)
    return magic1 + u32le(declared) + chunk_type + payload


def pcapng_block(block_type, block_size, big=False, body=b"", footer=None):
    end = ">" if big else "<"
    if footer is None:
        footer = block_size
    raw = struct.pack(end + "II", block_type, block_size) + body
    if len(raw) < block_size - 4:
        raw += b"\x00" * (block_size - 4 - len(raw))
    raw += struct.pack(end + "I", footer)
    return raw


def pcapng_section(big=False):
    # Upstream parses the first 20 bytes of the 28-byte SHB; the remaining
    # 4 bytes of section_length are skipped and the footer sits at 24..28.
    if big:
        return (struct.pack(">II", 0x0A0D0D0A, 28)
                + struct.pack("<I", 0x4D3C2B1A)
                + struct.pack("<HH", 1, 0)
                + struct.pack(">I", 0xFFFFFFFF)
                + b"\x00\x00\x00\x00"
                + struct.pack(">I", 28))
    return (struct.pack("<II", 0x0A0D0D0A, 28)
            + struct.pack("<I", 0x1A2B3C4D)
            + struct.pack("<HH", 1, 0)
            + struct.pack("<I", 0xFFFFFFFF)
            + b"\x00\x00\x00\x00"
            + struct.pack("<I", 28))


def pcapng_idb(block_type=1, big=False, size=20):
    if big:
        return (struct.pack(">II", block_type, size)
                + struct.pack(">IHH", 1, 0, 0)
                + struct.pack(">I", size))
    return (struct.pack("<II", block_type, size)
            + struct.pack("<IHH", 1, 0, 0)
            + struct.pack("<I", size))


def emit(outdir, name, data):
    assert 0 < len(data) < 256 * 1024, (name, len(data))
    with open(os.path.join(outdir, name), "wb") as f:
        f.write(data)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: media.py OUTDIR")
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)

    # ---- PNG -----------------------------------------------------------
    png = png_body(chunk(b"IDAT", b"\x78\x9c\x03\x00"))
    emit(out, "png_valid_offset0.bin", png)
    emit(out, "png_valid_embedded.bin", b"\x55" * 7 + png + b"trailing")
    emit(out, "png_bad_crc.bin", png[:29] + bytes([png[29] ^ 0xFF]) + png[30:])
    emit(out, "png_bad_magic.bin", b"\x00" + png[1:])
    emit(out, "png_magic_short.bin", png[:15])
    # Magic complete, but only IHDR (no IEND): chunk boundary ends cleanly.
    emit(out, "png_no_iend.bin", png[:8 + 25])
    # Oversized chunk length skips past EOF -> clean rejection.
    emit(out, "png_oversized_chunk.bin",
         png[:8 + 25] + u32be(0xFFFFFFF0) + b"IDAT" + b"\x00\x00\x00\x00")
    # Chunk header missing inside data: the oracle's old loop hung here.
    emit(out, "png_missing_chunk.bin", png[:8 + 25] + b"\x00\x00")
    # Chunk length pointing just past EOF, no IEND.
    emit(out, "png_chunk_past_eof.bin",
         png[:8 + 25] + u32be(100) + b"IDAT" + b"\x00" * 8)
    # PNG does not set do_not_recurse: a GIF inside IDAT is found when the
    # carved image.png is analyzed again.
    png_with_gif = png_body(chunk(b"IDAT", b"\x78\x9c" + gif89a() + b"\x00"))
    emit(out, "png_recursive_embedded.bin", b"\x11" * 5 + png_with_gif)

    # ---- JPEG ----------------------------------------------------------
    jpg = jpeg_jfif()
    emit(out, "jpeg_valid_offset0.bin", jpg)
    emit(out, "jpeg_valid_embedded.bin", b"\x11" * 5 + jpg + b"\x22" * 9)
    emit(out, "jpeg_trailing_offset0.bin", jpg + b"\x33" * 4)
    emit(out, "jpeg_exif_offset0.bin", jpeg_exif())
    emit(out, "jpeg_exif_embedded.bin", b"\x44" * 7 + jpeg_exif() + b"junk")
    emit(out, "jpeg_dqt_offset0.bin", jpeg_dqt())
    emit(out, "jpeg_dqt_embedded.bin", b"\x55" * 3 + jpeg_dqt() + b"\x99" * 5)
    # Markers without a length field (TEM, RST0..RST7, repeated SOI).
    no_length = b"\xff\x01" + b"".join(b"\xff" + bytes([m]) for m in range(0xD0, 0xD9))
    emit(out, "jpeg_no_length_markers.bin", jpeg_jfif(rest=no_length))
    emit(out, "jpeg_no_length_embedded.bin",
         b"\x66" * 4 + jpeg_jfif(rest=no_length) + b"z")
    emit(out, "jpeg_marker_ff00.bin",
         jpeg_jfif(rest=b"\xff\x00" + jpeg_marker(0xFE, b"x")))
    emit(out, "jpeg_marker_ff01.bin",
         jpeg_jfif(rest=b"\xff\x01" + jpeg_marker(0xFE, b"x")))
    # SOS scan data: 0xFF 0x00 and restart markers are skipped, not markers.
    scan = (b"\x11\x22\xff\x00\x33"
            + b"".join(b"\xff" + bytes([m]) for m in range(0xD0, 0xD8))
            + b"\x44\x55")
    emit(out, "jpeg_sos_skip_markers.bin", jpeg_jfif(rest=jpeg_sos(scan)))
    emit(out, "jpeg_sos_embedded.bin",
         b"\x77" * 6 + jpeg_jfif(rest=jpeg_sos(scan)) + b"end")
    # SOS stops at the first marker outside the skip set; a comment follows.
    emit(out, "jpeg_sos_then_comment.bin",
         jpeg_jfif(rest=jpeg_sos(b"\x11\x22\x33")
                   + jpeg_marker(0xFE, b"comment")))
    emit(out, "jpeg_sos_ff_marker_then_eoi.bin",
         jpeg_jfif(rest=jpeg_sos(b"\x11\xff\xe1\x00\x02")))
    # An EOI found while scanning SOS ends the image even with bytes after it.
    emit(out, "jpeg_eoi_inside_sos.bin",
         jpeg_jfif(rest=jpeg_sos(b"\x11\x22\xff\xd9\x33"), tail=b"\x44\x55"))
    # A chain of ordinary length-bearing markers.
    emit(out, "jpeg_marker_chain.bin",
         jpeg_jfif(rest=jpeg_marker(0xE1, b"Exif\x00\x00abc")
                   + jpeg_marker(0xDB, b"\x00" * 10)
                   + jpeg_marker(0xC4, b"\x01" * 5)
                   + jpeg_marker(0xDD, b"\x00\x04")
                   + jpeg_marker(0xFE, b"hi")))
    # Concatenated JPEGs: the first EOI ends the first hit; the next starts at 22.
    emit(out, "jpeg_concat.bin", jpg + jpg)
    # Reject: no EOI, bad marker, truncated length/id, length past EOF, SOS
    # with no terminating marker, each magic with nothing after it.
    emit(out, "jpeg_no_eoi.bin", jpeg_jfif(tail=b""))
    emit(out, "jpeg_bad_magic.bin",
         b"\xff\xd8\xff\xe0\x00\x10JFIX\x00" + b"A" * 9 + b"\xff\xd9")
    emit(out, "jpeg_bad_marker_byte.bin", jpeg_jfif(rest=b"\x00"))
    emit(out, "jpeg_trunc_marker_id.bin", jpeg_jfif(rest=b"\xff", tail=b""))
    emit(out, "jpeg_trunc_length.bin",
         jpeg_jfif(rest=b"\xff\xe1\x00", tail=b""))
    emit(out, "jpeg_length_past_eof.bin",
         jpeg_jfif(rest=b"\xff\xe1\xff\xff", tail=b""))
    emit(out, "jpeg_sos_unterminated.bin",
         jpeg_jfif(rest=jpeg_sos(b"\x11\x22\x33"), tail=b""))
    emit(out, "jpeg_sos_ff_at_end.bin",
         jpeg_jfif(rest=jpeg_sos(b"\x11\x22\xff"), tail=b""))
    emit(out, "jpeg_magic_only_app1.bin", b"\xff\xd8\xff\xe1")
    emit(out, "jpeg_magic_only_dqt.bin", b"\xff\xd8\xff\xdb")
    # do_not_recurse: a PNG inside the APP1 payload must not be extracted from
    # the carved image.jpg (it is still found in the outer file).
    payload = png_body()
    jpeg_with_png = (b"\xff\xd8\xff\xe1" + struct.pack(">H", len(payload) + 2)
                     + payload + b"\xff\xd9")
    emit(out, "jpeg_norecurse_embedded.bin", b"\x22" * 5 + jpeg_with_png)

    # ---- GIF -----------------------------------------------------------
    g89 = gif89a()
    emit(out, "gif89a_valid_offset0.bin", g89)
    emit(out, "gif89a_valid_embedded.bin", b"\x33" * 6 + g89 + b"junk")
    g87 = gif87a()
    emit(out, "gif87a_valid_offset0.bin", g87)
    emit(out, "gif87a_valid_embedded.bin", b"\x44" * 3 + g87)
    # Global color table flags 0x81 -> 3*2^2 = 12 bytes.
    gct = bytes(range(12))
    emit(out, "gif87a_global_table.bin", gif87a(flags=0x81, gct=gct))
    # Local color table flags 0x80 -> 3*2^1 = 6 bytes.
    local_blocks = (b"\x2c" + b"\x00\x00\x00\x00\x02\x00\x03\x00\x80"
                    + b"\x00" * 6 + b"\x02\x01\x00\x00")
    emit(out, "gif89a_local_table.bin", gif89a(flags=0x80, gct=bytes(6),
                                               blocks=local_blocks))
    # Extensions: graphic control, comment, plain text, application.
    gce = b"\x21\xf9\x04\x00\x00\x00\x00\x00"
    comment = b"\x21\xfe\x03abc\x00"
    plain = b"\x21\x01\x0c" + b"\x00" * 12 + b"\x02hi\x00"
    app = b"\x21\xff\x0bNETSCAPE2.0" + b"\x03\x01\x00\x00\x00"
    ext_blocks = gce + comment + plain + app + (
        b"\x2c" + b"\x00\x00\x00\x00\x02\x00\x03\x00\x00"
        + b"\x02\x02\x4c\x01\x00")
    emit(out, "gif89a_extensions.bin", gif89a(blocks=ext_blocks))
    # Reject: truncated header, missing terminator, missing trailer, bad block.
    emit(out, "gif_trunc_header.bin", g89[:12])
    emit(out, "gif_no_trailer.bin", g89[:-1])
    emit(out, "gif_bad_block.bin", g89[:-1] + b"\x99\x3b")
    emit(out, "gif_no_subblock_term.bin",
         g89[:13] + b"\x2c\x00\x00\x00\x00\x02\x00\x03\x00\x00\x02\x02\x4c\x01")
    emit(out, "gif_bad_magic.bin", b"GIF88a" + g89[6:])
    emit(out, "gif_ext_no_term.bin",
         b"GIF89a" + struct.pack("<HH", 2, 3) + b"\x00\x00\x00"
         + b"\x21\xf9\x04\x00\x00\x00\x00\x3b")
    # do_not_recurse: a PNG inside a comment extension must not be extracted
    # from the carved image.gif.
    png_b = png_body()
    comment_with_png = (b"\x21\xfe" + bytes([len(png_b)]) + png_b + b"\x00")
    emit(out, "gif_norecurse_embedded.bin",
         b"\x44" * 4 + gif89a(blocks=comment_with_png + (
             b"\x2c" + b"\x00\x00\x00\x00\x02\x00\x03\x00\x00"
             + b"\x02\x02\x4c\x01\x00")))

    # ---- SVG -----------------------------------------------------------
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>'
    emit(out, "svg_valid_offset0.bin", svg)
    emit(out, "svg_valid_embedded.bin", b"\x77" * 4 + svg + b"TRAILING")
    emit(out, "svg_nested.bin",
         b'<svg xmlns="http://www.w3.org/2000/svg"><svg ><g/></svg></svg>')
    emit(out, "svg_unclosed.bin",
         b'<svg xmlns="http://www.w3.org/2000/svg"><svg ></svg>')
    emit(out, "svg_no_head.bin", b'<svg width="1"></svg>')
    emit(out, "svg_two_heads.bin",
         b'<svg xmlns="http://www.w3.org/2000/svg">'
         b'<svg xmlns="http://www.w3.org/2000/svg"></svg></svg>')
    emit(out, "svg_head_late.bin",
         b'<svg width="1"><svg xmlns="http://www.w3.org/2000/svg"></svg></svg>')
    emit(out, "svg_close_before_open.bin",
         b'</svg><svg xmlns="http://www.w3.org/2000/svg"></svg>')
    # Upstream usize underflow wrap quirk: two closes before the head open.
    emit(out, "svg_underflow_wrap.bin",
         b'<svg ></svg></svg><svg xmlns="http://www.w3.org/2000/svg"></svg>')
    emit(out, "svg_bad_utf8_tag.bin", b'<svg \xff></svg>')
    emit(out, "svg_no_gt.bin", b'<svg xmlns="http://www.w3.org/2000/svg"')
    # do_not_recurse: a PNG between the open and close tags must not be
    # extracted from the carved image.svg.
    svg_with_png = (b'<svg xmlns="http://www.w3.org/2000/svg">' + png_body()
                    + b'</svg>')
    emit(out, "svg_norecurse_embedded.bin", b"\x55" * 4 + svg_with_png)

    # ---- RIFF ----------------------------------------------------------
    riff = riff_body(chunk_type=b"WEBP", payload=b"data")
    emit(out, "riff_valid_offset0.bin", riff)
    emit(out, "riff_valid_embedded.bin", b"\x88" * 16 + riff + b"tail")
    emit(out, "riff_wave_valid.bin", riff_body(chunk_type=b"WAVE", payload=b"data"))
    emit(out, "riff_wave_embedded.bin",
         b"\x77" * 5 + riff_body(chunk_type=b"WAVE", payload=b"fmt ") + b"z")
    emit(out, "riff_avi_valid.bin", riff_body(chunk_type=b"AVI ", payload=b"LIST"))
    emit(out, "riff_aiff_valid.bin", riff_body(chunk_type=b"AIFF", payload=b"\x00\x01"))
    emit(out, "riff_declared_short.bin",
         riff_body(chunk_type=b"WEBP", payload=b"data", declared=4))
    emit(out, "riff_declared_long.bin",
         riff_body(chunk_type=b"WEBP", payload=b"data", declared=100))
    emit(out, "riff_declared_zero.bin",
         riff_body(chunk_type=b"WAVE", payload=b"", declared=0))
    emit(out, "riff_declared_max.bin",
         riff_body(chunk_type=b"WEBP", payload=b"", declared=0xFFFFFFFF))
    emit(out, "riff_type_space.bin",
         riff_body(chunk_type=b" A  ", payload=b"x"))
    emit(out, "riff_type_nbsp.bin",
         riff_body(chunk_type=b"\xc2\xa0AB", payload=b"x"))
    emit(out, "riff_type_ideographic.bin",
         riff_body(chunk_type=b"\xe3\x80\x80X", payload=b"x"))
    emit(out, "riff_type_four_bytes.bin",
         riff_body(chunk_type=b"VP8X", payload=b"x"))
    emit(out, "riff_wav3.bin", riff_body(chunk_type=b"WAV ", payload=b"x"))
    emit(out, "riff_reject_bad_utf8.bin",
         riff_body(chunk_type=b"V\xff8X", payload=b"x"))
    emit(out, "riff_reject_bad_magic.bin",
         riff_body(chunk_type=b"WEBP", payload=b"x", magic1=b"RIFX"))
    emit(out, "riff_reject_short.bin", riff[:11])
    emit(out, "riff_reject_magic_only.bin", b"RIFF")
    # do_not_recurse: a PNG in the payload must not be extracted from the
    # carved image.riff.
    emit(out, "riff_norecurse_embedded.bin",
         b"\x88" * 12 + riff_body(chunk_type=b"WEBP", payload=png_body()))

    # ---- PDF -----------------------------------------------------------
    pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n\r" + b"body"
    emit(out, "pdf_valid_offset0.bin", pdf)
    emit(out, "pdf_valid_embedded.bin", b"\x99" * 5 + pdf)
    for ver in range(10):
        hdr = b"%PDF-1." + bytes([0x30 + ver]) + b"\n%padding012345"
        emit(out, "pdf_version_%d.bin" % ver, hdr)
    emit(out, "pdf_crlf.bin", b"%PDF-1.4\r\n\r%\r\n\r\nabcdef")
    emit(out, "pdf_percent_immediate.bin", b"%PDF-1.4%0123456789")
    emit(out, "pdf_all_newlines.bin", b"%PDF-1.4\n\n\n\n\n\n\n\n\n")
    emit(out, "pdf_reject_bad_minor.bin", b"%PDF-1.x\n%abcdefgh")
    emit(out, "pdf_reject_byte_after.bin", b"%PDF-1.4X%abcdefgh")
    emit(out, "pdf_reject_short.bin", b"%PDF-1.7\n%abc")
    emit(out, "pdf_reject_major2.bin", b"%PDF-2.0\n%abcdefgh")
    emit(out, "pdf_percent_last.bin", b"%PDF-1.9" + b"\n" * 7 + b"%")
    emit(out, "pdf_reject_after_newline.bin", b"%PDF-1.7\nX%abcdefg")

    # ---- PCAPNG --------------------------------------------------------
    sec_le = pcapng_section(False)
    sec_be = pcapng_section(True)
    idb_le = pcapng_idb(1, False)
    idb_be = pcapng_idb(1, True)
    cap_le = sec_le + idb_le
    cap_be = sec_be + idb_be
    emit(out, "pcapng_le_offset0.bin", cap_le)
    emit(out, "pcapng_le_embedded.bin", b"\x66" * 6 + cap_le)
    emit(out, "pcapng_be_offset0.bin", cap_be)
    emit(out, "pcapng_be_embedded.bin", b"\x66" * 10 + cap_be)
    # Unknown but valid block type after the IDB (bit 31 clear).
    unknown_le = pcapng_idb(0x00000005, False, 20)
    emit(out, "pcapng_unknown_block.bin", sec_le + idb_le + unknown_le)
    emit(out, "pcapng_trailing_data.bin", cap_le + b"\xab" * 12)
    # Trailing invalid block is not included in size; two valid blocks remain.
    bad_block = pcapng_idb(0x80000001, False)
    emit(out, "pcapng_reserved_bit_stops.bin", cap_le + bad_block)
    emit(out, "pcapng_reserved_bit_alone.bin", cap_le + pcapng_idb(0x80000000, False))
    # Footer mismatch on second block leaves only the section (rejected).
    bad_footer = pcapng_idb(1, False)
    bad_footer = bad_footer[:16] + u32le(24)
    emit(out, "pcapng_bad_footer.bin", sec_le + bad_footer)
    bad_section = bytearray(pcapng_section(False))
    struct.pack_into("<I", bad_section, 24, 24)
    emit(out, "pcapng_bad_section_footer.bin", bytes(bad_section) + idb_le)
    emit(out, "pcapng_only_section.bin", sec_le)
    emit(out, "pcapng_bad_endian.bin",
         struct.pack("<II", 0x0A0D0D0A, 28) + struct.pack("<I", 0x11223344)
         + b"\x00" * 12 + struct.pack("<I", 28) + idb_le)
    emit(out, "pcapng_wrong_section_type.bin",
         struct.pack("<II", 1, 28) + struct.pack("<I", 0x1A2B3C4D)
         + b"\x00" * 12 + struct.pack("<I", 28) + idb_le)
    # Block size < 4 must be rejected without underflow/trap.
    small = (struct.pack("<II", 0x0A0D0D0A, 2)
             + struct.pack("<I", 0x1A2B3C4D) + b"\x00" * 16)
    emit(out, "pcapng_tiny_block_size.bin", small + idb_le)
    # Minimal 4-byte block whose footer overlaps the type field.
    emit(out, "pcapng_four_byte_block.bin",
         struct.pack("<I", 4) + struct.pack("<I", 4))
    emit(out, "pcapng_four_byte_following.bin",
         sec_le + struct.pack("<I", 4) + struct.pack("<I", 4))
    # Section block size 8: footer overlaps the size field itself.
    weird_sec = struct.pack("<II", 0x0A0D0D0A, 8) + b"\x4d\x3c\x2b\x1a" + struct.pack("<I", 8)
    emit(out, "pcapng_size8_section.bin", weird_sec + idb_le)
    # do_not_recurse: a PNG in an unknown block body must not be extracted
    # from the carved capture.pcapng.
    png_payload = png_body()
    unknown_with_png = pcapng_block(5, 12 + len(png_payload), False,
                                    body=png_payload)
    emit(out, "pcapng_norecurse_embedded.bin", sec_le + unknown_with_png)


if __name__ == "__main__":
    main()
