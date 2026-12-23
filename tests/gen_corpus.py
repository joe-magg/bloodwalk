#!/usr/bin/env python3
"""Generate a differential-test corpus for bloodwalk vs Binwalk 3.1.0.

Outputs to $BW_SAMPLES/corpus (override with argv[1]): tool-generated
real files plus each embedded at offset 4097 in a pseudo-random blob.
Run: python3 tests/gen_corpus.py [outdir]
"""
import io, os, random, shutil, subprocess, sys, zipfile

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.environ["BW_SAMPLES"], "corpus")
os.makedirs(OUT, exist_ok=True)
rng = random.Random(1234)
payload = (b"The quick brown fox jumps over the lazy dog.\n" * 400
           + bytes(rng.randrange(256) for _ in range(8192))
           + b"\x00\xff" * 2048)
src = os.path.join(OUT, "_src")
os.makedirs(src, exist_ok=True)
with open(os.path.join(src, "hello.txt"), "wb") as f:
    f.write(payload[:5000])
with open(os.path.join(src, "data.bin"), "wb") as f:
    f.write(payload)

made = []
def gen(name, data):
    if data is None:
        print(f"SKIP {name}")
        return
    path = os.path.join(OUT, name)
    with open(path, "wb") as f:
        f.write(data)
    made.append(path)
    off = 4097
    blob = bytes(rng.randrange(256) for _ in range(off)) + data + b"\xCC" * 1024
    epath = os.path.join(OUT, name.replace(".", "_embed."))
    with open(epath, "wb") as f:
        f.write(blob)
    made.append(epath)
    print(f"gen {name} ({len(data)}b) + embed")

def run(argv, cwd=src):
    p = subprocess.run(argv, cwd=cwd, capture_output=True)
    if p.returncode != 0:
        print(f"tool failed {argv}: {p.stderr.decode(errors='ignore')[:120]}")
        return None
    return p.stdout

def read_src(fn):
    with open(os.path.join(src, fn), "rb") as f:
        return f.read()

run(["tar", "-cf", "tarball.tar", "hello.txt", "data.bin"])
gen("tarball.tar", read_src("tarball.tar"))
gen("gzip.gz", run(["gzip", "-kc", "hello.txt"]))
gen("xz.xz", run(["xz", "-kc", "hello.txt"]))
gen("bzip2.bz2", run(["bzip2", "-kc", "hello.txt"]))
gen("zstd.zst", run(["zstd", "-q", "-c", "hello.txt"]))

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("hello.txt", payload[:5000])
    z.writestr("data.bin", payload)
gen("zipdeflate.zip", buf.getvalue())

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
    z.writestr("hello.txt", payload[:5000])
gen("zipstored.zip", buf.getvalue())

run(["7z", "a", "-y", "arch.7z", "hello.txt", "data.bin"])
gen("arch7z.7z", read_src("arch.7z") if os.path.exists(os.path.join(src, "arch.7z")) else None)
gen("cpio.cpio", subprocess.run("printf 'hello.txt\ndata.bin\n' | cpio -o", shell=True, cwd=src, capture_output=True).stdout or None)
run(["ar", "rcs", "libx.a", "hello.txt"])
gen("ar.a", read_src("libx.a") if os.path.exists(os.path.join(src, "libx.a")) else None)

r = run(["mksquashfs", ".", os.path.join(OUT, "squashfs.sqsh"), "-noappend", "-quiet"])
if r is not None:
    with open(os.path.join(OUT, "squashfs.sqsh"), "rb") as f:
        gen("squashfs.sqsh", f.read())

r = run(["xorriso", "-as", "mkisofs", "-o", os.path.join(OUT, "iso9660.iso"), "-quiet", "."])
if r is not None:
    with open(os.path.join(OUT, "iso9660.iso"), "rb") as f:
        gen("iso9660.iso", f.read())

try:
    from PIL import Image
    im = Image.new("RGB", (64, 48))
    px = im.load()
    for y in range(48):
        for x in range(64):
            px[x, y] = (x * 4 % 256, y * 5 % 256, (x + y) % 256)
    for name, fmt, conv in [("png.png", "PNG", None), ("jpeg.jpg", "JPEG", None),
                            ("bmp.bmp", "BMP", None), ("gif.gif", "GIF", "P")]:
        b = io.BytesIO()
        (im.convert("P") if conv else im).save(b, fmt)
        gen(name, b.getvalue())
except Exception as e:
    print(f"SKIP PIL images: {e}")

def minimal_pdf():
    content = b"BT /F1 24 Tf 100 700 Td (Hello) Tj ET"
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i, o)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF" % (len(objs) + 1, xref)
    return bytes(out)
gen("pdf.pdf", minimal_pdf())

for name, tool in [("elf_sysbin.bin", "ls"), ("elf_python.bin", "python3")]:
    p = shutil.which(tool)
    if p:
        with open(p, "rb") as f:
            gen(name, f.read()[:400000])

print(f"generated {len(made)} corpus files in {OUT}")
