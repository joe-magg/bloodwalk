#!/usr/bin/env python3
"""Files written by ordinary programs, each also inside noise. The command-line tests
use some of them. Programs that are not installed are left out."""
import gzip, io, os, random, shutil, struct, subprocess, sys, tarfile, tempfile, zipfile, zlib

out = os.path.abspath(sys.argv[1])
os.makedirs(out, exist_ok=True)
r = random.Random(1234)
data = b"The quick brown fox jumps over the lazy dog.\n" * 400 + r.randbytes(8192) + b"\0\xff" * 2048
files = {"hello.txt": data[:5000], "data.bin": data}


def save(name, content):
    for path, blob in ((name, content), (name.replace(".", "_embed."), r.randbytes(4097) + content + b"\xCC" * 1024)):
        with open(os.path.join(out, path), "wb") as f:
            f.write(blob)


def archive(**options):
    f = io.BytesIO()
    with zipfile.ZipFile(f, "w", **options) as z:
        for name, content in files.items():
            z.writestr(zipfile.ZipInfo(name), content, z.compression)
    return f.getvalue()


def png(width, height):
    chunk = lambda kind, body: struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    rows = b"".join(b"\0" + bytes((x * y) % 256 for x in range(width)) for y in range(height))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


save("gzip.gz", gzip.compress(files["hello.txt"], mtime=0))
save("gzip_and_text.bin", gzip.compress(data, mtime=0) + b"B" * 5000)
save("zipdeflate.zip", archive(compression=zipfile.ZIP_DEFLATED))
save("zipstored.zip", archive())
save("png.png", png(64, 48))
tar = io.BytesIO()
with tarfile.open(fileobj=tar, mode="w") as t:
    for name, content in files.items():
        info = tarfile.TarInfo(name)
        info.size = len(content)
        t.addfile(info, io.BytesIO(content))
save("tarball.tar", tar.getvalue())
for program in ("ls", "python3"):
    if path := shutil.which(program):
        with open(path, "rb") as f:
            save(f"elf_{program}.bin", f.read(400000))

with tempfile.TemporaryDirectory() as work:
    os.mkdir(source := os.path.join(work, "source"))
    for name, content in files.items():
        with open(os.path.join(source, name), "wb") as f:
            f.write(content)
    for name, command in {
        "tar.tar": "tar -cf $OUT hello.txt data.bin",
        "xz.xz": "xz -c hello.txt > $OUT",
        "bzip2.bz2": "bzip2 -c hello.txt > $OUT",
        "zstd.zst": "zstd -qc hello.txt > $OUT",
        "7z.7z": "7z a $OUT hello.txt data.bin",
        "cpio.cpio": "ls | cpio -o > $OUT",
        "ar.a": "ar rcs $OUT hello.txt",
        "squashfs.sqsh": "mksquashfs . $OUT -noappend -quiet",
        "iso9660.iso": "xorriso -as mkisofs -quiet -o $OUT .",
    }.items():
        path = os.path.join(work, name)
        if subprocess.run(command, shell=True, cwd=source, env={**os.environ, "OUT": path}, capture_output=True).returncode == 0:
            with open(path, "rb") as f:
                save(name, f.read())
