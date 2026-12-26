#!/bin/bash
# Build real samples for cab, dmg, linux_kernel, yaffs, squashfs_v4be and ubi
# with genuine tools, inside a rootless podman container based on ubuntu:24.04:
#
#   mkdir -p /tmp/bw-real-samples
#   podman run --rm --memory 3g --memory-swap 3g \
#       -v "$PWD:/work:Z" -v /tmp/bw-real-samples:/samples:Z \
#       ubuntu:24.04 bash /work/tests/samples/real_tools.sh /samples
#
# Outputs only the samples; no binaries are committed. The extraction tools are
# installed by dependencies/ubuntu.sh, exactly as the release image does.
#
# Versions used when these samples were made (Ubuntu 24.04, rootless podman):
#   gcab 1:1.6-1build2; mtd-utils 1:2.2.0-1ubuntu2 (mkfs.ubifs/ubinize 2.2.0)
#   sasquatch package 4.5.1-6 (sasquatch-v4be built with -DFIX_BE)
#   mkyaffs2image from Aleph-One-Ltd/yaffs2 5355cd66f6cfc2905d9527848af6661c851d77bf
#   mksquashfs from onekey-sec/sasquatch b34aa5ef67068a2137ac04e2272915bd45388260,
#     built in squashfs-tools with EXTRA_CFLAGS=-DFIX_BE (writes big-endian v4)
#   dmg tool from NSSpiral/libdmg-apfs 8c7ae9ddabaf992ea75c849b0c0cfd408cc1725d
#     built with -DHAVE_BZIP2 (APFS inside UDIF; zlib, lzfse and bzip2 codecs)
#   Linux 6.12 from https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz
#     sha256 b1a2562be56e42afb3f8489d4c2a7ac472ac23098f1ef1c1e40da601f54625eb,
#     configured tinyconfig + KALLSYMS, PRINTK, KERNEL_GZIP, FRAME_POINTER
#   Tiny Core Linux 12.x vmlinuz64 sha256
#     a043f35066ea07588f42bbc2a653230888274d67a42bfc6da5dd894ee50a3667
#   gcc (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0
#
# No QNX IFS sample is made: no openly licensed tool writes IFS images. The
# available open tools are extractors/parsers (dumpifs, qnx-ifs, qnxprobe) or
# wrappers that require the proprietary QNX SDP mkifs (ifsx, banitsa).
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive TZ=Etc/UTC
umask 022
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
OUT=${1:-/samples}
WORK=${WORK:-/tmp/bw-real-tools-work}

mkdir -p "$OUT" "$WORK"
rm -rf "$WORK"; mkdir -p "$WORK"

# Extraction tools and their build dependencies.
"$REPO/dependencies/ubuntu.sh"

apt-get install -y -qq \
    gcab mtd-utils build-essential git cmake pkg-config \
    libbz2-dev libjson-c-dev liblzma-dev liblz4-dev liblzo2-dev libzstd-dev \
    flex bison bc libssl-dev libelf-dev ca-certificates curl xz-utils zlib1g-dev

# Fetch one pinned commit and leave it in $WORK/$1.
fetch() {
    git init -q "$WORK/$1"
    git -C "$WORK/$1" fetch -q --depth 1 "$2" "$3"
    git -C "$WORK/$1" checkout -q FETCH_HEAD
}

# ---------------------------------------------------------------- tools
# YAFFS image writer. The 2018 utils do not define YTIME_T/u64 for this core;
# the small compat header lets the unmodified source compile.
fetch yaffs2 https://github.com/Aleph-One-Ltd/yaffs2.git \
    5355cd66f6cfc2905d9527848af6661c851d77bf
cat > "$WORK/yaffs_compat.h" <<'EOF'
typedef unsigned int YTIME_T;
typedef unsigned long long u64;
EOF
make -C "$WORK/yaffs2/utils" \
    CFLAGS="-O2 -Wall -DCONFIG_YAFFS_UTIL -include $WORK/yaffs_compat.h" \
    mkyaffs2image >/dev/null

# Big-endian SquashFS 4 writer: the sasquatch squashfs-tools fork with FIX_BE.
# Its compressor.c references unsquashfs's ignore_errors; define it for mksquashfs.
fetch sasquatch https://github.com/onekey-sec/sasquatch.git \
    b34aa5ef67068a2137ac04e2272915bd45388260
(
    cd "$WORK/sasquatch/squashfs-tools"
    grep -q '^int ignore_errors' compressor.c || printf '\nint ignore_errors = 0;\n' >> compressor.c
    make -j3 EXTRA_CFLAGS=-DFIX_BE mksquashfs >/dev/null
)

# UDIF/DMG writer with zlib, LZFSE and bzip2 run codecs.
fetch libdmg-apfs https://github.com/NSSpiral/libdmg-apfs.git \
    8c7ae9ddabaf992ea75c849b0c0cfd408cc1725d
make -C "$WORK/libdmg-apfs" -j3 CFLAGS="-O2 -DHAVE_BZIP2" \
    LDLIBS="-lz -lbz2 -ljson-c" >/dev/null

# ---------------------------------------------------------------- contents
ROOT="$WORK/root"
mkdir -p "$ROOT"
printf 'Hello from bloodwalk real sample.\nSecond line.\n' > "$ROOT/hello.txt"
for _ in $(seq 1 40); do
    printf 'line of repeated text for compression 0123456789\n'
done > "$ROOT/repeat.txt"
mkdir "$ROOT/sub"
printf 'Nested note with distinct content 1234567890.\n' > "$ROOT/sub/notes.txt"
ln -s hello.txt "$ROOT/link.txt"
find "$ROOT" -exec touch -h -d '2020-01-01 00:00:00 UTC' {} +

# ---------------------------------------------------------------- CAB (gcab)
(
    cd "$ROOT"
    gcab -c "$OUT/cab_uncompressed.cab" hello.txt repeat.txt sub/notes.txt
    gcab -c -z "$OUT/cab_mszip.cab" hello.txt repeat.txt sub/notes.txt
    gcab -c -z -n "$OUT/cab_mszip_nopath.cab" hello.txt repeat.txt sub/notes.txt
)

# ---------------------------------------------------------------- YAFFS
# mkyaffs2image writes the root's children in directory order. The parser's
# spare-size probe looks for a header at block 2, so the first child must be a
# non-empty regular file; these checks guard the expected order.
(
    cd "$WORK/yaffs2/utils"
    ./mkyaffs2image "$ROOT" "$OUT/yaffs_le_2048_64.img" >/dev/null
    ./mkyaffs2image "$ROOT" "$OUT/yaffs_be_2048_64.img" convert >/dev/null
)
python3 - "$OUT" <<'EOF'
import sys
out = sys.argv[1]
le = open(out + "/yaffs_le_2048_64.img", "rb").read(10)
be = open(out + "/yaffs_be_2048_64.img", "rb").read(10)
assert le == b"\x01\x00\x00\x00\x01\x00\x00\x00\xff\xff", le
assert be == b"\x00\x00\x00\x01\x00\x00\x00\x01\xff\xff", be
EOF

# ---------------------------------------------------------------- UBI
(
    cd "$WORK"
    mkfs.ubifs -q -r "$ROOT" -m 512 -e 31744 -c 32 \
        -U 00000000-0000-0000-0000-000000000001 -o "$WORK/ubifs_512.img"
    cat > "$WORK/ubinize.cfg" <<'EOF'
[ubifs]
mode=ubi
image=ubifs_512.img
vol_id=0
vol_type=dynamic
vol_name=rootfs
vol_flags=autoresize
EOF
    ubinize -o "$OUT/ubi_m512_p32k.img" -m 512 -p 32768 -s 512 -Q 1 \
        "$WORK/ubinize.cfg" 2>/dev/null
    mkfs.ubifs -q -r "$ROOT" -m 2048 -e 28672 -c 24 \
        -U 00000000-0000-0000-0000-000000000002 -o "$WORK/ubifs_2048.img"
    cat > "$WORK/ubinize.cfg" <<'EOF'
[ubifs]
mode=ubi
image=ubifs_2048.img
vol_id=0
vol_type=dynamic
vol_name=rootfs
vol_flags=autoresize
EOF
    ubinize -o "$OUT/ubi_m2048_p32k.img" -m 2048 -p 32768 -s 2048 -Q 2 \
        "$WORK/ubinize.cfg" 2>/dev/null
)

# ---------------------------------------------------------------- SquashFS v4 BE
MKSQ="$WORK/sasquatch/squashfs-tools/mksquashfs"
"$MKSQ" "$ROOT" "$OUT/squashfs_v4be_gzip.sqsh" -noappend -no-xattrs \
    -comp gzip -all-time 0 -mkfs-time 0 >/dev/null
"$MKSQ" "$ROOT" "$OUT/squashfs_v4be_xz.sqsh" -noappend -no-xattrs \
    -comp xz -all-time 0 -mkfs-time 0 >/dev/null

# ---------------------------------------------------------------- DMG (UDIF)
APFS="$WORK/libdmg-apfs/build/apfs-tool"
rm -f "$WORK/apfs.raw"
"$APFS" "$WORK/apfs.raw" create 4m -n RealSample -e >/dev/null
"$APFS" "$WORK/apfs.raw" addall "$ROOT" / >/dev/null
for c in zlib lzfse bzip2; do
    "$APFS" "$WORK/apfs.raw" dmg "$OUT/dmg_$c.dmg" -c "$c"
done

# ---------------------------------------------------------------- Linux kernels
# Real compressed kernel from a distribution file (Tiny Core Linux 12.x).
curl -fsSL http://tinycorelinux.net/12.x/x86_64/release/distribution_files/vmlinuz64 \
    -o "$OUT/linux_kernel_tinycore12_vmlinuz64.bin"
echo 'a043f35066ea07588f42bbc2a653230888274d67a42bfc6da5dd894ee50a3667  '"$OUT/linux_kernel_tinycore12_vmlinuz64.bin" | sha256sum -c --quiet

# Smallest real compressed kernel: Linux 6.12 tinyconfig with KALLSYMS and frame
# pointers (needed by vmlinux-to-elf's prologue-based architecture guess).
mkdir -p "$WORK/kbuild"
cd "$WORK/kbuild"
curl -fsSL https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz -o linux-6.12.tar.xz
echo 'b1a2562be56e42afb3f8489d4c2a7ac472ac23098f1ef1c1e40da601f54625eb  linux-6.12.tar.xz' | sha256sum -c --quiet
tar -xf linux-6.12.tar.xz
cd linux-6.12
make -s ARCH=x86_64 tinyconfig
scripts/config --enable KALLSYMS --enable PRINTK --enable KERNEL_GZIP \
    --disable KERNEL_XZ --disable MODULES --enable FRAME_POINTER \
    --enable UNWINDER_FRAME_POINTER --disable UNWINDER_GUESS
make -s ARCH=x86_64 olddefconfig
KBUILD_BUILD_USER=root KBUILD_BUILD_HOST=bloodwalk KBUILD_BUILD_VERSION=1 \
    KBUILD_BUILD_TIMESTAMP="Thu Jan  1 00:00:00 UTC 1970" \
    make -s -j3 ARCH=x86_64 bzImage
cp arch/x86/boot/bzImage "$OUT/linux_kernel_tinyconfig_6.12_bzImage.bin"
objcopy -O binary arch/x86/boot/compressed/vmlinux.bin "$WORK/kernel_raw.bin"
gzip -9 -n -c "$WORK/kernel_raw.bin" > "$OUT/linux_kernel_tinyconfig_6.12_raw.bin.gz"

chmod 644 "$OUT"/*
ls -l "$OUT"
