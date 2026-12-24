#!/bin/bash
# Build or download the tools that are not packaged, into /usr/local. Requires
# git, curl, unzip, a C compiler and the libraries listed in ubuntu.sh.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# checkout NAME URL COMMIT: fetch exactly that commit and enter it.
checkout() {
    git init -q "$work/$1"
    cd "$work/$1"
    git fetch -q --depth 1 "$2" "$3"
    git checkout -q FETCH_HEAD
}

checkout dumpifs https://github.com/askac/dumpifs b7bac90e8312eca2796f2003a52791899eb8dcd9
make dumpifs
install dumpifs /usr/local/bin/

checkout lzfse https://github.com/lzfse/lzfse e634ca58b4821d9f3d560cdc6df5dec02ffc93fd
make install

# Needs LZFSE, above.
checkout dmg2img https://github.com/Lekensteyn/dmg2img a3e413489ccdd05431401357bf21690536425012
make dmg2img HAVE_LZFSE=1
make install

mkdir "$work/srec"
cd "$work/srec"
curl -fsSL -o src.zip http://www.goffart.co.uk/s-record/download/srec_151_src.zip
echo "cf9f183738c9358eedbd12eda2721cda5b598cfb0e29525c44d1c41527ceab74  src.zip" | sha256sum -c --quiet
unzip -q src.zip
make
install srec2bin /usr/local/bin/

# The static 7-Zip, for APFS.
case $(uname -m) in
    x86_64) arch=x64 sum=9b3a2edf0644a2b00b0a39ab6843f426128e4a6f6f98c40f8c02a668e5b5b59b ;;
    aarch64) arch=arm64 sum=45f467562911ceb817a47f47a39451faaae8f8686caca7898d46f1c78043be33 ;;
    *) echo "no 7zzs for $(uname -m)" >&2; exit 1 ;;
esac
mkdir "$work/7z"
cd "$work/7z"
curl -fsSL -o 7z.tar.xz "https://github.com/ip7z/7zip/releases/download/24.08/7z2408-linux-$arch.tar.xz"
echo "$sum  7z.tar.xz" | sha256sum -c --quiet
tar -xJf 7z.tar.xz
install 7zzs /usr/local/bin/
