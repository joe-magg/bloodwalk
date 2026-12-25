#!/bin/bash
# Build the tools that the distribution does not package, into /usr/local.
# Requires git, make, a C compiler and the libraries listed in ubuntu.sh.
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
make CC=gcc dumpifs
install dumpifs /usr/local/bin/

checkout lzfse https://github.com/lzfse/lzfse e634ca58b4821d9f3d560cdc6df5dec02ffc93fd
make install

# Needs LZFSE, above.
checkout dmg2img https://github.com/Lekensteyn/dmg2img a3e413489ccdd05431401357bf21690536425012
make dmg2img HAVE_LZFSE=1
install dmg2img /usr/local/bin/
