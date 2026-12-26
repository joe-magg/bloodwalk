#!/bin/bash
# Build bloodwalk-VERSION-linux-ARCH.tar.gz and its .sha256 file in dist/, with
# Docker or, if that is missing, Podman (ENGINE=podman chooses). The same commit
# always gives the same files.
set -euo pipefail
cd "$(dirname "$0")"
engine=${ENGINE:-$(command -v docker || command -v podman)} || { echo "needs docker or podman" >&2; exit 1; }

"$engine" build --target release -t bloodwalk-release "$@" .
work=$(mktemp -d)
box=$("$engine" create bloodwalk-release)
trap '"$engine" rm "$box" >/dev/null; rm -rf "$work"' EXIT
"$engine" cp "$box:/release" "$work/release"

version=$("$work/release/bloodwalk" --version | cut -d' ' -f2)
name=bloodwalk-$version-linux-$(uname -m)
mv "$work/release" "$work/$name"
chmod 755 "$work/$name" "$work/$name/bloodwalk"
chmod 644 "$work/$name"/*LICENSE*
mkdir -p dist
# Dated by the last change to what goes in, so that documentation does not matter.
changed=$(git log -1 --format=%ct -- src package.blood package.lock Dockerfile LICENSE LICENSE-binwalk LICENSE-delink build_release.sh)
tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@$changed" -cf - "$name" | gzip -9n > "dist/$name.tar.gz"
cd dist
sha256sum "$name.tar.gz" | tee "$name.tar.gz.sha256"
