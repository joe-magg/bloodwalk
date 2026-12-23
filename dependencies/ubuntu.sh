#!/bin/bash
# Install every external tool on Ubuntu or a similar system. Run as root.
set -euo pipefail
here=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)

export DEBIAN_FRONTEND=noninteractive TZ=Etc/UTC
apt-get update
apt-get -y install \
    build-essential \
    cabextract \
    curl \
    device-tree-compiler \
    git \
    libbz2-dev \
    liblz4-dev \
    liblzo2-dev \
    libssl-dev \
    libucl-dev \
    lz4 \
    lzop \
    p7zip-full \
    python3-dev \
    python3-pip \
    sleuthkit \
    tar \
    unrar \
    unyaffs \
    unzip \
    xz-utils \
    zlib1g-dev \
    zstd

deb=$(mktemp --suffix=.deb)
curl -fsSL -o "$deb" "https://github.com/onekey-sec/sasquatch/releases/download/sasquatch-v4.5.1-6/sasquatch_1.0_$(dpkg --print-architecture).deb"
chmod 644 "$deb"
apt-get -y install "$deb"
rm "$deb"

"$here/pip.sh"
"$here/src.sh"
