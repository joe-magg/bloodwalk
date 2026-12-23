#!/bin/bash
# Install the tools written in Python. Requires pip3 and git.
set -euo pipefail

# Ubuntu otherwise refuses to install packages system-wide.
export PIP_BREAK_SYSTEM_PACKAGES=1
pip3 install --no-cache-dir \
    uefi_firmware==1.17 \
    jefferson==0.4.8 \
    ubi-reader==0.8.16 \
    lz4==4.4.5 \
    zstandard==0.25.0 \
    git+https://github.com/clubby789/python-lzo@b4e39df74db03dde564df4510fce013640358659 \
    git+https://github.com/marin-m/vmlinux-to-elf@0f0b747dfbc68adbb1ee5491d28fab4c7fedc75a
