# Dependencies

There are two ways to get the external tools: a container image that has bloodwalk
and all of them, or installing them on your system.

## Container

From the top of the repository:

    sudo ./build_docker.sh
    sudo docker run --rm -t -v "$PWD":/analysis bloodwalk -eM firmware.bin

The image works in `/analysis` as user 1000; add `-u 1001`, for example, to write
files as another user. On systems with SELinux, such as Fedora, write
`/analysis:Z`, which relabels the directory for the container.

Podman needs no `sudo`, but one more option. If Docker is installed too, choose
Podman with `ENGINE=podman`:

    ENGINE=podman ./build_docker.sh
    podman run --rm -t --userns=keep-id -v "$PWD":/analysis:Z bloodwalk -eM firmware.bin

## On your system

bloodwalk runs the same external tools as Binwalk 3.1.0 to extract many formats.
These scripts install them. They follow Binwalk's own, with exact versions
pinned, a dead download link replaced, and a newer `sasquatch` that unpacks more
vendor images. Downloads are checked against known checksums.

    sudo dependencies/ubuntu.sh

- `ubuntu.sh` installs everything, including what `pip.sh` and `src.sh` do. It is
  tested on Ubuntu 24.04, and also works on Debian 12 if `contrib` and `non-free`
  are enabled in its package sources, for `unrar`. On Ubuntu 22.04 it does not
  install `vmlinux-to-elf`.
- `pip.sh` installs the tools written in Python, system-wide.
- `src.sh` builds or downloads tools that Ubuntu does not package. It needs a
  compiler and the libraries that `ubuntu.sh` installs.

They do not install Blood, which is only needed to build bloodwalk.
