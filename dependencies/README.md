# Dependencies

bloodwalk runs the same external tools as Binwalk 3.1.0 to extract many formats.
These scripts install them. They follow Binwalk's own, with exact versions
pinned, a dead download link replaced, and a newer `sasquatch` that unpacks more
vendor images.

    sudo dependencies/ubuntu.sh

- `ubuntu.sh` installs everything, including what `pip.sh` and `src.sh` do. It is
  tested on Ubuntu 24.04, and may work on other Debian-based systems.
- `pip.sh` installs the tools written in Python, system-wide.
- `src.sh` builds or downloads tools that Ubuntu does not package. It needs a
  compiler and the libraries that `ubuntu.sh` installs.

They do not install Blood, which is only needed to build bloodwalk.
