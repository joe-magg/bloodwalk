# bloodwalk

Rewrite of firmware analysis tool [Binwalk](https://github.com/ReFirmLabs/binwalk)
in [Blood](https://github.com/anomalyco/blood).

It follows Binwalk's upstream version ([last commit August 2026](https://github.com/ReFirmLabs/binwalk/commit/26713972e3f9f52dc37d4a421c4554b0bd9e82ef)). On real firmware it is usually more than twice as fast, and it
needs less memory.

    bloodwalk firmware.bin                 # scan
    bloodwalk -eM firmware.bin             # extract, and scan what was extracted
    bloodwalk -l log.json firmware.bin     # JSON log
    bloodwalk -E firmware.bin              # entropy graph, in the browser
    bloodwalk -E --png g.png firmware.bin  # or as an image
    bloodwalk -L                           # supported formats

**This is an experimental release in a new programming language in early pre-alpha. It may crash or produce incorrect results. Keep original files unchanged and verify important output.**

## Install

**Download:** the [latest release](https://github.com/joe-magg/bloodwalk/releases/latest)
runs on any 64-bit Intel or AMD Linux system.

**Extraction tools:** like Binwalk, bloodwalk extracts many formats with other
programs, such as `7zz` and `sasquatch`; `bloodwalk -L` lists them. Without them it
still scans everything, but cannot extract those formats. On Ubuntu 24.04, this
installs them all, from a clone of this repository:

    sudo dependencies/ubuntu.sh

**Container:** or, also from a clone, build an image that has everything, with
Docker or Podman:

    sudo ./build_docker.sh
    sudo docker run --rm -t -v "$PWD":/analysis bloodwalk -eM firmware.bin

See [dependencies][tools] for other systems, SELinux and Podman, and
[Contributing][contributing] to build from source.

## Speed and memory

| | bloodwalk 0.2.0 | Binwalk, August 2026 | |
|---|---|---|---|
| Scan a router image (6 MB) | 2 ms | 16 ms | 8 times as fast |
| Extract everything in it (`-eM`) | 0.22 s | 0.71 s | 3 times as fast |
| Scan an image with 634 compressed parts (38 MB) | 0.09 s | 0.30 s | 3 times as fast |
| Scan 1 GB of random data | 0.64 s, 6 MB of memory | 6.2 s, 960 MB | 10 times as fast |
| Scan a single LZMA file (6 MB) | **0.30 s** | 0.26 s | **slower** |

How much faster extraction is depends on the image, because other programs do much of the
work: over 33 real images it was from 1.5 to 7.7 times. The router image here is the one in
the middle.

*Ryzen 7 3700X, medians of at least 3 runs. The images are for a D-Link DIR-825 and a Synology BC500. Extraction time includes external tools for both. Binwalk is unmodified, built from commit 2671397.*

`tests/bench` makes these measurements in less than a minute. Additional tests, benchmarking, and reproduction of listed scores are welcomed.

## More

- [Differences from Binwalk][differences]: mostly bugs that bloodwalk does not have,
  and what changed since bloodwalk 0.1.0 (based on [Binwalk 3.1.0](https://github.com/ReFirmLabs/binwalk/releases/tag/v3.1.0), the last release).
- [Contributing][contributing]: building, and adding a format.
- [Tests][tests]: how bloodwalk is compared with Binwalk.

## License

MIT, see `LICENSE`. This is a port of Binwalk, whose MIT license and copyright
notice are in `LICENSE-binwalk`. Decryption is ported from delink, whose license is in
`LICENSE-delink`. In a release, `THIRD-PARTY-LICENSES.txt` has both, and those of Blood
and musl, parts of which are in the program.

[tools]: https://github.com/joe-magg/bloodwalk/blob/main/dependencies/README.md
[contributing]: https://github.com/joe-magg/bloodwalk/blob/main/CONTRIBUTING.md
[differences]: https://github.com/joe-magg/bloodwalk/blob/main/docs/README.md
[tests]: https://github.com/joe-magg/bloodwalk/blob/main/tests/README.md
