# bloodwalk

Rewrite of Binwalk firmware analysis tool in Blood.

Current release is [Binwalk](https://github.com/ReFirmLabs/binwalk) rewritten in
[Blood](https://github.com/anomalyco/blood), with the same options and results. It
follows Binwalk's development version of August 2026, which has more formats than its
last release, 3.1.0. On real firmware it is usually more than twice as fast, and it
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

Time, and highest memory use of any file in the test:

| | bloodwalk 0.2.0 | Binwalk, August 2026 |
|---|---|---|
| Scan 33 firmware images | 0.70 s, 31 MB | 1.91 s, 70 MB |
| Extract them (`-eM`) | 28.1 s, 36 MB | 85.0 s, 118 MB |
| Scan 3,013 small test files | 6.3 s, 19 MB | 15.5 s, 106 MB |
| Extract them (`-eM`) | 16.4 s, 24 MB | 34.8 s, 615 MB |
| Entropy graphs of the 3 largest images | 0.05 s, 6 MB | 0.13 s, 45 MB |
| Scan 1 GB of random data | 0.66 s, 6 MB | 6.1 s, 983 MB |
| Scan 1 GB of zeros | 0.07 s, 6 MB | 3.9 s, 983 MB |
| Scan a 10 MB gzip file | 0.06 s, 6 MB | 0.10 s, 16 MB |
| Scan a 6 MB XZ file | **0.29 s**, 18 MB | 0.26 s, 20 MB |
| Scan a 6 MB LZMA file | **0.28 s**, 18 MB | 0.25 s, 20 MB |
| Scan a 2 MB LZMA kernel | 0.09 s, 12 MB | 0.09 s, 16 MB |

*Ryzen 7 3700X, selection of 33 real firmware files, small test files synthetically generated (some damaged on purpose). Large files and images scored as median of 3 runs, small files ran once. Extraction time includes external tools for both. Binwalk is unmodified, built from commit 2671397. 2 damaged files are left out, because Binwalk crashed on them or was stopped after 20 seconds. bloodwalk finished all of them.*

**Where bloodwalk is slower:** scanning a single large LZMA or XZ stream, by about 10%.
Of the 33 images, one that is mostly LZMA took 2% longer to scan. Of the small test
files, 2 took over 10 ms longer to extract; the worst, made to unpack to 100 MB, took
0.2 s longer.

**Not compared:** a 10 MB bzip2 file, which takes bloodwalk 0.15 s. It decodes several
blocks at once, for which it needs 42 MB. This version of Binwalk does not recognise the
file, because of a bug that 3.1.0 did not have.

`tests/bench` makes these measurements, except those of 1 GB files. The results for
each file are in `tests/bench-results`. Additional tests, benchmarking, and reproduction of listed scores are welcomed.

## More

- [Differences from Binwalk][differences]: mostly bugs that bloodwalk does not have,
  and what changed since Binwalk 3.1.0 and bloodwalk 0.1.0.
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
