# bloodwalk

Finds the files hidden inside firmware and other binary images, and extracts them.
It is [Binwalk](https://github.com/ReFirmLabs/binwalk) 3.1.0 rewritten in
[Blood](https://github.com/anomalyco/blood), with the same options and results. On
real firmware it is usually more than twice as fast, and it needs less memory.

    bloodwalk firmware.bin                 # scan
    bloodwalk -eM firmware.bin             # extract, and scan what was extracted
    bloodwalk -l log.json firmware.bin     # JSON log
    bloodwalk -E firmware.bin              # entropy graph
    bloodwalk -L                           # supported formats

## Install

**Download:** the [latest release](https://github.com/joe-magg/bloodwalk/releases/latest)
runs on any 64-bit Intel or AMD Linux system.

**Extraction tools:** like Binwalk, bloodwalk extracts many formats with other
programs, such as `7z` and `sasquatch`; `bloodwalk -L` lists them. Without them it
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

| | bloodwalk | Binwalk 3.1.0 |
|---|---|---|
| Scan 33 firmware images | 0.68 s, 31 MB | 1.65 s, 72 MB |
| Extract them (`-eM`) | 22.5 s, 32 MB | 71.7 s, 117 MB |
| Scan 2,393 small test files | 6.8 s, 20 MB | 14.6 s, 25 MB |
| Extract them (`-eM`) | 13.4 s, 20 MB | 28.1 s, 617 MB |
| Entropy graphs of the 3 largest images | 0.14 s, 15 MB | 0.37 s, 60 MB |
| Scan 1 GB of random data | 0.75 s, 12 MB | 5.5 s, 1,032 MB |
| Scan 1 GB of zeros | 0.18 s, 12 MB | 3.9 s, 1,032 MB |
| Scan a 10 MB gzip file | 0.06 s, 7 MB | 0.09 s, 18 MB |
| Scan a 10 MB bzip2 file | 0.85 s, 12 MB | 0.93 s, 21 MB |
| Scan a 6 MB LZMA file | **0.30 s**, 19 MB | 0.25 s, 22 MB |
| Scan a 2 MB LZMA kernel | **0.10 s**, 13 MB | 0.09 s, 18 MB |

**Where bloodwalk is slower:** scanning LZMA data, by up to 20%. Firmware that is
mostly LZMA scans at about the same speed in both; one of the 33 images took 9%
longer. Of the small test files, 2 took slightly longer to scan and 8 to extract,
mostly UBI and JFFS2 images, by at most 20 ms.

**About these numbers:**

- They come from one computer (Ryzen 7 3700X, Fedora 44) and from files that we
  chose. Yours will differ.
- The images are real firmware, but most of the small files were made to test
  bloodwalk, and many are damaged on purpose.
- Extraction time includes the external tools, which are the same for both and
  usually take most of it. Memory does not include them.
- 10 damaged files are left out, because Binwalk crashed on them or was stopped after
  20 seconds. bloodwalk finished all of them.
- Images and large files are the median of 3 runs. Small files ran once.

`tests/bench` makes these measurements, except those of 1 GB files. The results for
each file are in `tests/bench-results`.

## More

- [Differences from Binwalk 3.1.0][differences]: mostly bugs that bloodwalk does not
  have.
- [Contributing][contributing]: building, and adding a format.
- [Tests][tests]: how bloodwalk is compared with Binwalk.

## License

MIT, see `LICENSE`. This is a port of Binwalk, whose MIT license and copyright
notice are in `LICENSE-binwalk`. In a release, `THIRD-PARTY-LICENSES.txt` has
it, and those of Blood and musl, parts of which are in the program.

[tools]: https://github.com/joe-magg/bloodwalk/blob/main/dependencies/README.md
[contributing]: https://github.com/joe-magg/bloodwalk/blob/main/CONTRIBUTING.md
[differences]: https://github.com/joe-magg/bloodwalk/blob/main/docs/README.md
[tests]: https://github.com/joe-magg/bloodwalk/blob/main/tests/README.md
