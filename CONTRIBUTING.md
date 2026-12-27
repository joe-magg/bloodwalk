# Working on bloodwalk

bloodwalk aims to give the same results as Binwalk's development version, at
commit 2671397. A bug report is most
useful with the file, or a small part of it, and what each program prints. A new
signature or option that Binwalk lacks would break that aim, so it has to wait until
Binwalk has it.

## Building

Needs Clang 18 or newer, Git, a CPU no older than Intel Haswell or AMD Zen, and
[Blood](https://github.com/anomalyco/blood) 0.0.23. To install it in `~/.blood`:

    curl -fsSL -o /tmp/blood.sh https://github.com/anomalyco/blood/raw/v0.0.23/tools/install/install.sh
    sh /tmp/blood.sh --version 0.0.23
    export PATH="$HOME/.blood/bin:$PATH"

Another version of Blood downloads this one by itself when it is run here. If it
refuses because this one is too old, run `export BLOOD_TOOLCHAIN=0.0.23`. If Clang
has another name, such as `clang-19` on Debian 12, set `BLOOD_CC=clang-19`. Then:

    blood pkg fetch    # once
    blood build --release bloodwalk.main -o bloodwalk

`./build_release.sh` needs only Docker or Podman. It writes to `dist/` an archive
with a static binary for any x86-64 CPU. Compared with a normal build, scanning
takes about 10% more instructions.

## Before you commit

    blood check .
    blood test .
    tests/t zip        # the formats you changed, compared with Binwalk

`tests/t` needs Binwalk itself: see `tests/README.md`. If you do not have it, say so
in the pull request.

Do not extract files inside the repository: `blood` refuses to run while
`extractions/` contains a symbolic link.

## Adding a signature

A signature has magic bytes, which are searched for, and a parser, which decides
whether a match is real. This one finds a made-up FooBar header: the magic bytes,
then the size of the data as a 32-bit little-endian number, then the data.

The parser goes into `src/signatures/foobar.blood`:

```blood
namespace bloodwalk

priv const FOOBAR_HEADER_SIZE: u64 = 8

pub fn sig_foobar_parse(data: [u8], off: u64) -> Option<Found> {
    let header = bytes_at(data, off, FOOBAR_HEADER_SIZE)?
    let data_size = u32le(header, 4)
    let size = FOOBAR_HEADER_SIZE + data_size
    if data_size == 0 || !has_bytes(data, off, size) { return .None }
    .Some(Found {
        size: size,
        description: "FooBar file, total size: ${size} bytes",
        confidence: CONF_MED,
    })
}
```

Everything else about it is in `src/registry.blood`. Add `Foobar` to `enum Sig`, in the
same place as in Binwalk's `magic.rs`; its name for users will be `foobar`. The compiler
then asks for the rest, in `signature`:

```blood
        .Foobar => Signature { description: "FooBar file", magics: { => [b"FoBr"] }, parse: .Bytes(sig_foobar_parse), extractor: .None },
```

If it says `bounds_check` for `MAGICS`, the magic bytes have outgrown an array in
`src/ac.blood`: make it larger.

Then add tests:

- `tests/known.txt`: a small file that has one and a damaged one that must be
  rejected, with what Binwalk finds in them. `blood test .` tries many damaged
  copies of them as well.
- `tests/formats.toml`: name its samples. A script in `tests/samples/` should
  generate one for each decision in the parser, on both sides of each limit.
  No more than that: not the same decision again with other values, or inside other data.

About parsers:

- `off` is where the format starts. If the magic bytes are further in, say how far with
  `magic_at` in the registry. That they are there needs no check.
- Input is untrusted, and what goes out of bounds or overflows stops the program. Take
  the fixed part of a header with `bytes_at`, which checks that it is there, and read its
  fields at constant offsets. If a position comes from the input, use `has_bytes`,
  `bytes_at` or the `get_` functions of `src/reader.blood`.
- After a hit of `CONF_MED` or more, the scan continues at its end, so a wrong
  size hides what follows. Use `size: 0` if the size is unknown.
- Magic bytes must be at least 2 bytes. If they are too short to search for everywhere,
  add `only_at_start: true`: they are then only tried at the start of a file, unless `-a` is given.
- A parser that reads through a lot of data should take `input: std.ReadMap`, release
  what it has read (see `src/pages.blood`), and be registered as `.Input`. One that would
  search the same data again for each match is a `.Memo`; see `src/scan_memo.blood`.
- One that decodes a compressed stream to check it is a `.Stream`, and has the extractor
  `.Output`: it passes the output on, so that nothing is decoded twice.

## Adding an extractor

If a program can extract the format, add it to `enum Tool` and `external_tool` in
`src/extractors/external.blood`, and to `dependencies/`. The signature then has
`extractor: .Tool(.Unfoobar)`.

```blood
        .Unfoobar => ExternalTool { command: "unfoobar", extension: "bin", args: ["-x", CARVED] },
```

`CARVED` stands for the file with the extracted data. The program runs in the
output directory.

If extracting only means saving pieces of the input, the parser lists them, and the
signature has `extractor: .Parts`:

```blood
    parts: [Part { name: "foobar.bin", offset: off + 16, size: size - 16 }],
```

Otherwise write one in `src/extractors/foobar.blood`:

```blood
namespace bloodwalk

pub fn ext_foobar(input: std.ReadMap, off: u64, outdir: str) -> ExtrResult needs { std.sys.Fs } {
    let .Some(size) = get_u32le(input.view_of(), off + 4) else { return extr_result(false, 0) }
    let ok = write_file_under(outdir, "foobar.bin", foobar_decoded(input, off, size))
    extr_result(ok, size)
}
```

and add it to `enum BuiltIn` and `extract_built_in` in `src/extract.blood`. The signature
then has `extractor: .BuiltIn(.Foobar)`.
Write files only with the functions in `src/chroot.blood`: they
keep file names from the input inside `outdir`.
