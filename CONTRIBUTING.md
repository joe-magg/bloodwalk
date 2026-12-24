# Working on bloodwalk

bloodwalk aims to give the same results as Binwalk 3.1.0. A bug report is most
useful with the file, or a small part of it, and what each program prints. A new
signature or option that Binwalk 3.1.0 lacks would break that aim, so it has to
wait until a Binwalk release has it.

## Building

Needs Clang 18 or newer, Git, a CPU no older than Intel Haswell or AMD Zen, and
[Blood](https://github.com/anomalyco/blood) 0.0.22. To install it in `~/.blood`:

    curl -fsSL -o /tmp/blood.sh https://github.com/anomalyco/blood/raw/v0.0.22/tools/install/install.sh
    sh /tmp/blood.sh --version 0.0.22
    export PATH="$HOME/.blood/bin:$PATH"

Another version of Blood downloads this one by itself when it is run here. If it
refuses because this one is too old, run `export BLOOD_TOOLCHAIN=0.0.22`. If Clang
has another name, such as `clang-19` on Debian 12, set `BLOOD_CC=clang-19`. Then:

    blood pkg fetch    # once
    blood build --release bloodwalk.main -o bloodwalk

`./build_release.sh` needs only Docker or Podman. It writes to `dist/` an archive
with a static binary for any x86-64 CPU. Compared with a normal build, scanning
takes about 10% more instructions.

## Before you commit

    blood check .
    blood test .
    tests/t zip        # the formats you changed, compared with Binwalk 3.1.0

`tests/README.md` lists what these need.

Do not extract files inside the repository: `blood` refuses to run while
`extractions/` contains a symbolic link.

## Adding a signature

A signature has magic bytes, which are searched for, and a parser, which decides
whether a match is real. This one finds a made-up FooBar header: the magic bytes,
then the size of the data as a 32-bit little-endian number, then the data.

`src/signatures/foobar.blood`:

```blood
namespace bloodwalk

priv const FOOBAR_MAGIC: [u8; 4] = b"FoBr"
priv const FOOBAR_HEADER_SIZE: u64 = 8

pub fn sig_foobar_magics() -> Vec<Magic> {
    let t: Vec<Magic> = Vec.new<Magic>()
    t.push(mk_magic("foobar", FOOBAR_MAGIC.to_vec()))
    t
}

pub fn sig_foobar_parse(data: [u8], off: u64) -> Option<Hit> {
    let .Some(data_size) = get_u32le(data, off + 4u64) else { return .None }
    let size: u64 = FOOBAR_HEADER_SIZE + data_size
    if data_size == 0u64 || !has_bytes(data, off, size) { return .None }
    .Some(Hit {
        name: "foobar",
        offset: off,
        size: size,
        description: "FooBar file, total size: ${size} bytes",
        confidence: CONF_MED,
    })
}
```

Then register it:

- `src/scan.blood`: add it to `magic_table`, in the same place as in Binwalk's
  `magic.rs`, and to `parse_sig`.
- `src/signature_list.blood`: add it to `signature_list_entries`, for `-L`.
- `tests/formats.toml`: name its samples. A script in `tests/samples/` should
  generate some, including damaged ones that must be rejected.
- `tests/foobar_tests.blood`: its unit tests.

About parsers:

- `off` is where the magic bytes are, which may not be where the file starts.
  Return the start in `Hit.offset`.
- Input is untrusted. Read it with the functions in `src/reader.blood`, which
  check bounds. Arithmetic that overflows stops the program.
- After a hit of `CONF_MED` or more, the scan continues at its end, so a wrong
  size hides what follows. Use `size: 0` if the size is unknown.
- Use `mk_short_magic` for magic bytes too short to search for everywhere. They
  are only compared at one offset, unless `-a` is given.
- A parser that reads through a lot of data should take `input: std.ReadMap` and
  release what it has read; see `src/pages.blood`.

## Adding an extractor

If a program can extract the format, add its command to `external_tool` in
`src/extractors/external.blood`, and the program to `dependencies/`:

```blood
        "foobar" => .Some(ExternalTool { command: "unfoobar", extension: "bin", args: ["-x", CARVED] }),
```

`CARVED` stands for the file with the extracted data. The program runs in the
output directory.

Otherwise write one in `src/extractors/foobar.blood`:

```blood
namespace bloodwalk

pub fn ext_foobar(input: std.ReadMap, off: u64, outdir: str) -> ExtrResult needs { std.sys.Fs } {
    let .Some(hit) = sig_foobar_parse(input.view_of(), off) else { return extr_result(false, 0u64) }
    let ok: bool = carve_input(outdir, "foobar.bin", input, off + FOOBAR_HEADER_SIZE, hit.size - FOOBAR_HEADER_SIZE)
    extr_result(ok, hit.size)
}
```

and add it to `has_internal_extractor` and `extract_sig` in `src/extract.blood`.
Write files only with `carve_input` and the functions in `src/chroot.blood`: they
keep file names from the input inside `outdir`.
