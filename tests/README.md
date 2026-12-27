# Tests

`blood test .` needs nothing else. It checks small files with known results
(`known.txt`), decoders and other shared code against their definitions, and that
damaged input never makes the program stop.

`tests/t` compares bloodwalk with the real Binwalk, one format at a time
(`tests/t zip`), for whatever your changes affect (`tests/t`), or in full
(`tests/t --all`). This is the test that counts: a new parser needs samples, not unit
tests. `tests/t -h` explains the checks. It needs:

- Linux and Python 3.11 or newer;
- Binwalk, built with `cargo build --release` from commit 2671397 after applying
  `tests/oracle.patch`, at `$BW_REF`. The patch fixes three bugs that would otherwise
  show up as differences: lost results, and ZIP and XZ data missed late in a file;
- a directory of samples, `$BW_SAMPLES`, which can be empty. Most samples are generated
  by the scripts in `tests/samples/` when they are needed; `tests/fetch` adds real files
  from their makers, and `tests/samples/real_tools.sh` some made with the original
  tools, for `real/`.

`env.sh` sets these up from a toolchain directory next to the repository.

`tests/bench BLOODWALK BINWALK` measures wall time on five representative workloads, in less
than a minute. Performance regressions are caught by the cost checks of `tests/t`, which count
instructions.

`tests/mutate zip` tests the tests, by mutation testing: it puts small bugs into the code of a
format, one at a time, and lists those that `tests/t` does not notice. Without a name it does
so in the lines that changed since `main`. Not every survivor needs a test, as some bugs change
nothing that matters. It needs `bwrap` (package `bubblewrap`).

A damaged file can make a program ask for all the memory there is, so `tests/t` limits
itself and every program it runs. Run anything else on such files as
`tests/limits.py COMMAND`, for the same limits.

| | |
|---|---|
| `known.txt`, `known_tests.blood` | small files and what Binwalk finds in them |
| `*_tests.blood` | unit tests of shared code |
| `t`, `harness.py`, `limits.py` | the comparison with Binwalk |
| `formats.toml` | which samples belong to which format |
| `good_tests.txt` | tests that caught a mistake, and which: never remove these |
| `samples/` | scripts that generate samples |
| `cli_cases.py` | command lines, output and logs |
| `cost.py`, `costs.json` | limits on instructions and memory |
| `bench` | the benchmark in the README |
| `mutate` | mutation testing |
