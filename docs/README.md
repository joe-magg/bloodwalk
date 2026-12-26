# Differences from Binwalk

bloodwalk 0.2.0 follows Binwalk's development version of August 2026
([commit 2671397](https://github.com/ReFirmLabs/binwalk/commit/2671397)), which calls
itself 3.1.1 but was never released. It recognises the same files, takes the same
options and returns the same exit codes, except for what this table lists.

| | Binwalk | bloodwalk |
|---|---|---|
| Order of results | can change from run to run | always the same |
| Two equally good matches in one place | picks one at random | always picks the same one |
| Recursive extraction (`-M`) | can miss some files | reports everything |
| JSON log that already exists | is added to, which gives invalid JSON | is replaced |
| Some damaged files | runs forever or crashes | skips or rejects them |
| A header that claims an impossibly large size | hides everything after it | is skipped |
| XZ data, and ZIP files without a directory, in the second half of a file | can be missed or cut short | are found |
| bzip2 data that expands a lot | can be missed (3.1.0 finds it) | is found |
| A symbolic link where the link to the input file should go | is kept, so another file may be scanned | is replaced |
| File cut short while being scanned | unaffected, because it works on a copy in memory | crashes, because large files are not loaded into memory |

## Coming from Binwalk 3.1.0 or bloodwalk 0.1.0

Binwalk's development version is different, and bloodwalk with it:

- The output directory is set with `-d` instead of `-C`.
- `-E` opens the graph in your browser, which loads the drawing code from the internet.
  `-E --png FILE` saves an image instead, and needs neither.
- `-c` saves every part of a file, recognised or not, and `-s` reads from standard input.
- There are 26 more signatures, and encrypted D-Link firmware is decrypted.
- Some formats are extracted with other programs than before: see `bloodwalk -L`.
