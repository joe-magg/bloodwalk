# Differences from Binwalk 3.1.0

bloodwalk recognises the same files, takes the same options and returns the same
exit codes as Binwalk 3.1.0, except for what this table lists.

| | Binwalk 3.1.0 | bloodwalk |
|---|---|---|
| Order of results | can change from run to run | always the same |
| Two equally good matches in one place | picks one at random | always picks the same one |
| Recursive extraction (`-M`) | can miss some files | reports everything |
| JSON log | invalid with more than one file; added to if it already exists, also giving invalid JSON | always valid; replaced if it already exists |
| Some damaged files | runs forever or crashes | skips or rejects them |
| A header that claims an impossibly large size | hides everything after it | is skipped |
| Entropy graph (`-E`) | has a title and axis labels; values rounded to whole numbers | has no text; exact values |
| File cut short while being scanned | unaffected, because it works on a copy in memory | crashes, because large files are not loaded into memory |

Binwalk 3.1.0 (October 2024) is Binwalk's latest release; some of these are already fixed in its unreleased code.
