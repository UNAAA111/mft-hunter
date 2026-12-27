# mft-hunter

Parse an NTFS `$MFT` file, rebuild every path, and flag files that someone tried to hide.
One Python file, no dependencies, Python 3.11 or newer.

The `$MFT` records every file on an NTFS volume, often including deleted ones. It also stores timestamps twice: once in `$STANDARD_INFORMATION`, which any program can change, and once in `$FILE_NAME`, which only Windows updates. Comparing the two reveals many timestomping tools.

## Try it

```
python make_sample.py sample.mft
python mft_hunter.py sample.mft --csv timeline.csv --bodyfile body.txt --json findings.json
```

```
Records: 11  files: 6  directories: 4  deleted: 1  damaged: 1

[HIGH  ] double-extension       /Users/Public/Downloads/invoice.pdf.exe
         invoice.pdf.exe
[HIGH  ] executable-in-ads      /Users/Public/readme.txt
         Stream 'payload' starts with an MZ header (62 bytes)
[HIGH  ] timestomp              /Users/Public/svch0st.exe
         $SI created 2019-12-07T09:09:00.000000Z is before $FN created 2026-03-10T22:41:07.765432Z and has no sub-second part
[MEDIUM] deleted-executable     /Users/Public/Downloads/cleaner.bat (deleted)
         Deleted from a user-writable folder
[MEDIUM] downloaded-executable  /Users/Public/Downloads/invoice.pdf.exe
         From the internet: http://files.example.test/invoice.pdf.exe
```

For a real case, extract the `$MFT` from an image first, for example with The Sleuth Kit: `icat -o <partition offset> image.dd 0 > mft.bin`

## What it checks

| Rule | Meaning |
|---|---|
| `timestomp` | `$SI` creation time is earlier than `$FN`, and is rounded to a whole second or belongs to an executable |
| `executable-in-ads` | A program is hidden in an alternate data stream |
| `double-extension` | Names such as `invoice.pdf.exe` |
| `bidi-character` | Unicode characters that reverse how a name is displayed |
| `downloaded-executable` | Mark of the Web shows an internet download, with its URL when recorded |
| `deleted-executable` | A script or program was deleted from a user-writable folder |

It also undoes NTFS fixups, merges extension records, and compares sequence numbers so that a deleted file is not placed under a folder that has since been reused.

## Limits

- Findings are leads. Installers and archive tools also create old `$SI` times.
- Attribute lists stored outside the MFT, `$UsnJrnl` and `$LogFile` are not read.
- The tests use a synthetic `$MFT`. Compare results with a second tool before relying on them in a real case.

## Tests

`python -m unittest`

## License

[MIT](LICENSE)
