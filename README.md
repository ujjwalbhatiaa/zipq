# zipq

Inspect a ZIP archive **without extracting it** — entry counts, sizes,
compression, duplicates, encrypted entries, symlinks, and unsafe paths.

The unsafe-path check is the point: an entry named `../../etc/cron.d/x` or
`/etc/passwd` (the "zip-slip" pattern) escapes the extraction directory in
naive unzip code. zipq flags those, plus Windows drive paths and
backslash traversal, before anything touches your disk. Nothing is ever
extracted, so pointing it at an untrusted archive is safe.

Dependency-free Python (standard library only), Python 3.8+.

## Usage

```bash
python3 zipq.py release.zip            # summary
python3 zipq.py -l release.zip         # summary + every entry
python3 zipq.py --verify release.zip   # also read entries, check CRC32s
python3 zipq.py --check release.zip    # exit 1 if problems are found (CI)
python3 zipq.py --json release.zip     # machine-readable output
```

Example:

```
$ python3 zipq.py -l release.zip
release.zip: 3 entries (2 files, 1 directories)
  uncompressed: 1204 bytes   compressed: 25 bytes
  largest file: docs/guide.md (1100 bytes)
  extensions: .txt x1, .md x1
         104           6  deflated  notes.txt
        1100          17  deflated  docs/guide.md
           0           2  deflated  docs/
  no problems found
```

With a hostile entry, `--check` fails the build:

```
$ python3 zipq.py --check suspicious.zip
suspicious.zip: 2 entries (2 files, 0 directories)
  ...
  problems:
    - unsafe path '../evil.txt': parent-directory traversal (..)
$ echo $?
1
```

Exit codes: `0` clean (or no `--check`), `1` problems under `--check`,
`2` missing file / not a ZIP.

## What counts as a problem

- Unsafe paths: absolute, `..` traversal (either slash direction),
  Windows drive paths, empty names, NUL bytes
- Duplicate entry names (later entries silently overwrite earlier ones)
- Symlink entries (Unix file-type bits in the external attributes)
- Encrypted entries
- CRC32 mismatch, when `--verify` is given

## Tests

```bash
python3 -m unittest discover -s tests -v
```

22 tests covering path safety, duplicates, symlinks, CRC verification,
JSON output, and exit codes. Archives are built in temp files by the
tests themselves — no fixtures to download.

## Author

Ujjwal Bhatia. MIT licensed — see `LICENSE`.
