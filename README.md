# pe-file-triage

A static triage tool for PE/EXE/DLL files — English text report or JSON.
Developer: **Zeraig Amine** · Version 1.0.0 · MIT License · Python 3 (standard library only, no dependencies)

> **Safety first:** the tool never executes the target file and makes no
> network connections. It only reads the structure. Notable imports, high
> entropy, and an overlay are **indicators for manual review, not a verdict**
> that the file is malicious; many legitimate programs use the same functions.

## What it does

- **SHA256 / SHA1 / MD5** hashes, streamed without loading the whole file into memory.
- PE analysis: type (EXE/DLL), format (PE32/PE32+), architecture
  (x86/x64/ARM64 and more), entry point, image base, subsystem, timestamp,
  and protection flags (ASLR/NX/CFG from DllCharacteristics).
- Sections: name, RVA, sizes, and per-section **Shannon entropy**, with a
  warning for a truncated section or high entropy (≥ 7.2).
- **Overlay**: the size and offset of data after the end of the sections
  (excluding the certificate table).
- **Authenticode**: presence and range of the certificate table in the data
  directories — presence only, with no cryptographic verification of the
  signature or the signer's identity.
- Imported libraries and their functions, with **notable imports** from a
  known list flagged and categorized (for example `VirtualAllocEx`,
  `WriteProcessMemory`, `CreateRemoteThread`, `URLDownloadToFile`, `WinExec`,
  `ShellExecute`, `InternetOpen`, and `CryptEncrypt`).
- Safety limits: a maximum file size (512 MiB by default), limits on the
  number of sections, libraries, and functions and on string length, and
  clear English error messages. One file failing does not stop the rest
  from being analyzed.

## Usage

```text
python pe_file_triage.py app.exe
python pe_file_triage.py a.exe b.dll c.sys
python pe_file_triage.py --json app.exe
python pe_file_triage.py --json --out report.json app.exe
python pe_file_triage.py --out report.txt app.exe
python pe_file_triage.py --max-size-mb 1024 big-installer.exe
```

| Option | Meaning |
|---|---|
| `FILE ...` | One or more files |
| `--json` | Output JSON (an object for one file, a list for several) instead of the text report |
| `--out PATH` | Write the report to a file instead of printing it |
| `--max-size-mb MB` | Maximum size of each file (default 512, maximum 4096) |
| `--version` / `--help` | Version / help |

Exit code: `0` if every file parsed as PE, `1` if any file failed
(missing, over the size limit, or not a PE — its hashes are still shown
whenever possible).

On Windows, drag one or more files onto `pe-file-triage.bat` to analyze
them; the report stays visible until you press a key. Python 3 must be on
PATH (the `py` launcher is preferred when available).

## Tested real example

Actual output on a small synthetic PE file built programmatically in the
tests (one `.rdata` section, an import from KERNEL32.dll, and a 12-byte
overlay):

```text
$ python pe_file_triage.py sample.exe
=== pe-file-triage 1.0.0 — static triage for PE files ===
Developer: Zeraig Amine
Note: static analysis only; the target file is never executed. Notable indicators are not a verdict that the file is malicious.

File: sample.exe
Size: 1036 bytes (1.0 KiB)
SHA256: 288f74eef61d2b1172ce62bf9b8546d1f7f6858959c9a09370c467aae6fe8298
Type: EXE | Format: PE32+ | Architecture: x64 (AMD64)
Authenticode signature: not present (file is unsigned)
Overlay: present, 12 bytes starting at offset 1024 (after the end of the sections, excluding the certificate table)
Sections (1):
  .rdata       0x00001000          512          512       1.27
Imported libraries (1 library, 3 functions):
  KERNEL32.dll (3): VirtualAllocEx, CreateFileW, URLDownloadToFileW
Notable imports (2) — indicators for manual review, not a verdict:
  ! KERNEL32.dll -> VirtualAllocEx: Allocates memory in another process (possible injection)
  ! KERNEL32.dll -> URLDownloadToFileW: Downloads a file from a URL
```

(Excerpt of the full output; the complete report also adds SHA1/MD5, the
entry point, the timestamp, the protection flags, and warnings.)

A non-PE file is rejected clearly, with its hashes still shown and exit
code 1:

```text
$ python pe_file_triage.py pe_file_triage.py
Result: could not be parsed as a PE file — Not a PE file: no MZ header at the start
```

## Tests

```text
python -m unittest discover -s tests -v
```

15 tests, all passing at delivery. The tests build synthetic PE files
programmatically (MZ + PE + a section + a structurally real import table)
and cover: entropy, hashes with known values, EXE x64, DLL ARM64, and
PE32 x86, a certificate table with an overlay, high entropy, rejection of
non-PE, truncated, and empty files, the size limit, and the CLI in text
and JSON modes with `--out` and exit codes. No external executable is
needed.

## Explicit limits

- Static structural analysis only: no execution, no unpacking, no behavioral analysis.
- Authenticode: certificate table presence only; no verification of signature validity or chain of trust.
- Imports come from the static import table only; delay-load imports,
  exports, resources, and TLS are not parsed (their entries appear only in
  the data directories list in JSON).
- The notable-imports list is limited and known in advance; its absence
  does not mean the file is clean, and its presence does not mean the file
  is malicious. Packed files may show very few imports.
- The header timestamp can be forged and should not be relied on alone.

## Project structure

```text
pe-file-triage/
├── pe_file_triage.py          # The complete tool (CLI + PE parser)
├── pe-file-triage.bat         # Drag and drop on Windows
├── tests/
│   └── test_pe_file_triage.py # unittest tests with synthetic PE files
├── README.md
├── LICENSE                    # MIT — Zeraig Amine
└── .gitignore
```
