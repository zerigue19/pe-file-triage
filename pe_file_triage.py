#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pe-file-triage — static triage tool for PE/EXE/DLL files.

Developer: Zeraig Amine
License: MIT

Safety principles:
- The tool never executes the target file and makes no network connections.
- Python standard library only.
- Streaming hashes, a maximum file size, and limits on the number of sections,
  imported libraries and functions, and string length, so memory cannot be
  exhausted by a file crafted for that purpose.
- Notable imports are indicators for manual review, not a verdict that the file is malicious.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Optional, Sequence

__version__ = "1.0.0"
DEVELOPER = "Zeraig Amine"
PROGRAM_NAME = "pe-file-triage"

DEFAULT_MAX_SIZE_BYTES = 512 * 1024 * 1024  # 512 MiB
_HASH_CHUNK_SIZE = 1024 * 1024
_MAX_PE_HEADER_OFFSET = 16 * 1024 * 1024
_MAX_SECTIONS = 96  # Maximum allowed by the PE specification
_MAX_IMPORT_LIBRARIES = 256
_MAX_IMPORT_FUNCTIONS_PER_LIBRARY = 4096
_MAX_IMPORT_FUNCTIONS_TOTAL = 20000
_MAX_STRING_LENGTH = 512
_HIGH_ENTROPY_THRESHOLD = 7.2

_MACHINE_NAMES = {
    0x014C: "x86 (I386)",
    0x8664: "x64 (AMD64)",
    0xAA64: "ARM64",
    0x01C0: "ARM",
    0x01C4: "ARMNT",
    0x0200: "IA64",
    0x0EBC: "EBC",
    0x0166: "MIPS",
    0x01A2: "SH3",
    0x01A6: "SH4",
    0x01F0: "PowerPC",
}

_SUBSYSTEM_NAMES = {
    0: "Unknown",
    1: "Native",
    2: "Windows GUI",
    3: "Windows Console",
    5: "OS/2 Console",
    7: "POSIX Console",
    9: "Windows CE GUI",
    10: "EFI Application",
    11: "EFI Boot Service Driver",
    12: "EFI Runtime Driver",
    13: "EFI ROM",
    14: "Xbox",
    16: "Windows Boot Application",
}

_DLL_CHARACTERISTIC_NAMES = {
    0x0020: "HIGH_ENTROPY_VA",
    0x0040: "DYNAMIC_BASE (ASLR)",
    0x0080: "FORCE_INTEGRITY",
    0x0100: "NX_COMPAT (DEP)",
    0x0200: "NO_ISOLATION",
    0x0400: "NO_SEH",
    0x0800: "NO_BIND",
    0x1000: "APPCONTAINER",
    0x2000: "WDM_DRIVER",
    0x4000: "GUARD_CF (Control Flow Guard)",
    0x8000: "TERMINAL_SERVER_AWARE",
}

_DATA_DIRECTORY_NAMES = [
    "Export Table",
    "Import Table",
    "Resource Table",
    "Exception Table",
    "Certificate Table",
    "Base Relocation Table",
    "Debug",
    "Architecture",
    "Global Pointer",
    "TLS Table",
    "Load Configuration Table",
    "Bound Import Table",
    "Import Address Table",
    "Delay Import Descriptor",
    "CLR Runtime Header",
    "Reserved",
]

# Names of known sensitive/notable functions. Their presence is only an
# indicator worth manual review; many legitimate programs use them
# (installers, system tools, browsers...). Keys have no A/W suffix; a function
# is matched as-is first, then with the A/W suffix stripped.
_NOTABLE_IMPORTS = {
    # Injection into other processes
    "VirtualAllocEx": "Allocates memory in another process (possible injection)",
    "WriteProcessMemory": "Writes to another process's memory (possible injection)",
    "ReadProcessMemory": "Reads another process's memory",
    "CreateRemoteThread": "Creates a thread in another process (possible injection)",
    "NtCreateThreadEx": "Creates a thread in another process (possible injection)",
    "QueueUserAPC": "Queues an APC into a thread of another process",
    "SetWindowsHookEx": "Installs a system hook (monitoring/injection)",
    "OpenProcess": "Opens a handle to another process",
    "VirtualProtectEx": "Changes memory protection in another process",
    # Command/program execution
    "WinExec": "Executes an external program",
    "ShellExecute": "Executes/opens via the shell",
    "ShellExecuteEx": "Executes/opens via the shell",
    "CreateProcess": "Creates a new process",
    "CreateProcessAsUser": "Creates a process in another user's context",
    # Network and downloading
    "URLDownloadToFile": "Downloads a file from a URL",
    "InternetOpen": "Opens an Internet session (WinINet)",
    "InternetOpenUrl": "Opens a URL via WinINet",
    "InternetReadFile": "Reads data from the Internet",
    "HttpSendRequest": "Sends an HTTP request",
    "WinHttpOpen": "Opens a WinHTTP session",
    "WinHttpSendRequest": "Sends a request via WinHTTP",
    "WSAStartup": "Initializes network sockets (Winsock)",
    "socket": "Creates a network socket",
    "connect": "Outbound network connection",
    # Cryptography
    "CryptEncrypt": "Encrypts data (CryptoAPI)",
    "CryptDecrypt": "Decrypts data (CryptoAPI)",
    "BCryptEncrypt": "Encrypts data (CNG)",
    "BCryptDecrypt": "Decrypts data (CNG)",
    # Dynamic loading and hiding
    "LoadLibrary": "Loads a library dynamically",
    "LoadLibraryEx": "Loads a library dynamically",
    "GetProcAddress": "Resolves a function address dynamically",
    "VirtualAlloc": "Allocates memory (sometimes used for unpacking)",
    "VirtualProtect": "Changes memory protection (sometimes used for unpacking)",
    # Anti-analysis/debugging
    "IsDebuggerPresent": "Detects a debugger",
    "CheckRemoteDebuggerPresent": "Detects a debugger",
    "NtQueryInformationProcess": "Queries process information (used for debugger detection)",
    "OutputDebugString": "Debug output (sometimes used for debugger detection)",
    # Persistence and system modification
    "RegSetValueEx": "Writes a registry value (possible persistence)",
    "RegCreateKeyEx": "Creates a registry key",
    "CreateService": "Creates a system service (possible persistence)",
    "StartService": "Starts a system service",
    "AdjustTokenPrivileges": "Adjusts access token privileges",
    "OpenProcessToken": "Opens a process access token",
    # Input/screen monitoring
    "GetAsyncKeyState": "Monitors keystrokes (possible keylogging)",
    "GetKeyboardState": "Monitors keyboard state",
    "BitBlt": "Copies screen pixels (possible screen capture)",
    "GetClipboardData": "Reads the clipboard",
}


class PeTriageError(Exception):
    """Expected error while analyzing a file (not a PE, truncated, too large, ...)."""


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte for in-memory data (0..8)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    return _entropy_from_counts(counts, len(data))


def _entropy_from_counts(counts: Sequence[int], total: int) -> float:
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def hash_file(path: str | Path, chunk_size: int = _HASH_CHUNK_SIZE) -> dict[str, str]:
    """SHA256/SHA1/MD5 hashes in a single streaming pass, without loading the whole file."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be greater than zero")
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    return {"sha256": sha256.hexdigest(), "sha1": sha1.hexdigest(), "md5": md5.hexdigest()}


def notable_import_category(function_name: str) -> Optional[str]:
    """Category of a function if it is notable, otherwise None. The A/W suffix is also tried."""
    if function_name in _NOTABLE_IMPORTS:
        return _NOTABLE_IMPORTS[function_name]
    if len(function_name) > 1 and function_name[-1] in ("A", "W"):
        return _NOTABLE_IMPORTS.get(function_name[:-1])
    return None


def _read_at(handle: BinaryIO, offset: int, size: int) -> bytes:
    """Read up to size bytes at a given offset; may return fewer at end of file."""
    if offset < 0 or size < 0:
        return b""
    handle.seek(offset)
    return handle.read(size)


def _read_exact_at(handle: BinaryIO, offset: int, size: int, what: str) -> bytes:
    data = _read_at(handle, offset, size)
    if len(data) != size:
        raise PeTriageError(f"File is truncated: could not read the full {what}")
    return data


def _read_c_string(handle: BinaryIO, offset: int, max_length: int = _MAX_STRING_LENGTH) -> Optional[str]:
    """Read a NUL-terminated ASCII string with a maximum length. None on failure."""
    raw = _read_at(handle, offset, max_length)
    if not raw:
        return None
    end = raw.find(b"\x00")
    if end == -1:
        end = len(raw)
    text = raw[:end].decode("ascii", errors="replace").strip()
    if not text or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    return text


def _rva_to_offset(rva: int, sections: list[dict[str, Any]], size_of_headers: int, file_size: int) -> Optional[int]:
    """Convert an RVA to a file offset, or None if it does not map to file data."""
    if rva < 0:
        return None
    if rva < size_of_headers:
        return rva if rva < file_size else None
    for section in sections:
        start = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if start <= rva < start + span:
            delta = rva - start
            if delta >= section["raw_size"]:
                return None  # Virtual-only part (BSS) with no data in the file
            offset = section["raw_offset"] + delta
            return offset if offset < file_size else None
    return None


def _section_entropy(handle: BinaryIO, raw_offset: int, raw_size: int, file_size: int) -> float:
    """Section entropy, streamed in chunks over the part actually present in the file."""
    if raw_size <= 0 or raw_offset >= file_size:
        return 0.0
    remaining = min(raw_size, file_size - raw_offset)
    counts = [0] * 256
    handle.seek(raw_offset)
    while remaining > 0:
        chunk = handle.read(min(_HASH_CHUNK_SIZE, remaining))
        if not chunk:
            break
        for byte in chunk:
            counts[byte] += 1
        remaining -= len(chunk)
    total = sum(counts)
    return _entropy_from_counts(counts, total)


def _parse_imports(
    handle: BinaryIO,
    import_rva: int,
    sections: list[dict[str, Any]],
    size_of_headers: int,
    file_size: int,
    is_64bit: bool,
    warnings: list[str],
) -> list[dict[str, Any]]:
    """Parse the import directory with strict count limits."""
    imports: list[dict[str, Any]] = []
    if import_rva == 0:
        return imports
    descriptor_offset = _rva_to_offset(import_rva, sections, size_of_headers, file_size)
    if descriptor_offset is None:
        warnings.append("Import table points outside the file data; left unparsed")
        return imports

    thunk_size = 8 if is_64bit else 4
    ordinal_flag = 1 << (63 if is_64bit else 31)
    thunk_format = "<Q" if is_64bit else "<I"
    total_functions = 0

    for index in range(_MAX_IMPORT_LIBRARIES):
        raw = _read_at(handle, descriptor_offset + index * 20, 20)
        if len(raw) != 20:
            warnings.append("Import table is truncated before its natural end")
            break
        original_first_thunk, _stamp, _forwarder, name_rva, first_thunk = struct.unpack("<IIIII", raw)
        if original_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break  # All-zero descriptor = end of table

        library_name = None
        name_offset = _rva_to_offset(name_rva, sections, size_of_headers, file_size) if name_rva else None
        if name_offset is not None:
            library_name = _read_c_string(handle, name_offset)
        if library_name is None:
            library_name = "<unreadable library name>"
            warnings.append("Could not read the name of one imported library")

        functions: list[str] = []
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = (
            _rva_to_offset(thunk_rva, sections, size_of_headers, file_size) if thunk_rva else None
        )
        if thunk_offset is None:
            warnings.append(f"Function table of library {library_name} is outside the file data; left unparsed")
        else:
            for entry_index in range(_MAX_IMPORT_FUNCTIONS_PER_LIBRARY):
                if total_functions >= _MAX_IMPORT_FUNCTIONS_TOTAL:
                    warnings.append("Imported function count reached the maximum allowed; parsing stopped at this limit")
                    break
                entry_raw = _read_at(handle, thunk_offset + entry_index * thunk_size, thunk_size)
                if len(entry_raw) != thunk_size:
                    warnings.append(f"Function table of library {library_name} is truncated")
                    break
                (entry_value,) = struct.unpack(thunk_format, entry_raw)
                if entry_value == 0:
                    break
                total_functions += 1
                if entry_value & ordinal_flag:
                    functions.append(f"Ordinal#{entry_value & 0xFFFF}")
                    continue
                hint_name_offset = _rva_to_offset(
                    entry_value & 0x7FFFFFFF, sections, size_of_headers, file_size
                )
                function_name = None
                if hint_name_offset is not None:
                    # First two bytes are the hint, then the function name
                    function_name = _read_c_string(handle, hint_name_offset + 2)
                functions.append(function_name if function_name else "<unreadable function name>")
            else:
                warnings.append(
                    f"Functions of library {library_name} reached the per-library maximum"
                )
        imports.append({"library": library_name, "functions": functions})
    else:
        warnings.append("Imported library count reached the maximum allowed; parsing stopped at this limit")
    return imports


def parse_pe(path: str | Path) -> dict[str, Any]:
    """
    Parse the PE structure of one file and return a JSON-serializable dict.

    Raises PeTriageError if the file is not a PE valid enough to parse,
    and OSError if it cannot be read. The file is never executed.
    """
    file_path = Path(path)
    file_size = file_path.stat().st_size
    warnings: list[str] = []

    with open(file_path, "rb") as handle:
        dos_header = _read_at(handle, 0, 64)
        if len(dos_header) < 64 or dos_header[:2] != b"MZ":
            raise PeTriageError("Not a PE file: no MZ header at the start")
        (pe_offset,) = struct.unpack_from("<i", dos_header, 0x3C)
        if pe_offset < 64 or pe_offset > _MAX_PE_HEADER_OFFSET:
            raise PeTriageError(f"Not a valid PE file: unreasonable PE header offset ({pe_offset})")
        if pe_offset + 24 > file_size:
            raise PeTriageError("File is truncated: PE header is beyond the end of the file")

        signature = _read_exact_at(handle, pe_offset, 4, "PE signature")
        if signature != b"PE\x00\x00":
            raise PeTriageError("Not a PE file: PE\\0\\0 signature not found")

        coff = _read_exact_at(handle, pe_offset + 4, 20, "COFF header")
        (
            machine,
            section_count,
            timestamp_raw,
            _symbol_table,
            _symbol_count,
            optional_header_size,
            characteristics,
        ) = struct.unpack("<HHIIIHH", coff)

        if section_count > _MAX_SECTIONS:
            raise PeTriageError(f"Unreasonable section count ({section_count}); parsing refused")
        if optional_header_size == 0:
            raise PeTriageError("No optional header; this looks like an object file, not an executable")

        optional_offset = pe_offset + 24
        optional = _read_exact_at(handle, optional_offset, optional_header_size, "optional header")
        if len(optional) < 2:
            raise PeTriageError("Optional header is too short")
        (magic,) = struct.unpack_from("<H", optional, 0)
        if magic == 0x10B:
            pe_format, is_64bit = "PE32", False
            min_optional_size, directories_offset, number_of_dirs_offset = 96, 96, 92
        elif magic == 0x20B:
            pe_format, is_64bit = "PE32+", True
            min_optional_size, directories_offset, number_of_dirs_offset = 112, 112, 108
        elif magic == 0x107:
            raise PeTriageError("ROM image format is not supported by this tool")
        else:
            raise PeTriageError(f"Unknown magic value in the optional header: 0x{magic:04X}")
        if optional_header_size < min_optional_size:
            raise PeTriageError("Optional header is shorter than the minimum for its format")

        (entry_point_rva,) = struct.unpack_from("<I", optional, 16)
        if is_64bit:
            (image_base,) = struct.unpack_from("<Q", optional, 24)
        else:
            (image_base,) = struct.unpack_from("<I", optional, 28)
        (size_of_image,) = struct.unpack_from("<I", optional, 56)
        (size_of_headers,) = struct.unpack_from("<I", optional, 60)
        (subsystem_code,) = struct.unpack_from("<H", optional, 68)
        (dll_characteristics,) = struct.unpack_from("<H", optional, 70)
        (declared_directories,) = struct.unpack_from("<I", optional, number_of_dirs_offset)

        available_directories = (optional_header_size - directories_offset) // 8
        directory_count = max(0, min(declared_directories, 16, available_directories))
        directories: list[tuple[int, int]] = []
        for dir_index in range(directory_count):
            dir_rva, dir_size = struct.unpack_from(
                "<II", optional, directories_offset + dir_index * 8
            )
            directories.append((dir_rva, dir_size))
        while len(directories) < 16:
            directories.append((0, 0))

        # --- Sections ---
        section_table_offset = optional_offset + optional_header_size
        sections: list[dict[str, Any]] = []
        for section_index in range(section_count):
            raw_section = _read_exact_at(
                handle, section_table_offset + section_index * 40, 40, f"header of section {section_index + 1}"
            )
            name = raw_section[:8].split(b"\x00")[0].decode("ascii", errors="replace").strip()
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
                "<IIII", raw_section, 8
            )
            (section_characteristics,) = struct.unpack_from("<I", raw_section, 36)
            truncated = raw_size > 0 and raw_offset + raw_size > file_size
            if truncated:
                warnings.append(f"Section {name or section_index + 1} is truncated: its data extends beyond the end of the file")
            entropy = _section_entropy(handle, raw_offset, raw_size, file_size)
            if raw_size > 0 and entropy >= _HIGH_ENTROPY_THRESHOLD:
                warnings.append(
                    f"Section {name or section_index + 1} has high entropy ({entropy:.2f}); "
                    "this may indicate packing/compression/encryption, and can also be normal for compressed data"
                )
            sections.append(
                {
                    "name": name if name else f"<section {section_index + 1}>",
                    "virtual_address": virtual_address,
                    "virtual_size": virtual_size,
                    "raw_offset": raw_offset,
                    "raw_size": raw_size,
                    "entropy": round(entropy, 4),
                    "characteristics": section_characteristics,
                    "truncated": truncated,
                }
            )
        if section_count == 0:
            warnings.append("The file has no sections; an unusual structure for an executable")

        # --- Imports ---
        import_rva, _import_size = directories[1]
        imports = _parse_imports(
            handle, import_rva, sections, size_of_headers, file_size, is_64bit, warnings
        )
        notable: list[dict[str, str]] = []
        for library in imports:
            for function_name in library["functions"]:
                category = notable_import_category(function_name)
                if category is not None:
                    notable.append(
                        {
                            "library": library["library"],
                            "function": function_name,
                            "category": category,
                        }
                    )

        # --- Authenticode signature: certificate table presence only ---
        # Note: the "RVA" value in this entry is actually a file offset, not an RVA.
        cert_offset, cert_size = directories[4]
        cert_present = cert_offset > 0 and cert_size > 0
        cert_valid_range = bool(
            cert_present and cert_size >= 8 and cert_offset + cert_size <= file_size
        )
        if cert_present and not cert_valid_range:
            warnings.append("Certificate table (Authenticode) is present but its range is outside the file or too short")
        if not cert_present:
            warnings.append("No Authenticode certificate table; the file is unsigned (or its signature was removed)")

        # --- Overlay: data after the last section, excluding the certificate table ---
        header_end = section_table_offset + section_count * 40
        claimed_data_end = max([size_of_headers, header_end] + [
            section["raw_offset"] + section["raw_size"]
            for section in sections
            if section["raw_size"] > 0
        ])
        overlay_offset = min(claimed_data_end, file_size)
        overlay_size = file_size - overlay_offset
        if cert_valid_range and cert_offset >= overlay_offset:
            overlap_start = max(cert_offset, overlay_offset)
            overlap_end = min(cert_offset + cert_size, file_size)
            if overlap_end > overlap_start:
                overlay_size -= overlap_end - overlap_start
        overlay_size = max(0, overlay_size)
        if overlay_size > 0:
            warnings.append(
                f"An overlay of {overlay_size} bytes exists after the end of the sections "
                "(it may be legitimate appended data such as a self-extracting archive, and may be worth inspecting)"
            )

    timestamp_utc: Optional[str] = None
    if timestamp_raw:
        try:
            moment = datetime.fromtimestamp(timestamp_raw, tz=timezone.utc)
            if 1970 <= moment.year <= 2100:
                timestamp_utc = moment.strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            timestamp_utc = None
    if timestamp_raw == 0:
        warnings.append("Header timestamp is zero; common in reproducible builds")

    non_empty_directories = [
        {
            "name": _DATA_DIRECTORY_NAMES[i],
            "rva_or_file_offset": directories[i][0],
            "size": directories[i][1],
        }
        for i in range(16)
        if directories[i][0] != 0 or directories[i][1] != 0
    ]

    return {
        "format": pe_format,
        "type": "DLL" if characteristics & 0x2000 else "EXE",
        "machine_code": machine,
        "architecture": _MACHINE_NAMES.get(machine, f"Unknown (0x{machine:04X})"),
        "characteristics": characteristics,
        "timestamp_raw": timestamp_raw,
        "timestamp_utc": timestamp_utc,
        "entry_point_rva": entry_point_rva,
        "image_base": image_base,
        "size_of_image": size_of_image,
        "size_of_headers": size_of_headers,
        "subsystem_code": subsystem_code,
        "subsystem": _SUBSYSTEM_NAMES.get(subsystem_code, f"Unknown ({subsystem_code})"),
        "dll_characteristics": [
            name for flag, name in sorted(_DLL_CHARACTERISTIC_NAMES.items())
            if dll_characteristics & flag
        ],
        "section_count": section_count,
        "sections": sections,
        "imports": imports,
        "notable_imports": notable,
        "authenticode": {
            "present": cert_present,
            "offset": cert_offset if cert_present else None,
            "size": cert_size if cert_present else None,
            "valid_range": cert_valid_range,
            "note": "Checks only for the presence of the certificate table; does not cryptographically verify the signature or the signer identity",
        },
        "overlay": {
            "present": overlay_size > 0,
            "offset": overlay_offset if overlay_size > 0 else None,
            "size_bytes": overlay_size,
        },
        "data_directories": non_empty_directories,
        "warnings": warnings,
    }


def analyze_file(path: str | Path, max_size_bytes: int = DEFAULT_MAX_SIZE_BYTES) -> dict[str, Any]:
    """
    Analyze one file and return a uniform result that raises no expected
    exceptions: on any failure (missing, over the size limit, not a PE, ...)
    the error field is filled and hashes remain present whenever computable.
    """
    file_path = Path(path)
    result: dict[str, Any] = {
        "file": str(file_path),
        "file_name": file_path.name,
        "size_bytes": None,
        "hashes": None,
        "is_pe": False,
        "error": None,
        "pe": None,
    }
    try:
        if not file_path.is_file():
            result["error"] = "File does not exist or is not a regular file"
            return result
        size = file_path.stat().st_size
        result["size_bytes"] = size
        if size > max_size_bytes:
            result["error"] = (
                f"File size ({size} bytes) exceeds the maximum allowed size "
                f"({max_size_bytes} bytes); raise the limit with --max-size-mb if you are sure"
            )
            return result
        result["hashes"] = hash_file(file_path)
        result["pe"] = parse_pe(file_path)
        result["is_pe"] = True
    except PeTriageError as exc:
        result["error"] = str(exc)
    except OSError as exc:
        result["error"] = f"Error reading the file: {exc}"
    return result


def analyze_files(
    paths: Iterable[str | Path], max_size_bytes: int = DEFAULT_MAX_SIZE_BYTES
) -> list[dict[str, Any]]:
    """Analyze several files; one file failing does not stop the rest."""
    return [analyze_file(path, max_size_bytes=max_size_bytes) for path in paths]


def _format_size(size_bytes: Optional[int]) -> str:
    if size_bytes is None:
        return "unknown"
    if size_bytes < 1024:
        return f"{size_bytes} bytes"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes} bytes ({size_bytes / 1024:.1f} KiB)"
    return f"{size_bytes} bytes ({size_bytes / (1024 * 1024):.2f} MiB)"


def render_text_report(results: Sequence[dict[str, Any]]) -> str:
    """English text report for analysis results."""
    lines: list[str] = [
        f"=== {PROGRAM_NAME} {__version__} — static triage for PE files ===",
        f"Developer: {DEVELOPER}",
        "Note: static analysis only; the target file is never executed. Notable indicators are not a verdict that the file is malicious.",
        "",
    ]
    for position, result in enumerate(results):
        if position:
            lines.append("-" * 70)
        lines.append(f"File: {result['file']}")
        lines.append(f"Size: {_format_size(result['size_bytes'])}")
        hashes = result.get("hashes")
        if hashes:
            lines.append(f"SHA256: {hashes['sha256']}")
            lines.append(f"SHA1  : {hashes['sha1']}")
            lines.append(f"MD5   : {hashes['md5']}")
        if result.get("error"):
            lines.append(f"Result: could not be parsed as a PE file — {result['error']}")
            lines.append("")
            continue

        pe = result["pe"]
        lines.append(f"Type: {pe['type']} | Format: {pe['format']} | Architecture: {pe['architecture']}")
        lines.append(
            f"Entry point (RVA): 0x{pe['entry_point_rva']:X} | "
            f"Image base: 0x{pe['image_base']:X} | Subsystem: {pe['subsystem']}"
        )
        lines.append(
            "Header timestamp: "
            + (pe["timestamp_utc"] if pe["timestamp_utc"] else f"raw={pe['timestamp_raw']} (cannot be displayed as a date)")
        )
        if pe["dll_characteristics"]:
            lines.append("Protection flags (DllCharacteristics): " + ", ".join(pe["dll_characteristics"]))
        else:
            lines.append("Protection flags (DllCharacteristics): none declared (no ASLR/NX/CFG)")

        auth = pe["authenticode"]
        if auth["present"]:
            state = "range within file" if auth["valid_range"] else "invalid range"
            lines.append(
                f"Authenticode signature: certificate table present at offset {auth['offset']} "
                f"with size {auth['size']} bytes ({state}). {auth['note']}."
            )
        else:
            lines.append("Authenticode signature: not present (file is unsigned)")

        overlay = pe["overlay"]
        if overlay["present"]:
            lines.append(
                f"Overlay: present, {overlay['size_bytes']} bytes starting at offset {overlay['offset']} "
                "(after the end of the sections, excluding the certificate table)"
            )
        else:
            lines.append("Overlay: none")

        lines.append(f"Sections ({pe['section_count']}):")
        if pe["sections"]:
            lines.append("  Name         RVA        Virtual size   Raw size    Entropy")
            for section in pe["sections"]:
                marker = "  [truncated]" if section["truncated"] else ""
                lines.append(
                    f"  {section['name']:<12} 0x{section['virtual_address']:08X} "
                    f"{section['virtual_size']:>12} {section['raw_size']:>12} "
                    f"{section['entropy']:>10.2f}{marker}"
                )
        else:
            lines.append("  (no sections)")

        total_functions = sum(len(lib["functions"]) for lib in pe["imports"])
        library_word = "library" if len(pe["imports"]) == 1 else "libraries"
        function_word = "function" if total_functions == 1 else "functions"
        lines.append(
            f"Imported libraries ({len(pe['imports'])} {library_word}, "
            f"{total_functions} {function_word}):"
        )
        if pe["imports"]:
            for library in pe["imports"]:
                functions = library["functions"]
                preview = ", ".join(functions[:12])
                if len(functions) > 12:
                    preview += f" ... (+{len(functions) - 12} more; full list in JSON)"
                lines.append(f"  {library['library']} ({len(functions)}): {preview if preview else '(no readable functions)'}")
        else:
            lines.append("  (no readable imports)")

        lines.append(f"Notable imports ({len(pe['notable_imports'])}) — indicators for manual review, not a verdict:")
        if pe["notable_imports"]:
            for item in pe["notable_imports"]:
                lines.append(f"  ! {item['library']} -> {item['function']}: {item['category']}")
        else:
            lines.append("  (none from the known list)")

        if pe["warnings"]:
            lines.append("Warnings:")
            for warning in pe["warnings"]:
                lines.append(f"  * {warning}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM_NAME,
        description=(
            "Static triage for PE/EXE/DLL files: hashes, architecture, "
            "sections and entropy, overlay, Authenticode signature presence, and notable imports. "
            "The target file is never executed and there are no network connections."
        ),
        epilog=(
            f"Developer: {DEVELOPER} | Examples: {PROGRAM_NAME} app.exe | "
            f"{PROGRAM_NAME} --json a.exe b.dll | {PROGRAM_NAME} --json --out report.json app.exe | "
            "Exit code: 0 if every file parsed as PE, 1 if any file failed."
        ),
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="one or more PE files (EXE/DLL)")
    parser.add_argument("--json", action="store_true", help="output JSON instead of the text report")
    parser.add_argument("--out", metavar="PATH", help="write the report to a file instead of printing it")
    parser.add_argument(
        "--max-size-mb",
        type=int,
        default=DEFAULT_MAX_SIZE_BYTES // (1024 * 1024),
        metavar="MB",
        help="maximum size of each file in mebibytes (default: 512)",
    )
    parser.add_argument("--version", action="version", version=f"{PROGRAM_NAME} {__version__} — {DEVELOPER}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    # On Windows the console encoding may not be UTF-8; request UTF-8 explicitly.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass

    parser = build_argument_parser()
    args = parser.parse_args(argv)
    if args.max_size_mb <= 0 or args.max_size_mb > 4096:
        parser.error("--max-size-mb must be between 1 and 4096")

    results = analyze_files(args.files, max_size_bytes=args.max_size_mb * 1024 * 1024)

    if args.json:
        payload: Any = results[0] if len(results) == 1 else results
        report = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    else:
        report = render_text_report(results)

    if args.out:
        try:
            Path(args.out).write_text(report, encoding="utf-8", newline="\n")
        except OSError as exc:
            print(f"Error: could not write the report to {args.out}: {exc}", file=sys.stderr)
            return 1
        print(f"Report written to: {args.out}")
    else:
        sys.stdout.write(report)

    return 0 if all(result["is_pe"] and not result["error"] for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
