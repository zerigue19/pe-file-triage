#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pe-file-triage — أداة فحص أولي ثابت (static triage) لملفات PE/EXE/DLL.

المطوّر: Zeraig Amine
الترخيص: MIT

مبادئ السلامة:
- لا تُشغّل الأداة الملف المستهدف أبداً، ولا تتصل بأي شبكة.
- مكتبة Python القياسية فقط.
- بصمات بالبث (streaming) وحدّ أقصى لحجم الملف وحدود لعدد الأقسام
  والمكتبات والدوال المستوردة وطول السلاسل النصية، حتى لا تُستنزف
  الذاكرة بملف مُعدّ خصيصاً لذلك.
- الواردات اللافتة مؤشرات للفحص اليدوي، وليست حكماً بأن الملف خبيث.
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
_MAX_SECTIONS = 96  # الحد الأقصى في مواصفة PE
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
    0: "غير معروف",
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

# أسماء دوال حساسة/لافتة معروفة. وجودها مؤشر يستحق النظر اليدوي فقط؛
# كثير من البرامج الشرعية تستخدمها (مثبّتات، أدوات نظام، متصفحات...).
# المفاتيح بلا لاحقة A/W؛ تُطابَق الدالة كما هي ثم بعد حذف لاحقة A/W.
_NOTABLE_IMPORTS = {
    # حقن في عمليات أخرى
    "VirtualAllocEx": "تخصيص ذاكرة في عملية أخرى (حقن محتمل)",
    "WriteProcessMemory": "كتابة في ذاكرة عملية أخرى (حقن محتمل)",
    "ReadProcessMemory": "قراءة ذاكرة عملية أخرى",
    "CreateRemoteThread": "إنشاء خيط في عملية أخرى (حقن محتمل)",
    "NtCreateThreadEx": "إنشاء خيط في عملية أخرى (حقن محتمل)",
    "QueueUserAPC": "حقن APC في خيط عملية أخرى",
    "SetWindowsHookEx": "تثبيت خطاف نظام (مراقبة/حقن)",
    "OpenProcess": "فتح مقبض لعملية أخرى",
    "VirtualProtectEx": "تغيير حماية ذاكرة عملية أخرى",
    # تنفيذ أوامر/برامج
    "WinExec": "تنفيذ برنامج خارجي",
    "ShellExecute": "تنفيذ/فتح عبر واجهة النظام",
    "ShellExecuteEx": "تنفيذ/فتح عبر واجهة النظام",
    "CreateProcess": "إنشاء عملية جديدة",
    "CreateProcessAsUser": "إنشاء عملية بسياق مستخدم آخر",
    # شبكة وتنزيل
    "URLDownloadToFile": "تنزيل ملف من رابط",
    "InternetOpen": "فتح جلسة إنترنت (WinINet)",
    "InternetOpenUrl": "فتح رابط عبر WinINet",
    "InternetReadFile": "قراءة بيانات من الإنترنت",
    "HttpSendRequest": "إرسال طلب HTTP",
    "WinHttpOpen": "فتح جلسة WinHTTP",
    "WinHttpSendRequest": "إرسال طلب عبر WinHTTP",
    "WSAStartup": "تهيئة مقابس الشبكة (Winsock)",
    "socket": "إنشاء مقبس شبكة",
    "connect": "اتصال شبكي صادر",
    # تشفير
    "CryptEncrypt": "تشفير بيانات (CryptoAPI)",
    "CryptDecrypt": "فك تشفير بيانات (CryptoAPI)",
    "BCryptEncrypt": "تشفير بيانات (CNG)",
    "BCryptDecrypt": "فك تشفير بيانات (CNG)",
    # تحميل ديناميكي وإخفاء
    "LoadLibrary": "تحميل مكتبة ديناميكياً",
    "LoadLibraryEx": "تحميل مكتبة ديناميكياً",
    "GetProcAddress": "حلّ عنوان دالة ديناميكياً",
    "VirtualAlloc": "تخصيص ذاكرة (يُستخدم أحياناً لفك التغليف)",
    "VirtualProtect": "تغيير حماية الذاكرة (يُستخدم أحياناً لفك التغليف)",
    # مكافحة تحليل/تصحيح
    "IsDebuggerPresent": "كشف وجود مصحّح أخطاء",
    "CheckRemoteDebuggerPresent": "كشف وجود مصحّح أخطاء",
    "NtQueryInformationProcess": "استعلام عن العملية (يُستخدم لكشف التصحيح)",
    "OutputDebugString": "إخراج تصحيحي (يُستخدم أحياناً لكشف المصحّح)",
    # استمرارية وتعديل نظام
    "RegSetValueEx": "كتابة قيمة في السجل (استمرارية محتملة)",
    "RegCreateKeyEx": "إنشاء مفتاح في السجل",
    "CreateService": "إنشاء خدمة نظام (استمرارية محتملة)",
    "StartService": "بدء خدمة نظام",
    "AdjustTokenPrivileges": "تعديل صلاحيات رمز الوصول",
    "OpenProcessToken": "فتح رمز وصول عملية",
    # مراقبة إدخال/شاشة
    "GetAsyncKeyState": "مراقبة ضغطات المفاتيح (تسجيل مفاتيح محتمل)",
    "GetKeyboardState": "مراقبة حالة لوحة المفاتيح",
    "BitBlt": "نسخ بكسلات الشاشة (التقاط شاشة محتمل)",
    "GetClipboardData": "قراءة الحافظة",
}


class PeTriageError(Exception):
    """خطأ متوقّع في فحص ملف (ليس PE، مقطوع، أكبر من الحد...)."""


def shannon_entropy(data: bytes) -> float:
    """إنتروبيا شانون بالبت/بايت لبيانات في الذاكرة (0..8)."""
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
    """بصمات SHA256/SHA1/MD5 بمرور واحد بالبث، دون تحميل الملف كاملاً."""
    if chunk_size <= 0:
        raise ValueError("chunk_size يجب أن يكون أكبر من صفر")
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
    """تصنيف الدالة إن كانت لافتة، وإلا None. تُجرَّب اللاحقة A/W أيضاً."""
    if function_name in _NOTABLE_IMPORTS:
        return _NOTABLE_IMPORTS[function_name]
    if len(function_name) > 1 and function_name[-1] in ("A", "W"):
        return _NOTABLE_IMPORTS.get(function_name[:-1])
    return None


def _read_at(handle: BinaryIO, offset: int, size: int) -> bytes:
    """قراءة حتى size بايت من موضع محدد؛ قد تعيد أقل عند نهاية الملف."""
    if offset < 0 or size < 0:
        return b""
    handle.seek(offset)
    return handle.read(size)


def _read_exact_at(handle: BinaryIO, offset: int, size: int, what: str) -> bytes:
    data = _read_at(handle, offset, size)
    if len(data) != size:
        raise PeTriageError(f"الملف مقطوع: تعذّرت قراءة {what} كاملة")
    return data


def _read_c_string(handle: BinaryIO, offset: int, max_length: int = _MAX_STRING_LENGTH) -> Optional[str]:
    """قراءة سلسلة ASCII منتهية بصفر، بحدّ أقصى للطول. None عند الفشل."""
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
    """تحويل RVA إلى إزاحة داخل الملف، أو None إن لم يقابل بيانات في الملف."""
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
                return None  # جزء افتراضي فقط (BSS) بلا بيانات في الملف
            offset = section["raw_offset"] + delta
            return offset if offset < file_size else None
    return None


def _section_entropy(handle: BinaryIO, raw_offset: int, raw_size: int, file_size: int) -> float:
    """إنتروبيا قسم بالبث على دفعات، على الجزء الموجود فعلاً في الملف."""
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
    """تحليل جدول الاستيراد (Import Directory) بحدود صارمة للعدد."""
    imports: list[dict[str, Any]] = []
    if import_rva == 0:
        return imports
    descriptor_offset = _rva_to_offset(import_rva, sections, size_of_headers, file_size)
    if descriptor_offset is None:
        warnings.append("جدول الاستيراد يشير إلى موضع خارج بيانات الملف؛ تُرك دون تحليل")
        return imports

    thunk_size = 8 if is_64bit else 4
    ordinal_flag = 1 << (63 if is_64bit else 31)
    thunk_format = "<Q" if is_64bit else "<I"
    total_functions = 0

    for index in range(_MAX_IMPORT_LIBRARIES):
        raw = _read_at(handle, descriptor_offset + index * 20, 20)
        if len(raw) != 20:
            warnings.append("جدول الاستيراد مقطوع قبل نهايته الطبيعية")
            break
        original_first_thunk, _stamp, _forwarder, name_rva, first_thunk = struct.unpack("<IIIII", raw)
        if original_first_thunk == 0 and name_rva == 0 and first_thunk == 0:
            break  # واصف صفري = نهاية الجدول

        library_name = None
        name_offset = _rva_to_offset(name_rva, sections, size_of_headers, file_size) if name_rva else None
        if name_offset is not None:
            library_name = _read_c_string(handle, name_offset)
        if library_name is None:
            library_name = "<اسم مكتبة غير قابل للقراءة>"
            warnings.append("تعذّرت قراءة اسم إحدى المكتبات المستوردة")

        functions: list[str] = []
        thunk_rva = original_first_thunk or first_thunk
        thunk_offset = (
            _rva_to_offset(thunk_rva, sections, size_of_headers, file_size) if thunk_rva else None
        )
        if thunk_offset is None:
            warnings.append(f"جدول دوال المكتبة {library_name} خارج بيانات الملف؛ تُرك دون تحليل")
        else:
            for entry_index in range(_MAX_IMPORT_FUNCTIONS_PER_LIBRARY):
                if total_functions >= _MAX_IMPORT_FUNCTIONS_TOTAL:
                    warnings.append("بلغ عدد الدوال المستوردة الحد الأقصى المسموح؛ أُوقف التحليل عند هذا الحد")
                    break
                entry_raw = _read_at(handle, thunk_offset + entry_index * thunk_size, thunk_size)
                if len(entry_raw) != thunk_size:
                    warnings.append(f"جدول دوال المكتبة {library_name} مقطوع")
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
                    # أول بايتين هما الـ hint، ثم اسم الدالة
                    function_name = _read_c_string(handle, hint_name_offset + 2)
                functions.append(function_name if function_name else "<اسم دالة غير قابل للقراءة>")
            else:
                warnings.append(
                    f"بلغت دوال المكتبة {library_name} الحد الأقصى المسموح لكل مكتبة"
                )
        imports.append({"library": library_name, "functions": functions})
    else:
        warnings.append("بلغ عدد المكتبات المستوردة الحد الأقصى المسموح؛ أُوقف التحليل عند هذا الحد")
    return imports


def parse_pe(path: str | Path) -> dict[str, Any]:
    """
    تحليل بنية PE لملف واحد وإرجاع قاموس قابل للتسلسل إلى JSON.

    يرفع PeTriageError إن لم يكن الملف PE صالحاً بما يكفي للتحليل،
    وOSError عند تعذّر القراءة. لا يُشغَّل الملف إطلاقاً.
    """
    file_path = Path(path)
    file_size = file_path.stat().st_size
    warnings: list[str] = []

    with open(file_path, "rb") as handle:
        dos_header = _read_at(handle, 0, 64)
        if len(dos_header) < 64 or dos_header[:2] != b"MZ":
            raise PeTriageError("ليس ملف PE: لا توجد ترويسة MZ في البداية")
        (pe_offset,) = struct.unpack_from("<i", dos_header, 0x3C)
        if pe_offset < 64 or pe_offset > _MAX_PE_HEADER_OFFSET:
            raise PeTriageError(f"ليس ملف PE صالحاً: إزاحة ترويسة PE غير معقولة ({pe_offset})")
        if pe_offset + 24 > file_size:
            raise PeTriageError("الملف مقطوع: ترويسة PE خارج حدود الملف")

        signature = _read_exact_at(handle, pe_offset, 4, "توقيع PE")
        if signature != b"PE\x00\x00":
            raise PeTriageError("ليس ملف PE: توقيع PE\\0\\0 غير موجود")

        coff = _read_exact_at(handle, pe_offset + 4, 20, "ترويسة COFF")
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
            raise PeTriageError(f"عدد الأقسام غير معقول ({section_count})؛ رُفض التحليل")
        if optional_header_size == 0:
            raise PeTriageError("لا توجد ترويسة اختيارية (Optional Header)؛ يبدو ملف كائنات لا ملفاً تنفيذياً")

        optional_offset = pe_offset + 24
        optional = _read_exact_at(handle, optional_offset, optional_header_size, "الترويسة الاختيارية")
        if len(optional) < 2:
            raise PeTriageError("الترويسة الاختيارية قصيرة جداً")
        (magic,) = struct.unpack_from("<H", optional, 0)
        if magic == 0x10B:
            pe_format, is_64bit = "PE32", False
            min_optional_size, directories_offset, number_of_dirs_offset = 96, 96, 92
        elif magic == 0x20B:
            pe_format, is_64bit = "PE32+", True
            min_optional_size, directories_offset, number_of_dirs_offset = 112, 112, 108
        elif magic == 0x107:
            raise PeTriageError("صيغة ROM image غير مدعومة في هذه الأداة")
        else:
            raise PeTriageError(f"قيمة Magic غير معروفة في الترويسة الاختيارية: 0x{magic:04X}")
        if optional_header_size < min_optional_size:
            raise PeTriageError("الترويسة الاختيارية أقصر من الحد الأدنى لصيغتها")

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

        # --- الأقسام ---
        section_table_offset = optional_offset + optional_header_size
        sections: list[dict[str, Any]] = []
        for section_index in range(section_count):
            raw_section = _read_exact_at(
                handle, section_table_offset + section_index * 40, 40, f"ترويسة القسم رقم {section_index + 1}"
            )
            name = raw_section[:8].split(b"\x00")[0].decode("ascii", errors="replace").strip()
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
                "<IIII", raw_section, 8
            )
            (section_characteristics,) = struct.unpack_from("<I", raw_section, 36)
            truncated = raw_size > 0 and raw_offset + raw_size > file_size
            if truncated:
                warnings.append(f"القسم {name or section_index + 1} مقطوع: بياناته تتجاوز نهاية الملف")
            entropy = _section_entropy(handle, raw_offset, raw_size, file_size)
            if raw_size > 0 and entropy >= _HIGH_ENTROPY_THRESHOLD:
                warnings.append(
                    f"إنتروبيا القسم {name or section_index + 1} مرتفعة ({entropy:.2f})؛ "
                    "قد يشير ذلك إلى تغليف/ضغط/تشفير، وقد يكون طبيعياً في بيانات مضغوطة"
                )
            sections.append(
                {
                    "name": name if name else f"<قسم {section_index + 1}>",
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
            warnings.append("لا توجد أقسام في الملف؛ بنية غير معتادة لملف تنفيذي")

        # --- الاستيرادات ---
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

        # --- توقيع Authenticode: وجود جدول الشهادات فقط ---
        # ملاحظة: قيمة "RVA" في هذا المدخل هي إزاحة ملف فعلياً، لا RVA.
        cert_offset, cert_size = directories[4]
        cert_present = cert_offset > 0 and cert_size > 0
        cert_valid_range = bool(
            cert_present and cert_size >= 8 and cert_offset + cert_size <= file_size
        )
        if cert_present and not cert_valid_range:
            warnings.append("جدول الشهادات (Authenticode) موجود لكن نطاقه خارج حدود الملف أو قصير جداً")
        if not cert_present:
            warnings.append("لا يوجد جدول شهادات Authenticode؛ الملف غير موقّع (أو أُزيل توقيعه)")

        # --- الـ overlay: بيانات بعد آخر قسم، باستثناء جدول الشهادات ---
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
                f"يوجد overlay بحجم {overlay_size} بايت بعد نهاية الأقسام "
                "(قد يكون بيانات مرفقة شرعية كأرشيف ذاتي الاستخراج، وقد يستحق الفحص)"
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
        warnings.append("الطابع الزمني في الترويسة صفر؛ شائع في البناءات القابلة لإعادة الإنتاج")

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
        "architecture": _MACHINE_NAMES.get(machine, f"غير معروفة (0x{machine:04X})"),
        "characteristics": characteristics,
        "timestamp_raw": timestamp_raw,
        "timestamp_utc": timestamp_utc,
        "entry_point_rva": entry_point_rva,
        "image_base": image_base,
        "size_of_image": size_of_image,
        "size_of_headers": size_of_headers,
        "subsystem_code": subsystem_code,
        "subsystem": _SUBSYSTEM_NAMES.get(subsystem_code, f"غير معروف ({subsystem_code})"),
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
            "note": "الفحص لوجود جدول الشهادات فقط؛ لا يتحقق من صحة التوقيع تشفيرياً ولا من هوية الموقّع",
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
    فحص ملف واحد وإرجاع نتيجة موحّدة لا ترفع استثناءات متوقّعة:
    عند أي فشل (غير موجود، أكبر من الحد، ليس PE...) يُملأ حقل error
    وتبقى البصمات موجودة متى أمكن حسابها.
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
            result["error"] = "الملف غير موجود أو ليس ملفاً عادياً"
            return result
        size = file_path.stat().st_size
        result["size_bytes"] = size
        if size > max_size_bytes:
            result["error"] = (
                f"حجم الملف ({size} بايت) يتجاوز الحد الأقصى المسموح "
                f"({max_size_bytes} بايت)؛ ارفع الحد بـ --max-size-mb إن كنت متأكداً"
            )
            return result
        result["hashes"] = hash_file(file_path)
        result["pe"] = parse_pe(file_path)
        result["is_pe"] = True
    except PeTriageError as exc:
        result["error"] = str(exc)
    except OSError as exc:
        result["error"] = f"خطأ في قراءة الملف: {exc}"
    return result


def analyze_files(
    paths: Iterable[str | Path], max_size_bytes: int = DEFAULT_MAX_SIZE_BYTES
) -> list[dict[str, Any]]:
    """فحص عدة ملفات؛ فشل ملف واحد لا يوقف الباقي."""
    return [analyze_file(path, max_size_bytes=max_size_bytes) for path in paths]


def _format_size(size_bytes: Optional[int]) -> str:
    if size_bytes is None:
        return "غير معروف"
    if size_bytes < 1024:
        return f"{size_bytes} بايت"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes} بايت ({size_bytes / 1024:.1f} KiB)"
    return f"{size_bytes} بايت ({size_bytes / (1024 * 1024):.2f} MiB)"


def render_text_report(results: Sequence[dict[str, Any]]) -> str:
    """تقرير نصي عربي لنتائج الفحص."""
    lines: list[str] = [
        f"=== {PROGRAM_NAME} {__version__} — فحص أولي ثابت لملفات PE ===",
        f"المطوّر: {DEVELOPER}",
        "ملاحظة: فحص ثابت فقط؛ لا يُشغَّل الملف المستهدف. المؤشرات اللافتة ليست حكماً بأن الملف خبيث.",
        "",
    ]
    for position, result in enumerate(results):
        if position:
            lines.append("-" * 70)
        lines.append(f"الملف: {result['file']}")
        lines.append(f"الحجم: {_format_size(result['size_bytes'])}")
        hashes = result.get("hashes")
        if hashes:
            lines.append(f"SHA256: {hashes['sha256']}")
            lines.append(f"SHA1  : {hashes['sha1']}")
            lines.append(f"MD5   : {hashes['md5']}")
        if result.get("error"):
            lines.append(f"النتيجة: تعذّر التحليل كملف PE — {result['error']}")
            lines.append("")
            continue

        pe = result["pe"]
        lines.append(f"النوع: {pe['type']} | الصيغة: {pe['format']} | المعمارية: {pe['architecture']}")
        lines.append(
            f"نقطة الدخول (RVA): 0x{pe['entry_point_rva']:X} | "
            f"قاعدة الصورة: 0x{pe['image_base']:X} | النظام الفرعي: {pe['subsystem']}"
        )
        lines.append(
            "الطابع الزمني للترويسة: "
            + (pe["timestamp_utc"] if pe["timestamp_utc"] else f"خام={pe['timestamp_raw']} (غير قابل للعرض كتاريخ)")
        )
        if pe["dll_characteristics"]:
            lines.append("خصائص الحماية (DllCharacteristics): " + "، ".join(pe["dll_characteristics"]))
        else:
            lines.append("خصائص الحماية (DllCharacteristics): لا شيء مُعلن (لا ASLR/NX/CFG)")

        auth = pe["authenticode"]
        if auth["present"]:
            state = "نطاقه داخل الملف" if auth["valid_range"] else "نطاقه غير صالح"
            lines.append(
                f"توقيع Authenticode: جدول شهادات موجود عند الإزاحة {auth['offset']} "
                f"بحجم {auth['size']} بايت ({state}). {auth['note']}."
            )
        else:
            lines.append("توقيع Authenticode: غير موجود (الملف غير موقّع)")

        overlay = pe["overlay"]
        if overlay["present"]:
            lines.append(
                f"Overlay: موجود، {overlay['size_bytes']} بايت بدءاً من الإزاحة {overlay['offset']} "
                "(بعد نهاية الأقسام، باستثناء جدول الشهادات)"
            )
        else:
            lines.append("Overlay: لا يوجد")

        lines.append(f"الأقسام ({pe['section_count']}):")
        if pe["sections"]:
            lines.append("  الاسم        RVA        الحجم الافتراضي  الحجم الخام  الإنتروبيا")
            for section in pe["sections"]:
                marker = "  [مقطوع]" if section["truncated"] else ""
                lines.append(
                    f"  {section['name']:<12} 0x{section['virtual_address']:08X} "
                    f"{section['virtual_size']:>12} {section['raw_size']:>12} "
                    f"{section['entropy']:>10.2f}{marker}"
                )
        else:
            lines.append("  (لا أقسام)")

        total_functions = sum(len(lib["functions"]) for lib in pe["imports"])
        lines.append(f"المكتبات المستوردة ({len(pe['imports'])} مكتبة، {total_functions} دالة):")
        if pe["imports"]:
            for library in pe["imports"]:
                functions = library["functions"]
                preview = "، ".join(functions[:12])
                if len(functions) > 12:
                    preview += f" ... (+{len(functions) - 12} أخرى؛ القائمة الكاملة في JSON)"
                lines.append(f"  {library['library']} ({len(functions)}): {preview if preview else '(بلا دوال مقروءة)'}")
        else:
            lines.append("  (لا استيرادات مقروءة)")

        lines.append(f"واردات لافتة ({len(pe['notable_imports'])}) — مؤشرات للفحص اليدوي، لا حكم:")
        if pe["notable_imports"]:
            for item in pe["notable_imports"]:
                lines.append(f"  ! {item['library']} -> {item['function']}: {item['category']}")
        else:
            lines.append("  (لا شيء من القائمة المعروفة)")

        if pe["warnings"]:
            lines.append("تنبيهات:")
            for warning in pe["warnings"]:
                lines.append(f"  * {warning}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROGRAM_NAME,
        description=(
            "فحص أولي ثابت (static triage) لملفات PE/EXE/DLL: بصمات، معمارية، "
            "أقسام وإنتروبيا، overlay، وجود توقيع Authenticode، واستيرادات لافتة. "
            "لا يُشغَّل الملف المستهدف أبداً ولا توجد أي اتصالات شبكية."
        ),
        epilog=(
            f"المطوّر: {DEVELOPER} | أمثلة: {PROGRAM_NAME} app.exe | "
            f"{PROGRAM_NAME} --json a.exe b.dll | {PROGRAM_NAME} --json --out report.json app.exe | "
            "رمز الخروج: 0 إن حُلّلت كل الملفات كـ PE، و1 إن فشل أي ملف."
        ),
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="ملف PE واحد أو أكثر (EXE/DLL)")
    parser.add_argument("--json", action="store_true", help="إخراج JSON بدل التقرير النصي العربي")
    parser.add_argument("--out", metavar="PATH", help="كتابة التقرير إلى ملف بدل الطباعة على الشاشة")
    parser.add_argument(
        "--max-size-mb",
        type=int,
        default=DEFAULT_MAX_SIZE_BYTES // (1024 * 1024),
        metavar="MB",
        help="الحد الأقصى لحجم كل ملف بالميبي بايت (الافتراضي: 512)",
    )
    parser.add_argument("--version", action="version", version=f"{PROGRAM_NAME} {__version__} — {DEVELOPER}")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    # على Windows قد تكون ترميزات وحدة التحكم غير UTF-8؛ نطلب UTF-8 صراحة.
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
        parser.error("--max-size-mb يجب أن يكون بين 1 و4096")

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
            print(f"خطأ: تعذّرت كتابة التقرير إلى {args.out}: {exc}", file=sys.stderr)
            return 1
        print(f"كُتب التقرير إلى: {args.out}")
    else:
        sys.stdout.write(report)

    return 0 if all(result["is_pe"] and not result["error"] for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
