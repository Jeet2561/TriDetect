"""Extract the PE header/statistics features used by the malware model.

The feature names match ``data/samples/pe_malware_sample.csv`` exactly, so the
same Random Forest that is trained offline can score an arbitrary executable
uploaded through the dashboard.
"""

from __future__ import annotations

import math
import warnings
from typing import Any

import numpy as np

try:  # pragma: no cover - import guard for stripped-down deployments
    import pefile
except Exception:  # pragma: no cover
    pefile = None  # type: ignore[assignment]

warnings.filterwarnings("ignore")

DOS_FIELDS = (
    "e_magic",
    "e_cblp",
    "e_cp",
    "e_crlc",
    "e_cparhdr",
    "e_minalloc",
    "e_maxalloc",
    "e_ss",
    "e_sp",
    "e_csum",
    "e_ip",
    "e_cs",
    "e_lfarlc",
    "e_ovno",
    "e_oemid",
    "e_oeminfo",
    "e_lfanew",
)

OPTIONAL_FIELDS = (
    "Magic",
    "MajorLinkerVersion",
    "MinorLinkerVersion",
    "SizeOfCode",
    "SizeOfInitializedData",
    "SizeOfUninitializedData",
    "AddressOfEntryPoint",
    "BaseOfCode",
    "BaseOfData",
    "ImageBase",
    "SectionAlignment",
    "FileAlignment",
    "MajorOperatingSystemVersion",
    "MinorOperatingSystemVersion",
    "MajorImageVersion",
    "MinorImageVersion",
    "MajorSubsystemVersion",
    "MinorSubsystemVersion",
    "SizeOfHeaders",
    "CheckSum",
    "SizeOfImage",
    "Subsystem",
    "DllCharacteristics",
    "SizeOfStackReserve",
    "SizeOfStackCommit",
    "SizeOfHeapReserve",
    "SizeOfHeapCommit",
    "LoaderFlags",
    "NumberOfRvaAndSizes",
)

SUSPICIOUS_IMPORTS = (
    "virtualalloc",
    "virtualprotect",
    "virtualprotectex",
    "writeprocessmemory",
    "createremotethread",
    "createthread",
    "loadlibrary",
    "getprocaddress",
    "setwindowshookex",
    "regsetvalue",
    "regcreatekey",
    "createprocess",
    "winexec",
    "shellexecute",
    "urldownloadtofile",
    "internetopen",
    "internetreadfile",
    "wsastartup",
    "socket",
    "connect",
    "recv",
    "send",
    "bind",
    "listen",
    "adjusttokenprivileges",
    "openprocess",
    "ntunmapviewofsection",
)

SUSPICIOUS_SECTIONS = (
    ".aspack",
    ".adata",
    ".packed",
    ".encrypt",
    ".crypt",
    "upx0",
    "upx1",
    "upx2",
    ".petite",
    ".themida",
    ".vmp0",
    ".vmp1",
)


def _get(obj: Any, name: str, default: Any = 0) -> Any:
    value = getattr(obj, name, default)
    if value is None:
        return default
    if isinstance(value, (bytes, bytearray)):
        return int.from_bytes(value[:8].ljust(8, b"\x00"), "little")
    return value


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probabilities = counts[counts > 0] / len(data)
    return float(-(probabilities * np.log2(probabilities)).sum())


def _section_stats(pe: Any) -> dict[str, float]:
    sections = list(getattr(pe, "sections", []) or [])
    if not sections:
        return {
            "SectionsLength": 0,
            "SectionMinEntropy": 0.0,
            "SectionMaxEntropy": 0.0,
            "SectionMinRawsize": 0,
            "SectionMaxRawsize": 0,
            "SectionMinVirtualsize": 0,
            "SectionMaxVirtualsize": 0,
            "SectionMaxPhysical": 0,
            "SectionMinPhysical": 0,
            "SectionMaxVirtual": 0,
            "SectionMinVirtual": 0,
            "SectionMaxPointerData": 0,
            "SectionMinPointerData": 0,
            "SectionMaxChar": 0,
            "SectionMainChar": 0,
        }

    entropies: list[float] = []
    lengths: list[int] = []
    raw_sizes: list[int] = []
    virtual_sizes: list[int] = []
    physical: list[int] = []
    virtual: list[int] = []
    pointers: list[int] = []
    characteristics: list[int] = []

    for section in sections:
        try:
            data = section.get_data() or b""
        except Exception:
            data = b""
        lengths.append(len(data))
        entropies.append(_entropy(data))
        raw_sizes.append(int(_get(section, "SizeOfRawData")))
        virtual_sizes.append(int(_get(section, "Misc_VirtualSize")))
        physical.append(int(_get(section, "PhysicalAddress")))
        virtual.append(int(_get(section, "VirtualAddress")))
        pointers.append(int(_get(section, "PointerToRawData")))
        characteristics.append(int(_get(section, "Characteristics")))

    def _mode(values: list[int]) -> int:
        return max(set(values), key=values.count) if values else 0

    return {
        "SectionsLength": int(sum(lengths)),
        "SectionMinEntropy": float(min(entropies)),
        "SectionMaxEntropy": float(max(entropies)),
        "SectionMinRawsize": int(min(raw_sizes)),
        "SectionMaxRawsize": int(max(raw_sizes)),
        "SectionMinVirtualsize": int(min(virtual_sizes)),
        "SectionMaxVirtualsize": int(max(virtual_sizes)),
        "SectionMaxPhysical": int(max(physical)),
        "SectionMinPhysical": int(min(physical)),
        "SectionMaxVirtual": int(max(virtual)),
        "SectionMinVirtual": int(min(virtual)),
        "SectionMaxPointerData": int(max(pointers)),
        "SectionMinPointerData": int(min(pointers)),
        "SectionMaxChar": int(max(characteristics)),
        "SectionMainChar": int(_mode(characteristics)),
    }


def _directory(pe: Any, index: int) -> tuple[int, int]:
    try:
        entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[index]
        return int(entry.VirtualAddress), int(entry.Size)
    except Exception:
        return 0, 0


def extract_pe_features(filepath: str) -> dict[str, Any] | None:
    """Return a feature dictionary for a PE file, or ``None`` if unreadable."""

    if pefile is None:
        return None
    try:
        pe = pefile.PE(filepath, fast_load=False)
    except Exception:
        return None

    try:
        features: dict[str, Any] = {}
        for field in DOS_FIELDS:
            features[field] = _get(pe.DOS_HEADER, field)

        file_header_fields = (
            "Machine",
            "NumberOfSections",
            "TimeDateStamp",
            "PointerToSymbolTable",
            "NumberOfSymbols",
            "SizeOfOptionalHeader",
            "Characteristics",
        )
        for field in file_header_fields:
            features[field] = _get(pe.FILE_HEADER, field)

        for field in OPTIONAL_FIELDS:
            features[field] = _get(pe.OPTIONAL_HEADER, field)
        if "BaseOfData" not in features:
            features["BaseOfData"] = 0

        features.update(_section_stats(pe))

        import_count = 0
        import_dlls = 0
        ordinal_imports = 0
        suspicious = 0
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
            import_dlls += 1
            for imported in getattr(entry, "imports", []) or []:
                import_count += 1
                if getattr(imported, "name", None) is None:
                    ordinal_imports += 1
                    continue
                name = imported.name.decode("utf-8", "ignore").lower()
                if any(token in name for token in SUSPICIOUS_IMPORTS):
                    suspicious += 1

        section_names = [
            str(getattr(section, "Name", b"").decode("utf-8", "ignore")).strip("\x00").lower()
            for section in getattr(pe, "sections", []) or []
        ]
        suspicious_section = int(
            any(
                name in SUSPICIOUS_SECTIONS
                or (name and not name.replace(".", "").isalnum())
                for name in section_names
            )
        )

        exports = 0
        try:
            exports = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)
        except Exception:
            exports = 0

        resources = 0
        try:
            resources = len(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", []) or [])
        except Exception:
            resources = 0

        import_rva, import_size = _directory(pe, 1)
        export_rva, export_size = _directory(pe, 0)
        resource_rva, _ = _directory(pe, 2)
        exception_rva, _ = _directory(pe, 3)
        security_rva, _ = _directory(pe, 4)

        features.update(
            {
                "SuspiciousImportFunctions": suspicious,
                "SuspiciousNameSection": suspicious_section,
                "ImportsNbDLL": import_dlls,
                "ImportsNb": import_count,
                "ImportsNbOrdinal": ordinal_imports,
                "ExportNb": exports,
                "DirectoryEntryImport": import_rva,
                "DirectoryEntryImportSize": import_size,
                "DirectoryEntryExport": export_rva,
                "ImageDirectoryEntryExport": int(bool(export_rva or export_size)),
                "ImageDirectoryEntryImport": int(bool(import_rva or import_size)),
                "ImageDirectoryEntryResource": int(bool(resource_rva)),
                "ImageDirectoryEntryException": int(bool(exception_rva)),
                "ImageDirectoryEntrySecurity": int(bool(security_rva)),
                "ResourcesNb": resources,
            }
        )

        cleaned: dict[str, Any] = {}
        for key, value in features.items():
            if isinstance(value, (bytes, bytearray)):
                value = int.from_bytes(value[:8].ljust(8, b"\x00"), "little")
            if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
                value = 0
            cleaned[key] = value
        return cleaned
    finally:
        try:
            pe.close()
        except Exception:
            pass
