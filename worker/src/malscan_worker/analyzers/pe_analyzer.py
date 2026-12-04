"""Portable Executable (PE) format analyzer."""

from __future__ import annotations

import asyncio
import hashlib
import math
import struct
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

import pefile

from malscan_worker.analyzers.base import (
    AnalyzerIndicator,
    AnalyzerResult,
    FormatAnalyzer,
    JsonValue,
)
from malscan_worker.heuristics.pe import build_pe_heuristics

if TYPE_CHECKING:
    from malscan_worker.stages.base import StageContext


_PE_MIME_TYPES = {
    "application/x-dosexec",
    "application/x-msdownload",
    "application/vnd.microsoft.portable-executable",
}

_MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024
_MAX_RESOURCE_ENTRIES = 64
_MAX_RESOURCE_DIRECTORY_ENTRIES = 256
_MAX_RESOURCE_NAME_UNITS = 128
_MAX_REGION_BYTES = 64 * 1024
_MAX_RESOURCE_BYTES = 512 * 1024
_MAX_CERTIFICATES = 64
_WIN_CERTIFICATE_REVISIONS = {0x0100, 0x0200}
# X.509, PKCS signed data, terminal-server stack, and the two UEFI types.
_WIN_CERTIFICATE_TYPES = {0x0001, 0x0002, 0x0004, 0x0EF0, 0x0EF1}
_SPARSE_IMPORT_DLL_THRESHOLD = 1
_SPARSE_IMPORT_SYMBOL_THRESHOLD = 9

_SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

_SUSPICIOUS_IMPORTS = {
    "createremotethread",
    "virtualallocex",
    "writeprocessmemory",
    "readprocessmemory",
    "setwindowshookex",
    "winexec",
    "shellexecutea",
    "shellexecutew",
    "urldownloadtofilea",
    "urldownloadtofilew",
    "internetopena",
    "internetopenw",
    "loadlibrarya",
    "loadlibraryw",
    "getprocaddress",
}

_SUSPICIOUS_SECTION_NAMES = {
    ".upx",
    "upx0",
    "upx1",
    ".aspack",
    ".packed",
    ".petite",
    ".themida",
    ".adata",
}


class PEAnalyzer(FormatAnalyzer):
    """Analyze PE files for suspicious structural patterns."""

    @property
    def name(self) -> str:
        return "pe"

    def can_handle(self, file_path: Path, mime: str, magic: bytes) -> bool:
        if mime in _PE_MIME_TYPES:
            return True

        if not magic.startswith(b"MZ"):
            return False

        return self._has_valid_pe_signature(file_path)

    async def analyze(self, file_path: Path, ctx: StageContext) -> AnalyzerResult:
        del ctx
        result = AnalyzerResult(analyzer_name=self.name, format_type="PE")

        try:
            file_size = file_path.stat().st_size
        except OSError as exc:
            result.errors.append(f"failed to stat PE file: {exc}")
            return result

        if file_size > _MAX_FILE_SIZE_BYTES:
            result.features["resource_limited"] = True
            result.errors.append("PE analysis skipped: file exceeds 100MB limit")
            return result

        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._analyze_sync, file_path, file_size)

    def _analyze_sync(self, file_path: Path, file_size: int) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name, format_type="PE")

        try:
            pe: Any = pefile.PE(str(file_path), fast_load=True)
        except pefile.PEFormatError as exc:
            result.errors.append(f"failed to parse PE file: {exc}")
            return result
        except OSError as exc:
            result.errors.append(f"failed to open PE file: {exc}")
            return result

        try:
            # Resource directory traversal has a separate node and byte budget.
            pe.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{name}"]
                    for name in ("IMPORT", "EXPORT", "TLS", "DEBUG")
                ]
            )
            imports, suspicious_imports = self._extract_imports(pe)
            exports = self._extract_exports(pe)
            sections, section_indicators = self._extract_sections(pe)
            headers = self._extract_headers(pe)
            tls_callbacks, tls_indicator = self._extract_tls_callbacks(pe)
            debug_info, debug_indicator = self._extract_debug_info(pe)
            with file_path.open("rb") as source:
                reader = _ResourceReader(pe, source, file_size)
                reader.read()
                overlay, overlay_regions = self._extract_overlay(
                    pe, source, file_size, result.errors
                )
            result.errors.extend(reader.reasons)
            packer_clues = self._derive_packer_clues(sections, imports)

            indicators: list[AnalyzerIndicator] = []
            if suspicious_imports:
                indicators.append(
                    {
                        "type": "suspicious_imports",
                        "severity": "high",
                        "detail": "Suspicious API imports detected",
                        "evidence": suspicious_imports,
                    }
                )
            if packer_clues:
                indicators.append(
                    {
                        "type": "packer_detected",
                        "severity": "medium",
                        "detail": "Packer-like characteristics observed",
                        "evidence": packer_clues,
                    }
                )
            if not imports:
                indicators.append(
                    {
                        "type": "no_imports",
                        "severity": "medium",
                        "detail": "No imports found",
                    }
                )

            indicators.extend(section_indicators)
            if tls_indicator is not None:
                indicators.append(tls_indicator)
            indicators.extend(reader.indicators)

            if overlay.get("present"):
                indicators.append(
                    {
                        "type": "overlay_data",
                        "severity": "low",
                        "detail": "Overlay data is present",
                        "evidence": overlay,
                    }
                )

            if self._is_timestamp_anomalous(headers):
                indicators.append(
                    {
                        "type": "timestamp_anomaly",
                        "severity": "low",
                        "detail": "PE timestamp appears implausible",
                        "evidence": {"timestamp": headers.get("timestamp")},
                    }
                )

            if debug_indicator is not None:
                indicators.append(debug_indicator)

            result.features = {
                "imports": imports,
                "exports": exports,
                "sections": sections,
                "headers": headers,
                "resources": reader.resources,
                "resource_limits": {
                    "max_entries": _MAX_RESOURCE_ENTRIES,
                    "max_directory_entries": _MAX_RESOURCE_DIRECTORY_ENTRIES,
                    "max_name_utf16_units": _MAX_RESOURCE_NAME_UNITS,
                    "max_inspected_bytes_per_region": _MAX_REGION_BYTES,
                    "max_inspected_resource_bytes": _MAX_RESOURCE_BYTES,
                    "inspected_resource_bytes": reader.inspected_bytes,
                    "reasons": list(reader.reasons),
                },
                "resource_limited": any(reason.endswith("_limit") for reason in result.errors),
                "overlay_evidence": overlay_regions[0] if overlay_regions else None,
                "overlay_regions": list(overlay_regions),
                "packer_clues": packer_clues,
                "tls_callbacks": tls_callbacks,
                "debug_info": debug_info,
                "overlay": overlay,
                "is_dll": bool(getattr(pe, "is_dll", lambda: False)()),
                "is_64bit": self._is_64bit(pe),
            }
            result.indicators = indicators
            result.risk_score = self._calculate_risk_score(indicators)
            result.risk_factors = [str(indicator.get("type", "")) for indicator in indicators]
            result.heuristics = build_pe_heuristics(result.features)
            return result
        except OSError as exc:
            result.errors.append(f"failed to read PE file: {exc}")
            return result
        finally:
            close_method = getattr(pe, "close", None)
            if callable(close_method):
                close_method()

    @staticmethod
    def _has_valid_pe_signature(file_path: Path) -> bool:
        try:
            with file_path.open("rb") as handle:
                handle.seek(0x3C)
                e_lfanew_raw = handle.read(4)
                if len(e_lfanew_raw) != 4:
                    return False

                e_lfanew = int.from_bytes(e_lfanew_raw, "little")
                if e_lfanew < 0x40:
                    return False

                handle.seek(e_lfanew)
                return handle.read(4) == b"PE\x00\x00"
        except OSError:
            return False

    @staticmethod
    def _decode_ascii(value: bytes | None) -> str:
        if not value:
            return ""
        return value.decode("ascii", errors="ignore").strip("\x00").strip()

    def _extract_imports(self, pe: Any) -> tuple[list[JsonValue], list[JsonValue]]:
        imports: list[JsonValue] = []
        suspicious: list[JsonValue] = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll_name = self._decode_ascii(getattr(entry, "dll", None))
            functions: list[JsonValue] = []
            for symbol in getattr(entry, "imports", []):
                function_name = self._decode_ascii(getattr(symbol, "name", None))
                if not function_name:
                    continue
                functions.append(function_name)
                if function_name.lower() in _SUSPICIOUS_IMPORTS:
                    suspicious.append({"dll": dll_name, "function": function_name})

            imports.append({"dll": dll_name, "functions": functions})
        return imports, suspicious

    def _extract_exports(self, pe: Any) -> list[JsonValue]:
        exports: list[JsonValue] = []
        export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        if export_dir is None:
            return exports

        for symbol in getattr(export_dir, "symbols", []):
            name = self._decode_ascii(getattr(symbol, "name", None))
            if name:
                exports.append(name)
        return exports

    def _extract_sections(self, pe: Any) -> tuple[list[JsonValue], list[AnalyzerIndicator]]:
        sections: list[JsonValue] = []
        indicators: list[AnalyzerIndicator] = []

        for section in getattr(pe, "sections", []):
            name = self._decode_ascii(getattr(section, "Name", b""))
            entropy = float(getattr(section, "get_entropy", lambda: 0.0)())
            item: dict[str, JsonValue] = {
                "name": name,
                "virtual_size": int(getattr(section, "Misc_VirtualSize", 0)),
                "raw_size": int(getattr(section, "SizeOfRawData", 0)),
                "entropy": round(entropy, 3),
            }
            sections.append(item)

            if name.lower() in _SUSPICIOUS_SECTION_NAMES:
                indicators.append(
                    {
                        "type": "suspicious_section_name",
                        "severity": "medium",
                        "detail": f"Suspicious section name: {name}",
                        "evidence": {"section": name},
                    }
                )

            if entropy >= 7.2:
                indicators.append(
                    {
                        "type": "high_entropy_section",
                        "severity": "medium",
                        "detail": f"High entropy section: {name}",
                        "evidence": {"section": name, "entropy": round(entropy, 3)},
                    }
                )

        return sections, indicators

    def _extract_headers(self, pe: Any) -> dict[str, JsonValue]:
        file_header = getattr(pe, "FILE_HEADER", None)
        optional_header = getattr(pe, "OPTIONAL_HEADER", None)
        return {
            "machine": int(getattr(file_header, "Machine", 0)),
            "timestamp": int(getattr(file_header, "TimeDateStamp", 0)),
            "characteristics": int(getattr(file_header, "Characteristics", 0)),
            "optional_magic": int(getattr(optional_header, "Magic", 0)),
            "subsystem": int(getattr(optional_header, "Subsystem", 0)),
        }

    def _extract_tls_callbacks(self, pe: Any) -> tuple[list[JsonValue], AnalyzerIndicator | None]:
        tls_dir = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        if tls_dir is None:
            return [], None

        tls_struct = getattr(tls_dir, "struct", None)
        callback_addr = int(getattr(tls_struct, "AddressOfCallBacks", 0) or 0)
        if callback_addr == 0:
            return [], None

        callbacks: list[JsonValue] = [callback_addr]
        return callbacks, {
            "type": "tls_callbacks",
            "severity": "medium",
            "detail": "TLS callbacks present",
            "evidence": callbacks,
        }

    def _extract_debug_info(self, pe: Any) -> tuple[list[JsonValue], AnalyzerIndicator | None]:
        debug_info: list[JsonValue] = []
        suspicious_paths: list[JsonValue] = []

        for debug_entry in getattr(pe, "DIRECTORY_ENTRY_DEBUG", []):
            debug_struct = getattr(debug_entry, "struct", None)
            entry_type = int(getattr(debug_struct, "Type", 0))
            entry_obj = getattr(debug_entry, "entry", None)
            path = self._decode_ascii(getattr(entry_obj, "PdbFileName", None))

            debug_info.append({"type": entry_type, "path": path})

            lowered = path.lower()
            if lowered and any(token in lowered for token in ("\\users\\", "\\temp\\", "appdata")):
                suspicious_paths.append(path)

        if not suspicious_paths:
            return debug_info, None

        return debug_info, {
            "type": "debug_path_suspicious",
            "severity": "low",
            "detail": "Debug path references user/temp profile",
            "evidence": suspicious_paths,
        }

    @staticmethod
    def _extract_overlay(
        pe: Any, source: BinaryIO, file_size: int, errors: list[str]
    ) -> tuple[dict[str, JsonValue], list[dict[str, JsonValue]]]:
        offset = pe.get_overlay_data_start_offset()
        start = file_size if offset is None else offset
        # pefile ignores extents which reach beyond EOF. Available bytes of a
        # truncated section still belong to that section, including its resources.
        headers_end = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
        if headers_end > file_size:
            errors.append("pe_header_bounds")
        start = max(start, min(headers_end, file_size))
        if any(
            section.SizeOfRawData and section.PointerToRawData + section.SizeOfRawData > file_size
            for section in pe.sections
        ):
            errors.append("pe_section_bounds")
            start = file_size
        certificate = _certificate_span(pe, source, start, file_size, errors)
        spans = [(start, file_size)]
        if certificate is not None:
            spans = [(start, certificate[0]), (certificate[1], file_size)]

        regions: list[dict[str, JsonValue]] = []
        total_size = 0
        budget = _MAX_REGION_BYTES
        for begin, end in spans:
            if not 0 <= begin < end <= file_size:
                continue
            size = end - begin
            total_size += size
            source.seek(begin)
            requested = min(size, budget)
            data = source.read(requested)
            budget -= len(data)
            reason = None
            if len(data) < requested:
                reason = "overlay_data_bounds"
            elif len(data) < size:
                reason = "overlay_byte_limit"
            if reason and reason not in errors:
                errors.append(reason)
            regions.append(
                {
                    "source": "pe.overlay",
                    "offset": begin,
                    "size": size,
                    **_region_evidence(data, size, reason),
                }
            )
        overlay: dict[str, JsonValue] = {
            "present": bool(regions),
            "offset": regions[0]["offset"] if regions else None,
            "size": total_size,
            "file_size": file_size,
        }
        if certificate is not None:
            overlay["excluded_certificate_table"] = {
                "offset": certificate[0],
                "size": certificate[1] - certificate[0],
                "signature_verification": "not_performed",
            }
        return overlay, regions

    @staticmethod
    def _is_64bit(pe: Any) -> bool:
        optional_header = getattr(pe, "OPTIONAL_HEADER", None)
        return int(getattr(optional_header, "Magic", 0)) == 0x20B

    @staticmethod
    def _is_timestamp_anomalous(headers: dict[str, JsonValue]) -> bool:
        timestamp = headers.get("timestamp")
        if not isinstance(timestamp, int):
            return False
        if timestamp <= 0:
            return True

        try:
            dt = datetime.fromtimestamp(timestamp, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return True

        current_year = datetime.now(tz=UTC).year
        return dt.year < 1995 or dt.year > current_year + 1

    def _derive_packer_clues(
        self, sections: list[JsonValue], imports: list[JsonValue]
    ) -> list[JsonValue]:
        clues: list[JsonValue] = []

        section_names = {
            str(section.get("name", "")).lower()
            for section in sections
            if isinstance(section, dict)
        }
        for suspicious_name in sorted(_SUSPICIOUS_SECTION_NAMES):
            if suspicious_name in section_names:
                clues.append({"type": "section_name", "value": suspicious_name})

        high_entropy_count = 0
        for section in sections:
            if not isinstance(section, dict):
                continue
            entropy = section.get("entropy")
            if isinstance(entropy, int | float) and float(entropy) >= 7.2:
                high_entropy_count += 1

        imported_symbol_count = self._count_imported_symbols(imports)
        imported_dll_count = self._count_imported_dlls(imports)
        if high_entropy_count > 0 and (
            imported_dll_count <= _SPARSE_IMPORT_DLL_THRESHOLD
            or imported_symbol_count <= _SPARSE_IMPORT_SYMBOL_THRESHOLD
        ):
            clues.append(
                {
                    "type": "high_entropy_with_sparse_imports",
                    "high_entropy_sections": high_entropy_count,
                    "import_dll_count": imported_dll_count,
                    "import_symbols": imported_symbol_count,
                }
            )

        return clues

    @staticmethod
    def _count_imported_symbols(imports: list[JsonValue]) -> int:
        normalized_functions: set[str] = set()
        for entry in imports:
            if not isinstance(entry, dict):
                continue
            functions = entry.get("functions")
            if not isinstance(functions, list):
                continue
            for function in functions:
                if isinstance(function, str) and function:
                    normalized_functions.add(function.lower())
        return len(normalized_functions)

    @staticmethod
    def _count_imported_dlls(imports: list[JsonValue]) -> int:
        return sum(1 for entry in imports if isinstance(entry, dict) and entry.get("functions"))

    def _calculate_risk_score(self, indicators: list[AnalyzerIndicator]) -> int:
        score = 0
        for indicator in indicators:
            severity = str(indicator.get("severity", ""))
            score += _SEVERITY_WEIGHTS.get(severity, 0)
        return min(score, 100)

    @staticmethod
    def _estimate_entropy(data: bytes) -> float:
        if not data:
            return 0.0

        counts = [0] * 256
        for value in data:
            counts[value] += 1

        total = len(data)
        entropy = 0.0
        for count in counts:
            if count == 0:
                continue
            probability = count / total
            entropy -= probability * math.log2(probability)
        return entropy


def _certificate_span(
    pe: Any, source: BinaryIO, overlay_start: int, file_size: int, errors: list[str]
) -> tuple[int, int] | None:
    """Exclude a structurally framed attribute certificate table from trailing data.

    The security directory uses file offsets. pefile explicitly skips it when
    locating overlays. These checks cover WIN_CERTIFICATE framing only.
    """
    directories = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    if len(directories) <= index:
        return None
    start = int(directories[index].VirtualAddress)
    size = int(directories[index].Size)
    if not start and not size:
        return None
    end = start + size
    if start < overlay_start or start % 8 or size < 8 or end > file_size:
        errors.append("certificate_table_bounds")
        return None
    cursor = start
    for _ in range(_MAX_CERTIFICATES):
        source.seek(cursor)
        header = source.read(min(8, end - cursor))
        if len(header) < 8:
            break
        length, revision, certificate_type = struct.unpack("<IHH", header)
        if length < 8 or revision not in _WIN_CERTIFICATE_REVISIONS:
            break
        if certificate_type not in _WIN_CERTIFICATE_TYPES:
            errors.append("certificate_table_type_unrecognized")
            return None
        cursor += (length + 7) & ~7
        if cursor == end:
            return start, end
        if cursor > end:
            break
    else:
        errors.append("certificate_entry_limit")
        return None
    errors.append("certificate_table_layout")
    return None


def _region_evidence(data: bytes, size: int, reason: str | None) -> dict[str, JsonValue]:
    """Identify only signatures in the exact byte range covered by the digest."""
    hint = None
    if data.startswith(b"MZ"):
        hint = "mz"
        if len(data) >= 64:
            header_offset = int.from_bytes(data[60:64], "little")
            if header_offset >= 64 and data[header_offset : header_offset + 4] == b"PE\0\0":
                hint = "pe"
    elif data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        hint = "zip"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        hint = "png"
    elif data.startswith((b"<?xml", b"\xef\xbb\xbf<?xml")):
        hint = "xml"
    return {
        "inspected_bytes": len(data),
        "inspected_sha256": hashlib.sha256(data).hexdigest() if data or size == 0 else None,
        "content_hint": hint,
        "limit_reason": reason,
    }


class _ResourceReader:
    """Read the PE type/name/language tree with fixed depth and shared work limits."""

    def __init__(self, pe: Any, source: BinaryIO, file_size: int) -> None:
        self.pe = pe
        self.source = source
        self.file_size = file_size
        self.resources: list[JsonValue] = []
        self.indicators: list[AnalyzerIndicator] = []
        self.reasons: list[str] = []
        self.inspected_bytes = 0
        self.directory_entries = 0
        self.base_rva = 0
        self.directory_size = 0

    def _record(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)

    def _span(self, rva: int) -> tuple[int | None, int]:
        """Map only bytes backed by headers or the raw contents of a section."""
        section = self.pe.get_section_by_rva(rva)
        if section is None:
            offset = rva
            end = self.pe.OPTIONAL_HEADER.SizeOfHeaders
        else:
            offset = section.get_offset_from_rva(rva)
            end = section.get_PointerToRawData_adj() + section.SizeOfRawData
            if section.next_section_virtual_address is not None:
                end = min(end, offset + section.next_section_virtual_address - rva)
        available = min(end, self.file_size) - offset
        return (offset, available) if 0 <= offset and available > 0 else (None, 0)

    def _metadata(self, relative: int, size: int) -> bytes:
        """Check both the declared directory size and backing file before reading."""
        offset, available = self._span(self.base_rva + relative)
        if relative + size <= self.directory_size and offset is not None and size <= available:
            self.source.seek(offset)
            data = self.source.read(size)
            if len(data) == size:
                return data
        self._record("resource_directory_bounds")
        return b""

    def read(self) -> None:
        directories = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        index = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]
        if len(directories) <= index:
            return
        directory = directories[index]
        self.base_rva, self.directory_size = directory.VirtualAddress, directory.Size
        if self.base_rva and self.directory_size:
            self._directory(0, ())
        elif self.base_rva or self.directory_size:
            self._record("resource_directory_bounds")

    def _directory(self, relative: int, path: tuple[str | int, ...]) -> None:
        header = self._metadata(relative, 16)
        if not header:
            return
        named, numeric = struct.unpack_from("<HH", header, 12)
        for index in range(named + numeric):
            if len(self.resources) >= _MAX_RESOURCE_ENTRIES:
                self._record("resource_entry_limit")
                return
            if self.directory_entries >= _MAX_RESOURCE_DIRECTORY_ENTRIES:
                self._record("resource_directory_entry_limit")
                return
            self.directory_entries += 1
            entry = self._metadata(relative + 16 + index * 8, 8)
            if not entry:
                return
            identifier, destination = struct.unpack("<II", entry)
            name: int | str = identifier
            if identifier & 0x80000000:
                name_offset = identifier & 0x7FFFFFFF
                length = self._metadata(name_offset, 2)
                if not length:
                    continue
                units = int.from_bytes(length, "little")
                if units > _MAX_RESOURCE_NAME_UNITS:
                    self._record("resource_name_limit")
                chars = self._metadata(name_offset + 2, min(units, _MAX_RESOURCE_NAME_UNITS) * 2)
                if units and not chars:
                    continue
                name = chars.decode("utf-16-le", errors="replace")
            target = destination & 0x7FFFFFFF
            if bool(destination & 0x80000000) != (len(path) < 2):
                self._record("resource_directory_layout")
                continue
            if len(path) < 2:
                self._directory(target, (*path, name))
            else:
                leaf = self._metadata(target, 16)
                if leaf:
                    rva, size = struct.unpack_from("<II", leaf)
                    self._resource((*path, name), rva, size)

    def _resource(self, path: tuple[str | int, ...], rva: int, size: int) -> None:
        offset, available = self._span(rva)
        remaining_budget = _MAX_RESOURCE_BYTES - self.inspected_bytes
        wanted = min(size, available, _MAX_REGION_BYTES, remaining_budget)
        data = b""
        if offset is not None and wanted:
            self.source.seek(offset)
            data = self.source.read(wanted)
        self.inspected_bytes += len(data)
        reason = None
        if size > available or len(data) != wanted:
            reason = "resource_data_bounds"
        elif wanted < size:
            reason = (
                "resource_total_byte_limit"
                if remaining_budget < min(size, _MAX_REGION_BYTES)
                else "resource_byte_limit"
            )
        if reason:
            self._record(reason)

        entropy = PEAnalyzer._estimate_entropy(data)
        row: dict[str, JsonValue] = {
            "source": "pe.resource",
            "type": path[0],
            "name": path[1],
            "language": path[2],
            "rva": rva,
            "offset": offset,
            "size": size,
            "entropy": round(entropy, 3) if data or size == 0 else None,
            **_region_evidence(data, size, reason),
        }
        self.resources.append(row)
        if row["content_hint"] == "pe":
            self.indicators.append(
                {
                    "type": "embedded_pe_resource",
                    "severity": "medium",
                    "detail": "Resource contains an MZ header pointing to a PE signature",
                    "evidence": row,
                }
            )
        if len(data) >= 2048 and entropy >= 7.2:
            self.indicators.append(
                {
                    "type": "suspicious_resource",
                    "severity": "medium",
                    "detail": "High entropy in inspected resource bytes",
                    "evidence": row,
                }
            )
