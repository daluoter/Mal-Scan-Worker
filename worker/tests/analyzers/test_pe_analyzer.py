"""Tests for PE format analyzer behavior."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pefile
import pytest
from malscan_worker.analyzers.base import JsonValue
from malscan_worker.analyzers.pe_analyzer import PEAnalyzer
from malscan_worker.quality.pe_fixtures import build_pe_fixture
from malscan_worker.stages.base import StageContext


def _build_magic_pe(path: Path, *, valid_pe: bool) -> bytes:
    data = bytearray(512)
    data[0:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    if valid_pe:
        data[0x80:0x84] = b"PE\x00\x00"
    path.write_bytes(bytes(data))
    return bytes(data)


def _ctx(file_path: Path) -> StageContext:
    return StageContext(
        job_id="job-1",
        file_id="file-1",
        storage_key="key",
        sha256="0" * 64,
        original_filename=file_path.name,
        file_path=file_path,
    )


class _FakeImportSymbol:
    def __init__(self, name: bytes | None) -> None:
        self.name = name


class _FakeImportEntry:
    def __init__(self, dll: bytes, names: list[bytes]) -> None:
        self.dll = dll
        self.imports = [_FakeImportSymbol(name) for name in names]


class _FakeExportSymbol:
    def __init__(self, name: bytes | None) -> None:
        self.name = name


class _FakeSection:
    def __init__(self, name: str, entropy: float, data: bytes) -> None:
        self.Name = name.encode("ascii") + b"\x00"
        self.Misc_VirtualSize = len(data)
        self.SizeOfRawData = len(data)
        self.PointerToRawData = 0
        self._entropy = entropy
        self._data = data

    def get_entropy(self) -> float:
        return self._entropy

    def get_data(self) -> bytes:
        return self._data


class _FakePE:
    def __init__(
        self,
        sections: list[_FakeSection],
        imports: list[_FakeImportEntry],
        *,
        timestamp: int = 1_700_000_000,
    ) -> None:
        self.FILE_HEADER = SimpleNamespace(
            Machine=0x8664,
            TimeDateStamp=timestamp,
            Characteristics=0x0002,
        )
        self.OPTIONAL_HEADER = SimpleNamespace(
            Magic=0x20B, Subsystem=2, SizeOfHeaders=0x200, DATA_DIRECTORY=[]
        )
        self.sections = sections
        self.DIRECTORY_ENTRY_IMPORT = imports
        self.DIRECTORY_ENTRY_EXPORT = SimpleNamespace(symbols=[])
        self.DIRECTORY_ENTRY_DEBUG: list[Any] = []
        self.DIRECTORY_ENTRY_TLS = None

    def is_dll(self) -> bool:
        return False

    def get_overlay_data_start_offset(self) -> int | None:
        return None

    def parse_data_directories(self, directories: list[int]) -> None:
        assert pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"] not in directories

    def close(self) -> None:
        return None


def test_can_handle_by_magic(tmp_path: Path) -> None:
    file_path = tmp_path / "sample.exe"
    magic = _build_magic_pe(file_path, valid_pe=True)

    analyzer = PEAnalyzer()

    assert analyzer.can_handle(file_path, "application/octet-stream", magic) is True


@pytest.mark.parametrize(
    "mime",
    [
        "application/x-dosexec",
        "application/x-msdownload",
        "application/vnd.microsoft.portable-executable",
    ],
)
def test_can_handle_by_mime(tmp_path: Path, mime: str) -> None:
    file_path = tmp_path / "sample.bin"
    file_path.write_bytes(b"not-a-pe")

    analyzer = PEAnalyzer()

    assert analyzer.can_handle(file_path, mime, b"not-a-pe") is True


def test_reject_non_pe_and_invalid_mz_without_pe(tmp_path: Path) -> None:
    analyzer = PEAnalyzer()

    text_file = tmp_path / "plain.txt"
    text_file.write_text("hello")
    assert analyzer.can_handle(text_file, "text/plain", b"hello") is False

    mz_file = tmp_path / "broken.exe"
    magic = _build_magic_pe(mz_file, valid_pe=False)
    assert analyzer.can_handle(mz_file, "application/octet-stream", magic) is False


@pytest.mark.asyncio
async def test_analyze_minimal_valid_pe_returns_structured_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "sample.exe"
    _build_magic_pe(file_path, valid_pe=True)

    fake_pe = _FakePE(
        sections=[_FakeSection(".text", 5.2, b"\x90" * 128)],
        imports=[_FakeImportEntry(b"KERNEL32.dll", [b"Sleep"])],
    )

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    assert result.analyzer_name == "pe"
    assert result.format_type == "PE"
    required = {
        "imports",
        "exports",
        "sections",
        "headers",
        "resources",
        "packer_clues",
        "tls_callbacks",
        "debug_info",
        "overlay",
        "is_dll",
        "is_64bit",
    }
    assert required.issubset(set(result.features.keys()))
    assert result.errors == []


@pytest.mark.asyncio
async def test_corrupt_pe_is_handled_gracefully(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "corrupt.exe"
    _build_magic_pe(file_path, valid_pe=True)

    def _raise_pe_error(*args: object, **kwargs: object) -> object:
        raise pefile.PEFormatError("invalid pe")

    monkeypatch.setattr("malscan_worker.analyzers.pe_analyzer.pefile.PE", _raise_pe_error)

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    assert result.errors
    assert "invalid pe" in result.errors[0].lower()
    assert result.risk_score == 0


@pytest.mark.asyncio
async def test_oversized_file_is_skipped(tmp_path: Path) -> None:
    file_path = tmp_path / "too-big.exe"
    with file_path.open("wb") as handle:
        handle.seek((101 * 1024 * 1024) - 1)
        handle.write(b"\x00")

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    assert result.errors
    assert "100mb" in result.errors[0].lower()
    assert result.features["resource_limited"] is True


@pytest.mark.asyncio
async def test_timestamp_anomaly_indicator(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "old.exe"
    _build_magic_pe(file_path, valid_pe=True)

    fake_pe = _FakePE(
        sections=[_FakeSection(".text", 4.0, b"\x00" * 64)],
        imports=[_FakeImportEntry(b"KERNEL32.dll", [b"Sleep"])],
        timestamp=1,
    )

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    indicator_types = {indicator["type"] for indicator in result.indicators}
    assert "timestamp_anomaly" in indicator_types


@pytest.mark.asyncio
async def test_high_entropy_indicator_behavior(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "entropy.exe"
    _build_magic_pe(file_path, valid_pe=True)

    high_entropy_data = bytes(range(256)) * 2
    fake_pe = _FakePE(
        sections=[_FakeSection(".text", 7.95, high_entropy_data)],
        imports=[
            _FakeImportEntry(b"KERNEL32.dll", [b"Sleep"]),
            _FakeImportEntry(b"USER32.dll", [b"MessageBoxA"]),
        ],
    )

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    indicators = {indicator["type"]: indicator for indicator in result.indicators}
    assert "high_entropy_section" in indicators
    assert "packer_detected" in indicators
    assert indicators["high_entropy_section"]["severity"] == "medium"
    assert result.risk_score == 16


@pytest.mark.asyncio
async def test_suspicious_imports_indicator(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "imports.exe"
    _build_magic_pe(file_path, valid_pe=True)

    fake_pe = _FakePE(
        sections=[_FakeSection(".text", 4.1, b"\x90" * 128)],
        imports=[_FakeImportEntry(b"KERNEL32.dll", [b"CreateRemoteThread"])],
    )

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    indicators = {indicator["type"]: indicator for indicator in result.indicators}
    assert "suspicious_imports" in indicators
    assert indicators["suspicious_imports"]["severity"] == "high"


@pytest.mark.asyncio
async def test_packer_detected_indicator_from_upx_section(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "packed.exe"
    _build_magic_pe(file_path, valid_pe=True)

    fake_pe = _FakePE(
        sections=[_FakeSection("UPX0", 5.6, b"\x90" * 96)],
        imports=[_FakeImportEntry(b"KERNEL32.dll", [b"Sleep"])],
    )

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    indicator_types = {indicator["type"] for indicator in result.indicators}
    assert "packer_detected" in indicator_types
    assert {heuristic.key for heuristic in result.heuristics} == {"packer.known_section_name"}


@pytest.mark.asyncio
async def test_pe_analyzer_populates_required_heuristics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "heuristics.exe"
    _build_magic_pe(file_path, valid_pe=True)

    high_entropy_data = bytes(range(256)) * 4
    fake_pe = _FakePE(
        sections=[
            _FakeSection("UPX0", 7.95, high_entropy_data),
            _FakeSection(".text", 7.61, high_entropy_data),
        ],
        imports=[
            _FakeImportEntry(
                b"KERNEL32.dll",
                [b"CreateRemoteThread", b"VirtualAllocEx", b"WriteProcessMemory"],
            )
        ],
    )
    with file_path.open("r+b") as source:
        source.seek(1234)
        source.write(b"X" * 2048)
    fake_pe.get_overlay_data_start_offset = lambda: 1234

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    assert {heuristic.key for heuristic in result.heuristics} == {
        "entropy.high_region_cluster",
        "api.process_injection_cluster",
        "packer.known_section_name",
        "packer.sparse_imports_high_entropy",
        "structure.overlay_anomaly",
    }


@pytest.mark.asyncio
async def test_pe_analyzer_emits_sparse_imports_heuristic_for_single_import_symbol(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "sparse.exe"
    _build_magic_pe(file_path, valid_pe=True)

    high_entropy_data = bytes(range(256)) * 4
    fake_pe = _FakePE(
        sections=[
            _FakeSection("UPX0", 7.95, high_entropy_data),
            _FakeSection(".text", 7.61, high_entropy_data),
        ],
        imports=[_FakeImportEntry(b"KERNEL32.dll", [b"Sleep"])],
    )

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    assert {heuristic.key for heuristic in result.heuristics} == {
        "entropy.high_region_cluster",
        "packer.known_section_name",
        "packer.sparse_imports_high_entropy",
    }


@pytest.mark.asyncio
async def test_pe_analyzer_emits_sparse_import_packer_clue_for_single_dll_with_few_symbols(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "not-sparse.exe"
    _build_magic_pe(file_path, valid_pe=True)

    high_entropy_data = bytes(range(256)) * 4
    fake_pe = _FakePE(
        sections=[
            _FakeSection("UPX0", 7.95, high_entropy_data),
            _FakeSection(".text", 7.61, high_entropy_data),
        ],
        imports=[
            _FakeImportEntry(
                b"KERNEL32.dll",
                [b"Sleep", b"GetProcAddress", b"LoadLibraryA", b"VirtualAlloc", b"CreateFileW"],
            )
        ],
    )

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    sparse_clues = [
        clue
        for clue in result.features["packer_clues"]
        if isinstance(clue, dict) and clue.get("type") == "high_entropy_with_sparse_imports"
    ]
    assert len(sparse_clues) == 1
    assert sparse_clues[0]["import_symbols"] == 5
    packer_indicator = next(
        indicator for indicator in result.indicators if indicator["type"] == "packer_detected"
    )
    assert any(
        isinstance(clue, dict) and clue.get("type") == "high_entropy_with_sparse_imports"
        for clue in packer_indicator["evidence"]
    )
    assert "packer.sparse_imports_high_entropy" in {
        heuristic.key for heuristic in result.heuristics
    }


@pytest.mark.asyncio
async def test_pe_analyzer_uses_deduped_normalized_import_symbol_count_for_sparse_clues(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    file_path = tmp_path / "duplicate-imports.exe"
    _build_magic_pe(file_path, valid_pe=True)

    high_entropy_data = bytes(range(256)) * 4
    fake_pe = _FakePE(
        sections=[
            _FakeSection("UPX0", 7.95, high_entropy_data),
            _FakeSection(".text", 7.61, high_entropy_data),
        ],
        imports=[
            _FakeImportEntry(
                b"KERNEL32.dll",
                [b"Sleep", b"sleep", b"SLEEP", b"Sleep"],
            )
        ],
    )

    monkeypatch.setattr(
        "malscan_worker.analyzers.pe_analyzer.pefile.PE",
        lambda *args, **kwargs: fake_pe,
    )

    analyzer = PEAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    sparse_clues = [
        clue
        for clue in result.features["packer_clues"]
        if isinstance(clue, dict) and clue.get("type") == "high_entropy_with_sparse_imports"
    ]

    assert len(sparse_clues) == 1
    assert sparse_clues[0]["import_symbols"] == 1
    assert "packer.sparse_imports_high_entropy" in {
        heuristic.key for heuristic in result.heuristics
    }


def test_packer_clues_order_is_deterministic() -> None:
    analyzer = PEAnalyzer()

    sections: list[JsonValue] = [
        {"name": "UPX1", "entropy": 5.1},
        {"name": "UPX0", "entropy": 5.2},
    ]
    imports: list[JsonValue] = [{"dll": "KERNEL32.dll", "functions": ["Sleep"]}] * 2

    clues = analyzer._derive_packer_clues(sections, imports)
    section_name_clues = [
        clue["value"]
        for clue in clues
        if isinstance(clue, dict) and clue.get("type") == "section_name"
    ]

    assert section_name_clues == ["upx0", "upx1"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "profile,resource_type,hint,size,inspected,reason",
    [
        ("resource_benign", 24, "xml", 54, 54, None),
        ("resource_suspicious", 10, "pe", 1024, 1024, None),
        ("resource_limited", 10, "xml", 4096, 384, "resource_data_bounds"),
    ],
)
async def test_real_resource_evidence_matches_file_bytes(
    tmp_path: Path,
    profile: str,
    resource_type: int,
    hint: str,
    size: int,
    inspected: int,
    reason: str | None,
) -> None:
    data = build_pe_fixture(profile)
    path = tmp_path / "resource.exe"
    path.write_bytes(data)
    result = await PEAnalyzer().analyze(path, _ctx(path))

    with pefile.PE(data=data) as parsed:
        root = parsed.DIRECTORY_ENTRY_RESOURCE.entries[0]
        named = root.directory.entries[0]
        lang = named.directory.entries[0]
        assert (root.id, str(named.name), lang.id) == (resource_type, "Demo", 1033)
        rva = lang.data.struct.OffsetToData
        offset = parsed.get_offset_from_rva(rva)
        assert (offset, lang.data.struct.Size) == (1152, size)

    (row,) = result.features["resources"]
    assert row["source"] == "pe.resource"
    assert (row["type"], row["name"], row["language"]) == (resource_type, "Demo", 1033)
    assert (row["rva"], row["offset"], row["size"]) == (rva, offset, size)
    assert (row["content_hint"], row["inspected_bytes"], row["limit_reason"]) == (
        hint,
        inspected,
        reason,
    )
    assert row["inspected_sha256"] == hashlib.sha256(data[offset : offset + inspected]).hexdigest()
    assert result.errors == ([reason] if reason else [])
    if profile == "resource_suspicious":
        embedded = next(
            item for item in result.indicators if item["type"] == "embedded_pe_resource"
        )
        assert embedded["evidence"] == row
        overlay = result.features["overlay_evidence"]
        assert (overlay["source"], overlay["offset"], overlay["size"]) == ("pe.overlay", 2560, 22)
        assert (overlay["content_hint"], overlay["inspected_bytes"]) == ("zip", 22)
        assert overlay["inspected_sha256"] == hashlib.sha256(data[2560:]).hexdigest()
    else:
        assert result.indicators == []
        assert result.risk_score == 0
        assert result.features["overlay_evidence"] is None


@pytest.mark.asyncio
async def test_high_entropy_resource_is_measured_on_backed_bytes(tmp_path: Path) -> None:
    data = bytearray(build_pe_fixture("resource_benign")[:0x480])
    payload = bytes(range(256)) * 8
    resource_section = 0x178 + 40
    struct.pack_into("<I", data, resource_section + 8, 0x80 + len(payload))
    struct.pack_into("<I", data, resource_section + 16, 0xA00)
    struct.pack_into("<I", data, 0x400 + 0x48 + 4, len(payload))
    data.extend(payload)
    data.extend(bytes(0xE00 - len(data)))
    path = tmp_path / "resource.exe"
    path.write_bytes(data)
    result = await PEAnalyzer().analyze(path, _ctx(path))
    indicator = next(item for item in result.indicators if item["type"] == "suspicious_resource")
    assert indicator["severity"] == "medium"
    assert indicator["evidence"]["entropy"] == 8
    assert indicator["evidence"]["inspected_sha256"] == hashlib.sha256(payload).hexdigest()
    assert result.errors == []


@pytest.mark.asyncio
async def test_resource_and_overlay_report_only_inspected_prefixes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("malscan_worker.analyzers.pe_analyzer._MAX_REGION_BYTES", 16)
    data = build_pe_fixture("resource_suspicious")
    path = tmp_path / "limited.exe"
    path.write_bytes(data)
    result = await PEAnalyzer().analyze(path, _ctx(path))
    assert set(result.errors) == {"overlay_byte_limit", "resource_byte_limit"}
    assert result.features["resource_limited"] is True
    (row,) = result.features["resources"]
    assert (row["content_hint"], row["inspected_bytes"], row["size"]) == ("mz", 16, 1024)
    assert row["inspected_sha256"] == hashlib.sha256(data[1152:1168]).hexdigest()
    assert not any(item["type"] == "embedded_pe_resource" for item in result.indicators)
    overlay = result.features["overlay_evidence"]
    assert (overlay["inspected_bytes"], overlay["size"]) == (16, 22)
    assert overlay["inspected_sha256"] == hashlib.sha256(data[2560:2576]).hexdigest()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "before,after,revision,certificate_type",
    [
        (b"", b"", 0x200, 2),
        (b"", b"trailing", 0x100, 1),
        (b"preamble", b"", 0x200, 4),
        (b"preamble", b"trailing", 0x200, 0x0EF0),
        (b"", b"", 0x200, 0x0EF1),
    ],
)
async def test_framed_certificate_table_is_excluded_from_overlay(
    tmp_path: Path, before: bytes, after: bytes, revision: int, certificate_type: int
) -> None:
    data = bytearray(build_pe_fixture("benign"))
    base = len(data)
    certificate = struct.pack("<IHH", 16, revision, certificate_type) + bytes(8)
    struct.pack_into("<II", data, 0x98 + 96 + 4 * 8, base + len(before), len(certificate))
    data.extend(before + certificate + after)
    path = tmp_path / "certificate.exe"
    path.write_bytes(data)
    result = await PEAnalyzer().analyze(path, _ctx(path))
    assert result.errors == []
    regions = result.features["overlay_regions"]
    expected = [
        (offset, part)
        for offset, part in [(base, before), (base + len(before) + len(certificate), after)]
        if part
    ]
    for row, (offset, part) in zip(regions, expected, strict=True):
        assert (row["offset"], row["size"], row["inspected_bytes"]) == (
            offset,
            len(part),
            len(part),
        )
        assert row["inspected_sha256"] == hashlib.sha256(part).hexdigest()
    assert result.features["overlay"]["size"] == len(before + after)
    assert result.features["overlay"]["present"] is bool(expected)
    assert result.features["overlay"]["excluded_certificate_table"] == {
        "offset": base + len(before),
        "size": len(certificate),
        "signature_verification": "not_performed",
    }
    assert [ind["type"] for ind in result.indicators] == (["overlay_data"] if expected else [])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "length,revision,certificate_type,reason",
    [
        (0, 0x200, 2, "certificate_table_layout"),
        (16, 0, 2, "certificate_table_layout"),
        (16, 0x200, 0, "certificate_table_type_unrecognized"),
        (16, 0x200, 3, "certificate_table_type_unrecognized"),
        (16, 0x200, 0xFFFF, "certificate_table_type_unrecognized"),
    ],
)
async def test_invalid_certificate_table_preserves_overlay_evidence(
    tmp_path: Path, length: int, revision: int, certificate_type: int, reason: str
) -> None:
    data = bytearray(build_pe_fixture("benign"))
    offset = len(data)
    struct.pack_into("<II", data, 0x98 + 96 + 4 * 8, offset, 32)
    data.extend(struct.pack("<IHH", 16, 0x200, 2) + bytes(8))
    data.extend(struct.pack("<IHH", length, revision, certificate_type) + bytes(8))
    path = tmp_path / "malformed.exe"
    path.write_bytes(data)
    result = await PEAnalyzer().analyze(path, _ctx(path))
    assert result.errors == [reason]
    assert "excluded_certificate_table" not in result.features["overlay"]
    assert (
        result.features["overlay_evidence"]["inspected_sha256"]
        == hashlib.sha256(data[offset:]).hexdigest()
    )


@pytest.mark.asyncio
async def test_truncated_section_preserves_only_backed_resource_bytes(tmp_path: Path) -> None:
    data = build_pe_fixture("resource_benign")[:0x48C]
    path = tmp_path / "resource-prefix.exe"
    path.write_bytes(data)
    result = await PEAnalyzer().analyze(path, _ctx(path))
    (row,) = result.features["resources"]
    assert {"pe_section_bounds", "resource_data_bounds"} == set(result.errors)
    assert row["offset"] == 0x480
    assert row["inspected_bytes"] == 12
    assert row["inspected_sha256"] == hashlib.sha256(data[0x480:]).hexdigest()
    assert result.features["overlay_regions"] == []
    assert result.risk_score == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name,cap,reason,count",
    [
        ("_MAX_RESOURCE_ENTRIES", 1, "resource_entry_limit", 1),
        ("_MAX_RESOURCE_DIRECTORY_ENTRIES", 3, "resource_directory_entry_limit", 1),
        ("_MAX_RESOURCE_BYTES", 54, "resource_total_byte_limit", 2),
    ],
)
async def test_resource_tree_work_limits_preserve_first_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, cap: int, reason: str, count: int
) -> None:
    monkeypatch.setattr("malscan_worker.analyzers.pe_analyzer." + name, cap)
    data = bytearray(build_pe_fixture("resource_benign"))
    # The two language entries share a manifest. Move their data record into
    # the unused space after the name to make room for the second entry.
    base = 0x400
    data[base + 0x68 : base + 0x78] = data[base + 0x48 : base + 0x58]
    struct.pack_into("<HIIII", data, base + 0x3E, 2, 1033, 0x68, 1041, 0x68)
    path = tmp_path / "localized.exe"
    path.write_bytes(data)
    result = await PEAnalyzer().analyze(path, _ctx(path))
    rows = result.features["resources"]
    assert result.errors == [reason]
    assert result.features["resource_limited"] is True
    assert len(rows) == count
    assert rows[0]["language"] == 1033
    assert rows[0]["inspected_sha256"] == hashlib.sha256(data[0x480:0x4B6]).hexdigest()
    if count == 2:
        assert rows[1]["language"] == 1041
        assert rows[1]["limit_reason"] == reason
        assert rows[1]["inspected_bytes"] == 0
        assert rows[1]["inspected_sha256"] is None
