"""Tests for LNK analyzer behavior."""

from __future__ import annotations

import base64
import struct
from pathlib import Path

import pytest
from malscan_worker.analyzers.base import AnalyzerResult
from malscan_worker.analyzers.lnk_analyzer import LNKAnalyzer
from malscan_worker.stages.base import StageContext

_LNK_HEADER_CLSID = bytes.fromhex("0114020000000000c000000000000046")


def _ctx(file_path: Path) -> StageContext:
    return StageContext(
        job_id="job-1",
        file_id="file-1",
        storage_key="key",
        sha256="0" * 64,
        original_filename=file_path.name,
        file_path=file_path,
    )


def _build_lnk_header(
    *,
    flags: int = 0,
    file_attributes: int = 0x20,
    file_size: int = 0,
    show_command: int = 1,
    hot_key: int = 0,
    creation_time: int = 0,
    access_time: int = 0,
    write_time: int = 0,
) -> bytes:
    header = bytearray(76)
    header[0:4] = struct.pack("<I", 0x4C)
    header[4:20] = _LNK_HEADER_CLSID
    header[20:24] = struct.pack("<I", flags)
    header[24:28] = struct.pack("<I", file_attributes)
    header[28:36] = struct.pack("<Q", creation_time)
    header[36:44] = struct.pack("<Q", access_time)
    header[44:52] = struct.pack("<Q", write_time)
    header[52:56] = struct.pack("<I", file_size)
    header[60:64] = struct.pack("<I", show_command)
    header[64:66] = struct.pack("<H", hot_key)
    return bytes(header)


def _shortcut(
    *,
    relative_path: str = "",
    arguments: str = "",
    working_dir: str = "",
    show_command: int = 1,
    link_info: bytes = b"",
    extra_data: bytes = b"",
) -> bytes:
    flags = 0x80  # IsUnicode
    if link_info:
        flags |= 0x02
    string_data = bytearray()
    for flag, value in ((0x08, relative_path), (0x10, working_dir), (0x20, arguments)):
        if value:
            flags |= flag
            raw = value.encode("utf-16le")
            string_data.extend(struct.pack("<H", len(raw) // 2) + raw)
    return (
        _build_lnk_header(flags=flags, show_command=show_command)
        + link_info
        + string_data
        + extra_data
        + bytes(4)
    )


async def _analyze_shortcut(path: Path, shortcut: bytes) -> AnalyzerResult:
    path.write_bytes(shortcut)
    result = await LNKAnalyzer().analyze(path, _ctx(path))
    assert result.errors == []
    return result


def test_can_handle_by_magic_and_mime(tmp_path: Path) -> None:
    file_path = tmp_path / "sample.lnk"
    file_path.write_bytes(b"not-used")

    analyzer = LNKAnalyzer()

    assert analyzer.can_handle(file_path, "application/x-ms-shortcut", b"abcd") is True
    assert analyzer.can_handle(file_path, "application/x-ms-lnk", b"abcd") is True
    assert analyzer.can_handle(file_path, "application/octet-stream", _build_lnk_header()) is True


def test_can_handle_rejects_non_lnk(tmp_path: Path) -> None:
    file_path = tmp_path / "plain.bin"
    file_path.write_bytes(b"hello")

    analyzer = LNKAnalyzer()

    assert analyzer.can_handle(file_path, "text/plain", b"hello") is False


@pytest.mark.asyncio
async def test_reads_real_tracker_data_block(tmp_path: Path) -> None:
    tracker = struct.pack("<IIII16s64x", 96, 0xA0000003, 88, 0, b"FIXTURE")
    result = await _analyze_shortcut(tmp_path / "tracker.lnk", _shortcut(extra_data=tracker))

    data = result.features["tracker_data"]
    assert isinstance(data, dict)
    assert data["machine_identifier"] == "FIXTURE"


@pytest.mark.asyncio
async def test_corrupt_truncated_lnk_returns_partial_with_errors(tmp_path: Path) -> None:
    file_path = tmp_path / "truncated.lnk"
    file_path.write_bytes(b"L\x00\x00")

    analyzer = LNKAnalyzer()
    result = await analyzer.analyze(file_path, _ctx(file_path))

    assert result.analyzer_name == "lnk"
    assert result.format_type == "LNK"
    assert result.errors
    assert "header" in result.errors[0].lower() or "parse" in result.errors[0].lower()
    assert "file_size" in result.features
    assert result.risk_score >= 0


@pytest.mark.asyncio
async def test_truncated_string_keeps_prior_fields_and_their_byte_ranges(tmp_path: Path) -> None:
    target = r".\資料\readme.txt"
    path = tmp_path / "incomplete.lnk"
    raw = _shortcut(relative_path=target, arguments="one")
    path.write_bytes(raw[:-6])
    result = await LNKAnalyzer().analyze(path, _ctx(path))
    value = target.encode("utf-16le")
    assert result.errors == [f"truncated CommandLineArguments at byte {80 + len(value)}"]
    assert result.features["target_path"] == target
    sources = result.features["field_sources"]
    assert (
        sources["target_path"]
        == sources["relative_path"]
        == {
            "structure": "StringData",
            "field": "RelativePath",
            "offset": 78,
            "size": len(value),
            "encoding": "utf-16le",
        }
    )
    assert raw[78 : 78 + len(value)] == value
    assert "arguments" not in sources


@pytest.mark.asyncio
async def test_overlong_field_keeps_following_fields_and_reports_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("malscan_worker.analyzers.lnk_analyzer._MAX_TEXT_UNITS", 4)
    path = tmp_path / "limited.lnk"
    path.write_bytes(_shortcut(relative_path="notes.txt", arguments="one"))
    result = await LNKAnalyzer().analyze(path, _ctx(path))
    assert result.features["resource_limited"] is True
    assert result.errors == ["RelativePath exceeds the 4 unit limit."]
    assert result.errors[0] in result.features["limitations"]
    assert result.features["arguments"] == "one"
    assert "target_path" not in result.features["field_sources"]
    assert "relative_path" not in result.features["field_sources"]


@pytest.mark.asyncio
async def test_unicode_local_link_info_uses_recorded_fields_with_extents(tmp_path: Path) -> None:
    base = "C:\\資料"
    suffix = "報告.txt"
    # Extended LinkInfo carries ANSI and Unicode versions of both paths.
    volume = struct.pack("<IIII", 17, 3, 123, 16) + b"\0"
    local = b"C:\\local\0"
    tail = b"report.txt\0"
    local_wide = (base + "\0").encode("utf-16le")
    tail_wide = (suffix + "\0").encode("utf-16le")
    local_off = 36 + len(volume)
    tail_off = local_off + len(local)
    wide_off = tail_off + len(tail)
    tail_wide_off = wide_off + len(local_wide)
    header = struct.pack(
        "<9I",
        tail_wide_off + len(tail_wide),
        36,
        1,
        36,
        local_off,
        0,
        tail_off,
        wide_off,
        tail_wide_off,
    )
    info = header + volume + local + tail + local_wide + tail_wide
    raw = _shortcut(link_info=info)
    result = await _analyze_shortcut(tmp_path / "local.lnk", raw)
    fields = result.features
    assert fields["target_path"] == base + "\\" + suffix
    sources = fields["field_sources"]
    assert sources["target_path"]["components"] == ["local_base_path", "common_path_suffix"]
    for key, name, value, offset in (
        ("local_base_path", "LocalBasePathUnicode", base, wide_off),
        ("common_path_suffix", "CommonPathSuffixUnicode", suffix, tail_wide_off),
    ):
        record = sources[key]
        assert (record["field"], record["offset"]) == (name, 76 + offset)
        assert record["size"] == len(value.encode("utf-16le"))
        stored = raw[record["offset"] : record["offset"] + record["size"]]
        assert stored.decode(record["encoding"]) == fields[key] == value


@pytest.mark.asyncio
async def test_indicator_logic_cmd_chain_encoded_and_hidden(tmp_path: Path) -> None:
    command = "Write-Output fixture"
    encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
    shortcut = _shortcut(
        relative_path=r".\fixture\powershell.exe",
        arguments=f"-w hidden -enc {encoded}",
    )
    result = await _analyze_shortcut(tmp_path / "encoded.lnk", shortcut)

    types = {str(ind["type"]) for ind in result.indicators}
    assert {"cmd_chain", "encoded_command", "hidden_execution"} <= types
    assert result.features["decoded_command"] == command
    heuristic_map = {heuristic.key: heuristic for heuristic in result.heuristics}
    assert heuristic_map["script.encoded_command_execution"].scope == "lnk"


@pytest.mark.asyncio
async def test_cmd_chain_with_scripting_engine_and_args_without_operators(tmp_path: Path) -> None:
    shortcut = _shortcut(relative_path=r".\fixture\cmd.exe", arguments="/c echo fixture")
    result = await _analyze_shortcut(tmp_path / "engine-args.lnk", shortcut)

    assert "cmd_chain" in {ind["type"] for ind in result.indicators}


@pytest.mark.asyncio
async def test_hidden_execution_detected_for_show_command_7(tmp_path: Path) -> None:
    result = await _analyze_shortcut(tmp_path / "show7.lnk", _shortcut(show_command=7))

    indicators = {ind["type"]: ind for ind in result.indicators}
    assert indicators["hidden_execution"]["severity"] == "high"


@pytest.mark.asyncio
@pytest.mark.parametrize("length, expected", [(500, False), (501, True)])
async def test_long_arguments_threshold_over_500(
    tmp_path: Path, length: int, expected: bool
) -> None:
    shortcut = _shortcut(relative_path=r".\notes.txt", arguments="A" * length)
    result = await _analyze_shortcut(tmp_path / "longargs.lnk", shortcut)

    assert ("long_arguments" in {ind["type"] for ind in result.indicators}) is expected


@pytest.mark.asyncio
async def test_suspicious_target_location_path(tmp_path: Path) -> None:
    shortcut = _shortcut(relative_path=r"..\Downloads\viewer.exe")
    result = await _analyze_shortcut(tmp_path / "target-location.lnk", shortcut)

    assert "suspicious_target" in {ind["type"] for ind in result.indicators}


@pytest.mark.asyncio
async def test_header_exposes_top_level_timestamps(tmp_path: Path) -> None:
    header = _build_lnk_header(
        creation_time=132271296000000000,
        access_time=132271296100000000,
        write_time=132271296200000000,
    )
    result = await _analyze_shortcut(tmp_path / "timestamps.lnk", header + bytes(4))

    assert isinstance(result.features["creation_time"], str)
    assert isinstance(result.features["access_time"], str)
    assert isinstance(result.features["modification_time"], str)


@pytest.mark.asyncio
async def test_network_link_info_projects_target_and_command_text(tmp_path: Path) -> None:
    share = r"\\fixture.invalid\docs"
    name = share.encode("ascii") + b"\0"
    network = struct.pack("<5I", 20 + len(name), 0, 20, 0, 0) + name
    suffix = b"notes.txt\0"
    header_size = 28
    suffix_offset = header_size + len(network)
    header = struct.pack(
        "<7I", suffix_offset + len(suffix), header_size, 2, 0, 0, header_size, suffix_offset
    )
    workdir = r"C:\Users\Public"
    args = "curl --version"
    shortcut = _shortcut(link_info=header + network + suffix, working_dir=workdir, arguments=args)
    result = await _analyze_shortcut(tmp_path / "network.lnk", shortcut)

    target = share + r"\notes.txt"
    assert result.features["target_path"] == target
    assert result.features["network_path"] == share
    assert result.features["text_preview"] == f"{target} {args}\n{target}\n{workdir}\n{share}"
    assert result.features["download_operations"] == ["curl_or_wget"]
    assert result.features["exec_operations"] == []
    assert {"network_target", "download_command"} <= {ind["type"] for ind in result.indicators}
    assert "script.download_execute_chain" not in {item.key for item in result.heuristics}


@pytest.mark.asyncio
async def test_lnk_downloader_without_post_download_execution_does_not_emit_download_execute_chain(
    tmp_path: Path,
) -> None:
    shortcut = _shortcut(relative_path=r".\fixture\cmd.exe", arguments="/c echo curl --version")
    result = await _analyze_shortcut(tmp_path / "download-only.lnk", shortcut)

    assert "script.download_execute_chain" not in {item.key for item in result.heuristics}
    assert result.features["download_operations"] == ["curl_or_wget"]
    assert result.features["exec_operations"] == []


@pytest.mark.asyncio
async def test_lnk_analyze_emits_lolbin_heuristic_from_command_chain(tmp_path: Path) -> None:
    shortcut = _shortcut(relative_path=r".\fixture\mshta.exe", arguments="https://example.invalid/")
    result = await _analyze_shortcut(tmp_path / "lolbin.lnk", shortcut)

    heuristic_map = {heuristic.key: heuristic for heuristic in result.heuristics}
    assert heuristic_map["lolbin.execution_chain"].scope == "lnk"


@pytest.mark.asyncio
async def test_lnk_heuristics_use_full_projected_text_beyond_preview_limit(tmp_path: Path) -> None:
    shortcut = _shortcut(
        relative_path=r".\notes.txt",
        arguments="A" * 1005 + " System.Management.Automation.AmsiUtils",
    )
    result = await _analyze_shortcut(tmp_path / "late-marker.lnk", shortcut)

    assert len(str(result.features["text_preview"])) == 1000
    assert "script.amsi_bypass" in {item.key for item in result.heuristics}


@pytest.mark.asyncio
async def test_lnk_projected_encoded_strings_detect_non_enc_markers(tmp_path: Path) -> None:
    encoded = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ=="
    shortcut = _shortcut(
        relative_path=r".\fixture\powershell.exe",
        arguments=f"Write-Output '[Convert]::FromBase64String {encoded}'",
    )
    result = await _analyze_shortcut(tmp_path / "encoded-projected.lnk", shortcut)

    markers = [encoded, "[convert]::frombase64string", "frombase64string"]
    assert result.features["encoded_strings"] == markers
    heuristic_map = {heuristic.key: heuristic for heuristic in result.heuristics}
    assert heuristic_map["script.encoded_command_execution"].evidence["encoded_strings"] == tuple(
        markers
    )
