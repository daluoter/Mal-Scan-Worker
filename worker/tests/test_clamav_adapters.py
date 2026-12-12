"""Scanner failures and findings retain distinct report semantics."""

import asyncio
import sys
import time
from unittest.mock import AsyncMock

import pytest
from malscan_worker.dispatch_metrics import collect
from malscan_worker.stages import clamav


@pytest.mark.parametrize(
    "version,expected",
    [
        (
            "ClamAV 1.4.3/28153/Wed Oct 14 06:24:15 2026",
            {
                "tool_version": "ClamAV 1.4.3/28153/Wed Oct 14 06:24:15 2026",
                "engine_version": "1.4.3",
                "database_version": "28153",
                "database_timestamp": "Wed Oct 14 06:24:15 2026",
            },
        ),
        (
            "ClamAV 1.4.3/28153",
            {
                "tool_version": "ClamAV 1.4.3/28153",
                "engine_version": "1.4.3",
                "database_version": "28153",
            },
        ),
        ("ClamAV 1.4.3", {"tool_version": "ClamAV 1.4.3", "engine_version": "1.4.3"}),
        ("unrecognized scanner build", {"tool_version": "unrecognized scanner build"}),
        (
            "ClamAV 1.4.3/not-a-database-version",
            {"tool_version": "ClamAV 1.4.3/not-a-database-version"},
        ),
        (None, {}),
        ("", {}),
    ],
)
def test_version_metadata_preserves_only_observed_engine_and_database_fields(version, expected):
    assert clamav.version_metadata(version) == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "code,stdout,stderr,status,infected",
    [
        (0, "sample: OK\n", "", "ok", False),
        (1, "sample: Eicar-Test-Signature FOUND\n", "", "ok", True),
        (2, "", "database missing", "failed", None),
        (1, "unreadable scanner output", "", "failed", None),
    ],
)
async def test_cli_scan_interprets_exit_codes(
    monkeypatch, stage_context, code, stdout, stderr, status, infected
):
    monkeypatch.setattr(clamav.settings, "clamav_mode", "cli")
    command = AsyncMock(side_effect=[(code, stdout, stderr), (0, "ClamAV 1.5/123/date", "")])
    monkeypatch.setattr(clamav, "_command", command)
    result = await clamav.ClamAVStage().execute(stage_context)
    assert result.status == status
    assert result.findings.get("infected") is infected
    if infected is not None:
        assert result.tool_version == "ClamAV 1.5/123/date"
    else:
        assert result.error
    assert "--scan-archive=no" in command.call_args_list[0].args


@pytest.mark.asyncio
@pytest.mark.parametrize("emit_marker", [True, False])
async def test_cli_startup_needs_the_target_marker_and_preserves_detection(
    monkeypatch, stage_context, emit_marker
):
    # Exercise the actual asynchronous pipes with a scanner that can omit or
    # repeat the verbose marker. The finding and version must survive either case.
    launch = asyncio.create_subprocess_exec
    scanner = """
import sys
if '--version' in sys.argv:
    print('ClamAV 1.4.6/28208/date')
else:
    assert '--verbose' in sys.argv
    print('Scanning another-file')
    if sys.argv[1] == 'True':
        print('Scanning', sys.argv[-1], flush=True)
        print('Scanning', sys.argv[-1], flush=True)
    print(sys.argv[-1] + ': Test-Signature FOUND')
    sys.exit(1)
"""

    async def run_scanner(_binary, *args, **kwargs):
        return await launch(sys.executable, "-c", scanner, str(emit_marker), *args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", run_scanner)
    monkeypatch.setattr(clamav.settings, "clamav_max_database_age_seconds", None)
    with collect() as operations:
        result = await clamav._scan_cli(stage_context.file_path)
    assert result == (True, "Test-Signature", "ClamAV 1.4.6/28208/date")
    assert operations["clamav_cli"]["count"] == operations["clamav_version"]["count"] == 1
    if emit_marker:
        assert operations["clamav_startup"]["count"] == 1
        assert 0 < operations["clamav_startup"]["total_us"] <= operations["clamav_cli"]["total_us"]
    else:
        assert "clamav_startup" not in operations


@pytest.mark.asyncio
async def test_verbose_cli_timeout_still_terminates_the_scanner(monkeypatch):
    monkeypatch.setattr(clamav.settings, "stage_timeout_seconds", 0.1)
    with pytest.raises(TimeoutError):
        await clamav._command(sys.executable, "-c", "import time; time.sleep(60)", "--verbose", "x")


@pytest.mark.asyncio
async def test_daemon_stream_error_does_not_become_detection(monkeypatch, stage_context):
    monkeypatch.setattr(clamav.settings, "clamav_mode", "daemon")
    monkeypatch.setattr(
        clamav,
        "_scan_stream_sync",
        lambda data: {"stream": ("ERROR", "INSTREAM size limit exceeded")},
    )
    result = await clamav.ClamAVStage().execute(stage_context)
    assert result.status == "failed"
    assert "infected" not in result.findings
    assert "size limit" in result.error


@pytest.mark.asyncio
async def test_daemon_scan_records_actual_version(monkeypatch, stage_context):
    monkeypatch.setattr(clamav.settings, "clamav_mode", "daemon")
    monkeypatch.setattr(clamav, "_scan_stream_sync", lambda data: None)
    monkeypatch.setattr(clamav, "_daemon_version", lambda: "ClamAV 1.5/123/date")
    result = await clamav.ClamAVStage().execute(stage_context)
    assert result.status == "ok"
    assert result.findings["infected"] is False
    assert result.tool_version == "ClamAV 1.5/123/date"


@pytest.mark.asyncio
async def test_daemon_result_exposes_separate_engine_and_database_versions(
    monkeypatch, stage_context
):
    version = "ClamAV 1.4.3/28153/Wed Oct 14 06:24:15 2026"
    monkeypatch.setattr(clamav.settings, "clamav_mode", "daemon")
    monkeypatch.setattr(clamav, "_scan_stream_sync", lambda data: None)
    monkeypatch.setattr(clamav, "_daemon_version", lambda: version)

    result = await clamav.ClamAVStage().execute(stage_context)

    assert result.status == "ok"
    assert result.findings["infected"] is False
    assert result.findings["engine_version"] == "1.4.3"
    assert result.findings["database_version"] == "28153"
    assert result.findings["database_timestamp"] == "Wed Oct 14 06:24:15 2026"
    assert result.findings["tool_version"] == result.tool_version == version


@pytest.mark.asyncio
async def test_missing_daemon_version_does_not_invent_database_metadata(monkeypatch, stage_context):
    monkeypatch.setattr(clamav.settings, "clamav_mode", "daemon")
    monkeypatch.setattr(clamav, "_scan_stream_sync", lambda data: None)

    def unavailable_version():
        raise ConnectionError("Version endpoint unavailable")

    monkeypatch.setattr(clamav, "_daemon_version", unavailable_version)
    result = await clamav.ClamAVStage().execute(stage_context)

    assert result.status == "ok"
    assert result.findings["infected"] is False
    assert result.tool_version is None
    assert not {"tool_version", "engine_version", "database_version", "database_timestamp"} & set(
        result.findings
    )


@pytest.mark.asyncio
async def test_stale_cloud_database_is_a_coverage_failure(monkeypatch, stage_context, tmp_path):
    monkeypatch.setattr(clamav.settings, "clamav_mode", "cli")
    monkeypatch.setattr(clamav.settings, "clamav_database_path", str(tmp_path))
    monkeypatch.setattr(clamav.settings, "clamav_max_database_age_seconds", 604800)
    header = f"ClamAV-VDB:date:1:1:1:hash:sig:builder:{int(time.time()) - 604801}"
    (tmp_path / "daily.cvd").write_bytes(header.encode().ljust(512, b" "))
    command = AsyncMock()
    monkeypatch.setattr(clamav, "_command", command)
    result = await clamav.ClamAVStage().execute(stage_context)
    assert result.status == "failed"
    assert "stale" in result.error
    assert "infected" not in result.findings
    command.assert_not_called()
