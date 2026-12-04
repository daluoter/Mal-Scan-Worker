"""Script derivations carry occurrence identities through the shared child submission ports."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from malscan_worker.analyzers.script_analyzer import ScriptAnalyzer
from malscan_worker.budget import BudgetLimits, InMemoryRootBudget, reservation_key
from malscan_worker.stages.base import StageContext
from malscan_worker.stages.format_analysis import FormatAnalysisStage


def _context(directory: Path, *payloads: bytes) -> StageContext:
    source = directory / "notes.js"
    raw = b"\n".join(b"atob('" + base64.b64encode(value) + b"');" for value in payloads)
    source.write_bytes(raw)
    return StageContext(
        job_id=str(uuid4()),
        file_id=str(uuid4()),
        root_job_id=str(uuid4()),
        storage_key="source",
        sha256=hashlib.sha256(raw).hexdigest(),
        original_filename=source.name,
        file_path=source,
        depth=1,
        artifact_id="parent",
        root_artifact_id="root",
        root_budget=InMemoryRootBudget(BudgetLimits()),
        analysis_services=SimpleNamespace(max_depth=3, submit_child=AsyncMock()),
    )


@pytest.mark.asyncio
async def test_same_bytes_at_distinct_ranges_keep_identities_and_retry_budget(tmp_path: Path):
    ctx = _context(tmp_path, b"abc", b"abc")
    paths: list[Path] = []

    async def submit(**kwargs: Any) -> str:
        path = Path(kwargs["file_path"])
        assert path.read_bytes() == b"abc"
        paths.append(path)
        assert kwargs["parent_job_id"] == ctx.job_id
        assert kwargs["root_job_id"] == ctx.root_job_id
        assert kwargs["ancestor_hashes"] == {ctx.sha256}
        assert kwargs["archive_type"] == "script"
        return "child-" + str(kwargs["origin_path"].split("/")[-1])

    ctx.analysis_services.submit_child.side_effect = submit
    expected_origins = [
        "script-derived/javascript.atob/6-10",
        "script-derived/javascript.atob/20-24",
    ]
    for _ in range(2):
        result = await FormatAnalysisStage().execute(ctx)
        derivation = result.findings["features"]["script_derivation"]
        assert (result.status, derivation["status"]) == ("ok", "complete")
        assert result.findings["sub_jobs_created"] == 2
        assert result.artifacts == ["child-6-10", "child-20-24"]
        outputs = result.findings["extracted_outputs"]
        assert [row["source"] for row in outputs] == expected_origins
        for row, item in zip(outputs, derivation["items"], strict=True):
            assert row["analysis_state"] == item["analysis_state"] == "submitted"
            assert row["artifact_id"] == item["artifact_id"]
            assert item["parent_sha256"] == ctx.sha256
            assert row["sha256"] == item["sha256"] == hashlib.sha256(b"abc").hexdigest()
            assert row["size"] == item["size"] == 3
            assert "path" not in row and "budget_key" not in row
        snapshot = await ctx.root_budget.snapshot()
        assert (snapshot.used_files, snapshot.used_bytes) == (2, 6)
        assert set(snapshot.reservations) == {
            reservation_key(ctx.job_id, "format-analysis", origin) for origin in expected_origins
        }
        assert all(not path.parent.exists() for path in paths)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("guard", "error"),
    [
        ("skip", "script_child_not_submitted"),
        ("no_port", "script_child_not_submitted"),
        ("depth", "max depth 3 reached"),
        ("no_budget", "root_budget_unavailable"),
    ],
)
async def test_script_submission_guards_run_before_materialization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, guard: str, error: str
):
    ctx = _context(tmp_path, b"abc")
    budget, port = ctx.root_budget, ctx.analysis_services.submit_child
    if guard == "skip":
        ctx.skip_artifact_submission = True
    elif guard == "no_port":
        ctx.analysis_services = None
    elif guard == "depth":
        ctx.depth = 3
    else:
        ctx.root_budget = None

    temporary = Mock(side_effect=AssertionError("unexpected output directory"))
    monkeypatch.setattr("malscan_worker.stages.format_analysis.TemporaryDirectory", temporary)
    result = await FormatAnalysisStage().execute(ctx)
    derivation = result.findings["features"]["script_derivation"]
    assert (result.status, derivation["status"]) == ("partial", "partial")
    assert error in result.findings["errors"]
    assert derivation["items"][0]["analysis_state"] == "not_submitted"
    assert "artifact_id" not in derivation["items"][0]
    assert result.artifacts == result.findings["extracted_outputs"] == []
    assert (await budget.snapshot()).used_files == 0
    port.assert_not_awaited()
    temporary.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("limits", "expired", "error"),
    [
        (BudgetLimits(max_files=1), False, "root_file_limit"),
        (BudgetLimits(max_bytes=3), False, "root_expanded_bytes_limit"),
        (BudgetLimits(), True, "analysis_attempt_deadline"),
    ],
)
async def test_root_limit_reports_unsubmitted_ranges_and_keeps_granted_siblings(
    tmp_path: Path, limits: BudgetLimits, expired: bool, error: str
):
    ctx = _context(tmp_path, b"abc", b"def")
    ctx.root_budget = InMemoryRootBudget(
        limits,
        deadline_at=datetime.now(timezone.utc) - timedelta(seconds=1) if expired else None,
    )
    port = ctx.analysis_services.submit_child
    port.return_value = "first-id"
    result = await FormatAnalysisStage().execute(ctx)
    derivation = result.findings["features"]["script_derivation"]
    assert result.status == derivation["status"] == "partial"
    assert result.findings["errors"] == [error]
    assert result.findings["resource_limited"] is True
    states = [row["analysis_state"] for row in derivation["items"]]
    assert states == ["not_submitted" if expired else "submitted", "not_submitted"]
    assert "artifact_id" not in derivation["items"][-1]
    accepted = 0 if expired else 1
    assert port.await_count == result.findings["sub_jobs_created"] == accepted
    assert len(result.artifacts) == result.findings["extracted_artifacts_count"] == accepted
    snapshot = await ctx.root_budget.snapshot()
    assert (snapshot.used_files, snapshot.used_bytes) == (accepted, 3 * accepted)
    assert not list(tmp_path.glob("script-derived-*"))


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [None, RuntimeError("private port argument")])
async def test_service_failure_retains_sibling_evidence(tmp_path: Path, failure: Exception | None):
    ctx = _context(tmp_path, b"abc", b"def", b"ghi")
    ctx.analysis_services.submit_child.side_effect = ["first", failure, "last"]
    result = await FormatAnalysisStage().execute(ctx)
    report = result.findings["features"]["script_derivation"]
    assert report["status"] == result.status == "partial"
    assert "private port argument" not in json.dumps(result.findings)
    assert result.artifacts == ["first", "last"]
    assert result.findings["sub_jobs_created"] == 2
    assert [row["analysis_state"] for row in report["items"]] == [
        "submitted",
        "submission_failed",
        "submitted",
    ]
    assert report["items"][0]["artifact_id"] == "first"
    assert "artifact_id" not in report["items"][1]
    assert report["items"][2]["artifact_id"] == "last"
    assert not list(tmp_path.glob("script-derived-*"))


@pytest.mark.asyncio
async def test_cancellation_removes_materialized_bytes_and_keeps_source(tmp_path: Path):
    ctx = _context(tmp_path, b"abc", b"def")
    source = tmp_path / "notes.js"
    original = source.read_bytes()
    entered = asyncio.Event()
    paths: list[Path] = []

    async def submit(**kwargs: Any) -> str:
        path = Path(kwargs["file_path"])
        assert path.read_bytes() == b"abc"
        paths.append(path)
        entered.set()
        await asyncio.Event().wait()
        raise AssertionError("the submission should have been cancelled")

    ctx.analysis_services.submit_child.side_effect = submit
    task = asyncio.create_task(FormatAnalysisStage().execute(ctx))
    try:
        await asyncio.wait_for(entered.wait(), timeout=5)
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert not paths[0].parent.exists()
    assert source.read_bytes() == original


@pytest.mark.asyncio
async def test_self_hosted_record_failure_and_duplicate_do_not_hide_valid_queue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ctx = _context(tmp_path, b"abc", b"abc", b"abc", b"abc")
    ctx.analysis_services = None
    ctx.job = SimpleNamespace(id=ctx.job_id, depth=1)
    records = AsyncMock(
        side_effect=[
            RuntimeError("private storage detail"),
            {"id": "failed"},
            {"id": "sent"},
            {"id": "copy"},
        ]
    )
    queue = AsyncMock(side_effect=[None, "child-job"])
    monkeypatch.setattr("malscan_worker.stages.format_analysis.create_artifact", records)
    monkeypatch.setattr(
        "malscan_worker.stages.format_analysis.InternalJobSubmitter.get_instance",
        AsyncMock(return_value=SimpleNamespace(submit_subjob=queue)),
    )
    result = await FormatAnalysisStage().execute(ctx)
    report = result.findings["features"]["script_derivation"]
    assert result.status == report["status"] == "partial"
    assert "private storage detail" not in json.dumps(result.findings)
    assert result.artifacts == ["failed", "sent", "copy"]
    assert result.findings["sub_jobs_created"] == 1
    assert [row.get("artifact_id") for row in report["items"]] == [None, "failed", "sent", "copy"]
    assert [row["analysis_state"] for row in report["items"]] == [
        "submission_failed",
        "submission_failed",
        "submitted",
        "skipped_duplicate",
    ]
    assert records.await_args_list[-1].kwargs["extraction_note"] == "duplicate_within_extraction"
    assert [call.kwargs["artifact_id"] for call in queue.await_args_list] == ["failed", "sent"]
    assert not list(tmp_path.glob("script-derived-*"))


@pytest.mark.asyncio
@pytest.mark.parametrize("bad_field", ["parent_sha256", "sha256", "size", "source"])
async def test_script_output_rejects_inconsistent_identity_before_reserving(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_field: str
):
    ctx = _context(tmp_path, b"abc")
    source = tmp_path / "notes.js"
    analysis = await ScriptAnalyzer().analyze(source, ctx)
    item = analysis.features["script_derivation"]["items"][0]
    item.update({bad_field: None, "analysis_state": "submitted", "artifact_id": "unverified"})
    monkeypatch.setattr(ScriptAnalyzer, "analyze", AsyncMock(return_value=analysis))
    result = await FormatAnalysisStage().execute(ctx)
    assert result.status == "partial"
    assert "unverified" not in json.dumps(result.findings)
    assert result.artifacts == []
    assert item["analysis_state"] == "not_submitted"
    assert (await ctx.root_budget.snapshot()).used_files == 0
    ctx.analysis_services.submit_child.assert_not_awaited()
    assert not list(tmp_path.glob("script-derived-*"))
