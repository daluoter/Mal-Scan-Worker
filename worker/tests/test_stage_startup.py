"""Static stages defer document parsers and self-hosted adapters."""

import subprocess
import sys
from typing import Any
from unittest.mock import AsyncMock

import pytest


def test_document_parsers_load_on_first_document_without_queue_dependencies() -> None:
    # conftest imports both SQLAlchemy and the stages, so use a fresh interpreter.
    code = """
import asyncio
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

for name in ("sqlalchemy", "asyncpg", "aio_pika", "aiohttp", "fastapi", "pyclamd"):
    sys.modules[name] = None

from malscan_worker.quality.document_fixtures import build_document_fixture
from malscan_worker.stages import DocumentAnalysisStage
from malscan_worker.stages.base import StageContext

with TemporaryDirectory(dir="/tmp") as root:
    path = Path(root) / "sample"
    ctx = StageContext(Path(root).name, "file", "key", "digest", path.name, path)
    stage = DocumentAnalysisStage()
    path.write_text("ordinary text")
    assert asyncio.run(stage.execute(ctx)).status == "skipped"
    assert "oletools" not in sys.modules

    path.write_bytes(build_document_fixture("office-normal"))
    result = asyncio.run(stage.execute(ctx))
    assert result.status == "ok", result.findings
    assert result.findings["document_type"] == "ooxml"
    assert "oletools.olevba" in sys.modules
"""
    subprocess.run([sys.executable, "-c", code], timeout=30, check=True)


@pytest.mark.asyncio
async def test_stage_forwards_to_self_hosted_adapters(monkeypatch: pytest.MonkeyPatch) -> None:
    from malscan_worker import db
    from malscan_worker.stages import _submission
    from malscan_worker.utils.submission import InternalJobSubmitter

    create = AsyncMock(return_value={"id": "child"})
    connect = AsyncMock()
    monkeypatch.setattr(db, "create_artifact", create)
    monkeypatch.setattr(InternalJobSubmitter, "get_instance", connect)

    fields: dict[str, Any] = {
        "parent_id": None,
        "root_id": None,
        "depth": 0,
        "sha256": "test",
        "size": 1,
        "original_filename": "sample",
    }
    assert await _submission.create_artifact(**fields) == {"id": "child"}
    create.assert_awaited_once_with(**fields)
    assert await _submission.InternalJobSubmitter.get_instance() is connect.return_value
    connect.assert_awaited_once_with()
