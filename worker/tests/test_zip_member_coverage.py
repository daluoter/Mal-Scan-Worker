import json
import zipfile
from pathlib import Path
from uuid import uuid4

import pytest
import pyzipper
from malscan_worker.extractors import ExtractionLimits, zip_handler
from malscan_worker.extractors.base import FailedMember
from malscan_worker.quality.corpus import fixture_bytes
from malscan_worker.stages.archive_extract import ArchiveExtractStage
from malscan_worker.stages.base import StageContext


@pytest.mark.asyncio
@pytest.mark.parametrize("abort_after_failure", [False, True])
async def test_bad_crc_stage_reports_member_and_coverage(
    tmp_path, monkeypatch, abort_after_failure
):
    manifest = Path(__file__).resolve().parents[1] / "quality" / "archive-v1.json"
    definitions = json.loads(manifest.read_text())["fixtures"]
    source = tmp_path / "notes.zip"
    source.write_bytes(fixture_bytes(definitions, "zip-bad-crc"))
    if abort_after_failure:
        # Exercise the stream-abort path without generating an oversized fixture.
        monkeypatch.setattr(
            zip_handler,
            "_stream_limit_reason",
            lambda **counts: (
                "Zip bomb: total extracted bytes exceeded during extraction"
                if counts["current_total_extracted_bytes"]
                else None
            ),
        )
    context = StageContext(
        job_id=str(uuid4()),
        file_id="file",
        storage_key="key",
        sha256="hash",
        original_filename=source.name,
        file_path=source,
    )
    result = await ArchiveExtractStage().execute(context)
    assert result.status == "partial"
    assert result.findings["failed_members"] == [
        {"origin_path": "b-damaged.txt", "occurrence_index": 1, "reason": "corrupt_zip_member"}
    ]
    assert result.findings["resource_limited"] is abort_after_failure
    assert "corrupt_zip_member" in result.findings["warnings"]
    if abort_after_failure:
        assert result.findings["limit_reason"] == "extraction_bytes_limit"
        assert result.findings["sub_jobs_created"] == result.findings["extracted_count"] == 0
    else:
        assert result.findings["reason"] == "corrupt_zip_member"
        assert result.findings["extracted_count"] == 2


def test_missing_aes_decoder_preserves_plain_zip_member(tmp_path, monkeypatch):
    source = tmp_path / "mixed.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("plain.txt", b"readable")
    with pyzipper.AESZipFile(source, "a", encryption=pyzipper.WZ_AES) as archive:
        archive.setpassword(source.stem.encode())
        archive.writestr("locked.txt", b"private fixture")

    monkeypatch.setattr(zip_handler, "_HAS_PYZIPPER", False)
    result = zip_handler.ZipHandler().extract(source, tmp_path / "out", ExtractionLimits())
    assert result.password_protected
    assert [item.origin_path for item in result.files] == ["plain.txt"]
    assert Path(result.files[0].path).read_bytes() == b"readable"
    assert result.failed_members == [FailedMember("locked.txt", 1, "zip_aes_decoder_unavailable")]
