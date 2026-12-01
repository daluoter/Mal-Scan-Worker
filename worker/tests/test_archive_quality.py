"""Verify the archived benign payload after resuming a real ZIP or 7z checkpoint."""

from pathlib import Path

import pytest
from malscan_worker.quality.corpus import fixture_bytes, load_corpus
from malscan_worker.runtime import AnalysisManifest, LocalObjectStore, RootBatchRunner
from malscan_worker.stages.archive_extract import ArchiveExtractStage
from malscan_worker.stages.filetype import FileTypeStage

CORPUS = Path(__file__).parents[1] / "quality" / "archive-v1.json"


@pytest.mark.asyncio
@pytest.mark.parametrize("case_id", ["aes-zip", "locked-sevenz"])
async def test_archive_fixture_wrong_then_correct_input_reuses_checkpoint(tmp_path, case_id):
    corpus = load_corpus(CORPUS)
    case = next(item for item in corpus["cases"] if item["id"] == case_id)
    source = tmp_path / case["filename"]
    source.write_bytes(fixture_bytes(corpus["fixtures"], case["fixture"]))
    manifest = AnalysisManifest.for_local_file(source)
    root_id = manifest.root_job_id

    def runner(answer=None):
        return RootBatchRunner(
            manifest=manifest,
            source_store=LocalObjectStore(tmp_path, read_only=True),
            result_store=LocalObjectStore(tmp_path / "results"),
            state_dir=tmp_path / "state",
            parallel_stages=[FileTypeStage()],
            sequential_stages=[ArchiveExtractStage()],
            passwords={root_id: answer} if answer else None,
        )

    initial = await runner().run()
    assert initial["job_status"] == "password_required"
    assert len(initial["artifacts"]) == 1
    wrong = await runner(case_id).run(resume=True)
    assert wrong["job_status"] == "password_required"
    assert wrong["artifacts"][0]["reason"] == "wrong_password"

    member = Path("reader-note.txt")
    final = await runner(member.stem).run(resume=True)
    assert final["job_status"] == "done"
    assert final["report_complete"] is True
    root, child = final["artifacts"]
    assert root["artifact_id"] == child["parent_id"] == root_id
    assert child["origin_path"] == member.name
    assert child["sha256"] == corpus["fixtures"]["note"]["sha256"]
    assert final["execution_budget"]["used_files"] == 1
    assert final["execution_budget"]["used_bytes"] == len(fixture_bytes(corpus["fixtures"], "note"))
