from pathlib import Path

import py7zr
import pytest
from malscan_worker.extractors import ExtractionLimits
from malscan_worker.extractors.base import FailedMember
from malscan_worker.extractors.sevenz_handler import SevenZipHandler


@pytest.mark.parametrize("damaged", [False, True])
def test_plain_sevenz_with_supplied_password_uses_file_evidence(tmp_path, damaged):
    path = tmp_path / "reading.7z"
    before = b"first archive note"
    middle = b"second archive note"
    with py7zr.SevenZipFile(path, "w", filters=[{"id": py7zr.FILTER_COPY}]) as archive:
        archive.writestr(before, "first.txt")
        archive.writestr(middle, "second.txt")
    if damaged:
        original = path.read_bytes()
        assert original.count(middle) == 1
        path.write_bytes(original.replace(middle, middle.upper()))

    limits = ExtractionLimits(reserve_output=lambda *_: None)
    out = tmp_path / "extracted"
    result = SevenZipHandler().extract(path, out, limits, password=path.stem)
    assert not result.password_protected
    assert result.warnings == (["corrupt_7z_archive"] if damaged else [])
    assert result.failed_members == (
        [FailedMember("second.txt", 1, "corrupt_7z_archive")] if damaged else []
    )
    assert [(item.origin_path, Path(item.path).read_bytes()) for item in result.files] == (
        [("first.txt", before)] if damaged else [("first.txt", before), ("second.txt", middle)]
    )
    assert (out / "1" / "second.txt").exists() is not damaged
