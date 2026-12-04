from pathlib import Path

import pytest
from malscan_worker.analyzers.registry import get_default_analyzer_registry
from malscan_worker.storage import download_file


@pytest.mark.parametrize(
    ("name", "staged_name", "expected_analyzer"),
    [("../../note.JS", "input.JS", "script"), ("note.bad-ext", "input.bin", None)],
)
async def test_storage_uses_only_the_validated_suffix(
    tmp_path, mocker, name, staged_name, expected_analyzer
):
    store = mocker.patch("malscan_worker.storage.get_minio_client").return_value

    def write_object(*, bucket_name, object_name, file_path):
        assert object_name == "uploads/by-content/opaque-key"
        Path(file_path).write_text("atob('bG9jYWw=')\n")

    store.fget_object.side_effect = write_object
    path = await download_file("uploads/by-content/opaque-key", tmp_path, name)
    assert path == tmp_path / staged_name
    analyzer = get_default_analyzer_registry().detect(path, "text/plain")
    assert (analyzer.name if analyzer else None) == expected_analyzer
