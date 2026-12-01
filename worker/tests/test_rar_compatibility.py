"""RAR coverage with small local fixtures and optional upstream native-tool controls."""

from __future__ import annotations

import hashlib
import os
import struct
import tarfile
import zlib
from pathlib import Path

import pytest
import rarfile
from malscan_worker.exceptions import ArchivePasswordRequiredError, ArchiveWrongPasswordError
from malscan_worker.extractors import ExtractionLimits, get_default_registry
from malscan_worker.extractors.base import FailedMember
from malscan_worker.extractors.rar_handler import RarHandler


def _block(kind, flags, body):
    header = struct.pack("<BHH", kind, flags, 7 + len(body)) + body
    return struct.pack("<H", zlib.crc32(header) & 0xFFFF) + header


def _stored_rar(entries):
    """Small RAR4 with stored text files, ordinary Unix metadata and valid CRCs."""
    records = [rarfile.RAR_ID, _block(0x73, 0, bytes(6))]
    for filename, content in entries:
        name = filename.encode("ascii")
        fields = struct.pack(
            "<IIBIIBBHI",
            len(content),
            len(content),
            rarfile.RAR_OS_UNIX,
            zlib.crc32(content),
            0x58210000,
            20,
            rarfile.RAR_M0,
            len(name),
            0o100644,
        )
        records.extend((_block(0x74, 0x8000, fields + name), content))
    records.append(_block(0x7B, 0, b""))
    return b"".join(records)


def test_stored_rar_detection_and_damaged_member_preserve_siblings(tmp_path):
    data = _stored_rar(
        [("one.txt", b"good one"), ("two.txt", b"bad two"), ("three.txt", b"good three")]
    )
    source = tmp_path / "upload.bin"
    source.write_bytes(data.replace(b"bad two", b"sad two"))
    handler = get_default_registry().detect(source, "application/octet-stream")
    assert isinstance(handler, RarHandler)
    out = tmp_path / "out"
    result = handler.extract(source, out, ExtractionLimits())
    assert result.warnings == ["rar_invalid_archive"]
    assert result.failed_members == [FailedMember("two.txt", 1, "rar_invalid_archive")]
    assert [
        (f.occurrence_index, f.origin_path, Path(f.path).read_bytes()) for f in result.files
    ] == [
        (0, "one.txt", b"good one"),
        (2, "three.txt", b"good three"),
    ]
    assert not (out / "1" / "two.txt").exists()


@pytest.mark.parametrize("signature", [rarfile.RAR_ID, rarfile.RAR5_ID])
def test_signature_only_is_detected_but_not_accepted_as_an_empty_archive(tmp_path, signature):
    path = tmp_path / "sample.bin"
    path.write_bytes(signature)
    handler = get_default_registry().detect(path, "")
    assert isinstance(handler, RarHandler)
    assert handler.extract(path, tmp_path / "out", ExtractionLimits()).warnings == [
        "rar_invalid_archive"
    ]


def test_valid_empty_and_duplicate_member_names(tmp_path):
    path = tmp_path / "sample.rar"
    path.write_bytes(_stored_rar([]))
    assert RarHandler().extract(path, tmp_path / "out", ExtractionLimits()).warnings == []
    path.write_bytes(_stored_rar([("note.txt", b"one"), ("note.txt", b"two"), ("other", b"ok")]))
    result = RarHandler().extract(path, tmp_path / "out", ExtractionLimits())
    assert result.warnings == ["rar_unsupported_member"]
    assert result.failed_members == [
        FailedMember("note.txt", 0, "rar_unsupported_member"),
        FailedMember("note.txt", 1, "rar_unsupported_member"),
    ]
    assert [(file.occurrence_index, file.origin_path) for file in result.files] == [(2, "other")]


@pytest.fixture(scope="module")
def rarfile_source():
    source = os.getenv("MALSCAN_TEST_RARFILE_SDIST")
    if not source:
        pytest.skip("Set MALSCAN_TEST_RARFILE_SDIST to the pinned rarfile-4.5 source distribution")
    data = Path(source)
    assert hashlib.sha256(data.read_bytes()).hexdigest() == (
        "7425d0afa180f0092db903abb1526a130b36858980aad90b3694f48e41420155"
    )
    return data


def _upstream_fixture(source, directory, filename):
    with tarfile.open(source) as release:
        member = release.extractfile("rarfile-4.5/test/files/" + filename)
        path = directory / "sample.bin"
        path.write_bytes(member.read())
    return path


@pytest.mark.parametrize(
    "name", ["rar3-solid.rar", "rar5-solid.rar", "rar5-crc.rar", "rar5-psw.rar", "rar5-hpsw.rar"]
)
def test_real_native_rar_payloads(rarfile_source, tmp_path, name):
    source = _upstream_fixture(rarfile_source, tmp_path, name)
    handler = get_default_registry().detect(source, "")
    assert isinstance(handler, RarHandler)
    protected = "psw" in name
    out = tmp_path / "out"
    if protected:
        with pytest.raises(ArchivePasswordRequiredError):
            handler.extract(source, out, ExtractionLimits())
    if name == "rar5-hpsw.rar":
        with pytest.raises(ArchiveWrongPasswordError):
            handler.extract(source, out, ExtractionLimits(), "incorrect-fixture-input")
    # The upstream test release uses its public fixture password.
    result = handler.extract(source, out, ExtractionLimits(), "password" if protected else None)
    assert result.password_protected == protected and result.warnings == []
    assert [f.origin_path for f in result.files] == ["stest1.txt", "stest2.txt"]
    expected = b"".join(f"{n:03d}\n".encode() for n in range(512))
    assert all(Path(f.path).read_bytes() == expected for f in result.files)


def test_missing_decompressor_keeps_the_stored_member(rarfile_source, tmp_path, monkeypatch):
    source = _upstream_fixture(rarfile_source, tmp_path, "rar5-crc.rar")
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(rarfile, "CURRENT_SETUP", None)
    result = RarHandler().extract(source, tmp_path / "out", ExtractionLimits())
    assert result.warnings == ["rar_decoder_unavailable"]
    assert result.failed_members == [FailedMember("stest1.txt", 0, "rar_decoder_unavailable")]
    assert [f.origin_path for f in result.files] == ["stest2.txt"]
    assert result.files[0].size == 2048
