"""Static literal decoding, source identity and resource limits."""
import base64
import codecs
import hashlib

import pytest
from malscan_worker.analyzers.script_derivation import MAX_SOURCE_BYTES, derive_literals


@pytest.mark.parametrize(
    ("kind", "expr", "comment", "bom", "codec"),
    [
        ("javascript", "const note = atob('YWJj');", "//", b"", "utf-8"),
        (
            "powershell",
            "$note = [System.Convert]::FromBase64String('YWJj')",
            "#",
            codecs.BOM_UTF16_LE,
            "utf-16-le",
        ),
        (
            "powershell",
            "$note = [convert]::frombase64string('YWJj')",
            "#",
            codecs.BOM_UTF16_BE,
            "utf-16-be",
        ),
    ],
)
def test_literal_coordinates_identify_exact_parent_bytes(kind, expr, comment, bom, codec):
    text = f"{comment} 備註🌿\r\n\t{expr}"
    raw = bom + text.encode(codec)
    report, payloads = derive_literals(raw, kind, False)
    assert payloads == [b"abc"]
    assert report["status"] == "complete"
    (item,) = report["items"]
    assert raw[item["byte_start"] : item["byte_end"]].decode(codec) == "YWJj"
    assert text[item["char_start"] : item["char_end"]] == "YWJj"
    assert item["parent_sha256"] == hashlib.sha256(raw).hexdigest()
    assert item["sha256"] == hashlib.sha256(payloads[0]).hexdigest()


@pytest.mark.parametrize(
    ("kind", "text", "status"),
    [
        ("javascript", "// atob('YWJj');", "no_match"),
        ("javascript", """const title = "atob('YWJj')";""", "no_match"),
        ("javascript", "/*\natob('YWJj');\n*/", "partial"),
        ("javascript", "const template = `\natob('YWJj');\n`;", "partial"),
        ("javascript", "const atob = 'unused';\natob('YWJj');", "partial"),
        ("javascript", "atob(data);", "partial"),
        ("powershell", "@'\n[Convert]::FromBase64String('YWJj')\n'@", "partial"),
        ("powershell", "# [Convert]::FromBase64String('YWJj')", "no_match"),
        ("javascript", "atob('AA=B');", "partial"),
        ("vbscript", "YWJj", "unsupported"),
    ],
)
def test_non_literal_does_not_create_bytes(kind, text, status):
    report, payloads = derive_literals(text.encode(), kind, False)
    assert report["status"] == status
    assert report["items"] == [] and payloads == []


@pytest.mark.parametrize(
    ("size", "count", "output_count", "limit"),
    [
        (1, 9, 8, "output_count_limit"),
        (65537, 1, 0, "output_byte_limit"),
        (65536, 5, 4, "total_output_byte_limit"),
    ],
)
def test_limits_preserve_only_supported_outputs(size, count, output_count, limit):
    token = base64.b64encode(b"x" * size)
    raw = (b"atob('" + token + b"');\n") * count
    report, payloads = derive_literals(raw, "javascript", False)
    assert len(payloads) == output_count
    assert report["status"] == "partial" and report["limitations"] == [limit]
    assert len({item["source"] for item in report["items"]}) == output_count


def test_incomplete_parent_never_produces_full_file_hash():
    report, payloads = derive_literals(
        b"atob('YWJj');" + b" " * MAX_SOURCE_BYTES, "javascript", True
    )
    assert report["limitations"] == ["input_byte_limit"] and payloads == []


@pytest.mark.parametrize("filename", ["notes.cmd", "notes.js"])
def test_analyzer_reports_truncated_source_for_each_script_family(tmp_path, monkeypatch, filename):
    from malscan_worker.analyzers import script_analyzer

    monkeypatch.setattr(script_analyzer, "MAX_SOURCE_BYTES", 64)
    path = tmp_path / filename
    path.write_bytes(b" " * 65)
    result = script_analyzer.ScriptAnalyzer()._analyze_sync(path)
    assert result.features["resource_limited"] is True
    assert result.errors == ["input_byte_limit"]
    assert result.features["script_derivation"]["status"] == "partial"


def test_analyzer_marks_derivation_output_limit(tmp_path):
    from malscan_worker.analyzers.script_analyzer import ScriptAnalyzer

    path = tmp_path / "notes.js"
    path.write_text("atob('YQ==');\n" * 9)
    result = ScriptAnalyzer()._analyze_sync(path)
    assert result.errors == ["output_count_limit"]
    assert result.features["resource_limited"] is True
    assert len(result.derived_payloads) == 8
