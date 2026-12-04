"""Recover bytes from a bounded subset of literal calls in inert script text."""

from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import re

from malscan_worker.analyzers.base import JsonValue

MAX_SOURCE_BYTES = 1024 * 1024
_MAX_ITEMS = 8
_MAX_SINGLE = 64 * 1024
_MAX_TOTAL = 256 * 1024

# A complete physical line may hold one assignment or a direct literal call.
# Reject mixed syntax across the source so text in an open template, here-string
# or block comment cannot be misinterpreted as a standalone expression.
_JS_ASSIGN = r"(?:(?:const|let|var)[ \t]+)?[a-zA-Z_$][\w$]*[ \t]*=[ \t]*"
_PS_ASSIGN = r"\$[\w]+[ \t]*=[ \t]*"
_ARGUMENT = (
    r"""[ \t]*\([ \t]*(?P<quote>['"])(?P<token>[A-Za-z0-9+/=]+)(?P=quote)[ \t]*\)[ \t]*;?[ \t]*"""
)
_JS_CALL = re.compile(rf"(?:{_JS_ASSIGN})?atob{_ARGUMENT}", re.ASCII)
_PS_CALL = re.compile(
    rf"(?:{_PS_ASSIGN})?\[(?:System\.)?Convert\]::FromBase64String{_ARGUMENT}", re.ASCII | re.I
)
_JS_MARKER = re.compile(r"\batob[ \t]*\(")
_PS_MARKER = re.compile(r"\bFromBase64String[ \t]*\(", re.I)
_LINE = re.compile(r"([^\r\n]*)(?:\r\n|\r|\n|$)")
# A plain quoted assignment cannot open a lexical construct on a later line.
_QUOTED = r"""(?:'[^'\\\x60]*'|"[^"\\\x60$]*")[ \t]*;?[ \t]*"""
_JS_TEXT = re.compile(rf"(?:{_JS_ASSIGN})?{_QUOTED}", re.ASCII)
_PS_TEXT = re.compile(rf"(?:{_PS_ASSIGN})?{_QUOTED}", re.ASCII | re.I)


def derive_literals(
    raw: bytes, script_type: str, truncated: bool
) -> tuple[dict[str, JsonValue], list[bytes]]:
    items: list[JsonValue] = []
    limitations: list[JsonValue] = []
    values: list[bytes] = []
    report: dict[str, JsonValue] = {
        "status": "no_match",
        "limits": {
            "max_input_bytes": MAX_SOURCE_BYTES,
            "max_items": _MAX_ITEMS,
            "max_single_bytes": _MAX_SINGLE,
            "max_total_bytes": _MAX_TOTAL,
        },
        "limitations": limitations,
        "items": items,
    }

    def limited(reason: str) -> None:
        report["status"] = "partial"
        if reason not in limitations:
            limitations.append(reason)

    if truncated or len(raw) > MAX_SOURCE_BYTES:
        limited("input_byte_limit")
        return report, values
    if script_type not in {"javascript", "powershell"}:
        report["status"] = "unsupported"
        limitations.append("unsupported_script_type")
        return report, values
    encoding, skip = "utf-8", 0
    for bom, name in (
        (codecs.BOM_UTF8, "utf-8"),
        (codecs.BOM_UTF16_LE, "utf-16-le"),
        (codecs.BOM_UTF16_BE, "utf-16-be"),
    ):
        if raw.startswith(bom):
            encoding, skip = name, len(bom)
            break
    try:
        text = raw[skip:].decode(encoding)
    except UnicodeError:
        limited("unsupported_source_encoding")
        return report, values
    if "\0" in text:
        limited("unsupported_source_encoding")
        return report, values

    if script_type == "javascript":
        call, marker, comment, quoted = _JS_CALL, _JS_MARKER, "//", _JS_TEXT
        method = "javascript.atob"
    else:
        call, marker, comment, quoted = _PS_CALL, _PS_MARKER, "#", _PS_TEXT
        method = "powershell.from_base64_string"
    if not marker.search(text):
        return report, values

    pending: list[tuple[str, int, int]] = []
    byte_cursor = skip
    found_marker = False
    outside_grammar = script_type == "javascript" and any(c in text for c in ("\u2028", "\u2029"))
    for line in _LINE.finditer(text):
        body = line[1].lstrip(" \t")
        if script_type == "javascript" and re.match(
            r"(?:(?:const|let|var)[ \t]+)?atob[ \t]*=", body
        ):
            outside_grammar = True
        if body and not body.startswith(comment) and not quoted.fullmatch(body):
            match = call.fullmatch(body)
            if match:
                found_marker = True
                if len(pending) < _MAX_ITEMS:
                    start = len(line[1]) - len(body) + match.start("token")
                    pending.append(
                        (
                            match["token"],
                            line.start() + start,
                            byte_cursor + len(line[1][:start].encode(encoding)),
                        )
                    )
                else:
                    limited("output_count_limit")
            else:
                found_marker |= bool(marker.search(body))
                outside_grammar = True
        byte_cursor += len(line[0].encode(encoding))
    if outside_grammar and found_marker:
        limited("unsupported_expression")
        return report, values

    parent_hash = hashlib.sha256(raw).hexdigest()
    total = 0
    for token, char_start, byte_start in pending:
        if len(token) > ((_MAX_SINGLE + 2) // 3) * 4:
            limited("output_byte_limit")
            continue
        try:
            value = base64.b64decode(token, validate=True)
        except (ValueError, binascii.Error):
            limited("invalid_base64")
            continue
        if base64.b64encode(value).decode("ascii") != token:
            limited("invalid_base64")
            continue
        if len(value) > _MAX_SINGLE:
            limited("output_byte_limit")
            continue
        if total + len(value) > _MAX_TOTAL:
            limited("total_output_byte_limit")
            break
        total += len(value)
        byte_end = byte_start + len(token.encode(encoding))
        items.append(
            {
                "method": method,
                "source": f"script-derived/{method}/{byte_start}-{byte_end}",
                "source_encoding": encoding,
                "byte_start": byte_start,
                "byte_end": byte_end,
                "char_start": char_start,
                "char_end": char_start + len(token),
                "parent_sha256": parent_hash,
                "sha256": hashlib.sha256(value).hexdigest(),
                "size": len(value),
                "filename": f"decoded-{byte_start}.bin",
                "analysis_state": "not_submitted",
            }
        )
        values.append(value)
    if items and not limitations:
        report["status"] = "complete"
    return report, values
