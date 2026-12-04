"""Windows LNK shortcut analyzer."""

from __future__ import annotations

import asyncio
import base64
import binascii
import re
import struct
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, cast

from malscan_worker.analyzers.base import (
    AnalyzerIndicator,
    AnalyzerResult,
    FormatAnalyzer,
    JsonValue,
)
from malscan_worker.analyzers.script_analyzer import (
    _DOWNLOAD_PATTERNS,
    _EXEC_PATTERNS,
    _FILE_PATTERNS,
    _NETWORK_PATTERNS,
    _PROCESS_PATTERNS,
    _REGISTRY_PATTERNS,
    ScriptAnalyzer,
)
from malscan_worker.heuristics.script import build_script_heuristics

if TYPE_CHECKING:
    from malscan_worker.stages.base import StageContext

_LNK_MIME_TYPES = {"application/x-ms-shortcut", "application/x-ms-lnk"}
_MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024
_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_MAX_TEXT_UNITS = 8192
_MAX_EXTRA_BLOCKS = 128
_HEADER_FIELDS = (
    ("link_flags", "LinkFlags", 20, 4),
    ("file_attributes", "FileAttributes", 24, 4),
    ("creation_time", "CreationTime", 28, 8),
    ("access_time", "AccessTime", 36, 8),
    ("modification_time", "WriteTime", 44, 8),
    ("file_size", "FileSize", 52, 4),
    ("show_command", "ShowCommand", 60, 4),
    ("hot_key", "HotKey", 64, 2),
)
_STRING_DATA_FIELDS = (
    (0x04, "description", "NameString"),
    (0x08, "relative_path", "RelativePath"),
    (0x10, "working_dir", "WorkingDir"),
    (0x20, "arguments", "CommandLineArguments"),
    (0x40, "icon_location", "IconLocation"),
)
_STATIC_LIMITATION = (
    "Shortcut paths and arguments are stored text. Target resolution and execution "
    "were not performed."
)
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

_SEVERITY_WEIGHTS = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

_SCRIPTING_ENGINE_TARGETS = {
    "cmd.exe",
    "powershell.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32",
    "rundll32.exe",
    "regsvr32",
    "regsvr32.exe",
}

_SUSPICIOUS_TARGET_LOCATION_TOKENS = (
    "\\temp\\",
    "\\appdata\\",
    "\\$recycle.bin\\",
    "\\downloads\\",
    "\\users\\public\\",
)

_DOWNLOAD_TOKENS = (
    "invoke-webrequest",
    "iwr ",
    "curl ",
    "wget ",
    "bitsadmin",
    "certutil",
    "downloadstring",
    "urlcache",
    "http://",
    "https://",
)

_SUSPICIOUS_WORKDIR_TOKENS = ("\\appdata\\", "\\temp", "\\programdata", "\\users\\public")

_ENCODED_COMMAND_RE = re.compile(
    r"(?:^|\s)-(?:e|enc|encodedcommand)\s+([A-Za-z0-9+/=]{8,})", re.IGNORECASE
)
_ENVVAR_RE = re.compile(r"%[A-Za-z0-9_]+%|\$env:", re.IGNORECASE)
_WRAPPER_EXEC_OPERATIONS = frozenset({"cmd_exec"})


class LNKAnalyzer(FormatAnalyzer):
    @property
    def name(self) -> str:
        return "lnk"

    def can_handle(self, file_path: Path, mime: str, magic: bytes) -> bool:
        del file_path
        if mime.lower() in _LNK_MIME_TYPES:
            return True
        return self._looks_like_lnk_magic(magic)

    async def analyze(self, file_path: Path, ctx: StageContext) -> AnalyzerResult:
        del ctx
        result = AnalyzerResult(analyzer_name=self.name, format_type="LNK")

        try:
            file_size = file_path.stat().st_size
        except OSError as exc:
            result.features = self._empty_features(None)
            result.errors.append(f"failed to stat LNK file: {exc}")
            return result

        if file_size > _MAX_FILE_SIZE_BYTES:
            result.features = self._empty_features(file_size)
            result.features["resource_limited"] = True
            result.errors.append("LNK analysis skipped: file exceeds 10MB limit")
            return result

        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._analyze_sync, file_path, file_size)

    def _analyze_sync(self, file_path: Path, file_size: int) -> AnalyzerResult:
        result = AnalyzerResult(analyzer_name=self.name, format_type="LNK")
        features = self._empty_features(file_size)

        try:
            with file_path.open("rb") as stream:
                raw = stream.read(_MAX_FILE_SIZE_BYTES + 1)
        except OSError as exc:
            result.features = features
            result.errors.append(f"failed to read LNK file: {exc}")
            return result

        result.features = features
        if len(raw) > _MAX_FILE_SIZE_BYTES:
            result.features["resource_limited"] = True
            result.errors.append("LNK analysis skipped: file exceeds 10MB limit")
            return result
        features["shortcut_size"] = len(raw)
        if not self._looks_like_lnk_magic(raw):
            reason = (
                "truncated shell link header" if len(raw) < 20 else "invalid header size or CLSID"
            )
            result.errors.append(f"failed to parse LNK header: {reason}")
            return result

        self._parse_lnk_header(raw, features)
        if len(raw) < 76:
            result.errors.append("failed to parse LNK header: truncated shell link header")
            return result
        fields = _LinkFields(raw, features, result.errors)
        fields.parse()

        command_chain = self._compose_command_chain(features)
        features["command_chain"] = command_chain

        decoded_command = self._decode_encoded_command(command_chain)
        if decoded_command:
            features["decoded_command"] = decoded_command

        indicators = self._build_indicators(features)
        script_features = self._build_script_features(features)
        features.update(script_features)
        result.heuristics = build_script_heuristics(script_features, scope="lnk")
        result.features = features
        result.indicators = indicators
        result.risk_score = self._calculate_risk_score(indicators)
        result.risk_factors = [str(ind.get("type", "")) for ind in indicators if ind.get("type")]
        return result

    @staticmethod
    def _looks_like_lnk_magic(magic: bytes) -> bool:
        if len(magic) < 20:
            return False
        return magic.startswith(b"L\x00\x00\x00") and magic[4:20] == _LNK_CLSID

    def _parse_lnk_header(self, raw: bytes, features: dict[str, JsonValue]) -> None:
        # The size and CLSID have already matched. Keep every complete header field.
        features["header_valid"] = len(raw) >= 76
        features["header_size"] = 76
        sources = cast(dict[str, JsonValue], features["field_sources"])
        sources["header_size"] = {
            "structure": "ShellLinkHeader",
            "field": "HeaderSize",
            "offset": 0,
            "size": 4,
        }
        for key, name, offset, size in _HEADER_FIELDS:
            if offset + size > len(raw):
                break
            value = int.from_bytes(raw[offset : offset + size], "little")
            features[key] = self._filetime_to_iso(value) if size == 8 else value
            sources[key] = {
                "structure": "ShellLinkHeader",
                "field": name,
                "offset": offset,
                "size": size,
            }
        features["timestamps"] = {
            "created": features["creation_time"],
            "accessed": features["access_time"],
            "modified": features["modification_time"],
        }

    def _compose_command_chain(self, features: dict[str, JsonValue]) -> str:
        target = str(features.get("target_path") or "").strip()
        arguments = str(features.get("arguments") or "").strip()
        if target and arguments:
            return f"{target} {arguments}".strip()
        return target or arguments

    def _decode_encoded_command(self, command_chain: str) -> str | None:
        normalized_command = self._normalize_caret_obfuscation(command_chain)
        if not normalized_command:
            return None

        match = _ENCODED_COMMAND_RE.search(normalized_command)
        if not match:
            return None

        payload = match.group(1)
        missing_padding = len(payload) % 4
        if missing_padding:
            payload += "=" * (4 - missing_padding)

        try:
            decoded = base64.b64decode(payload, validate=False)
        except binascii.Error:
            return None

        for encoding in ("utf-16le", "utf-8", "latin-1"):
            try:
                text = decoded.decode(encoding, errors="strict").strip("\x00").strip()
            except UnicodeDecodeError:
                continue
            if text:
                return text
        return None

    def _build_indicators(self, features: dict[str, JsonValue]) -> list[AnalyzerIndicator]:
        indicators: list[AnalyzerIndicator] = []

        command_chain = str(features.get("command_chain") or "")
        arguments = str(features.get("arguments") or "")
        normalized_command_chain = self._normalize_caret_obfuscation(command_chain)
        normalized_arguments = self._normalize_caret_obfuscation(arguments)
        command_chain_l = normalized_command_chain.lower()
        target_path = str(features.get("target_path") or "")
        target_path_l = target_path.lower()
        working_dir = str(features.get("working_dir") or "")
        working_dir_l = working_dir.lower()
        network_path = str(features.get("network_path") or "")
        decoded_command = str(features.get("decoded_command") or "")

        if command_chain and any(token in command_chain_l for token in _DOWNLOAD_TOKENS):
            indicators.append(
                {
                    "type": "download_command",
                    "severity": "critical",
                    "detail": "Command chain includes downloader behavior",
                    "evidence": {"command_chain": command_chain},
                }
            )

        if _ENCODED_COMMAND_RE.search(normalized_command_chain):
            evidence: dict[str, JsonValue] = {"command_chain": command_chain}
            if decoded_command:
                evidence["decoded_command"] = decoded_command
            indicators.append(
                {
                    "type": "encoded_command",
                    "severity": "critical",
                    "detail": "Encoded command argument detected",
                    "evidence": evidence,
                }
            )

        if self._is_scripting_engine_with_arguments(target_path, normalized_arguments):
            indicators.append(
                {
                    "type": "cmd_chain",
                    "severity": "critical",
                    "detail": "Scripting engine target invoked with command arguments",
                    "evidence": {"command_chain": command_chain},
                }
            )

        show_command = features.get("show_command")
        hidden_tokens = ("-w hidden", "-windowstyle hidden", "start /min", " /b ")
        if (isinstance(show_command, int) and show_command in {0, 7}) or any(
            token in command_chain_l for token in hidden_tokens
        ):
            indicators.append(
                {
                    "type": "hidden_execution",
                    "severity": "high",
                    "detail": "Shortcut may execute command hidden/minimized",
                    "evidence": {
                        "show_command": show_command,
                        "command_chain": command_chain,
                    },
                }
            )

        if network_path or target_path.startswith("\\\\"):
            indicators.append(
                {
                    "type": "network_target",
                    "severity": "high",
                    "detail": "Shortcut points to network resource",
                    "evidence": {
                        "network_path": network_path,
                        "target_path": target_path,
                    },
                }
            )

        if any(token in target_path_l for token in _SUSPICIOUS_TARGET_LOCATION_TOKENS):
            indicators.append(
                {
                    "type": "suspicious_target",
                    "severity": "high",
                    "detail": "Target path is in a suspicious user-writable location",
                    "evidence": {"target_path": target_path},
                }
            )

        icon_location = str(features.get("icon_location") or "")
        if self._is_icon_mismatch(target_path, icon_location):
            indicators.append(
                {
                    "type": "icon_mismatch",
                    "severity": "medium",
                    "detail": "Icon may disguise true target type",
                    "evidence": {
                        "target_path": target_path,
                        "icon_location": icon_location,
                    },
                }
            )

        if len(arguments) > 500:
            indicators.append(
                {
                    "type": "long_arguments",
                    "severity": "medium",
                    "detail": "Arguments are unusually long",
                    "evidence": {"length": len(arguments)},
                }
            )

        if any(
            _ENVVAR_RE.search(item) for item in (target_path, normalized_arguments, working_dir)
        ):
            indicators.append(
                {
                    "type": "environment_variable_abuse",
                    "severity": "medium",
                    "detail": "Environment variable expansion appears in execution path",
                    "evidence": {
                        "target_path": target_path,
                        "arguments": arguments,
                        "working_dir": working_dir,
                    },
                }
            )

        if any(token in working_dir_l for token in _SUSPICIOUS_WORKDIR_TOKENS):
            indicators.append(
                {
                    "type": "suspicious_working_dir",
                    "severity": "low",
                    "detail": "Working directory is a common malware staging location",
                    "evidence": {"working_dir": working_dir},
                }
            )

        return indicators

    def _build_script_features(self, features: dict[str, JsonValue]) -> dict[str, JsonValue]:
        command_chain = str(features.get("command_chain") or "")
        decoded_command = str(features.get("decoded_command") or "")
        target_path = str(features.get("target_path") or "")
        working_dir = str(features.get("working_dir") or "")
        network_path = str(features.get("network_path") or "")

        script_segments = [
            segment
            for segment in (command_chain, decoded_command, target_path, working_dir, network_path)
            if segment
        ]
        script_text = "\n".join(script_segments)

        exec_operations = ScriptAnalyzer()._collect_operation_hits(script_text, _EXEC_PATTERNS)
        if download_operations := ScriptAnalyzer()._collect_operation_hits(
            script_text, _DOWNLOAD_PATTERNS
        ):
            exec_operations = [
                operation
                for operation in exec_operations
                if operation not in _WRAPPER_EXEC_OPERATIONS
            ]

        encoded_strings = ScriptAnalyzer()._detect_encoded_strings(script_text)
        encoded_match = _ENCODED_COMMAND_RE.search(self._normalize_caret_obfuscation(command_chain))
        if encoded_match and encoded_match.group(1) not in encoded_strings:
            encoded_strings.append(encoded_match.group(1))

        lines = script_text.splitlines()
        obfuscation_score = ScriptAnalyzer()._calculate_obfuscation_score(
            script_text, encoded_strings
        )
        return {
            "text_preview": script_text[:1000],
            "text_for_heuristics": script_text,
            "encoded_strings": ScriptAnalyzer._as_json_list(encoded_strings),
            "network_indicators": ScriptAnalyzer._as_json_list(
                ScriptAnalyzer()._collect_operation_hits(script_text, _NETWORK_PATTERNS)
            ),
            "process_operations": ScriptAnalyzer._as_json_list(
                ScriptAnalyzer()._collect_operation_hits(script_text, _PROCESS_PATTERNS)
            ),
            "registry_operations": ScriptAnalyzer._as_json_list(
                ScriptAnalyzer()._collect_operation_hits(script_text, _REGISTRY_PATTERNS)
            ),
            "file_operations": ScriptAnalyzer._as_json_list(
                ScriptAnalyzer()._collect_operation_hits(script_text, _FILE_PATTERNS)
            ),
            "download_operations": ScriptAnalyzer._as_json_list(download_operations),
            "exec_operations": ScriptAnalyzer._as_json_list(exec_operations),
            "max_line_length": max((len(line) for line in lines), default=0),
            "obfuscation_score": obfuscation_score,
        }

    @staticmethod
    def _normalize_caret_obfuscation(value: str) -> str:
        if not value:
            return value
        normalized = re.sub(r"\^(.)", r"\1", value)
        return normalized.replace("^", "")

    @staticmethod
    def _is_scripting_engine_with_arguments(target_path: str, arguments: str) -> bool:
        if not target_path or not arguments.strip():
            return False
        basename = target_path.lower().replace("/", "\\").rsplit("\\", 1)[-1]
        return basename in _SCRIPTING_ENGINE_TARGETS

    def _calculate_risk_score(self, indicators: list[AnalyzerIndicator]) -> int:
        score = 0
        for indicator in indicators:
            score += _SEVERITY_WEIGHTS.get(str(indicator.get("severity", "")), 0)
        return min(score, 100)

    @staticmethod
    def _filetime_to_iso(value: int) -> str | None:
        if value <= 0:
            return None
        try:
            timestamp = _FILETIME_EPOCH + timedelta(microseconds=value // 10)
        except OverflowError:
            return None
        return timestamp.isoformat()

    @staticmethod
    def _is_icon_mismatch(target_path: str, icon_location: str) -> bool:
        if not target_path or not icon_location:
            return False
        target_l = target_path.lower()
        icon_l = icon_location.lower()

        executable_like = (
            target_l.endswith(".exe")
            or target_l.endswith(".ps1")
            or target_l.endswith(".bat")
            or target_l.endswith(".cmd")
            or "powershell" in target_l
            or "cmd.exe" in target_l
        )
        deceptive_icon = any(icon_l.endswith(ext) for ext in (".pdf", ".doc", ".docx", ".txt"))
        return executable_like and deceptive_icon

    @staticmethod
    def _empty_features(file_size: int | None) -> dict[str, JsonValue]:
        return {
            "target_path": "",
            "arguments": "",
            "working_dir": "",
            "icon_location": "",
            "relative_path": "",
            "description": "",
            "network_path": "",
            "local_base_path": "",
            "common_path_suffix": "",
            "timestamps": {
                "created": None,
                "accessed": None,
                "modified": None,
            },
            "creation_time": None,
            "access_time": None,
            "modification_time": None,
            "file_size": None,
            "file_attributes": None,
            "show_command": None,
            "hot_key": None,
            "command_chain": "",
            "tracker_data": {},
            "decoded_command": None,
            "header_size": None,
            "header_valid": False,
            "link_flags": None,
            "field_sources": {},
            "limitations": [_STATIC_LIMITATION],
            "shortcut_size": file_size,
        }


class _LinkFields:
    """Read MS-SHLLINK structures using byte ranges in the submitted file."""

    def __init__(self, raw: bytes, features: dict[str, JsonValue], errors: list[str]) -> None:
        self.raw = raw
        self.features = features
        self.errors = errors
        self.sources = cast(dict[str, JsonValue], features["field_sources"])
        self.limitations = cast(list[JsonValue], features["limitations"])

    def parse(self) -> None:
        flags = cast(int, self.features["link_flags"])
        start = 76
        try:
            if flags & 1:
                self._require(start, 2, len(self.raw), "IDListSize")
                size = struct.unpack_from("<H", self.raw, start)[0]
                self._require(start + 2, size, len(self.raw), "LinkTargetIDList")
                start += 2 + size
                self.limitations.append("Shell item identifiers were skipped by declared size.")

            if flags & 2:
                self._require(start, 4, len(self.raw), "LinkInfoSize")
                size = struct.unpack_from("<I", self.raw, start)[0]
                if size < 0x1C:
                    raise ValueError("invalid LinkInfoSize")
                end = start + size
                if flags & 0x100:
                    self.limitations.append("ForceNoLinkInfo disables LinkInfo target selection.")
                else:
                    try:
                        self._link_info(start, min(end, len(self.raw)))
                    except ValueError as exc:
                        self.errors.append(str(exc))
                self._require(start, size, len(self.raw), "LinkInfo")
                start = end

            unicode = bool(flags & 0x80)
            width = 2 if unicode else 1
            for flag, key, field in _STRING_DATA_FIELDS:
                if not flags & flag:
                    continue
                self._require(start, 2, len(self.raw), field)
                count = struct.unpack_from("<H", self.raw, start)[0]
                start += 2
                size = count * width
                self._require(start, size, len(self.raw), field)
                if count > _MAX_TEXT_UNITS:
                    self._limited(f"{field} exceeds the {_MAX_TEXT_UNITS} unit limit.")
                else:
                    self._store_text(key, "StringData", field, start, size, unicode)
                start += size

            self._extra_data(start)
        except ValueError as exc:
            self.errors.append(str(exc))

        self._select_target()

    @staticmethod
    def _require(start: int, size: int, end: int, field: str) -> None:
        if start + size > end:
            raise ValueError(f"truncated {field} at byte {start}")

    def _limited(self, message: str) -> None:
        self.features["resource_limited"] = True
        self.limitations.append(message)
        self.errors.append(message)

    def _store_text(
        self, key: str, structure: str, field: str, start: int, size: int, unicode: bool
    ) -> bool:
        encoding = "utf-16le" if unicode else "cp1252"
        try:
            value = self.raw[start : start + size].decode(encoding)
        except UnicodeDecodeError:
            self.errors.append(f"invalid {encoding} in {field} at byte {start}")
            return False
        self.features[key] = value
        self.sources[key] = {
            "structure": structure,
            "field": field,
            "offset": start,
            "size": size,
            "encoding": encoding,
        }
        ansi_limit = "ANSI strings use the assumed Windows-1252 code page."
        if not unicode and ansi_limit not in self.limitations:
            self.limitations.append(ansi_limit)
        return True

    def _terminated_text(self, key: str, field: str, start: int, end: int, unicode: bool) -> bool:
        width = 2 if unicode else 1
        stop = min(end, start + (_MAX_TEXT_UNITS + 1) * width)
        terminator = bytes(width)
        for pos in range(start, stop - width + 1, width):
            if self.raw[pos : pos + width] == terminator:
                return self._store_text(key, "LinkInfo", field, start, pos - start, unicode)
        if stop < end:
            self._limited(f"{field} exceeds the {_MAX_TEXT_UNITS} unit limit.")
        else:
            self.errors.append(f"unterminated {field} at byte {start}")

        return False

    def _link_text(
        self,
        key: str,
        field: str,
        base: int,
        header_size: int,
        offsets: tuple[int, ...],
        end: int,
        ansi: int,
        wide: int,
        nested: tuple[range, ...] = (),
    ) -> None:
        for offset, unicode in ((wide, True), (ansi, False)):
            if unicode and offset == 0:
                continue
            name = field + "Unicode" if unicode else field
            if not header_size <= offset < end - base or any(offset in block for block in nested):
                self.errors.append(f"invalid {name} offset")
                continue
            # A missing terminator must never consume a neighbouring structure.
            next_offset = min(
                (item for item in offsets if offset < item < end - base), default=end - base
            )
            if self._terminated_text(key, name, base + offset, base + next_offset, unicode):
                return

    def _link_info(self, start: int, end: int) -> None:
        self._require(start, 28, end, "LinkInfo header")
        header, flags, volume, local, network, suffix = struct.unpack_from(
            "<6I", self.raw, start + 4
        )
        if (header != 0x1C and header < 0x24) or start + header > end:
            raise ValueError("invalid LinkInfoHeaderSize")
        local_wide = suffix_wide = 0
        if header >= 0x24:
            local_wide, suffix_wide = struct.unpack_from("<II", self.raw, start + 28)
        offsets = (volume, local, network, suffix, local_wide, suffix_wide)
        # VolumeID and CommonNetworkRelativeLink have their own byte ranges. An
        # offset inside either record cannot be a top-level LinkInfo string.
        nested: list[range] = []
        network_range = range(0)
        for flag, name, offset, minimum in (
            (1, "VolumeID", volume, 17),
            (2, "CommonNetworkRelativeLink", network, 20),
        ):
            if not flags & flag:
                continue
            if not header <= offset <= end - start - 4:
                self.errors.append(f"invalid {name} offset")
                continue
            size = struct.unpack_from("<I", self.raw, start + offset)[0]
            if size < minimum:
                self.errors.append(f"invalid {name} size")
            elif start + offset + size > end:
                self.errors.append(f"truncated {name} at byte {start + offset}")
            block = range(offset, min(offset + max(size, minimum), end - start))
            nested.append(block)
            if flag == 2 and size >= minimum:
                network_range = block
        if flags & 1:
            self._link_text(
                "local_base_path",
                "LocalBasePath",
                start,
                header,
                offsets,
                end,
                local,
                local_wide,
                tuple(nested),
            )
        self._link_text(
            "common_path_suffix",
            "CommonPathSuffix",
            start,
            header,
            offsets,
            end,
            suffix,
            suffix_wide,
            tuple(nested),
        )
        if network_range:
            if any(network in block for block in nested if block is not network_range):
                raise ValueError("invalid CommonNetworkRelativeLink offset")
            network_end = min((item for item in offsets if item > network), default=end - start)
            self._network(start + network, start + min(network_end, network_range.stop))

    def _network(self, base: int, end: int) -> None:
        self._require(base, 20, end, "CommonNetworkRelativeLink")
        _, _, name, device, _ = struct.unpack_from("<5I", self.raw, base)
        header = 28 if name > 20 else 20
        name_wide = device_wide = 0
        if header == 28:
            self._require(base, header, end, "CommonNetworkRelativeLink Unicode header")
            name_wide, device_wide = struct.unpack_from("<II", self.raw, base + 20)
        self._link_text(
            "network_path",
            "NetName",
            base,
            header,
            (name, device, name_wide, device_wide),
            end,
            name,
            name_wide,
        )

    def _extra_data(self, start: int) -> None:
        end = len(self.raw)
        blocks = 0
        while True:
            self._require(start, 4, end, "ExtraData terminal or block size")
            size = struct.unpack_from("<I", self.raw, start)[0]
            if size < 4:
                if start + 4 < end:
                    self.limitations.append("Bytes following the terminal block were skipped.")
                return
            if blocks == _MAX_EXTRA_BLOCKS:
                self._limited(f"ExtraData parsing stopped at {_MAX_EXTRA_BLOCKS} blocks.")
                return
            if size < 8:
                raise ValueError("invalid ExtraData block size")
            self._require(start, size, end, "ExtraData block")
            signature = struct.unpack_from("<I", self.raw, start + 4)[0]
            if signature == 0xA0000003:
                if size != 96 or struct.unpack_from("<II", self.raw, start + 8) != (88, 0):
                    self.errors.append("invalid TrackerDataBlock")
                else:
                    self._tracker(start, size)
            else:
                limitation = "Additional Shell Link data blocks were skipped."
                if limitation not in self.limitations:
                    self.limitations.append(limitation)
            start += size
            blocks += 1

    def _tracker(self, start: int, size: int) -> None:
        try:
            from LnkParse3.extra.distributed_tracker import DistributedTracker
        except ImportError:
            self.errors.append("LnkParse3 unavailable for TrackerDataBlock")
            return

        # Give the dependency only the fixed-size, validated tracker record.
        tracker = DistributedTracker(indata=self.raw[start : start + size]).as_dict()
        self.features["tracker_data"] = cast(dict[str, JsonValue], tracker)
        self.sources["tracker_data"] = {
            "structure": "ExtraData",
            "field": "TrackerDataBlock",
            "offset": start,
            "size": size,
        }

    def _select_target(self) -> None:
        # Build only a textual candidate; never normalize against a live filesystem.
        for key in ("local_base_path", "network_path", "relative_path"):
            base = self.features.get(key)
            if not isinstance(base, str) or not base:
                continue
            if key != "relative_path" and "common_path_suffix" not in self.sources:
                continue
            suffix = self.features.get("common_path_suffix")
            if key != "relative_path" and isinstance(suffix, str) and suffix:
                self.features["target_path"] = base.rstrip("\\") + "\\" + suffix.lstrip("\\")
                self.sources["target_path"] = {
                    "structure": "LinkInfo",
                    "field": "BaseAndCommonPathSuffix",
                    "components": [key, "common_path_suffix"],
                }
            else:
                self.features["target_path"] = base
                self.sources["target_path"] = self.sources[key]
            return
