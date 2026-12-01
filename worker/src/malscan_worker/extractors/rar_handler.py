"""RAR format handler."""

from __future__ import annotations

import os
import stat
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import rarfile
except ImportError:  # pragma: no cover - optional dependency fallback
    rarfile = None

from malscan_worker.budget import BudgetExceeded
from malscan_worker.exceptions import (
    ArchivePasswordRequiredError,
    ArchiveWrongPasswordError,
)
from malscan_worker.extractors.base import (
    ExtractedFile,
    ExtractionLimits,
    ExtractionResult,
    FailedMember,
    FormatHandler,
)
from malscan_worker.extractors.safety import (
    check_expansion_ratio,
    check_stream_size,
    reserve_output,
    safe_extract_path,
)

RAR_SIGNATURES = (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")


class RarHandler(FormatHandler):
    @property
    def name(self) -> str:
        return "rar"

    def can_handle(self, file_path: Path, mime: str, magic: bytes) -> bool:
        if magic.startswith(RAR_SIGNATURES):
            return True
        if mime in ("application/x-rar-compressed", "application/vnd.rar"):
            return True
        if file_path.suffix.lower() == ".rar":
            return True
        return False

    def extract(
        self,
        file_path: Path,
        extract_dir: Path,
        limits: ExtractionLimits,
        password: str | None = None,
    ) -> ExtractionResult:
        if rarfile is None:
            return ExtractionResult(
                files=[], warnings=["rar_decoder_unavailable"], archive_type="rar"
            )

        password_protected = False
        saw_main_header = False

        def observe_header(header: Any) -> None:
            nonlocal saw_main_header
            if header.type == rarfile.RAR_BLOCK_MAIN:
                saw_main_header = True

        try:
            # rarfile's stop mode preserves the parsed prefix. Check strerror so
            # salvaged entries never make an incomplete directory look complete.
            with rarfile.RarFile(file_path, errors="stop", info_callback=observe_header) as archive:
                password_protected = archive.needs_password()
                if password_protected:
                    if not password:
                        raise ArchivePasswordRequiredError("rar")
                    archive.setpassword(password)
                warnings: list[str] = []
                if archive.strerror() or not saw_main_header:
                    warnings.append(
                        "rar_encrypted_data_unreadable"
                        if password_protected
                        else "rar_invalid_archive"
                    )
                return self._extract_members(
                    archive,
                    file_path.stat().st_size,
                    extract_dir,
                    limits,
                    password,
                    password_protected,
                    warnings,
                )
        except rarfile.PasswordRequired as exc:
            raise ArchivePasswordRequiredError("rar") from exc
        except rarfile.RarWrongPassword as exc:
            raise ArchiveWrongPasswordError("rar") from exc
        except rarfile.Error as exc:
            warning = _failure_reason(exc, password_protected)
            return ExtractionResult(
                files=[],
                warnings=[warning],
                archive_type="rar",
                password_protected=password_protected,
            )

    @staticmethod
    def _extract_members(
        archive: rarfile.RarFile,
        archive_size: int,
        extract_dir: Path,
        limits: ExtractionLimits,
        password: str | None,
        password_protected: bool,
        warnings: list[str],
    ) -> ExtractionResult:
        files: list[ExtractedFile] = []
        failed_members: list[FailedMember] = []
        members = archive.infolist()
        reason = _preflight_reason(
            archive_size=archive_size,
            member_count=len(members),
            member_sizes=[int(getattr(item, "file_size", 0) or 0) for item in members],
            limits=limits,
        )
        if reason is not None:
            return ExtractionResult(
                files=[],
                malicious="Expansion ratio" in reason,
                reason=reason,
                resource_limited="Expansion ratio" not in reason,
                limit_reason="extraction_limit" if "Expansion ratio" not in reason else None,
                archive_type="rar",
                password_protected=password_protected,
            )

        # rarfile resolves entries by name, including when passed a RarInfo.
        # Repeated names cannot be attributed reliably to an occurrence.
        name_counts = Counter(member.filename.rstrip("/") for member in members)
        total_extracted_bytes = 0
        for member_index, member in enumerate(members):
            member_name = str(member.filename)
            if member.is_dir():
                continue
            mode = stat.S_IFMT(member.mode or 0) if member.host_os == rarfile.RAR_OS_UNIX else 0
            if (
                not member.is_file()
                or member.file_redir
                or mode not in (0, stat.S_IFREG)
                or name_counts[member_name.rstrip("/")] != 1
            ):
                if "rar_unsupported_member" not in warnings:
                    warnings.append("rar_unsupported_member")
                failed_members.append(
                    FailedMember(member_name, member_index, "rar_unsupported_member")
                )
                continue
            target = safe_extract_path(str(extract_dir / str(member_index)), member_name)
            if target is None or safe_extract_path(str(extract_dir), member_name) is None:
                warnings.append(f"Path traversal skipped: {member_name}")
                failed_members.append(
                    FailedMember(member_name, member_index, "rar_unsupported_member")
                )
                continue

            member_size = int(getattr(member, "file_size", 0) or 0)
            if total_extracted_bytes + member_size > limits.max_extracted_bytes:
                warnings.append("Max total extracted bytes reached")
                break

            origin = f"{member_index}:{member_name}"
            written = 0
            try:
                reserve_output(limits, origin, member_size)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with archive.open(member, pwd=password) as source, open(target, "wb") as handle:
                    while True:
                        chunk = source.read(65536)
                        if not chunk:
                            break
                        written += len(chunk)
                        reason = _stream_limit_reason(
                            archive_size=archive_size,
                            current_total_extracted_bytes=total_extracted_bytes,
                            current_file_written=written,
                            limits=limits,
                        )
                        if reason is not None:
                            os.remove(target)
                            return ExtractionResult(
                                files=files,
                                malicious=True,
                                reason=reason,
                                archive_type="rar",
                                password_protected=password_protected,
                                warnings=warnings,
                                failed_members=failed_members,
                            )
                        check_stream_size(
                            limits,
                            written=written,
                            total=total_extracted_bytes,
                            archive_size=archive_size,
                        )
                        reserve_output(limits, origin, written)
                        handle.write(chunk)
                    if written != member_size:
                        raise rarfile.BadRarFile("Member size mismatch")
            except BudgetExceeded as exc:
                if os.path.exists(target):
                    os.remove(target)
                return ExtractionResult(
                    files=files,
                    warnings=[*warnings, exc.reason],
                    archive_type="rar",
                    password_protected=password_protected,
                    resource_limited=True,
                    limit_reason=exc.reason,
                    failed_members=failed_members,
                )
            except (rarfile.PasswordRequired, rarfile.RarWrongPassword):
                Path(target).unlink(missing_ok=True)
                raise
            except rarfile.Error as exc:
                Path(target).unlink(missing_ok=True)
                total_extracted_bytes += written
                warning = _failure_reason(exc, member.needs_password())
                if warning not in warnings:
                    warnings.append(warning)
                failed_members.append(FailedMember(member_name, member_index, warning))
                continue

            total_extracted_bytes += written
            files.append(
                ExtractedFile(
                    path=target,
                    original_name=os.path.basename(member_name),
                    size=written,
                    origin_path=member_name,
                    occurrence_index=member_index,
                )
            )

        return ExtractionResult(
            files=files,
            warnings=warnings,
            archive_type="rar",
            password_protected=password_protected,
            failed_members=failed_members,
        )


def _preflight_reason(
    *,
    archive_size: int,
    member_count: int,
    member_sizes: list[int],
    limits: ExtractionLimits,
) -> str | None:
    if member_count > limits.max_files:
        return "Max files limit exceeded before extraction"

    if any(size > limits.max_single_file_bytes for size in member_sizes):
        return "Single file size limit exceeded before extraction"

    total_uncompressed = sum(member_sizes)
    if total_uncompressed > limits.max_extracted_bytes:
        return "Max total extracted bytes exceeded before extraction"

    if check_expansion_ratio(archive_size, total_uncompressed, limits) is not None:
        return "Expansion ratio exceeded before extraction"

    return None


def _failure_reason(exc: Exception, encrypted: bool) -> str:
    if isinstance(exc, (rarfile.RarCannotExec, rarfile.NoCrypto)):
        return "rar_decoder_unavailable"
    if isinstance(exc, rarfile.NeedFirstVolume):
        return "rar_unsupported_member"
    if isinstance(exc, (rarfile.BadRarFile, rarfile.NotRarFile, rarfile.RarCRCError)):
        return "rar_encrypted_data_unreadable" if encrypted else "rar_invalid_archive"
    return "rar_decoder_failed"


def _stream_limit_reason(
    *,
    archive_size: int,
    current_total_extracted_bytes: int,
    current_file_written: int,
    limits: ExtractionLimits,
) -> str | None:
    if current_file_written > limits.max_single_file_bytes:
        return "Zip bomb: single file bytes exceeded during extraction"

    cumulative_written = current_total_extracted_bytes + current_file_written
    if cumulative_written > limits.max_extracted_bytes:
        return "Zip bomb: total extracted bytes exceeded during extraction"

    if archive_size > 0 and cumulative_written / archive_size > limits.max_expansion_ratio:
        return "Zip bomb: expansion ratio exceeded during extraction"

    return None
