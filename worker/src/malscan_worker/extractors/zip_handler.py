# worker/src/malscan_worker/extractors/zip_handler.py
"""ZIP format handler.

Supports standard ZIP encryption and AES-256 encryption (via pyzipper fallback).
"""

import lzma
import os
import zipfile
import zlib
from pathlib import Path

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

# Optional AES support via pyzipper
_BAD_ZIP: tuple[type[Exception], ...] = (zipfile.BadZipFile,)
try:
    import pyzipper

    _BAD_ZIP += (pyzipper.BadZipFile,)

    _HAS_PYZIPPER = True
except ImportError:
    _HAS_PYZIPPER = False


_CORRUPT_MEMBER: tuple[type[Exception], ...] = (*_BAD_ZIP, EOFError, zlib.error, lzma.LZMAError)


class ZipHandler(FormatHandler):
    @property
    def name(self) -> str:
        return "zip"

    def can_handle(self, file_path: Path, mime: str, magic: bytes) -> bool:
        if magic.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            return True
        if mime in ("application/zip", "application/x-zip-compressed"):
            return True
        if file_path.suffix.lower() == ".zip":
            return True
        return False

    def extract(
        self,
        file_path: Path,
        extract_dir: Path,
        limits: ExtractionLimits,
        password: str | None = None,
    ) -> ExtractionResult:
        try:
            return self._extract_standard(file_path, extract_dir, limits, password)
        except (ArchivePasswordRequiredError, ArchiveWrongPasswordError):
            raise
        except _BAD_ZIP:
            return ExtractionResult(files=[], warnings=["corrupt_zip_archive"], archive_type="zip")
        except NotImplementedError:
            # Standard zipfile can't handle AES — try pyzipper fallback
            return self._try_pyzipper_fallback(file_path, extract_dir, limits, password)
        except Exception:
            return ExtractionResult(
                files=[], warnings=["zip_extraction_failed"], archive_type="zip"
            )

    def _try_pyzipper_fallback(
        self,
        file_path: Path,
        extract_dir: Path,
        limits: ExtractionLimits,
        password: str | None,
    ) -> ExtractionResult:
        """Attempt extraction with pyzipper for AES-encrypted zips."""
        if not _HAS_PYZIPPER:
            return ExtractionResult(
                files=[],
                warnings=["zip_aes_decoder_unavailable"],
                archive_type="zip",
            )
        try:
            return self._extract_pyzipper(file_path, extract_dir, limits, password)
        except (ArchivePasswordRequiredError, ArchiveWrongPasswordError):
            raise
        except _BAD_ZIP:
            return ExtractionResult(files=[], warnings=["corrupt_zip_archive"], archive_type="zip")
        except Exception:
            return ExtractionResult(
                files=[], warnings=["zip_extraction_failed"], archive_type="zip"
            )

    def _extract_standard(
        self,
        file_path: Path,
        extract_dir: Path,
        limits: ExtractionLimits,
        password: str | None,
    ) -> ExtractionResult:
        with zipfile.ZipFile(str(file_path), "r") as zf:
            # Select the AES reader before reserving or writing any member of a mixed ZIP.
            if _HAS_PYZIPPER and any(
                getattr(i, "compress_type", None) == 99 for i in zf.infolist()
            ):
                return self._try_pyzipper_fallback(file_path, extract_dir, limits, password)
            return self._extract_members(zf, file_path, extract_dir, limits, password)

    def _extract_pyzipper(
        self,
        file_path: Path,
        extract_dir: Path,
        limits: ExtractionLimits,
        password: str | None,
    ) -> ExtractionResult:
        if not _HAS_PYZIPPER:
            raise RuntimeError("pyzipper not available")
        with pyzipper.AESZipFile(str(file_path), "r") as zf:
            if password:
                zf.setpassword(password.encode())
            return self._extract_members(zf, file_path, extract_dir, limits, password)

    def _extract_members(
        self,
        zf: zipfile.ZipFile,
        file_path: Path,
        extract_dir: Path,
        limits: ExtractionLimits,
        password: str | None,
    ) -> ExtractionResult:
        files: list[ExtractedFile] = []
        warnings: list[str] = []
        failed_members: list[FailedMember] = []
        encrypted = [i for i in zf.infolist() if i.flag_bits & 1 and not i.is_dir()]
        password_protected = bool(encrypted)
        if not password and any(
            _HAS_PYZIPPER or getattr(i, "compress_type", None) != 99 for i in encrypted
        ):
            raise ArchivePasswordRequiredError("zip")

        # Pre-check expansion ratio from declared sizes
        archive_size = os.path.getsize(file_path)
        total_uncompressed = sum(i.file_size for i in zf.infolist() if not i.is_dir())
        ratio_warning = check_expansion_ratio(archive_size, total_uncompressed, limits)
        if ratio_warning:
            return ExtractionResult(
                files=[],
                malicious=True,
                reason=ratio_warning,
                archive_type="zip",
                password_protected=password_protected,
            )

        total_extracted_bytes = 0
        pwd = password.encode() if password else None

        attempted_files = 0
        for member_index, info in enumerate(zf.infolist()):
            if info.is_dir():
                continue

            if attempted_files >= limits.max_files:
                warnings.append(f"Max files limit ({limits.max_files}) reached, stopping")
                break

            target = safe_extract_path(str(extract_dir), info.filename)
            if target is None:
                warnings.append(f"Path traversal skipped: {info.filename}")
                continue

            # Separate filesystem targets preserve duplicate-name entries.
            target = safe_extract_path(str(extract_dir / str(member_index)), info.filename)
            if target is None:
                continue

            if info.file_size > limits.max_single_file_bytes:
                warnings.append(
                    f"File too large, skipped: {info.filename} ({info.file_size} bytes)"
                )
                continue

            if total_extracted_bytes + info.file_size > limits.max_extracted_bytes:
                warnings.append("Max total extracted bytes reached, stopping")
                break

            attempted_files += 1
            origin = f"{member_index}:{info.filename}"
            written = 0
            try:
                if not _HAS_PYZIPPER and getattr(info, "compress_type", None) == 99:
                    raise NotImplementedError("AES reader unavailable")
                reserve_output(limits, origin, info.file_size)
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(info, pwd=pwd) as src, open(target, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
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
                                archive_type="zip",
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
                        dst.write(chunk)
            except BudgetExceeded as exc:
                if os.path.exists(target):
                    os.remove(target)
                return ExtractionResult(
                    files=files,
                    warnings=[*warnings, exc.reason],
                    archive_type="zip",
                    password_protected=password_protected,
                    resource_limited=True,
                    limit_reason=exc.reason,
                    failed_members=failed_members,
                )
            except NotImplementedError:
                reason_code = (
                    "zip_aes_decoder_unavailable"
                    if not _HAS_PYZIPPER and getattr(info, "compress_type", None) == 99
                    else "zip_unsupported_method"
                )
            except _CORRUPT_MEMBER:
                reason_code = "corrupt_zip_member"
            except OSError as exc:
                # bz2 uses an unnumbered OSError for an invalid compressed stream.
                if exc.errno is not None or str(exc) != "Invalid data stream":
                    raise
                reason_code = "corrupt_zip_member"
            except RuntimeError as e:
                message = str(e).lower()
                if info.flag_bits & 1 and (
                    message.startswith("bad password for file")
                    or message.endswith("password required for extraction")
                ):
                    Path(target).unlink(missing_ok=True)
                    raise ArchiveWrongPasswordError("zip") from e
                raise
            else:
                files.append(
                    ExtractedFile(
                        path=target,
                        original_name=os.path.basename(info.filename),
                        size=written,
                        origin_path=info.filename,
                        occurrence_index=member_index,
                    )
                )
                total_extracted_bytes += written
                continue

            Path(target).unlink(missing_ok=True)
            total_extracted_bytes += written
            if reason_code not in warnings:
                warnings.append(reason_code)
            failed_members.append(FailedMember(info.filename, member_index, reason_code))

        return ExtractionResult(
            files=files,
            warnings=warnings,
            archive_type="zip",
            password_protected=password_protected,
            failed_members=failed_members,
        )


def _stream_limit_reason(
    *,
    archive_size: int,
    current_total_extracted_bytes: int,
    current_file_written: int,
    limits: ExtractionLimits,
) -> str | None:
    cumulative_written = current_total_extracted_bytes + current_file_written
    if cumulative_written > limits.max_extracted_bytes:
        return "Zip bomb: total extracted bytes exceeded during extraction"

    if archive_size > 0 and cumulative_written / archive_size > limits.max_expansion_ratio:
        return "Zip bomb: expansion ratio exceeded during extraction"

    return None
