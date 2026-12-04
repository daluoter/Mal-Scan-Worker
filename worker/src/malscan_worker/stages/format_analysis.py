"""Format analysis stage that dispatches to analyzer registry."""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from dataclasses import fields
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import MappingProxyType
from typing import Any

import structlog

from malscan_worker.analyzers import get_default_analyzer_registry
from malscan_worker.analyzers.base import AnalyzerArtifact, JsonValue
from malscan_worker.budget import BudgetExceeded, reservation_key
from malscan_worker.config import get_settings
from malscan_worker.db import create_artifact
from malscan_worker.exceptions import ArchivePasswordRequiredError, ArchiveWrongPasswordError
from malscan_worker.heuristics.models import HeuristicHit
from malscan_worker.stages.base import Stage, StageContext, StageResult
from malscan_worker.utils.submission import InternalJobSubmitter

log = structlog.get_logger()

_OFFICE_CONTENT_TYPES = {
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".docm": "application/vnd.ms-word.document.macroEnabled.12",
    ".xlsm": "application/vnd.ms-excel.sheet.macroEnabled.12",
    ".pptm": "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
}


class FormatAnalysisStage(Stage):
    """Run format-specific analyzer and submit extracted artifacts."""

    def __init__(self) -> None:
        self._registry = get_default_analyzer_registry()

    @property
    def name(self) -> str:
        return "format-analysis"

    async def execute(self, ctx: StageContext) -> StageResult:
        started_at = datetime.now(timezone.utc)

        if not ctx.file_path or not ctx.file_path.exists():
            return self._result(started_at, "skipped", {"reason": "File not found"})

        mime = self._get_mime(ctx)
        analyzer = self._registry.detect(ctx.file_path, mime)
        if analyzer is None:
            return self._result(started_at, "skipped", {"reason": "No analyzer matched"})

        try:
            analysis = await analyzer.analyze(ctx.file_path, ctx)
        except (ArchivePasswordRequiredError, ArchiveWrongPasswordError):
            # The shared pipeline checkpoints completed scans before waiting.
            raise
        except Exception as exc:
            log.error(
                "format_analysis_failed",
                job_id=ctx.job_id,
                error=str(exc),
                exc_info=True,
            )
            return self._result(
                started_at,
                "failed",
                {"reason": "Analyzer execution failed"},
                error=str(exc),
            )

        artifact_ids: list[str] = []
        sub_jobs_created = 0
        errors = list(analysis.errors)
        analyzer_error_count = len(errors)
        decrypted_document = (
            analysis.analyzer_name in {"pdf", "office"}
            and analysis.features.get("content_access") == "decrypted_child"
        )
        decrypted_office = decrypted_document and analysis.analyzer_name == "office"
        artifacts = analysis.extracted_artifacts
        document_outputs = analysis.analyzer_name in {"pdf", "office"}
        derivation = (
            analysis.features.get("script_derivation")
            if analysis.analyzer_name == "script"
            else None
        )
        for artifact in artifacts:
            artifact["analysis_state"] = "not_submitted"
        if decrypted_office and (
            len(artifacts) != 1 or artifacts[0].get("source") != "office-decrypted"
        ):
            errors.append("decrypted_office_output_invalid")
            artifacts = []
        if decrypted_office and artifacts:
            child = analysis.features.get("decrypted_child")
            if not isinstance(child, dict) or any(
                child.get(key) != artifacts[0].get(key) for key in ("sha256", "size")
            ):
                errors.append("decrypted_office_output_identity_mismatch")
                artifacts = []

        try:
            if isinstance(derivation, dict):
                sub_jobs_created, artifact_ids, submit_errors = await self._submit_script_outputs(
                    ctx, derivation, analysis.derived_payloads, artifacts
                )
                errors.extend(submit_errors)
            elif artifacts and (ctx.job or ctx.analysis_services):
                sub_jobs_created, artifact_ids, submit_errors = await self._submit_artifacts(
                    ctx, artifacts, analysis.analyzer_name or analyzer.name
                )
                errors.extend(submit_errors)
        except Exception as exc:
            detail = type(exc).__name__ if document_outputs or derivation is not None else str(exc)
            log.error("format_analysis_artifact_submission_failed", job_id=ctx.job_id, error=detail)
            errors.append(f"artifact submission failed: {detail}")
            if isinstance(derivation, dict):
                # A later I/O error cannot undo an already-persisted sibling.
                artifact_ids = [art["artifact_id"] for art in artifacts if art.get("artifact_id")]
                sub_jobs_created = sum(
                    art.get("analysis_state") == "submitted" for art in artifacts
                )
        finally:
            if document_outputs:
                # Submission ports persist bytes before returning; cancellation
                # and failed submission must also remove local plaintext.
                self._cleanup_document_outputs(ctx, analysis.extracted_artifacts)

        if isinstance(derivation, dict):
            self._link_output_rows(derivation.get("items"), artifacts)
            if len(errors) > analyzer_error_count:
                derivation["status"] = "partial"

        if document_outputs:
            for artifact in artifacts:
                if artifact.get("analysis_state") == "not_submitted":
                    errors.append("document_output_not_submitted")
            self._link_embedded_outputs(analysis.features, artifacts)

        if decrypted_document:
            # Unlocking is not a successful content scan. The plaintext must be
            # linked to a child which the normal pipeline can actually analyze.
            if not artifacts or not artifact_ids or (decrypted_office and not sub_jobs_created):
                errors.append(f"decrypted_{analysis.analyzer_name}_child_not_submitted")
            child = analysis.features.get("decrypted_child")
            if isinstance(child, dict):
                child["artifact_ids"] = list(artifact_ids)
                child["analysis_state"] = (
                    "submission_failed"
                    if artifact_ids and len(errors) > analyzer_error_count
                    else "submitted"
                    if artifact_ids
                    else "not_submitted"
                )
            if decrypted_office:
                if errors:
                    analysis.features["content_access"] = "unavailable"

        findings = {
            "analyzer": analysis.analyzer_name or analyzer.name,
            "format_type": analysis.format_type,
            "risk_score": analysis.risk_score,
            "risk_factors": analysis.risk_factors,
            "indicators": analysis.indicators,
            "heuristics": [_serialize_heuristic(item) for item in analysis.heuristics],
            "features": analysis.features,
            "extracted_strings": analysis.extracted_strings[:200],
            "extracted_artifacts_count": len(analysis.extracted_artifacts),
            "extracted_outputs": [
                {
                    key: dict(artifact)[key]
                    for key in (
                        "source",
                        "filename",
                        "sha256",
                        "size",
                        "artifact_id",
                        "analysis_state",
                    )
                    if key in artifact
                }
                for artifact in artifacts
            ],
            "sub_jobs_created": sub_jobs_created,
            "errors": errors,
        }

        limited = bool(analysis.features.get("resource_limited")) or any(
            error
            in {
                "root_file_limit",
                "root_expanded_bytes_limit",
                "analysis_attempt_deadline",
            }
            for error in errors
        )
        if limited:
            findings["resource_limited"] = True
        if errors:
            findings["reason"] = "Format analysis incomplete: " + "; ".join(errors[:5])[:512]
        return self._result(
            started_at, "partial" if limited or errors else "ok", findings, artifacts=artifact_ids
        )

    @staticmethod
    def _cleanup_document_outputs(ctx: StageContext, artifacts: list[AnalyzerArtifact]) -> None:
        for artifact in artifacts:
            raw_path = artifact.get("path")
            if not raw_path:
                continue
            try:
                output = Path(raw_path)
                if (
                    ctx.file_path
                    and not output.is_symlink()
                    and output.resolve() == ctx.file_path.resolve()
                ):
                    continue
                output.unlink(missing_ok=True)
            except OSError:
                log.warning("document_output_cleanup_failed", job_id=ctx.job_id)

    @staticmethod
    def _link_output_rows(items: object, artifacts: list[AnalyzerArtifact]) -> None:
        if not isinstance(items, list):
            return
        by_source = {artifact.get("source"): artifact for artifact in artifacts}
        for item in items:
            if not isinstance(item, dict):
                continue
            source = item.get("source")
            if not isinstance(source, str):
                continue
            artifact = by_source.get(source)
            if artifact is not None:
                item["analysis_state"] = artifact.get("analysis_state", "not_submitted")
                if artifact.get("artifact_id"):
                    item["artifact_id"] = artifact["artifact_id"]

    @classmethod
    def _link_embedded_outputs(
        cls, features: dict[str, Any], artifacts: list[AnalyzerArtifact]
    ) -> None:
        """Extraction and submission are separate observations, neither implies a scan."""
        embedded = features.get("embedded_extraction", {})
        cls._link_output_rows(features.get("embedded_files"), artifacts)
        if isinstance(embedded, dict):
            cls._link_output_rows(embedded.get("items"), artifacts)

    async def _submit_script_outputs(
        self,
        ctx: StageContext,
        derivation: dict[str, JsonValue],
        payloads: list[bytes],
        artifacts: list[AnalyzerArtifact],
    ) -> tuple[int, list[str], list[str]]:
        items = derivation.get("items")
        if not isinstance(items, list):
            return 0, [], ["script_output_metadata_mismatch"]
        sources: set[str] = set()
        for item in items:
            if not isinstance(item, dict):
                continue
            item["analysis_state"] = "not_submitted"
            item.pop("artifact_id", None)
            source = item.get("source")
            if isinstance(source, str) and source:
                sources.add(source)
        # Each source range identifies one occurrence in the artifact tree and budget.
        if len(items) != len(payloads) or len(sources) != len(items) or artifacts:
            return 0, [], ["script_output_metadata_mismatch"]
        if not items:
            return 0, [], []
        if ctx.skip_artifact_submission or not (ctx.job or ctx.analysis_services):
            return 0, [], ["script_child_not_submitted"]
        if depth_error := self._depth_limit(ctx):
            return 0, [], [depth_error]
        if ctx.root_budget is None:
            return 0, [], ["root_budget_unavailable"]
        assert ctx.file_path is not None
        errors: list[str] = []
        with TemporaryDirectory(prefix="script-derived-", dir=ctx.file_path.parent) as directory:
            for index, (item, payload) in enumerate(zip(items, payloads, strict=True)):
                if not isinstance(item, dict):
                    errors.append("script_output_metadata_mismatch")
                    continue
                source, filename = item.get("source"), item.get("filename")
                digest = hashlib.sha256(payload).hexdigest()
                if (
                    not isinstance(source, str)
                    or not source
                    or not isinstance(filename, str)
                    or not filename
                    or item.get("sha256") != digest
                    or item.get("size") != len(payload)
                    or item.get("parent_sha256") != ctx.sha256
                ):
                    errors.append("script_output_identity_mismatch")
                    continue
                key = reservation_key(ctx.job_id, self.name, source)
                try:
                    await ctx.root_budget.reserve(key, 1, len(payload))
                except BudgetExceeded as exc:
                    errors.append(exc.reason)
                    break
                path = Path(directory) / f"{index}.bin"
                try:
                    path.write_bytes(payload)
                except OSError:
                    errors.append("script_output_write_failed")
                    continue
                artifacts.append(
                    {
                        "filename": filename,
                        "source": source,
                        "sha256": digest,
                        "size": len(payload),
                        "budget_key": key,
                        "path": str(path),
                        "analysis_state": "not_submitted",
                    }
                )
            if not artifacts:
                return 0, [], errors
            submitted, ids, submit_errors = await self._submit_artifacts(ctx, artifacts, "script")
            return submitted, ids, [*errors, *submit_errors]

    @staticmethod
    def _get_mime(ctx: StageContext) -> str:
        """Extract MIME from file-type stage result."""
        for result in ctx.previous_results:
            if result.stage_name == "file-type":
                return str(result.findings.get("mime_type", "")).lower()
        return ""

    @staticmethod
    def _depth_limit(ctx: StageContext) -> str | None:
        settings = getattr(ctx, "analysis_settings", None) or get_settings()
        max_depth = getattr(
            ctx.analysis_services, "max_depth", getattr(settings, "max_job_depth", 3)
        )
        depth = ctx.job.depth if ctx.job else ctx.depth
        if depth >= max_depth:
            log.info(
                "format_analysis_max_depth_reached",
                job_id=ctx.job_id,
                depth=depth,
                max_depth=max_depth,
            )
            return f"max depth {max_depth} reached"
        return None

    async def _submit_artifacts(
        self,
        ctx: StageContext,
        artifacts: list[AnalyzerArtifact],
        analyzer_name: str,
    ) -> tuple[int, list[str], list[str]]:
        """Create artifact records and submit non-duplicate sub-jobs."""
        if not ctx.job and not ctx.analysis_services:
            return 0, [], []
        if depth_error := self._depth_limit(ctx):
            return 0, [], [depth_error]

        root_artifact_id = ctx.root_artifact_id
        parent_artifact_id = ctx.artifact_id
        root_job_id = ctx.root_job_id or ctx.job_id
        parent_job_id = str(ctx.job.id) if ctx.job else ctx.job_id
        parent_job_depth = ctx.job.depth if ctx.job else ctx.depth
        ancestor_hashes = ctx.ancestor_hashes or set()

        created_ids: list[str] = []
        errors: list[str] = []
        seen_hashes: set[str] = set()
        submitted = 0

        if not root_artifact_id and artifacts and ctx.job:
            root_art = await create_artifact(
                parent_id=None,
                root_id=None,
                depth=0,
                sha256=ctx.sha256,
                size=os.path.getsize(ctx.file_path) if ctx.file_path else 0,
                original_filename=ctx.original_filename,
                extraction_source="format-analysis",
                archive_type=analyzer_name,
                root_job_id=root_job_id,
                job_id=ctx.job_id,
            )
            root_artifact_id = root_art["id"]
            parent_artifact_id = root_artifact_id
            ctx.root_artifact_id = root_artifact_id
            ctx.artifact_id = root_artifact_id

        submitter: InternalJobSubmitter | None = None

        script_output = analyzer_name == "script"
        verify_output = script_output or analyzer_name in {"pdf", "office"}
        for art in artifacts:
            source = str(art.get("source", ""))
            decrypted_kind = (
                analyzer_name
                if analyzer_name in {"pdf", "office"} and source == f"{analyzer_name}-decrypted"
                else None
            )
            art_path_raw = art.get("path", "")
            if not isinstance(art_path_raw, str) or not art_path_raw:
                continue

            art_path = Path(art_path_raw)
            if not art_path.exists():
                if decrypted_kind:
                    errors.append(f"decrypted_{decrypted_kind}_output_missing")
                elif script_output:
                    errors.append("script_output_missing")
                continue

            kind = "script" if script_output else "document"
            if decrypted_kind:
                kind = f"decrypted_{decrypted_kind}"
            if verify_output and (
                not art_path.is_file()
                or art_path.is_symlink()
                or (ctx.file_path and art_path.resolve() == ctx.file_path.resolve())
            ):
                errors.append(f"{kind}_output_identity_mismatch")
                continue

            file_sha256 = str(art.get("sha256", "")).strip()
            if not file_sha256:
                file_sha256 = self._hash_file_sha256(art_path)

            cycle = file_sha256 in ancestor_hashes or file_sha256 == ctx.sha256

            # Actual output identity/size, never trust analyzer metadata for accounting.
            file_size = art_path.stat().st_size
            filename = str(art.get("filename", art_path.name))
            source = str(art.get("source", filename))
            content_type = (
                _OFFICE_CONTENT_TYPES.get(Path(filename).suffix.lower(), "application/octet-stream")
                if decrypted_kind == "office"
                else "application/octet-stream"
            )
            if verify_output:
                actual_hash = self._hash_file_sha256(art_path)
                if (
                    file_sha256 != actual_hash
                    or art.get("size") != file_size
                    or not art.get("sha256")
                ):
                    errors.append(f"{kind}_output_identity_mismatch")
                    continue
            if ctx.root_budget:
                try:
                    await ctx.root_budget.reserve(
                        reservation_key(ctx.job_id, "format-analysis", source)
                        if decrypted_kind == "office"
                        else art.get("budget_key")
                        or reservation_key(ctx.job_id, "format-analysis", source),
                        1,
                        file_size,
                    )
                except BudgetExceeded as exc:
                    errors.append(exc.reason)
                    break

            if ctx.analysis_services:
                try:
                    child = await ctx.analysis_services.submit_child(
                        file_path=str(art_path),
                        filename=filename,
                        content_type=content_type,
                        sha256_hash=file_sha256,
                        file_size=file_size,
                        parent_job_id=parent_job_id,
                        parent_job_depth=parent_job_depth,
                        artifact_id=None,
                        root_artifact_id=root_artifact_id,
                        root_job_id=root_job_id,
                        ancestor_hashes=ancestor_hashes | {ctx.sha256},
                        origin_path=source,
                        extraction_source="format-analysis",
                        archive_type=analyzer_name,
                    )
                except Exception as exc:
                    detail = type(exc).__name__ if verify_output else str(exc)
                    if script_output:
                        art["analysis_state"] = "submission_failed"
                    errors.append(f"artifact submission failed: {detail}")
                    continue
                if child:
                    created_ids.append(str(child))
                    # The root runner scans distinct occurrences with identical
                    # content. An ancestor cycle only creates a limited record.
                    submitted += not cycle
                    art["artifact_id"] = str(child)
                    art["analysis_state"] = "skipped_cycle" if cycle else "submitted"
                elif decrypted_kind:
                    errors.append(f"decrypted_{decrypted_kind}_child_not_submitted")
                elif script_output:
                    art["analysis_state"] = "submission_failed"
                    errors.append("script_child_not_submitted")
                continue

            # Only an output whose queue submission succeeded can suppress a
            # later identical output. Invalid bytes or a failed submission must
            # leave a valid sibling eligible for analysis.
            duplicate = file_sha256 in seen_hashes
            try:
                record = await create_artifact(
                    parent_id=parent_artifact_id,
                    root_id=root_artifact_id,
                    depth=parent_job_depth + 1,
                    sha256=file_sha256,
                    size=file_size,
                    original_filename=filename,
                    origin_path=source,
                    extraction_source="format-analysis",
                    archive_type=analyzer_name,
                    root_job_id=root_job_id,
                    verdict="skipped" if duplicate or cycle else None,
                    extraction_note=(
                        "ancestor_cycle"
                        if cycle
                        else "duplicate_within_extraction"
                        if duplicate
                        else None
                    ),
                )
            except Exception as exc:
                if not script_output:
                    raise
                art["analysis_state"] = "submission_failed"
                errors.append(f"artifact creation failed: {type(exc).__name__}")
                continue
            created_ids.append(record["id"])
            art["artifact_id"] = record["id"]

            if duplicate or cycle:
                art["analysis_state"] = "skipped_duplicate" if duplicate else "skipped_cycle"
                continue

            try:
                if submitter is None:
                    submitter = await InternalJobSubmitter.get_instance()

                sub_job_id = await submitter.submit_subjob(
                    file_path=str(art_path),
                    filename=filename,
                    content_type=content_type,
                    sha256_hash=file_sha256,
                    file_size=file_size,
                    parent_job_id=parent_job_id,
                    parent_job_depth=parent_job_depth,
                    artifact_id=record["id"],
                    root_artifact_id=root_artifact_id,
                    root_job_id=root_job_id,
                    ancestor_hashes=ancestor_hashes | {ctx.sha256},
                )
                if sub_job_id:
                    submitted += 1
                    seen_hashes.add(file_sha256)
                    art["analysis_state"] = "submitted"
                elif decrypted_kind:
                    errors.append(f"decrypted_{decrypted_kind}_child_not_submitted")
                elif script_output:
                    art["analysis_state"] = "submission_failed"
                    errors.append("script_child_not_submitted")
            except Exception as exc:
                detail = type(exc).__name__ if verify_output else str(exc)
                if script_output:
                    art["analysis_state"] = "submission_failed"
                log.error(
                    "format_analysis_subjob_failed",
                    job_id=ctx.job_id,
                    artifact=filename,
                    error=detail,
                )
                errors.append(f"sub-job submit failed for {filename}: {detail}")

        return submitted, created_ids, errors

    @staticmethod
    def _hash_file_sha256(file_path: Path) -> str:
        hasher = hashlib.sha256()
        with file_path.open("rb") as handle:
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()

    def _result(
        self,
        started_at: datetime,
        status: str,
        findings: dict[str, Any],
        *,
        artifacts: list[str] | None = None,
        error: str | None = None,
    ) -> StageResult:
        ended_at = datetime.now(timezone.utc)
        return StageResult(
            stage_name=self.name,
            status=status,
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=int((ended_at - started_at).total_seconds() * 1000),
            findings=findings,
            artifacts=artifacts or [],
            error=error,
        )


def _serialize_heuristic(hit: HeuristicHit) -> dict[str, Any]:
    return {field.name: _to_jsonable(getattr(hit, field.name)) for field in fields(hit)}


def _to_jsonable(value: Any) -> Any:
    if isinstance(value, MappingProxyType | Mapping):
        return {str(key): _to_jsonable(item) for key, item in value.items()}

    if isinstance(value, tuple):
        return [_to_jsonable(item) for item in value]

    return value
