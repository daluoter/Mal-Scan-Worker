#!/usr/bin/env python3
"""Summarize UX-01 observations from private root report/status JSON, offline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def milliseconds(start: Any, end: Any) -> int | None:
    if type(start) is int and type(end) is int and 0 < start <= end:
        return end - start
    return None


def provider_sample(
    inventory: dict, job_id: str, dispatch_id: str | None
) -> dict | None:
    observations = inventory.get("observations", {})
    logs = observations.get("acceptance_job_correlation", {})
    executions = observations.get("runner_executions", {})
    if not (dispatch_id and logs.get("observed") and executions.get("observed")):
        return None
    roots = [root for root in logs["data"]["roots"] if root["job_id"] == job_id]
    if len(roots) != 1:
        return None
    pairs = roots[0].get("dispatch_executions", [])
    names = {
        pair["execution_name"] for pair in pairs if pair["dispatch_id"] == dispatch_id
    }
    if len(names) != 1:
        return None
    rows = [row for row in executions["data"]["executions"] if row["name"] in names]
    if len(rows) != 1:
        return None
    row = rows[0]
    return {
        key: row.get(key)
        for key in (
            "name",
            "containers",
            "created_at",
            "resources_available_at",
            "platform_started_at",
            "completion_time",
            "elapsed_created_to_started_seconds",
            "elapsed_resources_available_to_started_seconds",
            "elapsed_created_to_completion_seconds",
        )
    }


def summarize(document: dict, inventory: dict) -> dict:
    job_id = document.get("job_id")
    if (
        not job_id
        or document.get("parent_job_id")
        or document.get("root_artifact_id", job_id) != job_id
        or not ("status" in document or "job_status" in document)
    ):
        raise ValueError("Expected a root Demo report or job status")
    timing = document.get("timing") or {}
    if timing.get("schema_version") != 1:
        timing = {}
    worker = timing.get("worker") or {}
    if worker.get("schema_version") != 1:
        worker = {}
    sequence = timing.get("dispatch_sequence")
    upload_start = timing.get("upload_started_at_ms")
    uploaded = timing.get("upload_completed_at_ms")
    requested = timing.get("dispatch_requested_at_ms")
    accepted = timing.get("dispatch_accepted_at_ms")
    entered = worker.get("worker_entered_at_ms")
    first_stage = worker.get("first_stage_started_at_ms")
    finalizing = worker.get("final_report_started_at_ms")
    saved = worker.get("final_report_saved_at_ms")
    published = timing.get("status_published_at_ms")
    committed = timing.get("status_committed_at_ms")
    client = document.get("client_upload_timing") or {}
    round_trip = client.get("round_trip_ms")
    if type(round_trip) is not int or round_trip < 0:
        round_trip = None
    # The original root upload is shared by password submissions. The time a
    # user spent away from the app does not belong to a resumed dispatch.
    return {
        "job_id": job_id,
        "status": document.get("job_status", document.get("status")),
        "report_complete": document.get("report_complete"),
        "batch_analysis_status": (document.get("batch_analysis") or {}).get("status"),
        "static_analysis_status": (
            (document.get("analysis") or {}).get("static") or {}
        ).get("status"),
        "input_sha256": (document.get("file") or {}).get("sha256"),
        "dispatch_sequence": sequence,
        "dispatch_id": timing.get("dispatch_id"),
        "intervals_ms": {
            "server_upload": milliseconds(upload_start, uploaded),
            "prepare_dispatch": milliseconds(uploaded, requested)
            if sequence == 1
            else None,
            "dispatch_request": milliseconds(requested, accepted),
            "dispatch_accepted_to_worker_entry": milliseconds(accepted, entered),
            "worker_entry_to_first_stage": milliseconds(entered, first_stage),
            "scan_to_final_report_start": milliseconds(first_stage, finalizing),
            "final_report_save": milliseconds(finalizing, saved),
            "saved_to_terminal_status_publish": milliseconds(saved, published),
            "status_publish_to_control_observation": milliseconds(published, committed),
        },
        "post_upload_to_terminal_status_ms": milliseconds(uploaded, published)
        if sequence == 1
        else None,
        "client_upload_round_trip_ms": round_trip,
        "cloud_run": provider_sample(inventory, job_id, timing.get("dispatch_id")),
    }


def load(path: Path) -> dict:
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError("Expected a JSON object")
    return document


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "samples", type=Path, nargs="+", help="Authenticated root report or status JSON"
    )
    parser.add_argument(
        "--inventory", type=Path, help="Optional collect-demo-evidence.py JSON"
    )
    args = parser.parse_args()
    try:
        inventory = load(args.inventory) if args.inventory else {}
        samples = [summarize(load(path), inventory) for path in args.samples]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(f"Cannot summarize the supplied files ({type(error).__name__})")
    print(json.dumps(samples, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
