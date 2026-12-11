#!/usr/bin/env python3
"""Check two UX-01 Pages downloads against their read-only Cloud Run evidence."""

import argparse
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from uuid import UUID


SPEC = importlib.util.spec_from_file_location(
    "demo_timing", Path(__file__).with_name("summarize-demo-timing.py")
)
timing = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(timing)

COMMIT = "354ae07551ec641fd4f96d95055fd6739cd50bfa"
FIXTURE = b"Hello world!\n"
IMAGE = (
    r"us-central1-docker\.pkg\.dev/malscan-v2-poc/malscan-v2-poc/full-worker@sha256:[0-9a-f]{64}"
)


class Incomplete(ValueError):
    """A fixed explanation that can be shown without disclosing private inputs."""


def require(condition, message):
    if not condition:
        raise Incomplete(message)


def uuid4(value):
    try:
        parsed = UUID(value)
        return parsed.version == 4 and str(parsed) == value
    except (ValueError, TypeError, AttributeError):
        return False


def check_release(migration, image):
    plan = migration["plan"]
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    require(
        migration.get("sha256") == hashlib.sha256(canonical).hexdigest()
        and plan.get("scope") == "guarded_database_update_source_migration"
        and plan["source"].get("source_commit") == COMMIT,
        "請使用 UX-01 部署留下的 migration.json，確認程式版本是 354ae07。",
    )
    require(re.fullmatch(IMAGE, image), "請使用 GCP 部署確認 READY 時保存的 gcp-image。")


def check_sample(report, inventory, image, label):
    job = report.get("job_id")
    require(
        uuid4(job)
        and report.get("root_artifact_id") == job
        and not report.get("parent_job_id")
        and report.get("report_schema_version") == "mswr-report-v3",
        f"{label}需使用 Pages 下載的最外層根報告 JSON。",
    )
    sample = timing.summarize(report, inventory)
    require(
        sample["input_sha256"] == hashlib.sha256(FIXTURE).hexdigest()
        and report["file"].get("size") == len(FIXTURE),
        f"{label}的檔案內容與指定的 13-byte 文字檔不同。",
    )
    require(
        sample["status"] == "done"
        and sample["report_complete"] is True
        and sample["batch_analysis_status"] == sample["static_analysis_status"] == "complete",
        f"{label}的報告、批次及靜態掃描須全部完成。請檢查報告中的 partial 或未完成原因。",
    )
    coverage = report["analysis"]["static"].get("stage_coverage", [])
    for engine in ("clamav", "yara"):
        require(
            [row.get("status") for row in coverage if row.get("stage") == engine] == ["ok"],
            f"{label}缺少完成的 {engine} 掃描。",
        )
    require(
        sample["dispatch_sequence"] == 1 and uuid4(sample["dispatch_id"]),
        f"{label}缺少首次派送的識別資訊。",
    )
    client = report.get("client_upload_timing") or {}
    browser_elapsed = timing.milliseconds(
        client.get("request_started_at_ms"), client.get("response_received_at_ms")
    )
    require(
        browser_elapsed is not None
        and sample["client_upload_round_trip_ms"] is not None
        and abs(browser_elapsed - sample["client_upload_round_trip_ms"]) <= 1,
        f"{label}缺少一致的瀏覽器上傳計時。請回原上傳分頁下載這一筆根報告。",
    )
    for phase, elapsed in sample["intervals_ms"].items():
        require(elapsed is not None, f"{label}的 {phase} 時間點缺漏或順序倒置。請核對原始報告。")

    cloud = sample["cloud_run"]
    require(cloud, f"{label}尚未找到唯一的派送與 execution 配對。請稍後唯讀查詢相同工作 ID。")
    observations = inventory["observations"]
    logs = observations["acceptance_job_correlation"]["data"]
    (root,) = [row for row in logs["roots"] if row["job_id"] == job]
    require(
        logs.get("possibly_truncated") is False
        and root.get("records_without_execution_name") == 0
        and root.get("execution_names") == [cloud["name"]]
        and root.get("dispatch_ids") == [sample["dispatch_id"]],
        f"{label}的成功日誌資料不完整，或觀察到多次派送／執行。請核對同一筆工作的日誌。",
    )
    (run,) = [
        r
        for r in observations["runner_executions"]["data"]["executions"]
        if r["name"] == cloud["name"]
    ]
    require(
        [c.get("image") for c in run["containers"]] == [image],
        f"{label}的 execution 映像與 gcp-image 不符。請核對取樣期間是否發布了其他映像。",
    )
    require(
        str(run.get("succeeded_count")) == "1"
        and str(run.get("failed_count")) == "0"
        and str(run.get("cancelled_count")) == "0"
        and run.get("completion_time"),
        f"{label}尚缺 Cloud Run execution 成功完成的紀錄。請讀回原工作。",
    )
    for field in (
        "elapsed_created_to_started_seconds",
        "elapsed_resources_available_to_started_seconds",
        "elapsed_created_to_completion_seconds",
    ):
        require(
            type(cloud[field]) in (int, float) and 0 <= cloud[field] < float("inf"),
            f"{label}缺少有效的 Cloud Run 平台區段 {field}。",
        )
    return sample


def verify(reports, inventory, migration, image):
    check_release(migration, image)
    require(
        inventory.get("scope") == "read_only_cloud_demo_inventory"
        and inventory.get("project_id") == "malscan-v2-poc"
        and inventory.get("region") == "us-central1",
        "請使用正式專案的 collect-demo-evidence.py 輸出。",
    )
    first, second = samples = [
        check_sample(report, inventory, image, label)
        for report, label in zip(reports, ("第一筆", "第二筆"), strict=True)
    ]
    require(
        first["job_id"] != second["job_id"]
        and first["dispatch_id"] != second["dispatch_id"]
        and first["cloud_run"]["name"] != second["cloud_run"]["name"],
        "需要兩次獨立上傳。請檢查是否選了同一份報告兩次。",
    )
    gap = timing.milliseconds(
        reports[0]["timing"]["status_committed_at_ms"], reports[1]["timing"]["upload_started_at_ms"]
    )
    require(gap is not None, "請先放第一筆完成的報告，再放完成後才上傳的第二筆。")
    return {
        "ux01_verified": True,
        "application_commit": COMMIT[:7],
        "first_observed_done_to_next_server_upload_ms": gap,
        "samples": [
            {
                "order": i,
                "post_upload_to_terminal_status_ms": row["post_upload_to_terminal_status_ms"],
                "intervals_ms": row["intervals_ms"],
                "browser_upload_round_trip_ms": row["client_upload_round_trip_ms"],
                "cloud_created_to_started_s": row["cloud_run"][
                    "elapsed_created_to_started_seconds"
                ],
                "cloud_resources_to_started_s": row["cloud_run"][
                    "elapsed_resources_available_to_started_seconds"
                ],
            }
            for i, row in enumerate(samples, 1)
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--migration", type=Path, required=True)
    parser.add_argument(
        "--image-file", type=Path, required=True, help="Immutable READY image saved by this rollout"
    )
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument(
        "reports",
        nargs=2,
        type=Path,
        metavar="REPORT",
        help="Pages root reports in upload order (first, next)",
    )
    args = parser.parse_args()
    try:
        result = verify(
            [timing.load(path) for path in args.reports],
            timing.load(args.inventory),
            timing.load(args.migration),
            args.image_file.read_text().strip(),
        )
    except Incomplete as error:
        result = {"ux01_verified": False, "reason": str(error)}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        result = {
            "ux01_verified": False,
            "reason": "請核對四份 JSON 與 gcp-image 的路徑、格式及來源。",
        }
    print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
    return 0 if result["ux01_verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
