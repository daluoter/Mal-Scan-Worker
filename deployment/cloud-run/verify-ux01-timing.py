#!/usr/bin/env python3
"""Check two UX-01, UX-03, UX-04 or UX-04D Pages downloads against read-only Cloud Run evidence."""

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
UX03_PIN = Path(__file__).resolve().parents[1] / "acceptance" / "ux03-commit.txt"
UX04_PIN = UX03_PIN.with_name("ux04-commit.txt")
UX04D_PIN = UX03_PIN.with_name("ux04d-commit.txt")
# Historical browser observations in docs/milestones/2026-12-12-ux03-cloud-acceptance.json.
UX03_BROWSER_MS = (95086, 87519)
# UX-04C first and next runs from docs/milestones/2026-12-13-ux04-cloud-acceptance.json.
UX04C_DATABASE = "28209"
UX04C_RULES = "52cc7df2f9732941bce0f079bb70b36f01f04008b0a458398ef3ee58679a7dcc"
UX04C_BROWSER_MS = (139211, 89164)
UX04C_STARTUP_MS = {
    "cloud_created_to_started": (96235.666, 48510.339),
    "cloud_resources_to_started": (88758.204, 47523.695),
    "dispatch_accepted_to_worker_entry": (101524, 53246),
    "worker_entry_to_first_stage": (5628, 5742),
    "startup_import": (4992.560, 4536.705),
    "pipeline_import": (1189.780, 1251.035),
    "clamav_startup": (11750.970, 8249.570),
}
TARGET_MS = 60000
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


def release_spec(ux03, ux04, ux04d):
    require(sum((ux03, ux04, ux04d)) <= 1, "一次只能核對一個版本。")
    if ux04d:
        return "UX-04D", UX04D_PIN, "ux04d_verified"
    if ux04:
        return "UX-04", UX04_PIN, "ux04_verified"
    if ux03:
        return "UX-03", UX03_PIN, "ux03_verified"
    return "UX-01", None, "ux01_verified"


def check_release(migration, image, *, ux03=False, ux04=False, ux04d=False):
    release, pin, _ = release_spec(ux03, ux04, ux04d)
    commit = COMMIT
    if pin is not None:
        try:
            commit = pin.read_text().strip()
        except OSError as error:
            raise Incomplete(f"找不到 {release} 固定版本檔。請使用本次的部署工具。") from error
        require(re.fullmatch("[0-9a-f]{40}", commit), f"請核對 {release} 的固定版本檔。")
    plan = migration["plan"]
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    require(
        migration.get("sha256") == hashlib.sha256(canonical).hexdigest()
        and plan.get("scope") == "guarded_database_update_source_migration"
        and plan["source"].get("source_commit") == commit,
        f"請使用 {release} 部署留下的 migration.json，確認程式版本是 {commit[:7]}。",
    )
    require(re.fullmatch(IMAGE, image), "請使用 GCP 部署確認 READY 時保存的 gcp-image。")
    return commit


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


def check_bottlenecks(report, sample, label):
    """The UX-03 fixture is a fresh CLI process and one ordinary, clean root file."""
    profile = sample.get("worker_profile", {})
    require(
        "startup_import_ms" in profile and profile.get("worker_peak_rss_kib", 0) > 0,
        f"{label}缺少 Python 匯入時間或掃描程式記憶體峰值。請核對 Job 與控制 Worker 版本。",
    )
    operations = profile.get("operations", {})
    for name in timing.OPERATIONS:
        require(name in operations, f"{label}缺少有效的 {name} 量測。請核對完整的根報告。")
    require(
        operations["clamav_startup"]["count"] == operations["clamav_cli"]["count"]
        and operations["clamav_startup"]["total_ms"] <= operations["clamav_cli"]["total_ms"],
        f"{label}的 ClamAV 啟動與完整指令量測不一致。",
    )
    require(
        timing.nonnegative(report.get("report_revision"))
        and operations["report_put"]["count"]
        == operations["revision_put"]["count"]
        == report.get("report_revision"),
        f"{label}的報告寫入次數與最終版本不符。請核對是否重複寫入。",
    )
    polls = sample.get("client_poll_timing", {})
    require(
        polls.get("terminal_round_trip_ms") is not None
        and polls.get("terminal_poll_gap_ms") is not None,
        f"{label}缺少同一派送的終態輪詢。請留在原工作頁等候自動開啟報告，再下載 JSON。",
    )
    results = report.get("results") or {}
    av = results.get("av_result") or {}
    require(
        report.get("verdict") == "clean"
        and timing.nonnegative(report.get("score"))
        and report["score"] == 0
        and av.get("infected") is False
        and results.get("yara_hits") == [],
        f"{label}的固定文字檔分析結果不符。請核對風險與掃描結果。",
    )
    database = av.get("database_version")
    coverage = report["analysis"]["static"]["stage_coverage"]
    rules = next(row.get("rules_version") for row in coverage if row.get("stage") == "yara")
    require(
        av.get("adapter") == "cli"
        and isinstance(database, str)
        and re.fullmatch("[0-9]+", database)
        and isinstance(rules, str)
        and re.fullmatch("[0-9a-f]{64}", rules),
        f"{label}缺少 ClamAV CLI 病毒庫版本或 YARA 規則摘要。",
    )
    return database, rules


def check_latency(report, sample, inventory, label, baseline, *, reference="ux03"):
    """Validate only the fixed UX-04 text fixture, not arbitrary file types."""
    browser = report.get("client_result_timing") or {}
    elapsed = browser.get("click_to_report_ready_ms")
    require(
        browser.get("dispatch_id") == sample["dispatch_id"]
        and timing.nonnegative(elapsed)
        and elapsed > 0
        and elapsed >= sample["client_upload_round_trip_ms"]
        and elapsed >= sample["post_upload_to_terminal_status_ms"],
        f"{label}缺少一致的點擊至報告就緒時間。請留在進度頁等自動跳轉，全程不要重新整理。",
    )
    stages = [(row["stage_name"], row["status"]) for row in report["stages"]]
    require(
        stages == [
            ("file-type", "ok"), ("clamav", "ok"), ("yara", "ok"),
            ("ioc-extract", "ok"), ("deobfuscation", "ok"),
            ("format-analysis", "skipped"), ("archive-extract", "skipped"),
            ("document-analysis", "skipped"), ("sandbox", "skipped"),
        ],
        f"{label}的九個分析階段與固定文字檔預期結果不符。",
    )
    operations = sample["worker_profile"]["operations"]
    expected = {"artifact_put": 1, "checkpoint_put": 8, "report_put": 2,
                "revision_put": 2, "status_put": 5}
    for name, count in expected.items():
        require(operations[name]["count"] == count, f"{label}的 {name} 應有 {count} 次。")
    # The signed terminal status carries the profile, so its own PUT is outside it.
    puts = sum(operations[name]["count"] for name in expected) + 1
    runs = inventory["observations"]["runner_executions"]["data"]["executions"]
    (run,) = [r for r in runs if r["name"] == sample["cloud_run"]["name"]]
    limits = run["containers"][0].get("limits") or {}
    prior_release = "UX-04C" if reference == "ux04c" else "UX-03"
    require(
        limits.get("cpu") in ("2", "2000m") and limits.get("memory") in ("4Gi", "4096Mi"),
        f"{label}的 Cloud Run 配額須與 {prior_release} 相同（2 vCPU、4 GiB）。",
    )
    return {
        "click_to_report_ready_ms": elapsed,
        f"{reference}_historical_click_to_report_ready_ms": baseline,
        f"change_vs_{reference}_ms": elapsed - baseline,
        "target_met": elapsed <= TARGET_MS,
        "inferred_worker_puts_including_terminal": puts,
    }


def compare_startup(row):
    """Measure overlapping intervals separately, keeping first and next runs paired."""
    profile = row["worker_profile"]
    operations = profile["operations"]
    intervals = row["intervals_ms"]
    current = {
        "cloud_created_to_started": row["cloud_created_to_started_s"] * 1000,
        "cloud_resources_to_started": row["cloud_resources_to_started_s"] * 1000,
        "dispatch_accepted_to_worker_entry": intervals["dispatch_accepted_to_worker_entry"],
        "worker_entry_to_first_stage": intervals["worker_entry_to_first_stage"],
        "startup_import": profile["startup_import_ms"],
        "pipeline_import": operations["pipeline_import"]["total_ms"],
        "clamav_startup": operations["clamav_startup"]["total_ms"],
    }
    # Converting a finite seconds value to milliseconds can overflow.
    require(max(current.values()) <= sys.float_info.max, "啟動時間超出有效範圍。")
    index = row["order"] - 1
    return {
        "startup_import_ms": current["startup_import"],
        "pipeline_import_ms": current["pipeline_import"],
        "startup_change_vs_ux04c_ms": {
            name: round(value - UX04C_STARTUP_MS[name][index], 3)
            for name, value in current.items()
        },
    }


def verify(reports, inventory, migration, image, *, ux03=False, ux04=False, ux04d=False):
    commit = check_release(migration, image, ux03=ux03, ux04=ux04, ux04d=ux04d)
    require(
        inventory.get("scope") == "read_only_cloud_demo_inventory"
        and inventory.get("project_id") == "malscan-v2-poc"
        and inventory.get("region") == "us-central1",
        "請使用正式專案的 collect-demo-evidence.py 輸出。",
    )
    labels = ("第一筆", "第二筆")
    first, second = samples = [
        check_sample(report, inventory, image, label)
        for report, label in zip(reports, labels, strict=True)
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
    _, _, verified = release_spec(ux03, ux04, ux04d)
    result = {
        verified: True,
        "application_commit": commit[:7],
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
    if ux03 or ux04 or ux04d:
        versions = [
            check_bottlenecks(report, sample, label)
            for report, sample, label in zip(reports, samples, labels, strict=True)
        ]
        require(versions[0] == versions[1], "兩筆的 ClamAV 病毒庫或 YARA 規則版本不同。")
        result["clamav_database_version"], result["yara_rules_sha256"] = versions[0]
        if ux04d:
            result["clamav_database_matches_ux04c"] = versions[0][0] == UX04C_DATABASE
            result["yara_rules_match_ux04c"] = versions[0][1] == UX04C_RULES
            if versions[0] != (UX04C_DATABASE, UX04C_RULES):
                result["comparison_warning"] = (
                    "病毒庫或規則與 UX-04C 不同，耗時差異僅供跨版本參考。"
                )
        for output, sample in zip(result["samples"], samples, strict=True):
            output.update(
                worker_profile=sample["worker_profile"],
                client_poll_timing=sample["client_poll_timing"],
                cloud_created_to_completion_s=sample["cloud_run"][
                    "elapsed_created_to_completion_seconds"
                ],
            )
    if ux04 or ux04d:
        reference, durations = ("ux04c", UX04C_BROWSER_MS) if ux04d else ("ux03", UX03_BROWSER_MS)
        for output, report, sample, label, baseline in zip(
            result["samples"], reports, samples, labels, durations, strict=True
        ):
            output.update(
                check_latency(report, sample, inventory, label, baseline, reference=reference)
            )
            if ux04d:
                output.update(compare_startup(output))
        result["target_ms"] = TARGET_MS
        result["target_met"] = all(row["target_met"] for row in result["samples"])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    release = parser.add_mutually_exclusive_group()
    release.add_argument("--ux03", action="store_true", help="Require the UX-03 release and metrics")
    release.add_argument("--ux04", action="store_true", help="Check UX-04 writes and browser latency")
    release.add_argument("--ux04d", action="store_true", help="Compare UX-04D startup with UX-04C")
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
    _, _, verified = release_spec(args.ux03, args.ux04, args.ux04d)
    try:
        result = verify(
            [timing.load(path) for path in args.reports],
            timing.load(args.inventory),
            timing.load(args.migration),
            args.image_file.read_text().strip(),
            ux03=args.ux03,
            ux04=args.ux04,
            ux04d=args.ux04d,
        )
    except Incomplete as error:
        result = {verified: False, "reason": str(error)}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        result = {
            verified: False,
            "reason": "請核對四份 JSON 與 gcp-image 的路徑、格式及來源。",
        }
    print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
    return 0 if result[verified] else 1


if __name__ == "__main__":
    sys.exit(main())
