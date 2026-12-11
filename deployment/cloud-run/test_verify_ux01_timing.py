import copy
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path
from uuid import uuid4


SPEC = importlib.util.spec_from_file_location(
    "ux01_verify", Path(__file__).with_name("verify-ux01-timing.py")
)
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


class VerifyUx01Tests(unittest.TestCase):
    def setUp(self):
        prefix = "us-central1-docker.pkg.dev/malscan-v2-poc/malscan-v2-poc/full-worker@sha256:"
        self.image = prefix + "b" * 64
        # An automatic database refresh may supersede the migration candidate.
        plan = {
            "scope": "guarded_database_update_source_migration",
            "candidate": {"candidate_image": prefix + "a" * 64},
            "source": {"source_commit": tool.COMMIT},
        }
        canonical = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
        self.migration = {"plan": plan, "sha256": hashlib.sha256(canonical).hexdigest()}
        self.reports = []
        self.runs = []
        self.roots = []
        for index in range(2):
            job, dispatch = str(uuid4()), str(uuid4())
            name = f"malscan-v2-static-demo-example{index}"
            tick = index * 100 + 100
            self.reports.append(
                {
                    "job_id": job,
                    "root_artifact_id": job,
                    "report_schema_version": "mswr-report-v3",
                    "job_status": "done",
                    "report_complete": True,
                    "file": {"sha256": hashlib.sha256(b"Hello world!\n").hexdigest(), "size": 13},
                    "analysis": {
                        "static": {
                            "status": "complete",
                            "stage_coverage": [
                                {"stage": k, "status": "ok"} for k in ("clamav", "yara")
                            ],
                        }
                    },
                    "batch_analysis": {"status": "complete"},
                    "timing": {
                        "schema_version": 1,
                        "dispatch_id": dispatch,
                        "dispatch_sequence": 1,
                        "upload_started_at_ms": tick,
                        "upload_completed_at_ms": tick + 2,
                        "dispatch_requested_at_ms": tick + 3,
                        "dispatch_accepted_at_ms": tick + 4,
                        "worker": {
                            "schema_version": 1,
                            "worker_entered_at_ms": tick + 5,
                            "first_stage_started_at_ms": tick + 6,
                            "final_report_started_at_ms": tick + 8,
                            "final_report_saved_at_ms": tick + 9,
                        },
                        "status_published_at_ms": tick + 10,
                        "status_committed_at_ms": tick + 12,
                    },
                    "client_upload_timing": {
                        "request_started_at_ms": tick + 1,
                        "response_received_at_ms": tick + 5,
                        "round_trip_ms": 5,
                    },
                }
            )
            self.roots.append(
                {
                    "job_id": job,
                    "execution_names": [name],
                    "dispatch_ids": [dispatch],
                    "dispatch_executions": [{"dispatch_id": dispatch, "execution_name": name}],
                    "records_without_execution_name": 0,
                }
            )
            self.runs.append(
                {
                    "name": name,
                    "containers": [{"image": self.image}],
                    "succeeded_count": 1,
                    "failed_count": 0,
                    "cancelled_count": 0,
                    "completion_time": "2026-12-01T00:01:00Z",
                    "elapsed_created_to_started_seconds": 3,
                    "elapsed_resources_available_to_started_seconds": 2,
                    "elapsed_created_to_completion_seconds": 60,
                }
            )
        self.inventory = {
            "scope": "read_only_cloud_demo_inventory",
            "project_id": "malscan-v2-poc",
            "region": "us-central1",
            "observations": {
                "acceptance_job_correlation": {
                    "observed": True,
                    "data": {"possibly_truncated": False, "roots": self.roots},
                },
                "runner_executions": {"observed": True, "data": {"executions": self.runs}},
            },
        }

    def verify(self):
        return tool.verify(self.reports, self.inventory, self.migration, self.image)

    def test_two_sequential_successful_samples_using_ready_image(self):
        result = self.verify()
        self.assertTrue(result["ux01_verified"])
        self.assertEqual(result["samples"][1]["post_upload_to_terminal_status_ms"], 8)
        self.assertEqual(result["first_observed_done_to_next_server_upload_ms"], 88)
        text = json.dumps(result)
        for value in (self.image, self.reports[0]["job_id"], self.runs[0]["name"]):
            self.assertNotIn(value, text)

    def test_same_report_and_wrong_order_fail(self):
        self.reports.reverse()
        with self.assertRaisesRegex(tool.Incomplete, "先放第一筆"):
            self.verify()
        self.reports[1] = copy.deepcopy(self.reports[0])
        with self.assertRaisesRegex(tool.Incomplete, "兩次獨立上傳"):
            self.verify()

    def test_partial_missing_engine_even_with_done_and_missing_timing(self):
        row = self.reports[0]
        row["analysis"]["static"]["stage_coverage"][0]["status"] = "failed"
        with self.assertRaisesRegex(tool.Incomplete, "clamav"):
            self.verify()
        row["analysis"]["static"]["stage_coverage"][0]["status"] = "ok"
        row["batch_analysis"]["status"] = "partial"
        with self.assertRaisesRegex(tool.Incomplete, "partial"):
            self.verify()
        row["batch_analysis"]["status"] = "complete"
        row["timing"]["worker"].pop("first_stage_started_at_ms")
        with self.assertRaisesRegex(tool.Incomplete, "first_stage"):
            self.verify()

    def test_run_identity_success_and_log_visibility(self):
        self.runs[0]["containers"][0]["image"] = self.migration["plan"]["candidate"][
            "candidate_image"
        ]
        with self.assertRaisesRegex(tool.Incomplete, "gcp-image"):
            self.verify()
        self.runs[0]["containers"][0]["image"] = self.image
        self.runs[0]["failed_count"] = 1
        with self.assertRaisesRegex(tool.Incomplete, "execution 成功"):
            self.verify()
        self.runs[0]["failed_count"] = 0
        self.roots[0]["execution_names"].append("other")
        with self.assertRaisesRegex(tool.Incomplete, "成功日誌資料不完整"):
            self.verify()
        self.roots[0]["execution_names"].pop()
        self.roots[0]["dispatch_executions"].clear()
        with self.assertRaisesRegex(tool.Incomplete, "配對"):
            self.verify()

    def test_candidate_source_and_browser_receipt(self):
        self.reports[1]["client_upload_timing"].clear()
        with self.assertRaisesRegex(tool.Incomplete, "瀏覽器"):
            self.verify()
        self.migration["plan"]["source"]["source_commit"] = "0413a27"
        with self.assertRaisesRegex(tool.Incomplete, "migration.json"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
