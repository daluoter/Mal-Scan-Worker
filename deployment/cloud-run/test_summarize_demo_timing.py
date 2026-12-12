import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "demo_timing", Path(__file__).with_name("summarize-demo-timing.py")
)
timing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(timing)


class DemoTimingTest(unittest.TestCase):
    def setUp(self):
        self.sample = {
            "job_id": "root",
            "job_status": "done",
            "file": {"sha256": "example"},
            "report_complete": True,
            "batch_analysis": {"status": "partial"},
            "analysis": {"static": {"status": "partial"}},
            "client_upload_timing": {"round_trip_ms": 30},
            "timing": {
                "schema_version": 1,
                "dispatch_id": "dispatch",
                "dispatch_sequence": 1,
                "upload_started_at_ms": 10,
                "upload_completed_at_ms": 20,
                "dispatch_requested_at_ms": 24,
                "dispatch_accepted_at_ms": 30,
                "worker": {
                    "schema_version": 1,
                    "worker_entered_at_ms": 80,
                    "first_stage_started_at_ms": 83,
                    "final_report_started_at_ms": 121,
                    "final_report_saved_at_ms": 127,
                },
                "status_published_at_ms": 132,
                "status_committed_at_ms": 151,
            },
        }

    def test_boundaries_keep_polling_and_client_round_trip_separate(self):
        sample = timing.summarize(self.sample, {})
        self.assertEqual(
            sample["intervals_ms"],
            {
                "server_upload": 10,
                "prepare_dispatch": 4,
                "dispatch_request": 6,
                "dispatch_accepted_to_worker_entry": 50,
                "worker_entry_to_first_stage": 3,
                "scan_to_final_report_start": 38,
                "final_report_save": 6,
                "saved_to_terminal_status_publish": 5,
                "status_publish_to_control_observation": 19,
            },
        )
        self.assertTrue(sample["report_complete"])
        self.assertEqual(sample["batch_analysis_status"], "partial")
        self.assertEqual(sample["static_analysis_status"], "partial")
        self.assertEqual(sample["post_upload_to_terminal_status_ms"], 112)
        self.assertEqual(sample["client_upload_round_trip_ms"], 30)

    def test_resume_missing_evidence_and_clock_inversion(self):
        self.sample["timing"].update(dispatch_sequence=2, dispatch_accepted_at_ms=81)
        del self.sample["timing"]["worker"]["first_stage_started_at_ms"]
        sample = timing.summarize(self.sample, {})
        for name in (
            "prepare_dispatch",
            "dispatch_accepted_to_worker_entry",
            "worker_entry_to_first_stage",
            "scan_to_final_report_start",
        ):
            self.assertIsNone(sample["intervals_ms"][name])
        self.assertIsNone(sample["post_upload_to_terminal_status_ms"])
        self.assertEqual(sample["intervals_ms"]["final_report_save"], 6)

    def test_legacy_status_and_child(self):
        sample = timing.summarize({"job_id": "root", "status": "queued"}, {})
        self.assertNotIn("worker_profile", sample)
        self.assertNotIn("client_poll_timing", sample)
        self.assertIsNone(sample["report_complete"])
        self.assertIsNone(sample["static_analysis_status"])
        self.assertTrue(all(value is None for value in sample["intervals_ms"].values()))
        with self.assertRaises(ValueError):
            timing.summarize(dict(self.sample, parent_job_id="other"), {})

    def test_profile_preserves_measured_zero_and_omits_unknown_or_invalid_fields(self):
        self.sample["timing"]["worker"]["profile"] = {
            "schema_version": 1, "startup_import_us": 3210, "worker_peak_rss_kib": 900,
            "operations": {
                "checkpoint_put": {"count": 2, "total_us": 11200, "key": "private"},
                "yara_compile": {"count": 1, "total_us": 0},
                "clamav_startup": {"count": 1, "total_us": -1},
                "clamav_version": {"count": True, "total_us": 10},
                "unknown": {"count": 7, "total_us": 100},
            },
        }
        self.assertEqual(timing.summarize(self.sample, {})["worker_profile"], {
            "startup_import_ms": 3.21, "worker_peak_rss_kib": 900,
            "operations": {
                "checkpoint_put": {"count": 2, "total_ms": 11.2},
                "yara_compile": {"count": 1, "total_ms": 0},
            },
        })

    def test_invalid_schema_does_not_expose_metrics(self):
        root = self.sample["timing"]
        worker = root["worker"]
        profile = worker["profile"] = {
            "schema_version": 1, "startup_import_us": 10, "operations": {}
        }
        for section in (profile, worker, root):
            section["schema_version"] = True
            self.assertNotIn("worker_profile", timing.summarize(self.sample, {}))
            section["schema_version"] = 1

    def test_browser_poll_timing_belongs_to_the_report_dispatch(self):
        polls = {
            "dispatch_id": "previous", "poll_count": 3, "total_round_trip_ms": 112,
            "terminal_round_trip_ms": 42, "terminal_poll_gap_ms": 3012,
        }
        self.sample["client_poll_timing"] = polls
        self.assertNotIn("client_poll_timing", timing.summarize(self.sample, {}))
        polls["dispatch_id"] = "dispatch"
        self.assertEqual(
            timing.summarize(self.sample, {})["client_poll_timing"]["terminal_poll_gap_ms"], 3012
        )
        polls["terminal_round_trip_ms"] = None
        self.assertIsNone(
            timing.summarize(self.sample, {})["client_poll_timing"]["terminal_poll_gap_ms"]
        )

    def test_provider_join_requires_exact_observed_pair(self):
        pairs = [
            {"dispatch_id": "older", "execution_name": "first"},
            {"dispatch_id": "dispatch", "execution_name": "second"},
        ]
        inventory = {
            "observations": {
                "acceptance_job_correlation": {
                    "observed": True,
                    "data": {
                        "roots": [{"job_id": "root", "dispatch_executions": pairs}]
                    },
                },
                "runner_executions": {
                    "observed": True,
                    "data": {
                        "executions": [
                            {
                                "name": "second",
                                "elapsed_created_to_started_seconds": 32.1,
                            },
                            {"name": "first", "elapsed_created_to_started_seconds": 99},
                        ]
                    },
                },
            }
        }
        provider = timing.summarize(self.sample, inventory)["cloud_run"]
        self.assertEqual(provider["elapsed_created_to_started_seconds"], 32.1)
        pairs.append({"dispatch_id": "dispatch", "execution_name": "third"})
        self.assertIsNone(timing.summarize(self.sample, inventory)["cloud_run"])
        pairs.clear()
        self.assertIsNone(timing.summarize(self.sample, inventory)["cloud_run"])
