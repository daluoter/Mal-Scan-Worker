"""Offline UX-04E fixtures. Numbers below are synthetic, including all unit rates."""

import json
import unittest

import results

RATES = {
    "region": "us-central1",
    "job_cpu": 1,
    "job_memory": 2,
    "service_cpu": 3,
    "service_memory": 4,
    "service_requests": 5,
}
WARM_RATES = {**RATES, "idle_cpu": 0.5, "idle_memory": 0.25}


def sample(mode, order, instance, ordinal=1, age=0):
    trial = 10 * ("job", "zero", "warm").index(mode) + order
    row = {
        "mode": mode,
        "order": order,
        "image_digest": "sha256:" + "c" * 64,
        "elapsed_ms": 10_001 if order == 1 else 10_200,
        "response": {
            "scope": "ux04e_fixed_scan",
            "success": True,
            "trial": f"{trial:032x}",
            "instance": f"{instance:032x}",
            "ordinal": ordinal,
            "age_ms": age,
            "handler_us": 10_000_000,
            "workspace_clean": True,
            "scan": {
                "stages": 9,
                "checkpoints": 8,
                "puts": 19,
                "revisions": 2,
                "clamav": "ClamAV 1.4.6/28211/Mon Dec 14 06:24:55 2026",
                "yara": "4.5.4",
                "yara_rules_sha256": "d" * 64,
                "worker_us": 9_000_000,
                "startup_import_us": 543_210,
                "pipeline_import_us": 213_456,
                "clamav_startup_us": 6_000_000,
                "peak_rss_kib": 90_000,
            },
        },
    }
    if mode == "job":
        row["job_started_ms"] = 90_000
        row["elapsed_ms"] = 100_001 if order == 1 else 150_001
    return row


def trials():
    return [
        sample("job", 1, 101),
        sample("job", 2, 102),
        sample("zero", 1, 103),
        sample("zero", 2, 103, ordinal=2, age=12_000),
        sample("warm", 1, 104, age=60_000),
        sample("warm", 2, 105),
    ]


class ValidationTest(unittest.TestCase):
    def test_requires_exact_fields_at_every_level(self):
        for depth in range(3):
            rows = trials()
            row = rows[1]
            obj = [row, row["response"], row["response"]["scan"]][depth]
            for key in list(obj):
                with self.subTest(depth=depth, missing=key):
                    saved = obj.pop(key)
                    self.assertRaises(ValueError, results.summarize, rows)
                    obj[key] = saved
            obj["extra"] = "private"
            with self.assertRaises(ValueError) as caught:
                results.summarize(rows)
            self.assertNotIn("private", str(caught.exception))

    def test_invalid_payloads(self):
        self.assertRaises(ValueError, results.validate_response, None)
        for field, bad in (
            ("scope", "other"),
            ("success", 1),
            ("workspace_clean", False),
            ("workspace_clean", 1),
            ("trial", "a" * 31),
            ("instance", "A" * 32),
            ("ordinal", 0),
            ("ordinal", True),
            ("age_ms", -1),
            ("age_ms", 0.0),
            ("handler_us", 8_999_999),
            ("handler_us", 2**53),
            ("scan", []),
        ):
            payload = trials()[0]["response"]
            payload[field] = bad
            with self.subTest(field=field, value=bad):
                self.assertRaises(ValueError, results.validate_response, payload)

    def test_worker_evidence(self):
        for field, bad in (
            ("stages", 9.0),
            ("checkpoints", 7),
            ("puts", 18),
            ("revisions", 1),
            ("worker_us", -1),
            ("startup_import_us", False),
            ("peak_rss_kib", 0),
            ("clamav_startup_us", 9_000_001),
            ("pipeline_import_us", "1"),
            ("clamav", "ClamAV 1.4.6"),
            ("clamav", "ClamAV 1.4.6/28211/private"),
            ("clamav", "ClamAV 1.4.6/28211/Mon Feb 31 06:24:55 2026"),
            ("yara", "4.5.4\n"),
            ("yara_rules_sha256", "g" * 64),
        ):
            scan = trials()[0]["response"]["scan"]
            scan[field] = bad
            with self.subTest(field=field, value=bad):
                self.assertRaises(ValueError, results.validate_scan, scan)
        scan = trials()[0]["response"]["scan"]
        scan["clamav"] = "ClamAV 1.4.6/28201/Fri Dec  4 06:24:55 2026"
        self.assertIsNone(results.validate_scan(scan))

    def test_required_modes_order_and_timing_boundaries(self):
        rows = trials()
        for invalid in (None, rows[:2], rows[:5], rows[2:] + rows[:2], rows[::-1]):
            self.assertRaises(ValueError, results.summarize, invalid)
        for index, change in (
            (0, {"order": True}),
            (1, {"order": 1}),
            (4, {"mode": "zero"}),
            (0, {"job_started_ms": 100_001}),
            (0, {"job_started_ms": -1}),
            (2, {"job_started_ms": 0}),
            (2, {"elapsed_ms": 9_998}),
            (2, {"elapsed_ms": True}),
            (1, {"image_digest": "tag:latest"}),
        ):
            rows = trials()
            rows[index].update(change)
            with self.subTest(change=change):
                self.assertRaises(ValueError, results.summarize, rows)
        rows = trials()
        rows[2]["elapsed_ms"] = 9_999  # Allow 1 ms of client rounding.
        first = results.summarize(rows)["modes"]["zero"]["first"]
        self.assertEqual(first["outside_handler_us"], 0)

    def test_duplicate_trials_and_inconsistent_instance_lifecycles(self):
        for index, change in (
            (5, {"trial": trials()[0]["response"]["trial"]}),
            (1, {"instance": f"{101:032x}"}),
            (0, {"ordinal": 2}),
            (2, {"ordinal": 3}),
            (3, {"ordinal": 1}),
            (3, {"age_ms": 5}),
            (4, {"instance": f"{103:032x}"}),
            (5, {"ordinal": 2}),
        ):
            rows = trials()
            rows[index]["response"].update(change)
            with self.subTest(change=change):
                self.assertRaises(ValueError, results.summarize, rows)

    def test_valid_versions_must_still_match_across_modes(self):
        rows = trials()
        rows[-1]["image_digest"] = "sha256:" + "b" * 64
        self.assertRaises(ValueError, results.summarize, rows)
        for field, change in (
            ("clamav", "ClamAV 1.4.6/28212/Tue Dec 15 06:24:55 2026"),
            ("yara", "4.5.5"),
            ("yara_rules_sha256", "e" * 64),
        ):
            rows = trials()
            rows[-1]["response"]["scan"][field] = change
            with self.subTest(field=field):
                self.assertRaises(ValueError, results.summarize, rows)


class SummaryTest(unittest.TestCase):
    def test_anonymized_first_and_next_without_assuming_reuse_or_cache_state(self):
        rows = trials()
        summary = results.summarize(rows)
        encoded = json.dumps(summary, allow_nan=False)
        for row in rows:
            for key in ("trial", "instance"):
                self.assertNotIn(row["response"][key], encoded)
        for absent in ("target_met", "click_to_report", "cold", "gross_usd"):
            self.assertNotIn(absent, encoded)
        self.assertEqual(summary["image_digest"], rows[0]["image_digest"])
        self.assertEqual(summary["yara_rules_sha256"], "d" * 64)
        modes = summary["modes"]
        self.assertFalse(modes["job"]["reused_instance"])
        self.assertTrue(modes["zero"]["reused_instance"])
        self.assertFalse(modes["warm"]["reused_instance"])
        self.assertEqual(modes["job"]["first"]["job_started_ms"], 90_000)
        self.assertEqual(modes["zero"]["first"]["outside_handler_us"], 1000)
        self.assertEqual(modes["zero"]["next"]["ordinal"], 2)
        self.assertEqual(modes["warm"]["next"]["worker_us"], 9_000_000)

    def test_per_execution_floor_per_request_rounding_and_active_charges(self):
        summary = results.summarize(trials()[:4], rates=RATES)
        self.assertEqual(summary["cost_model"]["monthly_scans"], 40)
        self.assertEqual(set(summary["modes"]), {"job", "zero"})
        job = summary["modes"]["job"]
        self.assertEqual(job["first"]["active_proxy_ms"], 60_000)
        self.assertEqual(job["next"]["active_proxy_ms"], 60_100)
        usage = job["monthly"]
        self.assertEqual(usage["active_seconds"], 2402)
        self.assertEqual(usage["active_vcpu_seconds"], 4804)
        self.assertEqual(usage["active_gib_seconds"], 9608)
        self.assertEqual(usage["gross_usd"]["total"], 24_020)
        self.assertEqual(usage["service_requests"], 0)
        zero = summary["modes"]["zero"]
        self.assertEqual(zero["first"]["active_proxy_ms"], 10_100)
        self.assertEqual(zero["next"]["active_proxy_ms"], 10_200)
        self.assertEqual(zero["monthly"]["active_seconds"], 406)
        self.assertEqual(zero["monthly"]["paid_idle_seconds"], 0)
        self.assertAlmostEqual(zero["monthly"]["gross_usd"]["total"], 406 * 22 + 0.0002)

    def test_minimum_one_does_not_bill_idle_again_during_requests(self):
        modes = results.summarize(trials(), rates=WARM_RATES, monthly=2)["modes"]
        usage = modes["warm"]["monthly"]
        self.assertEqual(usage["paid_idle_seconds"], 2_592_000 - 20.3)
        self.assertEqual(usage["active_vcpu_seconds"] + usage["idle_vcpu_seconds"], 5_184_000)
        self.assertEqual(usage["active_gib_seconds"] + usage["idle_gib_seconds"], 10_368_000)
        gross = usage["gross_usd"]
        self.assertAlmostEqual(gross["idle"], 2 * (2_592_000 - 20.3))
        self.assertAlmostEqual(gross["total"], 20.3 * 22 + gross["idle"] + 0.00001)
        self.assertEqual(modes["zero"]["monthly"]["gross_usd"]["idle"], 0)

    def test_rates_preflight(self):
        for warm in (True, False):
            self.assertIsNone(results.validate_rates(None, warm=warm))
            self.assertIsNone(results.validate_rates(WARM_RATES, warm=warm))
        for bad in (
            [],
            {},
            dict(RATES, region="us-east1"),
            dict(RATES, unknown=3),
            dict(RATES, idle_cpu=4),
            dict(RATES, idle_memory=4),
        ):
            self.assertRaises(ValueError, results.validate_rates, bad)
        for value in (True, -1, 0, "1", float("nan"), float("inf"), None):
            self.assertRaises(ValueError, results.validate_rates, dict(RATES, job_cpu=value))
        self.assertRaises(ValueError, results.validate_rates, RATES, warm=True)
        self.assertRaises(ValueError, results.summarize, trials(), rates=RATES)
        for overflow in (1e308, 10**400):
            rates = dict(RATES, job_cpu=overflow)
            self.assertRaises(ValueError, results.summarize, trials()[:4], rates=rates)

    def test_monthly_preflight_and_capacity(self):
        for invalid in (True, 0, -1, 1.0, "40", None):
            self.assertRaises(ValueError, results.validate_monthly, invalid)
            self.assertRaises(ValueError, results.summarize, trials(), monthly=invalid)
        self.assertRaises(ValueError, results.summarize, trials(), monthly=300_000)
