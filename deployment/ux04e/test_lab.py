"""No Google credentials, network, Docker or actual billable resources required."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, call, Mock

import cloud
import lab
from test_results import trials

PROJECT = "isolated-lab"
COMMIT = "3" * 40
DIGEST = "sha256:" + "c" * 64
IMAGE = lab.repository(PROJECT) + "@" + DIGEST


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.state = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "test"
        self.stdout = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        stack.enter_context(patch.object(lab, "checkout", return_value=COMMIT))
        self.api = stack.enter_context(patch.object(cloud, "request", side_effect=AssertionError))
        self.client = stack.enter_context(
            patch.object(lab.subprocess, "run", side_effect=AssertionError)
        )
        self.base = ["--project", PROJECT, "--state", str(self.state)]
        self.provider = Mock(spec=cloud.Lab)
        self.provider.image = IMAGE
        self.provider.same_project = False
        self.provider.name.side_effect = lambda mode: "ux04e-" + mode
        self.provider.uid.return_value = "unique-id"
        self.measure = stack.enter_context(
            patch.object(lab.trials, "measure", side_effect=trials())
        )

    def execute(self, warm=False):
        lab.run(self.provider, self.state, warm, None, 40, COMMIT)

    def receipt(self):
        self.state.mkdir(mode=0o700)
        lab.save(
            self.state / "build.json",
            dict(
                project=PROJECT,
                image=IMAGE,
                release="ux04e-" + "a" * 16,
                commit=COMMIT,
            ),
        )

    def test_offline_default_and_opt_in(self):
        lab.main(["plan", "--project", PROJECT])
        self.assertEqual(json.loads(self.stdout.getvalue())["trials"], {"job": 2, "zero": 2})
        for action in ["build", "run"]:
            with self.assertRaises(SystemExit):
                lab.main([action, *self.base])
        with self.assertRaises(cloud.CloudError):
            lab.main(
                ["build", "--project", "malscan-v2-poc", "--state", str(self.state), "--allow-cost"]
            )
        self.api.assert_not_called()
        self.client.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_submit_one_isolated_source_and_pin_image(self):
        release = "ux04e-" + "a" * 16
        self.client.side_effect = None
        self.client.return_value.stdout = json.dumps(
            dict(
                projectId=PROJECT,
                id="build-id",
                status="SUCCESS",
                results={
                    "images": [{"name": lab.repository(PROJECT) + ":" + release, "digest": DIGEST}]
                },
            )
        )
        with (
            patch.object(lab.secrets, "token_hex", return_value="a" * 16),
            patch.object(cloud.Lab, "preflight"),
            patch.object(lab, "stage") as stage,
        ):
            lab.main(["build", *self.base, "--allow-cost"])
            directory, sha = stage.call_args.args
            self.assertEqual(sha, COMMIT)
            self.assertFalse(Path(directory).exists())
            args = self.client.call_args.args[0]
            self.assertEqual(args[0:4], ["gcloud", "builds", "submit", directory])
            self.assertIn("--project=" + PROJECT, args)
            self.assertEqual(lab.load_lab(PROJECT, self.state)[0].image, IMAGE)
            with self.assertRaises(FileExistsError):
                lab.main(["build", *self.base, "--allow-cost"])
        self.client.assert_called_once()

    def test_journaled_pairs_then_local_report(self):
        self.receipt()
        self.execute(warm=True)
        for action in (self.provider.create, self.provider.delete):
            self.assertEqual(
                [args.args[0] for args in action.call_args_list], ["job", "zero", "warm"]
            )
        self.assertFalse((self.state / "pending.json").exists())
        report = lab.read(self.state / "ux04e-summary.json")
        self.assertTrue(report["cloud_run_cleanup"])
        self.assertEqual(report["application_commit"], COMMIT)
        self.assertFalse(report["production_target_evaluated"])
        self.assertEqual(
            report["input_sha256"],
            "0ba904eae8773b70c75333db4de2f3ac45a8ad4ddba1b242f0b3cfc199391dd8",
        )
        self.assertNotIn('instance"', json.dumps(report).replace("reused_instance", "reused"))
        self.assertNotIn(PROJECT, json.dumps(report))
        self.stdout.seek(0)
        self.stdout.truncate()
        lab.main(["report", *self.base, "--monthly", "30"])
        self.assertEqual(json.loads(self.stdout.getvalue())["cost_model"]["monthly_scans"], 30)
        with self.assertRaises(FileExistsError):
            self.execute()

    def test_cancel_never_resubmits_and_removes_current_resource(self):
        self.receipt()
        self.measure.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.execute()
        self.provider.delete.assert_called_once_with("job", expected_uid="unique-id")
        self.assertFalse((self.state / "pending.json").exists())
        with self.assertRaises(FileExistsError):
            self.execute()
        self.provider.create.assert_called_once_with("job")

    def test_delete_error_needs_explicit_recovery(self):
        self.receipt()
        self.provider.delete.side_effect = cloud.CloudError("failed", 412)
        with self.assertRaises(cloud.CloudError):
            self.execute()
        self.assertTrue((self.state / "pending.json").exists())
        self.assertFalse((self.state / "ux04e-summary.json").exists())
        with self.assertRaises(ValueError):
            lab.main(["report", *self.base])
        self.provider.delete.side_effect = None
        lab.cleanup(self.provider, self.state)
        lab.cleanup(self.provider, self.state)
        self.assertEqual(self.provider.delete.call_count, 2)
        self.assertEqual(self.provider.create.call_args_list, [call("job")])

    def test_failed_create_does_not_retry_or_delete_conflict(self):
        self.receipt()
        for status in (409, None):
            self.provider.create.side_effect = cloud.CloudError("create failed", status)
            with self.assertRaises(cloud.CloudError):
                lab.run_mode(self.provider, self.state, "zero", [])
            self.assertEqual((self.state / "pending.json").exists(), status is None)
        self.provider.delete.assert_not_called()
        self.measure.assert_not_called()

    def test_inconsistent_evidence_stops_before_paid_warm_mode(self):
        self.receipt()
        rows = trials()
        rows[2]["response"]["scan"]["yara"] = "4.3.9"
        self.measure.side_effect = rows
        with self.assertRaises(ValueError):
            self.execute(warm=True)
        self.assertEqual(self.provider.create.call_args_list, [call("job"), call("zero")])
        self.assertFalse((self.state / "verified").exists())
        self.assertFalse((self.state / "pending.json").exists())
