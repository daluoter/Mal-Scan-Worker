"""Offline rehearsals for the explicit, bounded same-project operator path."""

import contextlib
import io
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import cloud
import lab
import prereqs
import shared
from test_results import trials

PROJECT = cloud.SHARED_PROJECT
RUN = "f" * 16
RELEASE = "ux04e-" + RUN
IMAGE = lab.repository(PROJECT)
DIGEST = "sha256:" + "c" * 64
COMMIT = "e" * 40


def build_info():
    return dict(
        id="3a75ea77-04d8-4e3f-8790-11a0807df009",
        projectId=PROJECT,
        status="SUCCESS",
        serviceAccount=prereqs.BUILDER,
        source={
            "storageSource": {"bucket": prereqs.SOURCE[5:], "object": RELEASE + "/123.456-test.tgz"}
        },
        steps=[
            {"id": step, "status": "SUCCESS"}
            for step in ("cloud-job", "fixed-input-runner", "engine-controls", "offline-pipeline")
        ],
        results={"images": [{"name": IMAGE + ":" + RELEASE, "digest": DIGEST}]},
    )


class SameProjectTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        self.output = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(lab, "checkout", return_value=COMMIT))
        self.enterContext(patch.object(lab, "stage"))
        self.enterContext(patch.object(lab.secrets, "token_hex", return_value=RUN))
        self.enterContext(patch.object(cloud.Lab, "preflight"))
        self.send = self.enterContext(patch.object(cloud, "_send", side_effect=AssertionError))
        self.check = self.enterContext(patch.object(prereqs, "check", return_value={"ready": True}))
        self.client = self.enterContext(patch.object(lab.subprocess, "run"))
        self.client.return_value.stdout = json.dumps([build_info()])
        self.state = Path(self.enterContext(tempfile.TemporaryDirectory())) / "lab"
        self.args = ["--same-project", "--state", str(self.state)]

    def build(self):
        lab.main(["build", *self.args, "--allow-cost"])

    def test_shared_plan_has_only_private_lab_targets(self):
        lab.main(["plan", "--same-project"])
        plan = json.loads(self.output.getvalue())
        self.assertEqual(plan["project"], PROJECT)
        self.assertEqual(plan["repository"], IMAGE)
        self.assertEqual(plan["runner"], prereqs.RUNNER)
        self.assertEqual(plan["builder"], prereqs.BUILDER)
        self.assertEqual(plan["source_bucket"], prereqs.SOURCE)
        self.assertEqual(plan["trials"], {"job": 2, "zero": 2})
        self.check.assert_not_called()
        self.client.assert_not_called()

    def test_cannot_mix_projects_abbreviate_or_select_paid_idle(self):
        for args in [
            ["plan", "--same-project", "--project", "another-lab"],
            ["plan", "--same-project", "--include-warm"],
            ["check", "--project", PROJECT],
            ["build", *self.args],
            ["run", *self.args, "--allow-cost", "--include-warm"],
            ["build", *self.args, "--allow"],
            ["plan", "--same"],
        ]:
            with self.subTest(args=args), self.assertRaises(SystemExit):
                lab.main(args)
        self.check.assert_not_called()
        self.client.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_failed_readiness_never_queues_build(self):
        self.check.return_value = {"runner_enabled": False, "repository": True}
        with self.assertRaises(SystemExit) as result:
            lab.main(["check", "--same-project"])
        self.assertEqual(result.exception.code, 2)
        self.assertFalse(json.loads(self.output.getvalue())["ready"])
        with self.assertRaisesRegex(cloud.CloudError, "runner_enabled"):
            self.build()
        self.assertFalse(self.state.exists())
        self.client.assert_not_called()

    def test_successful_shared_build_is_tied_to_the_dedicated_inputs(self):
        self.build()
        argv = self.client.call_args.args[0]
        self.assertIn("--project=" + PROJECT, argv)
        self.assertIn("--service-account=" + prereqs.BUILDER, argv)
        self.assertIn("--gcs-source-staging-dir=" + prereqs.SOURCE + "/" + RELEASE, argv)
        receipt = lab.read(self.state / "build.json")
        self.assertIs(receipt["same_project"], True)
        self.assertEqual(receipt["image"], IMAGE + "@" + DIGEST)
        for project, flag in [(PROJECT, False), ("isolated-project", False)]:
            with self.assertRaises(ValueError):
                lab.load_lab(project, self.state, same_project=flag)
        self.assertFalse((self.state / "started").exists())

    def test_build_verification_blocks_wrong_identity_source_digest_and_skipped_steps(self):
        for path, value in [
            (("projectId",), "other"),
            (("serviceAccount",), prereqs.RUNNER),
            (("source", "storageSource", "bucket"), "production"),
            (("source", "storageSource", "object"), "another/fixture.tgz"),
            (("source", "storageSource", "object"), RELEASE + "/../wrong.tgz"),
            (("steps", 2, "status"), "SKIPPED"),
            (("steps", 3, "id"), "unexpected"),
            (("results", "images", 0, "digest"), "sha256:" + "0" * 64),
        ]:
            info = build_info()
            obj = info
            for k in path[:-1]:
                obj = obj[k]
            obj[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(cloud.CloudError):
                shared.verify_build(info, RELEASE, IMAGE + "@" + DIGEST)

    def test_stale_build_cannot_start_run(self):
        self.build()
        info = build_info()
        info["serviceAccount"] = "unapproved"
        self.client.return_value.stdout = json.dumps(info)
        with self.assertRaises(cloud.CloudError):
            lab.main(["run", *self.args, "--allow-cost"])
        self.assertFalse((self.state / "started").exists())
        self.send.assert_not_called()

    def test_maintenance_timing_and_tag_guard(self):
        for hour, minute in [(2, 23), (3, 22), (3, 23), (15, 27), (14, 45)]:
            with self.assertRaises(cloud.CloudError):
                shared.maintenance_clear(datetime(2026, 12, 17, hour, minute, tzinfo=timezone.utc))
        self.client.assert_not_called()
        allowed = datetime(2026, 12, 17, 10, tzinfo=timezone.utc)
        for status in ["PENDING", "QUEUED", "WORKING"]:
            self.client.return_value.stdout = json.dumps([dict(status=status)])
            with self.assertRaises(cloud.CloudError):
                shared.maintenance_clear(allowed)
        self.client.return_value.stdout = "[]"
        shared.maintenance_clear(allowed)
        command = self.client.call_args.args[0]
        self.assertEqual(command[:3], ["gcloud", "builds", "list"])
        self.assertIn(shared.CONTROLLER, " ".join(command))

    def test_shared_lifecycle_records_uid_before_scan_and_rechecks_each_pair(self):
        self.build()
        self.client.return_value.stdout = json.dumps(build_info())
        samples = iter(trials())

        def create(mode, *, on_created):
            on_created("id-" + mode)

        def measure(provider, mode, order):
            self.assertTrue(provider.same_project)
            self.assertEqual(
                lab.read(self.state / "pending.json"), dict(mode=mode, uid="id-" + mode)
            )
            return next(samples)

        with (
            patch.object(cloud.Lab, "create", side_effect=create) as create_mock,
            patch.object(cloud.Lab, "verify"),
            patch.object(cloud.Lab, "delete") as delete,
            patch.object(shared, "maintenance_clear") as guard,
            patch.object(lab.trials, "measure", side_effect=measure),
        ):
            lab.main(["run", *self.args, "--allow-cost"])
            self.assertEqual(guard.call_count, 2)
            self.assertEqual([x.args[0] for x in create_mock.call_args_list], ["job", "zero"])
            self.assertEqual(
                [x.kwargs["expected_uid"] for x in delete.call_args_list], ["id-job", "id-zero"]
            )
        self.assertFalse((self.state / "pending.json").exists())
        summary = lab.read(self.state / "ux04e-summary.json")
        self.assertEqual(summary["deployment_scope"], "same_project")
        self.assertFalse(summary["production_target_evaluated"])
        self.assertNotIn(PROJECT, json.dumps(summary))
        self.assertEqual(set(summary["modes"]), {"job", "zero"})
        self.client.reset_mock()
        self.check.reset_mock()
        lab.main(["report", *self.args])
        lab.main(["cleanup", *self.args])
        self.client.assert_not_called()
        self.check.assert_not_called()

    def test_missing_uid_or_wrong_mode_cannot_adopt_a_resource(self):
        self.build()
        for mode in ("zero", "warm", "production"):
            lab.save(self.state / "pending.json", dict(mode=mode))
            with self.assertRaises(cloud.CloudError):
                lab.main(["cleanup", *self.args])
            self.assertTrue((self.state / "pending.json").exists())
        self.send.assert_not_called()
