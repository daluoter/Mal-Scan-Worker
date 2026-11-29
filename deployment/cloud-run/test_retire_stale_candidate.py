"""Exercise stale automatic candidate retirement against a paused fake installation."""

from __future__ import annotations

import copy
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import test_setup_auto_update as setup_fixtures
from test_migrate_auto_source import (
    NEW_IMAGE,
    RELEASE,
    CandidateCloud,
    MigrationREST,
    maintenance,
    migration,
)

maintenance_fixtures = setup_fixtures.fixtures
BUILD_ID = "8d46c164-b205-4abe-8782-aeaef2f97716"


class RetirementTests(unittest.TestCase):
    def setUp(self):
        installed = setup_fixtures.ProvisioningTests()
        installed.setUp()
        self.addCleanup(installed.tearDown)
        installed.rest = self.rest = MigrationREST()
        self.old = installed.provisioner()
        self.old.apply()
        self.store = installed.store
        root = Path(installed.temp.name)
        self.enterContext(patch.object(Path, "home", return_value=root))

        now = datetime.now(timezone.utc)
        self.cloud = CandidateCloud(installed.job)
        self.old.live_job = self.cloud.job
        self.cloud.build.update(
            id=BUILD_ID,
            serviceAccount=migration.auto.BUILDER_ACCOUNT,
            finishTime=(now - timedelta(minutes=5)).isoformat(),
        )
        daily = next(d for d in self.cloud.report["signed_databases"] if d["name"] == "daily.cvd")
        daily["created_at_epoch"] = int((now - timedelta(days=3)).timestamp())
        self.build_url = migration.BUILD_URL + "/" + BUILD_ID
        self.rest.resources[self.build_url] = copy.deepcopy(self.cloud.build)
        candidate = maintenance.Maintenance(
            root / RELEASE, root / "approved-repository", self.cloud
        )
        candidate.prepare()
        with patch.object(maintenance_fixtures, "BUILD_ID", BUILD_ID):
            candidate.submit()
        self.assertEqual(candidate.status()["phase"], "build_verified")
        files = {
            f: migration.setup.read_private(candidate.directory / f) for f in migration.auto.FILES
        }

        self.before, generation = self.store.load_json("state.json")
        active = {"release": RELEASE, "files": files}
        self.before.update(
            active=active,
            attempts=[{"release": RELEASE, "started_at": (now - timedelta(hours=1)).isoformat()}],
            owned=[{"release": RELEASE, "digest": NEW_IMAGE}],
            last_failure={
                "code": "candidate_database_not_fresh_enough",
                "at": (now - timedelta(minutes=4)).isoformat(),
            },
            last_healthy_at=(now - timedelta(hours=2)).isoformat(),
            last_status="healthy_no_update_due",
        )
        self.generation = self.store.put_json("state.json", self.before, generation)
        self.archive = self.old.directory / ("retired-" + RELEASE + ".json")
        self.rest.calls.clear()
        self.store.writes.clear()
        self.cloud.calls.clear()
        self.cloud.job_reads = 0

    def retire(self, *, apply=False):
        return migration.retire_stale(self.old, RELEASE, BUILD_ID, apply=apply)

    def assert_no_cloud_mutations(self):
        self.assertEqual(self.cloud.calls, [])
        self.assertTrue(
            all(
                method == "GET" or url.endswith(":getIamPolicy")
                for method, url, *_ in self.rest.calls
            ),
            self.rest.calls,
        )

    def test_check_and_apply_preserve_every_field_except_active(self):
        self.assertEqual(self.retire()["phase"], "eligible")
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.store.writes, [])
        self.assertGreater(self.cloud.job_reads, 0)
        self.assertIn(("GET", self.build_url, None, None), self.rest.calls)
        expected_archive = {
            "state": self.before,
            "generation": self.generation,
            "plan_sha256": migration.setup.digest(self.old.plan),
        }
        put = self.store.put_json

        def assert_archived_before_cas(name, value, generation):
            self.assertEqual(migration.setup.read_private(self.archive), expected_archive)
            self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
            return put(name, value, generation)

        with patch.object(self.store, "put_json", side_effect=assert_archived_before_cas):
            self.assertEqual(self.retire(apply=True)["phase"], "retired")
        self.assertEqual(self.retire(apply=True)["phase"], "already_retired")
        wanted = {**self.before, "active": None}
        self.assertEqual(self.store.load_json("state.json")[0], wanted)
        self.assertEqual(self.store.writes, [("state.json", wanted, self.generation)])
        self.assertEqual(migration.setup.read_private(self.archive), expected_archive)
        self.assert_no_cloud_mutations()

    def test_apply_refuses_unrelated_or_incomplete_campaigns(self):
        cases = (
            (("enabled",), True),
            (("cleanup",), {"phase": "deletion_pending"}),
            (("active", "files", "state.json", "project"), "different-project"),
            (("active", "files", "state.json", "region"), "us-east1"),
            (("active", "files", "state.json", "job"), "different-job"),
            (("active", "files", "state.json", "phase"), "promotion_pending"),
            (("active", "files", "state.json", "build_id"), maintenance_fixtures.BUILD_ID),
            (("active", "files", "state.json", "source_sha256"), "c" * 64),
            (("active", "files", "state.json", "baseline_fingerprint"), "d" * 64),
            (("active", "files", "build.json", "status"), "WORKING"),
            (("last_failure", "code"), "build_still_running_checkpoint_preserved"),
            (("last_failure", "at"), (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()),
            (("owned",), []),
            (("attempts",), []),
        )
        for path, value in cases:
            with self.subTest(path=path):
                state = copy.deepcopy(self.before)
                obj = state
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = value
                self.store.values["state.json"] = (state, self.generation)
                with self.assertRaises(RuntimeError):
                    self.retire(apply=True)
                self.assertFalse(self.archive.exists())
                self.assertEqual(self.store.writes, [])
                self.assert_no_cloud_mutations()

    def test_stale_candidate_must_use_the_approved_controls_module(self):
        state = copy.deepcopy(self.before)
        files = state["active"]["files"]
        different_module = "f" * 64
        files["state.json"]["controls_module_sha256"] = different_module
        files["engine-controls.json"]["module_sha256"] = different_module
        files["state.json"]["candidate_controls"] = copy.deepcopy(files["engine-controls.json"])
        self.store.values["state.json"] = (state, self.generation)
        with self.assertRaises(RuntimeError):
            self.retire(apply=True)
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.store.writes, [])
        self.assert_no_cloud_mutations()

    def test_age_is_checked_against_signed_evidence_at_failure_and_now(self):
        for age in (timedelta(hours=2), timedelta(hours=-2), timedelta(days=2, minutes=2)):
            with self.subTest(age=age):
                state = copy.deepcopy(self.before)
                files = state["active"]["files"]
                controls = files["engine-controls.json"]
                daily = next(d for d in controls["signed_databases"] if d["name"] == "daily.cvd")
                daily["created_at_epoch"] = int((datetime.now(timezone.utc) - age).timestamp())
                files["state.json"]["candidate_controls"] = copy.deepcopy(controls)
                self.store.values["state.json"] = (state, self.generation)
                with self.assertRaises(RuntimeError):
                    self.retire(apply=True)
                self.assertFalse(self.archive.exists())
                self.assertEqual(self.store.writes, [])
        self.assert_no_cloud_mutations()

    def test_live_build_must_match_saved_builder_release_and_published_digest(self):
        build = self.rest.resources[self.build_url]
        for field, value in (
            ("id", maintenance_fixtures.BUILD_ID),
            ("status", "WORKING"),
            ("finishTime", datetime.now(timezone.utc).isoformat()),
            ("serviceAccount", migration.auto.CONTROLLER_ACCOUNT),
            ("substitutions", {"_RELEASE": maintenance_fixtures.RELEASE}),
            ("results", {"images": []}),
        ):
            with self.subTest(field=field), patch.dict(build, {field: value}):
                with self.assertRaises(RuntimeError):
                    self.retire(apply=True)
                self.assertEqual(self.store.writes, [])
                self.assertFalse(self.archive.exists())
        self.assert_no_cloud_mutations()

    def test_leased_or_queued_controller_enabled_scheduler_and_job_drift_block_apply(self):
        scheduler = self.rest.resources[migration.SCHEDULER_URL]
        with patch.dict(self.store.values, {"lease.json": ({"owner": "other"}, 99)}):
            with self.assertRaisesRegex(RuntimeError, "lease"):
                self.retire(apply=True)
        with patch.object(self.rest, "controller_build_statuses", ["SUCCESS", "QUEUED"]):
            with self.assertRaisesRegex(RuntimeError, "terminal"):
                self.retire(apply=True)
        with patch.dict(scheduler, state="ENABLED"):
            with self.assertRaisesRegex(RuntimeError, "paused"):
                self.retire(apply=True)
        with patch.dict(maintenance.container(self.cloud.current), image=NEW_IMAGE):
            with self.assertRaisesRegex(RuntimeError, "current_job"):
                self.retire(apply=True)
        self.assertFalse(self.archive.exists())
        self.assertEqual(self.store.writes, [])
        self.assert_no_cloud_mutations()

    def test_lost_write_response_reconciles_without_a_second_cas(self):
        self.store.lose_next_write = True
        try:
            self.retire(apply=True)
        except RuntimeError as error:
            self.assertIn("response_unknown", str(error))
        self.assertEqual(self.retire(apply=True)["phase"], "already_retired")
        self.assertEqual(len(self.store.writes), 1)
        self.assertEqual(self.store.load_json("state.json")[0], {**self.before, "active": None})
        self.assert_no_cloud_mutations()

    def test_concurrent_state_write_blocks_apply_and_preserves_private_snapshot(self):
        put = self.store.put_json

        def competing_writer(name, value, generation):
            # Even an identical rewrite invalidates the archived generation.
            put(name, self.before, generation)
            return put(name, value, generation)

        with patch.object(self.store, "put_json", side_effect=competing_writer):
            with self.assertRaisesRegex(RuntimeError, "conflict"):
                self.retire(apply=True)
        original_archive = self.archive.read_bytes()
        with self.assertRaises(RuntimeError):
            self.retire(apply=True)
        self.assertEqual(self.archive.read_bytes(), original_archive)
        self.assertEqual(self.store.load_json("state.json")[0], self.before)
        self.assertEqual(len(self.store.writes), 1)
        self.assert_no_cloud_mutations()


if __name__ == "__main__":
    unittest.main()
