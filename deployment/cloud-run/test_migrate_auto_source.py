"""Offline release migration with real local journals and fake cloud services."""

from __future__ import annotations

import copy
import importlib.util
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import test_setup_auto_update as fixtures

SPEC = importlib.util.spec_from_file_location(
    "migrate_auto_source_test", Path(__file__).with_name("migrate-auto-source.py")
)
migration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(migration)
setup = migration.setup
maintenance = migration.maintenance
RELEASE = "db-20261015T020000Z-abcdef123456"
NEW_IMAGE = maintenance.IMAGE + "@sha256:" + "c" * 64
NEW_BLOB = b"new approved source"
NEW_COMMIT = "b" * 40


class MigrationREST(fixtures.FakeREST):
    def __init__(self):
        super().__init__()
        self.ignore_scheduler_patch = False
        self.controller_build_statuses = []

    def request(self, method, url, payload=None, **kwargs):
        if method == "GET" and url.startswith(migration.BUILD_URL + "?"):
            self.calls.append((method, url, None, None))
            return {"builds": [{"status": status} for status in self.controller_build_statuses]}
        if method == "PATCH" and url == migration.SCHEDULER_URL + "?updateMask=httpTarget.body":
            self.calls.append((method, url, copy.deepcopy(payload), None))
            scheduler = self.resources[migration.SCHEDULER_URL]
            if not self.ignore_scheduler_patch:
                scheduler["httpTarget"]["body"] = payload["httpTarget"]["body"]
            return self._response(method, url, scheduler)
        return super().request(method, url, payload, **kwargs)


class CandidateCloud(fixtures.fixtures.FakeCloud):
    def __init__(self, current):
        super().__init__()
        self.current = copy.deepcopy(current)
        self.lose_promotion_response = False
        self.build["substitutions"]["_RELEASE"] = RELEASE
        self.build["results"]["images"] = [
            {"name": maintenance.IMAGE + ":" + RELEASE, "digest": "sha256:" + "c" * 64}
        ]
        for step in self.build["steps"]:
            step["args"] = [
                value.replace(fixtures.fixtures.RELEASE, RELEASE) for value in step["args"]
            ]

    def call(self, args, **kwargs):
        if args[:3] == ["artifacts", "docker", "images"]:
            self.calls.append(list(args))
            digest = args[-1] if "@sha256:" in args[-1] else NEW_IMAGE
            return {"image_summary": {"fully_qualified_digest": digest}}
        result = super().call(args, **kwargs)
        if args[:3] == ["run", "jobs", "update"] and self.lose_promotion_response:
            self.lose_promotion_response = False
            raise RuntimeError("lost promotion response")
        return result


class SourceMigrationTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.ProvisioningTests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        self.fixture = fixture
        self.root = Path(fixture.temp.name)
        self.output = self.root / "migration"
        self.repository = self.root / "approved-repository"
        # The first plan already captured the earlier source. The second source
        # fingerprint is calculated over a changed application file.
        (self.repository / "worker" / "feature.py").write_bytes(b"quality fixture")
        (self.repository / "deployment/cloud-run/cloudbuild-auto-update.json").write_bytes(
            Path(__file__).with_name("cloudbuild-auto-update.json").read_bytes()
        )
        self.cloud = CandidateCloud(fixture.job)
        fixture.rest = self.rest = MigrationREST()
        fixture.plan.update(
            controller_build_template=copy.deepcopy(migration.runtime.LEGACY_TEMPLATE),
            activation=(
                "apply leaves disabled state and paused scheduler; " "probe then explicit enable"
            ),
            source_retention=(
                "Only build-sources/ expires after seven days; " "bundles and state do not"
            ),
            cost_boundary=(
                "New bucket has soft delete disabled; existing buckets are never changed; "
                "not a zero-cost guarantee"
            ),
        )
        fixture.write_plan()
        self.old = fixture.provisioner()
        self.old.live_job = self.cloud.job
        self.old.apply()
        self.candidate = maintenance.Maintenance(self.root / RELEASE, self.repository, self.cloud)
        self.candidate.prepare()
        self.candidate.submit()
        self.assertEqual(self.candidate.status()["phase"], "build_verified")

        state, generation = self.old.store.load_json("state.json")
        failed_probe = {
            "status": "confirmed",
            "build_id": "10000000-0000-4000-8000-000000000001",
            "intent_tag": "malscan-db-probe-" + "a" * 32,
        }
        scheduler = self.rest.resources[migration.SCHEDULER_URL]
        self.old.journal["runtime_repair"] = {
            "version": 1,
            "status": "confirmed",
            "plan_sha256": setup.digest(self.old.plan),
            "old_template_sha256": migration.runtime._digest(migration.runtime.LEGACY_TEMPLATE),
            "new_template_sha256": migration.runtime._digest(migration.runtime.current_template()),
            "failed_probe_build_id": failed_probe["build_id"],
            "original_probe": failed_probe,
            "scheduler_configuration_sha256": migration.runtime._scheduler_hash(scheduler),
            "state_generation": generation,
        }
        scheduler["httpTarget"]["body"] = self.old.scheduler_document()["httpTarget"]["body"]
        self.old.save()
        state["owned"] = [
            {"digest": state["current"]["image"], "release": fixtures.fixtures.RELEASE}
        ]
        state["attempts"] = [
            {
                "release": fixtures.fixtures.RELEASE,
                "started_at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
            }
        ]
        state["last_healthy_at"] = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
        state["last_controller_build_id"] = "10000000-0000-4000-8000-000000000000"
        state["last_status"] = "paused_healthy"
        self.old_generation = self.old.store.put_json("state.json", state, generation)
        self.old_state = state
        self.old_scheduler = copy.deepcopy(self.rest.resources[migration.SCHEDULER_URL])
        self.old_journal = copy.deepcopy(self.old.journal)
        self.rest.calls.clear()
        self.old.store.writes.clear()

        for target, kwargs in (
            (Path, {"home": lambda: self.root}),
            (
                setup,
                {
                    "archive_source": lambda _repository: (NEW_COMMIT, NEW_BLOB),
                    "verify_archive_source": lambda *_: None,
                },
            ),
        ):
            p = patch.multiple(target, **kwargs)
            p.start()
            self.addCleanup(p.stop)

        self.prepare()

    def prepare(self):
        return migration.prepare(self.old, self.candidate, self.repository, NEW_COMMIT, self.output)

    def tool(self):
        return migration.Migration(self.output, old=self.old, candidate=self.candidate)

    def scheduler_patches(self):
        return [c for c in self.rest.calls if c[0] == "PATCH"]

    def new_provisioner(self):
        return setup.Provisioner(
            self.output / "new-plan",
            rest=self.rest,
            store=self.old.store,
            live_job=self.cloud.job,
            readback_sleep=lambda _: None,
        )

    def assert_no_cutover_writes(self):
        self.assertEqual(self.scheduler_patches(), [])
        self.assertEqual(self.old.store.writes, [])
        self.assertEqual(self.cloud.updates, 0)
        self.assertFalse(
            any(
                method == "POST" and ":getIamPolicy" not in url
                for method, url, _, _ in self.rest.calls
            )
        )

    def test_apply_promotes_once_changes_only_scheduler_body_and_preserves_history(self):
        self.assert_no_cutover_writes()
        result = self.tool().apply()
        self.assertEqual(result["phase"], "adopted_paused")
        self.assertEqual(
            result["migration_steps"], {"scheduler": "confirmed", "state": "confirmed"}
        )
        self.assertEqual(self.cloud.updates, 1)
        self.assertEqual(self.old.journal, self.old_journal)
        new = self.new_provisioner()
        self.assertEqual(new.journal["phase"], "installed_paused")
        self.assertEqual(new.journal["policies"], self.old_journal["policies"])
        self.assertNotIn("initial-probe", new.journal["operations"])
        self.assertNotIn("runtime_repair", new.journal)
        self.assertEqual(new.effective_controller_template(), migration.runtime.current_template())
        scheduler = copy.deepcopy(self.rest.resources[migration.SCHEDULER_URL])
        body = scheduler["httpTarget"]["body"]
        self.assertNotEqual(body, self.old_scheduler["httpTarget"]["body"])
        scheduler["httpTarget"]["body"] = self.old_scheduler["httpTarget"]["body"]
        self.assertEqual(scheduler, self.old_scheduler)
        self.assertEqual(
            self.scheduler_patches(),
            [
                (
                    "PATCH",
                    migration.SCHEDULER_URL + "?updateMask=httpTarget.body",
                    {"name": scheduler["name"], "httpTarget": {"body": body}},
                    None,
                )
            ],
        )
        state, generation = self.old.store.load_json("state.json")
        self.assertGreater(generation, self.old_generation)
        self.assertEqual(self.old.store.writes, [("state.json", state, self.old_generation)])
        self.assertEqual(state["source"]["commit"], NEW_COMMIT)
        self.assertEqual(state["current"]["image"], NEW_IMAGE)
        self.assertEqual(state["current"]["rollback_image"], self.old_state["current"]["image"])
        self.assertEqual(state["attempts"], self.old_state["attempts"])
        self.assertEqual(state["owned"], self.old_state["owned"])
        self.assertIsNone(state["last_healthy_at"])
        self.assertNotIn("last_controller_build_id", state)
        self.assertIs(state["enabled"], False)
        self.tool().apply()
        self.assertEqual(len(self.scheduler_patches()), 1)
        self.assertEqual(len(self.old.store.writes), 1)
        self.assertEqual(self.cloud.updates, 1)

    def test_lost_promotion_response_is_read_back_without_resending(self):
        self.cloud.lose_promotion_response = True
        with self.assertRaisesRegex(RuntimeError, "lost promotion"):
            self.tool().apply()
        self.assertEqual(self.candidate.load()["phase"], "promotion_pending")
        self.assertEqual(self.scheduler_patches(), [])
        self.assertEqual(self.tool().apply()["phase"], "adopted_paused")
        self.assertEqual(self.cloud.updates, 1)

    def test_lost_scheduler_patch_response_is_read_back_without_resending(self):
        self.rest.lose_after.add(("PATCH", migration.SCHEDULER_URL + "?updateMask=httpTarget.body"))
        with self.assertRaisesRegex(RuntimeError, "response_unknown"):
            self.tool().apply()
        self.assertEqual(self.tool().journal["steps"], {"scheduler": "pending"})
        self.assertEqual(self.old.store.writes, [])
        self.assertEqual(self.tool().apply()["phase"], "adopted_paused")
        self.assertEqual(len(self.scheduler_patches()), 1)

    def test_scheduler_still_old_after_pending_patch_is_not_written_again(self):
        self.rest.ignore_scheduler_patch = True
        for _ in range(2):
            with self.assertRaisesRegex(
                migration.MigrationError, "scheduler_write_requires_readback"
            ):
                self.tool().apply()
        self.assertEqual(len(self.scheduler_patches()), 1)
        self.assertEqual(self.old.store.writes, [])

    def test_lost_state_response_is_read_back_without_another_cas(self):
        self.old.store.lose_next_write = True
        with self.assertRaisesRegex(RuntimeError, "response_unknown"):
            self.tool().apply()
        self.assertEqual(
            self.tool().journal["steps"], {"scheduler": "confirmed", "state": "pending"}
        )
        self.assertEqual(self.tool().apply()["phase"], "adopted_paused")
        self.assertEqual(len(self.old.store.writes), 1)
        self.assertEqual(len(self.scheduler_patches()), 1)

    def test_lost_bundle_response_reuses_its_exact_generation(self):
        upload_url = (
            f"https://storage.googleapis.com/upload/storage/v1/b/{self.old.plan['bucket']}"
            "/o?uploadType=multipart&ifGenerationMatch=0"
        )
        self.rest.lose_after.add(("POST", upload_url))
        with self.assertRaisesRegex(RuntimeError, "response_unknown"):
            self.tool().apply()
        self.assertEqual(self.candidate.load()["phase"], "promoted")
        self.assertEqual(self.scheduler_patches(), [])
        self.assertEqual(self.old.store.writes, [])
        self.assertEqual(self.tool().apply()["phase"], "adopted_paused")
        uploads = [c for c in self.rest.calls if c[:2] == ("POST", upload_url)]
        self.assertEqual(len(uploads), 1)
        self.assertEqual(self.cloud.updates, 1)

    def test_a_changed_state_generation_blocks_promotion(self):
        self.old.store.put_json("state.json", self.old_state, self.old_generation)
        self.old.store.writes.clear()
        with self.assertRaisesRegex(migration.MigrationError, "generation_or_state_changed"):
            self.tool().apply()
        self.assert_no_cutover_writes()

    def test_a_lease_or_enabled_scheduler_blocks_promotion(self):
        self.old.store.put_json("lease.json", {"owner": "running"}, 0)
        self.old.store.writes.clear()
        with self.assertRaisesRegex(migration.MigrationError, "controller_lease_present"):
            self.tool().apply()
        self.assert_no_cutover_writes()

        del self.old.store.values["lease.json"]
        self.rest.resources[migration.SCHEDULER_URL]["state"] = "ENABLED"
        with self.assertRaisesRegex(migration.MigrationError, "scheduler_not_paused"):
            self.tool().apply()
        self.assert_no_cutover_writes()

    def test_queued_controller_without_lease_blocks_promotion(self):
        self.rest.controller_build_statuses = ["SUCCESS", "QUEUED"]
        with self.assertRaisesRegex(migration.MigrationError, "controller_build_not_terminal"):
            self.tool().apply()
        self.assert_no_cutover_writes()

    def test_activation_requires_exact_successful_paused_probe(self):
        self.tool().apply()
        new = self.new_provisioner()
        with patch.object(setup, "Provisioner", return_value=new):
            with self.assertRaisesRegex(
                migration.MigrationError, "matching_new_paused_probe_required"
            ):
                self.tool().activate()
            new.probe()
            entry = new.journal["operations"]["initial-probe"]
            probe_id = entry["build_id"]
            state, generation = self.old.store.load_json("state.json")
            state.update(
                last_status="paused_healthy",
                last_healthy_at=datetime.now(timezone.utc).isoformat(),
                last_controller_build_id=self.old_state["last_controller_build_id"],
            )
            generation = self.old.store.put_json("state.json", state, generation)
            with self.assertRaisesRegex(
                migration.MigrationError, "matching_new_paused_probe_required"
            ):
                self.tool().activate()
            state["last_controller_build_id"] = probe_id
            self.old.store.put_json("state.json", state, generation)
            build = copy.deepcopy(self.rest.builds[-1])
            self.rest.resources[migration.BUILD_URL + "/" + probe_id] = build
            with self.assertRaisesRegex(
                migration.MigrationError, "matching_paused_probe_build_not_confirmed"
            ):
                self.tool().activate()
            build["status"] = "SUCCESS"
            result = self.tool().activate()
            self.assertEqual(self.tool().journal["steps"]["probe"], "confirmed")
            count = len([c for c in self.rest.calls if c[0] == "POST" and c[1].endswith(":run")])
            self.assertEqual(count, 1)
            self.tool().activate()
            self.assertEqual(
                len([c for c in self.rest.calls if c[0] == "POST" and c[1].endswith(":run")]), count
            )
        self.assertEqual(result["scheduler_state"], "ENABLED")
        self.assertIs(result["automatic_updates_enabled"], True)
        self.assertEqual(result["source_commit"], NEW_COMMIT)


if __name__ == "__main__":
    unittest.main()
