#!/usr/bin/env python3
"""Adopt a verified feature release into an already installed, paused updater."""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from auto_source_plan import PlanError, create_or_load_plan, make_adopted_state  # noqa: E402


def load_module(name, file):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


setup = load_module("migration_setup", "setup-auto-update.py")
auto = setup.module("migration_controller", "auto_update.py")
maintenance = auto.maintenance
runtime = setup.module("migration_runtime", "auto_runtime.py")
SCHEDULER_URL = (
    f"https://cloudscheduler.googleapis.com/v1/projects/{setup.PROJECT}"
    f"/locations/{setup.REGION}/jobs/{setup.SCHEDULER}"
)
BUILD_URL = (
    f"https://cloudbuild.googleapis.com/v1/projects/{setup.PROJECT}"
    f"/locations/{setup.REGION}/builds"
)
SCOPE = "guarded_database_update_source_migration"


class MigrationError(RuntimeError):
    """A fixed error code safe to display in Cloud Shell."""


def require(condition, code):
    if not condition:
        raise MigrationError(code)


def private_directory(path: Path, *, create: bool = False) -> Path:
    path = path.expanduser().absolute()
    require(
        path == path.resolve()
        and Path.home().resolve() in path.parents
        and not (path == ROOT or ROOT in path.parents),
        "private_directory_required_under_home_outside_checkout",
    )
    if create:
        path.mkdir(mode=0o700)
    require(path.is_dir() and not path.stat().st_mode & 0o077, "private_directory_required")
    return path


def source_identity(repository):
    commit, bundle = setup.archive_source(repository)
    fingerprint = maintenance.source_fingerprint(repository)
    setup.verify_archive_source(bundle, fingerprint)
    return {
        "source_commit": commit,
        "source_sha256": fingerprint,
        "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
    }


def release_identity(candidate):
    state = candidate.load()
    require(
        state.get("phase") in {"build_verified", "promotion_pending", "promoted"}
        and state.get("cloud_run_executed") is False
        and setup.Provisioner._build_id(state.get("build_id")),
        "verified_maintenance_candidate_required",
    )
    keys = (
        "release",
        "build_id",
        "candidate_image",
        "previous_image",
        "baseline_fingerprint",
        "source_sha256",
        "controls_module_sha256",
    )
    identity = {key: state[key] for key in keys}
    identity["controls_sha256"] = setup.digest(
        setup.read_private(candidate.directory / "engine-controls.json")
    )
    require(
        identity["candidate_image"] != identity["previous_image"],
        "candidate_image_must_differ",
    )
    return identity


def paused_scheduler(tool, *, configuration_sha256=None):
    actual = tool.get(SCHEDULER_URL)
    require(isinstance(actual, dict) and actual.get("state") == "PAUSED", "scheduler_not_paused")
    if configuration_sha256 is not None:
        require(
            runtime._scheduler_hash(actual) == configuration_sha256,
            "migration_scheduler_configuration_changed",
        )
    return setup.normalized_scheduler(actual)


def absent_lease(tool):
    lease, generation = tool.store.load_json("lease.json")
    require(lease is None and generation == 0, "controller_lease_present")


def controllers_finished(tool):
    """An accepted controller can change the state before it owns a lease."""
    query = {"filter": "tags=" + setup.TAG, "pageSize": "100"}
    for _ in range(10):
        listing = tool.get(BUILD_URL + "?" + urlencode(query))
        require(isinstance(listing, dict), "controller_build_list_unverified")
        builds = listing.get("builds", [])
        require(isinstance(builds, list), "controller_build_list_unverified")
        require(
            all(
                isinstance(build, dict) and build.get("status") in auto.TERMINAL for build in builds
            ),
            "controller_build_not_terminal",
        )
        page = listing.get("nextPageToken")
        if not page:
            return
        require(isinstance(page, str), "controller_build_list_unverified")
        query["pageToken"] = page
    raise MigrationError("controller_build_list_truncated")


def check_policy_pause(tool):
    for name in tool.journal["policies"]:
        policy = tool.get("https://monitoring.googleapis.com/v3/" + name)
        require(
            isinstance(policy, dict)
            and policy.get("name") == name
            and policy.get("enabled") is False,
            "original_policy_not_paused",
        )


def check_daily(candidate, previous):
    current = setup.read_private(candidate.directory / "engine-controls.json")
    module_sha = candidate.load()["controls_module_sha256"]
    daily = auto._daily(current, module_sha)
    previous_daily = auto._daily(
        previous["current"]["files"]["engine-controls.json"],
        previous["current"]["files"]["state.json"]["controls_module_sha256"],
    )
    require(
        0 <= time.time() - daily["created_at_epoch"] <= auto.POLICY["max_candidate_age_seconds"]
        and daily["created_at_epoch"] >= previous_daily["created_at_epoch"]
        and daily.get("version", 0) >= previous_daily.get("version", 0),
        "candidate_database_not_fresh_or_regressed",
    )


def verify_stale_campaign(old, snapshot, release, build_id):
    active = snapshot.get("active") or {}
    files = active.get("files", {})
    require(active.get("release") == release and set(files) == auto.FILES, "wrong_active_campaign")
    saved = files["state.json"]
    current = snapshot["current"]
    baseline = maintenance.job_configuration(files["job-before.json"])
    require(
        saved.get("release") == release
        and saved.get("build_id") == build_id
        and saved.get("phase") == "build_verified"
        and saved.get("build_status") == "SUCCESS"
        and saved.get("cloud_run_executed") is False
        and all(saved.get(key) == snapshot[key] for key in ("project", "region", "job"))
        and saved.get("source_sha256") == old.plan["source_sha256"]
        and saved.get("controls_module_sha256")
        == current["files"]["state.json"]["controls_module_sha256"]
        and saved.get("previous_image") == current["image"]
        and saved.get("baseline_fingerprint") == maintenance.fingerprint(baseline)
        and maintenance.configurations_equal(baseline, current["configuration"]),
        "retirement_candidate_or_baseline_differs",
    )
    image = maintenance.immutable_image(saved["candidate_image"])
    require(
        {"release": release, "digest": image} in snapshot["owned"],
        "retirement_candidate_ownership_unverified",
    )
    controls = files["engine-controls.json"]
    require(saved.get("candidate_controls") == controls, "retirement_controls_differ")
    daily = auto._daily(controls, saved["controls_module_sha256"])
    failure = snapshot.get("last_failure") or {}
    require(failure.get("code") == "candidate_database_not_fresh_enough", "wrong_failure_code")
    failed_at = auto.timestamp(failure["at"]).timestamp()
    require(
        any(
            attempt["release"] == release
            and auto.timestamp(attempt["started_at"]).timestamp() <= failed_at
            for attempt in snapshot["attempts"]
        )
        and failed_at <= time.time()
        and failed_at - daily["created_at_epoch"] > auto.POLICY["max_candidate_age_seconds"],
        "candidate_not_stale_at_failure",
    )
    expected = {
        "id": build_id,
        "status": "SUCCESS",
        "substitutions": {"_RELEASE": release},
        "results": {
            "images": [{"name": maintenance.IMAGE + ":" + release, "digest": image.split("@")[1]}]
        },
    }
    build = old.get(BUILD_URL + "/" + build_id)
    require(
        setup.subset(expected, files["build.json"])
        and setup.subset({**expected, "serviceAccount": auto.BUILDER_ACCOUNT}, build)
        and auto.timestamp(build["finishTime"]).timestamp() <= failed_at,
        "retirement_provider_build_differs",
    )


def retire_stale(old, release, build_id, *, apply=False):
    """Archive one unpromoted, stale automatic candidate and preserve its retention record."""
    require(re.fullmatch(maintenance.RELEASE_PATTERN, release), "exact_release_required")
    require(setup.Provisioner._build_id(build_id), "exact_build_id_required")
    require(old.journal["phase"] == "installed_paused", "pause_original_setup_plan_first")
    require(
        setup.subset(old.scheduler_document(), paused_scheduler(old)), "paused_scheduler_differs"
    )
    check_policy_pause(old)
    controllers_finished(old)
    absent_lease(old)
    (
        state,
        generation,
    ) = old._approved_state()  # Includes Ready Job and exact approved configuration.
    require(
        state["enabled"] is False
        and (state.get("cleanup") is None or state["cleanup"].get("phase") == "completed")
        and setup.integer(generation)
        and generation > 0,
        "retirement_requires_paused_reconciled_cleanup",
    )
    result = {
        "scope": "stale_automatic_candidate_retirement",
        "release": release,
        "build_id": build_id,
        "cloud_run_executed": False,
    }
    archive = old.directory / ("retired-" + release + ".json")
    receipt = {"plan_sha256": setup.digest(old.plan), "generation": generation, "state": state}
    if archive.exists():
        previous = maintenance.read_private(archive)
        # A lost CAS response is recoverable by exact readback, without another write.
        if previous != receipt:
            before = previous["state"]
            require(
                previous["plan_sha256"] == receipt["plan_sha256"]
                and previous["generation"] < generation
                and before["active"]["release"] == release
                and before["active"]["files"]["state.json"]["build_id"] == build_id
                and state == {**before, "active": None},
                "retirement_checkpoint_changed",
            )
            return {**result, "phase": "already_retired"}

    verify_stale_campaign(old, state, release, build_id)
    if not apply:
        return {**result, "phase": "eligible"}
    if not archive.exists():
        maintenance.write_private(archive, receipt, exclusive=True)
    require(
        setup.subset(old.scheduler_document(), paused_scheduler(old)), "paused_scheduler_differs"
    )
    controllers_finished(old)
    absent_lease(old)
    require(old._approved_state() == (state, generation), "retirement_checkpoint_changed")
    desired = {**state, "active": None}
    written = old.store.put_json("state.json", desired, generation)
    require(
        old.store.load_json("state.json") == (desired, written),
        "retirement_readback_unverified",
    )
    return {**result, "phase": "retired"}


def prepare(old, candidate, repository, expected_commit, output):
    require(
        not output.resolve().is_relative_to(repository), "migration_output_inside_release_checkout"
    )
    require(old.journal["phase"] == "installed_paused", "pause_original_setup_plan_first")
    old.require_current_runtime()
    snapshot, generation = old._approved_state()
    require(
        snapshot["enabled"] is False
        and snapshot.get("active") is None
        and (snapshot.get("cleanup") is None or snapshot["cleanup"].get("phase") == "completed")
        and isinstance(generation, int)
        and generation > 0,
        "coordinator_not_idle_disabled_and_reconciled",
    )
    scheduler = paused_scheduler(old)
    scheduler_configuration_sha256 = runtime._scheduler_hash(scheduler)
    require(
        setup.subset(old.scheduler_document(), scheduler),
        "original_scheduler_configuration_changed",
    )
    absent_lease(old)
    controllers_finished(old)
    old._verify_installation()
    check_policy_pause(old)
    require(candidate.load()["phase"] == "build_verified", "candidate_must_be_verified_unpromoted")
    expected = source_identity(repository)
    require(
        expected["source_commit"] == expected_commit
        and expected["source_commit"] != old.plan["source_commit"]
        and expected["source_sha256"] != old.plan["source_sha256"]
        and json.loads(
            (repository / "deployment/cloud-run/cloudbuild-auto-update.json").read_text()
        )
        == old.effective_controller_template(),
        "approved_new_checkout_required",
    )
    identity = release_identity(candidate)
    baseline = setup.read_private(candidate.directory / "job-before.json")
    require(
        identity["source_sha256"] == expected["source_sha256"]
        and identity["previous_image"] == snapshot["current"]["image"]
        and maintenance.configurations_equal(
            snapshot["current"]["configuration"], maintenance.job_configuration(baseline)
        ),
        "candidate_source_or_original_job_changed",
    )
    check_daily(candidate, snapshot)
    require(
        old._approved_state() == (snapshot, generation)
        and setup.subset(
            old.scheduler_document(),
            paused_scheduler(old, configuration_sha256=scheduler_configuration_sha256),
        ),
        "original_state_changed_during_prepare",
    )
    absent_lease(old)
    output = private_directory(output, create=True)
    plan = {
        "scope": SCOPE,
        "version": 1,
        "old_plan_dir": str(old.directory),
        "old_plan_sha256": setup.digest(old.plan),
        "old_state": snapshot,
        "old_generation": generation,
        "scheduler_configuration_sha256": scheduler_configuration_sha256,
        "repository": str(repository),
        "maintenance_dir": str(candidate.directory),
        "candidate": identity,
        "source": expected,
    }
    setup.write_private(output / "migration.json", {"plan": plan, "sha256": setup.digest(plan)})
    return {
        "scope": SCOPE,
        "phase": "prepared",
        "migration_dir": str(output),
        "source_commit": expected_commit,
        "remote_mutations": False,
    }


class Migration:
    def __init__(self, directory, *, old=None, candidate=None):
        self.directory = directory
        wrapped = setup.read_private(directory / "migration.json")
        self.plan = wrapped["plan"]
        self.digest = setup.digest(self.plan)
        require(
            wrapped["sha256"] == self.digest
            and self.plan["version"] == 1
            and self.plan["scope"] == SCOPE,
            "migration_plan_identity_changed",
        )
        self.old = old or setup.Provisioner(Path(self.plan["old_plan_dir"]))
        require(
            setup.digest(self.old.plan) == self.plan["old_plan_sha256"], "original_plan_changed"
        )
        self.repository = Path(self.plan["repository"])
        self.candidate = candidate or maintenance.Maintenance(
            Path(self.plan["maintenance_dir"]), self.repository
        )
        self.journal_path = directory / "migration-progress.json"
        self.journal = (
            setup.read_private(self.journal_path)
            if self.journal_path.exists()
            else {"plan_sha256": self.digest, "steps": {}}
        )
        require(
            self.journal["plan_sha256"] == self.digest
            and isinstance(self.journal["steps"], dict)
            and set(self.journal["steps"]) <= {"scheduler", "state", "probe"}
            and all(v in {"pending", "confirmed"} for v in self.journal["steps"].values()),
            "migration_journal_changed",
        )
        self.new_directory = self.directory / "new-plan"

    def guard(self, scheduler, *, desired_state=None, state_already_adopted=False):
        original = self.plan["old_state"], self.plan["old_generation"]
        current = self.old.store.load_json("state.json")
        accepted = (
            current[0] == desired_state and current[1] > 0 and current[1] != original[1]
            if state_already_adopted
            else current == original
        )
        require(accepted, "migration_coordinator_generation_or_state_changed")
        require(
            setup.subset(scheduler, self.read_scheduler()),
            "migration_scheduler_configuration_changed",
        )
        absent_lease(self.old)

    def read_scheduler(self):
        return paused_scheduler(
            self.old, configuration_sha256=self.plan["scheduler_configuration_sha256"]
        )

    def job_matches(self, image):
        job = self.candidate.cloud.job()
        original = self.plan["old_state"]["current"]["configuration"]
        require(
            maintenance.job_ready(job)
            and maintenance.configurations_equal(
                maintenance.expected_configuration(original, image),
                maintenance.job_configuration(job),
            ),
            "migration_live_job_does_not_match_checkpoint",
        )

    def once(self, name, before, matches, send, read):
        step = self.journal["steps"].get(name)
        current = read()
        if step is None:
            require(before(current), name + "_precondition_failed")
            self.journal["steps"][name] = "pending"
            setup.write_private(self.journal_path, self.journal)
            send()
            current = read()
        require(matches(current), name + "_write_requires_readback")
        if step != "confirmed":
            self.journal["steps"][name] = "confirmed"
            setup.write_private(self.journal_path, self.journal)

    def apply(self):
        require(
            self.old.journal["phase"] == "installed_paused"
            and source_identity(self.repository) == self.plan["source"]
            and release_identity(self.candidate) == self.plan["candidate"],
            "migration_inputs_changed",
        )
        original_scheduler = self.old.scheduler_document()
        candidate_image = self.plan["candidate"]["candidate_image"]
        phase = self.candidate.load()["phase"]
        if phase != "promoted":
            self.guard(original_scheduler)
            check_policy_pause(self.old)
            check_daily(self.candidate, self.plan["old_state"])
            if phase == "build_verified":
                self.job_matches(self.plan["candidate"]["previous_image"])
                previous = self.plan["candidate"]["previous_image"]
                description = self.candidate.cloud.call(
                    ["artifacts", "docker", "images", "describe", previous]
                )
                require(
                    description.get("image_summary", {}).get("fully_qualified_digest") == previous,
                    "previous_image_not_verified_in_registry",
                )
                controllers_finished(self.old)
                self.guard(original_scheduler)
                self.candidate.update_image()
            else:
                self.candidate.status()  # Reconcile promotion_pending without another update.
            require(self.candidate.load()["phase"] == "promoted", "promotion_requires_readback")
        self.job_matches(candidate_image)
        new = create_or_load_plan(
            setup,
            auto,
            self.old,
            self.candidate,
            self.repository,
            self.new_directory,
            self.plan["source"],
        )
        require(
            new.journal["phase"] in {"prepared", "installed_paused"}
            and not new.journal["operations"].get("enable-state"),
            "migration_already_advanced_use_new_setup_plan",
        )
        stored = new.journal.get("storage_source")
        if stored is None:
            self.guard(original_scheduler)
            generation = new._bundle()
            stored = {
                "bucket": new.plan["bucket"],
                "object": new.plan["bundle_object"],
                "generation": generation,
            }
            new.journal["storage_source"] = stored
            new.save()
        else:
            new._verify_only = True
            try:
                require(new._bundle() == stored["generation"], "new_bundle_generation_changed")
            finally:
                new._verify_only = False
        desired_state = make_adopted_state(
            auto, self.plan["old_state"], new.plan, stored["generation"]
        )
        new_scheduler = new.scheduler_document()
        require(
            original_scheduler["httpTarget"]["body"] != new_scheduler["httpTarget"]["body"]
            and maintenance.fingerprint(
                {
                    **original_scheduler,
                    "httpTarget": {
                        **original_scheduler["httpTarget"],
                        "body": new_scheduler["httpTarget"]["body"],
                    },
                }
            )
            == maintenance.fingerprint(new_scheduler)
            and desired_state["source"]["storage_source"] == stored,
            "migration_scheduler_or_bundle_scope_changed",
        )

        def patch_scheduler():
            self.guard(original_scheduler)
            self.job_matches(candidate_image)
            self.old.rest.request(
                "PATCH",
                SCHEDULER_URL + "?updateMask=httpTarget.body",
                {
                    "name": new_scheduler["name"],
                    "httpTarget": {"body": new_scheduler["httpTarget"]["body"]},
                },
            )

        self.once(
            "scheduler",
            lambda actual: setup.subset(original_scheduler, actual),
            lambda actual: setup.subset(new_scheduler, actual),
            patch_scheduler,
            self.read_scheduler,
        )
        check_policy_pause(self.old)

        def replace_state():
            controllers_finished(self.old)
            self.guard(new_scheduler)
            self.job_matches(candidate_image)
            self.old.store.put_json("state.json", desired_state, self.plan["old_generation"])

        self.once(
            "state",
            lambda current: current == (self.plan["old_state"], self.plan["old_generation"]),
            lambda current: current[0] == desired_state
            and current[1] > 0
            and current[1] != self.plan["old_generation"],
            replace_state,
            lambda: self.old.store.load_json("state.json"),
        )
        self.guard(new_scheduler, desired_state=desired_state, state_already_adopted=True)
        new.journal["operations"]["scheduler"] = {"status": "confirmed"}
        new.journal["phase"] = "installed_paused"
        new.save()
        # Read back the newly bound source, job and pre-existing infrastructure
        # through the same verifier used before probe or activation.
        new._approved_state()
        new._verify_installation()
        return self.summary("adopted_paused")

    def activate(self):
        require(
            all(self.journal["steps"].get(key) == "confirmed" for key in ("scheduler", "state")),
            "migration_cutover_not_verified",
        )
        new = setup.Provisioner(self.new_directory)
        require(
            all(new.plan.get(key) == value for key, value in self.plan["source"].items()),
            "migration_activation_plan_changed",
        )
        state, _ = new._approved_state()
        absent_lease(new)
        operations = new.journal["operations"]
        if operations.get("activation-tick") or operations.get("enable-state"):
            # Continue the existing activation journal, whose paused probe was
            # already verified before its first write.
            require(self.journal["steps"].get("probe") == "confirmed", "migration_probe_unverified")
            return new.enable()
        entry = operations.get("initial-probe", {})
        build_id = entry.get("build_id")
        require(
            state["enabled"] is False
            and state.get("active") is None
            and state["current"]["image"] == self.plan["candidate"]["candidate_image"]
            and setup.subset(new.scheduler_document(), self.read_scheduler())
            and entry.get("status") == "confirmed"
            and new._build_id(build_id)
            and state.get("last_controller_build_id") == build_id
            and state.get("last_status") == "paused_healthy"
            and new._post_intent_healthy(state, entry.get("intent_at")),
            "matching_new_paused_probe_required",
        )
        build = new.get(BUILD_URL + "/" + build_id)
        request = new.build_request()
        request["tags"].append(entry["intent_tag"])
        require(
            isinstance(build, dict)
            and build.get("id") == build_id
            and build.get("status") == "SUCCESS"
            and runtime.build_matches(request, build),
            "matching_paused_probe_build_not_confirmed",
        )
        self.journal["steps"]["probe"] = "confirmed"
        setup.write_private(self.journal_path, self.journal)
        return new.enable()

    def summary(self, phase="recorded"):
        return {
            "scope": SCOPE,
            "phase": phase,
            "candidate_phase": self.candidate.load()["phase"],
            "migration_steps": self.journal["steps"],
            "source_commit": self.plan["source"]["source_commit"],
            "new_plan_dir": str(self.new_directory),
            "cloud_run_executed": False,
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    stage = sub.add_parser("prepare")
    for name in ("old-plan-dir", "maintenance-state-dir", "repository", "output"):
        stage.add_argument("--" + name, type=Path, required=True)
    stage.add_argument("--expected-commit", required=True)
    retire = sub.add_parser("retire-stale", help="Check a stale automatic candidate before cutover")
    retire.add_argument("--old-plan-dir", type=Path, required=True)
    retire.add_argument("--release", required=True)
    retire.add_argument("--build-id", required=True)
    retire.add_argument(
        "--apply", action="store_true", help="Archive and retire the checked candidate"
    )
    for name in ("apply", "status", "activate"):
        sub.add_parser(name).add_argument("--migration-dir", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if args.command == "retire-stale":
            old = setup.Provisioner(private_directory(args.old_plan_dir))
            with maintenance.operation_lock(old.directory):
                result = retire_stale(old, args.release, args.build_id, apply=args.apply)
        elif args.command == "prepare":
            require(re.fullmatch(r"[0-9a-f]{40}", args.expected_commit), "exact_commit_required")
            old = setup.Provisioner(private_directory(args.old_plan_dir))
            repository = args.repository.resolve()
            candidate = maintenance.Maintenance(
                private_directory(args.maintenance_state_dir), repository
            )
            with maintenance.operation_lock(old.directory), maintenance.operation_lock(
                candidate.directory
            ):
                result = prepare(old, candidate, repository, args.expected_commit, args.output)
        else:
            directory = private_directory(args.migration_dir)
            with maintenance.operation_lock(directory):
                tool = Migration(directory)
                if args.command == "status":
                    result = tool.summary()
                else:
                    with maintenance.operation_lock(tool.old.directory):
                        if args.command == "activate":
                            result = tool.activate()
                        else:
                            with maintenance.operation_lock(tool.candidate.directory):
                                result = tool.apply()
        print(json.dumps(result, indent=2))
    except Exception as exc:
        code = (
            str(exc)
            if isinstance(exc, (MigrationError, PlanError, setup.SetupError))
            else "migration_operation_unverified_read_existing_checkpoint"
        )
        print(
            json.dumps(
                {"scope": SCOPE, "success": False, "error": code, "cloud_run_executed": False}
            )
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
