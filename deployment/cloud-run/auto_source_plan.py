"""Prepare a private replacement plan and preserve the coordinator's history."""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any

SOURCE_FIELDS = ("source_commit", "source_sha256", "bundle_sha256")
PLAN_CHANGES = frozenset(
    (*SOURCE_FIELDS, "bundle_object", "controller_build_template", "initial_state")
)
INSTALLATION_PREFIXES = ("api:", "account:", "role:", "binding:", "metric:", "policy:")


class PlanError(ValueError):
    """A fixed migration failure code safe for the operator summary."""


def create_or_load_plan(
    setup,
    auto,
    old,
    candidate,
    repository: Path,
    directory: Path,
    expected: dict[str, Any],
):
    """Bind a new plan to the reviewed source and a promoted maintenance checkpoint."""
    source_path = repository.resolve()
    if directory.is_symlink() or directory.resolve().is_relative_to(source_path):
        raise PlanError("migration_new_plan_path_invalid")
    files = setup.checkpoint_files(candidate.directory, repository)
    initial = auto.initial_state(
        files,
        expected["source_commit"],
        expected["source_sha256"],
        expected["bundle_sha256"],
        old.plan["notification_channel"],
    )
    if not directory.exists():
        setup.prepare(
            repository,
            candidate.directory,
            old.plan["notification_channel"],
            directory,
            bucket=old.plan["bucket"],
            operator=old.plan["operator_member"],
        )
    new = setup.Provisioner(
        directory,
        rest=old.rest,
        store=old.store,
        live_job=old.live_job,
        readback_sleep=old.readback_sleep,
    )
    if (
        any(new.plan.get(key) != expected[key] for key in SOURCE_FIELDS)
        or new.plan["initial_state"] != initial
        or {key: value for key, value in new.plan.items() if key not in PLAN_CHANGES}
        != {key: value for key, value in old.plan.items() if key not in PLAN_CHANGES}
        or new.plan["controller_build_template"] != old.effective_controller_template()
    ):
        raise PlanError("migration_new_plan_does_not_match_review")

    operations = {
        key: copy.deepcopy(operation)
        for key, operation in old.journal["operations"].items()
        if key == "operations-bucket" or key.startswith(INSTALLATION_PREFIXES)
    }
    project_number = old.journal.get("project_number")
    policies = old.journal.get("policies")
    if (
        not operations
        or any(entry.get("status") != "confirmed" for entry in operations.values())
        or not isinstance(project_number, str)
        or not re.fullmatch(r"[0-9]+", project_number)
        or not isinstance(policies, list)
        or len(policies) != len(new.plan["monitoring"]["alert_policies"])
        or any(
            not isinstance(name, str)
            or not re.fullmatch(rf"projects/{setup.PROJECT}/alertPolicies/[0-9]+", name)
            for name in policies
        )
        or len(set(policies)) != len(policies)
    ):
        raise PlanError("migration_installation_evidence_not_confirmed")
    if not new.journal_path.exists():
        new.journal.update(
            operations=operations,
            project_number=project_number,
            policies=list(policies),
        )
        new.save()
    elif (
        new.journal.get("project_number") != project_number
        or new.journal.get("policies") != policies
        or any(new.journal["operations"].get(key) != entry for key, entry in operations.items())
    ):
        raise PlanError("migration_installation_evidence_changed")
    return new


def make_adopted_state(
    auto, old_state: dict[str, Any], new_plan: dict[str, Any], generation: str
) -> dict[str, Any]:
    """Keep ownership and quotas, then require a fresh heartbeat for the new source."""
    auto.validate_state(old_state)
    cleanup = old_state.get("cleanup")
    initial = new_plan["initial_state"]
    current = initial["current"]
    if (
        old_state["enabled"] is not False
        or old_state.get("active") is not None
        or cleanup is not None
        and (not isinstance(cleanup, dict) or cleanup.get("phase") != "completed")
    ):
        raise PlanError("migration_coordinator_not_disabled_idle")
    if (
        old_state["source"]["storage_source"]["bucket"] != new_plan["bucket"]
        or initial["notification_channel"] != old_state["notification_channel"]
        or initial["source"]["commit"] == old_state["source"]["commit"]
        or current["rollback_image"] != old_state["current"]["image"]
        or current["image"] == current["rollback_image"]
    ):
        raise PlanError("migration_current_or_rollback_identity_invalid")

    adopted = copy.deepcopy(old_state)
    adopted["source"] = copy.deepcopy(initial["source"])
    adopted["source"]["storage_source"] = {
        "bucket": new_plan["bucket"],
        "object": new_plan["bundle_object"],
        "generation": generation,
    }
    adopted["current"] = copy.deepcopy(current)
    adopted["last_healthy_at"] = None
    adopted.pop("last_status", None)
    adopted.pop("last_controller_build_id", None)
    return auto.validate_state(adopted)
