"""Read-only inventory for UX-04E in the shared project. Direct IAM grants only."""

import json
import os
import re
import subprocess

from cloud import REGION, SHARED_PROJECT

RUNNER = f"ux04e-runner@{SHARED_PROJECT}.iam.gserviceaccount.com"
BUILD_EMAIL = f"ux04e-builder@{SHARED_PROJECT}.iam.gserviceaccount.com"
BUILDER = f"projects/{SHARED_PROJECT}/serviceAccounts/{BUILD_EMAIL}"
SOURCE = f"gs://{SHARED_PROJECT}-ux04e-source"
APIS = (
    "run",
    "artifactregistry",
    "cloudbuild",
    "logging",
    "storage",
    "iam",
    "cloudresourcemanager",
    "secretmanager",
)
FORBIDDEN = {
    "allUsers",
    "allAuthenticatedUsers",
    "principalSet://goog/public:all",
    f"serviceAccount:{RUNNER}",
}


def environment():
    return dict(
        os.environ,
        CLOUDSDK_CORE_DISABLE_PROMPTS="true",
        CLOUDSDK_CORE_SHOULD_PROMPT_TO_ENABLE_API="false",
        CLOUDSDK_CORE_LOG_HTTP="false",
        CLOUDSDK_CORE_DISABLE_FILE_LOGGING="true",
    )


def _read(*args):
    """Suppress prompts, provider diagnostics and raw output, including on failure."""
    try:
        result = subprocess.run(
            ["gcloud", *args, f"--project={SHARED_PROJECT}", "--quiet", "--format=json"],
            check=True,
            timeout=45,
            capture_output=True,
            env=environment(),
        )
        return json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
        return None


def _obj(value):
    return value if isinstance(value, dict) else {}


def _policy(value, builder_role=None):
    """Require the exact unconditional builder grant, or no grant on production resources."""
    # The SDK omits the bindings field for policies with no direct grants.
    bindings = _obj(value).get("bindings", [])
    etag = _obj(value).get("etag")
    if not isinstance(bindings, list) or not isinstance(etag, str) or not etag:
        return False
    granted = False
    for binding in bindings:
        members = _obj(binding).get("members")
        if (
            not isinstance(members, list)
            or not members
            or not all(isinstance(m, str) and m and m not in FORBIDDEN for m in members)
            or not isinstance(binding.get("role"), str)
            or not binding["role"]
        ):
            return False
        if f"serviceAccount:{BUILD_EMAIL}" in members:
            if binding["role"] != builder_role:
                return False
            if "condition" not in binding:
                granted = True
    return granted or builder_role is None


def check() -> dict[str, bool]:
    """Report missing or unreadable prerequisites without skipping independent checks."""
    services = _read("services", "list", "--enabled")
    enabled = [
        _obj(service.get("config")).get("name")
        for service in (services if isinstance(services, list) else [])
        if _obj(service).get("state") == "ENABLED"
    ]
    checks = {f"api_{api}": f"{api}.googleapis.com" in enabled for api in APIS}
    for name, email in (("runner", RUNNER), ("builder", BUILD_EMAIL)):
        account = _obj(_read("iam", "service-accounts", "describe", email))
        checks[f"{name}_enabled"] = (
            account.get("email") == email
            and account.get("projectId") == SHARED_PROJECT
            and account.get("disabled", False) is False
        )
        keys = _read(
            "iam", "service-accounts", "keys", "list", f"--iam-account={email}", "--managed-by=user"
        )
        checks[f"{name}_no_user_keys"] = keys == []

    checks["project_iam"] = _policy(
        _read("projects", "get-iam-policy", SHARED_PROJECT), "roles/logging.logWriter"
    )
    location = f"--location={REGION}"
    repo = _obj(_read("artifacts", "repositories", "describe", "ux04e", location))
    checks["repository"] = (
        repo.get("name") == f"projects/{SHARED_PROJECT}/locations/{REGION}/repositories/ux04e"
        and repo.get("format") == "DOCKER"
        and repo.get("mode") == "STANDARD_REPOSITORY"
    )
    checks["repository_iam"] = _policy(
        _read("artifacts", "repositories", "get-iam-policy", "ux04e", location),
        "roles/artifactregistry.writer",
    )
    checks["production_repository_iam"] = _policy(
        _read("artifacts", "repositories", "get-iam-policy", SHARED_PROJECT, location)
    )
    project = _obj(_read("projects", "describe", SHARED_PROJECT))
    number = str(project.get("projectNumber"))
    bucket = _obj(_read("storage", "buckets", "describe", SOURCE, "--raw"))
    checks["source_bucket"] = (
        bucket.get("name") == SOURCE.removeprefix("gs://")
        and str(bucket.get("location")).lower() == REGION
    )
    checks["source_bucket_owner"] = (
        project.get("projectId") == SHARED_PROJECT
        and re.fullmatch(r"[1-9][0-9]*", number) is not None
        and str(bucket.get("projectNumber")) == number
    )
    iam = _obj(bucket.get("iamConfiguration"))
    checks["source_bucket_private"] = (
        _obj(iam.get("uniformBucketLevelAccess")).get("enabled") is True
        and iam.get("publicAccessPrevention") == "enforced"
    )
    checks["source_bucket_iam"] = _policy(
        _read("storage", "buckets", "get-iam-policy", SOURCE), "roles/storage.objectViewer"
    )

    # Policy metadata only. Never list or access production secret versions.
    for suffix in ("r2-read", "r2-results", "control-hmac"):
        policy = _read("secrets", "get-iam-policy", f"malscan-v2-{suffix}")
        checks[suffix.replace("-", "_") + "_iam"] = _policy(policy)
    return checks
