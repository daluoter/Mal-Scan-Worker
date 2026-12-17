"""UX-04E boundaries for the existing Demo project. No IAM or scheduler mutations."""

import json
import re
import subprocess
from datetime import datetime, timezone

import cloud
import prereqs

PROJECT = cloud.SHARED_PROJECT
BUILD_ID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
CONTROLLER = "malscan-db-controller"


def _read(*args):
    response = subprocess.run(
        ["gcloud", "builds", *args, "--project=" + PROJECT, "--region=" + cloud.REGION, "--quiet"],
        timeout=60,
        env=prereqs.environment(),
        capture_output=True,
        check=True,
    )
    return json.loads(response.stdout)


def require_ready():
    checks = prereqs.check()
    failed = [key for key, passed in checks.items() if passed is not True]
    if not checks or failed:
        raise cloud.CloudError("Unverified UX-04E prerequisites: " + ", ".join(failed))


def maintenance_clear(now=None):
    # The database controller inventories *all* Run resources in this project.
    # Keep a one-hour lead before 03:23/15:23 UTC, and check active builds too.
    now = now or datetime.now(timezone.utc)
    since = (now.hour * 60 + now.minute - (3 * 60 + 23)) % (12 * 60)
    if since < 5 or since >= 11 * 60:
        raise cloud.CloudError(
            "Near scheduled database update. Retry outside the maintenance window."
        )
    builds = _read(
        "list",
        f"--filter=tags={CONTROLLER} AND (status=PENDING OR status=QUEUED OR status=WORKING)",
        "--limit=1",
        "--format=json(status)",
    )
    if builds != []:
        raise cloud.CloudError("Database maintenance active or unverifiable")


def verify_build(info, release, image):
    """Bind the returned digest to our specific builder, source and successful checks."""
    source = info["source"]["storageSource"]
    expected = ["cloud-job", "fixed-input-runner", "engine-controls", "offline-pipeline"]
    images = info["results"]["images"]
    if (
        not re.fullmatch(BUILD_ID, info["id"])
        or info["projectId"] != PROJECT
        or info["status"] != "SUCCESS"
        or info["serviceAccount"]
        not in (
            prereqs.BUILDER,
            prereqs.BUILDER.replace(f"/{PROJECT}/", f"/{cloud.SHARED_NUMBER}/"),
        )
        or "gs://" + source["bucket"] != prereqs.SOURCE
        or not re.fullmatch(re.escape(release) + r"/[a-zA-Z0-9._-]+\.tgz", source["object"])
        or [(s["id"], s["status"]) for s in info["steps"]]
        != [(step, "SUCCESS") for step in expected]
        or len(images) != 1
        or images[0]["name"] != image.split("@")[0] + ":" + release
        or images[0]["digest"] != image.split("@")[1]
    ):
        raise cloud.CloudError("Build did not match the UX-04E release")


def recheck_build(receipt):
    build_id = receipt["build_id"]
    if not re.fullmatch(BUILD_ID, build_id):
        raise cloud.CloudError("Invalid build receipt")
    info = _read("describe", build_id, "--format=json")
    if info["id"] != build_id:
        raise cloud.CloudError("Wrong build ID")
    verify_build(info, receipt["release"], receipt["image"])
