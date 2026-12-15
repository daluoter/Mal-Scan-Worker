"""Measure exactly one Job execution or one zero-body Service request. No retries."""

import http.client
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

import cloud
import results

RUN = cloud.RUN
LOGS = cloud.LOGGING


def service(url):
    if not re.fullmatch(r"https://[a-z0-9.-]+\.run\.app", url):
        raise ValueError("Invalid verified service URI")
    token = subprocess.run(
        ["gcloud", "auth", "print-identity-token", "--quiet"],
        timeout=30,
        capture_output=True,
        check=True,
        text=True,
        env=dict(
            os.environ,
            CLOUDSDK_CORE_LOG_HTTP="false",
            CLOUDSDK_CORE_DISABLE_FILE_LOGGING="true",
            CLOUDSDK_CORE_DISABLE_PROMPTS="true",
        ),
    ).stdout.strip()
    if not token or len(token) > 8192 or not re.fullmatch(r"[a-zA-Z0-9._=-]+", token):
        raise ValueError("Missing identity token")
    connection = http.client.HTTPSConnection(urlsplit(url).hostname, timeout=260)
    try:
        start = time.monotonic_ns()
        connection.request(
            "POST",
            "/trial",
            body=b"",
            headers={"Authorization": "Bearer " + token, "Content-Length": "0"},
        )
        reply = connection.getresponse()
        data = reply.read(8193)
        elapsed = round((time.monotonic_ns() - start) / 1_000_000)
        if reply.status != 200 or len(data) > 8192:
            raise RuntimeError(f"Service trial failed (HTTP {reply.status})")
        payload = json.loads(data)
        results.validate_response(payload)
        return {"elapsed_ms": elapsed, "response": payload}
    finally:
        connection.close()


def execute(lab, job):
    operation = cloud.request("POST", RUN + job + ":run", {})
    name = operation["name"]
    prefix = f"projects/{lab.project}/locations/us-central1/operations/"
    if not re.fullmatch(re.escape(prefix) + r"[a-zA-Z0-9_-]+", name):
        raise ValueError("Unexpected operation name")
    deadline = time.monotonic() + 540
    while operation.get("done") is not True:
        if time.monotonic() >= deadline:
            raise TimeoutError("Job completion not observed")
        time.sleep(5)
        operation = cloud.request("GET", RUN + name)
        if operation["name"] != name:
            raise ValueError("Unexpected Job operation")
    if "error" in operation:
        raise RuntimeError("Cloud Run execution failed")
    execution = operation["response"]
    if not re.fullmatch(
        re.escape(job + "/executions/" + lab.name("job")) + r"-[a-z0-9]+", execution["name"]
    ):
        raise ValueError("Wrong execution parent")
    if (
        execution["succeededCount"] != 1
        or execution["taskCount"] != 1
        or any(execution.get(k, 0) for k in ("retriedCount", "cancelledCount", "failedCount"))
        or [c["image"] for c in execution["template"]["containers"]] != [lab.image]
    ):
        raise ValueError("Job did not complete once with the pinned image")
    lab.check_runtime("job", execution["template"])
    return execution


def read_log(lab, execution):
    # A successful Job emits one structured line. Exclude control-plane entries
    # and other executions, even when both Jobs share a resource and image.
    execution_id = execution["name"].rsplit("/", 1)[1]
    query = {
        "resourceNames": ["projects/" + lab.project],
        "filter": " AND ".join(
            [
                'resource.type="cloud_run_job"',
                'resource.labels.location="us-central1"',
                f'resource.labels.job_name="{lab.name("job")}"',
                f'labels."run.googleapis.com/execution_name"="{execution_id}"',
                'log_id("run.googleapis.com/stdout")',
                'jsonPayload.scope="ux04e_fixed_scan"',
            ]
        ),
        "pageSize": 2,
        "orderBy": "timestamp desc",
    }
    for _ in range(20):
        reply = cloud.request("POST", LOGS, query)
        entries = reply.get("entries", [])
        if entries:
            if len(entries) != 1 or reply.get("nextPageToken"):
                raise ValueError("Ambiguous worker log")
            payload = entries[0]["jsonPayload"]
            results.validate_response(payload)
            return payload
        time.sleep(3)
    raise TimeoutError("No matching structured Job log")


def utc(stamp):
    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if parsed.tzinfo != timezone.utc:
        raise ValueError("Expected UTC execution time")
    return parsed


def job_sample(lab, job):
    execution = execute(lab, job)
    created = utc(execution["createTime"])
    # Same platform condition as UX-04D. startTime has different semantics.
    (started,) = (
        utc(item["lastTransitionTime"])
        for item in execution["conditions"]
        if item["type"] == "Started" and item["state"] == "CONDITION_SUCCEEDED"
    )
    end = utc(execution["completionTime"])
    if not created <= started < end:
        raise ValueError("Inconsistent execution timing")
    return {
        "elapsed_ms": round((end - created).total_seconds() * 1000),
        "job_started_ms": round((started - created).total_seconds() * 1000),
        "response": read_log(lab, execution),
    }


def measure(lab, mode, order):
    target = lab.verify(mode)
    data = job_sample(lab, target) if mode == "job" else service(target)
    return dict(data, mode=mode, order=order, image_digest=lab.image.split("@")[1])
