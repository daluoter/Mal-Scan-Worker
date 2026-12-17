"""Measure exactly one Job execution or one zero-body Service request. No retries."""

import http.client
import json
import os
import re
import subprocess
import time
from urllib.parse import urlsplit

import cloud
import results

RUN = cloud.RUN
LOGS = cloud.LOGGING
MAX_LOG_PAGES = 5
MAX_LOG_REQUESTS = 20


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
    if job != lab.parent + "/jobs/" + lab.name("job"):
        raise ValueError("Unexpected Job target")
    operation = lab.request("POST", RUN + job + ":run", {})
    name = operation["name"]
    prefix = f"projects/{lab.project}/locations/us-central1/operations/"
    if not re.fullmatch(re.escape(prefix) + r"[a-zA-Z0-9_-]+", name):
        raise ValueError("Unexpected operation name")
    deadline = time.monotonic() + 540
    while operation.get("done") is not True:
        if time.monotonic() >= deadline:
            raise TimeoutError("Job completion not observed")
        time.sleep(5)
        operation = lab.request("GET", RUN + name)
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
    # A cursor can follow an empty page or the only match. Prove uniqueness
    # across the entire search before accepting the worker response.
    query = lab.log_query(execution)
    seen = set()
    entry = None
    for attempt in range(MAX_LOG_REQUESTS):
        reply = lab.request("POST", LOGS, query)
        query = cloud.next_log_query(query, reply)
        entries = reply.get("entries", [])
        if not isinstance(entries, list):
            raise cloud.CloudError("invalid worker log entries")
        if entries:
            if entry is not None or len(entries) != 1:
                raise cloud.CloudError("multiple worker logs for one execution")
            entry = entries[0]
            if not isinstance(entry, dict):
                raise cloud.CloudError("invalid worker log entry")
        if "pageToken" in query:
            token = query["pageToken"]
            if token in seen:
                raise cloud.CloudError("repeated worker log cursor")
            seen.add(token)
            if len(seen) >= MAX_LOG_PAGES or attempt + 1 == MAX_LOG_REQUESTS:
                raise cloud.CloudError("incomplete worker log pagination")
            continue
        if entry is not None:
            payload = entry.get("jsonPayload")
            results.validate_response(payload)
            return payload
        # Only a completed search with zero matches can be retried for ingestion lag.
        seen.clear()
        if attempt + 1 < MAX_LOG_REQUESTS:
            time.sleep(3)
    raise TimeoutError("No matching structured Job log")


def job_sample(lab, job):
    execution = execute(lab, job)
    created = cloud.utc(execution["createTime"])
    # Same platform condition as UX-04D. startTime has different semantics.
    (started,) = (
        cloud.utc(item["lastTransitionTime"])
        for item in execution["conditions"]
        if item["type"] == "Started" and item["state"] == "CONDITION_SUCCEEDED"
    )
    end = cloud.utc(execution["completionTime"])
    if not created <= started < end:
        raise ValueError("Inconsistent execution timing")
    return {
        "elapsed_ms": round((end - created).total_seconds() * 1000),
        "job_started_ms": round((started - created).total_seconds() * 1000),
        "response": read_log(lab, execution),
    }


def measure(lab, mode, order):
    target = lab.verify(mode)
    if mode != "job" and not target.startswith("https://" + lab.name(mode) + "-"):
        raise ValueError("Unexpected Service target")
    data = job_sample(lab, target) if mode == "job" else service(target)
    return dict(data, mode=mode, order=order, image_digest=lab.image.split("@")[1])
