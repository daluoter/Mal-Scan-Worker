"""Offline validation and gross resource estimates for the UX-04E fixed scan."""

from __future__ import annotations

import math
import re
from datetime import datetime

_COUNTS = {"stages": 9, "checkpoints": 8, "puts": 19, "revisions": 2}
_VERSIONS = {"clamav", "yara", "yara_rules_sha256"}
_TIMES = {"startup_import_us", "pipeline_import_us", "clamav_startup_us"}
_RESPONSE = {
    "scope",
    "success",
    "trial",
    "instance",
    "ordinal",
    "age_ms",
    "handler_us",
    "workspace_clean",
    "scan",
}
_SAMPLE = {"mode", "order", "elapsed_ms", "image_digest", "response"}
_VERSION = r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"


def _integer(value, *, minimum=1):
    # JSON booleans and integer-valued floats are not timing observations.
    return isinstance(value, int) and not isinstance(value, bool) and minimum <= value < 2**53


def _matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def validate_scan(scan: dict) -> None:
    """Check the complete fixed-fixture evidence before retaining any metrics."""
    fields = _COUNTS.keys() | _VERSIONS | _TIMES | {"worker_us", "peak_rss_kib"}
    if not isinstance(scan, dict) or scan.keys() != fields:
        raise ValueError("Unexpected scan fields")
    for key, count in _COUNTS.items():
        if not _integer(scan[key]) or scan[key] != count:
            raise ValueError(f"Unexpected fixed scan {key}")
    if not _matches(_VERSION, scan["yara"]) or not _matches(
        r"[0-9a-f]{64}", scan["yara_rules_sha256"]
    ):
        raise ValueError("Invalid YARA version or rule digest")
    if not _matches(
        rf"ClamAV {_VERSION}/[1-9][0-9]{{0,9}}/"
        r"[A-Z][a-z]{2} [A-Z][a-z]{2}  ?[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}",
        scan["clamav"],
    ):
        raise ValueError("Invalid ClamAV version or database metadata")
    stamp = scan["clamav"].split("/")[2]
    try:
        datetime.strptime(stamp, "%a %b %d %H:%M:%S %Y")
    except ValueError:
        raise ValueError("Invalid ClamAV database date") from None
    if not _integer(scan["worker_us"]) or not _integer(scan["peak_rss_kib"]):
        raise ValueError("Missing worker duration or peak RSS")
    for key in _TIMES:
        if not _integer(scan[key]) or scan[key] > scan["worker_us"]:
            raise ValueError(f"Invalid scan timing for {key}")


def validate_response(payload: dict) -> None:
    """Reject incomplete responses and unexpected data, including extra fields."""
    if not isinstance(payload, dict) or payload.keys() != _RESPONSE:
        raise ValueError("Unexpected response fields")
    if (
        payload["scope"] != "ux04e_fixed_scan"
        or payload["success"] is not True
        or payload["workspace_clean"] is not True
    ):
        raise ValueError("Expected a completed fixed scan with successful cleanup")
    if not all(_matches(r"[0-9a-f]{32}", payload[key]) for key in ("trial", "instance")):
        raise ValueError("Invalid trial or instance identifier")
    validate_scan(payload["scan"])
    if (
        not _integer(payload["ordinal"])
        or not _integer(payload["age_ms"], minimum=0)
        or not _integer(payload["handler_us"])
        or payload["handler_us"] < payload["scan"]["worker_us"]
    ):
        raise ValueError("Invalid handler timing or ordinal")


_REGION = "us-central1"
_RATES = {"job_cpu", "job_memory", "service_cpu", "service_memory", "service_requests"}
_IDLE = {"idle_cpu", "idle_memory"}
_CPU = 2
_GIB = 4
_DAYS = 30
_MONTH_SECONDS = _DAYS * 24 * 60 * 60
_QUANTUM_MS = 100
_JOB_FLOOR_MS = 60_000


def validate_monthly(monthly: int) -> None:
    if not _integer(monthly):
        raise ValueError("Monthly scans must be a positive integer")


def validate_rates(rates: dict | None, *, warm: bool = False) -> None:
    """USD per vCPU-second, per GiB-second and per million Service requests."""
    if rates is None:
        return
    if not isinstance(rates, dict) or rates.get("region") != _REGION:
        raise ValueError("Expected us-central1 rates")
    keys = rates.keys() - {"region"}
    if keys != _RATES | _IDLE and (warm or keys != _RATES):
        raise ValueError("Missing or unexpected Cloud Run rates")
    for key in keys:
        value = rates[key]
        if type(value) not in (int, float) or not 0 < value < math.inf:
            raise ValueError(f"Expected a positive finite USD rate for {key}")


def _monthly(mode, first, second, monthly, rates):
    # Equally weighted scenarios. Apply the rounding and floor to EACH trial
    # before projecting their mean. A single warm instance cannot be idle and
    # processing requests during the same seconds.
    active = (first["active_proxy_ms"] + second["active_proxy_ms"]) * monthly / 2000
    if mode != "job" and active > _MONTH_SECONDS:
        raise ValueError("Projected requests exceed one Service instance's monthly capacity")
    idle = _MONTH_SECONDS - active if mode == "warm" else 0
    requests = 0 if mode == "job" else monthly
    usage = {
        "active_seconds": active,
        "active_vcpu_seconds": _CPU * active,
        "active_gib_seconds": _GIB * active,
        "paid_idle_seconds": idle,
        "idle_vcpu_seconds": _CPU * idle,
        "idle_gib_seconds": _GIB * idle,
        "service_requests": requests,
    }
    if rates is not None:
        kind = "job" if mode == "job" else "service"
        try:
            compute = active * (_CPU * rates[kind + "_cpu"] + _GIB * rates[kind + "_memory"])
            standby = idle * (_CPU * rates.get("idle_cpu", 0) + _GIB * rates.get("idle_memory", 0))
            fee = requests * rates["service_requests"] / 1_000_000
            total = compute + standby + fee
        except OverflowError:
            raise ValueError("USD estimate out of range") from None
        if not math.isfinite(total):
            raise ValueError("USD estimate out of range")
        usage["gross_usd"] = {
            "active": compute,
            "idle": standby,
            "requests": fee,
            "total": total,
        }
    return usage


def _row(sample: dict, mode: str, order: int) -> dict:
    fields = _SAMPLE | {"job_started_ms"} if mode == "job" else _SAMPLE
    if not isinstance(sample, dict) or sample.keys() != fields:
        raise ValueError("Unexpected trial fields")
    if sample["mode"] != mode or not _integer(sample["order"]) or sample["order"] != order:
        raise ValueError("Expected first and next trials in Job, min=0, optional min=1 order")
    if not _matches(r"sha256:[0-9a-f]{64}", sample["image_digest"]):
        raise ValueError("Expected an immutable image digest")
    response = sample["response"]
    validate_response(response)
    elapsed = sample["elapsed_ms"]
    if not _integer(elapsed) or response["handler_us"] > (elapsed + 1) * 1000:
        raise ValueError("Invalid elapsed duration relative to handler")
    row = {key: response[key] for key in ("ordinal", "age_ms", "handler_us")}
    scan = response["scan"]
    row.update({key: scan[key] for key in ("worker_us", *sorted(_TIMES), "peak_rss_kib")})
    row["elapsed_ms"] = elapsed
    # The outer timer is in whole milliseconds. A residual includes transport
    # and other overhead, and does not isolate a platform startup interval.
    row["outside_handler_us"] = max(0, elapsed * 1000 - response["handler_us"])
    active = elapsed
    if mode == "job":
        started = sample["job_started_ms"]
        if not _integer(started, minimum=0) or started >= elapsed:
            raise ValueError("Invalid execution Started condition timing")
        row["job_started_ms"] = started
        active = max(_JOB_FLOOR_MS, elapsed - started)
    row["active_proxy_ms"] = ((active + _QUANTUM_MS - 1) // _QUANTUM_MS) * _QUANTUM_MS
    return row


def summarize(samples: list, *, rates=None, monthly=40) -> dict:
    """Compare two ordered trials per mode without releasing trial or instance IDs."""
    if not isinstance(samples, list) or len(samples) not in (4, 6):
        raise ValueError("Expected exactly two trials per measured mode")
    validate_monthly(monthly)
    validate_rates(rates, warm=len(samples) == 6)
    trials, instances = set(), set()
    modes = {}
    common = None
    for index, mode in enumerate(("job", "zero", "warm")[: len(samples) // 2]):
        a, b = samples[2 * index : 2 * index + 2]
        first, second = _row(a, mode, 1), _row(b, mode, 2)
        for sample in (a, b):
            response = sample["response"]
            if response["trial"] in trials:
                raise ValueError("Duplicate trial")
            trials.add(response["trial"])
            identity = {
                "image_digest": sample["image_digest"],
                **{key: response["scan"][key] for key in sorted(_VERSIONS)},
            }
            if common is None:
                common = identity
            elif common != identity:
                raise ValueError("Image, engine, database or rule mismatch")

        pair = {a["response"]["instance"], b["response"]["instance"]}
        reused = len(pair) == 1
        if instances & pair or (mode == "job" and reused):
            raise ValueError("Instance shared across jobs or modes")
        instances.update(pair)
        if first["ordinal"] != 1 or second["ordinal"] != (2 if reused else 1):
            raise ValueError("Inconsistent instance request ordinals")
        if reused and (second["age_ms"] - first["age_ms"] + 1) * 1000 < first["handler_us"]:
            raise ValueError("Overlapping trials on one instance")
        modes[mode] = {
            "elapsed_scope": "execution_create_to_completion" if mode == "job" else "client_post",
            "reused_instance": reused,
            "first": first,
            "next": second,
            "monthly": _monthly(mode, first, second, monthly, rates),
        }

    return {
        "scope": "ux04e_fixed_scan",
        **common,
        "scan": {**_COUNTS, "workspace_clean": True},
        "modes": modes,
        "cost_model": {
            "region": _REGION,
            "vcpu": _CPU,
            "memory_gib": _GIB,
            "days": _DAYS,
            "monthly_scans": monthly,
            "first_share": 0.5,
            "round_up_ms": _QUANTUM_MS,
            "job_minimum_ms": _JOB_FLOOR_MS,
            "job_active_proxy": "execution_started_condition_to_completion",
            "service_active_proxy": "client_post_including_transport",
            "service_billing": "request_based",
            "service_cpu_idle": True,
            "startup_cpu_boost": False,
            "service_min_instances": {k: int(k == "warm") for k in modes if k != "job"},
            "scope": "Gross Cloud Run estimate only. Excludes credits, free tier and other SKUs.",
        },
    }
