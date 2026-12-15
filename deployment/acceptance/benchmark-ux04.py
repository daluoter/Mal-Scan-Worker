r"""Compare UX-03 and UX-04 with a fresh Linux worker and loopback store per job.

From the repository root, with the worker's Python dependencies and clamscan
already installed (no downloads, production credentials or real object store):

    baseline=$(mktemp -d)
    git archive 7855035 worker/src worker/rules backend/src | tar -x -C "$baseline"
    python3 deployment/acceptance/benchmark-ux04.py --baseline "$baseline" \
        --python worker/.venv/bin/python --clamscan "$(command -v clamscan)" \
        --output ux04-local-benchmark.json

For a local unpacked ClamAV installation, pass its clamscan executable and
--library-path with the directory containing libclamav. By default a temporary
local.hdb with one non-matching signature is created, as in UX-03.
"""

import argparse
import hashlib
import hmac
import json
import os
import secrets
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

PAYLOAD = b"Hello world!\n"
STUB = b"1098612cd9252b797e85705e7a293821:55:NonMatchingHarmlessMarker\n"
DELAY_MS = 30
STAGES = {
    "file-type": "ok",
    "clamav": "ok",
    "yara": "ok",
    "ioc-extract": "ok",
    "deobfuscation": "ok",
    "format-analysis": "skipped",
    "archive-extract": "skipped",
    "document-analysis": "skipped",
    "sandbox": "skipped",
}
CHECKPOINTS = [("queued", 0), *(("running", n) for n in range(5, 10)), ("done", 9), ("done", 9)]


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def mac(key, data):
    return hmac.digest(key, data, "sha256").hex()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_digest(tree):
    """Identify the exact Python and rules inputs even for an uncommitted candidate."""
    files = {}
    for folder, pattern in [("worker/src", "*.py"), ("backend/src", "*.py"), ("worker/rules", "*")]:
        paths = [p for p in (tree / folder).rglob(pattern) if p.is_file()]
        require(paths, f"Missing inputs in {tree / folder}")
        files.update({str(p.relative_to(tree)): digest(p.read_bytes()) for p in paths})
    return digest(compact(files))


class LocalS3(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler dispatch
        key = urlsplit(self.path).path.lstrip("/")
        objects = self.server.objects
        method = self.command
        body = b""
        if method == "PUT":
            length = int(self.headers.get("Content-Length", "-1"))
            if not key.startswith("result/") or not 0 <= length <= 2_000_000:
                self.send_error(400)
                return
            body = self.rfile.read(length)
        elif key not in objects:
            self.send_error(404)
            return

        time.sleep(DELAY_MS / 1000)
        self.server.events.append((method, key, body, time.time_ns() // 1_000_000))
        response = b""
        if method == "GET":
            response = objects[key]
        elif method == "DELETE":
            del objects[key]
        else:
            objects[key] = body
        self.send_response(204 if method == "DELETE" else 200)
        if method == "PUT":
            self.send_header("ETag", f'"{digest(body)[:32]}"')
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    do_PUT = do_DELETE = do_GET  # noqa: N815


def verify(events, manifest, dispatch, key):
    """Replay the writes after timing so validation does not add to the delay."""
    root, attempt = manifest["root_job_id"], manifest["attempt_id"]
    prefix = f"reports/{root}/{attempt}/{dispatch}/"
    fingerprint = digest(compact(manifest))
    counts, revisions, checkpoints = Counter(), {}, []
    written = published_ms = 0
    status = alias = None
    for method, path, body, received in events:
        category = path.split("/")[1]
        if category == "reports":
            category = "report_alias" if path == "result/" + manifest["report_key"] else "revision"
        counts[f"{method}_{category}"] += 1
        if method != "PUT":
            continue
        written += len(body)
        if category == "checkpoints":
            document = json.loads(body)
            signature = document.pop("checkpoint_hmac")
            require(signature == mac(key, compact(document)), "Invalid checkpoint HMAC")
            require(
                path == f"result/checkpoints/{root}/{attempt}.json"
                and document["manifest_sha256"] == fingerprint,
                "Wrong checkpoint scope",
            )
            artifact = document["artifacts"][root]
            steps = [(r["stage_name"], r["status"]) for r in artifact["stage_results"]]
            require(steps == list(STAGES.items())[: len(steps)], "Invalid saved stages")
            checkpoints.append((artifact["status"], len(steps)))
        elif category == "report_alias":
            alias = body
        elif category == "revision":
            name = path.removeprefix("result/")
            revision = json.loads(body)["report_revision"]
            require(
                name == f"{prefix}{revision}.json" and name not in revisions, "Invalid revision"
            )
            require(alias == body, "Report alias and immutable revision differ")
            revisions[name] = body
        elif category == "statuses":
            envelope = json.loads(body)
            require(
                envelope["hmac_sha256"] == mac(key, envelope["payload"].encode()),
                "Invalid status HMAC",
            )
            status = json.loads(envelope["payload"])
            require(
                path == f"result/statuses/{root}/{dispatch}.json"
                and status["job_id"] == root
                and status["attempt_id"] == attempt
                and status["dispatch_id"] == dispatch
                and status["sequence"] == 1
                and status["manifest_sha256"] == fingerprint,
                "Wrong status scope",
            )
            if status["report_key"]:
                require(
                    digest(revisions[status["report_key"]]) == status["report_sha256"],
                    "Status did not select an existing revision by digest",
                )
            published_ms = received

    require(checkpoints == CHECKPOINTS, "Missing or changed checkpoints")
    require(status and status["status"] == "done", "Missing signed completion")
    require(alias == revisions[status["report_key"]], "Wrong terminal revision")
    report = json.loads(alias)
    require(
        report["job_id"] == root
        and report["file"]["sha256"] == digest(PAYLOAD)
        and report["report_complete"]
        and report["score"] == 0
        and report["verdict"] == "clean"
        and report["analysis"]["static"]["status"]
        == report["batch_analysis"]["status"]
        == "complete",
        "Unexpected root report",
    )
    require(
        [(s["stage_name"], s["status"]) for s in report["stages"]] == list(STAGES.items()),
        "Unexpected final stages",
    )
    clam, yara = report["stages"][1:3]
    timing = status["timing"]
    profile = timing["profile"]
    operations = profile["operations"]
    for category, operation in (
        ("checkpoints", "checkpoint_put"),
        ("artifacts", "artifact_put"),
        ("statuses", "status_put"),
        ("report_alias", "report_put"),
        ("revision", "revision_put"),
    ):
        # The terminal PUT cannot include its own duration.
        require(
            counts[f"PUT_{category}"]
            == operations.get(operation, {}).get("count", 0) + (category == "statuses"),
            "Signed operation counts disagree with HTTP",
        )
    fixed = {
        "requests": dict(counts),
        "total_puts": sum(n for k, n in counts.items() if k.startswith("PUT_")),
        "final_report_revision": report["report_revision"],
        "clamav": clam["tool_version"],
        "yara": yara["tool_version"],
        "yara_rules_sha256": yara["rules_version"],
    }
    metrics = {
        "entry_to_terminal_ms": published_ms - timing["worker_entered_at_ms"],
        "scan_to_save_ms": (
            timing["final_report_started_at_ms"] - timing["first_stage_started_at_ms"]
        ),
        "save_ms": timing["final_report_saved_at_ms"] - timing["final_report_started_at_ms"],
        "put_payload_bytes": written,
        "startup_import_us": profile["startup_import_us"],
    }
    return fixed, metrics, operations


def iteration(
    tree,
    args,
    *,
    root_id=None,
    pythonpath=None,
    yara_rules_path=None,
    max_database_age_seconds=None,
):
    """Run one checkout, or the installed image in its per-request working directory."""
    root = str(uuid4()) if root_id is None else root_id
    attempt, dispatch = str(uuid4()), str(uuid4())
    manifest_key = f"manifests/{root}/{attempt}.json"
    source_key = f"uploads/{root}/source"
    status_key = f"statuses/{root}/{dispatch}.json"
    control_key = f"controls/{root}/{dispatch}.json"
    report_key = f"reports/{root}/{attempt}.json"
    manifest = {
        "manifest_version": 1,
        "root_job_id": root,
        "attempt_id": attempt,
        "source": {
            "key": source_key,
            "size": len(PAYLOAD),
            "sha256": digest(PAYLOAD),
            "filename": "ux03-local.txt",
        },
        "report_key": report_key,
    }
    control = {
        "control_version": 1,
        "manifest_sha256": digest(compact(manifest)),
        "checkpoint_key": f"checkpoints/{root}/{attempt}.json",
        "resume": False,
        "passwords": {},
        "password_attempts_by_artifact": {},
        "password_attempt_limit": 3,
        "password_attempts_scope": "artifact",
        "status_key": status_key,
        "dispatch_id": dispatch,
        "sequence": 1,
        "expires_at": int(time.time() * 1000) + 86400000,
    }
    key = secrets.token_bytes(32)
    sealed = {"payload": compact(control).decode(), "hmac_sha256": mac(key, compact(control))}
    parent = Path.cwd() if tree is None else None
    with tempfile.TemporaryDirectory(dir=parent) as tmp, ThreadingHTTPServer(
        ("127.0.0.1", 0), LocalS3
    ) as server:
        directory = Path(tmp)
        creds, signing = directory / "local.json", directory / "mac"
        creds.write_bytes(
            compact({"access_key_id": "fixture", "secret_access_key": secrets.token_hex(32)})
        )
        signing.write_text(key.hex())
        server.objects = {
            "upload/" + manifest_key: compact(manifest),
            "upload/" + source_key: PAYLOAD,
            "result/" + control_key: compact(sealed),
        }
        server.events = []
        # Do not inherit proxy, credentials or endpoint settings from the operator.
        env = {
            "PATH": os.environ["PATH"],
            "HOME": tmp,
            "PYTHONPATH": pythonpath or f"{tree}/worker/src:{tree}/backend/src",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONHASHSEED": "0",
            "LANG": "C.UTF-8",
            "SANDBOX_ENABLED": "false",
            "CLAMAV_MODE": "cli",
            "CLAMAV_CLI_PATH": str(args.clamscan),
            "CLAMAV_DATABASE_PATH": str(args.clamav_db),
            "YARA_RULES_PATH": str(yara_rules_path or tree / "worker/rules"),
            "MALSCAN_ROOT_JOB_ID": root,
            "MALSCAN_ATTEMPT_ID": attempt,
            "MALSCAN_DISPATCH_ID": dispatch,
            "MALSCAN_SEQUENCE": "1",
            "MALSCAN_R2_ENDPOINT": f"http://127.0.0.1:{server.server_port}",
            "MALSCAN_R2_READ_SECRET_FILE": str(creds),
            "MALSCAN_R2_RESULT_SECRET_FILE": str(creds),
            "MALSCAN_HMAC_SECRET_FILE": str(signing),
            "MALSCAN_UPLOAD_BUCKET": "upload",
            "MALSCAN_RESULT_BUCKET": "result",
            "MALSCAN_MANIFEST_KEY": manifest_key,
            "MALSCAN_CONTROL_KEY": control_key,
            "MALSCAN_STATUS_KEY": status_key,
            "MALSCAN_REPORT_KEY": report_key,
            "MALSCAN_STATE_DIR": str(directory / "state"),
        }
        if tree is None:
            env["TMPDIR"] = tmp
        if max_database_age_seconds is not None:
            env["CLAMAV_MAX_DATABASE_AGE_SECONDS"] = str(max_database_age_seconds)
        if args.library_path:
            env["LD_LIBRARY_PATH"] = str(args.library_path)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            start = time.monotonic_ns()
            with subprocess.Popen(
                [args.python, "-m", "malscan_worker.runtime.cloud_entrypoint"],
                env=env,
                cwd=directory,
                stdout=subprocess.DEVNULL,
            ) as worker:
                _, code, usage = os.wait4(worker.pid, 0)
                wall_ms = (time.monotonic_ns() - start) / 1e6
                worker.returncode = os.waitstatus_to_exitcode(code)
        finally:
            server.shutdown()
            thread.join()
        require(worker.returncode == 0, "Worker failed. Check Python and ClamAV dependencies.")
        fixed, metrics, operations = verify(server.events, manifest, dispatch, key)
        metrics.update(
            wall_ms=round(wall_ms, 3),
            peak_rss_kib=usage.ru_maxrss,
            cpu_ms=round((usage.ru_utime + usage.ru_stime) * 1000, 3),
        )
        return fixed, metrics, operations


def summarize(samples):
    fixed, metrics, operations = zip(*samples, strict=True)
    require(all(x == fixed[0] for x in fixed), "Request counts or versions changed between pairs")
    measurements = {name: [row[name] for row in metrics] for name in metrics[0]}
    profile = {}
    for name, item in operations[0].items():
        require(
            all(
                row.keys() == operations[0].keys() and row[name]["count"] == item["count"]
                for row in operations
            ),
            "Operation counts changed between pairs",
        )
        profile[name] = {
            "count": item["count"],
            "total_us": statistics.median(row[name]["total_us"] for row in operations),
        }
    return {
        "per_run": fixed[0],
        "measurements_in_pair_order": measurements,
        "medians": {k: statistics.median(v) for k, v in measurements.items()},
        "median_operations": profile,
    }


def benchmark(args):
    trees = {"baseline": args.baseline, "candidate": args.candidate}
    fingerprints = {name: source_digest(tree) for name, tree in trees.items()}
    samples = {name: [] for name in trees}
    order = []
    for tree in trees.values():
        iteration(tree, args)
    for pair in range(args.pairs):
        names = list(trees)
        if pair % 2:
            names.reverse()
        order.append(names[0] + " first")
        for name in names:
            sample = iteration(trees[name], args)
            samples[name].append(sample)
            print(
                name,
                pair + 1,
                sample[0]["total_puts"],
                "PUTs",
                sample[1]["wall_ms"],
                "ms",
                flush=True,
            )
    results = {name: summarize(series) for name, series in samples.items()}
    require(
        fingerprints == {name: source_digest(tree) for name, tree in trees.items()},
        "Source changed during run",
    )
    for field in ("clamav", "yara", "yara_rules_sha256"):
        require(
            results["baseline"]["per_run"][field] == results["candidate"]["per_run"][field],
            "Engine mismatch",
        )
    return {
        "schema_version": 1,
        "checklist_id": "UX-04",
        "scope": (
            "Local Linux CLI and loopback S3 only. "
            "No platform startup, production signatures, R2 or billing."
        ),
        "input": {"name": "ux03-local.txt", "size_bytes": len(PAYLOAD), "sha256": digest(PAYLOAD)},
        "method": {
            "python": subprocess.check_output([args.python, "--version"], text=True).strip(),
            "clamav_db": "One non-matching local.hdb signature",
            "object_request_delay_ms": DELAY_MS,
            "excluded_warmup_per_build": 1,
            "pairs": args.pairs,
            "order": order,
            "resources": (
                "Linux wait4 peak RSS and user + system CPU. " "Wall from process creation to exit."
            ),
            "terminal": (
                "Store receives signed status after injected delay. "
                "Profile excludes this final PUT."
            ),
        },
        "source_sha256": fingerprints,
        "verified_in_every_run": {
            "signed_checkpoints": CHECKPOINTS,
            "signed_status_and_selected_revision": True,
            "report_complete": True,
            "static": "complete",
            "batch": "complete",
            "verdict": "clean",
            "score": 0,
            "stages": STAGES,
        },
        "comparison": results,
    }


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )

    def path(value):
        # Preserve virtualenv interpreter symlinks.
        return Path(value).absolute()

    parser.add_argument("--baseline", type=path, required=True, help="UX-03 source tree")
    parser.add_argument(
        "--candidate",
        type=path,
        default=Path(__file__).resolve().parents[2],
        help="Defaults to this checkout",
    )
    parser.add_argument(
        "--python",
        type=path,
        default=sys.executable,
        help="Worker interpreter, defaults to current Python",
    )
    parser.add_argument(
        "--clamscan", type=path, required=True, help="Installed ClamAV CLI executable"
    )
    parser.add_argument(
        "--clamav-db",
        type=path,
        help="Directory containing only the UX-03 local.hdb test signature",
    )
    parser.add_argument(
        "--library-path", type=path, help="Optional LD_LIBRARY_PATH directory for unpacked ClamAV"
    )
    parser.add_argument(
        "--pairs", type=int, default=5, help="Measured pairs after one warmup each (default 5)"
    )
    parser.add_argument("--output", type=Path, required=True, help="Sanitized JSON evidence")
    args = parser.parse_args()
    if sys.platform != "linux" or args.pairs < 1:
        parser.error("Linux wait4 and at least one measured pair are required")
    with tempfile.TemporaryDirectory() as tmp:
        if args.clamav_db is None:
            args.clamav_db = Path(tmp)
            (args.clamav_db / "local.hdb").write_bytes(STUB)
        db = args.clamav_db / "local.hdb"
        if (
            not args.clamav_db.is_dir()
            or list(args.clamav_db.iterdir()) != [db]
            or db.read_bytes() != STUB
        ):
            parser.error(
                "Expected only the UX-03 local.hdb fixture. "
                "Omit --clamav-db to create it temporarily."
            )
        result = benchmark(args)
        args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
