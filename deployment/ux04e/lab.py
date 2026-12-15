"""Opt-in UX-04E lab. Only build and run start billable work. See the runbook."""

import argparse
import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import cloud
import results
import trials

ROOT = Path(__file__).resolve().parents[2]
INPUTS = (
    ".dockerignore",
    "worker/Dockerfile",
    "worker/pyproject.toml",
    "worker/poetry.lock",
    "worker/src",
    "worker/rules",
    "backend/pyproject.toml",
    "backend/src/malscan/__init__.py",
    "backend/src/malscan/analysis_contract.py",
    "backend/src/malscan/artifact_references.py",
    "backend/src/malscan/report_explainability.py",
    "backend/src/malscan/scoring",
    "deployment/acceptance/benchmark-ux04.py",
    "deployment/ux04e/Dockerfile",
    "deployment/ux04e/runner.py",
    "deployment/ux04e/scan.py",
    "deployment/ux04e/results.py",
    "deployment/ux04e/cloudbuild.yaml",
)


def save(path, obj):
    # Atomic, private journal, persisted before any resource creation.
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        json.dump(obj, out, indent=2, allow_nan=False)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def read(path):
    return json.loads(path.read_text())


def git(*args):
    return (
        subprocess.check_output(["git", *args], cwd=ROOT, stderr=subprocess.PIPE).decode().strip()
    )


def checkout():
    if git("status", "--porcelain", "--", *INPUTS, "deployment/ux04e"):
        raise ValueError("Use a clean checkout")
    return git("rev-parse", "HEAD")


def stage(directory, commit):
    # Build from one immutable Git tree, never a Cloud Shell working directory.
    with tempfile.TemporaryFile() as output:
        subprocess.run(
            ["git", "archive", commit, "--", *INPUTS],
            stdout=output,
            cwd=ROOT,
            stderr=subprocess.PIPE,
            check=True,
        )
        output.seek(0)
        with tarfile.open(fileobj=output) as archive:
            if any(not (entry.isfile() or entry.isdir()) for entry in archive):
                raise ValueError("Unexpected build inputs")
            archive.extractall(directory, filter="data")


def repository(project):
    return f"{cloud.REGION}-docker.pkg.dev/{project}/ux04e/runner"


def build(project, state):
    commit = checkout()
    release = "ux04e-" + secrets.token_hex(8)
    lab = cloud.Lab(project, repository(project) + "@sha256:" + "0" * 64, release[6:])
    state.mkdir(mode=0o700)
    lab.preflight()
    receipt = dict(project=project, release=release, commit=commit)
    save(state / "submission.json", receipt)
    print(
        f"Cloud Build release {release}. If interrupted, check its status before any new build.",
        flush=True,
    )
    with tempfile.TemporaryDirectory() as directory:
        stage(directory, commit)
        config = Path(directory) / "deployment/ux04e/cloudbuild.yaml"
        command = [
            "gcloud",
            "builds",
            "submit",
            directory,
            "--project=" + project,
            "--region=" + cloud.REGION,
            "--config=" + str(config),
            "--substitutions=_RELEASE=" + release,
            "--quiet",
            "--suppress-logs",
            "--format=json",
        ]
        raw = subprocess.run(command, cwd=directory, check=True, timeout=1800, capture_output=True)
    info = json.loads(raw.stdout)
    (published,) = info["results"]["images"]
    if (
        info["projectId"] != project
        or info["status"] != "SUCCESS"
        or published["name"] != repository(project) + ":" + release
    ):
        raise ValueError("Unexpected Cloud Build result")
    image = repository(project) + "@" + published["digest"]
    cloud.Lab(project, image, release[6:])
    save(state / "build.json", dict(receipt, image=image, build_id=info["id"]))
    print("Build and offline controls passed. Image digest", published["digest"])


def load_lab(project, state):
    receipt = read(state / "build.json")
    if receipt["project"] != project or not re.fullmatch("ux04e-[0-9a-f]{16}", receipt["release"]):
        raise ValueError("Wrong lab receipt")
    return cloud.Lab(project, receipt["image"], receipt["release"][6:]), receipt["commit"]


def cleanup(lab, state):
    pending = state / "pending.json"
    if pending.exists():
        record = read(pending)
        mode = record["mode"]
        print("Checking cleanup for", lab.name(mode), flush=True)
        lab.delete(mode, expected_uid=record.get("uid"))
        pending.unlink()
    print("No pending Cloud Run resources in this journal.", flush=True)


def run_mode(lab, state, mode, samples):
    pending = state / "pending.json"
    print("Creating", lab.name(mode), flush=True)
    save(pending, {"mode": mode})
    try:
        lab.create(mode)
    except cloud.CloudError as error:
        # create() cleans up accepted failures itself. On an ambiguous response
        # retain the journal for explicit cleanup, never replay a failed delete.
        if error.status == 409:
            pending.unlink()
        raise
    try:
        save(pending, {"mode": mode, "uid": lab.uid(mode)})
        for order in (1, 2):
            sample = trials.measure(lab, mode, order)
            samples.append(sample)
            save(state / "samples.json", samples)
            print(mode, order, sample["elapsed_ms"], "ms", flush=True)
        lab.verify(mode)
    finally:
        cleanup(lab, state)


def report(lab, state, rates, monthly, commit):
    if (state / "pending.json").exists() or not (state / "verified").exists():
        raise ValueError("Missing verification or pending cleanup")
    samples = read(state / "samples.json")
    summary = results.summarize(samples, rates=rates, monthly=monthly)
    if summary["image_digest"] != lab.image.split("@")[1]:
        raise ValueError("Unexpected digest")
    if rates is not None:
        summary["cost_model"]["rates_usd"] = rates
    return dict(
        summary,
        application_commit=commit,
        cloud_run_cleanup=True,
        input_sha256=hashlib.sha256(b"Hello world!\n").hexdigest(),
        loopback_delay_ms=30,
        production_target_evaluated=False,
    )


def run(lab, state, warm, rates, monthly, commit):
    if commit != checkout() or (state / "pending.json").exists():
        raise ValueError("Use the original clean checkout and clear pending cleanup first")
    lab.preflight()
    # One run per build. Ambiguous submissions must never be replayed.
    (state / "started").touch(mode=0o600, exist_ok=False)
    samples = []
    for mode in ["job", "zero", "warm"] if warm else ["job", "zero"]:
        run_mode(lab, state, mode, samples)
        if mode != "job":
            results.summarize(samples)  # fail before starting the paid warm variant
    (state / "verified").touch(mode=0o600, exist_ok=False)
    save(state / "ux04e-summary.json", report(lab, state, rates, monthly, commit))
    print("Verified paired fixed scans. See ux04e-summary.json. Registry and build storage remain.")


def interrupted(*_):
    raise KeyboardInterrupt


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("plan", "build", "run", "cleanup", "report"):
        sub = commands.add_parser(name)
        sub.add_argument("--project", required=True)
        if name != "plan":
            sub.add_argument(
                "--state", required=True, type=Path, help="private path outside checkout"
            )
        if name in ("build", "run"):
            sub.add_argument("--allow-cost", required=True, action="store_true")
        if name in ("plan", "run", "report"):
            sub.add_argument("--monthly", type=int, default=40)
            sub.add_argument("--rates", type=Path)
            if name != "report":
                sub.add_argument(
                    "--include-warm", action="store_true", help="also measure paid min=1"
                )
    args = parser.parse_args(argv)
    project = args.project
    lab = cloud.Lab(project, repository(project) + "@sha256:" + "0" * 64, "0" * 16)
    if args.action in ("plan", "run", "report"):
        rates = read(args.rates) if args.rates else None
        results.validate_rates(rates, warm=getattr(args, "include_warm", False))
        results.validate_monthly(args.monthly)
    if args.action == "plan":
        print(
            json.dumps(
                dict(
                    offline=True,
                    project=project,
                    region=cloud.REGION,
                    runner=lab.account,
                    repository=repository(project),
                    monthly=args.monthly,
                    priced=rates is not None,
                    trials={"job": 2, "zero": 2, **({"warm": 2} if args.include_warm else {})},
                    vcpu=2,
                    gib=4,
                    concurrency=1,
                    timeout_seconds=240,
                ),
                indent=2,
            )
        )
        return
    state = args.state.resolve()
    if state.is_relative_to(ROOT):
        raise ValueError("Keep lab state outside the checkout")
    if args.action == "build":
        build(project, state)
        return
    if not state.is_dir() or state.stat().st_mode & 0o077 or state.stat().st_uid != os.getuid():
        raise ValueError("Use the original owner-private state directory")
    lab, commit = load_lab(project, state)
    if args.action == "cleanup":
        cleanup(lab, state)
    elif args.action == "report":
        print(json.dumps(report(lab, state, rates, args.monthly, commit), indent=2))
    else:
        run(lab, state, args.include_warm, rates, args.monthly, commit)


if __name__ == "__main__":
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, interrupted)
    try:
        main()
    except (KeyboardInterrupt, Exception) as error:
        # Never echo access tokens, user inputs, raw provider responses or logs.
        why = str(error) if isinstance(error, cloud.CloudError) else type(error).__name__
        print(
            f"Stopped ({why}). Check pending.json and the runbook before proceeding.",
            file=sys.stderr,
        )
        sys.exit(1)
