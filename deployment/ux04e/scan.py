"""One fixed UX-04E scan inside the experiment image. No arguments or input stream."""

import importlib.util
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

from results import validate_scan

DATABASE = Path("/var/lib/clamav")
ALLOWED_ENV = {
    "UX04E_ROOT",
    "PATH",
    "HOME",
    "TMPDIR",
    "PYTHONPATH",
    "LANG",
    "LC_CTYPE",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONHASHSEED",
}


def request_root():
    """Only the supervisor chooses the root and creates its private workspace."""
    cwd = Path.cwd()
    root = os.environ["UX04E_ROOT"]
    parsed = UUID(root)
    if (
        len(sys.argv) != 1
        or parsed.version != 4
        or str(parsed) != root
        or not ALLOWED_ENV.issuperset(os.environ)
        or os.environ["PATH"] != "/app/.venv/bin:/usr/local/bin:/usr/bin:/bin"
        or os.environ["PYTHONPATH"] != "/app/src"
        or cwd.parent != Path("/tmp")
        or not cwd.name.startswith("ux04e-")
        or os.environ["TMPDIR"] != str(cwd)
        or os.environ["HOME"] != str(cwd)
    ):
        raise ValueError("Unexpected scan context")
    return root


def load_benchmark():
    # The image copies the exact historical harness beside this script.
    path = Path(__file__).with_name("benchmark-ux04.py")
    spec = importlib.util.spec_from_file_location("ux04_benchmark", path)
    benchmark = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(benchmark)
    return benchmark


def scan():
    root = request_root()
    benchmark = load_benchmark()
    if benchmark.PAYLOAD != b"Hello world!\n" or benchmark.DELAY_MS != 30:
        raise ValueError("Unexpected benchmark fixture")
    # The cloud-job build verifies signatures. The worker enforces daily.cvd age.
    for name in ("main", "daily", "bytecode"):
        if not (DATABASE / f"{name}.cvd").is_file():
            raise ValueError("Missing signed database")
    args = SimpleNamespace(
        python="/app/.venv/bin/python",
        clamscan="/usr/bin/clamscan",
        clamav_db=DATABASE,
        library_path=None,
    )
    # iteration() starts the real one-shot entry point, then verifies signed
    # checkpoints, status, report digests, stage results and HTTP write counts.
    fixed, metrics, operations = benchmark.iteration(
        None,
        args,
        root_id=root,
        pythonpath="/app/src",
        yara_rules_path="/etc/yara/rules",
        max_database_age_seconds=604800,
    )
    requests = fixed["requests"]
    if (
        requests["PUT_revision"] != requests["PUT_report_alias"]
        or requests["PUT_revision"] != fixed["final_report_revision"]
        or any(
            operations[name]["count"] != 1
            for name in ("pipeline_import", "clamav_cli", "clamav_startup", "clamav_version")
        )
        or operations["clamav_startup"]["total_us"] > operations["clamav_cli"]["total_us"]
        or operations["yara_compile"]["count"] < 1
    ):
        raise ValueError("Unexpected worker profile")
    result = {
        "stages": len(benchmark.STAGES),
        "checkpoints": requests["PUT_checkpoints"],
        "puts": fixed["total_puts"],
        "revisions": requests["PUT_revision"],
        "clamav": fixed["clamav"],
        "yara": fixed["yara"],
        "yara_rules_sha256": fixed["yara_rules_sha256"],
        "worker_us": round(metrics["wall_ms"] * 1000),
        "startup_import_us": metrics["startup_import_us"],
        "pipeline_import_us": operations["pipeline_import"]["total_us"],
        "clamav_startup_us": operations["clamav_startup"]["total_us"],
        "peak_rss_kib": metrics["peak_rss_kib"],
    }
    validate_scan(result)
    return result


if __name__ == "__main__":
    # Silence inherited worker diagnostics and HTTP handler exceptions as well.
    with open(os.devnull, "w") as sink:
        os.dup2(sink.fileno(), 2)
    try:
        print(json.dumps(scan(), separators=(",", ":"), allow_nan=False))
    except Exception:
        sys.exit(1)
