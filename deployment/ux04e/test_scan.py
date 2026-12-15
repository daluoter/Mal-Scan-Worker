"""Offline child checks. Set UX04E_TEST_CLAMSCAN for the optional real worker test."""

import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import chdir
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import scan

REPO = Path(__file__).resolve().parents[2]
ROOT = str(uuid4())
WORK = Path("/tmp/ux04e-example")
ENV = {
    "UX04E_ROOT": ROOT,
    "PATH": "/app/.venv/bin:/usr/local/bin:/usr/bin:/bin",
    "HOME": str(WORK),
    "TMPDIR": str(WORK),
    "PYTHONPATH": "/app/src",
    "LANG": "C.UTF-8",
    "PYTHONDONTWRITEBYTECODE": "1",
    "PYTHONHASHSEED": "0",
}
# Resolve the same sibling file that the Dockerfile places next to scan.py.
with patch.object(scan, "__file__", str(REPO / "deployment/acceptance/scan.py")):
    benchmark = scan.load_benchmark()


class ScanTests(unittest.TestCase):
    def test_only_supervisor_context(self):
        with (
            patch.object(sys, "argv", ["scan.py"]),
            patch.object(Path, "cwd", return_value=WORK),
            patch.dict(os.environ, ENV, clear=True),
        ):
            self.assertEqual(scan.request_root(), ROOT)
            for change in (
                {"UX04E_ROOT": ROOT.replace("-", "")},
                {"UX04E_ROOT": ROOT[:14] + "1" + ROOT[15:]},
                {"UX04E_ROOT": "../outside"},
                {"CLAMAV_DATABASE_PATH": "/tmp/custom"},
                {"MALSCAN_R2_ENDPOINT": "https://example.invalid"},
                {"HTTPS_PROXY": "https://example.invalid"},
                {"PATH": "/tmp"},
                {"PYTHONPATH": "/tmp"},
                {"TMPDIR": "/tmp"},
                {"HOME": "/tmp"},
            ):
                with self.subTest(change=change), patch.dict(os.environ, change):
                    with self.assertRaises(ValueError):
                        scan.request_root()

    def test_invalid_cli_is_silent(self):
        process = subprocess.run(
            [sys.executable, "-B", scan.__file__, "unexpected"],
            capture_output=True,
            env=ENV,
            timeout=10,
        )
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual((process.stdout, process.stderr), (b"", b""))

    def test_worker_command_is_private_fixed_and_uses_freshness_policy(self):
        with (
            tempfile.TemporaryDirectory() as work,
            chdir(work),
            patch.object(scan, "request_root", return_value=ROOT),
            patch.object(scan, "load_benchmark", return_value=benchmark),
            patch.object(Path, "is_file", return_value=True),
            patch.object(subprocess, "Popen", side_effect=OSError) as launch,
        ):
            with self.assertRaises(OSError):
                scan.scan()
            launch.assert_called_once()
            self.assertEqual(
                launch.call_args.args[0],
                ["/app/.venv/bin/python", "-m", "malscan_worker.runtime.cloud_entrypoint"],
            )
            env = launch.call_args.kwargs["env"]
            cwd = launch.call_args.kwargs["cwd"]
            self.assertEqual(cwd.parent, Path(work))
            self.assertEqual(env["TMPDIR"], str(cwd))
            self.assertEqual(env["HOME"], str(cwd))
            self.assertEqual(env["MALSCAN_ROOT_JOB_ID"], ROOT)
            self.assertRegex(env["MALSCAN_R2_ENDPOINT"], r"^http://127\.0\.0\.1:[0-9]+$")
            self.assertEqual(env["PYTHONPATH"], "/app/src")
            self.assertEqual(env["YARA_RULES_PATH"], "/etc/yara/rules")
            self.assertEqual(env["CLAMAV_MODE"], "cli")
            self.assertEqual(env["CLAMAV_CLI_PATH"], "/usr/bin/clamscan")
            self.assertEqual(env["CLAMAV_DATABASE_PATH"], "/var/lib/clamav")
            self.assertEqual(env["CLAMAV_MAX_DATABASE_AGE_SECONDS"], "604800")
            self.assertEqual(env["SANDBOX_ENABLED"], "false")
            self.assertNotIn("LD_LIBRARY_PATH", env)
            for name in ("HMAC", "R2_READ", "R2_RESULT"):
                self.assertEqual(Path(env[f"MALSCAN_{name}_SECRET_FILE"]).parent, cwd)
            self.assertFalse(cwd.exists())

    def test_reports_only_verified_metrics(self):
        fixed = {
            "requests": {"PUT_checkpoints": 8, "PUT_revision": 2, "PUT_report_alias": 2},
            "total_puts": 19,
            "final_report_revision": 2,
            "clamav": "ClamAV 1.4.6/28211/Mon Dec 14 06:24:55 2026",
            "yara": "4.5.4",
            "yara_rules_sha256": "a" * 64,
            "never_publish": ROOT,
        }
        metrics = {"wall_ms": 1054.321, "startup_import_us": 301, "peak_rss_kib": 80000}
        ops = {
            "pipeline_import": {"count": 1, "total_us": 201},
            "clamav_cli": {"count": 1, "total_us": 750},
            "clamav_startup": {"count": 1, "total_us": 700},
            "clamav_version": {"count": 1},
            "yara_compile": {"count": 6},
        }
        with (
            patch.object(scan, "request_root", return_value=ROOT),
            patch.object(scan, "load_benchmark", return_value=benchmark),
            patch.object(benchmark, "iteration", return_value=(fixed, metrics, ops)) as run,
            patch.object(Path, "is_file", return_value=False) as exists,
        ):
            with self.assertRaises(ValueError):
                scan.scan()
            run.assert_not_called()
            exists.return_value = True
            result = scan.scan()
            self.assertNotIn("never_publish", result)
            self.assertEqual(result["worker_us"], 1054321)
            self.assertEqual(result["clamav_startup_us"], 700)
            self.assertEqual(result["pipeline_import_us"], 201)
            for field, bad in (
                (fixed, {"total_puts": 18}),
                (fixed, {"final_report_revision": 3}),
                (fixed, {"clamav": "ClamAV 1.4.6"}),
                (ops["clamav_cli"], {"total_us": 650}),
                (ops["yara_compile"], {"count": 0}),
            ):
                with self.subTest(bad=bad), patch.dict(field, bad):
                    with self.assertRaises(ValueError):
                        scan.scan()
            with patch.object(benchmark, "PAYLOAD", b"other"), self.assertRaises(ValueError):
                scan.scan()

    @unittest.skipUnless(os.getenv("UX04E_TEST_CLAMSCAN"), "Requires worker venv and ClamAV CLI")
    def test_full_worker_and_rejection_of_missing_daily_database(self):
        # Local integration only. No test database path or freshness switch in scan.py.
        with tempfile.TemporaryDirectory() as work, chdir(work):
            db = Path(work) / "database"
            db.mkdir()
            (db / "local.hdb").write_bytes(benchmark.STUB)
            args = SimpleNamespace(
                python=sys.executable,
                clamscan=os.environ["UX04E_TEST_CLAMSCAN"],
                clamav_db=db,
                library_path=os.getenv("UX04E_TEST_LIBRARY_PATH"),
            )
            paths = {
                "pythonpath": f"{REPO}/worker/src:{REPO}/backend/src",
                "yara_rules_path": REPO / "worker/rules",
            }
            fixed, _, ops = benchmark.iteration(None, args, root_id=ROOT, **paths)
            self.assertEqual(fixed["total_puts"], 19)
            self.assertEqual(fixed["requests"]["PUT_checkpoints"], 8)
            self.assertEqual(fixed["final_report_revision"], 2)
            self.assertEqual(ops["clamav_startup"]["count"], 1)
            self.assertGreater(ops["yara_compile"]["count"], 0)
            with self.assertRaisesRegex(ValueError, "Invalid saved stages"):
                benchmark.iteration(
                    None, args, root_id=str(uuid4()), max_database_age_seconds=604800, **paths
                )
            self.assertEqual(list(Path(work).iterdir()), [db])
