"""Exercise filesystem, process and HTTP boundaries without a Cloud Run identity."""

import contextlib
import http.client
import os
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import runner


class WorkerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.script = self.folder / "fixture.py"
        for key, value in (("TMP", self.folder), ("CHILD", self.script)):
            active = patch.object(runner, key, value)
            active.start()
            self.addCleanup(active.stop)

    def test_private_workspaces_and_exact_environment(self):
        self.script.write_text(
            """
import json,os,pathlib
home = pathlib.Path.cwd()
assert str(home) == os.environ['HOME'] == os.environ['TMPDIR']
assert (home.stat().st_mode & 0o777) == 0o700
assert not {'K_SERVICE', 'MALSCAN_HMAC_SECRET_FILE', 'HTTP_PROXY'} & os.environ.keys()
batch = home.parent / os.environ['UX04E_ROOT']
batch.mkdir()
(batch / 'scratch').touch()
(home / 'temporary').touch()
assert not os.read(0,1)
print(json.dumps([str(batch), str(home)]))
"""
        )
        with patch.dict(
            os.environ, K_SERVICE="fake", MALSCAN_HMAC_SECRET_FILE="private", HTTP_PROXY="private"
        ):
            a = runner.scan()
            b = runner.scan()
        self.assertEqual(len(set(a + b)), 4)
        self.assertFalse(any(Path(p).exists() for p in a + b))

    def test_timeout_failure_and_invalid_output_leave_no_work(self):
        for body, failure in [
            ("import time; time.sleep(10)", subprocess.TimeoutExpired),
            ("raise SystemExit(1)", RuntimeError),
            ("print('x' * 8193)", ValueError),
            ("print('invalid')", ValueError),
        ]:
            self.script.write_text(body)
            with self.subTest(body=body), patch.object(runner, "TIMEOUT", 0.5):
                with self.assertRaises(failure):
                    runner.scan()
                self.assertEqual(list(self.folder.iterdir()), [self.script])
                runner.no_children()

    def test_workspace_collision_never_touches_unrelated_files(self):
        with patch.object(runner.uuid, "uuid4", return_value=self.script.name):
            self.script.write_text("existing file")
            with self.assertRaises(RuntimeError):
                runner.scan()
            self.assertEqual(self.script.read_text(), "existing file")

    def test_orphaned_process_is_not_eligible_for_reuse(self):
        with patch.object(os, "waitpid", return_value=(0, 0)), self.assertRaises(RuntimeError):
            runner.no_children()

    def test_unexpected_child_result_never_leaves_supervisor(self):
        with patch.object(runner, "scan", return_value={"other": "private"}):
            with self.assertRaises(ValueError):
                runner.measure(1)


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.server = self.stack.enter_context(runner.Server(("127.0.0.1", 0)))
        thread = threading.Thread(target=self.server.serve_forever, args=(0.02,))
        thread.start()
        self.stack.callback(thread.join)
        self.stack.callback(self.server.shutdown)
        self.measure = self.stack.enter_context(patch.object(runner, "measure", return_value=b"{}"))

    def call(self, path="/trial", body=b"", method="POST", headers=None):
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=3)
        with contextlib.closing(conn):
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            return response.status, response.read()

    def test_reject_input_before_scan(self):
        for args in (
            ("/trial?x=1",),
            ("/",),
            ("//trial",),
            ("/trial", b"x"),
            ("/trial", b"", "GET"),
            ("/trial", b"", "POST", {"Transfer-Encoding": "chunked"}),
        ):
            with self.subTest(args=args):
                status, body = self.call(*args)
                self.assertTrue(400 <= status < 600)
                self.assertFalse(body)
        self.measure.assert_not_called()

    def test_concurrent_trial_rejected_and_sequential_ordinals(self):
        with self.server.busy:
            self.assertEqual(self.call(), (409, b""))
        self.measure.assert_not_called()
        for n in (1, 2):
            self.assertEqual(self.call(), (200, b"{}"))
            self.measure.assert_called_with(n)

    def test_failed_scan_retires_instance(self):
        self.measure.side_effect = ValueError("Never echo")
        with patch.object(runner, "abort", side_effect=RuntimeError) as abort:
            with self.assertRaises(http.client.RemoteDisconnected):
                self.call()
            abort.assert_called_once()
