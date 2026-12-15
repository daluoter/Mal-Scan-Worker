"""One fixed, offline scan per Job or authenticated HTTP invocation. Linux only."""

from contextlib import suppress
import ctypes
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import results

BOOT = time.monotonic_ns()
INSTANCE = secrets.token_hex(16)
TMP = Path("/tmp")
CHILD = Path(__file__).with_name("scan.py")
LIMIT = 8192
TIMEOUT = 180
PR_SET_CHILD_SUBREAPER = 36


def stop_group(child):
    # Give the worker's cancellation handler a chance to clean up ClamAV.
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(child.pid, sig)
        except ProcessLookupError:
            break
        # A worker may outlive its immediate parent, so check the group again.
        with suppress(subprocess.TimeoutExpired):
            child.wait(timeout=3)


def no_children():
    # We are the only process spawner. As Linux subreaper we also inherit
    # orphaned grandchildren even if they started new sessions (e.g. clamscan).
    try:
        os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        return
    raise RuntimeError("Unexpected descendant")


def scan():
    root = str(uuid.uuid4())
    batch = TMP / root  # the worker's separate, per-root workspace
    if os.path.lexists(batch):
        raise RuntimeError("Workspace collision")
    try:
        with tempfile.TemporaryDirectory(prefix="ux04e-", dir=TMP) as work:
            env = {
                "UX04E_ROOT": root,
                "HOME": work,
                "TMPDIR": work,
                "PATH": "/app/.venv/bin:/usr/local/bin:/usr/bin:/bin",
                "PYTHONPATH": "/app/src",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONHASHSEED": "0",
                "LANG": "C.UTF-8",
            }
            with tempfile.TemporaryFile(dir=work) as output:
                child = subprocess.Popen(
                    [sys.executable, "-B", str(CHILD)],
                    env=env,
                    cwd=work,
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    stdout=output,
                )
                try:
                    if child.wait(timeout=TIMEOUT) != 0:
                        raise RuntimeError("Scan failed")
                    no_children()
                    output.seek(0)
                    raw = output.read(LIMIT + 1)
                    if len(raw) > LIMIT:
                        raise ValueError("Result too large")
                    data = json.loads(raw)
                except BaseException:
                    stop_group(child)
                    raise
    finally:
        if os.path.lexists(batch):
            shutil.rmtree(batch)
    if os.path.lexists(work) or os.path.lexists(batch):
        raise RuntimeError("Workspace retained")
    return data


def measure(ordinal):
    start = time.monotonic_ns()
    trial = secrets.token_hex(16)
    data = scan()
    result = dict(
        scope="ux04e_fixed_scan",
        success=True,
        trial=trial,
        instance=INSTANCE,
        ordinal=ordinal,
        age_ms=(start - BOOT) // 1_000_000,
        handler_us=(time.monotonic_ns() - start) // 1000,
        workspace_clean=True,
        scan=data,
    )
    results.validate_response(result)
    return json.dumps(result, separators=(",", ":")).encode("ascii")


def abort(*_):
    # A failed worker, timeout, or uncertain cleanup retires the container.
    # Do not let a Cloud Run request timeout release it for a second scan.
    os._exit(1)


class TrialHandler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *_):
        pass

    def send_error(self, code, *args):
        self.reply(code)

    def reply(self, code, body=b""):
        self.close_connection = True
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):  # noqa: N802
        if (
            self.requestline.split()[1] != "/trial"
            or self.headers.get_all("Content-Length") != ["0"]
            or "Transfer-Encoding" in self.headers
            or "Expect" in self.headers
        ):
            return self.reply(400)
        if not self.server.busy.acquire(blocking=False):
            return self.reply(409)
        try:
            self.server.ordinal += 1
            try:
                payload = measure(self.server.ordinal)
            except BaseException:
                abort()
            self.reply(200, payload)
        finally:
            self.server.busy.release()


class Server(ThreadingHTTPServer):
    def __init__(self, address):
        self.busy = threading.Lock()
        self.ordinal = 0
        super().__init__(address, TrialHandler)

    def handle_error(self, request, client_address):
        # In particular do not log raw HTTP requests or authorization headers.
        pass


def main():
    os.umask(0o077)
    signal.signal(signal.SIGTERM, abort)
    signal.signal(signal.SIGINT, abort)
    if os.geteuid() != 10001 or ctypes.CDLL(None).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise RuntimeError("Need unprivileged Linux subreaper")
    job, service = os.getenv("CLOUD_RUN_JOB", ""), os.getenv("K_SERVICE", "")
    if re.fullmatch("ux04e-job-[a-f0-9]{16}", job) and not service:
        print(measure(1).decode("ascii"), flush=True)
    elif re.fullmatch("ux04e-(zero|warm)-[a-f0-9]{16}", service) and not job:
        with Server(("0.0.0.0", int(os.environ["PORT"]))) as server:
            server.serve_forever()
    else:
        raise ValueError("Invalid lab environment")


if __name__ == "__main__":
    try:
        main()
    except BaseException:
        abort()
