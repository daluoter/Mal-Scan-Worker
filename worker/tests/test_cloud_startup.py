"""The same static pipeline must load with only the Cloud Job dependencies."""

import os
import subprocess
import sys
from pathlib import Path

import tomllib

WORKER = Path(__file__).resolve().parents[1]


def test_cloud_imports_without_service_adapters() -> None:
    code = """
import sys
for module in (
    "aiohttp", "aio_pika", "asyncpg", "fastapi", "pyclamd", "sqlalchemy", "tenacity",
    "malscan.models", "malscan_worker.db", "malscan_worker.storage",
    "malscan_worker.sandbox.publisher", "malscan_worker.utils.submission",
):
    sys.modules[module] = None

from malscan_worker.runtime.cloud_entrypoint import execute_cloud
from malscan_worker.runtime.engine_controls import run_controls
from malscan_worker.pipeline import (
    PARALLEL_STAGES, FORMAT_ANALYSIS_STAGE, SEQUENTIAL_STAGES, execute_analysis_stages,
)
from malscan_worker.stages import yara_scan

assert "oletools" not in sys.modules
assert yara_scan._compiled_rules is not None
stages = [*PARALLEL_STAGES, FORMAT_ANALYSIS_STAGE, *SEQUENTIAL_STAGES]
assert [stage.name for stage in stages] == [
    "file-type", "clamav", "yara", "ioc-extract", "deobfuscation", "format-analysis",
    "archive-extract", "document-analysis", "sandbox",
]
"""
    env = dict(
        os.environ,
        YARA_RULES_PATH=str(WORKER / "rules"),
        CLAMAV_MODE="cli",
        SANDBOX_ENABLED="false",
    )
    subprocess.run([sys.executable, "-c", code], env=env, timeout=30, check=True)


def test_cloud_group_uses_shared_lock_without_service_stack() -> None:
    project = tomllib.loads((WORKER / "pyproject.toml").read_text())["tool"]["poetry"]
    group = project["group"]["cloud"]
    assert group["optional"] is True
    assert group["dependencies"].keys() <= project["dependencies"].keys()
    packages = tomllib.loads((WORKER / "poetry.lock").read_text())["package"]
    cloud = {p["name"] for p in packages if "cloud" in p["groups"]}
    assert cloud <= {p["name"] for p in packages if "main" in p["groups"]}
    assert {
        "yara-python",
        "py7zr",
        "rarfile",
        "pyzipper",
        "pefile",
        "lnkparse3",
        "pypdf",
        "oletools",
        "msoffcrypto-tool",
        "cryptography",
        "python-magic",
    } <= cloud
    assert cloud.isdisjoint(
        {
            "malscan-api",
            "fastapi",
            "asyncpg",
            "sqlalchemy",
            "aio-pika",
            "pyclamd",
            "aiohttp",
            "tenacity",
            "poetry",
        }
    )
