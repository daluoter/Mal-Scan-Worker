"""Build the F-05 demo ZIP from the synthetic fixtures in the 0413a27 checkout."""

import argparse
import hashlib
import io
import json
import runpy
import subprocess
import zipfile
from pathlib import Path


SOURCE_COMMIT = "0413a2721b5d92e3bfa5242f451a7dd0cccedb4a"
ZIP_SHA256 = "090cd2a29ffada5a97f287ff6bef8c578c4daa6b109d43ab8f02ba94ae01b633"
MEMBERS = (
    ("pe-resource-suspicious", "pe-resource-suspicious.exe"),
    ("lnk-relative", "lnk-relative.lnk"),
    ("script-js-literal", "script-js-literal.js"),
    ("script-ps-literal", "script-ps-literal.ps1"),
)


def build_zip(source: Path) -> bytes:
    git = ["git", "-C", str(source)]
    if subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip() != SOURCE_COMMIT:
        raise ValueError("The source checkout must be at " + SOURCE_COMMIT)
    subprocess.run(
        [
            *git, "diff", "--quiet", "HEAD", "--",
            "worker/quality/pe-lnk-script-v1.json",
            "worker/src/malscan_worker/quality/pe_fixtures.py",
            "worker/src/malscan_worker/quality/lnk_fixtures.py",
        ],
        check=True,
    )
    worker = source / "worker"
    recipes = worker / "src/malscan_worker/quality"
    manifest = json.loads((worker / "quality/pe-lnk-script-v1.json").read_text(encoding="utf-8"))
    builders = {
        "pe": runpy.run_path(str(recipes / "pe_fixtures.py"))["build_pe_fixture"],
        "lnk": runpy.run_path(str(recipes / "lnk_fixtures.py"))["build_lnk_fixture"],
    }
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for case, filename in MEMBERS:
            fixture = manifest["fixtures"][case]
            if fixture["kind"] == "text":
                payload = fixture["text"].encode("utf-8")
            else:
                payload = builders[fixture["kind"]](
                    fixture["profile"], recipe_version=fixture["recipe_version"]
                )
            if hashlib.sha256(payload).hexdigest() != fixture["sha256"]:
                raise ValueError(f"Fixture checksum mismatch: {case}")
            member = zipfile.ZipInfo(filename, (2020, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            member.compress_type = zipfile.ZIP_STORED
            archive.writestr(member, payload)
    return output.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True, help="Pinned repository directory")
    parser.add_argument("--output", type=Path, required=True, help="Path for f05-smoke.zip")
    args = parser.parse_args()
    payload = build_zip(args.source)
    digest = hashlib.sha256(payload).hexdigest()
    if digest != ZIP_SHA256:
        raise ValueError("Generated ZIP checksum differs from the fixed smoke fixture")
    try:
        output = args.output.open("xb")
    except FileExistsError:
        with args.output.open("rb") as existing:
            if existing.read(len(payload) + 1) != payload:
                raise SystemExit("The output already exists with different contents")
    else:
        with output:
            output.write(payload)
    print(f"{digest}  {args.output.name} ({len(payload)} bytes)")


if __name__ == "__main__":
    main()
