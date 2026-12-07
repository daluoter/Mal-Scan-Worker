"""Check a downloaded F-05 root report against the fixed local smoke ZIP."""

import argparse
import hashlib
import io
import json
import uuid
import zipfile
from pathlib import Path


ZIP_SHA256 = "090cd2a29ffada5a97f287ff6bef8c578c4daa6b109d43ab8f02ba94ae01b633"
NOTE = b"Fixture reader note.\n"
SCRIPT_METHODS = {
    "script-js-literal.js": ("javascript.atob", 19, 47),
    "script-ps-literal.ps1": ("powershell.from_base64_string", 37, 65),
}


class VerificationError(Exception):
    pass


def require(condition, label):
    if not condition:
        raise VerificationError(label)


def matches(record, expected):
    return all(key in record and record[key] == value for key, value in expected.items())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_coverage(report, stages):
    static = report["analysis"]["static"]
    require(static["status"] == "complete", "static_analysis_incomplete")
    for stage in stages:
        statuses = [row["status"] for row in static["stage_coverage"] if row["stage"] == stage]
        require(statuses == ["ok"], f"{stage}_coverage_incomplete")


def check_tree(tree, nodes, parent=None, seen=None):
    if seen is None:
        seen = set()
    artifact_id = tree["id"]
    node = nodes[artifact_id]
    require(artifact_id not in seen and node["parent_id"] == parent, "tree_parent_mismatch")
    seen.add(artifact_id)
    require(matches(tree, {"job_id": artifact_id, "depth": node["depth"],
                           "filename": node["original_filename"], "sha256": node["sha256"],
                           "size": node["size"]}), "tree_artifact_mismatch")
    for child in tree["children"]:
        check_tree(child, nodes, artifact_id, seen)
    return seen


def check_pe(analysis, content):
    require(analysis["analyzer"] == "pe", "pe_analyzer_missing")
    resource, = analysis["features"]["resources"]
    require(matches(resource, {
        "source": "pe.resource", "content_hint": "pe", "offset": 1152, "size": 1024,
        "type": 10, "name": "Demo", "language": 1033, "rva": 8320,
        "inspected_bytes": 1024, "inspected_sha256": digest(content[1152:2176]),
    }), "pe_resource_mismatch")
    require(any(row["type"] == "embedded_pe_resource" and row["evidence"] == resource
                for row in analysis["indicators"]), "pe_resource_indicator_missing")
    overlay, = analysis["features"]["overlay_regions"]
    require(matches(overlay, {
        "source": "pe.overlay", "content_hint": "zip", "offset": 2560, "size": 22,
        "inspected_bytes": 22, "inspected_sha256": digest(content[2560:2582]),
    }), "pe_overlay_mismatch")


def check_lnk(analysis):
    require(analysis["analyzer"] == "lnk", "lnk_analyzer_missing")
    features = analysis["features"]
    relative_path = r".\notes\reader.txt"
    require(features["relative_path"] == features["target_path"] == relative_path,
            "lnk_relative_path_mismatch")
    source = {"structure": "StringData", "field": "RelativePath", "offset": 100,
              "size": 36, "encoding": "utf-16le"}
    require(all(matches(features["field_sources"][key], source)
                for key in ("relative_path", "target_path")), "lnk_provenance_mismatch")


def check_script(node, nodes):
    method, start, end = SCRIPT_METHODS[node["original_filename"]]
    analysis = node["report"]["results"]["format_analysis"]
    derivation = analysis["features"]["script_derivation"]
    require(analysis["analyzer"] == "script" and derivation["status"] == "complete",
            "script_analysis_incomplete")
    item, = derivation["items"]
    output, = analysis["extracted_outputs"]
    source = f"script-derived/{method}/{start}-{end}"
    derived = {"source": source, "size": len(NOTE), "sha256": digest(NOTE),
               "analysis_state": "submitted", "filename": f"decoded-{start}.bin"}
    require(matches(item, {**derived, "method": method, "byte_start": start, "byte_end": end,
                           "char_start": start, "char_end": end, "parent_sha256": node["sha256"]}),
            "script_source_mismatch")
    child_id = item["artifact_id"]
    require(matches(output, {**derived, "artifact_id": child_id}), "script_output_mismatch")
    require(matches(nodes[child_id], {
        "parent_id": node["artifact_id"], "depth": 2, "extraction_source": "format-analysis",
        "origin_path": source, "sha256": digest(NOTE), "size": len(NOTE),
        "original_filename": derived["filename"],
    }), "decoded_child_mismatch")
    return child_id


def verify(sample_path, report_path, expected_job_id):
    require(sample_path.stat().st_size == 3333, "sample_size_mismatch")
    sample = sample_path.read_bytes()
    require(digest(sample) == ZIP_SHA256, "sample_checksum_mismatch")
    with zipfile.ZipFile(io.BytesIO(sample)) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}

    # The UI pretty-prints the JSON it downloads.
    require(report_path.stat().st_size <= 64 * 1024 * 1024, "report_too_large")
    report = json.loads(report_path.read_bytes())
    job_id = report["job_id"]
    require(job_id == str(uuid.UUID(job_id)), "invalid_root_job_id")
    require(expected_job_id is None or job_id == expected_job_id, "unexpected_root_job_id")
    require(report["report_complete"] is True and matches(report, {
        "root_artifact_id": job_id, "job_status": "done", "report_schema_version": "mswr-report-v3",
    }), "root_report_incomplete")
    require(matches(report["file"], {"original_filename": "f05-smoke.zip", "sha256": ZIP_SHA256,
                                     "size": len(sample)}), "root_file_mismatch")
    require(matches(report["batch_analysis"], {"status": "complete", "artifact_count": 7,
                                               "incomplete_artifacts": []}), "batch_incomplete")
    check_coverage(report, ("archive-extract", "clamav", "yara"))
    rows = report["artifacts"]
    nodes = {node["artifact_id"]: node for node in rows}
    require(len(rows) == len(nodes) == 7, "unexpected_artifacts")
    require(matches(nodes[job_id], {"depth": 0, "parent_id": None, "extraction_source": "upload",
                                    "sha256": ZIP_SHA256, "size": len(sample),
                                    "original_filename": "f05-smoke.zip"}), "root_node_mismatch")
    require(report["artifact_tree"]["id"] == job_id and
            check_tree(report["artifact_tree"], nodes) == set(nodes), "tree_coverage_mismatch")
    for artifact_id, node in nodes.items():
        require(node["root_id"] == job_id and node["status"] == "done", "artifact_incomplete")
        child_report = node["report"]
        require(child_report["job_id"] == artifact_id and matches(child_report["file"], {
            key: node[key] for key in ("original_filename", "size", "sha256")
        }), "artifact_report_mismatch")
        check_coverage(child_report, ("clamav", "yara"))

    direct = {n["original_filename"]: n for n in rows if n["parent_id"] == job_id}
    require(set(direct) == set(members), "archive_members_mismatch")
    for name, content in members.items():
        node = direct[name]
        require(matches(node, {"sha256": digest(content), "size": len(content), "depth": 1,
                               "extraction_source": "archive-extract"}), "archive_member_mismatch")
        check_coverage(node["report"], ("format-analysis",))
    pe = "pe-resource-suspicious.exe"
    check_pe(direct[pe]["report"]["results"]["format_analysis"], members[pe])
    check_lnk(direct["lnk-relative.lnk"]["report"]["results"]["format_analysis"])
    decoded = {check_script(direct[name], nodes) for name in SCRIPT_METHODS}
    require(len(decoded) == 2, "decoded_children_not_distinct")
    return {"scope": "f05_smoke_report", "report_verified": True, "job_id": job_id,
            "archive_members": len(direct), "decoded_children": len(decoded),
            "artifacts_with_clamav_and_yara": len(nodes)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sample", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--job-id", help="Expected root job ID from the Demo")
    args = parser.parse_args()
    try:
        result = verify(args.sample, args.report, args.job_id)
    except VerificationError as error:
        result = {"report_verified": False, "error": str(error)}
    except (AttributeError, OSError, KeyError, TypeError, ValueError, RecursionError):
        result = {"report_verified": False, "error": "invalid_input_or_report_structure"}
    print(json.dumps(result, indent=2))
    return 0 if result["report_verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
