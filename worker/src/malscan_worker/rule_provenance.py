"""Load native YARA rules and check a local manifest without asserting authorship.

``verified`` means the local file hashes and native rule inventory agree with the
manifest. It does not authenticate an author, grant a license or measure accuracy.
Custom rule directories remain usable without a manifest and are marked unverified.
"""

import argparse
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yara

from malscan_worker.dispatch_metrics import measure

MANIFEST_NAME = "manifest.json"
SELECTION_NAME = "disabled-files.json"
VERIFICATION_SCOPE = "local_file_hashes_and_native_rule_inventory"


class RuleBundleError(ValueError):
    """A bundle cannot be loaded without dropping or ambiguously naming rules."""


class RuleSelectionError(RuleBundleError):
    """A configured rule exclusion cannot be applied as written."""


@dataclass(frozen=True)
class RuleBundle:
    """Native compiled rules, compatible content digest and checked metadata."""

    rules: Any
    rules_sha256: str | None
    provenance: dict[str, Any]
    rule_metadata: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)

    def match_provenance(self, namespace: str, rule: str) -> dict[str, Any]:
        """Return only checked rule metadata, or an explicit unverified marker."""
        metadata = self.rule_metadata.get((namespace, rule))
        if self.provenance["status"] != "verified" or metadata is None:
            return {
                "status": "unverified",
                "reason": self.provenance.get("reason", "rule_not_in_verified_inventory"),
                "ruleset_sha256": self.rules_sha256,
            }
        return {
            "status": "verified",
            "verification_scope": VERIFICATION_SCOPE,
            "ruleset_id": self.provenance["ruleset_id"],
            "ruleset_version": self.provenance["ruleset_version"],
            "ruleset_sha256": self.rules_sha256,
            "manifest_sha256": self.provenance["manifest_sha256"],
            "source": self.provenance["source"],
            "license": self.provenance["license"],
            **metadata,
        }


def _unverified(reason: str, **details: Any) -> dict[str, Any]:
    return {"status": "unverified", "reason": reason, **details}


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate selection key")
    return result


def _read_selection(directory: Path, available: set[str]) -> tuple[set[str], dict[str, Any]]:
    path = directory / SELECTION_NAME
    if not path.exists() and not path.is_symlink():
        return set(), {}
    try:
        raw = path.read_bytes()
        document = json.loads(raw, object_pairs_hook=_unique_keys)
        if (
            not isinstance(document, dict)
            or document.keys() != {"schema_version", "disabled_files"}
            or not isinstance(document["schema_version"], int)
            or isinstance(document["schema_version"], bool)
            or document["schema_version"] != 1
            or not isinstance(document["disabled_files"], list)
        ):
            raise ValueError("file selection schema")
        disabled: set[str] = set()
        for entry in document["disabled_files"]:
            if not isinstance(entry, dict) or entry.keys() != {"file", "reason"}:
                raise ValueError("file selection entry")
            name, reason = entry["file"], entry["reason"]
            if (
                not isinstance(name, str)
                or name not in available
                or name in disabled
                or not isinstance(reason, str)
                or not reason.strip()
            ):
                raise ValueError("file selection name or reason")
            disabled.add(name)
    except (OSError, ValueError) as error:
        raise RuleSelectionError("Invalid YARA file selection policy") from error
    return disabled, {
        "disabled_files": sorted(disabled),
        "selection_sha256": hashlib.sha256(raw).hexdigest(),
    }


def _verify_manifest(
    directory: Path, active_files: list[Path], contents: dict[str, bytes]
) -> tuple[dict[str, Any], dict[tuple[str, str], dict[str, Any]]]:
    """Verify metadata against the same file inventory used for compilation."""
    manifest_path = directory / MANIFEST_NAME
    if not manifest_path.exists():
        return _unverified("manifest_missing"), {}
    try:
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw)
        if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
            raise ValueError("manifest schema")
        for key in ("ruleset_id", "ruleset_version"):
            if not isinstance(manifest.get(key), str) or not manifest[key]:
                raise ValueError("manifest identity")
        for key in ("source", "license"):
            if not isinstance(manifest.get(key), dict) or not manifest[key]:
                raise ValueError("manifest attribution")
        records = manifest.get("files")
        if not isinstance(records, list) or not records:
            raise ValueError("manifest inventory")
        indexed: dict[str, dict[str, Any]] = {}
        for record in records:
            if not isinstance(record, dict):
                raise ValueError("manifest file")
            name = record.get("path")
            if not isinstance(name, str) or Path(name).name != name or name in indexed:
                raise ValueError("manifest path")
            indexed[name] = record
        if set(indexed) != set(contents):
            return _unverified("file_inventory_mismatch"), {}
        metadata: dict[tuple[str, str], dict[str, Any]] = {}
        hashes = {name: hashlib.sha256(raw).hexdigest() for name, raw in contents.items()}
        if any(record.get("sha256") != hashes[name] for name, record in indexed.items()):
            return _unverified("file_hash_mismatch"), {}
        for rule_file in active_files:
            record = indexed[rule_file.name]
            if record.get("namespace") != rule_file.stem:
                return _unverified("namespace_mismatch"), {}
            rule_records = record.get("rules")
            if not isinstance(rule_records, list) or not rule_records:
                raise ValueError("manifest rules")
            names: set[str] = set()
            for entry in rule_records:
                if not isinstance(entry, dict):
                    raise ValueError("manifest rule")
                name = entry.get("name")
                if not isinstance(name, str) or not name or name in names:
                    raise ValueError("manifest rule name")
                if entry.get("category") not in {"test", "heuristic", "context"}:
                    raise ValueError("manifest rule category")
                limitations = entry.get("limitations")
                if not isinstance(limitations, str) or not limitations:
                    raise ValueError("manifest rule limitations")
                names.add(name)
                metadata[(rule_file.stem, name)] = {
                    "file": rule_file.name,
                    "file_sha256": hashes[rule_file.name],
                    "category": entry["category"],
                    "limitations": limitations,
                }
            # Use the native parser rather than extracting rule names with a regex
            # that could mistake a comment/string for a rule declaration.
            with measure("yara_compile"):
                parsed = yara.compile(filepaths={rule_file.stem: str(rule_file)}, includes=False)
            if {rule.identifier for rule in parsed} != names:
                return _unverified("rule_inventory_mismatch"), {}
        return (
            {
                "status": "verified",
                "verification_scope": VERIFICATION_SCOPE,
                "ruleset_id": manifest["ruleset_id"],
                "ruleset_version": manifest["ruleset_version"],
                "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                "source": manifest["source"],
                "license": manifest["license"],
                "file_count": len(active_files),
                "rule_count": len(metadata),
            },
            metadata,
        )
    except (OSError, ValueError, TypeError, yara.Error):
        # Broken attribution must never prevent custom native rules from scanning
        # or silently turn into a verified attribution claim.
        return _unverified("manifest_invalid"), {}


def load_rule_bundle(directory: Path) -> RuleBundle:
    """Compile selected top-level rules and expose checked local provenance.

    Missing/empty directories or zero native rules return ``rules=None``. Syntax errors and
    namespace collisions raise; callers must report these as failed analysis.
    The rules digest deliberately preserves the existing filename/NUL/bytes format.
    No network, subprocess, configuration singleton or global cache is used.
    """
    if not directory.is_dir():
        return RuleBundle(None, None, _unverified("rules_directory_missing"))
    files = sorted([*directory.glob("*.yar"), *directory.glob("*.yara")])
    disabled, selection = _read_selection(directory, {rule_file.name for rule_file in files})
    if not files:
        return RuleBundle(None, None, _unverified("rules_missing", **selection))
    active_files = [rule_file for rule_file in files if rule_file.name not in disabled]
    if not active_files:
        return RuleBundle(None, None, _unverified("all_rule_files_disabled", **selection))
    namespaces = [rule_file.stem for rule_file in active_files]
    if len(namespaces) != len(set(namespaces)):
        raise RuleBundleError("YARA rule namespace collision between .yar/.yara files")
    contents = {rule_file.name: rule_file.read_bytes() for rule_file in files}
    digest = hashlib.sha256()
    for rule_file in active_files:
        digest.update(rule_file.name.encode())
        digest.update(b"\0")
        digest.update(contents[rule_file.name])
    # When exclusions apply, an include must not bring an excluded file back.
    with measure("yara_compile"):
        rules = yara.compile(
            filepaths={rule_file.stem: str(rule_file) for rule_file in active_files},
            includes=not disabled,
        )
    # Native YARA accepts comment-only and import-only sources. Successful
    # compilation without an actual rule is unavailable coverage, not a clean scan.
    if not list(rules):
        return RuleBundle(None, None, _unverified("rules_missing", **selection))
    provenance, metadata = _verify_manifest(directory, active_files, contents)
    # Files are normally immutable image/configuration input. If an operator
    # changes them during loading, fail rather than attaching a stale digest.
    if any(rule_file.read_bytes() != contents[rule_file.name] for rule_file in files):
        raise RuleBundleError("YARA rule files changed during loading")
    return RuleBundle(rules, digest.hexdigest(), {**provenance, **selection}, metadata)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check the local YARA rule inventory and selection."
    )
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        bundle = load_rule_bundle(args.directory)
    except RuleSelectionError:
        print(json.dumps(_unverified("invalid_rule_selection")))
        return 1
    except (OSError, RuleBundleError, yara.Error):
        print(json.dumps(_unverified("rule_bundle_load_failed")))
        return 1
    print(json.dumps({**bundle.provenance, "ruleset_sha256": bundle.rules_sha256}, indent=2))
    return 0 if bundle.rules is not None and bundle.provenance["status"] == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
