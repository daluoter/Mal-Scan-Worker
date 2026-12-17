"""Offline fixtures for the shared-project, read-only prerequisite inventory."""

import contextlib
import io
import json
import subprocess
import unittest
from unittest.mock import patch

import prereqs

PROJECT = "malscan-v2-poc"
BUCKET = "gs://malscan-v2-poc-ux04e-source"
RUNNER = f"ux04e-runner@{PROJECT}.iam.gserviceaccount.com"
BUILDER = f"ux04e-builder@{PROJECT}.iam.gserviceaccount.com"
BUILD_MEMBER = f"serviceAccount:{BUILDER}"


def grant(role, member=BUILD_MEMBER):
    return {"etag": "tag", "bindings": [{"role": "roles/" + role, "members": [member]}]}


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.services = [
            {"state": "ENABLED", "config": {"name": name + ".googleapis.com"}}
            for name in prereqs.APIS
        ]
        self.repo = {
            "name": f"projects/{PROJECT}/locations/us-central1/repositories/ux04e",
            "format": "DOCKER",
            "mode": "STANDARD_REPOSITORY",
        }
        self.bucket = {
            "name": BUCKET[5:],
            "location": "US-CENTRAL1",
            "projectNumber": 1234,
            "iamConfiguration": {
                "uniformBucketLevelAccess": {"enabled": True},
                "publicAccessPrevention": "enforced",
            },
        }
        self.project = {"projectId": PROJECT, "projectNumber": "1234"}
        self.replies = {
            "services list --enabled": self.services,
            f"projects describe {PROJECT}": self.project,
            f"projects get-iam-policy {PROJECT}": grant("logging.logWriter"),
            "artifacts repositories describe ux04e --location=us-central1": self.repo,
            "artifacts repositories get-iam-policy ux04e --location=us-central1": grant(
                "artifactregistry.writer"
            ),
            f"artifacts repositories get-iam-policy {PROJECT} --location=us-central1": {
                "etag": "ACAB"
            },
            f"storage buckets describe {BUCKET} --raw": self.bucket,
            f"storage buckets get-iam-policy {BUCKET}": grant("storage.objectViewer"),
        }
        for email in (RUNNER, BUILDER):
            self.replies[f"iam service-accounts describe {email}"] = {
                "email": email,
                "projectId": PROJECT,
            }
            self.replies[
                f"iam service-accounts keys list --iam-account={email} --managed-by=user"
            ] = []
        for suffix in ("r2-read", "r2-results", "control-hmac"):
            self.replies[f"secrets get-iam-policy malscan-v2-{suffix}"] = grant(
                "secretmanager.secretAccessor", "serviceAccount:prod@example.org"
            )
        self.gcloud = self.enterContext(patch.object(subprocess, "run", side_effect=self.reply))

    def reply(self, cmd, **options):
        self.assertEqual(cmd[0], "gcloud")
        self.assertEqual(cmd[-3:], [f"--project={PROJECT}", "--quiet", "--format=json"])
        self.assertTrue(options["check"] and options["capture_output"])
        self.assertEqual(options["env"]["CLOUDSDK_CORE_SHOULD_PROMPT_TO_ENABLE_API"], "false")
        data = self.replies[" ".join(cmd[1:-3])]
        if isinstance(data, Exception):
            raise data
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        return subprocess.CompletedProcess(cmd, 0, raw, b"private")

    def test_only_fixed_metadata_reads(self):
        self.assertEqual(prereqs.BUILDER, f"projects/{PROJECT}/serviceAccounts/{BUILDER}")
        self.assertEqual(prereqs.SOURCE, BUCKET)
        self.assertTrue(all(prereqs.check().values()))
        self.assertCountEqual(
            [" ".join(call.args[0][1:-3]) for call in self.gcloud.call_args_list], self.replies
        )

    def test_independent_failures_no_diagnostics_or_provider_data(self):
        self.services[0]["state"] = "DISABLED"
        self.replies[f"iam service-accounts describe {RUNNER}"]["disabled"] = True
        self.replies[
            f"iam service-accounts keys list --iam-account={BUILDER} --managed-by=user"
        ] = [{"name": "private"}]
        self.replies[f"projects describe {PROJECT}"] = subprocess.TimeoutExpired("private", 1)
        self.replies[f"projects get-iam-policy {PROJECT}"] = b"private"
        self.replies["secrets get-iam-policy malscan-v2-r2-read"] = subprocess.CalledProcessError(
            1, ["private"], stderr=b"private"
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            checks = prereqs.check()
        self.assertEqual(output.getvalue(), "")
        self.assertTrue(all(isinstance(value, bool) for value in checks.values()))
        self.assertEqual(
            {key for key, ok in checks.items() if not ok},
            {
                "api_run",
                "runner_enabled",
                "builder_no_user_keys",
                "source_bucket_owner",
                "project_iam",
                "r2_read_iam",
            },
        )

    def test_unsafe_or_missing_grants(self):
        for command, policy in list(self.replies.items()):
            if "get-iam-policy" not in command:
                continue
            with self.subTest(command=command):
                for member in (
                    "allUsers",
                    "allAuthenticatedUsers",
                    "principalSet://goog/public:all",
                    f"serviceAccount:{RUNNER}",
                    BUILD_MEMBER,
                ):
                    extra = grant("owner", member)["bindings"]
                    self.replies[command] = dict(
                        policy, bindings=policy.get("bindings", []) + extra
                    )
                    self.assertFalse(all(prereqs.check().values()), member)
                if policy.get("bindings") and not command.startswith("secrets "):
                    binding = policy["bindings"][0]
                    for bindings in (
                        [],
                        [None],
                        [dict(binding, condition={"expression": "false"})],
                    ):
                        self.replies[command] = dict(policy, bindings=bindings)
                        self.assertFalse(all(prereqs.check().values()))
                self.replies[command] = policy

    def test_wrong_source_or_repository(self):
        for resource, key, value, check in (
            (self.repo, "mode", "VIRTUAL_REPOSITORY", "repository"),
            (self.repo, "format", "NPM", "repository"),
            (self.repo, "name", "other", "repository"),
            (self.bucket, "location", "US", "source_bucket"),
            (self.bucket, "name", "other", "source_bucket"),
            (self.bucket, "projectNumber", 4321, "source_bucket_owner"),
            (self.project, "projectId", "other", "source_bucket_owner"),
            (
                self.bucket["iamConfiguration"],
                "publicAccessPrevention",
                "inherited",
                "source_bucket_private",
            ),
            (
                self.bucket["iamConfiguration"],
                "uniformBucketLevelAccess",
                {"enabled": False},
                "source_bucket_private",
            ),
        ):
            with self.subTest(key=key), patch.dict(resource, {key: value}):
                self.assertFalse(prereqs.check()[check])

    def test_unavailable_or_malformed_reads_never_pass(self):
        for failure in (FileNotFoundError("gcloud"), b"null", b"{}", b'["bad"]'):
            self.replies = dict.fromkeys(self.replies, failure)
            self.assertFalse(any(prereqs.check().values()))
