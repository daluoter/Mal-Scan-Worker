"""Offline tests of the UX-04E deployment boundary. No credentials required."""

import unittest
from copy import deepcopy
from unittest.mock import call, patch
from urllib.error import HTTPError

import cloud

PROJECT = "isolated-ux04e"
IMAGE = f"us-central1-docker.pkg.dev/{PROJECT}/ux04e/runner@sha256:" + "a" * 64
RUN_ID = "0987654321abcdef"
READY = {"type": "Ready", "state": "CONDITION_SUCCEEDED"}
NOT_FOUND = cloud.CloudError("missing", 404)


class LabTests(unittest.TestCase):
    def setUp(self):
        self.lab = cloud.Lab(PROJECT, IMAGE, RUN_ID)
        self.api = self.enterContext(patch.object(cloud, "request"))
        self.enterContext(patch.object(cloud.time, "sleep"))
        self.account = {"email": self.lab.account, "projectId": PROJECT}
        self.policy = {"etag": "etag", "bindings": [{"members": ["user:ops@example.invalid"]}]}
        self.op = {"name": self.lab.parent + "/operations/abc-123", "done": True}

    def fixture(self, mode):
        name = self.lab.name(mode)
        collection = "jobs" if mode == "job" else "services"
        resource = f"{self.lab.parent}/{collection}/{name}"
        self.url = cloud.RUN + resource
        self.obj = dict(
            self.lab._spec(mode),
            name=resource,
            uid=name,
            etag="x/+",
            terminalCondition=READY,
            generation="1",
            observedGeneration="1",
        )
        self.policy_run = {"etag": "value"}
        self.readback = [self.account, self.policy, self.obj, self.policy_run]
        if mode == "job":
            return resource
        latest = resource + "/revisions/" + name + "-00001-abc"
        uri = "https://" + name + "-x1y2-uc.a.run.app"
        self.obj.update(
            latestReadyRevision=latest,
            latestCreatedRevision=latest,
            uri=uri,
            trafficStatuses=[{"revision": name + "-00001-abc", "percent": 100}],
        )
        self.rev = dict(
            deepcopy(self.obj["template"]),
            name=latest,
            generation="1",
            observedGeneration="1",
            conditions=[READY],
            containerStatuses=[{"imageDigest": IMAGE}],
        )
        self.readback.append(self.rev)
        return uri

    def test_invalid_inputs_never_contact_provider(self):
        for project in [
            "malscan-v2-poc",
            "123456789",
            "evil/path",
            "abcde",
            "x" * 31,
            "ABC123",
            "abcde-",
            None,
        ]:
            with self.subTest(project=project), self.assertRaises(cloud.CloudError):
                cloud.Lab(project, IMAGE.replace(PROJECT, str(project)), RUN_ID)
        for image in [
            IMAGE[:-1],
            IMAGE + "1",
            IMAGE.split("@")[0] + ":latest",
            IMAGE.replace(PROJECT, "another"),
            IMAGE.replace("ux04e/", "worker/"),
        ]:
            with self.assertRaises(cloud.CloudError):
                cloud.Lab(PROJECT, image, RUN_ID)
        for value in [RUN_ID[:-1], RUN_ID.upper(), RUN_ID + "/", None]:
            with self.assertRaises(cloud.CloudError):
                cloud.Lab(PROJECT, IMAGE, value)
        for fn in (self.lab.create, self.lab.verify, self.lab.delete):
            with self.assertRaises(cloud.CloudError):
                fn("job/../../../")
        self.api.assert_not_called()

    def test_reject_project_permissions_before_creating(self):
        for member in (
            "allUsers",
            "allAuthenticatedUsers",
            "principalSet://goog/public:all",
            "serviceAccount:" + self.lab.account,
        ):
            self.api.side_effect = [
                self.account,
                {"etag": "x", "bindings": [{"members": [member]}]},
            ]
            with self.assertRaisesRegex(cloud.CloudError, "unsafe project IAM"):
                self.lab.create("job")
        self.api.side_effect = [dict(self.account, disabled=True)]
        with self.assertRaises(cloud.CloudError):
            self.lab.create("zero")

    def test_create_only_confirms_configuration_for_all_three_modes(self):
        for mode in ("job", "zero", "warm"):
            with self.subTest(mode=mode):
                self.api.reset_mock()
                target = self.fixture(mode)
                self.api.side_effect = [
                    self.account,
                    self.policy,
                    {"name": self.op["name"]},
                    dict(self.op, response=self.obj),
                    *self.readback,
                ]
                self.assertEqual(self.lab.create(mode), target)
                method, url, spec = self.api.call_args_list[2].args
                self.assertEqual(method, "POST")
                key = "jobId" if mode == "job" else "serviceId"
                self.assertEqual(url, self.url.rsplit("/", 1)[0] + f"?{key}=ux04e-{mode}-{RUN_ID}")
                self.assertEqual(spec["labels"]["ux04e-owner"], RUN_ID)
                template = spec["template"]
                if mode == "job":
                    self.assertEqual((template["taskCount"], template["parallelism"]), (1, 1))
                    template = template["template"]
                    self.assertEqual(template["maxRetries"], 0)
                else:
                    self.assertFalse(spec["invokerIamDisabled"])
                    self.assertEqual(spec["scaling"], {"maxInstanceCount": 1})
                    self.assertEqual(
                        template["scaling"],
                        {"minInstanceCount": int(mode == "warm"), "maxInstanceCount": 1},
                    )
                    self.assertEqual(template["maxInstanceRequestConcurrency"], 1)
                self.assertEqual(template["serviceAccount"], self.lab.account)
                self.assertEqual(template["executionEnvironment"], "EXECUTION_ENVIRONMENT_GEN2")
                self.assertEqual(template["timeout"], "240s")
                resources = {"limits": {"cpu": "2", "memory": "4Gi"}}
                if mode != "job":
                    resources.update(cpuIdle=True, startupCpuBoost=False)
                self.assertEqual(template["containers"], [{"image": IMAGE, "resources": resources}])
                self.assertIn(call("GET", cloud.RUN + self.op["name"]), self.api.call_args_list)
                self.assertIn(
                    call("GET", self.url + ":getIamPolicy?options.requestedPolicyVersion=3"),
                    self.api.call_args_list,
                )

    def test_no_adoption_or_cleanup_on_collision(self):
        for conflict in (cloud.CloudError("exists", 409), dict(self.op, error={"code": 6})):
            self.api.side_effect = [self.account, self.policy, conflict]
            with self.assertRaises(cloud.CloudError) as caught:
                self.lab.create("zero")
            self.assertEqual(caught.exception.status, 409)

    def test_no_following_an_untrusted_operation(self):
        self.api.side_effect = [
            self.account,
            self.policy,
            {"name": "projects/other/operations/x"},
            NOT_FOUND,
        ]
        with self.assertRaisesRegex(cloud.CloudError, "unexpected operation"):
            self.lab.create("job")
        self.assertEqual(
            self.api.call_args_list[-1], call("GET", cloud.RUN + self.lab._resource("job"))
        )

    def test_cleanup_after_failed_verification(self):
        self.fixture("warm")
        self.rev["containers"][0]["image"] = "other"
        self.api.side_effect = [
            self.account,
            self.policy,
            dict(self.op, response=self.obj),
            *self.readback,
            self.obj,
            self.op,
            NOT_FOUND,
        ]
        with self.assertRaisesRegex(cloud.CloudError, "unexpected Cloud Run configuration"):
            self.lab.create("warm")
        self.assertEqual(self.api.call_args_list[-2], call("DELETE", self.url + "?etag=x%2F%2B"))

    def test_verify_refuses_unready_or_altered_service_and_revision(self):
        for target, key, bad in (
            ("obj", "observedGeneration", "0"),
            ("obj", "reconciling", True),
            ("obj", "latestReadyRevision", "stale"),
            ("obj", "trafficStatuses", []),
            ("obj", "uri", "https://foreign.run.app"),
            ("obj", "invokerIamDisabled", True),
            ("obj", "labels", {}),
            ("obj", "scaling", {"maxInstanceCount": 2}),
            ("rev", "conditions", []),
            ("rev", "timeout", "300s"),
            ("rev", "serviceAccount", "other"),
            ("rev", "maxInstanceRequestConcurrency", 2),
            ("rev", "scaling", {"minInstanceCount": 1, "maxInstanceCount": 2}),
            ("rev", "scalingStatus", {"desiredMinInstanceCount": 0}),
            ("rev", "containerStatuses", [{"imageDigest": "other"}]),
            ("rev", "volumes", [{"secret": "private"}]),
            ("policy_run", "bindings", [{"members": ["allUsers"]}]),
        ):
            with self.subTest(target=target, key=key):
                self.fixture("warm")
                getattr(self, target)[key] = bad
                self.api.side_effect = self.readback
                with self.assertRaises(cloud.CloudError):
                    self.lab.verify("warm")

    def test_reject_overrides_in_either_runtime(self):
        for mode in ("job", "zero"):
            for key in ("args", "env", "command", "volumeMounts", "workingDir", "resources"):
                with self.subTest(mode=mode, key=key):
                    self.fixture(mode)
                    spec = self.obj["template"]["template"] if mode == "job" else self.rev
                    spec["containers"][0][key] = ["private"]
                    if key == "resources":
                        spec["containers"][0][key] = {"limits": {"cpu": "4", "memory": "4Gi"}}
                    self.api.side_effect = self.readback
                    with self.assertRaises(cloud.CloudError):
                        self.lab.verify(mode)

    def test_delete_waits_and_confirms_missing_or_tombstone(self):
        self.fixture("zero")
        self.api.side_effect = [
            dict(self.obj, reconciling=True),
            self.obj,
            self.op,
            dict(self.obj, deleteTime="now"),
            NOT_FOUND,
        ]
        self.lab.delete("zero")
        self.lab.delete("zero")
        self.assertEqual(
            self.api.call_args_list,
            [
                call("GET", self.url),
                call("GET", self.url),
                call("DELETE", self.url + "?etag=x%2F%2B"),
                call("GET", self.url),
                call("GET", self.url),
            ],
        )

    def test_etag_conflict_never_retries_delete(self):
        self.fixture("warm")
        self.api.side_effect = [self.obj, cloud.CloudError("precondition failed", 412)]
        with self.assertRaises(cloud.CloudError) as caught:
            self.lab.delete("warm")
        self.assertEqual(caught.exception.status, 412)
        self.assertEqual(self.api.call_count, 2)

    def test_journal_recovery_requires_matching_image_and_identity(self):
        for mode in ("job", "warm"):
            self.fixture(mode)
            spec = self.obj["template"]["template"] if mode == "job" else self.obj["template"]
            spec["containers"][0]["image"] = "other"
            self.api.side_effect = [self.obj]
            with self.assertRaisesRegex(cloud.CloudError, "lab receipt"):
                self.lab.delete(mode)

    def test_never_delete_unowned_replaced_or_unversioned_resource(self):
        self.fixture("job")
        self.api.side_effect = self.readback
        self.lab.verify("job")
        for changes in ({"uid": "different"}, {"labels": {}}, {"name": "other"}, {"etag": ""}):
            self.api.side_effect = [dict(self.obj, **changes)]
            with self.assertRaises(cloud.CloudError):
                self.lab.delete("job")


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.auth = self.enterContext(patch.object(cloud.subprocess, "run"))
        self.auth.return_value.stdout = "test-token\n"
        self.opener = self.enterContext(patch.object(cloud, "build_opener"))

    def test_only_fixed_origins(self):
        for url in [
            "http://run.googleapis.com/v2/projects/foo",
            "https://run.googleapis.com.evil/",
            "https://run.googleapis.com@evil/",
            cloud.RUN + "projects/malscan-v2-poc/jobs/x",
            cloud.LOGGING + "#anything",
        ]:
            with self.assertRaises(cloud.CloudError):
                cloud.request("GET", url)
        self.auth.assert_not_called()

    def test_no_redirects_or_provider_details(self):
        self.opener.return_value.open.side_effect = HTTPError(
            cloud.LOGGING, 302, "secret", {}, None
        )
        with self.assertRaises(cloud.CloudError) as caught:
            cloud.request("POST", cloud.LOGGING, {})
        self.assertEqual(caught.exception.status, 302)
        self.assertNotIn("secret", str(caught.exception))
        self.assertIsNone(self.opener.call_args.args[0].redirect_request())

    def test_scrub_malformed_responses_and_bad_auth(self):
        reader = self.opener.return_value.open.return_value.__enter__.return_value.read
        for data in (b"private", b"[]", b"x" * (cloud.LIMIT + 1)):
            reader.return_value = data
            with self.assertRaises(cloud.CloudError) as caught:
                cloud.request("POST", cloud.LOGGING, {})
            self.assertNotIn("private", str(caught.exception))
        self.auth.return_value.stdout = "unexpected\nsecond-line"
        with self.assertRaises(cloud.CloudError):
            cloud.request("POST", cloud.LOGGING, {})
