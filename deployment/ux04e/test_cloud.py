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


class _LabCase(unittest.TestCase):
    project = PROJECT
    same_project = False

    def setUp(self):
        self.image = IMAGE.replace(PROJECT, self.project)
        self.lab = cloud.Lab(self.project, self.image, RUN_ID, same_project=self.same_project)
        self.api = self.enterContext(
            patch.object(cloud, "_send" if self.same_project else "request")
        )
        self.enterContext(patch.object(cloud.time, "sleep"))
        self.account = {"email": self.lab.account, "projectId": self.project}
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
            containerStatuses=[{"imageDigest": self.image}],
        )
        self.readback.append(self.rev)
        return uri


class LabTests(_LabCase):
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


class SharedLabTests(_LabCase):
    project = cloud.SHARED_PROJECT
    same_project = True

    def create(self, mode):
        target = self.fixture(mode)
        self.api.side_effect = [
            self.account,
            self.policy,
            {"name": self.op["name"]},
            dict(self.op, response=self.obj),
            *self.readback,
        ]
        receipts = []
        self.assertEqual(self.lab.create(mode, on_created=receipts.append), target)
        self.assertEqual(receipts, [self.obj["uid"]])
        key = "jobId" if mode == "job" else "serviceId"
        url = self.url.rsplit("/", 1)[0] + f"?{key}=ux04e-{mode}-{RUN_ID}"
        self.assertEqual(self.api.call_args_list[2], call("POST", url, self.lab._spec(mode)))

    def test_explicit_project_binding_dedicated_image_and_zero_only(self):
        for project, image, opt_in in (
            (PROJECT, IMAGE, True),
            (self.project, self.image, False),
            (self.project, self.image, 1),
            (self.project, self.image.replace("ux04e/runner", "prod/full-worker"), True),
            (self.project, IMAGE, True),
        ):
            with self.subTest(project=project, opt_in=opt_in), self.assertRaises(cloud.CloudError):
                cloud.Lab(project, image, RUN_ID, same_project=opt_in)
        for fn in (self.lab.create, self.lab.verify, self.lab.delete, self.lab._spec):
            with self.assertRaises(cloud.CloudError):
                fn("warm")
        self.api.assert_not_called()

    def test_shared_preflight_blocks_public_and_runner_grants(self):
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
                self.lab.create("zero")
        self.assertEqual(self.api.call_count, 8)

    def test_no_arbitrary_reads_writes_or_unverified_invocations(self):
        self.fixture("job")
        for method, url, body in (
            ("GET", self.url.replace(RUN_ID, "b" * 16), None),
            ("GET", self.url.replace(self.lab.name("job"), "production"), None),
            ("GET", self.url.replace(cloud.REGION, "us-east1"), None),
            ("GET", self.url + "/../other", None),
            ("GET", self.url + "%2f%2e%2e/other", None),
            ("GET", self.url + "?alt=json", None),
            ("GET", self.url, {}),
            ("GET", cloud.RUN + self.op["name"], None),
            ("GET", cloud.IAM + self.project + "/serviceAccounts/other", None),
            ("POST", cloud.CRM + self.project + ":setIamPolicy", {}),
            ("GET", "https://artifactregistry.googleapis.com/v1/" + self.lab.parent, None),
            ("POST", self.url + ":run", {}),
            ("POST", self.url.rsplit("/", 1)[0] + "?jobId=prod", self.lab._spec("job")),
            ("PATCH", self.url, self.lab._spec("job")),
            ("DELETE", self.url + "?etag=x%2F%2B", None),
            ("POST", cloud.LOGGING, {}),
        ):
            with self.subTest(method=method, url=url), self.assertRaises(cloud.CloudError):
                self.lab.request(method, url, body)
        self.api.assert_not_called()

    def test_verified_run_polls_its_operation_and_only_reads_its_stdout(self):
        self.create("job")
        op = cloud.RUN + self.op["name"]
        execution = {
            "name": self.obj["name"] + "/executions/" + self.lab.name("job") + "-abc12",
            "createTime": "2026-12-17T03:35:00Z",
            "completionTime": "2026-12-17T03:36:01Z",
        }
        done = dict(self.op, response=execution)
        self.api.reset_mock()
        self.api.side_effect = [{"name": self.op["name"]}, done, {"nextPageToken": "more"}, {}]
        for body in (None, {"overrides": {}}, {"validateOnly": True}):
            with self.assertRaises(cloud.CloudError):
                self.lab.request("POST", self.url + ":run", body)
        self.lab.request("POST", self.url + ":run", {})
        with self.assertRaises(cloud.CloudError):
            self.lab.request("POST", self.url + ":run", {})
        with self.assertRaises(cloud.CloudError):
            self.lab.request("GET", op + "-other")
        self.assertEqual(self.lab.request("GET", op), done)
        query = self.lab.log_query(execution)
        for body in (
            self.lab.log_query(dict(execution, name=execution["name"] + "other")),
            self.lab.log_query(dict(execution, createTime="2020-01-01T00:00:00Z")),
            dict(query, resourceNames=["projects/other"]),
            dict(query, filter=query["filter"] + " OR true"),
            dict(query, pageSize=100),
            dict(query, pageToken="more"),
        ):
            with self.assertRaises(cloud.CloudError):
                self.lab.request("POST", cloud.LOGGING, body)
        self.lab.request("POST", cloud.LOGGING, query)
        following = dict(query, pageToken="more")
        for body in (
            query,
            dict(following, pageToken="forged"),
            dict(following, filter="true"),
            dict(following, resourceNames=["projects/other"]),
        ):
            with self.assertRaises(cloud.CloudError):
                self.lab.request("POST", cloud.LOGGING, body)
        self.lab.request("POST", cloud.LOGGING, following)
        with self.assertRaises(cloud.CloudError):
            self.lab.request("POST", cloud.LOGGING, following)
        self.assertEqual(
            self.api.call_args_list,
            [
                call("POST", self.url + ":run", {}),
                call("GET", op),
                call("POST", cloud.LOGGING, query),
                call("POST", cloud.LOGGING, following),
            ],
        )

    def test_ambiguous_or_conflicting_creation_never_adopts_or_deletes(self):
        self.fixture("job")
        for response in (
            cloud.CloudError("timeout"),
            dict(self.op, error={"code": 6}),
            dict(self.op, response=dict(self.obj, name="other")),
            {"name": self.op["name"] + "/../other"},
        ):
            self.api.reset_mock()
            self.api.side_effect = [self.account, self.policy, response]
            with self.assertRaises(cloud.CloudError):
                self.lab.create("job")
            for fn in (self.lab.verify, self.lab.delete):
                with self.assertRaisesRegex(cloud.CloudError, "missing lab creation UID"):
                    fn("job")
            self.assertEqual(self.api.call_count, 3)

    def test_shared_cleanup_requires_unchanged_runtime_and_ownership(self):
        self.create("job")
        for key, value in (
            ("uid", "replaced"),
            ("generation", "2"),
            ("observedGeneration", "0"),
            ("labels", {"ux04e-owner": RUN_ID, "ux04e-mode": "zero"}),
            ("etag", ""),
            ("serviceAccount", "other"),
            ("containers", [{"image": "other"}]),
            ("maxRetries", 1),
        ):
            obj = deepcopy(self.obj)
            (obj if key in obj else obj["template"]["template"])[key] = value
            self.api.side_effect = [obj]
            with self.subTest(key=key), self.assertRaises(cloud.CloudError):
                self.lab.delete("job")
        self.assertNotIn("DELETE", [c.args[0] for c in self.api.call_args_list])

    def test_persist_uid_before_verification_and_clean_up_after_failure(self):
        self.fixture("zero")
        self.obj["labels"]["cloud.googleapis.com/location"] = cloud.REGION
        self.rev["containers"][0]["image"] = "other"
        self.api.side_effect = [
            self.account,
            self.policy,
            dict(self.op, response=self.obj),
            *self.readback,
            self.obj,
            self.op,
            dict(self.obj, deleteTime="now", generation="2"),
        ]
        receipts = []
        with self.assertRaisesRegex(cloud.CloudError, "unexpected Cloud Run configuration"):
            self.lab.create("zero", on_created=receipts.append)
        self.assertEqual(receipts, [self.obj["uid"]])
        self.assertEqual(self.api.call_args_list[-2], call("DELETE", self.url + "?etag=x%2F%2B"))

    def test_journal_recovery_confirms_uid_and_etag_then_verifies_absence(self):
        self.create("zero")
        recovered = cloud.Lab(self.project, self.image, RUN_ID, same_project=True)
        self.api.reset_mock()
        self.api.side_effect = [self.obj, self.obj, self.op, NOT_FOUND]
        with self.assertRaisesRegex(cloud.CloudError, "UID changed"):
            recovered.delete("zero", expected_uid="replaced")
        recovered.delete("zero", expected_uid=self.lab.uid("zero"))
        self.assertEqual(
            self.api.call_args_list,
            [
                call("GET", self.url),
                call("GET", self.url),
                call("DELETE", self.url + "?etag=x%2F%2B"),
                call("GET", self.url),
            ],
        )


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
            cloud.RUN + f"projects/{cloud.SHARED_NUMBER}/jobs/x",
            cloud.RUN + "projects/%6dalscan-v2-poc/jobs/x",
            cloud.RUN + "projects/foo/../malscan-v2-poc/jobs/x",
            cloud.CRM + cloud.SHARED_PROJECT + ":getIamPolicy",
            cloud.LOGGING + "#anything",
        ]:
            with self.assertRaises(cloud.CloudError):
                cloud.request("GET", url)
        with self.assertRaises(cloud.CloudError):
            cloud.request(
                "POST", cloud.LOGGING, {"resourceNames": ["projects/" + cloud.SHARED_PROJECT]}
            )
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
