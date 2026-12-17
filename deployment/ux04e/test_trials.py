"""Offline invocation and evidence checks for the UX-04E comparison."""

import json
import unittest
from unittest.mock import call, patch

import cloud
import trials
from test_results import sample

DIGEST = "sha256:" + "a" * 64
PAYLOAD = sample("job", 1, 101)["response"]


def lab():
    image = "us-central1-docker.pkg.dev/test-lab/ux04e/runner@" + DIGEST
    return cloud.Lab("test-lab", image, "0" * 16)


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.host = lab().name("zero") + "-123.us-central1.run.app"
        self.url = "https://" + self.host
        self.auth = self.enterContext(patch.object(trials.subprocess, "run"))
        self.auth.return_value.stdout = "test.identity.token\n"
        self.connect = self.enterContext(patch.object(trials.http.client, "HTTPSConnection"))
        self.conn = self.connect.return_value
        self.reply = self.conn.getresponse.return_value
        self.reply.status = 200
        self.reply.read.return_value = json.dumps(PAYLOAD).encode()

    def test_verified_https_post_and_elapsed_time(self):
        target = lab()
        with (
            patch.object(target, "verify", return_value=self.url) as verify,
            patch.object(trials.time, "monotonic_ns", side_effect=[100_000_000, 11_333_000_000]),
        ):
            self.assertEqual(
                trials.measure(target, "zero", 2),
                {
                    "mode": "zero",
                    "order": 2,
                    "image_digest": DIGEST,
                    "elapsed_ms": 11_233,
                    "response": PAYLOAD,
                },
            )
        verify.assert_called_once_with("zero")
        self.auth.assert_called_once()
        self.assertEqual(
            self.auth.call_args.args[0], ["gcloud", "auth", "print-identity-token", "--quiet"]
        )
        env = self.auth.call_args.kwargs["env"]
        self.assertEqual(env["CLOUDSDK_CORE_LOG_HTTP"], "false")
        self.assertEqual(env["CLOUDSDK_CORE_DISABLE_FILE_LOGGING"], "true")
        self.connect.assert_called_once_with(self.host, timeout=260)
        self.conn.request.assert_called_once_with(
            "POST",
            "/trial",
            body=b"",
            headers={"Authorization": "Bearer test.identity.token", "Content-Length": "0"},
        )
        self.reply.read.assert_called_once_with(8193)
        self.conn.close.assert_called_once()

    def test_invalid_destination_or_token_never_connects(self):
        for uri in (
            "http://" + self.host,
            self.url + ".invalid",
            self.url + "/other",
            "https://other.invalid@" + self.host,
        ):
            with self.subTest(uri=uri), self.assertRaises(ValueError):
                trials.service(uri)
        self.auth.assert_not_called()
        for token in ("", "bad\r\nheader", "x" * 8193):
            self.auth.return_value.stdout = token
            with self.assertRaises(ValueError):
                trials.service(self.url)
        self.connect.assert_not_called()

    def test_reject_redirects_errors_and_invalid_data_without_retry(self):
        self.reply.getheader.return_value = "https://other.invalid"
        for status, body, error in (
            (307, b"private", RuntimeError),
            (503, b"private", RuntimeError),
            (200, b" " * 8193, RuntimeError),
            (200, b"{", ValueError),
            (200, json.dumps(dict(PAYLOAD, extra="private")).encode(), ValueError),
        ):
            with self.subTest(status=status, size=len(body)):
                self.connect.reset_mock()
                self.reply.status = status
                self.reply.read.return_value = body
                with self.assertRaises(error) as caught:
                    trials.service(self.url)
                self.assertNotIn("private", str(caught.exception))
                self.connect.assert_called_once()
                self.conn.request.assert_called_once()
                self.conn.close.assert_called_once()


class JobTests(unittest.TestCase):
    def setUp(self):
        self.lab = lab()
        self.job = self.lab.parent + "/jobs/" + self.lab.name("job")
        self.operation = self.lab.parent + "/operations/op-1"
        self.execution_id = self.lab.name("job") + "-abc12"
        self.started = {
            "type": "Started",
            "state": cloud.SUCCEEDED,
            "lastTransitionTime": "2026-12-15T12:00:48.602Z",
        }
        self.execution = {
            "name": self.job + "/executions/" + self.execution_id,
            "taskCount": 1,
            "succeededCount": 1,
            "template": self.lab._spec("job")["template"]["template"],
            "createTime": "2026-12-15T12:00:00Z",
            "startTime": "2026-12-15T12:00:02Z",
            "conditions": [{"type": "Ready"}, self.started],
            "completionTime": "2026-12-15T12:01:05.125Z",
        }
        self.done = {"name": self.operation, "done": True, "response": self.execution}
        self.request = self.enterContext(patch.object(cloud, "request"))
        self.sleep = self.enterContext(patch.object(trials.time, "sleep"))

    def test_poll_one_job_and_its_stdout_using_started_condition(self):
        self.request.side_effect = [
            {"name": self.operation},
            self.done,
            {},
            {"entries": [{"jsonPayload": PAYLOAD}]},
        ]
        with patch.object(self.lab, "verify", return_value=self.job) as verify:
            self.assertEqual(
                trials.measure(self.lab, "job", 1),
                {
                    "mode": "job",
                    "order": 1,
                    "image_digest": DIGEST,
                    "response": PAYLOAD,
                    "elapsed_ms": 65_125,
                    "job_started_ms": 48_602,
                },
            )
        verify.assert_called_once_with("job")
        query = self.request.call_args.args[2]
        self.assertEqual(
            self.request.call_args_list,
            [
                call("POST", cloud.RUN + self.job + ":run", {}),
                call("GET", cloud.RUN + self.operation),
                call("POST", cloud.LOGGING, query),
                call("POST", cloud.LOGGING, query),
            ],
        )
        self.assertEqual(query["resourceNames"], ["projects/test-lab"])
        for clause in (
            'resource.type="cloud_run_job"',
            'resource.labels.location="us-central1"',
            f'resource.labels.job_name="{self.lab.name("job")}"',
            f'labels."run.googleapis.com/execution_name"="{self.execution_id}"',
            'log_id("run.googleapis.com/stdout")',
            'jsonPayload.scope="ux04e_fixed_scan"',
            'timestamp>="2026-12-15T11:55:00+00:00"',
            'timestamp<="2026-12-15T12:06:05.125000+00:00"',
        ):
            self.assertIn(clause, query["filter"].split(" AND "))

    def test_operation_must_stay_in_scope_and_succeed(self):
        for name in (
            self.operation.replace("test-lab", "elsewhere"),
            self.operation + "/more",
            self.operation + "?x",
            "https://other.invalid",
        ):
            self.request.side_effect = [{"name": name}]
            with self.subTest(name=name), self.assertRaises(ValueError):
                trials.execute(self.lab, self.job)
        self.request.side_effect = [
            {"name": self.operation},
            dict(self.done, name=self.operation + "2"),
        ]
        with self.assertRaises(ValueError):
            trials.execute(self.lab, self.job)
        self.request.side_effect = [dict(self.done, error={"code": 1})]
        with self.assertRaises(RuntimeError):
            trials.execute(self.lab, self.job)
        self.request.side_effect = [{"name": self.operation}]
        with patch.object(trials.time, "monotonic", side_effect=[0, 541]), self.assertRaises(
            TimeoutError
        ):
            trials.execute(self.lab, self.job)

    def test_invalid_execution_never_reads_logs(self):
        template = self.execution["template"]
        for change in (
            {"name": self.execution["name"].replace("test-lab", "elsewhere")},
            {"taskCount": 2},
            {"succeededCount": 0},
            {"retriedCount": 1},
            {"cancelledCount": 1},
            {"failedCount": 1},
            {"template": dict(template, containers=[{"image": "wrong"}])},
            {"template": dict(template, maxRetries=1)},
            {"conditions": []},
            {"conditions": [self.started, self.started]},
            {"conditions": [dict(self.started, state="CONDITION_FAILED")]},
            {"completionTime": self.started["lastTransitionTime"]},
            {"createTime": "2026-12-15T12:00:00+01:00"},
        ):
            self.request.side_effect = [dict(self.done, response=dict(self.execution, **change))]
            with self.subTest(change=change), self.assertRaises((ValueError, cloud.CloudError)):
                trials.job_sample(self.lab, self.job)
        for key in ("createTime", "completionTime", "lastTransitionTime"):
            obj = self.started if key == "lastTransitionTime" else self.execution
            self.request.side_effect = [self.done]
            with self.subTest(key=key), patch.dict(obj):
                del obj[key]
                with self.assertRaises((KeyError, ValueError)):
                    trials.job_sample(self.lab, self.job)

    def test_shared_single_match_with_cursor_and_empty_tail_runs_job_once(self):
        target = cloud.Lab(
            cloud.SHARED_PROJECT,
            self.lab.image.replace("test-lab", cloud.SHARED_PROJECT),
            self.lab.run_id,
            same_project=True,
        )
        job = target.parent + "/jobs/" + target.name("job")
        execution = dict(
            self.execution,
            name=job + "/executions/" + self.execution_id,
            template=target._spec("job")["template"]["template"],
        )
        done = dict(self.done, name=target.parent + "/operations/op-1", response=execution)
        pages = [{"entries": [{"jsonPayload": PAYLOAD}], "nextPageToken": "more/+="}, {}]
        target._job_verified = True
        with patch.object(cloud, "_send", side_effect=[done, *pages]) as api:
            sample = trials.job_sample(target, job)
        self.assertEqual(sample["response"], PAYLOAD)
        self.assertEqual(sample["elapsed_ms"], 65_125)
        query = target.log_query(execution)
        self.assertEqual(
            api.call_args_list,
            [
                call("POST", cloud.RUN + job + ":run", {}),
                call("POST", cloud.LOGGING, query),
                call("POST", cloud.LOGGING, dict(query, pageToken="more/+=")),
            ],
        )
        self.sleep.assert_not_called()

    def test_empty_pages_continue_and_only_empty_complete_search_polls_again(self):
        self.request.side_effect = [
            {"nextPageToken": "a"},
            {"entries": []},
            {"entries": [], "nextPageToken": "a"},
            {"nextPageToken": "b"},
            {"entries": [{"jsonPayload": PAYLOAD}], "nextPageToken": "c"},
            {"entries": [], "nextPageToken": ""},
        ]
        self.assertEqual(trials.read_log(self.lab, self.execution), PAYLOAD)
        query = self.lab.log_query(self.execution)
        self.assertEqual(
            self.request.call_args_list,
            [
                call("POST", cloud.LOGGING, dict(query, pageToken=t) if t else query)
                for t in (None, "a", None, "a", "b", "c")
            ],
        )
        self.sleep.assert_called_once_with(3)

    def test_multiple_worker_logs_on_same_or_later_page_are_ambiguous(self):
        entry = {"jsonPayload": PAYLOAD}
        for pages in (
            [{"entries": [entry, entry]}],
            [
                {"entries": [entry], "nextPageToken": "a"},
                {"nextPageToken": "b"},
                {"entries": [entry]},
            ],
        ):
            self.request.side_effect = pages
            with self.assertRaisesRegex(cloud.CloudError, "multiple worker logs"):
                trials.read_log(self.lab, self.execution)
        self.sleep.assert_not_called()

    def test_malformed_pages_and_cursors_fail_without_disclosing_data(self):
        for page in (
            [],
            {"entries": None},
            {"entries": {}},
            {"entries": [None]},
            *({"nextPageToken": value} for value in (None, 0, [], " ", "bad\n", "x" * 8193)),
        ):
            self.request.side_effect = [
                {"entries": [{"jsonPayload": PAYLOAD}], "nextPageToken": "private"},
                page,
            ]
            with self.assertRaises(cloud.CloudError) as error:
                trials.read_log(self.lab, self.execution)
            self.assertNotIn("private", str(error.exception))
        self.sleep.assert_not_called()

    def test_unfinished_search_never_accepts_partial_result_or_replays_job(self):
        match = {"entries": [{"jsonPayload": PAYLOAD}], "nextPageToken": "private"}
        for pages, reason in (
            ([match, {"nextPageToken": "b"}, {"nextPageToken": "private"}], "repeated"),
            (
                [match] + [{"nextPageToken": str(i)} for i in range(trials.MAX_LOG_PAGES - 1)],
                "incomplete",
            ),
            ([{}] * (trials.MAX_LOG_REQUESTS - 1) + [match], "incomplete"),
        ):
            self.request.reset_mock()
            self.request.side_effect = pages
            with self.assertRaisesRegex(cloud.CloudError, reason) as error:
                trials.read_log(self.lab, self.execution)
            self.assertNotIn("private", str(error.exception))
            self.assertEqual(self.request.call_count, len(pages))
            self.assertTrue(all(c.args[1] == cloud.LOGGING for c in self.request.call_args_list))

    def test_log_must_be_present_and_valid(self):
        for entry in ({}, {"jsonPayload": dict(PAYLOAD, workspace_clean=False)}):
            self.request.side_effect = [{"nextPageToken": "a"}, {"entries": [entry]}]
            with self.assertRaises(ValueError):
                trials.read_log(self.lab, self.execution)
        self.request.reset_mock()
        self.request.side_effect = [{}] * 20
        with self.assertRaises(TimeoutError):
            trials.read_log(self.lab, self.execution)
        self.assertEqual(self.request.call_count, 20)
        self.assertEqual(self.sleep.call_count, 19)
