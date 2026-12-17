"""Create-only Cloud Run v2 fixtures for the isolated UX-04E comparison."""

import json
import os
import re
import subprocess
import time
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

RUN = "https://run.googleapis.com/v2/"
CRM = "https://cloudresourcemanager.googleapis.com/v1/projects/"
IAM = "https://iam.googleapis.com/v1/projects/"
LOGGING = "https://logging.googleapis.com/v2/entries:list"
REGION = "us-central1"
SHARED_PROJECT = "malscan-v2-poc"
SHARED_NUMBER = "371636043543"  # See docs/build-source-expiry-readback.md
_SHARED_ID = re.compile(rf"(?<![a-z0-9-])(?:{SHARED_PROJECT}|{SHARED_NUMBER})(?![a-z0-9-])")
POLICY_QUERY = ":getIamPolicy?options.requestedPolicyVersion=3"
POLICY_BODY = {"options": {"requestedPolicyVersion": 3}}
GEN2 = "EXECUTION_ENVIRONMENT_GEN2"
SUCCEEDED = "CONDITION_SUCCEEDED"
LIMIT = 4 * 1024 * 1024


class CloudError(RuntimeError):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class _AlreadyExists(CloudError):
    """An asynchronous collision, reported after the initial POST."""


def _require(ok, reason="unexpected Cloud Run configuration"):
    if not ok:
        raise CloudError(reason)


def utc(stamp):
    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    if parsed.tzinfo != timezone.utc:
        raise ValueError("Expected UTC execution time")
    return parsed


def next_log_query(query, reply):
    """Keep the search fixed. Only a provider cursor can authorize a continuation."""
    _require(isinstance(reply, dict), "invalid worker log response")
    token = reply.get("nextPageToken", "")
    _require(
        isinstance(token, str)
        and len(token) <= 8192
        and token.isprintable()
        and token == token.strip(),
        "invalid worker log cursor",
    )
    following = query.copy()
    if token:
        following["pageToken"] = token
    else:
        following.pop("pageToken", None)
    return following


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(method, url, body=None):
    """Dedicated projects only. Shared-project requests require a bound Lab."""
    path = url.partition("?")[0]
    _require(
        "%" not in path
        and not re.search(r"/\.{1,2}(?:/|$)", path)
        and not _SHARED_ID.search(url)
        and (url != LOGGING or not _SHARED_ID.search(json.dumps(body))),
        "invalid lab API endpoint",
    )
    return _send(method, url, body)


def _send(method, url, body=None):
    """Keep the access token on Google API origins and provider details out of errors."""
    _require(
        method in ("GET", "POST", "DELETE")
        and (url.startswith((RUN + "projects/", CRM, IAM)) or url == LOGGING)
        and re.fullmatch(r"[!-~]+", url)
        and "#" not in url,
        "invalid lab API endpoint",
    )
    try:
        token = subprocess.run(
            ["gcloud", "auth", "print-access-token", "--quiet"],
            check=True,
            timeout=30,
            capture_output=True,
            text=True,
            env=dict(
                os.environ,
                CLOUDSDK_CORE_LOG_HTTP="false",
                CLOUDSDK_CORE_DISABLE_FILE_LOGGING="true",
                CLOUDSDK_CORE_DISABLE_PROMPTS="true",
            ),
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise CloudError("gcloud authentication failed") from None
    _require(re.fullmatch(r"[a-zA-Z0-9._~+/-]{1,8192}={0,2}", token), "invalid token")
    try:
        req = Request(
            url,
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        with build_opener(_NoRedirect()).open(req, timeout=45) as response:
            data = response.read(LIMIT + 1)
        if len(data) <= LIMIT:
            parsed = json.loads(data)
            if isinstance(parsed, dict):
                return parsed
    except HTTPError as error:
        raise CloudError(f"Google API HTTP {error.code}", error.code) from None
    except Exception:
        raise CloudError("Google API response unavailable") from None
    raise CloudError("invalid Google API response")


def _pause(deadline):
    if time.monotonic() >= deadline:
        raise CloudError("Cloud Run reconciliation timed out")
    time.sleep(3)


def _initial_generation(value):
    return (
        str(value.get("generation")) == "1"
        and value.get("observedGeneration") == value["generation"]
    )


def _ready(value, revision=False):
    _require(
        not value.get("reconciling") and not value.get("deleteTime") and _initial_generation(value),
        "resource changed or still reconciling",
    )
    conditions = value.get("conditions", []) if revision else [value.get("terminalCondition", {})]
    _require(
        [c.get("state") for c in conditions if c.get("type") == "Ready"] == [SUCCEEDED],
        "resource not ready",
    )


class Lab:
    """Precreated project, runner identity and immutable image. Never changes IAM."""

    def __init__(self, project, image, run_id, *, same_project=False):
        _require(
            isinstance(project, str)
            and re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project)
            and same_project is (project == SHARED_PROJECT),
            "invalid lab project",
        )
        prefix = f"{REGION}-docker.pkg.dev/{project}/ux04e/runner@sha256:"
        _require(
            isinstance(image, str) and re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}", image),
            "invalid lab image",
        )
        _require(
            isinstance(run_id, str) and re.fullmatch(r"[0-9a-f]{16}", run_id), "invalid run ID"
        )
        self.project, self.image, self.run_id = project, image, run_id
        self.same_project = same_project
        self.account = f"ux04e-runner@{project}.iam.gserviceaccount.com"
        self.parent = f"projects/{project}/locations/{REGION}"
        self._runner_url = f"{IAM}{project}/serviceAccounts/{self.account}"
        self._policy_url = f"{CRM}{project}:getIamPolicy"
        self._uids = {}
        self._job_verified = False
        self._operation_url = self._log_request = self._revision_url = None

    def name(self, mode):
        _require(
            mode in ("job", "zero") or (mode == "warm" and not self.same_project),
            "invalid lab mode",
        )
        return f"ux04e-{mode}-{self.run_id}"

    def _resource(self, mode):
        kind = "jobs" if mode == "job" else "services"
        return f"{self.parent}/{kind}/{self.name(mode)}"

    def log_query(self, execution):
        execution_name = execution["name"]
        prefix = self._resource("job") + "/executions/" + self.name("job")
        _require(
            isinstance(execution_name, str)
            and re.fullmatch(re.escape(prefix) + r"-[a-z0-9]+", execution_name),
            "unexpected execution",
        )
        execution_id = execution_name.rsplit("/", 1)[1]
        created, completed = utc(execution["createTime"]), utc(execution["completionTime"])
        _require(created < completed, "invalid worker log interval")
        skew = timedelta(minutes=5)
        return {
            "resourceNames": ["projects/" + self.project],
            "filter": " AND ".join(
                [
                    'resource.type="cloud_run_job"',
                    f'resource.labels.location="{REGION}"',
                    f'resource.labels.job_name="{self.name("job")}"',
                    f'labels."run.googleapis.com/execution_name"="{execution_id}"',
                    'log_id("run.googleapis.com/stdout")',
                    'jsonPayload.scope="ux04e_fixed_scan"',
                    f'timestamp>="{(created - skew).isoformat()}"',
                    f'timestamp<="{(completed + skew).isoformat()}"',
                ]
            ),
            "pageSize": 2,
            "orderBy": "timestamp desc",
        }

    def _operation_name(self, op):
        name = op.get("name")
        _require(
            isinstance(name, str)
            and re.fullmatch(re.escape(self.parent) + r"/operations/[A-Za-z0-9_-]+", name),
            "unexpected operation",
        )
        return name

    def _track_run(self, op):
        """Only poll this invocation, and read only its exact execution."""
        name = self._operation_name(op)
        self._operation_url = self._log_request = None
        if op.get("done") is not True:
            self._operation_url = RUN + name
        elif "error" not in op:
            self._log_request = self.log_query(op["response"])
        return op

    def request(self, method, url, body=None):
        """Only exact reads and a verified, override-free Job invocation are public."""
        if not self.same_project:
            return request(method, url) if body is None else request(method, url, body)

        job = RUN + self._resource("job")
        service = RUN + self._resource("zero")
        if method == "GET" and body is None:
            if self._operation_url and url == self._operation_url:
                op = _send(method, url)
                _require(op.get("name") == url.removeprefix(RUN), "unexpected operation")
                return self._track_run(op)
            if url and url in (
                self._runner_url,
                job,
                job + POLICY_QUERY,
                service,
                service + POLICY_QUERY,
                self._revision_url,
            ):
                return _send(method, url)
        if method == "POST":
            if url == self._policy_url and body == POLICY_BODY:
                return _send(method, url, POLICY_BODY)
            if url == LOGGING and self._log_request:
                _require(body == self._log_request, "unexpected logging query")
                reply = _send(method, url, self._log_request)
                self._log_request = next_log_query(self._log_request, reply)
                return reply
            if url == job + ":run" and body == {} and self._job_verified:
                self._job_verified = False
                self._operation_url = self._log_request = None
                return self._track_run(_send(method, url, {}))
        raise CloudError("invalid shared lab API request")

    def preflight(self):
        """Direct grants only. Operator must also check inherited and indirect access."""
        account = self.request("GET", self._runner_url)
        _require(
            account.get("email") == self.account
            and account.get("projectId") == self.project
            and account.get("disabled", False) is False,
            "lab runner identity unavailable",
        )
        policy = self.request("POST", self._policy_url, POLICY_BODY)
        forbidden = {
            "allUsers",
            "allAuthenticatedUsers",
            "principalSet://goog/public:all",
            f"serviceAccount:{self.account}",
        }
        _require(
            isinstance(policy.get("etag"), str)
            and policy["etag"]
            and isinstance(policy.get("bindings"), list),
            "project IAM unavailable",
        )
        for binding in policy["bindings"]:
            members = binding.get("members") if isinstance(binding, dict) else None
            _require(
                isinstance(members, list)
                and members
                and all(isinstance(m, str) and m and m not in forbidden for m in members),
                "unsafe project IAM",
            )

    def _spec(self, mode):
        self.name(mode)
        limits = {"cpu": "2", "memory": "4Gi"}
        resources = {"limits": limits}
        template = {
            "executionEnvironment": GEN2,
            "serviceAccount": self.account,
            "timeout": "240s",
            "containers": [{"image": self.image, "resources": resources}],
        }
        labels = {"ux04e-owner": self.run_id, "ux04e-mode": mode}
        if mode == "job":
            template["maxRetries"] = 0
            return {
                "labels": labels,
                "template": {"parallelism": 1, "taskCount": 1, "template": template},
            }
        resources.update(cpuIdle=True, startupCpuBoost=False)
        template.update(
            maxInstanceRequestConcurrency=1,
            scaling={"minInstanceCount": int(mode == "warm"), "maxInstanceCount": 1},
        )
        return {
            "labels": labels,
            "invokerIamDisabled": False,
            "scaling": {"maxInstanceCount": 1},
            "template": template,
        }

    def _wait(self, op):
        # Create/delete are private. Poll only the operation returned by that mutation.
        deadline = time.monotonic() + 360
        name = self._operation_name(op)
        send = _send if self.same_project else request
        while op.get("done") is not True:
            _pause(deadline)
            op = send("GET", RUN + name)
            _require(op.get("name") == name, "unexpected operation")
        if "error" in op:
            if op["error"].get("code") == 6:  # gRPC ALREADY_EXISTS
                raise _AlreadyExists("resource already exists", 409)
            raise CloudError("Cloud Run operation failed")
        return op.get("response", {})

    def create(self, mode, *, on_created=None):
        resource = self._resource(mode)
        self.preflight()
        collection, name = resource.rsplit("/", 1)
        key = "jobId" if mode == "job" else "serviceId"
        # Only a successful POST can enter the cleanup path. Never adopt on collision.
        url = f"{RUN}{collection}?{key}={name}"
        if self.same_project:
            _require(mode not in self._uids, "lab resource already created")
        send = _send if self.same_project else request
        op = send("POST", url, self._spec(mode))
        try:
            created = self._wait(op)
            self._owned(mode, created)
            self._uids[mode] = created["uid"]
            if on_created is not None:
                on_created(created["uid"])
            return self.verify(mode)
        except _AlreadyExists:
            raise
        except BaseException:
            if self.same_project and mode not in self._uids:
                # An ambiguous create is never permission to adopt a namesake.
                raise
            try:
                self.delete(mode)
            except CloudError:
                raise CloudError("create failed, cleanup unconfirmed") from None
            raise

    def _owned(self, mode, obj):
        labels = obj.get("labels", {})
        _require(
            obj.get("name") == self._resource(mode)
            and isinstance(labels, dict)
            and labels.get("ux04e-owner") == self.run_id
            and labels.get("ux04e-mode") == mode
            and isinstance(obj.get("uid"), str)
            and obj["uid"]
            and obj["uid"] == self._uids.get(mode, obj["uid"]),
            "resource ownership mismatch",
        )

    def check_runtime(self, mode, spec):
        """Check both the declared settings and each realized revision or execution."""
        _require(
            spec.get("serviceAccount") == self.account
            and spec.get("timeout") == "240s"
            and spec.get("executionEnvironment") == GEN2
        )
        unsupported = ("volumes", "vpcAccess", "serviceMesh", "workloadIdentityConfig", "sandboxes")
        _require(not any(spec.get(k) for k in unsupported))
        containers = spec.get("containers", [])
        _require(len(containers) == 1)
        c = containers[0]
        overrides = ("env", "args", "command", "workingDir", "volumeMounts", "baseImageUri")
        _require(c.get("image") == self.image and not any(c.get(k) for k in overrides))
        resources = c.get("resources", {})
        limits = resources.get("limits", {})
        _require(
            set(limits) == {"cpu", "memory"}
            and limits["cpu"] in ("2", "2000m")
            and limits["memory"] in ("4Gi", "4096Mi")
            and not resources.get("startupCpuBoost")
        )
        if mode == "job":
            _require(spec.get("maxRetries") == 0 and not resources.get("cpuIdle"))
        else:
            scaling = spec.get("scaling", {})
            _require(
                resources.get("cpuIdle") is True
                and spec.get("maxInstanceRequestConcurrency") == 1
                and scaling.get("minInstanceCount", 0) == int(mode == "warm")
                and scaling.get("maxInstanceCount") == 1
            )

    def _check_template(self, mode, obj):
        template = obj.get("template", {})
        if mode == "job":
            _require(
                template.get("taskCount") == template.get("parallelism") == 1
                and not template.get("delayExecution")
            )
            self.check_runtime(mode, template.get("template", {}))
            return

        self.check_runtime(mode, template)
        scaling = obj.get("scaling", {})
        _require(
            obj.get("invokerIamDisabled", False) is False
            and not obj.get("customAudiences")
            and not obj.get("defaultUriDisabled")
            and not obj.get("sshEnabled")
            and not scaling.get("minInstanceCount")
            and not scaling.get("manualInstanceCount")
            and scaling.get("maxInstanceCount") == 1
            and scaling.get("scalingMode", "AUTOMATIC") == "AUTOMATIC"
        )

    def verify(self, mode):
        resource = self._resource(mode)
        if self.same_project:
            self._job_verified = False
            _require(mode in self._uids, "missing lab creation UID")
        self.preflight()
        obj = self.request("GET", RUN + resource)
        self._owned(mode, obj)
        self._uids.setdefault(mode, obj["uid"])
        _ready(obj)
        policy = self.request("GET", RUN + resource + POLICY_QUERY)
        _require(policy.get("etag") and not policy.get("bindings"), "unexpected resource IAM")
        self._check_template(mode, obj)
        if mode == "job":
            self._job_verified = True
            return resource

        prefix = resource + "/revisions/"
        latest = obj.get("latestReadyRevision", "")
        revision = latest.removeprefix(prefix)
        _require(
            re.fullmatch(self.name(mode) + r"-[a-z0-9-]+", revision)
            and obj.get("latestCreatedRevision") == latest,
            "unexpected revision",
        )
        traffic = obj.get("trafficStatuses", [])
        _require(
            len(traffic) == 1
            and traffic[0].get("percent") == 100
            and traffic[0].get("revision") in (revision, prefix + revision)
            and not traffic[0].get("tag"),
            "unexpected traffic split",
        )
        self._revision_url = RUN + prefix + revision
        rev = self.request("GET", self._revision_url)
        _require(rev.get("name") == prefix + revision)
        _ready(rev, revision=True)
        self.check_runtime(mode, rev)
        effective = rev.get("scalingStatus", {})
        if "desiredMinInstanceCount" in effective:
            _require(effective["desiredMinInstanceCount"] == int(mode == "warm"))
        statuses = rev.get("containerStatuses", [])
        if statuses:
            _require(
                len(statuses) == 1
                and statuses[0].get("imageDigest") in (self.image, self.image.split("@")[1]),
                "unexpected resolved image",
            )
        uri = obj.get("uri", "")
        _require(
            re.fullmatch(
                r"https://"
                + self.name(mode)
                + r"-(?:[a-z0-9]+-uc\.a|[0-9]+\.us-central1)\.run\.app",
                uri,
            ),
            "invalid Cloud Run URL",
        )
        return uri

    def uid(self, mode):
        return self._uids[mode]

    def delete(self, mode, *, expected_uid=None):
        """Re-read ownership and use the current etag. Never patch or force delete."""
        url = RUN + self._resource(mode)
        if self.same_project:
            self._job_verified = False
            self._log_request = self._operation_url = self._revision_url = None
            uid = self._uids.get(mode, expected_uid)
            _require(isinstance(uid, str) and uid, "missing lab creation UID")
            _require(expected_uid is None or expected_uid == uid, "resource UID changed")
        deadline = time.monotonic() + 360
        deleting = False
        while True:
            try:
                obj = self.request("GET", url)
            except CloudError as error:
                if error.status == 404:
                    return
                raise
            self._owned(mode, obj)
            _require(expected_uid is None or obj["uid"] == expected_uid, "resource UID changed")
            if not self.same_project and mode not in self._uids:
                # Across processes only the private receipt, mode and owner label survive.
                spec = obj.get("template", {})
                if mode == "job":
                    spec = spec.get("template", {})
                _require(
                    spec.get("serviceAccount") == self.account
                    and [c.get("image") for c in spec.get("containers", [])] == [self.image],
                    "resource does not match lab receipt",
                )
                self._uids[mode] = obj["uid"]
            # A successful delete can leave a soft-deleted tombstone.
            if obj.get("deleteTime") and not obj.get("reconciling"):
                return
            if deleting or obj.get("reconciling"):
                _pause(deadline)
                continue
            if self.same_project:
                _require(_initial_generation(obj), "resource changed")
                self._check_template(mode, obj)
            _require(isinstance(obj.get("etag"), str) and obj["etag"], "cannot delete without etag")
            try:
                target = url + "?" + urlencode({"etag": obj["etag"]})
                send = _send if self.same_project else request
                op = send("DELETE", target)
            except CloudError as error:
                if error.status == 404:
                    return
                raise
            self._wait(op)
            deleting = True
