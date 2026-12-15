"""Create-only Cloud Run v2 fixtures for the isolated UX-04E comparison."""

import json
import os
import re
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

RUN = "https://run.googleapis.com/v2/"
CRM = "https://cloudresourcemanager.googleapis.com/v1/projects/"
IAM = "https://iam.googleapis.com/v1/projects/"
LOGGING = "https://logging.googleapis.com/v2/entries:list"
REGION = "us-central1"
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


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(method, url, body=None):
    """Keep the access token on Google API origins and provider details out of errors."""
    _require(
        method in ("GET", "POST", "DELETE")
        and (url.startswith((RUN + "projects/", CRM, IAM)) or url == LOGGING)
        and re.fullmatch(r"[!-~]+", url)
        and "#" not in url
        and not re.search(r"/projects/malscan-v2-poc(?:[/:?]|$)", url),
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


def _ready(value, revision=False):
    _require(
        not value.get("reconciling")
        and not value.get("deleteTime")
        and value.get("generation") in ("1", 1)
        and value.get("observedGeneration") == value["generation"],
        "resource changed or still reconciling",
    )
    conditions = value.get("conditions", []) if revision else [value.get("terminalCondition", {})]
    _require(
        [c.get("state") for c in conditions if c.get("type") == "Ready"] == [SUCCEEDED],
        "resource not ready",
    )


class Lab:
    """Precreated project, runner identity and immutable image. Never changes IAM."""

    def __init__(self, project, image, run_id):
        _require(
            isinstance(project, str)
            and re.fullmatch(r"[a-z][a-z0-9-]{4,28}[a-z0-9]", project)
            and project != "malscan-v2-poc",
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
        self.account = f"ux04e-runner@{project}.iam.gserviceaccount.com"
        self.parent = f"projects/{project}/locations/{REGION}"
        self._uids = {}

    def name(self, mode):
        _require(mode in ("job", "zero", "warm"), "invalid lab mode")
        return f"ux04e-{mode}-{self.run_id}"

    def _resource(self, mode):
        kind = "jobs" if mode == "job" else "services"
        return f"{self.parent}/{kind}/{self.name(mode)}"

    def preflight(self):
        """Direct grants only. Operator must also check inherited and indirect access."""
        account = request("GET", f"{IAM}{self.project}/serviceAccounts/{self.account}")
        _require(
            account.get("email") == self.account
            and account.get("projectId") == self.project
            and not account.get("disabled"),
            "lab runner identity unavailable",
        )
        policy = request(
            "POST", f"{CRM}{self.project}:getIamPolicy", {"options": {"requestedPolicyVersion": 3}}
        )
        forbidden = {
            "allUsers",
            "allAuthenticatedUsers",
            "principalSet://goog/public:all",
            f"serviceAccount:{self.account}",
        }
        _require(
            policy.get("etag") and isinstance(policy.get("bindings"), list),
            "project IAM unavailable",
        )
        for binding in policy["bindings"]:
            members = binding.get("members") if isinstance(binding, dict) else None
            _require(
                isinstance(members, list)
                and all(isinstance(m, str) and m not in forbidden for m in members),
                "unsafe project IAM",
            )

    def _spec(self, mode):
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
        deadline = time.monotonic() + 360
        name = op.get("name", "")
        _require(
            re.fullmatch(self.parent + r"/operations/[A-Za-z0-9_-]+", name), "unexpected operation"
        )
        while op.get("done") is not True:
            _pause(deadline)
            op = request("GET", RUN + name)
            _require(op.get("name") == name, "unexpected operation")
        if "error" in op:
            if op["error"].get("code") == 6:  # gRPC ALREADY_EXISTS
                raise _AlreadyExists("resource already exists", 409)
            raise CloudError("Cloud Run operation failed")
        return op.get("response", {})

    def create(self, mode):
        resource = self._resource(mode)
        self.preflight()
        collection, name = resource.rsplit("/", 1)
        key = "jobId" if mode == "job" else "serviceId"
        # Only a successful POST can enter the cleanup path. Never adopt on collision.
        op = request("POST", f"{RUN}{collection}?{key}={name}", self._spec(mode))
        try:
            created = self._wait(op)
            self._owned(mode, created)
            self._uids[mode] = created["uid"]
            return self.verify(mode)
        except _AlreadyExists:
            raise
        except BaseException:
            try:
                self.delete(mode)
            except CloudError:
                raise CloudError("create failed, cleanup unconfirmed") from None
            raise

    def _owned(self, mode, obj):
        labels = obj.get("labels", {})
        _require(
            obj.get("name") == self._resource(mode)
            and labels.get("ux04e-owner") == self.run_id
            and labels.get("ux04e-mode") == mode
            and obj.get("uid")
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

    def verify(self, mode):
        resource = self._resource(mode)
        self.preflight()
        obj = request("GET", RUN + resource)
        self._owned(mode, obj)
        self._uids.setdefault(mode, obj["uid"])
        _ready(obj)
        policy = request("GET", RUN + resource + ":getIamPolicy?options.requestedPolicyVersion=3")
        _require(policy.get("etag") and not policy.get("bindings"), "unexpected resource IAM")
        template = obj.get("template", {})
        if mode == "job":
            _require(
                template.get("taskCount") == template.get("parallelism") == 1
                and not template.get("delayExecution")
            )
            self.check_runtime(mode, template.get("template", {}))
            return resource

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
        rev = request("GET", RUN + prefix + revision)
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
        deadline = time.monotonic() + 360
        deleting = False
        while True:
            try:
                obj = request("GET", url)
            except CloudError as error:
                if error.status == 404:
                    return
                raise
            self._owned(mode, obj)
            _require(expected_uid is None or obj["uid"] == expected_uid, "resource UID changed")
            if mode not in self._uids:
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
            _require(obj.get("etag"), "cannot delete without etag")
            try:
                op = request("DELETE", url + "?" + urlencode({"etag": obj["etag"]}))
            except CloudError as error:
                if error.status == 404:
                    return
                raise
            self._wait(op)
            deleting = True
