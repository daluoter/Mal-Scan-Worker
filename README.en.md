English | [繁體中文](README.md)

# Mal-Scan-Worker

A file analysis platform built around static analysis: upload files, trace archives and embedded children, and read reports with evidence, artifact lineage, coverage and explicit reasons for unfinished work. Self-hosted installations can add CAPE dynamic analysis. The cloud demo runs the same static core with separate usage limits.

**[Open the cloud demo](https://malscan-v2-demo.pages.dev)** · [Supported formats](docs/analysis-support.md) · [v2 architecture](docs/v2-architecture.md) · [Acceptance and maintenance](docs/cloud-demo-operations.md) · [Status checklist](docs/project-status.md) · [Roadmap](docs/roadmap.md)

## Current milestone

**2026-12-08 F-05 passed production Demo acceptance for `f05-smoke.zip`.** One upload covered a PE file, a Windows shortcut, JavaScript and PowerShell. Each script produced one child file. ClamAV and YARA scanned all seven nodes, including the root. The operator confirmed all four report views, and the one correlated execution succeeded with the F-05 candidate image. [Acceptance record](docs/milestones/2026-12-08-f05-formats-cloud-acceptance.json)

**2026-12-02 F-04 passed production Demo acceptance for a damaged ZIP.** The report identified the second entry, `b-damaged.txt`, as unreadable. The operator opened the scan reports for both readable siblings. The single linked execution used the candidate image. [Deployment guide](docs/deploy-f04-archives.md) · [Acceptance record](docs/milestones/2026-12-02-f04-archive-cloud-acceptance.json) · [Other archive cases verified locally](docs/static-quality.md#f-04-壓縮檔驗收)

**2026-11-29 — The default Q-05 YARA ruleset passed production demo acceptance.** The benign text sample ran once using the expected candidate image. The report and production page showed `malscan-bundled-basic` version `1.1.0`, with 15 rules across five files. The only match, `network_iocs`, was informational and the risk score was 0. The maintainer confirmed that the project wrote the rules and retained `NOASSERTION` for licensing. Per-file disabling was verified locally. [Acceptance summary](docs/milestones/2026-11-29-q05-yara-cloud-acceptance.json) · [Rule maintenance guide](docs/yara-rule-maintenance.md) · [Status checklist](docs/project-status.md)

**2026-11-14: the first saved GCS build source passed an after-age absence check.** Of three saved objects, one had reached seven days and its exact generation returned 404; the other two were not yet eligible and were not queried. Bucket configuration and the original private baseline were unchanged; see the [acceptance record](docs/milestones/2026-11-14-build-source-expiry-acceptance.json). The remaining objects, storage reclamation and billed savings stay separate. November service and SKU reports were reviewed privately, with project scope carried forward from the user's confirmation. **Artifact Registry image storage** is the dominant net-cost SKU; see the [observation summary](docs/milestones/2026-11-14-sku-cost-observation.json). Current capacity and a 10-version reference summary were reported; see the [inventory record](docs/milestones/2026-11-14-current-registry-inventory-acceptance.json). Per-version candidate review and comparisons across periods remain open; raw billing data and amounts are not published.

**2026-11-12: the project is completing security and operational acceptance.** The cloud static core, PDF/supported Office unlocking, per-file password feedback and three attachment cases have acceptance evidence; scheduled updates, alert receipt, same-candidate recovery and one old-image cleanup have also been exercised. P0-20 adds [publication checks](docs/publication-security.md): a private-artifact guard, local secret scanning and security CI that includes documentation. GitHub Push Protection and required checks still need owner verification. Next are source expiry and costs, DO/new-root cleanup, a live rollback, then further quality, format and performance work. See [current progress](docs/project-status.md) and the [updated roadmap](docs/roadmap.md).

**2026-11-12: P0-12 passed one automatic image-cleanup case with fresh Version GET evidence.** At 00:23 Taipei the user read back a `completed` checkpoint with one selected/removed version and no pending deletion. Three subsequent GET requests at 00:29:55–00:30:01 returned 404 for old image `493fd6bd…bfc21c`, and 200 for the saved current/rollback images `f4e433ab…f8cd68` and `4b81ba05…edc975`. See the [cleanup record](docs/milestones/2026-11-12-automatic-image-cleanup-acceptance.json). The deletion and fresh presence checks are accepted; next is [GCS build-source retention observation](docs/automatic-update-storage-observation.md). Actual space reclamation and billed costs remain open, so P0-12 stays in progress.

GCS retention configuration and the initial metadata baseline also passed readback the same day, with three source objects saved; expiry remains unverified. See the [minimized summary](docs/milestones/2026-11-12-build-source-retention-baseline.json). Exact object metadata and the baseline stay private; the [security review](docs/security-notes.md#2026-11-12公開維運手冊的範圍核對) explains public runbook scope and accidental-commit protections.

**2026-11-11: P0-12 passed one interrupted-update and reconnection recovery case.** User-provided results progress from `interrupted` through reconnection confirmation and `resume_submitted` to `recovered`. The helper verified reuse of the same candidate Build, with both `recovery_verified` and `candidate_build_reused` true; acceptance was recorded at 23:37:35 Taipei. The new image is `f4e433ab…f8cd68`, with the prior current image retained for rollback; no analysis Job was executed. See the [acceptance record](docs/milestones/2026-11-11-automatic-update-recovery-acceptance.json) and [guide](docs/auto-update-recovery-rehearsal.md). Automatic cleanup/retention observations and costs remain open, so P0-12 stays in progress. A live image rollback remains separate under P0-11.

**2026-11-09: P0-12 rehearsal tooling and read-only preparation were delivered.** Local validation and the historical `prepared` baseline remain in the [delivery record](docs/milestones/2026-11-09-automatic-update-recovery-rehearsal.json); see November 11 above for the subsequent cloud rehearsal result.

**2026-11-06: P0-12 has passed one observed scheduled-refresh case and controlled alert receipt acceptance.** The November 5 dispatch at 23:23 Taipei, the sole matching successful controller and the verified release align. Daily advanced from `28172` to `28174`; the live Job image, four offline clean/EICAR controls and all three database signatures match. See the [schedule and release record](docs/milestones/2026-11-06-signed-database-refresh-acceptance.json). This is acceptance from correlated operational records; direct request ID tracing was not obtained. The previous image remains the rollback image, and alert receipt is saved as `delivery_recorded` in the [notification record](docs/milestones/2026-11-06-automatic-update-notification-acceptance.json). Interrupted-update recovery, actual automatic cleanup and costs remain open; P0-12 stays in progress.

**2026-11-05: P0-12 Monitoring configuration and healthy-point ingestion have user-provided acceptance evidence.** The [read-only inspector](docs/automatic-database-updates.md#讀回-monitoring-設定與資料點) confirmed the approved source, metrics, enabled policies and matching healthy point. Next is the [controlled failure notification test](docs/automatic-database-updates.md#受控失敗告警與收信測試). Actual notification receipt, scheduled database refreshes, recovery and costs remain open; P0-12 stays in progress.

**2026-11-04: P0-12 automated signed database updates are ready for cloud installation and acceptance.** This batch delivers a pinned-source controller, private checkpoints, failure/missing-heartbeat alerts and bounded cleanup of its own images. Cloud Scheduler checks every 12 hours and builds only when the daily database reaches three days; new candidate intents are limited to one per UTC day and 12 per UTC month, with at most four live automatic versions. It does not execute the analysis Job or consume demo scan execution quota. Installation starts paused and requires explicit activation through the [setup guide](docs/automatic-database-updates.md). A real scheduled refresh, notification delivery, recovery and costs still need cloud evidence, so P0-12 remains in progress and zero cost is not promised.

**2026-11-04: F-11 cloud smoke acceptance is complete for its three declared cases.** The historical text-attachment report and two new reports after the signed database refresh now pass: Flate EICAR PDF has two nodes scoring 100 with actual antivirus detections and a child YARA hit; Office embedding has eight nodes, seven extracted occurrences / 2,226 bytes and a root score of zero. All applicable scans completed. The user also confirmed the long-URL layout fix and supplied a screenshot. See the [acceptance record](docs/milestones/2026-11-04-document-embedded-cloud-acceptance.json) and [capability scope](docs/document-embedded.md). No repeat build or upload is needed for this batch. DO cleanup, real rollback, automated database updates, costs and per-root retention remain open.

**2026-10-20: F-10 Office cloud smoke acceptance is complete for the declared cases.** User-provided evidence covers the Job image promotion, production Pages release, wrong-password screenshot and five reports: three complete roots for normal encrypted DOCX (8 nodes / score 0), external-template DOCX (10 nodes / parent 15 / decrypted child 53), and different-password ZIP→Office (9 nodes / score 6), plus two 8-node Office detail subtrees. These cover three declared smoke cases; static coverage is complete within all five report scopes.
The screenshot shows the Office wrong-password error with one used / two remaining. The user confirms that after the ZIP used one submission, its Office child initially remained at zero used / three remaining. The final ZIP root JSON records ZIP one used / two remaining, Office two used / one remaining, and a cumulative extraction budget of 8 files / 19,196 bytes. It matches its corresponding Office subtree identity and pinned plaintext hashes, lineage and scan coverage. See the [cloud record](docs/milestones/2026-10-20-office-cloud-acceptance.json) and [status checklist](docs/project-status.md).
This acceptance covers the listed DOCX/ZIP cases. Office third-attempt exhaustion and other formats were not exercised in this cloud batch; root retention and cleanup remain under P0-18. F-03 has completed local delivery and F-11 has completed its three declared cloud smoke cases, alongside open operational follow-ups.

**2026-10-19: F-02 Office password recovery is implemented; local verification is recorded separately from cloud rollout.** Supported modern encrypted OOXML accepts a user password, preserves exact decrypted package bytes, and submits a typed child to the shared static pipeline. Missing/wrong passwords retain partial results and durable checkpoints; ZIP and each Office file use independent existing three-submission allowances. Agile AES and Standard AES have different integrity guarantees. Legacy encrypted DOC/XLS/PPT and IRM remain unsupported. See the [support boundaries](docs/office-password.md), [local evidence](docs/milestones/2026-10-19-office-password.json), and [Job→Pages deployment guide](docs/deploy-office-password.md). Production Office acceptance is tracked separately as **F-10**, with the latest accepted scope above.

The PDF/Base64 noise batch has also passed its three cloud smoke controls (0/29/84 points); see the [separate acceptance record](docs/milestones/2026-10-19-base64-cloud-acceptance.json). Historical reports remain unchanged.

**2026-10-19: the PDF password and risk feedback fixes passed this cloud manual acceptance batch.** The user confirmed wrong-password feedback, three submissions per file and high-risk parent/child presentation. The new screenshot shows a red error with one submission used and two remaining. Two new JSON reports confirm `msrs-v1.2`, a local PDF score of 4 with an effective score of 84, a decrypted child at 84 and completed static scans. See the [cloud acceptance record](docs/milestones/2026-10-19-pdf-feedback-acceptance.json).
Acceptance combines the user's manual confirmation, screenshot and completed reports; independent counters and the third-attempt limit rely on that confirmation, without new automated cloud tests. The outer ZIP's full report and Pages deployment ID were not supplied, so their values are not inferred. F-08 is complete for this acceptance scope.
The batch's local validation remains worker 852, backend 233, frontend 52 and control-plane 25 tests passed, with five opt-in skips; 12 native PDF cases passed and all 32 general native reports were revalidated against the final manifest. The [2026-10-18 record](docs/milestones/2026-10-18-pdf-feedback.json) remains unchanged.
A ZIP submission does not consume its PDF child's allowance; global execution quotas still apply. Local scores and effective subtree risks remain separate. See the [PDF workflow](docs/pdf-password.md) and [Job→Worker→Pages rollout guide](docs/deploy-pdf-feedback.md).
The [status checklist](docs/project-status.md) tracks 50 IDs, including open DO cleanup, long-term costs, live rollback and automatic database refresh. The first batch's 32 general cases, 12 PDF password cases and historical test counts remain in its [record](docs/milestones/2026-10-18-pdf-password.json); they do not replace validation of these fixes.

**2026-10-17: the second P1 static-quality batch is validated.** The corpus defines 32 cases / 28 pinned fixtures, including PE, Office and PDF structural and failure controls; all 32 native-engine cases passed. User-provided worker/Pages deployment outputs and three production demo reports have been checked for both batches. PDF password recovery is a separate subsequent batch. See the [static quality baseline](docs/static-quality.md) and [status checklist](docs/project-status.md) for evidence, completed scope and remaining work.

**2026-10-16 (Asia/Taipei): the current cloud acceptance batch is verified.** Production API tests covered nested archives, different ZIP/7z passwords with resume, a 20,000,000-byte file, and a 49-byte scan after image promotion. The 20 MB report correctly remains static `partial` because deobfuscation has a 10 MB limit; its required scans completed. See the [P0 acceptance record](docs/milestones/2026-10-15-p0-acceptance.md) for results and evidence boundaries.

Manual maintenance verified signed antivirus databases, clean/EICAR controls, image promotion and the subsequent scan's use of that image. After expiry, all four jobs had empty listings under their 28 R2 prefixes, and owner status/report requests returned 404. The project's month-to-date Google Cloud billing was reviewed in TWD: the net amount is near zero but positive before rounding. Durable Object row deletion, lifecycle settings, Cloudflare usage, longer-term costs, a live rollback and automatic database refresh remain operational follow-ups.

The **first full v2 cloud workflow**, recorded on 2026-10-15, ran on 2026-10-14 at 23:08–23:12 (Asia/Taipei). A user uploaded a 13-byte `hello.txt` through the production frontend, traversed the Cloudflare control plane, a dispatcher without Google private keys, a Cloud Run Job and private R2, and downloaded the complete static JSON report: `job_status=done`, `report_complete=true`, static analysis complete and dynamic analysis disabled.

That first execution took approximately **3 minutes 58 seconds** from creation to completion. Resource readiness to the reported start took approximately **2 minutes 45 seconds**; analysis recorded in the report took **29.3 seconds**. This is one historical baseline, not a latency guarantee. The current “queued” UI also covers execution environment preparation.

The earlier **20,000,000-byte upload / R2 download / scanning PoC** passed separately from application acceptance. See the [first cloud milestone](docs/milestones/2026-10-15-cloud-demo.md) and [local validation](docs/v2-validation.md).

## What it analyzes

| Capability | Current results |
| --- | --- |
| General static analysis | File type and hashes, ClamAV, YARA, IOCs, deobfuscation candidates and heuristic evidence |
| Format analysis | Windows PE, Office OLE/OOXML/RTF, PDF, LNK and supported scripts; depth varies by format |
| Recursive artifacts | ZIP, 7z, RAR, TAR, gzip, bzip2 and supported embedded document objects, with parent-to-child lineage |
| Passwords and resume | Password submission for supported archives, PDF and limited modern OOXML, different nested passwords, completed-stage checkpoints and cumulative extraction budgets; PDF passwords, per-file counters and risk feedback passed this cloud manual acceptance batch |
| Explainable reports | Stage states, tool/rule versions, direct and descendant risk evidence, partial results and unfinished-work reasons |
| Optional dynamic analysis | A self-hosted CAPEv2 integration adds available process, file, registry and network evidence |

Reports distinguish no detections from tool errors, missing rules, password waits, budget limits and unsupported formats. `complete` means the declared scope for that analysis finished; no detections do not guarantee a file is safe.

Legacy encrypted DOC/XLS/PPT, IRM, ISO extraction and dedicated deep analysis for ELF, Mach-O, email and APK remain unsupported. Modern OOXML password recovery has separate local and production acceptance scopes (F-02/F-10). PDF password recovery and its feedback fixes passed this cloud manual acceptance batch (F-08). RAR capabilities depend on an available external extractor. F-03 adds scoped attachment extraction; its local verification and F-11 cloud acceptance remain separate. Attachment descriptions or submitted children alone do not prove completed scans. Consult the [support matrix](docs/analysis-support.md) and each report's coverage.

## Choose a deployment mode

| Mode | Intended use | Infrastructure |
| --- | --- | --- |
| Cloud demo | Try static analysis within a limited allowance | Use the existing [demo](https://malscan-v2-demo.pages.dev), or deploy your own following the guides |
| Self-hosted static service | Accept uploads and continuously process work on your server | Docker Compose: API, Go Ingest, worker, PostgreSQL, RabbitMQ, MinIO, ClamAV and Nginx; start the frontend separately |
| One-shot static CLI | Local analysis, batch integration, container jobs and checkpoint recovery | Linux, Python and analyzer dependencies; local or S3/R2 storage, without PostgreSQL/RabbitMQ |
| Self-hosted static + dynamic | Add real behavior evidence to static results | The static service plus a working CAPE host, guests/snapshots and an isolated network |

### Cloud demo architecture

```mermaid
flowchart TD
    Browser[Browser / Cloudflare Pages] --> Control[Cloudflare Worker API]
    Control --> State[SQLite Durable Object: jobs / quotas / dispatch identity]
    Control --> Source[Private R2: source files]
    Control --> Dispatch[Cloud Run dispatcher: HMAC / single-use claim]
    Dispatch -->|Short-lived credentials from its execution identity| Job[Cloud Run Job: shared static core]
    Job --> Source
    Job --> Results[Private R2: reports / status / checkpoints]
    Control --> Results
```

The Worker retains job identity, single-use upload authorization and quotas. The dispatcher validates the signature, atomically claims dispatch, then uses short-lived credentials from its own service account to run the fixed Job. **Cloudflare stores no Google service account private key.** Source and result buckets are private; the browser uses a job capability to access its own status and report.

The demo is static-only, with these current settings:

| Item | Current setting |
| --- | --- |
| Original file size | 1–20,000,000 bytes |
| Cumulative extraction across the tree | 20 files / 100,000,000 bytes / depth 3 |
| Analysis window / Cloud Run task timeout | 840 seconds / 900 seconds |
| New-job allowance | 10 per day |
| Execution allowance | 20 per day, 40 per month; includes password resumes and dispatches with uncertain outcomes |
| Retention | Configured to 24 hours; expiry checks found all 28 R2 prefixes empty across four test jobs; DO row deletion remains unverified |

Free-tier usage is a cost target, **not a zero-bill guarantee**. Cloud Run, builds/images, Secret Manager, storage and logging require cost observation. The product's self-hosted capabilities are separate from demo quotas.

Use the [production Pages origin](https://malscan-v2-demo.pages.dev) and retain the upload tab. Its capability is stored in that tab's `sessionStorage`: refreshing preserves it, while closing the tab normally loses access. If a response is lost, check the existing job before uploading again.

To deploy your own cloud environment, read the [Cloud Run guide](deployment/cloud-run/README.md), [keyless dispatcher guide](deployment/dispatcher/README.md), [Cloudflare guide](deployment/cloudflare/README.md) and [frontend build guide](frontend/README.md). The current demo frontend uses Cloudflare Pages. The existing GitHub Pages workflow is a separate option and requires the explicit `ENABLE_GITHUB_PAGES_DEPLOY=true` setting to publish.

### Self-hosted static service: local quick start

Install Git, Docker Compose v2 and Node.js/npm for the frontend. These steps use Compose's local development defaults; Supabase, Kubernetes and sandbox VMs are not prerequisites.

For an existing checkout, update the remote from its current directory:

```bash
git remote set-url origin https://github.com/daluoter/Mal-Scan-Worker.git
```

Keep existing local and Cloud Shell directory names, along with the paths saved in `malscan-v2-*-source-path.txt`. A new clone below creates a `Mal-Scan-Worker` directory.

```bash
git clone https://github.com/daluoter/Mal-Scan-Worker.git
cd Mal-Scan-Worker
docker compose up -d --build
docker compose ps
```

The API creates tables for a new installation. If a root `.env` already exists, check `DATABASE_URL`: Compose containers should connect to `postgres:5432`, not their own `localhost`. `.env.example` documents configuration fields; its host addresses and placeholder passwords are not ready-to-use values for this Compose quick start.

Start the frontend in another terminal:

```bash
cd Mal-Scan-Worker/frontend
npm ci
VITE_BASE_PATH=/ VITE_API_BASE_URL=http://localhost:8000 npm run dev
```

Open `http://localhost:5173`; Nginx exposes the API at `http://localhost:8000`. Initial ClamAV database preparation can take time. Dynamic analysis is disabled by default. Compose credentials and exposed ports are development defaults; configure access controls and production credentials before exposing the service.

Before upgrading an existing database, back it up and stop old workers. Set `DATABASE_URL` for that database, run `poetry run alembic upgrade head` from `backend`, then start updated services. Migrations live in [backend/alembic](backend/alembic); adding model fields does not fully upgrade existing tables.

### One-shot static CLI and password resume

Use Linux, Python 3.11+, Poetry and native dependencies such as libmagic and ClamAV; RAR also requires an extractor. The example assumes a local `clamscan` installation with a valid database. Missing tools or rules leave explicit incomplete coverage.

```bash
cd worker
poetry install
export CLAMAV_MODE=cli
export YARA_RULES_PATH="$PWD/rules"

poetry run python -m malscan_worker.runtime --file /path/sample.zip --output-dir /path/analysis
# Resume with the same source, output directory and retained checkpoint
poetry run python -m malscan_worker.runtime --file /path/sample.zip --output-dir /path/analysis --resume
# Enter a root archive, PDF or supported Office password at a hidden prompt
poetry run python -m malscan_worker.runtime --file /path/sample.zip --output-dir /path/analysis --resume --ask-password
```

For a nested artifact with a different password, use `--password-artifact ARTIFACT_ID`. Keep passwords out of command-line values. A successful process exit means results were saved; inspect `batch_analysis` and `report.json` for their actual outcome.

CLI defaults are 100 extracted files, 500,000,000 expanded bytes, depth 3 and a 3,600-second attempt window. Configure `--max-files`, `--max-expanded-bytes`, `--max-depth` and `--attempt-timeout` as needed. Resume preserves cumulative tree-wide usage instead of granting another extraction budget. See the [Cloud Run guide](deployment/cloud-run/README.md) for S3/R2 adapters and private signed checkpoints.

### Self-hosted dynamic analysis: one command after configuration

First provide a CAPE host reachable from containers, API access, analysis guests/snapshots and an isolated network. Configure the root `.env`:

```dotenv
SANDBOX_ENABLED=true
SANDBOX_PROVIDER=capev2
SANDBOX_BASE_URL=https://cape.example.internal
SANDBOX_API_TOKEN=REPLACE_WITH_YOUR_CAPE_TOKEN
```

```bash
scripts/enable-sandbox.sh
```

The script first performs a read-only `/apiv2/machines/list/` check for API access and an unlocked guest, then starts the static and sandbox workers. **It does not install CAPE, create VMs, or validate guest boot/snapshot restoration.** Local HTTP fixtures validate integration and recovery; live CAPE detonation remains an external acceptance task.

Static results remain readable while dynamic evidence arrives. Provider failures retain `failed`/`unavailable` states instead of switching to mock. An uncertain submission requires reconciliation rather than blind resubmission. Mock is an explicit development choice; synthetic results never count as real behavior. Recovery and multi-task limits are documented in the [v2 architecture](docs/v2-architecture.md).

## Reports, rules and antivirus databases

Reports use `report_schema_version=mswr-report-v3` and `analysis.schema_version=mswr-analysis-v1`, with separate `static`/`dynamic` states. Artifact trees, stage coverage, risk evidence and available tool versions explain what actually ran. JSON downloads and readable partial results are supported.

| Information in the milestone report | Meaning |
| --- | --- |
| YARA `4.5.4` | The `yara-python` tool version, not the ruleset version |
| YARA rules SHA256 | Identifies the loaded rules; the bundled [5 files / 15 rules](worker/rules) are a baseline ruleset |
| ClamAV `1.4.3` | The antivirus engine version in that cloud image |
| Database `28153`, `2026-10-14 06:24:15` | That database's serial and creation timestamp, not a lasting claim of upstream freshness |

The cloud image refreshes ClamAV signatures **at build time**, not during each scan. A seven-day freshness guard reports an antivirus-stage failure when the database is too old. The automatic updater decides whether to build from database age. One scheduled refresh and an alert have passed scoped cloud acceptance. Compose uses a separate ClamAV service with its updater enabled by default. Expanding YARA also requires license and source tracking, versioning, false-positive evaluation and performance checks. [Automatic database updates](docs/automatic-database-updates.md)

Current source uses ruleset `1.1.0` and scoring policy `msrs-v1.2`. Verified high-risk descendants set a minimum effective risk for their ancestors, while local scores and direct evidence remain available. High risk does not mean confirmed malicious. Ordinary URL matches from `network_iocs` remain visible as context with zero risk weight. Raw URL/domain/IP observations also retain evidence without contributing risk by themselves. The JSP rule requires nearby request-input and process-execution strings; this is a bounded heuristic, without URL reputation or Java data-flow analysis. Rule licensing remains `NOASSERTION`, which does not grant permission. See [YARA rule maintenance](docs/yara-rule-maintenance.md) for source review, optional per-file disabling, local verification and versioned updates. Local `verified` checks files and native inventory; it does not authenticate authorship or licensing.

## Development, validation and next steps

| Location | Purpose |
| --- | --- |
| [frontend](frontend) | React/TypeScript UI with self-host and cloud-demo transports |
| [backend](backend), [ingest](ingest) | Self-hosted FastAPI query/report API and Go streaming uploads |
| [worker](worker) | Shared static stages, recursive extraction, portable runtime and CAPE adapter |
| [deployment](deployment) | Cloudflare, Cloud Run Jobs and keyless dispatcher deployment |
| [k8s](k8s), [GitHub Actions](.github/workflows) | Existing Kubernetes examples and CI/image/frontend workflows, maintained separately from the deployed cloud demo |

Local validation covers backend/worker/frontend tests, real PostgreSQL budgets and attempts, real ZIP/7z different-password recovery, full-container/S3 checkpoints and Worker-to-Python-dispatcher HTTP integration. Consult the [validation record](docs/v2-validation.md) for counts, commands and evidence boundaries. These tests do not replace live-provider or billing acceptance.

F-10 passed its three declared DOCX/ZIP password cases and F-11 passed its three declared document attachment cases in the cloud demo. The Q-06 PDF/Base64 and Office XOR fixes have passed scoped cloud acceptance. The default Q-05 ruleset passed production demo acceptance. F-04 passed production acceptance for the damaged ZIP case. F-05 passed ten local cases covering PE resources and overlay data, shortcut targets, and statically decoded script children. Four format cases also passed production acceptance in one ZIP. [F-05 quality cases](worker/quality/pe-lnk-script-v1.json) · [Office XOR acceptance](docs/milestones/2026-11-23-office-xor-cloud-acceptance.json) · [Roadmap](docs/roadmap.md)

Durable Object cleanup, long-term costs, an actual cloud rollback, the remaining automatic update checks and closure of the P0-19 platform notification are tracked in the status checklist. Live CAPE acceptance depends on available infrastructure. [Status checklist](docs/project-status.md)
