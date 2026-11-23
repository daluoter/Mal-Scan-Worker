# Q-06 正式部署與 Office XML 驗收

Q-06 的應用程式版本是 `a3052ea1e65cc9a372d563d66e6eaaf41e32c4a4`。它讓正常 Office XML 保留原始網址證據，並移除零金鑰 XOR 造成的誤加分。正式發布需要協調 Cloud Run Job 的映像與自動病毒庫更新的核准來源。採用既有 Demo，從已登入原專案的 Cloud Shell 分段操作。[本機品質紀錄](static-quality.md) · [自動更新與手動部署](automatic-database-updates.md#核准來源與手動部署)

**2026-11-23 已通過限定雲端驗收。** 固定 DOCX 的三個 XML 子檔各為 0 分，內嵌 PDF 已完成靜態掃描，且掃描所用的映像與本批候選吻合。 [驗收摘要](milestones/2026-11-23-office-xor-cloud-acceptance.json)

## 1. 準備本批作業目錄

由發布訊息取得含遷移工具且通過 CI 的完整工具 commit。以下兩份 checkout 各自固定版本。應用程式 checkout 是候選映像的建置來源。作業目錄保存原 plan 路徑、各階段摘要與新 plan。

```bash
(
  set -e
  umask 077
  Q06_POINTER="$HOME/malscan-v2-q06-release-path.txt"
  if [ -e "$Q06_POINTER" ]; then
    echo '已有本批作業，請沿用原目錄和檢查點。'
    exit 1
  fi
  read -r -p '已驗證的遷移工具完整 commit: ' Q06_TOOL_COMMIT
  [[ "$Q06_TOOL_COMMIT" =~ ^[0-9a-f]{40}$ ]]
  Q06_ROOT=$(mktemp -d "$HOME/malscan-v2-q06.XXXXXX")
  Q06_APP_COMMIT=a3052ea1e65cc9a372d563d66e6eaaf41e32c4a4
  Q06_REMOTE=https://github.com/daluoter/Mal-Scan-Worker.git
  git clone --quiet --no-checkout "$Q06_REMOTE" "$Q06_ROOT/tools"
  git -C "$Q06_ROOT/tools" checkout --quiet --detach "$Q06_TOOL_COMMIT"
  test -f "$Q06_ROOT/tools/deployment/cloud-run/migrate-auto-source.py"
  git clone --quiet --no-checkout "$Q06_REMOTE" "$Q06_ROOT/app"
  git -C "$Q06_ROOT/app" checkout --quiet --detach "$Q06_APP_COMMIT"
  test "$(git -C "$Q06_ROOT/app" rev-parse HEAD)" = "$Q06_APP_COMMIT"
  cat "$HOME/malscan-v2-auto-update-plan-path.txt" > "$Q06_ROOT/old-plan-path"
  cat "$HOME/malscan-v2-auto-update-source-path.txt" > "$Q06_ROOT/old-source-path"
  printf '%s\n' "$Q06_ROOT" > "$Q06_POINTER"
  printf 'Q-06 作業目錄 %s\n' "$Q06_ROOT"
)
```

## 2. 暫停舊排程並建置候選映像

安排短維護時段，開始後讓本批獨占正式 Job 與排程的變更。暫停會停住 Scheduler 的新觸發與維護告警，已啟動的控制器會繼續收尾。若維護接近現行病毒庫的七天有效窗，先核對現行與候選的簽章病毒庫日期及離線控制。七天從 daily 資料庫的產生時間起算。此流程的候選映像建置、新來源暫停探測及恢復排程後的健康檢查各有 Cloud Build 紀錄，最後的 DOCX 上傳才會建立分析工作。

```bash
(
  set -e
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  python3 "$Q06_ROOT/tools/deployment/cloud-run/setup-auto-update.py" pause \
    --plan-dir "$(cat "$Q06_ROOT/old-plan-path")"
)
```

等到 `phase=installed_paused`、`scheduler_state=PAUSED`、`registered_source_matches=true`，且 `automatic_updates_enabled`、`controller_in_flight`、`controller_lease_present` 均為 `false`。若還在收尾，將上方 `pause` 換成 `status` 重查。狀態符合後再執行下方建置。這會提交一次 Cloud Build 並產生候選映像。遷移工具也會查排隊中的控制器。若出現 `controller_build_not_terminal`，等該工作結束再沿用同一批作業。

```bash
(
  set -e
  umask 077
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  test ! -e "$Q06_ROOT/maintenance-prepare.json"
  test ! -e "$Q06_ROOT/maintenance-state-path"
  test "$(git -C "$Q06_ROOT/app" rev-parse HEAD)" = a3052ea1e65cc9a372d563d66e6eaaf41e32c4a4
  test -z "$(git -C "$Q06_ROOT/app" status --porcelain --untracked-files=all)"
  Q06_MAINT="$Q06_ROOT/app/deployment/cloud-run/maintain-demo.py"
  python3 "$Q06_MAINT" prepare --repository "$Q06_ROOT/app" \
    > "$Q06_ROOT/maintenance-prepare.json"
  python3 - "$Q06_ROOT/maintenance-prepare.json" <<'PY' > "$Q06_ROOT/maintenance-state-path"
import json
import sys
from pathlib import Path

result = json.loads(Path(sys.argv[1]).read_text())
assert result['phase'] == 'prepared'
print(result['state_dir'])
PY
  test "$(git -C "$Q06_ROOT/app" rev-parse HEAD)" = a3052ea1e65cc9a372d563d66e6eaaf41e32c4a4
  test -z "$(git -C "$Q06_ROOT/app" status --porcelain --untracked-files=all)"
  python3 "$Q06_MAINT" submit --repository "$Q06_ROOT/app" \
    --state-dir "$(cat "$Q06_ROOT/maintenance-state-path")"
)
```

重連或等待建置時，用同一批檢查點查詢 `status`。

```bash
(
  set -e
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  python3 "$Q06_ROOT/app/deployment/cloud-run/maintain-demo.py" status \
    --repository "$Q06_ROOT/app" --state-dir "$(cat "$Q06_ROOT/maintenance-state-path")"
)
```

進入下一步前需看到 `phase=build_verified`、`build_status=SUCCESS`，以及 `candidate_controls.success=true`。保存 `candidate_image` 的完整 digest。建置失敗、結果未明或檢查點不完整時，先保留這批紀錄供核對。

## 3. 準備並套用來源遷移

遷移工具會將已驗證的候選、這次的原 plan 與私人作業紀錄綁在一起。`prepare` 先保存可核對的本機意圖。確認前一步的舊版、新版 digest 與候選來源一致，再執行 `apply`。

```bash
(
  set -e
  umask 077
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  python3 "$Q06_ROOT/tools/deployment/cloud-run/migrate-auto-source.py" prepare \
    --old-plan-dir "$(cat "$Q06_ROOT/old-plan-path")" \
    --maintenance-state-dir "$(cat "$Q06_ROOT/maintenance-state-path")" \
    --repository "$Q06_ROOT/app" \
    --expected-commit a3052ea1e65cc9a372d563d66e6eaaf41e32c4a4 \
    --output "$Q06_ROOT/migration"
)
```

```bash
(
  set -e
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  python3 "$Q06_ROOT/tools/deployment/cloud-run/migrate-auto-source.py" apply \
    --migration-dir "$Q06_ROOT/migration"
)
```

`apply` 會切換 Job 映像、核准來源與排程指向，並保存舊正式映像為新回退版，沿用映像持有及建置紀錄。預期 `phase=adopted_paused`，輸出含 `new_plan_dir`。若遇到斷線或回應未知，用同一目錄執行 `status --migration-dir` 查本機紀錄。沿用同一 `apply` 時，工具會先讀回已記錄的操作。若仍停在 `pending` 或顯示拒絕原因，保留作業紀錄與暫停狀態，由維護者依已讀回的階段接續。跨來源回退也須協調 Job、核准來源與排程，需另行審核。

## 4. 驗證新來源後恢復排程

把 `apply` 回報的 `new_plan_dir` 完整路徑保存在本批作業目錄下的 `new-plan-path`。用新 plan 發起暫停狀態探測。重跑 `probe` 會核對既有探測，不另送一次正常已記錄的探測。

```bash
(
  set -e
  umask 077
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  if [ ! -e "$Q06_ROOT/new-plan-path" ]; then
    read -r -p '遷移結果的 new_plan_dir: ' Q06_NEW_PLAN
    test -f "$Q06_NEW_PLAN/plan.json"
    printf '%s\n' "$Q06_NEW_PLAN" > "$Q06_ROOT/new-plan-path"
  fi
  python3 "$Q06_ROOT/tools/deployment/cloud-run/setup-auto-update.py" probe \
    --plan-dir "$(cat "$Q06_ROOT/new-plan-path")"
)
```

收到 `controller_health_verified=true` 後，讓遷移工具核對該探測的 Build 和健康紀錄，再恢復排程。

```bash
(
  set -e
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  python3 "$Q06_ROOT/tools/deployment/cloud-run/migrate-auto-source.py" activate \
    --migration-dir "$Q06_ROOT/migration"
  python3 "$Q06_ROOT/tools/deployment/cloud-run/setup-auto-update.py" status \
    --plan-dir "$(cat "$Q06_ROOT/new-plan-path")"
)
```

確認 `source_commit` 為 Q-06 commit、`registered_source_matches=true`、`scheduler_state=ENABLED`、`automatic_updates_enabled=true`、`activation_heartbeat_verified=true`，並看到新的 `last_healthy_at`。心跳尚未出現時繼續查新 plan 的 `status`。只有這些條件均通過，才更新日常指令所用的路徑指標。舊 plan 與來源路徑仍保留在本批作業目錄內。

```bash
(
  set -e
  umask 077
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  Q06_TOOLS="$Q06_ROOT/tools/deployment/cloud-run"
  python3 "$Q06_TOOLS/setup-auto-update.py" status \
    --plan-dir "$(cat "$Q06_ROOT/new-plan-path")" > "$Q06_ROOT/activation-status.json"
  python3 - "$Q06_ROOT" <<'PY'
import json
import os
import sys
import tempfile
from pathlib import Path

root = Path(sys.argv[1])
status = json.loads((root / 'activation-status.json').read_text())
assert status['source_commit'] == 'a3052ea1e65cc9a372d563d66e6eaaf41e32c4a4'
assert status['scheduler_state'] == 'ENABLED'
assert status['registered_source_matches'] is True
assert status['automatic_updates_enabled'] is True
assert status['activation_heartbeat_verified'] is True
updates = (
    ('auto-update-source', (root / 'old-source-path').read_text().strip(), str(root / 'tools')),
    ('auto-update-plan', (root / 'old-plan-path').read_text().strip(),
     (root / 'new-plan-path').read_text().strip()),
)
for name, old, new in updates:
    pointer = Path.home() / f'malscan-v2-{name}-path.txt'
    assert pointer.read_text().strip() in (old, new), f'指標已由其他作業變更: {name}'
for name, _, new in updates:
    pointer = Path.home() / f'malscan-v2-{name}-path.txt'
    with tempfile.NamedTemporaryFile(mode='w', dir=pointer.parent, delete=False) as temp:
        temp.write(new + '\n')
    os.replace(temp.name, pointer)
print('日常操作路徑已更新。')
PY
)
```

這次映像來自人工維護建置，來源、Build ID 及離線控制以本次 `maintain-demo.py` 檢查點和遷移紀錄核對。`inspect-auto-update.py --current-release` 所查的自動建置證明，適用於之後透過排程成功建置並切換的映像。

## 5. 用一份固定 DOCX 驗收正式 Demo

在裝置上保留先前提供的 `office-embedded-pdf.docx`，或在 Cloud Shell 由本批的已核准應用程式 checkout 重建。固定樣本 2,134 bytes，生成器會核對 manifest 的 SHA-256。

```bash
(
  set -e
  umask 077
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  cd "$Q06_ROOT/app"
  PYTHONPATH="$PWD/worker/src" python3 - "$Q06_ROOT/office-embedded-pdf.docx" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

from malscan_worker.quality.document_embedded_fixtures import build_document_embedded_fixture

profile = 'office-embedded-pdf'
manifest = json.loads(Path('worker/quality/document-embedded-v1.json').read_text())
case = next(case for case in manifest['cases'] if case['profile'] == profile)
payload = build_document_embedded_fixture(profile)
assert len(payload) == case['bytes']
assert hashlib.sha256(payload).hexdigest() == case['sha256']
output = Path(sys.argv[1])
with output.open('xb') as stream:
    stream.write(payload)
print(output)
PY
)
```

用同一份 DOCX 在[正式 Demo](https://malscan-v2-demo.pages.dev)上傳一次。完成後下載最外層完整 JSON，保留同一工作的 status。

| 驗收項目 | 通過條件 |
| --- | --- |
| 工作與報告 | `job_status=done`、`report_complete=true`，靜態及批次分析皆為 `complete`。根報告含 8 節點，提取 7 次共 2,226 bytes。 |
| XOR 與原始證據 | `[Content_Types].xml`、`_rels/.rels`、`word/_rels/document.xml.rels` 各為 0 分，沒有 XOR 技術加分，原始命名空間網址及位置仍可查閱。 |
| 附件 | `word/embeddings/attachment.pdf` 的來源與子檔身份可核對，所列適用掃描均成功。 |
| 執行關聯 | 按工作 ID 取得這次 Cloud Run execution 的映像，核對與遷移的候選 digest 相同。僅看到 Job 目前映像只能核對 Job 設定。 |

用本次工作的 root ID 查執行關聯。從輸出的 `observations.acceptance_job_correlation.data.roots` 找到該工作的 `execution_names`，再到 `observations.runner_executions.data.executions` 核對同名 execution 所列 `containers[].image`。

```bash
(
  set -e
  umask 077
  Q06_ROOT=$(cat "$HOME/malscan-v2-q06-release-path.txt")
  read -r -p '本次驗收工作的 root ID: ' Q06_ROOT_ID
  python3 "$Q06_ROOT/tools/deployment/cloud-run/collect-demo-evidence.py" \
    --job-id "$Q06_ROOT_ID" --days 2 \
    --output "$Q06_ROOT/demo-cloud-evidence-$(date -u +%Y%m%dT%H%M%SZ).json"
)
```

若證據尚未讀到，等待日誌到齊再查。保存原始報告、status 的 `retention_expires_at`、候選 digest 與執行對應在私人作業目錄。後續的到期核對另列 P0-18。 [唯讀證據查詢](cloud-demo-operations.md#3-保存-gcp-用量與成本證據)
