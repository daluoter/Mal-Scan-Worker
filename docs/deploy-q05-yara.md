# Q-05 正式 Demo 部署與驗收

本輪從 Cloud Shell 更新既有 Cloud Run Job 映像、自動病毒庫更新的核准來源及 Cloudflare Pages。控制 Worker、dispatcher、IAM 和 R2 沿用現有部署。發布來源固定為 `e974966b251b53c8d8963ac434e2064c5e5dd121`，已通過 GitHub CI。流程包含候選映像建置及控制器健康探測，正式驗收僅使用一次新的良性文字檔上傳。 [規則維護手冊](yara-rule-maintenance.md)

2026-11-29 已完成預設規則包的正式 Demo 驗收。該次上傳對應到一次 Cloud Run 執行，映像與候選版本相符。正式 Pages 顯示規則來源與授權聲明，並將 `network_iocs` 列為不計入風險的資訊觀察。 [驗收紀錄](milestones/2026-11-29-q05-yara-cloud-acceptance.json)

## 1. 確認 Q-06 已恢復排程

首次從 Q-06 升級時，在 Cloud Shell 讀取目前的日常 plan 與來源。此步為唯讀。變數名稱中的 `OLD` 代表升級前使用的路徑，實際讀到的版本會隨第 4 節更新。

```bash
(
  set -eu
  Q05_OLD_SOURCE=$(cat "$HOME/malscan-v2-auto-update-source-path.txt")
  Q05_OLD_PLAN=$(cat "$HOME/malscan-v2-auto-update-plan-path.txt")
  python3 "$Q05_OLD_SOURCE/deployment/cloud-run/setup-auto-update.py" status \
    --plan-dir "$Q05_OLD_PLAN"
)
```

依輸出辨認接續位置。

- **已升級到 Q-05**。日常路徑讀出 `e974966b251b53c8d8963ac434e2064c5e5dd121`、`scheduler_state=ENABLED`，且 `registered_source_matches`、`automatic_updates_enabled`、`activation_heartbeat_verified` 均為 `true`，表示第 4 節已完成。直接到第 5 節核對 Pages。已確認 Q-05 正在 production 提供服務時，接第 6 節驗收。 [第 5 節](#5-發布既有-pages) · [第 6 節](#6-上傳一份良性文字檔驗收)
- **首次從 Q-06 開始**。預期來源為 `a3052ea1e65cc9a372d563d66e6eaaf41e32c4a4`、排程已啟用、上述三項均為 `true`，且 `controller_in_flight` 和 `controller_lease_present` 均為 `false`。符合時接第 2 節。若已開始遷移，沿用本批作業紀錄接續第 4 節。若 Q-06 尚待啟用，沿用 Q-06 的 plan 核對心跳。 [Q-06 恢復排程](deploy-q06-office-xor.md#4-驗證新來源後恢復排程)

## 2. 準備固定來源及前端

作業檔案保存在本批 Cloud Shell 私人目錄。後續各段使用同一份目錄。

```bash
(
  set -eu
  umask 077
  Q05_POINTER="$HOME/malscan-v2-q05-release-path.txt"
  if [ -s "$Q05_POINTER" ]; then
    printf '沿用 Q-05 作業目錄 %s\n' "$(cat "$Q05_POINTER")"
    exit 0
  fi
  Q05_ROOT=$(mktemp -d "$HOME/malscan-v2-q05.XXXXXX")
  Q05_COMMIT=e974966b251b53c8d8963ac434e2064c5e5dd121
  git clone --quiet --no-checkout https://github.com/daluoter/Mal-Scan-Worker.git "$Q05_ROOT/source"
  git -C "$Q05_ROOT/source" checkout --quiet --detach "$Q05_COMMIT"
  test "$(git -C "$Q05_ROOT/source" rev-parse HEAD)" = "$Q05_COMMIT"
  printf '%s\n' "$Q05_COMMIT" > "$Q05_ROOT/source-commit"
  cat "$HOME/malscan-v2-auto-update-plan-path.txt" > "$Q05_ROOT/old-plan-path"
  cat "$HOME/malscan-v2-auto-update-source-path.txt" > "$Q05_ROOT/old-source-path"
  printf '%s\n' "$Q05_ROOT" > "$Q05_POINTER"
)
```

使用 Node.js 22 或以上及既有 Cloudflare 登入。`whoami` 只供自己確認帳戶。如果登入已過期，可在 `deployment/cloudflare` 執行 `npx --no-install wrangler login --device --no-browser` 後再繼續。此步先建置前端並保存 Pages 正式版本清單。在 Pages 專案的 Production deployment 確認並記下目前實際服務的部署 ID。

```bash
(
  set -eu
  umask 077
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  Q05_SOURCE="$Q05_ROOT/source"
  cd "$Q05_SOURCE/deployment/cloudflare"
  npm ci
  node_modules/.bin/wrangler whoami
  if [ ! -s "$Q05_ROOT/pages-before.json" ]; then
    node_modules/.bin/wrangler pages deployment list \
      --project-name=malscan-v2-demo --environment=production --json \
      > "$Q05_ROOT/pages-before.json"
  fi
  cd "$Q05_SOURCE/frontend"
  npm ci
  VITE_BASE_PATH=/ \
  VITE_API_DEPLOYMENT=cloud-demo \
  VITE_API_BASE_URL=https://malscan-v2-demo-control.daluoter.workers.dev \
  npm run build
)
```

## 3. 暫停排程並建置候選

安排短維護時段。以下先暫停新排程及維護告警。看到 `phase=installed_paused`、`scheduler_state=PAUSED`、`registered_source_matches=true`，以及 `automatic_updates_enabled=false`、`controller_in_flight=false`、`controller_lease_present=false` 再建置。若控制器仍在收尾，將指令中的 `pause` 改成 `status` 重查。若舊自動候選已因病毒庫過期被拒，依第 4 節處理後再查。

```bash
(
  set -eu
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  python3 "$Q05_ROOT/source/deployment/cloud-run/setup-auto-update.py" pause \
    --plan-dir "$(cat "$Q05_ROOT/old-plan-path")"
)
```

以下提交本批的一次候選建置。舊正式映像在遷移時成為回退版。

```bash
(
  set -eu
  umask 077
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  Q05_SOURCE="$Q05_ROOT/source"
  Q05_MAINT="$Q05_SOURCE/deployment/cloud-run/maintain-demo.py"
  test "$(git -C "$Q05_SOURCE" rev-parse HEAD)" = "$(cat "$Q05_ROOT/source-commit")"
  test -z "$(git -C "$Q05_SOURCE" status --porcelain --untracked-files=all)"
  if [ -e "$Q05_ROOT/maintenance-state-path" ]; then
    echo '本批已有檢查點，請查詢下方 status。'
    exit 0
  fi
  if [ ! -s "$Q05_ROOT/maintenance-prepare.json" ]; then
    Q05_PREPARE=$(mktemp "$Q05_ROOT/prepare.XXXXXX")
    python3 "$Q05_MAINT" prepare --repository "$Q05_SOURCE" > "$Q05_PREPARE"
    mv "$Q05_PREPARE" "$Q05_ROOT/maintenance-prepare.json"
  fi
  python3 - "$Q05_ROOT/maintenance-prepare.json" <<'PY' > "$Q05_ROOT/maintenance-state-path"
import json
import sys
from pathlib import Path

result = json.loads(Path(sys.argv[1]).read_text())
assert result['phase'] == 'prepared'
print(result['state_dir'])
PY
  python3 "$Q05_MAINT" submit --repository "$Q05_SOURCE" \
    --state-dir "$(cat "$Q05_ROOT/maintenance-state-path")"
)
```

```bash
(
  set -eu
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  python3 "$Q05_ROOT/source/deployment/cloud-run/maintain-demo.py" status \
    --repository "$Q05_ROOT/source" --state-dir "$(cat "$Q05_ROOT/maintenance-state-path")"
)
```

看到 `build_verified`、`build_status=SUCCESS`、`candidate_controls.success=true` 再切換。`WORKING` 或 `QUEUED` 時重查 `status`。若提交中斷，先確認原 Build ID 或原提交意圖，沿用現有 state。若 `status` 證實仍為 `prepared` 且無已送出或待核對的提交意圖，可以使用同一份 `--state-dir` 執行 `submit`。如有拒絕或未知結果，保存摘要供診斷。 [維護手冊](cloud-demo-operations.md)

## 4. 切換候選與核准來源，恢復排程

若排程已暫停，舊自動更新仍停在 `build_verified`，且控制器對該候選回報 `candidate_database_not_fresh_enough`，先結束這筆舊更新。從舊自動更新檢查點核對 `active.release` 與 `active.files["state.json"].build_id`。保留第 2 節固定的 Q-05 發布來源，另外使用含 `retire-stale` 的工具 checkout，在同一個 Cloud Shell 預覽。

```bash
Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
old_plan=$(cat "$Q05_ROOT/old-plan-path")
read -r -p '獨立工具 checkout 的絕對路徑：' tools
read -r -p '舊自動候選的 release：' release
read -r -p '舊自動候選的映像建置 ID：' build_id
python3 "$tools/deployment/cloud-run/migrate-auto-source.py" retire-stale \
  --old-plan-dir "$old_plan" --release "$release" --build-id "$build_id"
```

預覽回報 `eligible` 後，用相同識別值加上 `--apply` 執行。

```bash
python3 "$tools/deployment/cloud-run/migrate-auto-source.py" retire-stale \
  --old-plan-dir "$old_plan" --release "$release" --build-id "$build_id" --apply
```

看到 `retired` 或 `already_retired` 後，在舊 plan 保留 `retired-<release>.json`。若第 3 節人工建置的 Q-05 候選仍在病毒庫有效期內，且建置時記錄的正式 Job 映像和設定仍與現況相符，沿用該檢查點，接續下方遷移。

```bash
(
  set -eu
  umask 077
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  Q05_MIGRATE="$Q05_ROOT/source/deployment/cloud-run/migrate-auto-source.py"
  if [ ! -f "$Q05_ROOT/migration/migration.json" ]; then
    python3 "$Q05_MIGRATE" prepare \
      --old-plan-dir "$(cat "$Q05_ROOT/old-plan-path")" \
      --maintenance-state-dir "$(cat "$Q05_ROOT/maintenance-state-path")" \
      --repository "$Q05_ROOT/source" \
      --expected-commit "$(cat "$Q05_ROOT/source-commit")" \
      --output "$Q05_ROOT/migration"
  fi
  python3 "$Q05_MIGRATE" apply --migration-dir "$Q05_ROOT/migration"
)
```

`adopted_paused` 代表 Job 和核准來源已切換，此時排程仍暫停。遇到錯誤或斷線，使用同一個 `--migration-dir` 查 `status` 並保留檢查點。`controller_build_not_terminal` 表示控制器仍在收尾，等它完成後接續。其他設定差異需先查明，再進行變更。

```bash
(
  set -eu
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  python3 "$Q05_ROOT/source/deployment/cloud-run/setup-auto-update.py" probe \
    --plan-dir "$Q05_ROOT/migration/new-plan"
)
```

首次探測通常回報 `controller_health_verified=false`，同時給出 Build ID。等 Cloud Build 結束後重跑同一段 `probe` 讀回原探測。若 Build 已 `SUCCESS` 仍為 `false`，保存該 Build 與 probe 摘要，排程維持暫停。看到 `true` 後才執行 `activate`。

```bash
(
  set -eu
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  python3 "$Q05_ROOT/source/deployment/cloud-run/migrate-auto-source.py" activate \
    --migration-dir "$Q05_ROOT/migration"
)
```

下列指令會先讀回狀態，並在新來源、排程與啟用心跳都符合時更新本機日常路徑。第一次心跳可能仍在等待，重跑這段 `status` 即可。作業目錄中的 `old-plan-path` 與 `old-source-path` 保留舊路徑。

```bash
(
  set -eu
  umask 077
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  python3 "$Q05_ROOT/source/deployment/cloud-run/setup-auto-update.py" status \
    --plan-dir "$Q05_ROOT/migration/new-plan" > "$Q05_ROOT/activation-status.json"
  python3 - "$Q05_ROOT" <<'PY'
import json
import os
import sys
import tempfile
from pathlib import Path

root = Path(sys.argv[1])
status = json.loads((root / 'activation-status.json').read_text())
print(json.dumps(status, indent=2))
assert status['source_commit'] == (root / 'source-commit').read_text().strip()
assert status['scheduler_state'] == 'ENABLED'
assert status['last_healthy_at']
for key in ('registered_source_matches', 'automatic_updates_enabled', 'activation_heartbeat_verified'):
    assert status[key] is True, key

updates = {
    'plan': str(root / 'migration/new-plan'),
    'source': str(root / 'source'),
}
for name, value in updates.items():
    pointer = Path.home() / f'malscan-v2-auto-update-{name}-path.txt'
    previous = (root / f'old-{name}-path').read_text().strip()
    assert pointer.read_text().strip() in (previous, value), name
for name, value in updates.items():
    pointer = Path.home() / f'malscan-v2-auto-update-{name}-path.txt'
    with tempfile.NamedTemporaryFile(mode='w', dir=pointer.parent, delete=False) as temp:
        temp.write(value + '\n')
    os.replace(temp.name, pointer)
print('日常操作路徑已更新。')
PY
)
```

## 5. 發布既有 Pages

在 Cloudflare 的 `Workers & Pages → malscan-v2-demo → Deployments` 核對目前提供服務的 Production 部署。若已是分支 `main` 的 `e974966`，記下 deployment ID 後接第 6 節。其餘情況執行下面整段。它會使用第 2 節的前端，若 Cloud Shell 已回收暫存目錄，就從保存的 Q-05 commit 在新的 `/tmp` 目錄重建。舊版和新版的 Pages 清單保存在本批私人目錄。

```bash
(
  set -eu
  umask 077
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  Q05_SOURCE="$Q05_ROOT/source"
  Q05_COMMIT=$(cat "$Q05_ROOT/source-commit")
  test "$Q05_COMMIT" = e974966b251b53c8d8963ac434e2064c5e5dd121
  if [ -s "$Q05_ROOT/pages-source-path" ]; then
    Q05_SOURCE=$(cat "$Q05_ROOT/pages-source-path")
  fi
  if [ ! -x "$Q05_SOURCE/deployment/cloudflare/node_modules/.bin/wrangler" ] ||
     { [ ! -e "$Q05_ROOT/pages-submit-intent" ] && [ ! -s "$Q05_SOURCE/frontend/dist/index.html" ]; }; then
    work=$(mktemp -d /tmp/malscan-q05.XXXXXXXX)
    export npm_config_cache="$work/npm-cache"
    Q05_SOURCE="$work/source"
    git clone --quiet --no-local --no-checkout "$Q05_ROOT/source" "$Q05_SOURCE"
    git -C "$Q05_SOURCE" checkout --quiet --detach "$Q05_COMMIT"
    (cd "$Q05_SOURCE/deployment/cloudflare" && npm ci --no-audit --no-fund)
    if [ ! -e "$Q05_ROOT/pages-submit-intent" ]; then
      cd "$Q05_SOURCE/frontend"
      npm ci --no-audit --no-fund
      VITE_BASE_PATH=/ VITE_API_DEPLOYMENT=cloud-demo \
        VITE_API_BASE_URL=https://malscan-v2-demo-control.daluoter.workers.dev npm run build
    fi
    pointer=$(mktemp "$Q05_ROOT/pages-source.XXXXXXXX")
    printf '%s\n' "$Q05_SOURCE" > "$pointer"
    mv "$pointer" "$Q05_ROOT/pages-source-path"
  fi
  test "$(git -C "$Q05_SOURCE" rev-parse HEAD)" = "$Q05_COMMIT"
  cd "$Q05_SOURCE/frontend"
  Q05_WRANGLER=../deployment/cloudflare/node_modules/.bin/wrangler
  list=("$Q05_WRANGLER" pages deployment list --project-name=malscan-v2-demo --environment=production --json)
  if [ ! -e "$Q05_ROOT/pages-submit-intent" ]; then
    test -s dist/index.html
    test -s "$Q05_ROOT/pages-before.json" || { echo '先依第 2 節保存目前的 Production 部署清單。'; exit 1; }
    "${list[@]}" > /dev/null
    (set -C; date -u +%Y-%m-%dT%H:%M:%SZ > "$Q05_ROOT/pages-submit-intent")
    "$Q05_WRANGLER" pages deploy dist --project-name=malscan-v2-demo --branch=main \
      --commit-hash="$Q05_COMMIT" --commit-dirty=false
  fi
  after=$(mktemp "$Q05_ROOT/pages-after.XXXXXXXX")
  "${list[@]}" > "$after"
  jq --arg sha "${Q05_COMMIT:0:7}" \
    '[.[] | select(.Branch == "main" and .Source == $sha) | {Id, Environment, Branch, Source, Status}]' "$after"
  mv "$after" "$Q05_ROOT/pages-after.json"
)
```

若上傳回應中斷，重跑此段會只查列表。以 `pages-submit-intent` 的時間、新 deployment ID 與 commit 核對已部署的版本。遇到明確失敗且查不到對應的 production 部署，先保存錯誤與列表供診斷。Pages 需要回退時，從原專案的 Deployments 選第 2 節保存的 production 版本。Job 的跨來源回退需協調核准來源與排程，沿用維護紀錄審核。 [正式 Demo](https://malscan-v2-demo.pages.dev)

## 6. 上傳一份良性文字檔驗收

在 Cloud Shell 產生品質基準中 42 bytes 的 `benign-url` 樣本。下載到電腦後，用正式 Demo 上傳一次，並保留原上傳分頁直到報告完成。若當日或當月額度用完，待可用時段再做這次驗收。

```bash
(
  set -eu
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  printf 'Documentation: https://example.com/manual\n' > "$Q05_ROOT/q05-yara-smoke.txt"
  printf '%s  %s\n' da4a3c3495fd9623d968a66b1a451313f384bcb545358624c22657f2b4459f65 \
    "$Q05_ROOT/q05-yara-smoke.txt" | sha256sum --check
)
```

完成後下載最外層完整 JSON。以下為通過條件。

| 驗收項目 | 通過條件 |
| --- | --- |
| 完整度 | `job_status=done`、`report_complete=true`、static 和 batch 都 `complete`。YARA 和 ClamAV 的階段狀態都是 `ok`。 |
| 規則清單 | `results.yara_rule_provenance` 為 `verified`、`malscan-bundled-basic`、`1.1.0`、5 檔／15 條，`manifest_sha256` 同下方。 |
| 來源與授權 | `source.authorship_status=maintainer_confirmed_project_authored`，授權為 `NOASSERTION`、`permission_verified=false`。 |
| 確認命中與介面 | `https://example.com/manual` 保留，`network_iocs` 為 `context` 資訊觀察，命中來源為 `network.yar`，根檔 0 分。新版 Pages 能查看來源與授權。停用欄位在有設定停用政策的報告才會出現。 |
| 執行關聯 | 將 root ID 連到該次 Cloud Run execution，其完整映像與本批候選吻合。 |

YARA 階段的 `rules_version` 欄位是規則內容的 SHA-256。這輪靠新 `manifest_sha256`、來源欄位和該次執行映像區分舊報告。

| 欄位 | 本輪預期 |
| --- | --- |
| 規則內容 SHA-256 | `52cc7df2f9732941bce0f079bb70b36f01f04008b0a458398ef3ee58679a7dcc` |
| `manifest_sha256` | `46ca26385a4896611ab53f6ea3f0285da102b38ad43c80d246e9d6de5438d407` |

從完成的 JSON 取得 `job_id`。這段指令只讀執行 metadata，輸出本批候選映像核對摘要。若 `linked_executions=0`，等日誌到齊後再查同一個工作。

```bash
(
  set -eu
  umask 077
  Q05_ROOT=$(cat "$HOME/malscan-v2-q05-release-path.txt")
  read -r -p '本次驗收工作的 root ID: ' Q05_ROOT_ID
  Q05_EVIDENCE="$Q05_ROOT/demo-cloud-evidence-$(date -u +%Y%m%dT%H%M%SZ).json"
  python3 "$Q05_ROOT/source/deployment/cloud-run/collect-demo-evidence.py" \
    --job-id "$Q05_ROOT_ID" --days 2 --output "$Q05_EVIDENCE"
  python3 - "$Q05_ROOT" "$Q05_EVIDENCE" "$Q05_ROOT_ID" <<'PY'
import json
import sys
from pathlib import Path

root, evidence = map(Path, sys.argv[1:3])
root_id = sys.argv[3]
record = json.loads(evidence.read_text())['observations']
plan = json.loads((root / 'migration/migration.json').read_text())['plan']
candidate = plan['candidate']['candidate_image']
correlation = record['acceptance_job_correlation'].get('data', {}).get('roots', [])
linked = {name for row in correlation if row['job_id'] == root_id for name in row['execution_names']}
executions = record['runner_executions'].get('data', {}).get('executions', [])
matched = {
    row['name'] for row in executions if row['name'] in linked
    and any(container.get('image') == candidate for container in row['containers'])
}
print(json.dumps({
    'linked_executions': len(linked),
    'matching_executions': len(matched),
    'all_execution_images_match_candidate': bool(linked) and linked == matched,
}, indent=2))
PY
)
```

提交驗收時，提供完成報告、候選映像比對摘要、新來源啟用後心跳和 Pages production 發布摘要。取證原檔、完整 plan、含帳戶連結的 Pages 列表及憑證由操作者私下保存。工作 status 的 `retention_expires_at` 留待 P0-18 使用。收集工具的 `acceptance_complete` 是固定範圍標記，實際驗收依上表和映像比對。逐檔停用已在本機驗證，這次正式 Demo 採預設規則包。 [進度清單](project-status.md)
