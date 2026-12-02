# F-04 正式 Demo 部署與驗收

從 Google Cloud Shell 的 Bash 執行下列步驟，將已驗收的 Q-05 升級到 F-04。發布版本固定為 `1c3bcd4aefbe52671538b2d1e14ccfba6220471d`。掃描程式部署在 Google Cloud Run Job，報告頁部署在既有 Cloudflare Pages 專案 `malscan-v2-demo`。GitHub 保存程式碼與手冊。 [F-04 程式版本](https://github.com/daluoter/Mal-Scan-Worker/commit/1c3bcd4aefbe52671538b2d1e14ccfba6220471d)

**第一次請從第 1 節開始。** 第 1、2 節可在維護時段前完成。第 3、4 節會建置映像、切換掃描程式，並讓後續病毒庫更新沿用 F-04。第 5 節發布報告頁。兩邊都核對成功後，第 6 節才上傳一次 `mixed.zip`。建置會使用 Cloud Build 與映像儲存空間。

每次貼上一整個 Bash 區塊，等回到提示字元並核對結果再繼續。若 Cloud Shell 斷線，重開後回第 1 節，它會告訴你已保存哪一個步驟。

## 1. 在 Cloud Shell 查目前版本與接續位置

這是唯讀檢查。首次部署讀取日常維護路徑；若已有 F-04 作業目錄，優先查看這一批的紀錄。各段指令都在新的小括號內讀取路徑，重新連線後也能使用。

```bash
(
  set -euo pipefail
  pointer="$HOME/malscan-v2-f04-release-path.txt"
  if [ -s "$pointer" ]; then
    root=$(cat "$pointer")
    test -d "$root"
    if [ -s "$root/migration/migration.json" ]; then
      python3 "$root/source/deployment/cloud-run/migrate-auto-source.py" status \
        --migration-dir "$root/migration"
      if [ -s "$root/migration/new-plan/apply-state.json" ]; then
        python3 "$root/source/deployment/cloud-run/setup-auto-update.py" status \
          --plan-dir "$root/migration/new-plan"
      fi
      exit 0
    fi
    if [ -s "$root/maintenance-state-path" ]; then
      state=$(cat "$root/maintenance-state-path")
      if [ -s "$state/state.json" ]; then
        python3 "$root/source/deployment/cloud-run/maintain-demo.py" inspect --state-dir "$state"
      fi
    fi
    echo '已找到 F-04 本批紀錄。'
  fi
  src=$(cat "$HOME/malscan-v2-auto-update-source-path.txt")
  plan=$(cat "$HOME/malscan-v2-auto-update-plan-path.txt")
  python3 "$src/deployment/cloud-run/setup-auto-update.py" status --plan-dir "$plan"
)
```

| 你看到的狀態 | 接下來操作 |
| --- | --- |
| 首次執行，`source_commit=e974966b251b53c8d8963ac434e2064c5e5dd121`（Q-05），排程 `ENABLED`，`automatic_updates_enabled`、`registered_source_matches`、`activation_heartbeat_verified` 均為 `true`，`controller_in_flight`、`controller_lease_present` 均為 `false` | 到第 2 節準備。若控制器仍在執行，等這次排程結束，重查同一段。 |
| 已建立作業目錄，尚未暫停排程 | 繼續第 2 節。 |
| Q-05 已暫停，或本批已有維護檢查點 | 到第 3 節。已有 Build ID 時讀回原建置。 |
| 有 `migration_steps` | 第 4.1 節會辨認切換、探測與啟用的進度。若新 plan 已啟用，直接用第 4.3 節最後的狀態檢查更新日常路徑。 |
| 日常路徑已指向 F-04，來源為 `1c3bcd4aefbe52671538b2d1e14ccfba6220471d`、排程已啟用且心跳驗證成功 | 用已保存的 F-04 作業目錄接第 5 節核對 Pages。 |

初次查到其他 commit 或來源核對失敗時，先核對日常路徑與對應的 plan。已開始遷移時，舊 plan 出現 `registered_source_matches=false` 有可能是新來源已接管，以本批第 4 節紀錄判斷。

## 2. 準備 F-04 固定版本及報告頁

### 2.1 保存 F-04 作業目錄與程式版本

Cloud Shell 的 `$HOME` 保存本批檢查點和固定版程式碼。以下只下載本次 commit。每次使用同一個 Cloud Shell 視窗操作，以免同時啟動兩批作業。

```bash
(
  set -euo pipefail
  umask 077
  commit=1c3bcd4aefbe52671538b2d1e14ccfba6220471d
  pointer="$HOME/malscan-v2-f04-release-path.txt"
  if [ ! -e "$pointer" ]; then
    root=$(mktemp -d "$HOME/malscan-v2-f04.XXXXXXXX")
    printf '%s\n' "$root" > "$root/pointer.tmp"
    mv "$root/pointer.tmp" "$pointer"
  fi
  root=$(cat "$pointer")
  test -d "$root"
  if [ -e "$root/migration/migration.json" ]; then
    echo '已開始遷移，接第 4 節。'
    exit 0
  fi
  if [ ! -d "$root/source/.git" ]; then git init --quiet "$root/source"; fi
  if ! git -C "$root/source" cat-file -e "$commit^{commit}" 2>/dev/null; then
    git -C "$root/source" fetch --quiet --depth=1 https://github.com/daluoter/Mal-Scan-Worker.git "$commit"
  fi
  if ! git -C "$root/source" rev-parse --verify HEAD >/dev/null 2>&1; then
    git -C "$root/source" checkout --quiet --detach "$commit"
  fi
  test "$(git -C "$root/source" rev-parse HEAD)" = "$commit"
  test -z "$(git -C "$root/source" status --porcelain --untracked-files=all)"
  printf '%s\n' "$commit" > "$root/source-commit"
  for key in source plan; do
    saved="$root/old-$key-path"
    if [ ! -e "$saved" ]; then
      cat "$HOME/malscan-v2-auto-update-$key-path.txt" > "$saved.tmp"
      test -s "$saved.tmp"
      mv "$saved.tmp" "$saved"
    fi
  done
  printf '本批程式版本 %s\n' "$commit"
)
```

### 2.2 在暫停排程前準備報告頁

原始碼在 GitHub，正式報告頁由既有 Cloudflare Pages 專案 `malscan-v2-demo` 提供。這一步使用 Cloud Shell 的 Node.js 22 或以上，建置前端並讀取現行 Pages 部署。`npm` 快取、套件及建置放在 `/tmp`，私人作業目錄只保存路徑、資產雜湊及部署清單。Cloud Shell 重連後發現暫存目錄消失時，重跑本節即可。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  sha=$(cat "$root/source-commit")
  test "$sha" = 1c3bcd4aefbe52671538b2d1e14ccfba6220471d
  node -e 'if (Number(process.versions.node.split(".")[0]) < 22) process.exit(1)'
  src=$(cat "$root/pages-source-path" 2>/dev/null || true)
  if [ -z "$src" ] || [ ! -x "$src/deployment/cloudflare/node_modules/.bin/wrangler" ] || [ ! -s "$src/frontend/dist/index.html" ]; then
    work=$(mktemp -d /tmp/malscan-f04-pages.XXXXXXXX)
    src="$work/source"
    git clone --quiet --no-local --no-checkout "$root/source" "$src"
    git -C "$src" checkout --quiet --detach "$sha"
    export npm_config_cache="$work/npm-cache"
    (cd "$src/deployment/cloudflare" && npm ci --no-audit --no-fund)
    (cd "$src/frontend" && npm ci --no-audit --no-fund && \
      VITE_BASE_PATH=/ VITE_API_DEPLOYMENT=cloud-demo \
      VITE_API_BASE_URL=https://malscan-v2-demo-control.daluoter.workers.dev npm run build)
    pointer=$(mktemp "$root/pages-source.XXXXXXXX")
    printf '%s\n' "$src" > "$pointer"
    mv "$pointer" "$root/pages-source-path"
  fi
  test "$(git -C "$src" rev-parse HEAD)" = "$sha"
  files=$(mktemp "$root/pages-assets.XXXXXXXX")
  (cd "$src/frontend/dist" && sha256sum index.html assets/*.css assets/*.js) > "$files"
  if [ -s "$root/pages-assets.sha256" ]; then
    cmp "$files" "$root/pages-assets.sha256"
  else
    mv "$files" "$root/pages-assets.sha256"
  fi
  if [ ! -s "$root/pages-before.json" ]; then
    before=$(mktemp "$root/pages-before.XXXXXXXX")
    cd "$src/frontend"
    ../deployment/cloudflare/node_modules/.bin/wrangler pages deployment list \
      --project-name=malscan-v2-demo --environment=production --json > "$before"
    jq -e 'any(.[]; .Environment == "Production" and .Id != null)' "$before" > /dev/null
    mv "$before" "$root/pages-before.json"
  fi
  echo 'Pages 建置與原正式部署清單已保存。'
)
```

若 Wrangler 要求登入，在 Cloud Shell 執行下段並在瀏覽器完成授權，再重跑上段。接著在 Cloudflare 的 **Workers & Pages → malscan-v2-demo → Deployments → 最上方 Production → Details** 私下記下目前的 Deployment ID，供回退時辨識。

```bash
(
  set -eu
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  cd "$(cat "$root/pages-source-path")/frontend"
  ../deployment/cloudflare/node_modules/.bin/wrangler login --device --no-browser
)
```

## 3. 暫停舊排程、建置並核對候選映像

完成第 2 節後，安排維護時段。這一步會暫停病毒庫更新排程及相關維護告警。請保留時間完成第 4 節恢復排程。候選建置與控制器探測會使用 Cloud Build。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  if [ -e "$root/migration/migration.json" ]; then echo '已進入第 4 節。'; exit 0; fi
  if [ ! -s "$root/pages-before.json" ] || [ ! -s "$root/pages-assets.sha256" ]; then
    echo '請先完成第 2.2 節的建置與 Pages 讀回，再暫停排程。'; exit 1
  fi
  setup="$root/source/deployment/cloud-run/setup-auto-update.py"
  old=$(cat "$root/old-plan-path")
  status=$(python3 "$setup" status --plan-dir "$old")
  printf '%s\n' "$status"
  if jq -e '.phase == "installed_paused" and .scheduler_state == "PAUSED"' <<< "$status" >/dev/null; then
    echo '已暫停，接下方候選建置區塊。'
    exit 0
  fi
  jq -e '.source_commit == "e974966b251b53c8d8963ac434e2064c5e5dd121"
    and .registered_source_matches == true and
    (.phase == "pausing" or
      (.scheduler_state == "ENABLED" and .automatic_updates_enabled == true
      and .activation_heartbeat_verified == true and .controller_in_flight == false
      and .controller_lease_present == false))' <<< "$status" >/dev/null
  python3 "$setup" pause --plan-dir "$old"
)
```

下段會先重查舊排程、來源及控制器是否閒置，再保存本批 release 並提交一次候選建置。斷線後重跑同一段即可查既有 Build。若舊控制器仍在收尾，稍後重查第 1 節。若已暫停但舊自動候選持續卡住，先釐清該筆更新的 Build 與失敗原因。 [自動更新作業手冊](cloud-demo-operations.md)

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  if [ -e "$root/migration/migration.json" ]; then echo '已進入第 4 節。'; exit 0; fi
  src="$root/source"
  tools="$src/deployment/cloud-run"
  test "$(git -C "$src" rev-parse HEAD)" = "$(cat "$root/source-commit")"
  test -z "$(git -C "$src" status --porcelain --untracked-files=all)"
  python3 "$tools/setup-auto-update.py" status --plan-dir "$(cat "$root/old-plan-path")" |
    jq -e '.source_commit == "e974966b251b53c8d8963ac434e2064c5e5dd121"
      and .phase == "installed_paused" and .scheduler_state == "PAUSED"
      and .registered_source_matches == true and .automatic_updates_enabled == false
      and .controller_in_flight == false and .controller_lease_present == false'
  if [ ! -e "$root/maintenance-state-path" ]; then
    id=$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')
    printf '%s/db-%s-%s\n' "$root" "$(date -u +%Y%m%dT%H%M%SZ)" "$id" > "$root/state-path.tmp"
    mv "$root/state-path.tmp" "$root/maintenance-state-path"
  fi
  state=$(cat "$root/maintenance-state-path")
  maint=(python3 "$tools/maintain-demo.py")
  if [ ! -e "$state" ]; then
    "${maint[@]}" prepare --repository "$src" --state-dir "$state"
  fi
  phase=$("${maint[@]}" inspect --state-dir "$state" | jq -er .phase)
  if [ "$phase" = prepared ]; then
    "${maint[@]}" submit --repository "$src" --state-dir "$state"
  else
    "${maint[@]}" status --repository "$src" --state-dir "$state"
  fi
)
```

看到 `build_submitted`、`WORKING` 或 `QUEUED` 時，稍後再跑上段。`build_verified`、`build_status=SUCCESS`、`candidate_controls.success=true` 三項都到齊，再接第 4 節。`submission_unknown` 需查原 release 的 Cloud Build 紀錄。`build_failed` 可用原 Build ID 查看失敗步驟。

## 4. 切換 Cloud Run Job、驗證新來源並恢復排程

### 4.1 遷移至已驗證的候選映像

遷移工具會核對候選映像、舊版本、Job 設定、病毒庫的新鮮度與舊來源。成功時，原正式映像會成為回退版。候選的 daily 資料庫須在政策時限內，且時間和版號均不能早於原映像；以這次工具的實際驗證為準。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  mig="$root/source/deployment/cloud-run/migrate-auto-source.py"
  if [ ! -e "$root/migration" ]; then
    python3 "$mig" prepare --old-plan-dir "$(cat "$root/old-plan-path")" \
      --maintenance-state-dir "$(cat "$root/maintenance-state-path")" --repository "$root/source" \
      --expected-commit "$(cat "$root/source-commit")" --output "$root/migration"
  fi
  progress=$(python3 "$mig" status --migration-dir "$root/migration")
  printf '%s\n' "$progress"
  journal="$root/migration/new-plan/apply-state.json"
  if jq -e '.migration_steps.probe == "confirmed"' <<< "$progress" >/dev/null; then
    echo '啟用已開始，接第 4.3 節。'
  elif [ -s "$journal" ] && jq -e '.operations["initial-probe"] != null' "$journal" >/dev/null; then
    echo '已送出或正在核對原探測，接第 4.2 節。'
  else
    python3 "$mig" apply --migration-dir "$root/migration"
  fi
)
```

`adopted_paused` 表示正式掃描 Job 已切到候選映像，病毒庫排程仍暫停。若遷移中斷，從第 1 節查本批 migration，再用同一份 `migration` 接續第 4.1 節。`controller_build_not_terminal` 代表先等待既有控制器結束；設定或來源不符則保留摘要，確認差異再繼續。

### 4.2 驗證暫停中的控制器

```bash
(
  set -euo pipefail
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  python3 "$root/source/deployment/cloud-run/setup-auto-update.py" probe \
    --plan-dir "$root/migration/new-plan"
)
```

第一次通常會印出 Build ID 和 `controller_health_verified=false`。稍後重跑同一段，工具會核對原探測。看到 `true` 再繼續。如果 Build 已失敗，使用該 Build ID 查 Cloud Build 的失敗步驟。

### 4.3 恢復排程並等待啟用心跳

```bash
(
  set -euo pipefail
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  python3 "$root/source/deployment/cloud-run/migrate-auto-source.py" activate \
    --migration-dir "$root/migration"
)
```

以下區塊可重複執行。首次啟用時，等 `scheduler_state=ENABLED`、`registered_source_matches=true`、`automatic_updates_enabled=true`、`activation_heartbeat_verified=true`，才更新日常維護路徑。輸出「日常操作路徑已更新」後，接第 5 節。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  status=$(python3 "$root/source/deployment/cloud-run/setup-auto-update.py" status \
    --plan-dir "$root/migration/new-plan")
  printf '%s\n' "$status"
  jq -e --arg commit "$(cat "$root/source-commit")" '.source_commit == $commit
    and .scheduler_state == "ENABLED" and .last_healthy_at != null
    and .registered_source_matches == true and .automatic_updates_enabled == true
    and .activation_heartbeat_verified == true' <<< "$status" >/dev/null
  for key in source plan; do
    pointer="$HOME/malscan-v2-auto-update-$key-path.txt"
    old=$(cat "$root/old-$key-path")
    if [ "$key" = source ]; then new="$root/source"; else new="$root/migration/new-plan"; fi
    current=$(cat "$pointer")
    if [ "$current" != "$old" ] && [ "$current" != "$new" ]; then
      echo "日常 $key 路徑已變更，請先核對目前批次。"; exit 1
    fi
  done
  for key in source plan; do
    pointer="$HOME/malscan-v2-auto-update-$key-path.txt"
    if [ "$key" = source ]; then new="$root/source"; else new="$root/migration/new-plan"; fi
    tmp=$(mktemp "$HOME/malscan-f04-pointer.XXXXXXXX")
    printf '%s\n' "$new" > "$tmp"
    mv "$tmp" "$pointer"
  done
  echo '日常操作路徑已更新。'
)
```

## 5. 發布並核對正式報告頁

第 4 節確認 F-04 的排程心跳後，執行下段。上傳前會先讀取 Production 清單。同版本已登記或本輪已送過上傳時，重跑只會讀回部署並核對資產。Wrangler 將來源 commit 顯示為前七碼 `1c3bcd4`。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  sha=$(cat "$root/source-commit")
  test "$sha" = 1c3bcd4aefbe52671538b2d1e14ccfba6220471d
  src=$(cat "$root/pages-source-path")
  wrangler="$src/deployment/cloudflare/node_modules/.bin/wrangler"
  if [ ! -x "$wrangler" ] || [ ! -s "$src/frontend/dist/index.html" ]; then
    echo 'Cloud Shell 暫存已回收。請重跑第 2.2 節，再回本節。'; exit 1
  fi
  test "$(git -C "$src" rev-parse HEAD)" = "$sha"
  test -s "$root/pages-before.json"
  cd "$src/frontend/dist"
  sha256sum --check --status "$root/pages-assets.sha256"
  list=("$wrangler" pages deployment list --project-name=malscan-v2-demo --environment=production --json)
  check=$(mktemp -d /tmp/malscan-f04-readback.XXXXXXXX)
  "${list[@]}" > "$check/live.json"
  matches='[.[] | select(.Environment == "Production" and .Branch == "main" and .Source == $sha)]'
  jq --arg sha "${sha:0:7}" "$matches" "$check/live.json" > "$check/matches.json"
  if [ ! -e "$root/pages-submit-intent" ] && jq -e 'length == 0' "$check/matches.json" > /dev/null; then
    (set -C; date -u +%FT%TZ > "$root/pages-submit-intent")
    "$wrangler" pages deploy . --project-name=malscan-v2-demo --branch=main \
      --commit-hash="$sha" --commit-dirty=false
  fi
  after=$(mktemp "$root/pages-after.XXXXXXXX")
  "${list[@]}" > "$after"
  jq -e 'type == "array"' "$after" > /dev/null
  mv "$after" "$root/pages-after.json"
  jq -e --arg sha "${sha:0:7}" "$matches | if length > 0 then map({Id,Environment,Branch,Source}) else error(\"尚未讀到 F-04 部署；稍後重跑本節\") end" "$root/pages-after.json"
  site=https://malscan-v2-demo.pages.dev
  curl -fsS --compressed "$site/?release=$sha" -o "$check/index.html"
  while read -r digest asset; do
    if [ "$asset" = index.html ]; then continue; fi
    grep -Fq "/$asset" "$check/index.html"
    curl -fsS --compressed "$site/$asset" -o "$check/asset"
    printf '%s  %s\n' "$digest" "$check/asset" | sha256sum --check --status
  done < "$root/pages-assets.sha256"
  echo '正式網域已提供與本輪建置一致的 JS 與 CSS。'
)
```

在同一個 Pages 專案最上方 **Production → Details**，確認 Deployment ID 等於上段列出的 F-04 ID 之一，且狀態為 `success`。若剛發布時仍看到舊資產或查不到 ID，稍後重跑第 5 節；若持續查不到，保留 `pages-submit-intent` 和讀回清單以供診斷。需要還原報告頁時，可在同一專案按第 2.2 節記下的舊部署 ID 找回原版本。 [正式 Demo](https://malscan-v2-demo.pages.dev)

## 6. 上傳一次 mixed.zip 驗收

2026-12-02 已完成本節驗收。正式報告、候選映像及操作者核對的畫面都符合下方條件。 [正式驗收紀錄](milestones/2026-12-02-f04-archive-cloud-acceptance.json)

確認第 4 節的新來源心跳及第 5 節的正式 Pages 都已核對，再使用一次 Demo 上傳額度。於 Cloud Shell 執行下段，從固定版本的品質樣本產生 398 bytes 的良性 ZIP，瀏覽器會下載 `mixed.zip`。若下載提示未顯示，可用 Cloud Shell 的「下載檔案」選單，輸入指令印出的完整路徑。

```bash
(
  set -eu
  umask 077
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  python3 - "$root" <<'PY'
import base64
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
manifest = json.loads((root / 'source/worker/quality/archive-v1.json').read_text())
fixture = manifest['fixtures']['zip-bad-crc']
data = base64.b64decode(fixture['base64'], validate=True)
digest = hashlib.sha256(data).hexdigest()
assert digest == fixture['sha256'] == '884821fdfa4d34cf4c3796dc3428b24e447e7b13a5f52706b1981eb3be278e80'
assert len(data) == 398
target = root / 'mixed.zip'
target.write_bytes(data)
print(target)
PY
  cloudshell download "$root/mixed.zip"
)
```

重新整理正式 Demo，選取下載的 `mixed.zip`，送出一次並保留上傳分頁。完成後下載最外層報告 JSON，記下其 `job_id`。已用完額度時，保留這份樣本到下一個可上傳的時段。 [正式 Demo](https://malscan-v2-demo.pages.dev)

| 核對位置 | 這個樣本的通過條件 |
| --- | --- |
| 根報告 | `file.sha256` 與上方一致。工作結束時 `job_status=done`、`report_complete=true`；因為中間一個子檔損壞，`analysis.static.status` 與 `batch_analysis.status` 都是 `partial`。 |
| `results.archive_extract` | `extracted_count=2`、`total_extracted_bytes=51`。`failed_members` 只有一筆，`origin_path=b-damaged.txt`、`occurrence_index=1`、`reason=corrupt_zip_member`。 |
| 正式頁面與子檔 | 「未能解壓的項目（1）」顯示「第 2 項」及 `b-damaged.txt`。來源樹可分別打開 `a-before.txt`、`c-after.txt` 的結果，兩個可讀子檔的 ClamAV 與 YARA 階段均為 `ok`。 |

接著在 Cloud Shell 貼上這一段，依提示輸入剛下載的根報告 `job_id`。它讀取這次工作的成功日誌與 Cloud Run 執行紀錄，以本批候選映像的完整 digest 核對。

```bash
(
  set -eu
  umask 077
  root=$(cat "$HOME/malscan-v2-f04-release-path.txt")
  read -r -p '請輸入本次 mixed.zip 根報告的 job_id：' root_id
  evidence="$root/demo-cloud-evidence-$(date -u +%Y%m%dT%H%M%SZ).json"
  python3 "$root/source/deployment/cloud-run/collect-demo-evidence.py" \
    --job-id "$root_id" --days 2 --output "$evidence"
  python3 - "$root" "$evidence" "$root_id" <<'PY'
import json
import sys
from pathlib import Path

root, evidence = map(Path, sys.argv[1:3])
job_id = sys.argv[3]
candidate = json.loads((root / 'migration/migration.json').read_text())['plan']['candidate']['candidate_image']
observations = json.loads(evidence.read_text())['observations']
logs = observations['acceptance_job_correlation']
runs = observations['runner_executions']
if not (logs['observed'] and runs['observed']):
    raise SystemExit('尚未取得完整的日誌或執行紀錄，請檢查 failed_reads。')
linked = {name for row in logs['data']['roots'] if row['job_id'] == job_id for name in row['execution_names']}
matched = {
    row['name'] for row in runs['data']['executions'] if row['name'] in linked
    and [c.get('image') for c in row['containers']] == [candidate]
}
print(json.dumps({'linked_executions': len(linked), 'matching_executions': len(matched),
                  'all_execution_images_match_candidate': bool(linked) and matched == linked}, indent=2))
PY
)
```

本次單次上傳預期會觀察到 `linked_executions=1`、`matching_executions=1`、`all_execution_images_match_candidate=true`。若暫時為零，稍後用同一個 `job_id` 重查即可。數量或映像不符時，保留摘要以釐清是哪次執行。收集器本身的 `acceptance_complete=false` 是固定欄位，需連同上表與實際畫面判讀。交付驗收可提供根報告、畫面及映像核對摘要；原始取證檔、plan、憑證及含帳戶連結的 Pages 清單留在私人目錄。

這一筆正式驗收涵蓋損壞 ZIP、可讀子檔與報告頁。截斷、深度上限、加密 ZIP／7z 續跑及指定 RAR 變種目前有本機證據；日後擴大雲端驗收時可逐案記錄。 [F-04 案例與預期結果](static-quality.md#f-04-壓縮檔驗收)
