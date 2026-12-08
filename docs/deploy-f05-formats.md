# F-05 正式 Demo 部署與驗收

從 Google Cloud Shell 的 Bash 執行下列步驟，將已驗收的 F-04 升級到 F-05。發布版本固定為 `0413a2721b5d92e3bfa5242f451a7dd0cccedb4a`。掃描程式部署在 Google Cloud Run Job，報告頁部署在既有 Cloudflare Pages 專案 `malscan-v2-demo`。GitHub 保存程式碼與手冊。 [F-05 程式版本](https://github.com/daluoter/Mal-Scan-Worker/commit/0413a2721b5d92e3bfa5242f451a7dd0cccedb4a)

**第一次請從第 1 節開始。** 第 1、2 節可在維護時段前完成。第 3、4 節會建置映像、切換掃描程式，並讓後續病毒庫更新沿用 F-05。第 5 節發布報告頁。兩邊都核對成功後，第 6 節才上傳一次 `f05-smoke.zip`。建置會使用 Cloud Build 與映像儲存空間。

每次貼上一整個 Bash 區塊，等回到提示字元並核對結果再繼續。若 Cloud Shell 斷線，重開後回第 1 節，它會告訴你已保存哪一個步驟。

請使用能管理 `malscan-v2-poc` 的 Google Cloud Shell，以及能發布 `malscan-v2-demo` 的 Cloudflare 帳戶。

## 1. 在 Cloud Shell 查目前版本與接續位置

這是唯讀檢查。首次部署讀取日常維護路徑；若已有 F-05 作業目錄，優先查看這一批的紀錄。各段指令都在新的小括號內讀取路徑，重新連線後也能使用。

```bash
(
  set -euo pipefail
  pointer="$HOME/malscan-v2-f05-release-path.txt"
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
      if [ -s "$root/pages-verified-id" ]; then
        echo '本批已記錄正式報告頁的部署 ID；接第 6 節。'
      elif [ -e "$root/pages-submit-intent" ]; then
        echo 'Pages 已記錄送出意圖；接第 5 節讀回原部署。'
      fi
      exit 0
    fi
    if [ -s "$root/maintenance-state-path" ]; then
      state=$(cat "$root/maintenance-state-path")
      if [ -s "$state/state.json" ]; then
        python3 "$root/source/deployment/cloud-run/maintain-demo.py" inspect --state-dir "$state"
      fi
    fi
    echo '已找到 F-05 本批紀錄。'
  fi
  src=$(cat "$HOME/malscan-v2-auto-update-source-path.txt")
  plan=$(cat "$HOME/malscan-v2-auto-update-plan-path.txt")
  python3 "$src/deployment/cloud-run/setup-auto-update.py" status --plan-dir "$plan"
)
```

| 你看到的狀態 | 接下來操作 |
| --- | --- |
| 首次執行，`source_commit=1c3bcd4aefbe52671538b2d1e14ccfba6220471d`（F-04），排程 `ENABLED`，`automatic_updates_enabled`、`registered_source_matches`、`activation_heartbeat_verified` 均為 `true`，`controller_in_flight`、`controller_lease_present` 均為 `false` | 到第 2 節準備。若控制器仍在執行，等這次排程結束，重查同一段。 |
| 本批已建立作業目錄，舊排程仍啟用 | 繼續第 2 節。 |
| F-04 已暫停，或本批已有維護檢查點 | 到第 3 節。已有 Build ID 時讀回原建置。 |
| 有 `migration_steps` | 第 4.1 節會辨認切換、探測與啟用的進度。新 plan 已是 `activation_submitted` 時，接第 4.3 節最後的狀態檢查。 |
| 日常路徑已指向 F-05，來源為 `0413a2721b5d92e3bfa5242f451a7dd0cccedb4a`、排程已啟用且心跳驗證成功 | 用已保存的 F-05 作業目錄接第 5 節核對 Pages。 |

初次查到其他 commit 或來源核對失敗時，先核對日常路徑與對應的 plan。表中的 `source_commit` 是上次核准部署的程式版本。部署前預期 F-04，遷移成功後才會看到 F-05。已開始遷移時，舊 plan 出現 `registered_source_matches=false` 有可能是新來源已接管，以本批第 4 節紀錄判斷。

## 2. 準備 F-05 固定版本及報告頁

### 2.1 保存 F-05 作業目錄與程式版本

Cloud Shell 的 `$HOME` 保存本批檢查點和固定版程式碼。以下只下載本次 commit。每次使用同一個 Cloud Shell 視窗操作，以免同時啟動兩批作業。

```bash
(
  set -euo pipefail
  umask 077
  commit=0413a2721b5d92e3bfa5242f451a7dd0cccedb4a
  pointer="$HOME/malscan-v2-f05-release-path.txt"
  if [ ! -e "$pointer" ]; then
    root=$(mktemp -d "$HOME/malscan-v2-f05.XXXXXXXX")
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
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  sha=$(cat "$root/source-commit")
  test "$sha" = 0413a2721b5d92e3bfa5242f451a7dd0cccedb4a
  node -e 'if (Number(process.versions.node.split(".")[0]) < 22) process.exit(1)'
  src=$(cat "$root/pages-source-path" 2>/dev/null || true)
  if [ -z "$src" ] || [ ! -x "$src/deployment/cloudflare/node_modules/.bin/wrangler" ] || [ ! -s "$src/frontend/dist/index.html" ]; then
    work=$(mktemp -d /tmp/malscan-f05-pages.XXXXXXXX)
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
    rm "$files"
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
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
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
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  if [ -e "$root/migration/migration.json" ]; then echo '已進入第 4 節。'; exit 0; fi
  if [ ! -s "$root/pages-before.json" ] || [ ! -s "$root/pages-assets.sha256" ]; then
    echo '請先完成第 2.2 節的建置與 Pages 讀回，再暫停排程。'; exit 1
  fi
  setup="$root/source/deployment/cloud-run/setup-auto-update.py"
  old=$(cat "$root/old-plan-path")
  status=$(python3 "$setup" status --plan-dir "$old")
  printf '%s\n' "$status"
  if jq -e '.source_commit == "1c3bcd4aefbe52671538b2d1e14ccfba6220471d"
      and .registered_source_matches == true and .automatic_updates_enabled == false
      and .phase == "installed_paused" and .scheduler_state == "PAUSED"' <<< "$status" >/dev/null; then
    echo '已暫停，接下方候選建置區塊。'
    exit 0
  fi
  jq -e '.source_commit == "1c3bcd4aefbe52671538b2d1e14ccfba6220471d"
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
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  if [ -e "$root/migration/migration.json" ]; then echo '已進入第 4 節。'; exit 0; fi
  src="$root/source"
  tools="$src/deployment/cloud-run"
  test "$(git -C "$src" rev-parse HEAD)" = "$(cat "$root/source-commit")"
  test -z "$(git -C "$src" status --porcelain --untracked-files=all)"
  python3 "$tools/setup-auto-update.py" status --plan-dir "$(cat "$root/old-plan-path")" |
    jq -e '.source_commit == "1c3bcd4aefbe52671538b2d1e14ccfba6220471d"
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

看到 `build_submitted`、`WORKING` 或 `QUEUED` 時，稍後再跑上段。`build_verified`、`build_status=SUCCESS`、`candidate_controls.success=true` 三項都到齊，再接第 4 節。建置驗證允許 daily 資料庫最長七天，第 4 節切換時另有 48 小時的限制。`submission_unknown` 需查原 release 的 Cloud Build 紀錄。`build_failed` 可用原 Build ID 查看失敗步驟。

## 4. 切換 Cloud Run Job、驗證新來源並恢復排程

### 4.1 遷移至已驗證的候選映像

遷移工具會核對候選映像、舊版本、Job 設定、病毒庫的新鮮度與舊來源。成功時，原正式映像會成為回退版。切換當下，候選 daily 資料庫必須在 48 小時內建立，且時間和版號都必須大於或等於目前正式映像中的值。若出現 `candidate_database_not_fresh_or_regressed`，保留原建置與狀態，核對兩邊的 daily 日期及版號再決定是否需要新候選。獨立執行 `maintain-demo.py promote` 會跳過本次來源遷移程序。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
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
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  python3 "$root/source/deployment/cloud-run/setup-auto-update.py" probe \
    --plan-dir "$root/migration/new-plan"
)
```

第一次通常會印出 Build ID 和 `controller_health_verified=false`。稍後重跑同一段，工具會核對原探測。看到 `true` 後接第 4.3 節，啟用時這筆健康紀錄必須在 24 小時內。如果一直顯示 `false`，可執行下段查看原探測。狀態為 `WORKING` 時等候；若為 `FAILURE`，依 `failureInfo` 查該步驟。

```bash
(
  set -eu
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  id=$(jq -er '.operations["initial-probe"].build_id' "$root/migration/new-plan/apply-state.json")
  gcloud builds describe "$id" --project=malscan-v2-poc --region=us-central1 \
    --format='yaml(id,status,statusDetail,failureInfo)'
)
```

### 4.3 恢復排程並等待啟用心跳

```bash
(
  set -euo pipefail
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  python3 "$root/source/deployment/cloud-run/migrate-auto-source.py" activate \
    --migration-dir "$root/migration"
)
```

以下區塊可重複執行。`phase=activation_submitted` 且 `activation_heartbeat_verified=false` 表示啟用已送出，稍後只重跑下方狀態檢查。等來源、排程與啟用後的心跳都通過，指令會印出「日常操作路徑已更新。」再接第 5 節。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  status=$(python3 "$root/source/deployment/cloud-run/setup-auto-update.py" status \
    --plan-dir "$root/migration/new-plan")
  printf '%s\n' "$status"
  jq -e --arg commit "$(cat "$root/source-commit")" '.source_commit == $commit
    and .phase == "activation_submitted" and .scheduler_state == "ENABLED" and .last_healthy_at != null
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
    tmp=$(mktemp "$HOME/malscan-f05-pointer.XXXXXXXX")
    printf '%s\n' "$new" > "$tmp"
    mv "$tmp" "$pointer"
  done
  echo '日常操作路徑已更新。'
)
```

## 5. 發布並核對正式報告頁

第 4 節確認 F-05 的排程心跳後，執行下段。上傳前會先讀取 Production 清單。同版本已登記或本輪已送過上傳時，重跑會讀回原部署。Wrangler 通常將來源 commit 顯示為前七碼 `0413a27`。Cloudflare 的部署歷史有時包含已被其他版本取代的項目，核對目前使用的版本還需要下一段的 Production ID 與正式網域資產。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  sha=$(cat "$root/source-commit")
  test "$sha" = 0413a2721b5d92e3bfa5242f451a7dd0cccedb4a
  test "$(cat "$HOME/malscan-v2-auto-update-source-path.txt")" = "$root/source"
  test "$(cat "$HOME/malscan-v2-auto-update-plan-path.txt")" = "$root/migration/new-plan"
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
  check=$(mktemp -d /tmp/malscan-f05-readback.XXXXXXXX)
  "${list[@]}" > "$check/live.json"
  matches='[.[] | select(.Environment == "Production" and .Branch == "main" and (.Source == $sha or .Source == $sha[:7]))]'
  jq --arg sha "$sha" "$matches" "$check/live.json" > "$check/matches.json"
  if [ ! -e "$root/pages-submit-intent" ] && jq -e 'length == 0' "$check/matches.json" > /dev/null; then
    (set -C; date -u +%FT%TZ > "$root/pages-submit-intent")
    "$wrangler" pages deploy . --project-name=malscan-v2-demo --branch=main \
      --commit-hash="$sha" --commit-dirty=false
  fi
  after=$(mktemp "$root/pages-after.XXXXXXXX")
  "${list[@]}" > "$after"
  jq -e 'type == "array"' "$after" > /dev/null
  mv "$after" "$root/pages-after.json"
  jq -e --arg sha "$sha" "$matches | if length > 0 then map({Id,Environment,Branch,Source}) else error(\"尚未讀到 F-05 部署，稍後重跑本節\") end" "$root/pages-after.json"
)
```

在 Cloudflare 的 **Workers & Pages → malscan-v2-demo → Deployments → 最上方 Production → Details**，確認狀態為 `success` 並複製完整 Deployment ID。把下段貼入 Cloud Shell，等提示出現後才貼上 ID。指令會比對該 ID 的 commit，再比對專屬部署網址及正式網域目前提供的 JS、CSS 與本機建置雜湊。 [正式 Demo](https://malscan-v2-demo.pages.dev)

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  sha=$(cat "$root/source-commit")
  test "$sha" = 0413a2721b5d92e3bfa5242f451a7dd0cccedb4a
  read -r -p '目前 Production → Details 的完整 Deployment ID：' id
  [[ "$id" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]
  jq -e --arg id "$id" --arg sha "$sha" 'any(.[];
    .Id == $id and .Environment == "Production" and .Branch == "main"
    and (.Source == $sha or .Source == $sha[:7]))' "$root/pages-after.json" >/dev/null
  check=$(mktemp -d /tmp/malscan-f05-assets.XXXXXXXX)
  for host in "${id:0:8}.malscan-v2-demo.pages.dev" malscan-v2-demo.pages.dev; do
    curl -fsS --compressed "https://$host/?release=$sha" -o "$check/index.html"
    while read -r digest asset; do
      if [ "$asset" = index.html ]; then continue; fi
      grep -Fq "/$asset" "$check/index.html"
      curl -fsS --compressed "https://$host/$asset" -o "$check/asset"
      printf '%s  %s\n' "$digest" "$check/asset" | sha256sum --check --status
    done < "$root/pages-assets.sha256"
    printf '資產核對成功 %s\n' "$host"
  done
  tmp=$(mktemp "$root/pages-verified-id.XXXXXXXX")
  printf '%s\n' "$id" > "$tmp"
  mv "$tmp" "$root/pages-verified-id"
  echo '正式報告頁已核對，接第 6 節。'
)
```

看到兩個網址都印出「資產核對成功」，再接正式掃描。若剛發布時仍看到舊資產或查不到 ID，稍後讀回同一筆部署。若已出現 `Deployment complete!` 或留下 `pages-submit-intent`，保留該檔案，從本節第一段讀回。若顯示本批版本只存在於歷史清單，先確認是否發生其他部署或回退。需要還原報告頁時，在同一專案按第 2.2 節記下的舊部署 ID 找回原版本。

## 6. 用一次上傳驗收 PE、捷徑與腳本

2026-12-08 本節已完成。第 6.3 節的根報告與第 6.4 節的執行映像核對均通過，操作者亦確認第 6.2 節四列畫面。 [正式驗收紀錄](milestones/2026-12-08-f05-formats-cloud-acceptance.json)

第 4.3 節已顯示「日常操作路徑已更新」、第 5 節也已核對正式網域資產後，再使用 Demo 上傳額度。整個驗收只需一個 ZIP。裡面有四個合成測試檔，各自提供不同的報告欄位。

### 6.1 產生固定樣本並下載

在 Cloud Shell 執行下段。兩支驗收工具取自固定的 GitHub 版本，保存在本批私人目錄。掃描映像與 Pages 仍使用第 2 節指定的程式版本。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  if [ ! -s "$root/pages-verified-id" ]; then echo '請先完成第 5 節的正式報告頁核對。'; exit 1; fi
  test "$(git -C "$root/source" rev-parse HEAD)" = 0413a2721b5d92e3bfa5242f451a7dd0cccedb4a
  tools_commit=8f77a3849e381d3fd7615900ce28d710e0e8bac2
  base="https://raw.githubusercontent.com/daluoter/Mal-Scan-Worker/$tools_commit/deployment/cloud-run"
  mkdir -p "$root/checks"
  for entry in 'a468ee77c7db657d51bf209cc92000b92ac55bfd1a6306ebd0104322930dd8ee make-f05-smoke.py' 'd3df70c31b84e279f12fe641184d13670a2a1b4d6bd2b52650f77246f7e224d3 verify-f05-smoke.py'; do
    read -r digest name <<< "$entry"
    if ! (cd "$root/checks" && printf '%s  %s\n' "$digest" "$name" | sha256sum --check --status) 2>/dev/null; then
      file=$(mktemp "$root/checks/tool.XXXXXXXX")
      curl -fsSL --retry 2 "$base/$name" -o "$file"
      printf '%s  %s\n' "$digest" "$file" | sha256sum --check --status
      mv "$file" "$root/checks/$name"
    fi
  done
  cd "$root"
  python3 checks/make-f05-smoke.py --source "$root/source" --output "$root/f05-smoke.zip"
  printf '%s  %s\n' '090cd2a29ffada5a97f287ff6bef8c578c4daa6b109d43ab8f02ba94ae01b633' f05-smoke.zip | sha256sum --check
  printf '下載路徑：%s/f05-smoke.zip\n' "$root"
  cloudshell download "$root/f05-smoke.zip"
)
```

預期檔案大小為 **3,333 bytes**。若瀏覽器沒有出現下載提示，使用 Cloud Shell 右上角選單的「下載檔案」，填入指令印出的完整路徑。若公司裝置攔下含 EXE 或捷徑的 ZIP，可留到允許測試的裝置上操作。

### 6.2 上傳一次並核對正式報告頁

開啟正式 Demo，選取 `f05-smoke.zip`，上傳一次並保留原分頁。待工作完成，在同一個瀏覽器的來源樹打開下列四個檔案。配額按 UTC 計算。若出現 `daily_demo_limit_reached`，下一個日週期從台北時間 08:00 開始；若為 `monthly_demo_limit_reached`，下一個月週期從 UTC 月份更替當天的台北時間 08:00 開始。已有工作 ID 時，回原分頁查看該工作。 [正式 Demo 上傳頁](https://malscan-v2-demo.pages.dev)

| 點開的子檔 | 在正式報告頁核對 |
| --- | --- |
| `pe-resource-suspicious.exe` | 「已記錄的 PE 資源」列出位移 1152、大小 1024 bytes 的內嵌 PE 資料。「檔尾附加資料（overlay）」另列位移 2560、大小 22 bytes 的 ZIP 結構。兩段都應顯示自身的 SHA-256。 |
| `lnk-relative.lnk` | 「捷徑欄位與來源」可見相對路徑 `.\notes\reader.txt`，展開欄位可查到來源結構 `StringData` 和欄位 `RelativePath`。 |
| `script-js-literal.js` | 「腳本靜態解碼」列出來源範圍 `[19, 47)` 和大小 21 bytes。點「查看子檔分析」，可讀到這個衍生文字檔的掃描結果。 |
| `script-ps-literal.ps1` | 同一面板列出範圍 `[37, 65)` 和大小 21 bytes。「查看子檔分析」能從這個 PowerShell 父檔開啟自己的子報告。兩個子報告的內容 SHA-256 相同。 |

回到**最外層 `f05-smoke.zip`** 報告，記下其 `job_id`，按「下載目前完整 JSON 報告」。在 Cloud Shell 的選單選「上傳檔案」，將剛下載的 JSON 放到家目錄。此動作只複製報告到 Cloud Shell，沒有送出新的掃描。

### 6.3 核對根報告與衍生子檔

在下段提示貼上最外層工作的 ID。若瀏覽器下載的 JSON 檔名有 `(1)` 等後綴，依提示輸入上傳至 Cloud Shell 後的完整路徑。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  read -r -p '最外層 f05-smoke.zip 報告的 job_id：' job_id
  report="$HOME/malscan-report-$job_id.json"
  if [ ! -s "$report" ]; then
    read -r -p 'Cloud Shell 上根報告的絕對路徑（含 .json，勿加引號）：' report
  fi
  if [ -s "$root/smoke-job-id" ] && [ "$(cat "$root/smoke-job-id")" != "$job_id" ]; then
    echo '本批已保存另一個根工作，請核對報告與 job_id。'; exit 1
  fi
  tmp=$(mktemp "$root/report-check.XXXXXXXX")
  python3 "$root/checks/verify-f05-smoke.py" --sample "$root/f05-smoke.zip" \
    --report "$report" --job-id "$job_id" | tee "$tmp"
  mv "$tmp" "$root/smoke-report-check.json"
  printf '%s\n' "$job_id" > "$root/smoke-job-id"
)
```

通過時，摘要會列出 `report_verified=true`、`archive_members=4`、`decoded_children=2`、`artifacts_with_clamav_and_yara=7`。四個直接子檔中，兩個腳本各有一個可追溯的衍生子檔，連同根工作共七個節點。檢查會核對兩個文字子檔的 SHA-256 及 ClamAV、YARA 掃描結果。若檢查失敗，先確認下載的是已完成的最外層報告。可以回原工作重新下載。

### 6.4 核對這次掃描實際使用的映像

使用第 6.3 節已核對的工作 ID，讀取 Cloud Run 執行紀錄與成功日誌，再比對第 4 節採用的候選映像。建議在 Pages 查核後接著驗收。病毒庫排程之後可能發布另一個映像，即使掃描程式來源相同，映像 digest 也會改變。原始雲端紀錄會留在本批私人目錄。

```bash
(
  set -euo pipefail
  umask 077
  root=$(cat "$HOME/malscan-v2-f05-release-path.txt")
  job_id=$(cat "$root/smoke-job-id")
  dir=$(mktemp -d "$root/smoke-evidence.XXXXXXXX")
  python3 "$root/source/deployment/cloud-run/collect-demo-evidence.py" \
    --job-id "$job_id" --days 2 --output "$dir/evidence.json"
  jq -e --arg id "$job_id" --slurpfile migration "$root/migration/migration.json" '
    $migration[0].plan.candidate.candidate_image as $image
    | .observations.acceptance_job_correlation as $logs
    | .observations.runner_executions as $runs
    | if ($logs.observed and $runs.observed and ($image | type == "string" and test("@sha256:[0-9a-f]{64}$")))
      then . else error("候選映像或雲端讀取未確認") end
    | [$logs.data.roots[] | select(.job_id == $id)] as $roots
    | [$roots[].execution_names[]] | unique as $names
    | [$runs.data.executions[] | select(.name as $n | $names | index($n) != null)] as $executions
    | [$executions[] | select([.containers[].image] == [$image])] as $matching
    | {linked_executions: ($names | length), matching_executions: ($matching | length),
       all_execution_images_match_candidate: (($names | length) == 1 and ($matching | length) == 1 and ($executions | length) == 1),
       execution_succeeded: ([$matching[] | select(.completion_time != null and (.succeeded_count | tonumber) == 1
         and (.failed_count | tonumber) == 0 and (.cancelled_count | tonumber) == 0)] | length == 1),
       correlation_complete: (($roots | length) == 1 and $roots[0].records_without_execution_name == 0
         and $logs.data.possibly_truncated == false)}
  ' "$dir/evidence.json" | tee "$dir/execution-check.json"
  jq -e '.all_execution_images_match_candidate and .execution_succeeded and .correlation_complete' \
    "$dir/execution-check.json" >/dev/null
  echo '已核對本次工作的成功執行與 F-05 候選映像。'
)
```

預期 `linked_executions=1`、`matching_executions=1`，其餘三個核對欄位都為 `true`。剛掃完而關聯數為 0 時，稍候用同一個工作 ID 重跑第 6.4 節。映像不符或觀察到多筆執行時，保留摘要與工作時間，核對期間是否發生排程更新或重試，再判定這筆工作的版本。收集器的 `acceptance_complete=false` 是通用收集結果；本次以報告內容、實際映像及頁面操作三項證據驗收。

**回報驗收時**，提供第 6.3、6.4 節的摘要，以及第 6.2 節四列是否都通過。完整雲端取證檔、plan、帳號資訊及有存取權限的連結請保存在私人目錄。這次正式測試涵蓋一個 ZIP 的四個格式案例；十案完整範圍見 [F-05 本機品質紀錄](static-quality.md#f05-quality)。
