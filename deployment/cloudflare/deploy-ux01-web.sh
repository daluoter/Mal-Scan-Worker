#!/usr/bin/env bash
# UX-01 Cloud Shell release for the existing Demo Worker and Pages project.
set -euo pipefail
umask 077

sha=354ae07551ec641fd4f96d95055fd6739cd50bfa
app="$HOME/malscan-ux01-app"
state="$HOME/.malscan-ux01-rollout/web"
worker=malscan-v2-demo-control
project=malscan-v2-demo
tag="ux01-${sha:0:7}"
origin="https://$project.pages.dev"
api="https://$worker.daluoter.workers.dev"

fail() { echo "$*" >&2; exit 1; }
usage() { echo '用法：deploy-ux01-web.sh login | prepare | deploy | verify'; }
case ${1:-} in
  login|prepare|deploy|verify) action=$1 ;;
  -h|--help) usage; exit 0 ;;
  *) usage >&2; exit 2 ;;
esac
[[ "$(git -C "$app" rev-parse HEAD)" == "$sha" && -z "$(git -C "$app" status --porcelain)" ]] ||
  fail "請先準備固定版本 $sha 的乾淨應用程式目錄 $app。"
node -e 'if (+process.versions.node.split(".")[0] < 22) process.exit(1)' ||
  fail 'Cloud Shell 需要 Node.js 22 或更新版本。'
mkdir -p "$state"
cd "$state"
exec 9>web.lock
flock -n 9 || fail '另一個 Cloudflare 步驟正在執行，請等該指令結束。'

# Keep packages and the build checkout on Cloud Shell's disposable filesystem.
# Pages assets, baselines, upload intents and verified IDs survive disconnection.
work=$(cat scratch-path 2>/dev/null || true)
if [[ ! -f "$work/tools-ready" || ! -x "$work/deployment/cloudflare/node_modules/.bin/wrangler" ]]; then
  work=$(mktemp -d /tmp/malscan-ux01-web.XXXXXXXX)
  git -C "$app" archive "$sha" -- frontend deployment/cloudflare/package.json \
    deployment/cloudflare/package-lock.json | tar -x -C "$work"
  (cd "$work/deployment/cloudflare" && npm_config_cache="$work/npm-cache" npm ci --no-audit --no-fund)
  touch "$work/tools-ready"
  printf '%s\n' "$work" > scratch-path.tmp
  mv scratch-path.tmp scratch-path
fi
wrangler="$work/deployment/cloudflare/node_modules/.bin/wrangler"
if [[ "$action" == login ]]; then
  if "$wrangler" whoami --json >/dev/null 2>&1; then echo 'Cloudflare 已登入。'; exit 0; fi
  "$wrangler" login --device --no-browser
  "$wrangler" whoami --json >/dev/null
  echo 'Cloudflare 已登入。'
  exit 0
fi
"$wrangler" whoami --json >/dev/null || fail '先執行 login，完成瀏覽器授權後再重跑本步驟。'

config="$state/wrangler-ux01.json"
live_worker() { "$wrangler" deployments status --name "$worker" --json; }
pages_list() { "$wrangler" pages deployment list --project-name="$project" --environment=production --json; }
version_id() {
  jq -er '.versions | select(length == 1 and .[0].percentage == 100) | .[0].version_id |
    select(test("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))'
}
asset_hashes() { (cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum); }
pages_match() {
  jq -c --arg sha "$sha" '[.[] | select(.Environment == "Production" and .Branch == "main" and
    (.Source == $sha or .Source == $sha[:7]))]'
}

tmp=$(mktemp -d "$state/.progress.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
if [[ "$action" == prepare ]]; then
  if [[ ! -d baseline ]]; then
    mkdir "$tmp/baseline"
    live_worker > "$tmp/baseline/worker.json"
    before=$(version_id < "$tmp/baseline/worker.json") || fail '目前 Worker 流量分散到多個版本，請先核對正式版本。'
    (cd "$tmp/baseline" && "$wrangler" init --from-dash "$worker" --no-delegate-c3)
    [[ "$(live_worker | version_id)" == "$before" ]] || fail '下載設定期間 Worker 已變更，請重跑 prepare。'
    pages_list > "$tmp/baseline/pages.json"
    jq -e 'any(.[]; .Environment == "Production" and .Branch == "main")' "$tmp/baseline/pages.json" >/dev/null
    mv "$tmp/baseline" baseline
  fi
  downloaded="baseline/$worker/wrangler.jsonc"
  jq -e --arg origin "$origin" '.vars.ALLOWED_ORIGIN == $origin and .vars.GCP_PROJECT == "malscan-v2-poc"
    and .vars.GCP_REGION == "us-central1" and .vars.GCP_JOB == "malscan-v2-static-demo"' "$downloaded" >/dev/null ||
    fail '下載的正式設定與 UX-01 Demo 的來源或 Cloud Run Job 不相符。'
  python3 "$app/deployment/cloudflare/prepare-feedback-config.py" --worker-name "$worker" \
    --source "$app/deployment/cloudflare/src/worker.mjs" --downloaded-config "$downloaded" --output "$config"
  "$wrangler" deploy --config "$config" --keep-vars --dry-run --outdir "$work/worker-dry-run" >worker-dry-run.log
  if [[ ! -d build ]]; then
    (cd "$work/frontend" && npm_config_cache="$work/npm-cache" npm ci --no-audit --no-fund &&
      VITE_BASE_PATH=/ VITE_API_DEPLOYMENT=cloud-demo VITE_API_BASE_URL="$api" npm run build)
    mkdir "$tmp/build"
    cp -R "$work/frontend/dist" "$tmp/build/dist"
    asset_hashes "$tmp/build/dist" > "$tmp/build/assets.sha256"
    mv "$tmp/build" build
  fi
  asset_hashes build/dist | cmp - build/assets.sha256
  printf '%s\n' "$sha" > prepared.tmp
  mv prepared.tmp prepared
  echo 'web_prepared=true（已備份正式設定、完成 Worker dry-run 與 Pages 建置）'
  exit 0
fi
[[ "$(cat prepared 2>/dev/null)" == "$sha" ]] || fail '請先執行 prepare。'
asset_hashes build/dist | cmp - build/assets.sha256 || fail 'Pages 建置與保存的雜湊不符。'
# Keep the initial verified IDs for comparison after both samples have run.
check_recorded_id() {
  local file=$1 id=$2
  if [[ -s $file ]]; then
    [[ "$(cat "$file")" == "$id" ]] || fail "正式版本已變更，請核對 $file 與取樣時間。"
  elif [[ "$action" == verify ]]; then
    fail "缺少發布時的 $file，請先完成 deploy。"
  fi
}
current_worker_id() { live_worker | version_id; }
worker_tag() {
  "$wrangler" versions view "$1" --name "$worker" --json | jq -er --arg id "$1" \
    'select(.id == $id) | .annotations["workers/tag"] // ""'
}

current=$(current_worker_id)
current_tag=$(worker_tag "$current")
if [[ "$current_tag" != "$tag" ]]; then
  [[ "$action" == deploy ]] || fail '目前控制 Worker 未讀到 UX-01 版本。'
  [[ "$current" == "$(version_id < baseline/worker.json)" ]] ||
    fail '目前 Worker 版本與部署前讀回不同。請檢查 Cloudflare 部署紀錄。'
  [[ ! -e worker-submit-intent ]] ||
    fail 'Worker 已有發布意圖。請查 Cloudflare 的部署紀錄與原指令輸出，稍後重跑 deploy 讀回。'
  # Refresh the dashboard download immediately before publishing. Settings
  # such as routes can change independently of the Worker version.
  (cd "$tmp" && "$wrangler" init --from-dash "$worker" --no-delegate-c3)
  cmp <(jq -S . "baseline/$worker/wrangler.jsonc") <(jq -S . "$tmp/$worker/wrangler.jsonc") ||
    fail '正式設定在備份後有變更，請先核對差異與新的備份。'
  (set -C; printf '%s\n' "$sha" > worker-submit-intent)
  "$wrangler" deploy --config "$config" --keep-vars --tag "$tag" --message "UX-01 $sha"
  current=$(current_worker_id)
  [[ "$(worker_tag "$current")" == "$tag" ]] || fail '等待 Worker 切換後重跑 deploy 讀回。'
fi
curl -fsS --max-time 30 "$api/health" | jq -e '.status == "ok" and .scope == "demo_control_only"' >/dev/null
check_recorded_id worker-version-id "$current"

pages_list > "$tmp/pages.json"
pages_match < "$tmp/pages.json" > "$tmp/matches.json"
if jq -e 'length == 0' "$tmp/matches.json" >/dev/null; then
  [[ "$action" == deploy ]] || fail '正式 Pages 尚未讀到這次 commit。'
  [[ ! -e pages-submit-intent ]] ||
    fail 'Pages 已有發布意圖。請查 Cloudflare 的部署紀錄與原指令輸出，稍後重跑 deploy 讀回。'
  # Prevent an intervening production publication from being overwritten.
  cmp <(jq -r '.[0].Id' baseline/pages.json) <(jq -r '.[0].Id' "$tmp/pages.json") ||
    fail 'Pages 最新部署在備份後有變更，請先核對 Production 紀錄。'
  (set -C; printf '%s\n' "$sha" > pages-submit-intent)
  "$wrangler" pages deploy build/dist --project-name="$project" --branch=main --commit-hash="$sha" --commit-dirty=false
  pages_list > "$tmp/pages.json"
  pages_match < "$tmp/pages.json" > "$tmp/matches.json"
fi
id=$(jq -er 'select(length == 1) | .[0].Id |
  select(test("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))' "$tmp/matches.json") ||
  fail '尚未找到唯一對應的 Pages Production 部署。請核對部署清單，稍候重跑讀回。'
check_recorded_id pages-deployment-id "$id"
deployed_url=$(jq -er '.[0].Deployment' "$tmp/matches.json")
[[ "$deployed_url" =~ ^https://[a-z0-9-]+\.malscan-v2-demo\.pages\.dev/?$ ]] ||
  fail 'Pages 清單中的部署網址與正式專案不符。'
for host in "${deployed_url%/}" "$origin"; do
  curl -fsS --max-time 30 --compressed "$host/?release=$sha" -o "$tmp/index.html"
  for file in build/dist/assets/*.js build/dist/assets/*.css; do
    asset=${file#build/dist/}
    grep -Fq "/$asset" "$tmp/index.html" || fail 'Pages 尚未提供這版資產，請稍候重跑讀回。'
    curl -fsS --max-time 30 --compressed "$host/$asset" -o "$tmp/asset"
    cmp -s "$file" "$tmp/asset" || fail 'Pages 資產與本機建置不同，請稍候重跑讀回。'
  done
done
cp "$tmp/pages.json" pages-after.json
if [[ "$action" == deploy ]]; then
  printf '%s\n' "$current" > worker-version-id.tmp
  mv worker-version-id.tmp worker-version-id
  printf '%s\n' "$id" > pages-deployment-id.tmp
  mv pages-deployment-id.tmp pages-deployment-id
fi
printf 'web_verified=true\nWorker Version ID = %s\nPages Deployment ID = %s\n' "$current" "$id"
