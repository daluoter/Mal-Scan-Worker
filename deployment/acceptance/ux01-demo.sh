#!/usr/bin/env bash
# Operator entry point for the production Demo in Google Cloud Shell.
set -euo pipefail
umask 077

guide=$(cd "$(dirname "$0")/../.." && pwd)
source "$guide/deployment/acceptance/demo-release.sh"
gcp="$guide/deployment/cloud-run/deploy-ux01-gcp.sh"
web="$guide/deployment/cloudflare/deploy-ux01-web.sh"

usage() {
  echo "用法：bash deployment/acceptance/$release-demo.sh prepare | login | deploy | sample | verify"
}

require_file() {
  if [[ ! -s "$1" ]]; then
    echo "$2" >&2
    exit 1
  fi
}

prepare_source() {
  mkdir -p "$rollout"
  if [[ ! -e "$app" ]]; then
    # Build the checkout privately before publishing its path. A disconnected
    # fetch cannot turn a partial clone into the source used for a later build.
    stage=$(mktemp -d "$rollout/checkout.XXXXXXXX")
    git clone --quiet --no-checkout --no-local "$guide" "$stage/app"
    git -C "$stage/app" checkout --quiet --detach "$revision"
    mv -T --no-clobber "$stage/app" "$app"
    rmdir "$stage" 2>/dev/null || true
  fi
  if [[ "$(git -C "$app" rev-parse HEAD)" != "$revision" ]] ||
     [[ -n "$(git -C "$app" status --porcelain --untracked-files=all)" ]]; then
    echo "請核對 $app，部署需要乾淨的 ${revision:0:7} checkout。此目錄保留供維護排程使用。" >&2
    exit 1
  fi
}

verify_samples() {
  local first="$HOME/${release}-first.json" second="$HOME/${release}-next.json" first_id second_id readback
  require_file "$first" "請將第一份根報告命名為 ${release}-first.json，上傳至 Cloud Shell 的主目錄。"
  require_file "$second" "請將第二份根報告命名為 ${release}-next.json，上傳至同一個主目錄。"
  first_id=$(jq -er '.job_id | strings' "$first")
  second_id=$(jq -er '.job_id | strings' "$second")
  if [[ "$first_id" == "$second_id" ]]; then
    echo '兩個檔案是同一個工作。請核對下載的兩份根報告。' >&2
    exit 1
  fi
  require_file "$rollout/gcp-image" '尚未取得 GCP 正式映像，請先完成 deploy。'
  bash "$web" "${release_args[@]}" verify
  readback=$(mktemp -d "$rollout/readback.XXXXXXXX")
  python3 "$app/deployment/cloud-run/collect-demo-evidence.py" --days 30 \
    --job-id "$first_id" --job-id "$second_id" --output "$readback/demo-cloud-evidence.json"
  local summary="$readback/$release-acceptance-summary.json"
  echo "本次驗收摘要存放於 $summary" >&2
  python3 "$guide/deployment/cloud-run/verify-ux01-timing.py" "${release_args[@]}" \
    --migration "$rollout/migration/migration.json" --image-file "$rollout/gcp-image" \
    --inventory "$readback/demo-cloud-evidence.json" "$first" "$second" | tee "$summary"
}

case "${1:-}" in
  prepare)
    prepare_source
    bash "$gcp" "${release_args[@]}" status
    bash "$web" "${release_args[@]}" prepare
    echo 'PREPARED：準備完成。安排好維護時段後，執行 deploy。'
    ;;
  login)
    prepare_source
    bash "$web" "${release_args[@]}" login
    ;;
  deploy)
    if [[ "$(cat "$rollout/web/prepared" 2>/dev/null)" != "$revision" ]]; then
      echo '請先完成 prepare，讓 Cloudflare 登入、正式設定及前端建置先通過檢查。' >&2
      exit 1
    fi
    prepare_source
    # Only deliberate GCP_WAIT responses are polled. Auth, configuration and
    # unknown-submission errors remain visible without resubmitting a build.
    while true; do
      if bash "$gcp" "${release_args[@]}" deploy; then break; else result=$?; fi
      if (( result != 75 )); then exit "$result"; fi
      echo '60 秒後會自動讀回原進度。中斷後可以用同一個 deploy 接續。'
      sleep 60
    done
    bash "$web" "${release_args[@]}" deploy
    echo 'DEMO_READY：可以下載固定檔案，並到正式 Demo 上傳兩次。'
    ;;
  sample)
    mkdir -p "$rollout"
    printf 'Hello world!\n' > "$rollout/${release}-local.txt"
    cloudshell download "$rollout/${release}-local.txt"
    ;;
  verify)
    verify_samples
    ;;
  help|--help|-h) usage ;;
  *) usage >&2; exit 1 ;;
esac
