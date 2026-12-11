#!/usr/bin/env bash
# Resume the F-05 -> UX-01 release with the pinned operator tools' own journals.
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1

old_commit=0413a2721b5d92e3bfa5242f451a7dd0cccedb4a
commit=354ae07551ec641fd4f96d95055fd6739cd50bfa
source_dir="$HOME/malscan-ux01-app"
root="$HOME/.malscan-ux01-rollout"
tools="$source_dir/deployment/cloud-run"
migration="$root/migration"
new_plan="$migration/new-plan"
source_pointer="$HOME/malscan-v2-auto-update-source-path.txt"
plan_pointer="$HOME/malscan-v2-auto-update-plan-path.txt"

fail() { printf '%s\n' "$*" >&2; exit 1; }
pending() { printf 'GCP_WAIT %s\n' "$*"; exit 75; }

# Surface safe operator-tool errors even when the caller captures stdout as JSON.
call() {
  local output
  if output=$("$@"); then printf '%s\n' "$output"
  else printf '%s\n' "$output" >&2; return 1
  fi
}

save_line() {
  local temp
  temp=$(mktemp "$1.XXXXXXXX")
  printf '%s\n' "$2" > "$temp"
  mv -- "$temp" "$1"
}

setup_status() { call python3 "$tools/setup-auto-update.py" status --plan-dir "$1"; }

mode=${1:-status}
[[ $# -le 1 && ( $mode == status || $mode == deploy ) ]] || fail '用法：deploy-ux01-gcp.sh [status|deploy]'
head=$(git -C "$source_dir" rev-parse HEAD) || fail '先下載 UX-01 固定程式版本。'
[[ $head == "$commit" ]] || fail '應用程式 checkout 版本與 UX-01 不符。'
dirty=$(git -C "$source_dir" status --porcelain --untracked-files=all)
[[ -z $dirty ]] || fail 'UX-01 程式目錄有變更。請使用乾淨的固定版本。'
[[ -s $source_pointer && -s $plan_pointer ]] || fail '請開啟完成 F-05 部署的 Google Cloud Shell。該環境應有日常維護的 source 與 plan 路徑。'

if [[ $mode == deploy ]]; then
  mkdir -p "$root"
  exec 9>"$root/gcp.lock"
  flock -n 9 || fail '另一個視窗正在處理這次 GCP 發布。'
fi
old_plan=$(cat "$plan_pointer")
old_source=$(cat "$source_pointer")
[[ ! -s $root/old-plan-path ]] || old_plan=$(cat "$root/old-plan-path")
[[ ! -s $root/old-source-path ]] || old_source=$(cat "$root/old-source-path")
setup=(python3 "$tools/setup-auto-update.py")
migrate=(python3 "$tools/migrate-auto-source.py")

if [[ $mode == status ]]; then
  if [[ -s $migration/migration.json ]]; then
    "${migrate[@]}" status --migration-dir "$migration"
    if [[ -s $new_plan/apply-state.json ]]; then setup_status "$new_plan"; fi
  else
    status=$(setup_status "$old_plan")
    printf '%s\n' "$status"
    jq -e --arg expected "$old_commit" '.source_commit == $expected and .registered_source_matches' \
      <<< "$status" >/dev/null || fail '目前登記的來源與 F-05 不符。請核對舊 plan。'
    if [[ -s $root/maintenance-state-path ]]; then
      candidate=$(cat "$root/maintenance-state-path")
      if [[ -s $candidate/state.json ]]; then
        python3 "$tools/maintain-demo.py" inspect --state-dir "$candidate"
      fi
    fi
  fi
  exit 0
fi

check_pointers() {
  local live_source live_plan
  live_source=$(cat "$source_pointer"); live_plan=$(cat "$plan_pointer")
  [[ $live_source == "$old_source" || $live_source == "$source_dir" ]] &&
    [[ $live_plan == "$old_plan" || $live_plan == "$new_plan" ]] ||
    fail '日常維護路徑已被其他發布更新。請核對後再繼續。'
}
check_pointers
if [[ ! -f $migration/migration.json ]]; then
  status=$(setup_status "$old_plan")
  jq -e --arg expected "$old_commit" '.source_commit == $expected and .registered_source_matches' \
    <<< "$status" >/dev/null || fail '目前登記的來源與 F-05 不符。請核對舊 plan。'
  [[ -s $root/old-source-path ]] || save_line "$root/old-source-path" "$old_source"
  [[ -s $root/old-plan-path ]] || save_line "$root/old-plan-path" "$old_plan"
  if ! jq -e '.phase == "installed_paused" and .scheduler_state == "PAUSED" and .automatic_updates_enabled == false' <<< "$status" >/dev/null; then
    if jq -e '.phase != "pausing"' <<< "$status" >/dev/null; then
      jq -e '.scheduler_state == "ENABLED" and .automatic_updates_enabled and .activation_heartbeat_verified' \
        <<< "$status" >/dev/null || fail '舊排程或來源心跳與 F-05 基準不同。'
      jq -e '(.controller_in_flight or .controller_lease_present) | not' <<< "$status" >/dev/null ||
        pending '原控制器正在執行，請稍後重跑同一指令。'
    fi
    echo '正在暫停舊病毒庫排程及其維護告警。'
    status=$(call "${setup[@]}" pause --plan-dir "$old_plan")
  fi
  jq -e '.phase == "installed_paused" and .scheduler_state == "PAUSED" and .registered_source_matches
    and .automatic_updates_enabled == false and .controller_in_flight == false and .controller_lease_present == false' \
    <<< "$status" >/dev/null || pending '等待已暫停的舊控制器完成，稍後重跑同一指令。'

  if [[ ! -e $root/maintenance-state-path ]]; then
    release="db-$(date -u +%Y%m%dT%H%M%SZ)-$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')"
    save_line "$root/maintenance-state-path" "$root/$release"
  fi
  candidate=$(cat "$root/maintenance-state-path")
  maint=(python3 "$tools/maintain-demo.py")
  if [[ ! -d $candidate ]]; then
    # Publish the local baseline only after both job-before.json and state.json exist.
    staging=$(mktemp -d "$root/candidate-prepare.XXXXXXXX")
    call "${maint[@]}" prepare --repository "$source_dir" --state-dir "$staging/${candidate##*/}" >/dev/null
    mv -T "$staging/${candidate##*/}" "$candidate"
    rmdir "$staging"
  fi
  state=$(call "${maint[@]}" inspect --state-dir "$candidate")
  if [[ $(jq -er .phase <<< "$state") == prepared ]]; then
    echo '正在提交本批候選映像建置。'
    state=$(call "${maint[@]}" submit --repository "$source_dir" --state-dir "$candidate")
  else
    state=$(call "${maint[@]}" status --repository "$source_dir" --state-dir "$candidate")
  fi
  jq '{release,phase,build_id,build_status}' <<< "$state"
  case $(jq -er .phase <<< "$state") in
    build_verified) jq -e '.build_status == "SUCCESS" and .candidate_controls.success' <<< "$state" >/dev/null ||
      fail '候選映像缺少離線掃描控制的成功紀錄。' ;;
    build_submitted) pending '候選映像正在建置，稍後重跑同一指令會讀取同一個 Build。' ;;
    submission_unknown) fail '建置回應仍未知。保留本批檢查點，按上方 release 在 Cloud Build 核對原提交。' ;;
    *) fail '本次候選建置未通過，請依上方 Build ID 查看建置結果。' ;;
  esac
  staging=$(mktemp -d "$root/migration-prepare.XXXXXXXX")
  call "${migrate[@]}" prepare --old-plan-dir "$old_plan" --maintenance-state-dir "$candidate" \
    --repository "$source_dir" --expected-commit "$commit" --output "$staging/migration" >/dev/null
  mv -T "$staging/migration" "$migration"
  rmdir "$staging"
fi

progress=$(call "${migrate[@]}" status --migration-dir "$migration")
jq -e --arg expected "$commit" '.source_commit == $expected' <<< "$progress" >/dev/null ||
  fail '遷移檢查點的版本不符。'
if ! jq -e '.migration_steps.probe == "confirmed"' <<< "$progress" >/dev/null; then
  journal="$new_plan/apply-state.json"
  if [[ ! -f $journal ]] || ! jq -e '.operations["initial-probe"] != null' "$journal" >/dev/null; then
    echo '正在切換已驗證的候選映像與維護來源。'
    "${migrate[@]}" apply --migration-dir "$migration"
  fi
  probe=$(call "${setup[@]}" probe --plan-dir "$new_plan")
  if ! jq -e '.controller_health_verified' <<< "$probe" >/dev/null; then
    build_id=$(jq -er .build_id <<< "$probe")
    phase=$(gcloud builds describe "$build_id" --project=malscan-v2-poc --region=us-central1 --format='value(status)')
    case $phase in
      PENDING|QUEUED|WORKING|SUCCESS) pending "等待維護控制器的健康紀錄（Build $build_id，$phase），稍後重跑同一指令。" ;;
      *) fail "維護控制器探測未通過（Build $build_id，$phase）。請查看原建置結果。" ;;
    esac
  fi
fi

if [[ $(jq -er .phase "$new_plan/apply-state.json") != activation_submitted ]]; then
  echo '正在恢復病毒庫更新排程與維護告警。'
  "${migrate[@]}" activate --migration-dir "$migration"
fi
status=$(setup_status "$new_plan")
jq -e --arg expected "$commit" '.source_commit == $expected and .phase == "activation_submitted"
  and .registered_source_matches and .automatic_updates_enabled and .scheduler_state == "ENABLED"' \
  <<< "$status" >/dev/null || fail '新排程、啟用狀態或來源尚未核對成功。'
jq -e '.activation_heartbeat_verified and .last_healthy_at != null' <<< "$status" >/dev/null ||
  pending '排程已啟用，等待本次啟用後的新心跳。稍後重跑同一指令。'

# The same approved source may have received an automatic database refresh.
# Verify the live Ready Job against the current release in the registered plan.
image=$(python3 - "$tools/setup-auto-update.py" "$new_plan" "$commit" <<'PY'
import runpy
import sys
from pathlib import Path

# Match the import path of a direct setup-auto-update.py invocation.
sys.path.insert(0, str(Path(sys.argv[1]).resolve().parent))
setup = runpy.run_path(sys.argv[1])
try:
    tool = setup["Provisioner"](Path(sys.argv[2]))
    if tool.plan["source_commit"] != sys.argv[3]:
        raise ValueError("unexpected source")
    state, _ = tool._approved_state()
    print(state["current"]["image"])
except Exception as exc:
    print(setup["failure_summary"](exc)["error"], file=sys.stderr)
    sys.exit(1)
PY
)
check_pointers
save_line "$source_pointer" "$source_dir"
save_line "$plan_pointer" "$new_plan"
save_line "$root/gcp-image" "$image"
save_line "$root/gcp-ready" "$commit"
echo 'GCP_READY 掃描 Job、映像、維護來源及啟用後心跳均已核對。'
