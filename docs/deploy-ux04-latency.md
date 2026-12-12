# UX-04 正式 Demo 部署與雙次驗收

把 UX-03 的 `7855035` 升級到 **`c8fe556`**。請沿用上次的 Google 帳號、Cloud Shell 主目錄及 Cloudflare 帳號。需要更新 Cloud Run Job 及 Pages，工具也會依既有流程發布及核對控制 Worker。維持 2 vCPU、4 GiB，不新增常駐服務。部署會使用 Cloud Build，兩次上傳各消耗一次掃描額度。

## 1. 在原本的 Cloud Shell 準備

開啟 [Google Cloud Console](https://console.cloud.google.com/home/dashboard?project=malscan-v2-poc)，按右上方「啟用 Cloud Shell」。第一次執行請貼上整段。

```bash
git clone --branch ux-04-latency https://github.com/daluoter/Mal-Scan-Worker.git "$HOME/malscan-ux04-guide" &&
  cd "$HOME/malscan-ux04-guide/deployment/acceptance" &&
  bash ux04-demo.sh prepare
```

`prepare` 會核對上次的維護來源、備份正式設定、預演 Worker 發布並建置網頁。這一步尚未切換正式服務。

- 若提示 Cloudflare 授權，執行 `bash ux04-demo.sh login`，用自己的瀏覽器完成登入，再執行 `bash ux04-demo.sh prepare`。
- 若 Node 版本過舊，執行 `nvm install 22 && nvm use 22` 再重試。若缺少維護的 source 或 plan，確認使用部署 UX-03 的主目錄，保留既有維護檔案。
- 中途重開終端機時，先執行 `cd "$HOME/malscan-ux04-guide/deployment/acceptance"` 再接續，不必重新 clone。請保留工具建立的 `~/malscan-ux04-app` 供後續維護。

## 2. 看到 PREPARED 後，在維護時段部署

```bash
bash ux04-demo.sh deploy
```

工具會暫停舊排程與告警、建置映像、核對 Job、切換維護來源、恢復排程並檢查心跳。出現 `GCP_READY` 後會接著處理 Cloudflare 控制 Worker 和 Pages。請等到 **`DEMO_READY`** 才開始取樣。

`GCP_WAIT` 會自動重查。若 Cloud Shell 中斷，回到同一目錄再次執行 `deploy`。如果出現「提交結果未知」或其他錯誤，保留原 Build ID、release 與 `~/.malscan-ux04-rollout/`，先核對原作業及維護排程狀態，避免重複送出建置。

## 3. 下載範例，連續上傳兩次

```bash
bash ux04-demo.sh sample
```

1. 下載 `ux04-local.txt`，維持原樣。開啟[正式 Demo](https://malscan-v2-demo.pages.dev/)，選擇這個 13-byte 文字檔並按「開始分析」。
2. **停留在進度頁，等它自動開啟完整報告。全程不要重新整理、切換分頁或提早點進部分報告。** 按「下載目前完整 JSON 報告」，把第一份改名為 `ux04-first.json`。下載前等待的時間不會算入成績。
3. 回到上傳頁，立即再送一次相同檔案。等自動跳轉後下載第二份報告，改名為 `ux04-next.json`。兩筆工作 ID 應不同。另記第一筆前已知的閒置時間與兩筆操作間隔。
4. 供 P0-18 追蹤時，可私下保留各自工作狀態回應中的 `job_id` 與 `retention_expires_at`。到期後按[維運手冊](cloud-demo-operations.md)核對撤權及清理。請勿分享請求標頭、授權資料或完整網路記錄。

## 4. 在 Cloud Shell 驗證兩份報告

使用 Cloud Shell 工具列的「⋮ → 上傳」，將兩份改名後的 JSON 放在主目錄 `~`。執行下列指令。

```bash
cd "$HOME/malscan-ux04-guide/deployment/acceptance" &&
  bash ux04-demo.sh verify
```

| 摘要欄位 | 如何判讀 |
| --- | --- |
| `ux04_verified` | `true` 表示版本、映像、配額、兩筆獨立執行、掃描結果、輪詢與計時符合驗收條件。每筆有 8 個恢復點，含終態推得 19 次工作程序寫入。 |
| `target_met` | 整體為 `true` 代表兩筆點擊至完整報告就緒都不超過 60,000 ms。若為 `false` 且驗證通過，保留結果供分析，無須為達標重傳。 |
| `samples[].click_to_report_ready_ms` | 每筆實測的瀏覽器等待毫秒數。 |
| `samples[].change_vs_ux03_ms` | 本次減去 UX-03 對應的 95,086 或 87,519 ms。負數表示本次較快。 |

如缺少 GCP 日誌，稍後沿用兩份檔案重跑 `verify`。若提示點擊計時缺漏，先檢查是否下載原分頁自動跳轉後的完整根報告。重新整理或提早開啟部分報告的工作無法事後補計。請勿手改 JSON。

請回傳終端機印出路徑中的 **`ux04-acceptance-summary.json`** 和兩次取樣間隔。原始報告、維護設定及 `demo-cloud-evidence.json` 留在私人目錄。帳單和到期清理依[進度清單](project-status.md)另行追蹤。[基準及比較限制](ux-04-latency.md)
