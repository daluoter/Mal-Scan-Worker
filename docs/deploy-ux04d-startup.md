# UX-04D 正式 Demo 部署與啟動時間驗收

本次從 UX-04C 的 `c8fe556` 升級至 [UX-04D 固定版本](../deployment/acceptance/ux04d-commit.txt)，比較精簡映像與調整 Python 匯入後的啟動時間。沿用 Cloud Run Job、2 vCPU、4 GiB 和逐筆隔離。部署會使用 Cloud Build、更新維護來源及掃描 Job，並依原流程發布控制 Worker 和 Pages。請先預留維護時段與兩次掃描額度。

## 1. 準備固定版本

沿用部署 UX-04C 時的 Google 帳號、Cloud Shell 主目錄和 Cloudflare 帳號。在 [Google Cloud Console](https://console.cloud.google.com/home/dashboard?project=malscan-v2-poc) 開啟 Cloud Shell。第一次執行整段。

```bash
git clone --branch ux-04d-startup https://github.com/daluoter/Mal-Scan-Worker.git "$HOME/malscan-ux04d-guide" &&
  cd "$HOME/malscan-ux04d-guide/deployment/acceptance" &&
  bash ux04d-demo.sh prepare
```

`prepare` 會核對 UX-04C 維護來源、備份正式設定、預演 Worker 發布並建置網頁。此時尚未切換服務。

- 需要 Cloudflare 授權時，執行 `bash ux04d-demo.sh login`，在自己的瀏覽器完成授權，再執行 `bash ux04d-demo.sh prepare`。若 Node.js 過舊，先執行 `nvm install 22 && nvm use 22`。
- 若 source、plan 缺失或版本不符，先核對上次的維護路徑與已登記來源。請保留既有維護檔案。
- 重開終端機時，執行 `cd "$HOME/malscan-ux04d-guide/deployment/acceptance"` 回到原目錄接續。請保留 `~/malscan-ux04d-app` 和 `~/.malscan-ux04d-rollout/`，後續維護與驗收會使用它們。

## 2. 看到 PREPARED 後，在維護時段部署

```bash
bash ux04d-demo.sh deploy
```

工具會暫停舊更新排程與維護告警，建置並驗證候選映像，切換 Job 及維護來源，恢復排程與告警並等待新的啟用心跳。看到 `GCP_READY` 後，工具會繼續部署並核對 Cloudflare。**等到 `DEMO_READY` 才開始取樣。**

`GCP_WAIT` 會自動重查。若 Cloud Shell 中斷，在原目錄重跑同一個 `deploy` 即可讀回進度。若建置提交結果仍未知或發布出錯，保留原 release、Build ID 及檢查點，先核對原作業和排程狀態，避免重複提交。

## 3. 連續上傳兩次同一份文字檔

```bash
bash ux04d-demo.sh sample
```

1. 下載 `ux04d-local.txt`，維持原本的 13 bytes。記下映像切換後是否已有其他工作、已知的閒置時間。無法確認時註明未知。
2. 在[正式 Demo](https://malscan-v2-demo.pages.dev/) 選取檔案，按「開始分析」。**留在同一個分頁等候自動跳轉，全程不要重新整理、切換分頁或提早開啟部分報告。** 完整報告出現後按「下載目前完整 JSON 報告」，將檔案改名為 `ux04d-first.json`。
3. 立即回到上傳頁，再送一次同一個檔案。依相同步驟下載第二份根報告，改名為 `ux04d-next.json`。兩筆工作 ID 應不同。另記首份報告就緒至第二次點擊的間隔。下載等待時間不計入單筆成績。
4. 為了追蹤 P0-18，可私下保留兩筆工作狀態中的 `job_id` 與 `retention_expires_at`。到期後逐筆確認撤權，寬限 20 分鐘後依[維運手冊](cloud-demo-operations.md)核對各自的 R2 前綴。

## 4. 核對兩份報告

用 Cloud Shell 工具列的「⋮ → 上傳」將兩份 JSON 放在主目錄 `~`。執行以下指令讀回正式版本、執行與日誌。

```bash
cd "$HOME/malscan-ux04d-guide/deployment/acceptance" &&
  bash ux04d-demo.sh verify
```

| 摘要欄位 | 判讀方式 |
| --- | --- |
| `ux04d_verified` | 兩筆功能驗收均通過時為 `true`。核對版本、映像、配額、獨立執行、完整結果、九個階段、輪詢和計時。每筆有 8 個恢復點，18 次已量測寫入加上終態，推得共 19 次工作程序 PUT。 |
| `target_met` | 兩筆 `click_to_report_ready_ms` 各自不超過 60,000 ms 時，整體才為 `true`。即使未達標，仍保留通過功能驗收的兩筆原始成績。 |
| `samples[].change_vs_ux04c_ms` | 本次點擊至完整報告就緒的時間，分別減去 UX-04C 首筆 139,211 ms 或次筆 89,164 ms。負數表示較快。 |
| `samples[].startup_import_ms`、`pipeline_import_ms` | 逐筆列出 Python 入口匯入和分析流程匯入時間。 |
| `samples[].startup_change_vs_ux04c_ms` | 各區段與 UX-04C 同順序樣本的毫秒差，包括 Cloud Run 建立或資源就緒至 Started、派送受理至入口、入口至首個步驟、兩段匯入及 ClamAV 啟動與載庫。各區段可能重疊，請分開比較。 |
| `clamav_database_matches_ux04c`、`yara_rules_match_ux04c` | 兩筆新報告的病毒庫與規則須彼此一致。若新版與 UX-04C 的病毒庫 28209 或規則摘要不同，工具會顯示 `comparison_warning`，耗時僅供跨版本參考。 |

若日誌尚未齊全，稍後沿用同兩份檔案重跑 `verify`。若缺少點擊計時，先確認下載的是自動跳轉後的完整根報告。已重新整理或提早開啟部分報告的工作無法事後補計。請勿修改原始 JSON 或為達標重傳。

只需回傳終端機所列的 **`ux04d-acceptance-summary.json`** 和上述取樣間隔。原始報告、維護設定、授權資料和 `demo-cloud-evidence.json` 留在私人目錄。[UX-04C 正式基準](milestones/2026-12-13-ux04-cloud-acceptance.json)只供歷史比較。兩次取樣無法區分平台排程、快取和映像下載各自的影響，亦無法證明長期效能或實際節費。帳單與到期清理另依[進度清單](project-status.md)追蹤。
