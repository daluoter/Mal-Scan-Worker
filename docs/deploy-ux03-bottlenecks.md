# UX-03 正式 Demo 部署與人工驗收

從正式 UX-02 應用程式 `6c64b43` 升級至 **`7855035`**。請沿用部署 UX-02 的 Google 帳號、Cloud Shell 主目錄及 Cloudflare 帳號。本版包含 Cloud Run Job、Cloudflare 控制 Worker 和 Pages。三者都要更新，才能在下載的 JSON 看到完整計時。部署會使用 Cloud Build，驗收會消耗兩次上傳及兩次掃描額度。

## 1. 先在 Cloud Shell 準備

開啟 [Google Cloud 的 malscan-v2-poc 專案](https://console.cloud.google.com/home/dashboard?project=malscan-v2-poc)，按右上方 **啟用 Cloud Shell**。在畫面下方的終端機貼上整段。這一步讀回維護來源、備份正式設定、預演 Worker 發布及建置網頁，尚未切換正式服務。

```bash
git clone --branch ux-03-bottleneck-analysis https://github.com/daluoter/Mal-Scan-Worker.git "$HOME/malscan-ux03-guide" &&
  cd "$HOME/malscan-ux03-guide/deployment/acceptance" &&
  bash ux03-demo.sh prepare
```

- 若需 Cloudflare 授權，執行 `bash ux03-demo.sh login`，照提示在自己的瀏覽器登入，再執行 `bash ux03-demo.sh prepare`。
- 若 Node.js 版本過舊，執行 `nvm install 22 && nvm use 22` 後再執行 `prepare`。若提示舊來源不符，先核對是否使用 UX-02 當時的主目錄和維護設定，保留現有紀錄。
- 下次開啟 Cloud Shell 時用 `cd "$HOME/malscan-ux03-guide/deployment/acceptance"` 接續。工具會將正式應用程式另放在 `~/malscan-ux03-app`，供日常維護使用，請保留該目錄。

## 2. 看到 PREPARED 後，在維護時段發布

```bash
bash ux03-demo.sh deploy
```

工具會暫停舊病毒庫維護排程及告警，建置候選映像，更新並核對 Job、維護來源、恢復排程及啟用後心跳。看到 `GCP_READY` 後，工具會繼續發布控制 Worker 和 Pages，並比對正式網域的網頁資產。

`GCP_WAIT` 代表工具正在等原本的作業完成，會自動重查。若 Cloud Shell 中斷，回到工具目錄執行同一個 `deploy`。若建置提交結果未知或部署出錯，請保留錯誤階段、原 Build ID 或 release 與 `~/.malscan-ux03-rollout/`，核對該次作業及排程狀態，避免重複提交或讓排程持續暫停。

## 3. 看到 DEMO_READY 後，從瀏覽器上傳兩次

```bash
bash ux03-demo.sh sample
```

1. 允許下載 13-byte 的 `ux03-local.txt`。打開[正式 Demo](https://malscan-v2-demo.pages.dev/)，選擇這個檔案，按「開始分析」。
2. **留在原分頁的分析進度頁，等它自動開啟報告。** 提早點入部分報告會讓終態輪詢缺少紀錄。按「下載目前完整 JSON 報告」，把下載的第一份檔案改名為 `ux03-first.json`。
3. 第一份完成後，回到上傳頁再送同一個文字檔。等自動開啟第二份報告，下載並改名為 `ux03-next.json`。兩次應為不同工作。記錄已知的首筆前閒置時間及兩次上傳間隔。
4. 若要追蹤 P0-18，從瀏覽器開發人員工具的「網路」中查看各次 `/api/v1/jobs/…` 回應，私下記下各自的 `job_id` 與 `retention_expires_at`。請勿分享請求標頭、授權資料或完整網路記錄。到期後依[維運手冊](cloud-demo-operations.md)核對存取撤回及 R2 清理。

## 4. 將兩份 JSON 上傳到 Cloud Shell 主目錄

按 Cloud Shell 終端機工具列的 **⋮ → 上傳**，目的地選主目錄 `~`，上傳 `ux03-first.json` 和 `ux03-next.json`。回到終端機執行下列指令。

```bash
cd "$HOME/malscan-ux03-guide/deployment/acceptance" &&
  bash ux03-demo.sh verify
```

看到 **`"ux03_verified": true`** 表示兩筆資料已通過核對。工具檢查正式網頁、映像、各自對應的成功執行、固定輸入、完整分析、病毒庫與規則版本、分段計時、寫入次數及終態輪詢。若剛完成而 GCP 日誌尚未出現，稍候重跑 `verify` 即可，沿用兩份報告。

請回傳終端機列出的 **`ux03-acceptance-summary.json`** 和兩次取樣間隔。原始報告與 `demo-cloud-evidence.json` 留在私人目錄。驗證成功表示正式量測資料齊全，仍要根據[本機與正式比較方式](ux-03-bottlenecks.md)判讀差異，並核對雲端用量及帳單。
