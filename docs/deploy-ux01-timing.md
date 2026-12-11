# UX-01 正式 Demo 部署與人工驗證

UX-01 會替一次上傳記下派送、啟動、掃描和報告保存各花多久。兩次上傳同一個文字檔，會建立兩個工作、執行兩次掃描。固定檔案內容是為了能比較兩次等待時間。這一批先量測，找出瓶頸後才選擇要改善的階段。

以下從已完成 F-05 的正式環境升級。請使用先前部署 F-05 的 Google 帳號及同一個 **Cloud Shell 主目錄**，並準備可管理正式 Worker 和 Pages 的 Cloudflare 帳號。工具會沿用原先的病毒庫排程紀錄、正式設定及配額。它將部署程式固定在 `354ae07`；功能分支裡另有本次操作工具。

## 1. 在 Cloud Shell 準備

打開 [Google Cloud Console 的 malscan-v2-poc 專案](https://console.cloud.google.com/home/dashboard?project=malscan-v2-poc)。按頂端工具列的 **啟用 Cloud Shell（>_）**。等畫面下方出現命令提示字元後，在那裡貼上整段。這一步只準備檔案、建置前端、讀取正式設定及預演 Worker 發布。

```bash
git clone --branch ux-01-demo-timing https://github.com/daluoter/Mal-Scan-Worker.git "$HOME/malscan-ux01-guide" &&
  cd "$HOME/malscan-ux01-guide/deployment/acceptance" &&
  bash ux01-demo.sh prepare
```

- 若詢問是否授權 Cloud Shell 使用 Google 帳號，確認專案後授權。
- 若提示 Node.js 版本過舊，在 Cloud Shell 執行 `nvm install 22 && nvm use 22`，再重跑 `prepare`。
- 若提示 Cloudflare 尚未登入，輸入 `bash ux01-demo.sh login`，依終端機指示在自己的瀏覽器完成 Cloudflare 授權，再輸入 `bash ux01-demo.sh prepare`。
- 如果關過 Cloud Shell 或畫面顯示目錄已存在，輸入 `cd "$HOME/malscan-ux01-guide/deployment/acceptance"` 即可回到工具目錄。已經開始部署時，直接接第 2 步。
- 看到 **`PREPARED`** 再往下。若找不到上次的維護路徑，先切回部署 F-05 時使用的 Cloud Shell 帳號與主目錄。

## 2. 在同一個 Cloud Shell 發布

這一步會使用 Cloud Build 建置映像，短暫暫停病毒庫維護排程，再更新現有的 Cloud Run Job、恢復排程、發布 Cloudflare Worker 與 Pages。請在維護時段開始時，在剛才的終端機執行下列命令。

```bash
bash ux01-demo.sh deploy
```

- 看到 `GCP_WAIT` 時，讓終端機繼續跑。工具每隔約一分鐘會讀取同一次建置、探測或心跳。若中斷或 Cloud Shell 斷線，回到原目錄再輸入同一個 `deploy` 即可接續。
- 看到 **`GCP_READY`** 表示掃描程式、病毒庫排程和啟用後的健康狀態已核對。等同一指令繼續確認控制 Worker 的正式版本與 Pages 正式網域的資產。
- 看到 **`DEMO_READY`** 才進行下一步。如果顯示錯誤，保留最後的錯誤代碼與階段，使用同一份作業目錄釐清。

## 3. 在自己的瀏覽器上傳兩次

1. 在 Cloud Shell 輸入 `bash ux01-demo.sh sample`，允許瀏覽器下載 `ux01-local.txt` 到你的電腦。檔案大小為 13 bytes。
2. 開啟[正式 Demo 上傳頁](https://malscan-v2-demo.pages.dev/)。記下首筆前已知的閒置時間，無法確定就記「未知」。從下載資料夾選擇 `ux01-local.txt`，上傳一次，等到**根工作**的報告頁出現。
3. 在原分頁按 **「下載目前完整 JSON 報告」**。將下載的第一份 JSON 在自己的電腦改名為 `ux01-first.json`。
4. 回到同一個 Demo 上傳頁，再選同一個 `ux01-local.txt`。記下兩次上傳間隔。第二個根工作完成後，下載其 JSON，改名為 `ux01-next.json`。正常情況會用到兩個工作與兩次掃描額度。已取得工作 ID 時，可以回原分頁查看進度。

## 4. 將兩份報告交給工具核對

在 Cloud Shell 終端機的工具列打開 **⋮ → 上傳**，上傳電腦裡的 `ux01-first.json` 和 `ux01-next.json`。目的地選 **Cloud Shell 主目錄**，也就是開啟新終端機時的 `~`。這裡傳的是兩份 JSON。然後回終端機執行下列命令。

```bash
cd "$HOME/malscan-ux01-guide/deployment/acceptance"
bash ux01-demo.sh verify
```

工具用兩個工作 ID 唯讀查詢 GCP，核對輸入、兩份報告的完整掃描、每段時間、對應的兩次 execution 與映像。它也會讀回 Cloudflare 的發布版本。**看到 `"ux01_verified": true` 才表示本次正式取樣通過。** 若剛掃完而 GCP 日誌尚未出現，稍候只重跑 `verify`，可沿用兩份報告。

將最後的驗收摘要、首筆前已知的閒置時間、兩次上傳間隔回貼到對話，即可依實際證據更新 UX-01 清單。原始根報告、管理端盤點與部署狀態保存在你的私人目錄。每個新工作的到期與清理繼續按 P0-18 追蹤。[時間點定義與本機基準](ux-01-timing.md)
