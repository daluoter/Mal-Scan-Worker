# UX-04D　Cloud Run Job 映像與 Python 啟動

**2026-12-13（台北）已完成程式與本機驗證。正式 Demo 待部署。** 候選程式為 `971e8ce`，對照 [UX-04C](ux-04-latency.md) 的 `c8fe556`。這次只調整掃描工作程序，沿用每次派送獨立執行的 Job、2 vCPU、4 GiB，以及原有報告和恢復機制。

## 映像改了什麼

| 項目 | UX-04D 做法 |
| --- | --- |
| 安裝依賴 | [Dockerfile](../worker/Dockerfile) 在獨立階段以 Poetry 2.5.1 安裝同一份鎖檔的選用 `cloud` 組。該組含 46 個跨平台鎖檔條目，這次 Linux 實際安裝 44 個。主組仍有 83 個條目，版本不變。預設建置仍是自架佇列工作程序。 |
| 正式執行環境 | 複製預編譯的虛擬環境、工作程序、YARA 規則及同一版後端的報告契約、附件引用、解釋與評分原始碼。排除 Poetry、套件下載快取、完整 API、DB 與訊息佇列依賴。 |
| 匯入時間 | 佇列、資料庫、HTTP 健康檢查和 ClamAV daemon 介面只在各自路徑載入。辨識到適用文件後才載入 Office 解析器，讓受限的解析子程序共用。持續執行原有格式判斷與 YARA 編譯。 |
| 掃描與隔離 | 保留 ClamAV CLI、官方簽章、七天時效檢查、YARA、libmagic、unar、ZIP／7z／RAR、PDF／Office 解密、PE 及捷徑分析。保留九個階段，雲端沙箱維持停用。建置時以 UID 10001 斷網核對必要解析器及 YARA。 |

## 本機結果

- **映像大小減少 227.4 MB（35.4%）**。使用同一個 Linux amd64、Python 3.11.18 基底，以 Docker 的 `Size` 讀取加入 ClamAV 和病毒庫之前的大小。舊版 `worker-base` 為 641,413,206 bytes，新版 `cloud-base` 為 414,047,334 bytes。新版再裝上 ClamAV 後的 `cloud-runtime` 為 480,909,864 bytes，尚未加入病毒庫。此處用十進位 MB。正式映像壓縮大小、下載流量和儲存費需另外查核。
- **本機程序耗時中位數縮短 523 毫秒（27.7%）**。兩個版本各預熱一次，再交替順序跑五對獨立程序。兩邊同用 Python 3.12.14、同一套依賴和已預編譯的原始碼。輸入為相同的 13 bytes 文字檔，使用本機 S3 模擬服務、每次請求延遲 30 毫秒，以及 ClamAV 單筆不命中的測試特徵。這組比較用於檢查匯入路徑和流程，無法單獨估算預編譯的收益。

| 五組中位數 | UX-04C | UX-04D |
| --- | ---: | ---: |
| Python 入口匯入 | 691.363 ms | 240.731 ms |
| 分析流程匯入 | 165.703 ms | 138.416 ms |
| 工作程序入口至發布終態 | 1,012 ms | 1,038 ms |
| 建立程序至退出 | 1,884.993 ms | 1,362.228 ms |
| 程序 CPU 時間 | 1,137.787 ms | 623.741 ms |
| 程序峰值 RSS | 127,676 KiB | 88,524 KiB |

入口匯入改善最大。入口至終態反而增加了 26 毫秒。分段時間有重疊，且各欄分別取中位數。每次都核對完整報告、九個階段、八個簽章恢復點、19 次工作程序 PUT 和兩份報告版本。可查閱[逐筆量測與引擎驗證](milestones/ux04d-local-benchmark.json)。

### 獨立驗證

- 本機 Docker 使用 VFS，容量不足以一次保存所有建置層。分別建置 `cloud-runtime` 與 `signatures` 後，將執行環境的檔案系統合併成一層，還原環境變數及工作目錄，使用原本的 `cloud-job` 最後階段與實際簽章檔完成測試。正式 Cloud Build 仍依原流程從原始碼建置並執行引擎驗證。
- 在 UID 10001、無外部網路、唯讀根目錄與 128 MiB 暫存區執行。ClamAV 1.4.6 驗過 main 63、daily 28209、bytecode 339，ClamAV 與 YARA 4.5.4 的乾淨檔及 EICAR 對照均通過。用這套正式簽章另外跑過一次模擬儲存服務的完整文字分析，以及正常 PDF 和 Office 解析。
- 工作程序測試首次通過 1,488 項。另以固定 RAR 測試包、7z 與隔離 PostgreSQL 17.12 補跑先前略過的 10 項，合計 1,498 項通過。Ruff 和 mypy 通過。Cloud Run 工具含 Google Cloud SDK 格式測試共 366 項通過。四個版本的離線部署模擬通過，UX-04D 另用正式固定版本重跑。

### 重現配對測試

在已有兩版共用工作程序依賴與 ClamAV CLI 的 Linux 環境，從儲存庫根目錄執行。腳本沿用歷史檔名 `ux03-local.txt`，比對依據為檔案內容與 SHA-256。

```bash
set -euo pipefail
tmp=$(mktemp -d)
python_bin=$(command -v python3)
for ref in c8fe556 971e8ce; do
  mkdir "$tmp/$ref"
  git archive "$ref" worker/src worker/rules backend/src | tar -x -C "$tmp/$ref"
  "$python_bin" -m compileall -q "$tmp/$ref/worker/src" "$tmp/$ref/backend/src"
done
python3 deployment/acceptance/benchmark-ux04.py \
  --baseline "$tmp/c8fe556" --candidate "$tmp/971e8ce" \
  --python "$python_bin" --clamscan "$(command -v clamscan)" \
  --output "$tmp/ux04d.json"
echo "$tmp/ux04d.json"
```

## 正式驗收和下一步

依[部署與雙次驗收手冊](deploy-ux04d-startup.md)分別記錄首筆與緊接的次筆。UX-04C 的兩筆工作從建立至 Started 為 96.236／48.510 秒，使用者從點擊至報告就緒為 139.211／89.164 秒。即使完全省去當時的兩段 Python 匯入，兩筆仍會超過 60 秒。優先看平台啟動區間是否也縮短。每筆均須在 60 秒內才達標。

維持 Cloud Run Job。Service 縮至零仍可能冷啟動，保留暖機執行個體會增加閒置資源，也要重新驗證跨請求的隔離、清理和失敗復原。參見[成本與方案比較](ux-04-latency.md)。尚無同工作負載的 Service 數據，也未核實費用節省。若平台等待仍占大宗，再單獨評估 Service 實驗。
