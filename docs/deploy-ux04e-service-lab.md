# UX-04E　單一 GCP 專案部署與驗收手冊

**使用既有專案 `malscan-v2-poc`，固定區域 `us-central1`。不必另開專案，也不必提供 `LAB_PROJECT`。** 同專案模式只接受專用資源。正式 Job `malscan-v2-static-demo` 繼續服務，現有派送、網頁、R2、排程和流量均維持原設定。

本版日期為 2026-12-17（台北）。[量測定義與中止紀錄](ux-04e-service-lab.md) · [首次設定與權限](setup-ux04e-same-project.md)。本版已修正 Job 日誌分頁並完成本機驗證，雲端四筆對照仍待完成。

## 上次停在第一筆 Job 時

12/17 的 `b655457` 批次已通過前置盤點與建置。首筆 Job 已執行，舊工具在寫入第一筆樣本前把 Cloud Logging 的分頁權杖誤判成重複日誌。未取得完整摘要。接手這一批時請先做下列核對。

1. 在原目錄保留原版程式、`build.json`、`started` 和其餘紀錄。依第 4 節核對原操作已結束、實驗資源已清理且正式設定未變。只在仍待清理且歸屬明確時用原版 `cleanup`。記錄原建置、已執行的 Job 及留存費用。
2. 確認清理後，在原目錄外依第 1、2 節開新目錄，取得修正版並重查現有前置資源。無須重建已符合條件的專用帳戶、儲存庫或來源桶。禁止修改舊收據、刪除 `started`、複製舊狀態重跑或手工補樣本。
3. 每次建置只能啟動一批，工具會比對建置時的提交。**先確認新增一次建置、四筆量測和兩批留存成本均在授權內**，再依第 3 節重測。若尚未授權，先交付清理核對、唯讀盤點和新增費用預估。不要以原批次剩餘三筆湊成一組。

## 可直接交給部署 Agent

> 請依本手冊使用 `--same-project`，目標固定為 `malscan-v2-poc`。先依上節核對舊批次，再用第 1 節的新版 PIN、全新目錄執行離線測試、`plan` 和唯讀的 `check`。若前置條件不齊，回報哪些項目缺少、權限不足或尚未核實。未獲另行授權，請勿建立帳戶、儲存資源、修改 IAM 或啟用 API。確認本輪費用授權、前置檢查與人工核對皆通過後，在維護窗外進行一次建置、兩筆 Job、兩筆下限 0 的 Service，核對清理並交付 `ux04e-summary.json`。不得更動正式 Job、dispatcher、Cloudflare、R2、正式密鑰與排程。不得改用正式身分、公開呼叫、常駐實例、任意檔案或放寬驗證。提交結果不明時先查原操作，不重送。只回報去識別的檢查結果、量測、清理狀態與殘留費用項目。

## 1. 取得固定程式，先離線檢查

使用 Bash、Git、Python 3.12 及 Google Cloud CLI。在 Cloud Shell 可持久保存的工作目錄開新目錄。原有工作副本會保持原狀。以下命令會先把新版手冊複製到 `$START_DIR`，再將程式碼切換至指定提交。後續請沿用目錄外的新版手冊，避免誤讀程式提交內的舊指示。

```bash
set -euo pipefail
umask 077
START_DIR="$(mktemp -d "$PWD/ux04e.XXXXXXXX")"
git clone --single-branch --branch ux-04e-service-lab \
  https://github.com/daluoter/Mal-Scan-Worker.git "$START_DIR/src"
cd "$START_DIR/src"
cp docs/deploy-ux04e-service-lab.md docs/setup-ux04e-same-project.md "$START_DIR/"
PIN=9a9fa2f99e425ad2925e4ec01959288acdc9537f
git switch --detach "$PIN"
test "$(git rev-parse HEAD)" = "$PIN"
test -z "$(git status --porcelain)"
python3 -c 'import sys; assert sys.version_info >= (3, 12)'
python3 -B -m unittest discover -s deployment/ux04e -p 'test_*.py'
LAB=deployment/ux04e/lab.py
STATE="$START_DIR/private"
python3 -B "$LAB" plan --same-project
```

私下記下 `START_DIR`。工具會在建置時建立 `STATE`，請勿事先建立或沿用舊批次。在只有標準函式庫的環境，80 項中有 1 項需要本機工作程序及 ClamAV，預期可略過。建置中的兩項斷網驗證仍為必要步驟。

`plan` 不連線。核對 `same_project=true`、`job=2`、`zero=2`、2 vCPU、4 GiB、並行數 1，並確認專屬資源符合下表。

| 用途 | 固定目標 |
| --- | --- |
| 實驗映像 | `us-central1-docker.pkg.dev/malscan-v2-poc/ux04e/runner` |
| 建置來源 | `gs://malscan-v2-poc-ux04e-source/<本批 release>/` |
| 建置身分 | `ux04e-builder@malscan-v2-poc.iam.gserviceaccount.com` |
| 掃描身分 | `ux04e-runner@malscan-v2-poc.iam.gserviceaccount.com` |
| 暫時資源 | `ux04e-job-<本批16碼>`、`ux04e-zero-<本批16碼>` |

## 2. 唯讀盤點

以下步驟用目前的 gcloud 身分讀取中繼資料。它不改預設專案、不建立資源、不授予權限，也不讀取密鑰內容。即使在正式專案內，固定輸入仍只存取容器內的模擬儲存服務。

```bash
python3 -B "$LAB" check --same-project
```

- 結束碼 0 且 `ready=true` 代表工具的 23 項檢查通過。接著核對[權限與共用風險](setup-ux04e-same-project.md)。仍須確認操作者可執行建置與清理，並已取得費用授權。
- 結束碼 2 時先停在此步。`false` 可表示缺少、讀不到或設定不符。不要直接推定資源不存在。依[首次設定手冊](setup-ux04e-same-project.md)逐項確認，授權管理員補齊後，在同一目錄重跑 `check`。
- 請勿把 `--project malscan-v2-poc` 單獨用作替代指令。共用環境必須明確選用 `--same-project`，程式會拒絕其他專案及 `--include-warm`。

## 3. 取得費用授權後執行

此部分可能產生 Cloud Build、Cloud Run、Artifact Registry、Cloud Storage 及 Logging 費用，且共用正式專案的配額與免費額度。先確認區域資源餘裕、正式服務狀態和當日維護時段。請選擇距離下次更新至少兩小時的時段，為建置及量測保留餘裕。

[正式病毒庫維護](automatic-database-updates.md)會盤點全專案的 Cloud Run 資源。工具按現行排程在**台北時間 10:23 至 11:28、22:23 至 23:28（不含結束時間）**暫停開始新的一組量測，並在兩組之前檢查是否有待處理、排隊或執行中的 `malscan-db-controller`。檢查無法鎖住排程。若有臨時維護或排程已改，請避開實際時段。不要暫停正式排程。清理指令不受此時段限制。

```bash
python3 -B "$LAB" build --same-project --state "$STATE" --allow-cost
python3 -B "$LAB" run --same-project --state "$STATE" --allow-cost
python3 -B "$LAB" report --same-project --state "$STATE"
```

建置及執行前各自重查前置條件。建置只從指定 Git 提交封裝必要檔案，使用專屬來源、建置身分和儲存庫。核對建置成功、實際來源、建置身分、四步狀態、標籤與映像摘要。執行前再讀回該建置。實驗使用相同的固定摘要、引擎和 13 位元組文字檔。

工具建立新的 Job，依序執行兩筆後清理，再建立 IAM 驗證的 Service，以兩次空白 `POST /trial` 量測後清理。每批只啟動一次。若在兩組間停止，保留已有樣本並回報進度，不要移除 `started` 或以相同狀態重跑。

每筆 Job 只查該次 execution 的固定掃描 stdout，時間從建立前 5 分鐘到完成後 5 分鐘。每輪查詢最多 5 頁，含等待日誌入庫後的重查，每筆 Job 合計最多 20 次 Logging 請求。空頁也可能有下一頁。工具讀完末頁、確認全程僅一筆且通過驗證才記錄樣本。追頁不會重新執行 Job，也不計入 Job 的 `elapsed_ms`。

## 4. 中斷與清理

若看到 `multiple worker logs`、`invalid worker log`、`repeated worker log cursor` 或 `incomplete worker log pagination`，代表日誌重複、回應異常或無法確認唯一性。保留原狀態，僅回報錯誤類別、進度和清理結果。不要外傳分頁權杖、忽略後續頁或補送工作。

1. 確認原操作已停止。終端中斷後，找回原本 `START_DIR`，切回其 `src` 子目錄並令 `STATE="$START_DIR/private"`。不要同時執行兩個操作者。
2. 若只有 `submission.json`，用該檔的 release 在 Cloud Build 核對原提交，此時尚未建立 Cloud Run 實驗資源。任何提交結果不明都不應重送。
3. 已有 `build.json` 時，依 release 的末 16 碼查核本批 Cloud Run 操作。若 `pending.json` 缺少 UID，先核對建立操作是否成功，交由管理員確認歸屬。工具拒絕依同名或前綴直接刪除資源。不要猜測、補填 UID 或手動移除紀錄。
4. 有完整的本批紀錄且原操作已結束時，可在原版本使用以下指令。工具以建立時的 UID、擁有者、名稱、代別、身分、映像、執行設定及目前 etag 限定刪除。遇到異動即停止，不會修改 IAM、移轉流量或強制刪除。

```bash
python3 -B deployment/ux04e/lab.py cleanup --same-project --state "$STATE"
test ! -e "$STATE/pending.json"
```

另在控制台核對本批兩個確切名稱沒有存活的 Service、執行中的 Job 或未完成操作，並核對正式 Job、dispatcher 和排程均維持原設定。沒有 pending 檔只代表本機無待處理紀錄。未確認清理時請立即回報。程式不會刪除儲存庫、映像、建置來源、日誌或專用帳戶。另列這些項目的保存期限與費用。

## 5. 交付與判定

僅交付 `$STATE/ux04e-summary.json`，另附量測時段、區域、清理核對與剩餘儲存項目。不要提供帳戶、存取權杖、私有狀態目錄、原始日誌或原始雲端回應。

- `application_commit` 符合固定提交、`scope=ux04e_fixed_scan`、`deployment_scope=same_project`。只含 `job`、`zero` 兩組，每組 `first` 和 `next` 各一筆。
- 四筆的映像摘要、ClamAV 版本與病毒庫、YARA 版本及規則摘要相同。每筆 9 階段、8 恢復點、19 PUT、2 版報告，`workspace_clean=true`。檢查 `cloud_run_cleanup=true` 及人工核對紀錄。
- Job 分開列出建立至 Started 及建立至完成。Service 列出用戶端請求時間、`reused_instance`、處理及引擎啟動耗時。首筆不一定是冷啟動。`production_target_evaluated=false`，此輪不判定正式 Demo 60 秒目標。

預設輸出 30 天、40 筆的資源量。可依[官方價格](https://cloud.google.com/run/pricing)另備私人 `rates.json`，寫入 `region` 為 `us-central1` 及五個正數。Job 和依請求計費的 Service 忙碌單價分別使用 `job_cpu`、`service_cpu`（美元／vCPU 秒）及 `job_memory`、`service_memory`（美元／GiB 秒）。`service_requests` 為每百萬次請求美元數。以下離線重算不會送出工作。

```bash
python3 -B deployment/ux04e/lab.py report --same-project --state "$STATE" \
  --monthly 40 --rates "$STATE/rates.json" > "$STATE/ux04e-priced.json"
```

附上採價日期。費率推估未計免費額度、折扣和其他產品費用，實付請以帳單核對。
