# UX-04E　給部署 Agent 的隔離實驗手冊

本輪只做測試專案的固定輸入對照。**正式 Demo 不動，先跑 Job 兩筆和 Service 下限 0 兩筆。下限 1 另需明確的費用授權。** 本文的雲端步驟尚未在真實專案執行。先讀[量測範圍和本機證據](ux-04e-service-lab.md)。

## 可直接交給 Agent 的工作說明

> 請依本手冊，在我指定的獨立 GCP 實驗專案執行 UX-04E。僅使用固定的程式提交和工具產生的映像摘要。請先做離線檢查，確認專案、權限、建置與儲存費用範圍已獲授權，才執行預設四筆對照。不得改正式 Job、Cloudflare、R2、金鑰、排程、IAM 或配額，不得開放公開呼叫，不接受任意檔案。未另外授權時不要使用 `--include-warm`。失敗請停止後續量測，先確認本批資源已清理。不得重送狀態不明的建置、Job 或 HTTP 請求。請交付去識別的 `ux04e-summary.json`、測試時間與區域、清理核對結果及剩餘可能計費的儲存項目。不要回傳存取權杖、帳戶、私有狀態目錄、完整日誌或雲端原始回應。將沒有證據的項目列為待驗，保留正式 UX-04 的 60 秒目標。

## 1. 固定版本與離線檢查

在 Linux 或 Cloud Shell 可持久保存的工作目錄中執行。以下使用 Bash、Git 及 Python 3.12。程式固定在 `107637d4360612a8cd84df0a9a5e61fd85081072`，手冊及後續紀錄不影響這個建置來源。

```bash
set -euo pipefail
umask 077
START_DIR="$(mktemp -d "$PWD/ux04e.XXXXXXXX")"
git clone --single-branch --branch ux-04e-service-lab \
  https://github.com/daluoter/Mal-Scan-Worker.git "$START_DIR/src"
cd "$START_DIR/src"
PIN=107637d4360612a8cd84df0a9a5e61fd85081072
git switch --detach "$PIN"
test "$(git rev-parse HEAD)" = "$PIN"
test -z "$(git status --porcelain)"
python3 -c 'import sys; assert sys.version_info >= (3, 12)'
python3 -B -m unittest discover -s deployment/ux04e -p 'test_*.py'
LAB=deployment/ux04e/lab.py
STATE="$START_DIR/private"
python3 -B "$LAB" plan --project ux04e-example
```

只跑標準函式庫時，53 項中有一項需要本機工作程序和 ClamAV，可顯示 1 項略過。建置內的實際雙引擎與整條流程檢查不可略過。`plan` 不會連線，範例專案只用於檢查參數。私下記下 `START_DIR`，供終端斷線後恢復。

## 2. 確認專案與身分

由操作者提供已備妥的 `LAB_PROJECT`，與正式環境分開。不沿用 gcloud 的預設專案作為目標。若缺少以下條件，列出缺口並保留離線檢查結果。工具不會建立專案、啟用 API 或授予角色。

- 專案有獨立預算，區域固定 `us-central1`。Cloud Build、Artifact Registry、Cloud Run、Cloud Logging、IAM 和 Cloud Resource Manager 可用。具備建置來源暫存所需的 Cloud Storage 權限。預先建立無公開讀取的 Docker 儲存庫 `ux04e`。
- 預先建立 `ux04e-runner@${LAB_PROJECT}.iam.gserviceaccount.com`，僅作執行身分，無專案角色及其他資源存取授權。它與 Cloud Build 建置身分分開。建置身分可讀取來源、寫入實驗映像和建置日誌。Cloud Run 服務代理可讀取映像。
- 使用能執行 `gcloud auth print-identity-token` 的已登入使用者。須能提交和讀取建置、讀取測試服務帳戶與專案 IAM、使用該帳戶、建立與刪除實驗的 Job 和 Service、執行 Job、呼叫 Service、讀取資源 IAM、revision、operation 和 Job 的 Logging 記錄。由專案層授予所需權限，實驗資源上不新增個別 IAM 綁定。
- 人工核對組織／資料夾繼承、群組、跨專案及資源層授權，避免公眾、非實驗操作者或正式服務取得呼叫或資料存取權。工具只查專案直接綁定與實驗資源的設定。IAM 驗證不代表已設為內網入口。不要把任何 R2 或正式環境資訊提供給實驗。
- 決定建置來源、日誌和映像的保留期。工作刪除後這些項目仍可能產生費用。

```bash
: "${LAB_PROJECT:?請先設定獲授權的獨立實驗專案 ID}"
test "$LAB_PROJECT" != "malscan-v2-poc"
python3 -B "$LAB" plan --project "$LAB_PROJECT"
gcloud artifacts repositories describe ux04e --project="$LAB_PROJECT" \
  --location=us-central1 --format='value(format)'
```

檢查輸出是 `DOCKER`，且計畫列出 `job=2`、`zero=2`。不要把 `STATE` 放進 Git。建置程式會建立這個目錄，事前請勿建立或沿用上一批的目錄。

## 3. 已授權費用後才執行

建置只上傳 Git 提交中的指定檔案。先產生原版 `cloud-job`，再加入實驗入口。兩次斷網驗證都通過才發布實驗映像。建置完成後工具保存摘要，實驗全程使用同一個 `sha256`。本區會產生雲端資源和可能的費用。

```bash
python3 -B "$LAB" build --project "$LAB_PROJECT" --state "$STATE" --allow-cost
python3 -B "$LAB" run --project "$LAB_PROJECT" --state "$STATE" --allow-cost
python3 -B "$LAB" report --project "$LAB_PROJECT" --state "$STATE"
```

只有獲明確授權比較常駐費用時，才在上述唯一一次 `run` 加上 `--include-warm`。這會在前四筆通過後再建立一個下限 1 的 Service，連續量兩筆並刪除。下限 1 的費用從實際配置時開始。每批只能執行一次，不要在四筆完成後再用同一批補跑。

## 4. 失敗與清理

- 正常流程每組建立前先寫 `pending.json`，取得資源後記錄 UID。量測完成、驗證錯誤或量測期間中斷，都會嘗試依名稱、擁有者標籤、UID 和 etag 清理。刪除失敗會阻止下一組。遇同名衝突不接管既有資源。
- 若連線中斷，先確認原操作程序是否仍在執行。不要同時執行兩個操作者。若只有 `submission.json`，依該檔的 release 在 Cloud Build 核對原提交。此時還沒有進入建立 Cloud Run 資源的步驟。
- 已有 `build.json` 時，在原始程式目錄恢復 `STATE` 和 `LAB_PROJECT`。若建立操作的最後狀態未知，先在 Cloud Run 確認建立操作已結束，再執行以下清理，避免操作延遲造成查無資源的假象。

```bash
python3 -B deployment/ux04e/lab.py cleanup --project "$LAB_PROJECT" --state "$STATE"
test ! -e "$STATE/pending.json"
```

另在 Cloud Run 主控台依 `build.json` 中 release 末 16 碼核對 `ux04e-job-<末16碼>`、`ux04e-zero-<末16碼>`、`ux04e-warm-<末16碼>`。確認沒有存活的實驗 Service、執行中的 Job 或未完成的操作。若 UID 或標籤不符、權限不足或刪除失敗，保留私有紀錄並回報清理未確認。不得批次刪除同前綴資源。另列 Artifact Registry 映像、建置來源及日誌保留狀態，本工具不刪除這些項目。

## 5. 驗收與成本

只交付 `$STATE/ux04e-summary.json` 和必要的文字核對結果。核對以下條件。

1. `application_commit` 符合固定提交，`scope` 為 `ux04e_fixed_scan`。所有樣本使用同一映像摘要、ClamAV 版本與病毒庫、YARA 版本及規則摘要。病毒庫可比本機更新。
2. 每組分別列出 `first` 和 `next`。Job 兩次執行獨立，列出 `job_started_ms`。Service 按實際序號和 `reused_instance` 回報是否沿用程序。每筆列出外層時間、處理時間、工作程序耗時及 ClamAV 啟動時間。不得把首筆直接標為冷啟動。
3. 每筆 9 階段、8 恢復點、19 PUT、2 版報告，`workspace_clean` 為真。清理流程完成、`cloud_run_cleanup` 為真，並附前述人工核對。若失敗，請回報卡住的步驟和已清理範圍，勿自行拼出通過摘要。
4. 不提供單價時列出 30 天、40 筆的資源量。若提供費率，記下[官方價格](https://cloud.google.com/run/pricing)日期和區域。用下表的 JSON 鍵建立私人費率檔，費率均為正數。離線重算不會再送出工作。

| JSON 鍵 | 單位或值 |
| --- | --- |
| `region` | 字串 `us-central1` |
| `job_cpu`、`job_memory` | Job 每 vCPU 秒、每 GiB 秒的美元費率 |
| `service_cpu`、`service_memory` | 依請求計費的 Service 忙碌時每 vCPU 秒、每 GiB 秒的美元費率 |
| `service_requests` | 每百萬次請求的美元費率 |
| `idle_cpu`、`idle_memory` | 下限 1 實驗需要這兩欄，分別為閒置時每 vCPU 秒、每 GiB 秒的美元費率 |

```bash
python3 -B deployment/ux04e/lab.py report --project "$LAB_PROJECT" --state "$STATE" \
  --monthly 40 --rates "$STATE/rates.json" > "$STATE/ux04e-priced.json"
```

附加的 `ux04e-priced.json` 是牌價推估。帳單、實際冷啟動、正式隔離和瀏覽器等待時間仍需分別取證。
