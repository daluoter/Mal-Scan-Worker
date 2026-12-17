# UX-04E　首次設定與權限檢查

本頁供 `malscan-v2-poc` 管理員使用。部署 Agent 請先依[執行手冊](deploy-ux04e-service-lab.md)完成 `plan --same-project` 和 `check --same-project`。已有資源請優先核對，**不用建立第二個 GCP 專案**。

## 讀取盤點結果

[唯讀盤點程式](../deployment/ux04e/prereqs.py)只顯示布林值。出現 `false` 時，用具有讀取權的身分核對。若收到權限不足、找不到 gcloud、API 不可用或網路錯誤，先處理讀取問題。只有在確認名稱未被使用、已取得建立授權及費用核准後，才執行下方對應指令。若已有同名資源但歸屬不明，先停止，不要接管。

| 回報項目 | 應核對的設定 |
| --- | --- |
| `api_*` | Run、Artifact Registry、Cloud Build、Logging、Cloud Storage、IAM、Cloud Resource Manager、Secret Manager API 已啟用。工具不啟用 API。 |
| `runner_enabled`、`builder_enabled`、`*_no_user_keys` | 兩個專用服務帳戶均啟用，沒有使用者管理的金鑰。不要產生或下載 JSON 金鑰。 |
| `project_iam` | Runner 無直接專案角色。Builder 只有無條件的 `roles/logging.logWriter`。不允許公眾主體取得專案層角色。 |
| `repository`、`repository_iam` | us-central1 的 `ux04e` 為標準 Docker 儲存庫。Builder 在此取得 Writer。Runner 無儲存庫角色。 |
| `source_bucket`、`source_bucket_owner`、`source_bucket_private`、`source_bucket_iam` | 同專案、同地區、統一存取、強制阻擋公開存取。Builder 僅有物件讀取角色。Runner 無權限。 |
| `production_repository_iam`、`r2_read_iam`、`r2_results_iam`、`control_hmac_iam` | 正式儲存庫與三個正式密鑰的 IAM 政策均未直接授權這兩個帳戶或公眾。只讀 IAM 政策，不列出或存取密鑰版本。 |

盤點所需讀取權涵蓋已啟用服務清單、專案資訊和 IAM、服務帳戶資訊和金鑰清單、儲存庫資訊和 IAM、來源桶資訊和 IAM、指定正式密鑰的 IAM。不要為了盤點而授予密鑰讀取權。手動核對群組、繼承、條件、服務帳戶模擬及其他資源上的權限，避免兩個帳戶取得正式資料存取或派送權。確認只有獲准身分能呼叫測試服務。正式 dispatcher 既有的資源層設定不應更動。

## 管理員選用指令

以下指令會改動 GCP。**逐項選用，只建立已確認缺少的資源。** 遇到失敗請停止並核對。工具本身不執行這些命令。

```bash
set -euo pipefail
PROJECT=malscan-v2-poc
REGION=us-central1
SOURCE=gs://malscan-v2-poc-ux04e-source
BUILDER="serviceAccount:ux04e-builder@${PROJECT}.iam.gserviceaccount.com"
gcloud projects describe "$PROJECT" --format='value(projectId,projectNumber)'
```

確認專案正確後，依缺項選用。若來源桶名稱已被其他專案佔用，請停止。不可沿用其他專案的桶或改用正式維護桶。

```bash
gcloud iam service-accounts create ux04e-runner --project="$PROJECT" \
  --display-name="UX-04E fixed scan"
gcloud iam service-accounts create ux04e-builder --project="$PROJECT" \
  --display-name="UX-04E image builder"
gcloud artifacts repositories create ux04e --project="$PROJECT" \
  --location="$REGION" --repository-format=docker
gcloud storage buckets create "$SOURCE" --project="$PROJECT" \
  --location="$REGION" --uniform-bucket-level-access --public-access-prevention
```

核實兩個專用帳戶均歸此用途、桶擁有者及儲存庫正確後，管理員僅補上缺少的三個綁定。第一項是專案層的日誌寫入權，其餘兩項分別限定在實驗儲存庫與來源桶。上述核准不涵蓋修改正式身分、撤除其他授權或讓實驗帳戶成為專案管理員。

```bash
gcloud projects add-iam-policy-binding "$PROJECT" --member="$BUILDER" \
  --role=roles/logging.logWriter --condition=None --format=none
gcloud artifacts repositories add-iam-policy-binding ux04e --project="$PROJECT" \
  --location="$REGION" --member="$BUILDER" --role=roles/artifactregistry.writer --format=none
gcloud storage buckets add-iam-policy-binding "$SOURCE" --project="$PROJECT" \
  --member="$BUILDER" --role=roles/storage.objectViewer --format=none
```

Runner 不需要專案角色、儲存讀取或 Secret Manager 存取權。Cloud Run 的服務代理須可拉取實驗映像。管理員應另核對部署操作者對兩個專用帳戶的 `iam.serviceAccounts.actAs`、上傳建置來源、提交及讀取建置、列出控制器建置、建立／執行／查詢／刪除實驗資源、讀取 IAM、revision 和 operation、呼叫私有 Service、讀取本批日誌所需權限。實驗資源不新增單獨 IAM 綁定，亦不開放匿名呼叫。

授權生效後，回到固定提交的程式目錄執行唯讀檢查。

```bash
python3 -B deployment/ux04e/lab.py check --same-project
```

只有在檢查通過、已確認操作權限和費用授權後，才繼續[手冊第 3 節](deploy-ux04e-service-lab.md)。另針對實驗來源桶和儲存庫安排保存與清理，正式映像的維護流程不會自動移除這些實驗檔案。
