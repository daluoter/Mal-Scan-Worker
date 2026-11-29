# YARA 規則來源、審查、停用與更新

Q-05 提供來源紀錄、逐檔停用清單與本機核對命令。維護者確認預設規則集 `1.1.0` 的 5 個檔案、15 條規則均為專案自編，授權欄位維持 `NOASSERTION`。2026-11-29 正式 Demo 已通過預設規則包驗收，逐檔停用的驗證範圍為本機測試。 [內建規則](../worker/rules) · [部署手冊](deploy-q05-yara.md) · [正式 Demo 驗收紀錄](milestones/2026-11-29-q05-yara-cloud-acceptance.json)

## 目前可核對的來源

| 紀錄 | 可確認的範圍 |
| --- | --- |
| Git commit `874bd482afe1cc779afe63f00a1005e6eb19ac23` | 5 個 worker 規則檔加入儲存庫的版本 |
| 較早的 `e1d5849` | Kubernetes ConfigMap 已使用 `suspicious_api_calls`、`persistence_registry`、`network_iocs` 三個名稱 |
| 2026-11-24 維護者確認 | 現有 15 條內建規則為專案自編，規則內的 `meta.author` 為 MalScan |
| manifest 的 `license` | 維護者選擇維持 `NOASSERTION`、`permission_verified=false`，對外授權仍未聲明 |

內建規則的來源欄位保留維護者確認紀錄。掃描報告的 `verified` 僅涵蓋本機檔案雜湊與原生 YARA 解析的啟用規則清單。 [規則清單](../worker/rules/manifest.json)

## 在本機核對規則包

使用已安裝 worker 依賴的 Python。從儲存庫根目錄執行下方指令。

```bash
cd worker
poetry run python -m malscan_worker.rule_provenance rules
```

自訂規則目錄可以使用同一命令，將 `rules` 改為目錄路徑。命令在本機讀取及編譯規則，輸出核對結果、啟用檔案數及規則數、規則摘要、清單中的來源與授權，以及已設定的停用檔案及政策摘要。核對失敗、缺少有效 manifest 或啟用規則為零時，退出碼為 `1`。

一般分析遇到缺少可核對 manifest 的自訂規則時，仍可執行原生掃描，報告標記為 `unverified`。語法錯誤或啟用檔案的 namespace 衝突會使階段失敗。

## 暫時停用整個規則檔

先複製規則包到獨立審查目錄並保留原始版本。在待發布的規則目錄加入 `disabled-files.json`，以整個檔案為停用單位。

```json
{
  "schema_version": 1,
  "disabled_files": [
    {
      "file": "crypto_miners.yar",
      "reason": "Temporarily excluded for false-positive review"
    }
  ]
}
```

`reason` 填入可公開的審查原因。另在變更紀錄保存對照案例及負責者。清單只接受目前目錄已存在的頂層 `.yar` 或 `.yara` 檔名。未知檔案、重複項目或格式錯誤會使載入失敗。只要有檔案停用，原生編譯便停用 `include`，避免規則引用把停用內容載回。

執行本機核對命令，確認啟用檔案數及規則數符合預期。掃描報告以 `disabled_files` 保存停用檔名，以 `selection_sha256` 識別選擇政策。規則內容摘要對應實際啟用的檔案及內容。

全部規則被停用時，YARA 階段回報 `skipped`，靜態覆蓋為 `partial`。本機核對命令以失敗退出。正式映像的發布控制要求 **EICAR 規則有效且能命中**。

恢復檔案時，從新版本清單移除對應項目，再完整核對、測試及重新發布。Worker 於程序啟動時載入本機規則包。

## 新增或修改規則的審查順序

1. **確認來源與權利。** 記錄逐規則或明確範圍的來源 URL、固定 commit 或版本、權利人、授權原文及適用範圍。若有修改，保存原文及差異，並確認使用、修改及散布條件。
2. **記錄偵測目的與限制。** 區分 `test`、`context`、`heuristic`，說明必要條件及已知誤報或漏判，並加入正常、預期命中及工具失敗對照。
3. **更新版本與清單。** 規則內容或偵測條件改變時，更新規則集版本、逐檔 SHA-256、namespace、原生規則清單及變更理由。停用或恢復時保存新版選擇政策及其摘要。
4. **執行原生與品質控制。** 核對受影響的版本化 corpus、報告來源、位元組位置、覆蓋範圍、時間及風險。測試停用、未知清單項目、全部停用及 `include` 邊界。正式映像須通過正常及 EICAR 控制。
5. **固定版本後重新啟動或發布。** 保存舊規則包、映像 digest、設定及選擇政策。自架服務重新啟動，容器映像重新建置。有核准來源的自動維護流程須協調其來源切換。在新工作核對規則版本、啟用數量及兩種摘要。失敗時恢復整個已驗證的規則包與政策並重新啟動。真實雲端回退演練追蹤於 P0-11。

容器建置將 `worker/rules` 複製至映像內。使用舊 Kubernetes ConfigMap 的部署，驗收以實際掛載目錄的規則包及版本為準。 [映像內建規則](../worker/rules) · [舊 Kubernetes 規則](../k8s/yara-rules/configmap.yaml)

DO 清理、工作到期、成本及自動病毒庫更新的剩餘驗收持續追蹤。 [專案進度](project-status.md) · [品質基準](static-quality.md)
