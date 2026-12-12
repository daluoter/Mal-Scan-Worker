# UX-01　從上傳到報告的分段耗時

## 12/11 正式驗收

操作者以 headless Chrome 從正式 Pages 連續上傳同一個 13-byte 的 `ux01-local.txt`。應用程式版本為 `354ae07`，發布及驗收工具為 `e962d22`。兩個根工作各對應一次成功的 Cloud Run execution，映像均與部署讀回相符。ClamAV（daily 28208）與 YARA 皆成功，兩份報告的靜態與批次分析皆為 `complete`。操作者執行 `bash ux01-demo.sh verify` 取得 `ux01_verified: true`。[正式驗收摘要](milestones/2026-12-11-ux01-cloud-acceptance.json)

| 耗時（秒） | 首筆 | 緊接的第二筆 |
| --- | ---: | ---: |
| 派送準備及等待接受 | 3.697 | 1.448 |
| 派送接受至 Python 入口 | 114.211 | 33.628 |
| Python 入口至首個掃描階段 | 6.186 | 5.524 |
| 掃描與中間結果寫入 | 36.292 | 29.549 |
| 最終報告保存 | 4.176 | 3.733 |
| 保存返回至終態發布 | 0.685 | 0.565 |
| **上傳保存後至終態發布** | **165.247** | **74.447** |

第二筆少等 90.800 秒，其中 80.583 秒的差距出現在派送接受至 Python 入口。Cloud Run 自己記錄的「execution 建立 → Started」也從 108.734 秒降至 27.612 秒，與上述區間重疊。兩次都執行了掃描。平台快取狀態與各引擎的載入時間仍無獨立觀測。

首筆在新映像部署後執行，操作者回報距前一次 Job 執行約 3 天 4 小時 11 分。首份報告在瀏覽器可讀至第二次點選上傳間隔 4.443 秒，控制層首次接受完成狀態至第二次開始接收檔案則為 6.458 秒。兩筆私有 status 的時間戳可重算各自九個服務端區段與總耗時。瀏覽器 POST 往返、平台時間與映像比對採用操作者的驗收輸出。

## 正式 Demo 的歷史基準

下表使用兩次已完成的純文字掃描。平台時間來自 Cloud Run execution，分析時間來自各自的報告。兩個案例使用不同輸入與映像，當時都沒有量測派送請求與最終報告保存的起訖。

| 台北日期與輸入 | Execution 建立 → 完成 | 資源就緒 → 平台回報 Started | 報告內分析耗時 |
| --- | ---: | ---: | ---: |
| 10/14，`hello.txt`，13 bytes | 238.075 秒 | 165.069 秒 | 29.331 秒 |
| 10/15，`p0-promoted-smoke.txt`，49 bytes | 170.596 秒 | 109.968 秒 | 25.333 秒 |

兩次的資源就緒至平台回報啟動，都比報告內分析耗時長。現有資料只能定位這段等待，無法判定平台內部原因或映像快取狀態。F-05 在應用程式 `0413a27` 的四個格式案例已通過驗收，紀錄版 `5176c0c` 保存的是格式與執行映像的證據。[10/14 里程碑](milestones/2026-10-15-cloud-demo.md) · [10/15 掃描與平台讀回](milestones/2026-10-15-p0-acceptance.json) · [F-05 正式驗收紀錄](milestones/2026-12-08-f05-formats-cloud-acceptance.json)

## 如何讀新版根報告

在原上傳分頁下載根報告 JSON。`timing` 是該次 `dispatch_id` 的伺服器觀測，各時間點以 Unix UTC 毫秒記錄。`client_upload_timing` 是同一分頁量到的原始檔 POST 往返，從送出到讀完回執，含派送回覆。雜湊計算和申請票證發生在 POST 之前。

| 摘要欄位（毫秒） | 起點 → 終點 |
| --- | --- |
| `server_upload` | 控制層消耗上傳票證 → 收到來源檔 R2 寫入及完整性核對成功的通知 |
| `prepare_dispatch` | 上傳保存確認 → 送出已簽署的派送要求，含建立 manifest 與 control |
| `dispatch_request` | 送出派送要求 → 控制層收到並驗證 operation 回覆 |
| `dispatch_accepted_to_worker_entry` | 收到派送回覆 → Python 進入 `execute_cloud`，包含排程、容器與直至此入口的程序初始化 |
| `worker_entry_to_first_stage` | Python 入口 → 本次 dispatch 首次呼叫分析 stage |
| `scan_to_final_report_start` | 首個 stage → 根工作開始組裝最終報告，涵蓋子檔、中間 checkpoint 與階段報告寫入 |
| `final_report_save` | 開始組裝最終根報告 → 確認最後一份不可變報告已保存，含中間發布和最終 checkpoint。自 [UX-03](ux-03-bottlenecks.md) 起，若已寫入相同版本，核對摘要後省去重寫 |
| `saved_to_terminal_status_publish` | 報告保存確認 → R2 記錄已簽署終態物件的上傳時間 |
| `status_publish_to_control_observation` | R2 終態物件上傳 → 控制層首次驗證及接受該狀態，可能包含等待下次輪詢的時間 |

`post_upload_to_terminal_status_ms` 直接用上傳保存與終態發布的兩個時間點相減。瀏覽器往返與服務端派送有重疊，須分開讀。控制層、Python 與 R2 各使用自己的時鐘，跨服務差值是估計值。派送回執可能晚於程序開始。舊資料、回覆遺失、時計倒序或缺少端點的區段以 `null` 表示。

補交密碼會有新的 `dispatch_id` 與遞增的 `dispatch_sequence`。上傳時間屬於同一個根工作。摘要只在首次派送計算上傳後總耗時，恢復時只計本次真正執行的階段。已簽署的 `password_required`、`failed` 都可能結束一次派送。判讀成功案例時，一起核對 `status`、`report_complete`、`batch_analysis_status` 與 `static_analysis_status`。

## 相同輸入的兩輪本機驗證

12/8 和 12/10 各依序上傳兩次相同的 13-byte 純文字。每次啟動全新的 Python 程序，每輪內共用本機 workerd 與 SQLite。12/10 使用修正後的 Pages 與控制 Worker，下載報告時可一併取得同一筆控制狀態。執行路徑包含 Pages 的 CloudTransport、模擬 R2、派送 claim、Python 批次掃描及簽署的終態讀回。派送器使用本機替身，檔案物件經 loopback 讀寫。CloudTransport 在 Node 中執行。四份根報告均可下載，因環境缺少 ClamAV CLI，批次與靜態分析均為 `partial`。這批數字核對了時間點與跨服務傳遞。正式環境的完整掃描數據見上方 12/11 驗收。[兩輪根報告的量測摘錄](milestones/2026-12-10-ux01-local-timing.json)

| 本機耗時（毫秒） | 12/8 首次／後續 | 12/10 首次／後續 |
| --- | ---: | ---: |
| 上傳保存 | 25／5 | 47／5 |
| 派送準備 | 15／7 | 58／4 |
| 派送請求 | 54／13 | 145／11 |
| 派送接受至 Python 入口 | 1,075／804 | 2,456／724 |
| Python 入口至首個 stage | 428／305 | 1,656／296 |
| 掃描至開始組裝最終報告 | 289／320 | 581／226 |
| 最終報告保存 | 77／52 | 84／60 |
| 保存返回至終態發布 | 5／3 | 6／5 |
| **上傳保存後至終態發布** | **1,943／1,504** | **4,986／1,326** |
| 終態發布至控制層首次觀察 | 189／181 | 242／157 |
| 用戶端上傳 POST 往返 | 104／31 | 311／26 |

下列 Bash 指令可從 repo 根目錄重算最新一輪，將 `series[1]` 改為 `series[0]` 可重算首輪。

```bash
evidence=docs/milestones/2026-12-10-ux01-local-timing.json
python3 deployment/cloud-run/summarize-demo-timing.py \
  <(jq '.series[1].samples[0]' "$evidence") <(jq '.series[1].samples[1]' "$evidence")
```

## 正式 Demo 的取樣與讀回

首次操作請從[UX-01 部署與人工驗證](deploy-ux01-timing.md)開始。手冊會帶你從 Cloud Shell 部署固定版、從 Pages 下載兩份報告，以及取得正式驗收摘要。以下保留各個量測工具的用法。

1. 以 `printf 'Hello world!\n' > ux01-local.txt` 建立固定文字檔。兩次皆從 Pages 正常上傳，先下載首筆根報告，再送下一筆。保存映像 digest、Worker／Pages 版本、首筆前的閒置時間及兩次上傳間隔。首次與後續是取樣順序，映像快取狀態有獨立證據時才分類。
2. 在 repo 外保存兩份根報告，例如 `first.json`、`next.json`。若需要核對等待或失敗，可用同一份根工作的授權讀回 `GET /api/v1/jobs/{root_id}`。保留私有 status 與 `retention_expires_at`，供 P0-18 後續核對。
3. 將 `private_dir` 設為這個私人目錄的絕對路徑，從 repo 根目錄執行下列離線工具列出各段。只有根報告提供分析完整性、輸入 SHA-256 和原分頁的 POST 觀測。樣本需屬於不同的根工作，輸入 SHA-256、部署版本與分析完成範圍均相符才能比較。

```bash
python3 deployment/cloud-run/summarize-demo-timing.py "$private_dir/first.json" "$private_dir/next.json"
```

若已有可讀取本專案的 Cloud Shell，可用兩個根工作的 ID 取得 execution 交叉證據。以下命令讀取管理端資訊，並將結果存到同一個私人目錄。

```bash
python3 deployment/cloud-run/collect-demo-evidence.py --days 2 \
  --job-id "$(jq -er .job_id "$private_dir/first.json")" \
  --job-id "$(jq -er .job_id "$private_dir/next.json")" \
  --output "$private_dir/demo-cloud-evidence-ux01.json"
python3 deployment/cloud-run/summarize-demo-timing.py \
  --inventory "$private_dir/demo-cloud-evidence-ux01.json" \
  "$private_dir/first.json" "$private_dir/next.json"
```

工具先比對 root，再從同一筆結構化成功日誌取得 dispatch 與 execution 的配對，最後依名稱找出該筆 execution。缺乏唯一配對時 `cloud_run` 為 `null`。核對 `cloud_run.elapsed_created_to_started_seconds` 與 `elapsed_resources_available_to_started_seconds`，可分別讀到平台的「建立 → Started」與「資源就緒 → Started」。它們與應用程式的啟動區間重疊。12/11 的兩筆同輸入、同版本完整掃描已完成這項核對。
