[English](README.en.md) | 繁體中文

# Mal-Scan-Worker

以靜態分析為核心的檔案分析平台：上傳檔案，追蹤壓縮檔與嵌入子檔，取得包含偵測證據、來源關係、分析範圍與未完成原因的報告。自架部署可另外啟用 CAPE 動態分析；雲端 demo 使用相同靜態核心，以有限額度展示產品。

**[開啟雲端 demo](https://malscan-v2-demo.pages.dev)** · [支援格式](docs/analysis-support.md) · [v2 架構](docs/v2-architecture.md) · [驗收與維護](docs/cloud-demo-operations.md) · [進度清單](docs/project-status.md) · [路線圖](docs/roadmap.md)

## 目前里程碑

**2026-12-08 F-05 通過正式 Demo 驗收。** 一次上傳 `f05-smoke.zip` 涵蓋 PE、Windows 捷徑、JavaScript 與 PowerShell。兩個腳本各自產生一個文字子檔，連同根檔共七個節點完成 ClamAV 與 YARA 掃描。操作者確認四個案例的畫面都符合預期。本次關聯的一筆成功執行使用 F-05 候選映像。 [正式驗收紀錄](docs/milestones/2026-12-08-f05-formats-cloud-acceptance.json)

**2026-12-02 F-04 的損壞 ZIP 通過正式 Demo 驗收。** 報告列出第 2 項 `b-damaged.txt` 校驗失敗，仍可分別開啟前後兩個文字子檔的掃描結果。本次唯一關聯執行使用候選映像。 [部署手冊](docs/deploy-f04-archives.md) · [正式驗收紀錄](docs/milestones/2026-12-02-f04-archive-cloud-acceptance.json) · [其他壓縮檔本機案例](docs/static-quality.md#f-04-壓縮檔驗收)

**2026-11-29 Q-05 預設 YARA 規則包通過正式 Demo 驗收。** 良性文字樣本的唯一一次執行使用了預期的候選映像。報告與正式頁面顯示規則集 `malscan-bundled-basic` 版本 `1.1.0`，共 5 檔／15 條。唯一命中 `network_iocs` 為資訊觀察，風險 0 分。維護者確認規則均為專案自編，授權欄位維持 `NOASSERTION`。逐檔停用已於本機驗證。 [驗收摘要](docs/milestones/2026-11-29-q05-yara-cloud-acceptance.json) · [規則維護手冊](docs/yara-rule-maintenance.md) · [進度清單](docs/project-status.md)

**2026-11-20：3 個保存的 GCS 建置來源均通過到期後缺席驗證。** 滿七天後的精確 generation 查詢皆回傳 `404`，設定與私人基準核對一致。接續核對 11/14 清理前後的逐日儲存 SKU。 [本次驗收](docs/milestones/2026-11-20-build-source-expiry-acceptance.json) · [費用觀察](docs/automatic-update-storage-observation.md#3-容量與費用觀察)

**2026-11-16：同一倉庫的後續回報容量已下降。** 使用者提供精確 repository 篩選的只讀 metadata，與先前私人盤點比較通過，見[容量觀察](docs/milestones/2026-11-16-registry-capacity-observation.json)。這是回報容量下降的限定證據，尚未受控歸因至單一清理批次，也未驗證帳單節省。接著比較 11/14 清理前後的逐日儲存 SKU；原始容量與財務資料保持私有。

**2026-11-14：GCS 建置來源取得第一個到期後缺席案例。** 私人基準保存 3 個物件，其中 1 個已滿七天且精確 generation 回傳 404；另 2 個尚未到期，本次未查詢。設定與原基準均未變，見[本次驗收](docs/milestones/2026-11-14-build-source-expiry-acceptance.json)。其餘兩筆的追蹤已於 11/20 完成，費用節省待帳單核對。11 月服務與 SKU 報表已私下核對，主要淨費用確認為 **Artifact Registry 映像儲存**，見[觀察摘要](docs/milestones/2026-11-14-sku-cost-observation.json)；目前 10 版盤點及私人逐版審查後，3 個舊 full-worker 已完成限定清理：`completed`、無 pending，版本數 10 → 7，見[本批驗收](docs/milestones/2026-11-14-legacy-registry-review.json)。目前／回退版及其他 package 按工具引用核對保留；排程已恢復且啟用後新心跳已確認，容量與費用進展見上方 11/16 [後續觀察](docs/guarded-registry-cleanup.md#目前接續容量與費用觀察)。原始盤點、帳單及金額不公開。

**2026-11-12：目前進入安全與維運驗收階段。** 雲端靜態分析、PDF／支援的 Office 解鎖、逐檔密碼與附件三案已有驗收；自動更新、告警、同候選復原及一次舊映像清理已實測。新增 P0-20 的[提交與公開防護](docs/publication-security.md)：私人檔案守門、本機秘密掃描與文件也涵蓋的安全 CI。GitHub 內建 Push Protection 與強制檢查仍需 owner 確認。下一步依序處理來源到期與費用、DO／新 root 清理、真實回退，再回到品質、格式與效能；見[目前進度](docs/project-status.md)與[更新路線圖](docs/roadmap.md)。

**2026-11-12：P0-12 自動映像清理與最新缺席查詢通過一次限定案例驗收。** 使用者於台北 00:23 讀回 `completed`、選中與刪除各 1 個、無 pending 的清理 checkpoint；00:29:55–00:30:01 再查三個精確版本，舊版 `493fd6bd…bfc21c` 為 404，目前／回退角色對應的 `f4e433ab…f8cd68`／`4b81ba05…edc975` 均為 200。見[清理紀錄](docs/milestones/2026-11-12-automatic-image-cleanup-acceptance.json)。映像刪除及最新存在狀態證據已齊，下一步為[GCS 建置來源保留期觀察](docs/automatic-update-storage-observation.md)；實際容量回收與費用仍待驗證，P0-12 維持進行中。

同日 GCS 保留設定與初始 metadata 基準也已讀回通過，保存 3 個來源物件；實際到期缺席仍待驗證。見[精簡摘要](docs/milestones/2026-11-12-build-source-retention-baseline.json)。精確物件資訊與私人基準保持私有，公開手冊的範圍與防誤提交措施見[安全核對](docs/security-notes.md#2026-11-12公開維運手冊的範圍核對)。

**2026-11-11：P0-12 中斷／重連復原通過一次限定案例驗收。** 使用者提供 `interrupted`、重連確認、`resume_submitted` 至 `recovered` 的結果；工具確認沿用同一候選 Build，`recovery_verified` 與 `candidate_build_reused` 皆為 true，於台北 23:37:35 保存通過紀錄。新映像為 `f4e433ab…f8cd68`，原目前版保留為回退版，沒有執行分析 Job。見[本次驗收](docs/milestones/2026-11-11-automatic-update-recovery-acceptance.json)及[接續手冊](docs/auto-update-recovery-rehearsal.md)。接著讀回自動清理／保留期與費用證據；P0-12 維持進行中，實際映像回退仍另列 P0-11。

**2026-11-09：P0-12 中斷／重連演練工具與只讀準備完成。** 本機交付與當時的 `prepared` 基準保留於[歷史紀錄](docs/milestones/2026-11-09-automatic-update-recovery-rehearsal.json)；後續真實演練結果見上方 11/11 驗收。

**2026-11-06：P0-12 完成一次排程更新的限定案例驗收與告警收信驗收。** 台北 11/5 23:23 的 Scheduler 派送、同時段唯一成功 controller 與已驗證發布相符；daily 已由 `28172` 更新至 `28174`，Job 映像、四項正常／EICAR 控制與三個資料庫簽章均匹配，見[排程與發布紀錄](docs/milestones/2026-11-06-signed-database-refresh-acceptance.json)。這是單次維運紀錄交叉核對，直接 request ID 追蹤未另取得。上一版保留為回退版，受控告警已保存 `delivery_recorded`，見[通知驗收](docs/milestones/2026-11-06-automatic-update-notification-acceptance.json)。更新中斷復原、自動清理的實際觀察與費用仍待驗證，P0-12 維持進行中。

**2026-11-05：P0-12 的 Monitoring 設定與健康資料點已取得使用者驗收。** [只讀核對工具](docs/automatic-database-updates.md#讀回-monitoring-設定與資料點)確認來源、兩個 metrics、兩個告警政策與健康點均匹配；下一項為[受控失敗告警收信測試](docs/automatic-database-updates.md#受控失敗告警與收信測試)。P0-12 維持進行中，真正排程更新、回復與費用仍需驗證。

**2026-11-04：P0-12 自動官方簽章病毒庫更新進入雲端安裝驗收階段。** 本批交付固定來源的更新控制器、私人檢查點、失敗／缺心跳告警及限定自動映像清理工具。Cloud Scheduler 每 12 小時檢查，daily 資料庫達三天才建置；每日最多一次、每月最多 12 次新候選意圖，自動持有版本上限四個。不執行分析 Job，也不消耗 demo 掃描額度。初始排程保持暫停，需依[安裝手冊](docs/automatic-database-updates.md)明確啟用；真正排程更新、通知送達、復原與費用仍待雲端證據，P0-12 維持進行中，不承諾零費用。

**2026-11-04：F-11 文件附件雲端 smoke 完成限定案例驗收（3／3）。** 歷史文字附件案例，加上病毒庫更新後的 Flate EICAR PDF（2 節點、父子皆 100 分、附件 ClamAV／YARA 命中）與 Office 嵌入 PDF（8 節點、7 次提取／2,226 bytes、根檔 0 分），三案適用掃描皆完成。使用者也確認長網址換行修正並提供截圖，見[完成紀錄](docs/milestones/2026-11-04-document-embedded-cloud-acceptance.json)。F-03 的程式／本機範圍見[能力邊界](docs/document-embedded.md)；本輪不需重複建置或上傳。DO 清理、實際回退、自動病毒庫更新、成本與每筆工作保留期仍持續追蹤。

**2026-10-20：F-10 Office 雲端 smoke 完成限定案例驗收。** 已核對使用者提供的 Job 映像切換、Pages 正式發布、錯誤提示畫面與五份報告：三份完整根報告分別為一般加密 DOCX（8 節點／0 分）、外部範本 DOCX（10 節點／父檔 15 分、解密子檔 53 分）及不同密碼 ZIP→Office（9 節點／6 分），另有兩份 8 節點 Office 詳細子樹。這是三個宣告的 smoke 案例，五份報告各自宣告範圍內的靜態分析皆完成。
Office 錯誤紅字與已用 1／剩餘 2 有畫面；ZIP 已用 1 時 Office 初始仍為 0／3 依使用者確認。最新 ZIP 根報告另核對 ZIP 已用 1／剩餘 2、Office 已用 2／剩餘 1，以及累計 8 檔／19,196 bytes。這個 ZIP 根報告與本輪對應的 Office 子樹身份一致，明文 hash、來源與掃描 coverage 符合固定樣本預期。詳見[本輪雲端紀錄](docs/milestones/2026-10-20-office-cloud-acceptance.json)與[進度清單](docs/project-status.md)。
驗收限上述 DOCX 與 ZIP 案例；Office 三次耗盡及其他格式未在本輪雲端演練，各 root 保留期與清理另追 P0-18。F-03 PDF 附件與 Office 嵌入物件本機交付完成，F-11 三個限定雲端 smoke 也已完成，維護待辦持續並行。

**2026-10-19：F-02 Office 密碼恢復已完成程式與本機驗證。** 現代加密 OOXML 可補交使用者密碼，正確解鎖後保留原始明文套件的完整 bytes，建立依 content type 命名的 `decrypted.docx`／`xlsx`／`pptx` 等子檔，再執行共用靜態掃描。固定套件包含 Agile AES-256、Standard AES-128、巨集格式旗標、外部範本、不同密碼 ZIP 與損壞／不支援對照；測試巨集為惰性資料，不執行文件或取得外部資源。
缺密碼與錯誤密碼保留部分成果，續跑沿用原 artifact、checkpoint 與 root 累計預算，ZIP 與 Office 各自使用既有逐檔三次額度。舊式 DOC／XLS／PPT 加密、IRM 與其他未支援加密保留 partial，不當成密碼錯誤。本機交付與正式 demo 的 F-10 驗收分開記錄，最新雲端範圍見上方里程碑。Office 原生 14／14、一般 40／40、PDF 密碼 12／12 通過；另有 57 組真實加密演算法測試。詳見[本批紀錄](docs/milestones/2026-10-19-office-password.json)。能力邊界見 [Office 密碼流程](docs/office-password.md)，發布順序為 [Job→Pages](docs/deploy-office-password.md)。

**2026-10-19：Q-06 PDF／Base64 弱候選雜訊修正已完成程式與本機驗證。** 一般 PDF 名稱不再僅因可解碼就加 4 分，候選內容與來源仍保留於 JSON；真正編碼網址、腳本、已知檔案標頭及 decoder-call 脈絡繼續分析。一般品質基準 v5 為 40／40 原生案例，PDF 密碼 12／12；worker 930 項通過，另補驗 7z 一案通過，三項 PostgreSQL opt-in 未執行。詳見[本批紀錄](docs/milestones/2026-10-19-base64-quality.json)。
本批正式 Job 的建置／切換輸出與三份新報告已核對：正常 PDF 名稱 0 分、編碼網址 29 分、PDF action 84 分，靜態分析均完成，見[雲端 smoke 紀錄](docs/milestones/2026-10-19-base64-cloud-acceptance.json)。這是使用者提供的部署與報告證據；未獨立查詢 GCP 執行映像。舊報告不改寫，其他部署可依 [Job 更新手冊](docs/deploy-base64-quality.md)。Q-06 其他格式與誤報工作持續追蹤。

**2026-10-19：PDF 密碼與風險回饋修正完成本輪雲端人工驗收。** 使用者確認錯誤密碼提示、逐檔三次與父子檔高風險顯示通過；新畫面顯示紅色錯誤訊息及已用 1／剩餘 2。兩份新 JSON 核對到 `msrs-v1.2`、加密 PDF 本檔 4 分／整體 84 分、解密子檔 84 分及完成的靜態掃描，見[雲端驗收紀錄](docs/milestones/2026-10-19-pdf-feedback-acceptance.json)。
此驗收結合使用者人工確認、畫面與完成報告；逐檔獨立及第三次限制依人工確認，沒有新增自動化雲端測試。最外層 ZIP 完整報告與 Pages deployment ID 未提供，不推定其數值；F-08 在本輪範圍完成。
本批程式／本機驗證為 worker 852、backend 233、frontend 52、控制層 25 項通過，另有五項 opt-in skip；PDF 原生 12／12，32 份一般原生報告以最終 manifest 重新核對通過，歷史結果保留在 [2026-10-18 紀錄](docs/milestones/2026-10-18-pdf-feedback.json)。
ZIP 密碼使用一次不扣內層 PDF 額度，仍受全站 execution 限制；本檔分數與含子檔的有效風險分開保留。見 [PDF 密碼流程](docs/pdf-password.md)及 [Job→Worker→Pages 部署手冊](docs/deploy-pdf-feedback.md)。
[進度清單](docs/project-status.md)逐項追蹤 50 個 ID，包含獨立的 Office 雲端 smoke，以及仍待辦的 DO 清理、長期成本、真實回退及自動病毒庫更新。
首批 32／32 一般原生案例、12／12 PDF 密碼案例與歷史測試數字保留在 [首批紀錄](docs/milestones/2026-10-18-pdf-password.json)，不代替本次修正驗收。

**2026-10-17：P1 靜態品質第二批已驗證**：品質 corpus 擴充為 32 個案例／28 個固定 fixture，新增 PE、Office、PDF 結構與失敗對照；32／32 真實引擎案例通過。兩批變更的 worker／Pages 部署結果與三份正式 demo 報告已核對；PDF 密碼恢復為下一個獨立批次。驗收範圍見[靜態品質基準](docs/static-quality.md)，所有完成／待辦項目及條件見[進度清單](docs/project-status.md)。

**2026-10-16（Asia/Taipei）：本輪雲端核心流程與四筆 R2 保留期驗證完成，持續維護項目追蹤中。** 正式 API 已驗證巢狀 ZIP、不同密碼 ZIP／7z、20 MB 上傳及宣告的掃描範圍、檔案大小超限與已用票證拒絕；人工病毒庫映像更新及切換後的執行映像也已核對。四個工作共 28 個指定 R2 前綴確認為空，到期後工作／報告存取已撤回。目前 TWD 專案月內費用已核對為極低，並非精確零費用。詳見[P0 驗收紀錄](docs/milestones/2026-10-15-p0-acceptance.md)。

**2026-10-15（Asia/Taipei）整理：v2 雲端完整流程首次驗收成功。** 實際執行於 2026-10-14 23:08–23:12（Asia/Taipei）。使用者從正式前端上傳 13 bytes 的 `hello.txt`，經 Cloudflare 控制層、無 Google 私鑰的派送服務、Cloud Run Job 與私有 R2，取得可下載的完整 JSON 靜態報告：`job_status=done`、`report_complete=true`、靜態分析完成、動態分析停用。

這次 Cloud Run 執行從建立至完成約 **3 分 58 秒**，其中資源就緒至回報啟動約 **2 分 45 秒**，報告內分析時間約 **29.3 秒**。這是一次實測基準，並非速度承諾；畫面的「排隊」目前也涵蓋執行環境準備。

先前 **20,000,000 bytes 上傳／R2 下載／掃描 PoC** 與新版正式應用驗收分開記錄。新版 20 MB 案例的去混淆仍受 10,000,000-byte 上限限制，報告如實為 partial。DO 資料列／lifecycle、Cloudflare 實際用量、長期維護成本、真實回退及自動更新排程仍待核對；目前證據不代表所有 P0 維運條件已結案。首次流程與本機能力分見[首筆里程碑](docs/milestones/2026-10-15-cloud-demo.md)及[本機驗證](docs/v2-validation.md)。

## 可以分析什麼

| 能力 | 目前提供的結果 |
| --- | --- |
| 通用靜態分析 | 檔案型別與 hash、ClamAV、YARA、IOC、去混淆候選與啟發式證據 |
| 格式分析 | Windows PE、Office OLE／OOXML／RTF、PDF、LNK、支援的 scripts；各格式深度不同 |
| 遞迴子檔 | ZIP、7z、RAR、TAR、gzip、bzip2，以及支援的文件嵌入物件；保留原檔到子檔的來源樹 |
| 密碼與續跑 | 支援封存格式、PDF 與限定現代 OOXML 的密碼補交、巢狀不同密碼、已完成 stage checkpoint 與累計提取預算；Office 的 F-10 雲端驗收限已記錄的 DOCX／ZIP 案例 |
| 可解釋報告 | 各階段狀態、工具／規則版本、直接與子檔風險來源、部分成果及未完成原因 |
| 選用動態分析 | 自架串接真實 CAPEv2，將可取得的 process／file／registry／network 等證據補入報告 |

報告將「已分析但未命中」、「工具失敗」、「無規則」、「等待密碼」、「超出預算」與「格式不支援」分開呈現。`complete` 表示該次宣告範圍已完成，沒有命中也不表示保證安全。

舊式 Office DOC／XLS／PPT 加密、IRM、ISO 提取及 ELF／Mach-O／郵件／APK 的專用深度分析尚未提供；現代 OOXML 密碼的程式／本機驗證與正式 demo 的 F-10 驗收分開記錄。PDF 密碼恢復與回饋修正已完成本輪雲端人工驗收（F-08）。RAR 能力取決於可用的外部解壓器；F-03 補強宣告範圍內的附件提取，本機驗證與 F-11 正式雲端仍分開記錄；附件描述或子工作已提交不代表掃描完成。完整能力以[支援矩陣](docs/analysis-support.md)及每份報告的 coverage 為準。

## 選擇執行方式

| 模式 | 適合用途 | 需要的基礎設施 |
| --- | --- | --- |
| 雲端 demo | 直接試用有限額度的靜態分析 | 使用現有 [demo](https://malscan-v2-demo.pages.dev)，或依部署文件建立自己的環境 |
| 自架靜態服務 | 自己的伺服器接收上傳、持續處理工作 | Docker Compose：API、Go Ingest、worker、PostgreSQL、RabbitMQ、MinIO、ClamAV、Nginx；前端另外啟動 |
| 單次靜態 CLI | 本機分析、批次整合、容器工作與 checkpoint 恢復 | Linux、Python 及分析依賴；本機或 S3／R2 儲存，不需要 PostgreSQL／RabbitMQ |
| 自架靜態＋動態 | 在靜態成果上加入真實行為證據 | 自架靜態服務，加上可用的 CAPE host、guest／snapshot 與隔離網路 |

### 雲端 demo 架構

```mermaid
flowchart TD
    Browser[瀏覽器／Cloudflare Pages] --> Control[Cloudflare Worker API]
    Control --> State[SQLite Durable Object：工作／配額／派送身份]
    Control --> Source[私有 R2：來源檔案]
    Control --> Dispatch[Cloud Run dispatcher：HMAC 驗證／單次 claim]
    Dispatch -->|執行身份的短效 Google 憑證| Job[Cloud Run Job：共用靜態核心]
    Job --> Source
    Job --> Results[私有 R2：報告／狀態／checkpoint]
    Control --> Results
```

Worker 保存工作身份、單次上傳授權與額度；dispatcher 驗證簽章並原子取得派送 claim，再以自身 service account 的短效憑證啟動指定 Job。**Cloudflare 不保存 Google service account 私鑰**。來源與結果 bucket 不公開，瀏覽器以工作 capability 取得自己的狀態與報告。

目前 demo 固定靜態分析，限制為：

| 項目 | 目前設定 |
| --- | --- |
| 原檔大小 | 1–20,000,000 bytes |
| 整棵樹累計提取 | 20 個檔案／100,000,000 bytes／深度 3 |
| 分析時間窗／Cloud Run task timeout | 840 秒／900 秒 |
| 新工作額度 | 每日 10 個 |
| 執行額度 | 每日 20 次、每月 40 次；包含密碼續跑與結果不確定的派送 |
| 資料保留 | 設定為 24 小時；四個工作共 28 個指定 R2 前綴已驗證到期後為空 |

免費額度是 demo 的成本目標，**不保證帳單為零**；Cloud Run、建置與映像、Secret Manager、儲存及日誌都需要成本觀察。產品的自架能力不受 demo 額度限制。

操作時請使用正式 [Pages 網址](https://malscan-v2-demo.pages.dev)，保留上傳時的瀏覽器分頁。capability 存在該分頁的 `sessionStorage`；重新整理可保留，關閉分頁通常會失去存取權。遇到回應遺失，先查看既有工作，避免重複上傳。

建立自己的雲端環境請閱讀 [Cloud Run 部署](deployment/cloud-run/README.md)、[keyless dispatcher](deployment/dispatcher/README.md)、[Cloudflare 控制層](deployment/cloudflare/README.md)及[前端 build](frontend/README.md)。現有 demo 前端使用 Cloudflare Pages；既有 GitHub Pages workflow 是另一條部署路徑，須明確設定 `ENABLE_GITHUB_PAGES_DEPLOY=true` 才會發布。

### 自架靜態服務：本機快速開始

需要 Git、Docker Compose v2，以及啟動前端用的 Node.js／npm。以下採用 Compose 的本機開發預設，不需要 Supabase、Kubernetes 或沙箱 VM。

既有 checkout 請在原目錄更新遠端：

```bash
git remote set-url origin https://github.com/daluoter/Mal-Scan-Worker.git
```

既有本機／Cloud Shell 目錄不必改名；先前保存來源路徑的 `malscan-v2-*-source-path.txt` 仍沿用原路徑。以下新 clone 才會建立 `Mal-Scan-Worker` 目錄。

```bash
git clone https://github.com/daluoter/Mal-Scan-Worker.git
cd Mal-Scan-Worker
docker compose up -d --build
docker compose ps
```

新安裝由 API 建立資料表。若根目錄已有 `.env`，請先檢查 `DATABASE_URL`：Compose 容器應連到 `postgres:5432`，不是容器內的 `localhost`。`.env.example` 是設定欄位參考，不能直接將其主機位址與 placeholder 密碼用於這段 Compose 快速開始。

在另一個終端機啟動前端：

```bash
cd Mal-Scan-Worker/frontend
npm ci
VITE_BASE_PATH=/ VITE_API_BASE_URL=http://localhost:8000 npm run dev
```

開啟 `http://localhost:5173`；API 經 Nginx 位於 `http://localhost:8000`。首次 ClamAV 準備病毒庫可能需要等待。Compose 預設停用動態分析；目前服務的帳密與開放連接埠供本機開發，對外部署前應自行配置存取控制與正式憑證。

更新既有資料庫前先備份，停止舊 worker，使用指向該資料庫的 `DATABASE_URL`，從 `backend` 目錄執行 `poetry run alembic upgrade head`，再啟動新版服務。migration 位於 [backend/alembic](backend/alembic)；舊資料表不會僅因新模型加入欄位就完整升級。

### 單次靜態 CLI 與密碼續跑

需要 Linux、Python 3.11+、Poetry，以及 libmagic／ClamAV 等原生依賴；RAR 另需解壓工具。以下假設本機 `clamscan` 已安裝並有有效病毒庫；若缺少工具或規則，報告會留下未完成原因。

```bash
cd worker
poetry install
export CLAMAV_MODE=cli
export YARA_RULES_PATH="$PWD/rules"

poetry run python -m malscan_worker.runtime --file /path/sample.zip --output-dir /path/analysis
# 中斷後沿用來源、output-dir 與保留的 checkpoint
poetry run python -m malscan_worker.runtime --file /path/sample.zip --output-dir /path/analysis --resume
# 根壓縮檔、PDF 或支援的加密 Office 密碼透過隱藏提示輸入
poetry run python -m malscan_worker.runtime --file /path/sample.zip --output-dir /path/analysis --resume --ask-password
```

內層不同密碼使用 `--password-artifact ARTIFACT_ID` 指定等待中的子檔；不要將密碼放進命令列。退出成功只表示結果已保存，請查看輸出的 `batch_analysis` 與 `report.json`。

CLI 預設提取上限為 100 檔／500,000,000 bytes／深度 3，每次 attempt 時間窗 3,600 秒；可用 `--max-files`、`--max-expanded-bytes`、`--max-depth`、`--attempt-timeout` 調整。恢復保留整棵樹的累計額度，不會重新發一份提取預算。S3／R2 adapter 與私有簽章 checkpoint 用法見 [Cloud Run 文件](deployment/cloud-run/README.md)。

### 自架動態分析：配置後一個命令啟用

先準備容器可連線的 CAPE host、API 權限、分析 guest／snapshot 與隔離網路，在根目錄 `.env` 設定：

```dotenv
SANDBOX_ENABLED=true
SANDBOX_PROVIDER=capev2
SANDBOX_BASE_URL=https://cape.example.internal
SANDBOX_API_TOKEN=REPLACE_WITH_YOUR_CAPE_TOKEN
```

```bash
scripts/enable-sandbox.sh
```

腳本先透過唯讀 `/apiv2/machines/list/` 檢查 API 與未鎖定 guest，再啟動一般 worker 和 sandbox worker。**它不安裝 CAPE、不建立 VM，也不驗證 guest 開機或 snapshot 還原**。本機 HTTP fixture 已驗證串接與恢復；真實 CAPE detonation 尚待外部驗收。

靜態報告可先閱讀，動態結果之後補入。provider 失敗會保留 `failed`／`unavailable`，不改用 mock；提交結果不確定時要求 reconciliation，避免盲目重送。mock 僅供明確選擇的開發測試，合成結果不當成真實行為。恢復與多 task 限制見 [v2 架構](docs/v2-architecture.md)。

## 報告、規則與病毒庫

報告契約為 `report_schema_version=mswr-report-v3`、`analysis.schema_version=mswr-analysis-v1`，分別記錄 `static`／`dynamic` 狀態。artifact tree、stage coverage、風險證據與可取得的工具版本共同說明這次實際分析到哪裡；支援 JSON 下載及可閱讀的部分成果。

| 里程碑報告中的資訊 | 意義 |
| --- | --- |
| YARA `4.5.4` | `yara-python` 工具版本，不是規則版本 |
| YARA 規則 SHA256 | 識別本次載入的規則內容；目前內建 [5 個檔案、15 條規則](worker/rules)，是基礎規則集 |
| ClamAV `1.4.3` | 該次雲端映像使用的防毒引擎版本 |
| 資料庫 `28153`、`2026-10-14 06:24:15` | 該次資料庫序號與產生時間，不表示永遠是官方最新版 |

雲端映像在**建置時**更新 ClamAV 簽章，每次掃描不下載病毒庫；目前有七天 freshness guard，超齡會讓防毒階段回報失敗。[自動更新工具](docs/automatic-database-updates.md)依資料庫年齡決定是否建置，已取得一次排程更新及告警的限定雲端驗收。Compose 則以獨立 ClamAV 服務運作，預設啟用其更新器。擴充 YARA 規則時也需處理授權、來源、版本、誤報與效能，而不只是增加規則數量。

目前來源中的規則集為 `1.1.0`，評分政策為 `msrs-v1.2`。已驗證高風險子檔成為祖先有效風險的下限，本檔分數與直接證據另行保存；不把高風險直接視為已確認惡意。一般網址的 `network_iocs` 命中保留為零風險權重的 context，原始 URL／domain／IP 也保留證據但不單獨加分；JSP 規則需要附近同時出現 request 輸入與程序執行字串。這是縮小已知誤報的啟發式調整，沒有 URL 信譽或 Java 資料流分析。規則授權仍如實標記 `NOASSERTION`，不是授權許可。來源審查、可選逐檔停用、本機核對命令及版本化更新見 [YARA 規則維護](docs/yara-rule-maintenance.md)；本機 `verified` 只核對檔案與原生清單，不認證作者或授權。

## 開發、驗證與後續工作

| 位置 | 用途 |
| --- | --- |
| [frontend](frontend) | React／TypeScript 前端；self-host 與 cloud-demo transport |
| [backend](backend)、[ingest](ingest) | 自架 FastAPI 查詢／報告 API 與 Go streaming 上傳 |
| [worker](worker) | 共用靜態 stages、遞迴提取、portable runtime、CAPE adapter |
| [deployment](deployment) | Cloudflare、Cloud Run Job 與 keyless dispatcher 部署 |
| [k8s](k8s)、[GitHub Actions](.github/workflows) | 既有 Kubernetes 範例與 CI／映像／前端 workflows；與現有雲端 demo 分開維護 |

本機已驗證 backend／worker／frontend 測試、真 PostgreSQL 預算與 attempt、真 ZIP／7z 不同密碼恢復、完整容器／S3 checkpoint，以及 Worker 與 Python dispatcher 的 HTTP 串接。測試數量、命令與證據邊界見[驗證紀錄](docs/v2-validation.md)；它們不取代 live provider 或實際帳單驗收。

F-10 的三個 DOCX／ZIP 密碼案例與 F-11 的三個文件附件案例已完成限定雲端驗收。Q-06 的 PDF／Base64 和 Office XOR 修正也已通過限定雲端驗收。Q-05 預設規則包與 F-04 損壞 ZIP 已通過正式 Demo 驗收。F-05 的 PE 資源、捷徑目標與腳本衍生子檔已通過本機十案與正式 Demo 的四個格式案例。 [F-05 部署與驗收手冊](docs/deploy-f05-formats.md) · [F-05 品質案例](docs/static-quality.md#f05-quality) · [Office XOR 驗收摘要](docs/milestones/2026-11-23-office-xor-cloud-acceptance.json) · [路線圖](docs/roadmap.md)

DO 清理、長期成本、真實雲端回退、自動更新的剩餘驗收，以及 P0-19 安全通知的平台結案均持續追蹤。真實 CAPE 驗收待可用基礎設施。 [專案進度清單](docs/project-status.md)
