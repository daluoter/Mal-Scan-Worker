# Mal-Scan-Worker v2 後續路線圖

更新日期：2026-12-17（Asia/Taipei）。起點是[首筆雲端 demo 成功里程碑](milestones/2026-10-15-cloud-demo.md)。優先目標是讓使用者取得可信、詳盡且可追溯的靜態分析報告；低成本雲端用來展示，自架動態分析保留為可選擴充。

所有計畫項目的固定 ID、完成／進行中／待辦狀態與完成條件集中在[專案進度清單](project-status.md)。
每批開發、驗證或部署都要同步更新該清單；下文保留各階段的目標與排序。
DO 清理、長期成本、真實回退與自動簽章病毒庫更新不會因功能開發完成而自動結案。

**2026-11-12 優先順序：雲端靜態核心、PDF／Office 密碼與 F-11 三個附件案例已可用；P0-12 排程更新、告警、同候選復原及一次映像清理已有限定驗收。現在補齊提交／推送防護、來源到期與費用，再做資料清理和真實回退，之後繼續品質、格式與效能。**
10/22 至 11/1 的功能／雲端掃描暫停已成歷史；10 月曾有月額度拒絕，保留每月 40 次設定，
不提高或重置 counter 來繼續測試，也不從月份邊界推定正式 counter 已核對。
當期私人 SKU 報表已確認映像儲存為主要淨費用，最新 14 版本唯讀盤點與正式 Job／回退匹配已核對，
沒有列出的讀取缺口。第一批限定 7 個舊 `full-worker` Docker schema 2 manifest 的使用者執行結果已核對：
completed、無 pending、刪除 digest 符合已審閱批次，版本數 14 → 7；沒有啟動掃描。
目前與回退版、所有 dispatcher 及完整 `engine-poc` index 依賴按工具的前後引用檢查保留，
見[限定批次紀錄](milestones/2026-10-22-registry-cleanup.json)與[映像清理手冊](registry-cleanup.md)。
清理後倉庫容量讀數仍幾乎不變；接著核對容量回收、保留政策及後續儲存 SKU／帳單。
P0-07／P0-14 都維持進行中，不把版本刪除當成已節省費用或停止計費。
11/14 的完整私人盤點及逐版審查後，3 個舊 full-worker 已取得限定清理驗收：completed、無 pending、版本數 10 → 7，見[本批紀錄](milestones/2026-11-14-legacy-registry-review.json)。工具引用核對保留目前／回退版、dispatcher 及整組 engine-poc。排程已恢復啟用且啟用後新心跳已確認，11/16 後續只讀輸出已取得[同倉庫回報容量下降](milestones/2026-11-16-registry-capacity-observation.json)的限定比較；清理歸因與帳單節省仍待核對。11/20 已確認三筆保存的 GCS 來源均在達到七天後回傳 `404`。接續比較 11/14 清理前後的逐日儲存 SKU。 [容量／費用觀察](guarded-registry-cleanup.md#目前接續容量與費用觀察) · [GCS 驗收](milestones/2026-11-20-build-source-expiry-acceptance.json)

**目前接續順序：** 11/2 的兩份 partial 報告保留於[跟進紀錄](milestones/2026-11-03-document-embedded-cloud-followup.json)。
受控刷新後，11/4 的新 Flate EICAR／Office 報告之 10 個節點適用掃描皆完整，daily 28172；
PDF 父子各 100 分、Office 根檔 0 分，連同歷史文字附件，F-11 完成限定 3／3 案例，見[新驗收紀錄](milestones/2026-11-04-document-embedded-cloud-acceptance.json)。
使用者確認長 URL／路徑介面已修正，截圖支持卡片內換行；沒有新的 provider image／Pages revision 獨立查詢。
P0-12 的[自動簽章病毒庫更新](automatic-database-updates.md)已安裝並啟用，包含固定私有來源、可恢復狀態、失敗／缺心跳告警與限定自動映像清理；
每 12 小時檢查，daily 達三天才建置，每 UTC 日最多一次、每月最多 12 次新候選意圖，自動持有版本上限四個。
啟用心跳、Monitoring、告警收信、一次排程更新、同候選中斷／重連復原與舊映像刪除已通過所列限定驗收；維護不執行分析 Job，不消耗 demo 掃描額度。GCS 保留設定及三個來源物件的私人初始基準已取得；11/14 又接受第一個到期 generation 404 的[限定案例](milestones/2026-11-14-build-source-expiry-acceptance.json)，11/16 的[等待結果](milestones/2026-11-16-build-source-expiry-followup.json)保留為歷史，11/17 確認當時符合年齡的兩筆皆為 404。11/19 第三筆符合年齡且仍為 `200`，11/20 三筆皆為 `404`，完成本批到期缺席驗證。
接著依序確認來源物件到期（P0-07／P0-12），同時核對 TWD 專案／SKU 的容量與費用（P0-14／P0-15）；之後做 DO 工作登記清理（P0-06）、新 root 的 R2 到期證據（P0-18）及真實回退（P0-11）。不把映像已刪除當成費用歸零。提交與公開防護見[操作說明](publication-security.md)。
11/23 Q-06 的 Office XML 弱 XOR 修正已通過限定雲端驗收。11/29 Q-05 預設 YARA 規則包通過正式 Demo 驗收。12/2 F-04 的損壞 ZIP 已完成正式 Demo 的執行映像、報告與畫面核對。12/3 F-05 已完成 PE、捷徑與腳本的本機十案驗收。12/8 正式 Demo 通過單次 ZIP 上傳的四個格式案例。12/11 UX-01 已完成兩次同輸入、同映像的正式完整掃描量測。12/12 UX-02 已通過正式 Demo 階段顯示、同分頁重新整理與報告跳轉驗收。同日 UX-03 已完成兩次正式上傳的分段量測與寫入次數核對。12/13 [UX-04C 正式雙次驗收](milestones/2026-12-13-ux04-cloud-acceptance.json)確認寫入減少，兩筆等待仍超過 60 秒。[UX-04D](ux-04d-startup.md) 正式雙次功能驗收通過，入口匯入縮短，完整等待仍未達標。[UX-04E](ux-04e-service-lab.md) 首批雲端對照在讀取第一筆 Job 日誌時中止，分頁修正已通過本機驗證。[UX-03 正式驗收](milestones/2026-12-12-ux03-cloud-acceptance.json) · [UX-02 正式驗收](milestones/2026-12-12-ux02-cloud-acceptance.json) · [UX-01 正式驗收](milestones/2026-12-11-ux01-cloud-acceptance.json) [F-05 正式驗收](milestones/2026-12-08-f05-formats-cloud-acceptance.json) · [Office XOR 驗收](milestones/2026-11-23-office-xor-cloud-acceptance.json) · [Q-05 驗收](milestones/2026-11-29-q05-yara-cloud-acceptance.json) · [F-04 正式驗收](milestones/2026-12-02-f04-archive-cloud-acceptance.json) · [壓縮檔本機案例](static-quality.md#f-04-壓縮檔驗收)

第一項的本輪核心雲端驗收已完成：巢狀 ZIP、不同密碼 ZIP／7z、20 MB 宣告範圍、
人工病毒庫映像切換、新映像執行關聯、四個工作共 28 個 R2 前綴清理與到期撤權，
以及目前 TWD 專案月報的費用歸屬與金額核對，見[P0 驗收紀錄](milestones/2026-10-15-p0-acceptance.md)。
可續跑 client、映像離線控制、病毒庫更新／回退、GCP metadata 取證與 R2 保留期核對工具見
[雲端操作手冊](cloud-demo-operations.md)。20 MB 去混淆大小限制已如實記為 partial；
DO 資料列／lifecycle、Cloudflare 實際用量、每月維護成本、真實回退及更新排程的後續可靠性仍持續追蹤，
尚不宣稱下列 P0 全部出口條件已滿足；11/16 新增的容量下降比較不代替帳單節省或其他用量證據，後續格式能力與持續維護按上述順序安排。

P1 第二批已擴充為 32 案例／28 fixture，32／32 真實引擎案例已通過；一般網址、Java API 與正常
OOXML 的已知誤報，以及 PE／Office／PDF 的結構與 partial 呈現是本批重點。
已完成本機回歸與新舊比較；使用者提供的 worker／Pages 部署結果與三份正式 demo 報告也已核對，
分別為正常 Office、PDF action 與加密 PDF，範圍見進度清單 Q-04。
F-01 PDF 密碼恢復首批程式與本機驗證已完成，一般原生基準 32／32、PDF 密碼 12／12；
歷史結果見 [首批紀錄](milestones/2026-10-18-pdf-password.json)。使用者已提供 Job 切換與兩組
原檔／解密子檔完成報告，確認實際解密掃描。2026-10-19 又提供新畫面與兩份新完成報告，
並人工確認錯誤提示、逐檔三次及父子檔高風險呈現通過，F-08 在本輪範圍完成。
兩份報告證明 `msrs-v1.2` 的 PDF 本檔 4 分／整體 84 分、子檔 84 分及逐檔已用 2／剩餘 1；
逐檔獨立及第三次限制依人工確認，不記成新增自動化雲端測試。最外層 ZIP 完整報告與 Pages deployment ID 未提供。
正式回饋指出四個缺口，本次依序修正：UX-06 錯誤密碼提示、F-09 每個加密檔案各三次補交、
Q-08 高風險子檔逐層回傳、UX-07 高風險紅色醒目呈現，四項已完成程式／本機驗證及上述範圍的雲端人工驗收。
worker 852、backend 233、frontend 52、控制層 25 項通過，五項 opt-in skip；PDF v2 原生 12／12。
一般 32 份原生報告以修正後政策斷言重新核對通過，沒有重跑偵測器，初次失敗彙總保留；
詳見 [回饋修正紀錄](milestones/2026-10-18-pdf-feedback.json)，不能沿用首批數字。
來源使用 `msrs-v1.2`、一般基準 v4 32 案與 PDF v2 12 案，固定 fixture bytes 不變。
本輪雲端結果見 [2026-10-19 驗收紀錄](milestones/2026-10-19-pdf-feedback-acceptance.json)。
[Job→Worker→Pages 部署手冊](deploy-pdf-feedback.md)留供其他部署與後續更新，使用目前正式設定備份，
不發布帶有 placeholder／停用 intake 的 Worker 範本。

Q-06 PDF token／Base64 弱候選批次已完成程式與本機驗證：v5 一般原生 40／40、PDF 密碼 12／12；
弱候選保留為零分觀察，真正編碼內容與 PDF 高風險結構仍被辨識。舊報告保留原本 4 分。
使用者已提供 Job 切換輸出與三份新報告，0／29／84 分及完整靜態範圍皆符合預期，
見[雲端驗收紀錄](milestones/2026-10-19-base64-cloud-acceptance.json)。其他部署依 [Job 更新手冊](deploy-base64-quality.md)。
P0-19 本筆通知已分類為非憑證測試資料誤報，平台事件結案仍追蹤。
F-02 Office 密碼本批已完成程式與本機驗證；固定 14-profile suite 涵蓋現代 OOXML 解密、
明文 bytes 保存、獨立子檔掃描、不同密碼 ZIP 與損壞／不支援對照，邊界見 [Office 密碼流程](office-password.md)。
2026-10-20 已核對使用者提供的 Job 映像切換、Pages 正式發布、錯誤畫面與五份報告，F-10 完成限定案例驗收。
五份報告涵蓋三個宣告的 smoke 案例：正常 DOCX 根報告 8 節點／0 分、外部範本根報告 10 節點／
父檔 15 分與解密子檔 53 分、不同密碼 ZIP→Office 根報告 9 節點／6 分；另有兩份 8 節點 Office 詳細子樹。
最新 ZIP 根與本輪對應 Office 子樹的身份及來源一致，五份宣告範圍內的靜態分析皆完成。
Office 錯誤紅字與 1／2 有畫面，ZIP 已用 1 時 Office 初始 0／3 依使用者確認；
最終 ZIP JSON 為 ZIP 1／2、Office 2／1、累計提取 8 檔／19,196 bytes，見[Office 雲端驗收紀錄](milestones/2026-10-20-office-cloud-acceptance.json)。
本輪未在雲端演練 Office 三次耗盡或其他 Office 格式，不擴大為所有加密版本的相容性保證。
新工作的私有 status／保留期另追 P0-18，不用先前 PDF 的雲端結論代替 Office 操作證據。
F-03 文件附件與 Office 嵌入物件已完成程式／本機驗證；正式雲端另列 F-11，見[附件能力](document-embedded.md)及[Job 更新手冊](deploy-document-embedded.md)。
F-11 的文字附件[歷史紀錄](milestones/2026-10-20-document-embedded-cloud-acceptance.json)與 11/2 過期 AV 的[跟進紀錄](milestones/2026-11-03-document-embedded-cloud-followup.json)均保留。
11/4 新兩案之固定輸入／提取 occurrence、所有節點 AV／YARA 與 static／batch complete 已核對，
F-11 完成限定 3／3 案例，見[驗收紀錄](milestones/2026-11-04-document-embedded-cloud-acceptance.json)。
這不代替每個新 root 的清理、provider metadata 或長期成本證據；現有 execution 額度與七天病毒庫 gate 保持有效。
其他格式品質與實際來源樣本仍列 Q-06 進行中，詳見[本批紀錄](milestones/2026-10-19-base64-quality.json)。
P0-06 DO 清理、P0-11 真實回退、P0-12 自動更新與 P0-14 長期成本持續追蹤，
功能完成不會關閉這些維護項目。

以下依相依性與使用者價值排序，以可重現的驗收條件結束各階段，不把時間估計當成交付承諾。

| 順序 | 工作 | 目前狀態 | 完成條件 |
| --- | --- | --- | --- |
| 1／P0 | 雲端 demo 驗收與持續維護 | 核心批次完成；維護待辦未全部結案 | 巢狀／密碼恢復、20 MB、配額／重放、清理、病毒碼更新及成本證據齊備 |
| 2／P1 | 靜態證據與偵測品質 | 兩批基準及三份正式報告已核對；PDF 逐層風險修正已完成本輪雲端報告核對 | 每個來源節點可核對 coverage；具可追溯規則集及誤報／漏報基準 |
| 3／P1 | 常用格式的深度與密碼支援 | PDF 密碼與四項回饋已完成人工驗收；F-02／F-03 本機交付、F-10 DOCX／ZIP 與 F-11 三個附件案例的限定雲端驗收完成 | Office／PDF／壓縮格式的已宣告能力有實際 fixtures，未支援情況有清楚原因；本機與正式雲端分開結案 |
| 4／P2 | 效能、狀態與報告體驗 | 錯誤提示、紅色高風險及本批長 URL 換行完成人工驗收。UX-01 分段計時與 UX-02 排隊狀態細分已通過正式 Demo 驗收。UX-03 已建立雙次量測基準。UX-04C 正式確認每筆由 31 降到 19 次寫入。UX-04D 正式雙次功能驗收通過 | 兩筆均未達 60 秒。UX-04E 同專案盤點及建置通過，待核對舊批清理與費用後以修正版重測 |
| 5／P3 | 自架動態分析實機驗收 | 工具／本機串接完成；真實驗收待辦 | 在已備妥 CAPE／guest 的伺服器一鍵啟用，真實結果可恢復並與靜態報告整合 |

## 1. 先讓 demo 可持續運作

本輪核心流程與 F-11 限定附件案例已驗證；P0-12 的安裝、啟用、一次排程更新、通知、同候選復原與映像清理也有證據。以下持續維護條件繼續追蹤，先補來源實際到期、資料清理、真實回退與長期成本。
這些狀態不改變本節的完整出口條件，也不需要另起一套架構。

- 在已部署 v2 跑完小型巢狀 ZIP／7z、外內層不同密碼、錯誤後補交正確密碼；檢查 artifact tree、部分報告、完成時間與累計預算，確保完成階段沒有重跑。
- 用正式 v2 流程驗證 20,000,000-byte 原檔、超限拒絕、大小與 SHA256 一致；和舊 upload-only PoC 分開保存證據。
- 驗證同 ticket／dispatch 重放、瀏覽器刷新、Cloud Shell 斷線及結果不確定情況；確認不產生未經授權的額外 execution，已有成果可核對。
- 驗證 R2 到期物件清理、DO 狀態清理、實際保留時間，以及日／月 execution 限額；resume 與不確定派送也計入用量。
- 建立有紀錄的病毒碼更新流程：官方簽章驗證、掃描控制樣本、產生新映像 digest、更新 Job、保留可回退版本。人工與自動流程已有所列限定案例證據；自動排程已啟用並依 daily 年齡決定建置，後續來源到期與成本仍依實際觀察結案。
- 保存 Cloud Build、Artifact Registry、Cloud Run、R2、Secret Manager 與 Logging 的實際用量。預算告警用來提醒，不能當成費用硬上限。
- 使用新加入的 CI 持續執行共用核心、前端、控制層與 dispatcher 測試；定期審查仍有 advisory 的開發／部署工具，採相容升級並重跑驗證。

**出口條件：** 以上案例有對應的版本、輸入、預期結果、實際報告與清理結果；已能說明 demo 每次工作及每月維護的實際成本範圍。

## 2. 讓靜態結果更值得信任

2026-10-16 第一批已實作：18 案例的固定品質 corpus、artifact-scoped 子檔案證據、
同 root 重複內容的受驗證引用、YARA 規則來源清單與工具版本呈現。
同時修正重複內容排列影響分數、父報告風險欄位不同步、去混淆提早截斷仍顯示正常等問題。
範圍與執行方式見[品質基準](static-quality.md)；這是 P1 基礎批次，不代表所有格式或偵測品質已完整驗收。

2026-10-17 第二批新增 3 個 PE、9 個 Office／PDF、2 個 Java 正常／指標案例。
規則集 `1.1.0` 將 `network_iocs` 留作零風險 context，JSP 需要附近的 request＋程序執行字串；
`msrs-v1.1` 保留原始 IOC 證據且不單獨加分。正常 PE 的無 overlay 解析與 OOXML／PDF 失敗範圍也同步修正。
32／32 原生案例及 worker 717、backend 203、frontend 34 項測試通過，舊 v1 仍保留歷史輸入與舊預期。
這些合成對照縮小已量測的誤報，沒有建立真實世界偵測率結論，也沒有新增文件密碼解密能力。

本批對應以下三項基礎交付，後續持續擴充樣本與覆蓋：

1. 版本化品質 corpus：正常、命中與失敗／受限樣本分組，記錄 fixture 身分、預期 stage 狀態與證據，形成誤報及品質回退基準。
2. artifact 證據完整性：核對 coverage、重複內容引用及 direct／inherited risk；工具失敗、未支援與零命中維持不同結論。
3. 規則來源與版本：YARA 規則的來源、授權、版本及雜湊可追溯，工具版本與 ClamAV 病毒庫版本／日期分開呈現。

- 將正常檔、EICAR、各格式異常檔與已知特徵樣本整理成版本化 corpus；以 coverage、誤報／漏報、時間與記憶體觀察品質，不能只檢查程序退出成功。
- 完善自架重複內容節點的證據引用：保留每個出現位置，讓省略重複派送的節點可追溯到真正完成的分析；引用失敗維持 unknown／partial。
- 建立 YARA 規則來源、授權、更新、測試與停用機制。現有 5 檔／15 條是起點，先擴充高價值規則並驗證誤報，不以規則數量宣稱偵測品質。
- 將工具版本、病毒庫版本／日期、規則雜湊及其來源分開呈現；讓使用者能理解本次實際用到的內容與缺漏。
- 持續核對 direct／inherited risk、IOC 出處與 offset、原始／衍生內容關係，避免將零命中、工具失敗和不支援格式混在同一結論。

**出口條件：** 每項新增偵測都有正常／命中／失敗對照案例；報告能指出證據來源及未分析內容；既有 corpus 沒有未解釋的品質回退。

## 3. 依常見附件擴充格式能力

以[支援矩陣](analysis-support.md)為準，先填常見使用情境的缺口：

第二批先建立 PE／OOXML／PDF 的正常、指標及損壞／受限對照，
其中加密 PDF 與無可解析 VBA 來源如實為 partial；不是將第 3 項的密碼／附件能力全部完成。
F-01 PDF 密碼及四項回饋修正已完成本輪 F-08 雲端人工驗收。
Q-06 PDF token／Base64 弱候選批次已核對三案雲端 smoke；P0-19 本筆通知完成程式碼分類，平台結案另追蹤。
F-02 Office 本機交付與 F-10 三個宣告 DOCX／ZIP 雲端案例已完成各自範圍；F-03 PDF 附件／Office 嵌入物件本機交付與 F-11 三個限定正式案例也已完成。
格式品質與 IOC／去混淆雜訊仍持續擴充；
F-05 PE／LNK 等項目保留各自狀態與驗收條件。恢復功能開發後，維護待辦也繼續追蹤。

1. 壓縮檔：ZIP／7z／RAR 的加密變種、損壞與同名 entries、深層遞迴及外部解壓器相容性。
2. Office／PDF：使用者提供密碼的解密、PDF 附件提取、OLE／OOXML 嵌入內容與來源證據；支援後同步接上既有 checkpoint／預算／密碼恢復契約。
3. PE／LNK／scripts：資源、overlay、巨集／腳本去混淆與衍生檔的深度分析，保留可信度及解析限制。
4. 郵件、ELF／Mach-O、ISO、APK：依實際需求逐格式排程，不先宣告整類格式完整支援。

密碼功能以使用者提供密碼解密為範圍；加入任何格式前，先定義其 extractor、資源邊界、報告證據及可重現驗收樣本。
Office 本批限 OLE `EncryptedPackage` 裝載的現代 OOXML；Agile 接受有 HMAC 的限定 AES／SHA header，
Standard 接受限定 AES／SHA1 header，但格式本身沒有認證完整性。固定加密案例目前為 Agile AES-256、
Standard AES-128，不把其他 header、舊式 DOC／XLS／PPT 或 IRM 一併宣稱已驗收。
Office 密碼的既有部署依 [Job→Pages 手冊](deploy-office-password.md)；本批文件附件依[Job 更新手冊](deploy-document-embedded.md)，沿用 Worker、dispatcher、Pages 及現有額度。

**出口條件：** 每個宣告支援的格式／加密方式均有成功、錯誤密碼、不支援、損壞及資源超限的案例，並同步更新矩陣與 UI。

## 4. 量測後改善效能與介面

UX-01 已有兩輪本機量測與一組正式同版本比較。正式兩筆從上傳保存至終態發布為 165.247／74.447 秒，其中派送接受至 Python 入口為 114.211／33.628 秒。UX-02 已用派送紀錄及掃描程式回報解釋這段等待。[欄位、數據與核對方式](ux-01-timing.md)

首筆 demo 的基準是建立 execution 到完成 238.075 秒，其中分析 29.331 秒，資源就緒到 `Started` 165.069 秒。這是單次觀察，尚未確定平台內部原因，也不是 latency SLO。

- UX-01 已記錄上傳、派送接受、平台啟動、首個 stage、報告發布及控制層完成觀測，並完成首筆與後續執行的對照。
- UX-02 已在正式 Demo 確認等待時重新整理可接續同一工作。畫面依序顯示等待掃描程式、準備、分析與保存，完成後自動開啟報告。[階段與正式驗收](ux-02-queue-status.md)
- UX-03 已分別量測 Python 匯入、ClamAV 啟動與載庫、YARA 編譯、checkpoint／報告發布及瀏覽器輪詢。移除重複保存後，本機固定延遲案例每筆少 6 次寫入，仍保留每組分析步驟的恢復點。正式兩筆上傳保存至終態發布為 89.638／82.211 秒。首筆等待程式入口最久，次筆的分析與中間寫入時間略長於等待入口。[實測與限制](ux-03-bottlenecks.md)
- [UX-04A](ux-04-latency.md) 已比較映像、資源、常駐引擎、服務模式及跨服務寫入。UX-04B 已合併沒有新發現的中間報告發布，保留每組恢復點與逐筆隔離。[五組本機對照](milestones/ux04-local-benchmark.json) 每筆少 12 次寫入。[UX-04C 正式驗收](milestones/2026-12-13-ux04-cloud-acceptance.json)兩筆點擊至報告就緒為 139.211／89.164 秒，均未達 60 秒。
- [UX-04D](ux-04d-startup.md) 保留獨立 Job 和完整靜態掃描。安裝 ClamAV 和病毒庫前的映像縮小 35.4%，五組本機程序耗時中位數縮短 27.7%。[正式驗收](milestones/2026-12-15-ux04d-cloud-acceptance.json)首筆與次筆的入口匯入各縮短 69.3% 和 62.3%，Cloud Run 建立至啟動仍需 96.351／48.602 秒。完整等待為 141.296／89.445 秒。維持現行 Job。費用與用量仍由 P0-14／P0-15 追蹤，到期撤權及 R2 清理另列 P0-18。
- [UX-04E](ux-04e-service-lab.md) 已完成本機斷網四筆固定測試。12/17 部署 Agent 回報 `malscan-v2-poc` 同專案盤點及建置通過，第一筆 Job 成功結束。舊工具在日誌尚有下一頁時誤判為重複，未取得完整量測。修正版 `9a9fa2f` 已通過本機分頁與模擬整批驗證。依[固定版本手冊](deploy-ux04e-service-lab.md)核對舊批次清理、正式設定與新增費用授權後，以新批次同一映像比較 Job 與下限 0 的 Service 各兩筆。維持既有隔離與用量上限，不切換正式流量。正式上傳至報告的 60 秒目標仍另行驗收。
- 報告優先呈現摘要、未完成原因、來源檔案樹、證據與版本資訊；檢查大型樹、手機畫面及下載 JSON 的可用性。

**出口條件：** 有可比較的前後數據，介面能解釋等待，既有恢復／安全與分析品質驗收仍通過。

## 5. 自架動態分析實機驗收

此階段依賴部署者提供可用 CAPE host、分析 guest／snapshot 與隔離網路；不阻擋共用靜態核心的發展。已有啟用腳本，尚未完成真實 guest 驗收。

- 驗證既有伺服器執行啟用腳本後，preflight、獨立 sandbox worker、指定 guest 與實際 detonation 都正常。
- 在真實 CAPE 上驗證 task ID 保存、worker 重啟後繼續 polling、不確定提交的人工核對與 provider 失敗呈現，確認沒有盲目重送或 mock fallback。
- 驗證 process／file／registry／network、截圖／PCAP 等可取得產物與靜態報告的來源關係、下載權限與完整度。
- 再依驗收結果安排多 task 聚合、動態掉落檔重新送靜態核心及適用 artifact／guest policy。

**出口條件：** 乾淨重啟後，部署者可用文件化的一個命令啟用已備妥的沙箱；同一工作可閱讀靜態與真實動態結果，失敗及未知狀態保留原意。
