# 靜態分析品質基準

更新日期：2026-12-04（Asia/Taipei）。目標是讓偵測結果、分析範圍與子檔案證據可以重現及核對。

Q-06 本批修正 `office-embedded-pdf` 的三個 XML 子檔各加 4 分的問題。啟發式選出的 XOR 金鑰 `0x00` 會逐位元組保留原文，原本卻因 XML 命名空間含網址而被列為解碼證據。解碼器現在只嘗試非零金鑰。
以原始 DOCX 的固定子檔重跑去混淆、IOC 與報告評分，`[Content_Types].xml`、`_rels/.rels`、`word/_rels/document.xml.rels` 皆移除多出的 XOR 分數，原始網址及其來源仍可查閱。真正以非零金鑰編碼的網址仍可還原，並保留來源、金鑰及既有 4 分。純文字對照也保留完整網址，移除了先前由零金鑰重複列出的網址網域。
四個新增回歸案例通過。Worker 全套測試為 1,383 通過、4 跳過，其中 3 項需另行啟用 PostgreSQL，1 項需安裝 `7z`。Ruff、Black 與 worker mypy 檢查通過。

11/23 已用同一份 `office-embedded-pdf` 固定樣本完成限定雲端驗收。三個 XML 子檔各為 0 分，原始網址與位置保留。PDF 附件成功提取、ClamAV／YARA 與格式分析均完成。使用者提供的比對摘要顯示，該掃描唯一一筆關聯 execution 使用的完整映像參照與 Q-06 候選一致。 [驗收摘要](milestones/2026-11-23-office-xor-cloud-acceptance.json) · [部署手冊](deploy-q06-office-xor.md)

F-03 PDF 附件／Office 嵌入檔案的 `document-embedded-v1.json` 固定套件已完成 12／12 原生驗收。
這批核對實際提取 bytes、SHA-256、來源與完整子檔掃描，包含 PDF 壓縮附件、aliases／同名來源、
密碼續跑、OOXML 非 `.bin` member／內部 package relationship、OLE native／Package 與不支援／損壞對照。
下方本機數字來自本批獨立紀錄；歷史結果與正式雲端驗收保持各自範圍。
能力見[文件附件說明](document-embedded.md)，正式 Job 部署與新上傳另追 F-11，見[更新手冊](deploy-document-embedded.md)。
本批 worker 完整回歸 1,379 通過／3 項 PostgreSQL opt-in 跳過，Ruff／strict mypy 95 個來源檔與 lock 檢查通過。
一般 40 份新執行報告依 v6 重新核對 40／40（未重跑偵測器），唯一更動預期的外部嵌入參照另原生重跑 1／1；
初次 v5 的 39／40 及原因保留。PDF 密碼 12／12、Office 密碼 14／14 亦完成回歸；最終計數修正後受影響的三個巨集／嵌入物件 profile 另原生補驗 3／3。
固定快取病毒庫只用於這次離線測試，測試新鮮度窗為 14 日；正式 7 日限制不變，新部署仍需刷新與簽章驗證。
逐次來源快照、補驗與限制見[本批紀錄](milestones/2026-10-20-document-embedded.json)。
另已核對使用者的 Job 更新與 PDF 文字附件正式根報告，2 節點／0 分、提取 1 檔／41 bytes 符合預期。
10 月的部分驗收與 11/2 的過期 AV 報告仍保留為歷史；11/4 新 EICAR／Office 完整報告已核對，
F-11 完成三個限定 smoke。EICAR 父子檔皆 100 分且有實際 AV／YARA 偵測，Office 8 節點／根檔 0 分，
所有節點適用掃描 complete，見[完成紀錄](milestones/2026-11-04-document-embedded-cloud-acceptance.json)。
該次報告的三個 XML 子檔各有 4 分 XOR 觀察，已列為 Q-06 並於 11/21 取得本機修正。F-11 保留原提取與掃描驗收結果。

目前一般基準為 `corpus-v6.json`（40 案／36 fixture、`msrs-v1.2`），PDF 密碼另用 `pdf-password-v2.json`（12 案），
Office 密碼另用 `office-password-v1.json`（14 個 profile）。F-02 本批已完成程式／本機驗證。
2026-10-20 的[Office 雲端驗收紀錄](milestones/2026-10-20-office-cloud-acceptance.json)已核對三份完整根報告及兩份 Office 詳細子樹，涵蓋三個宣告 smoke 案例。
同一提交 `4a81bfd` 的三組 GitHub CI 已查核為成功；沒有增加 agent-run 雲端掃描或費用驗收。
本輪錯誤紅字與 1／2 有畫面，使用者確認 ZIP 已用 1 時 Office 初始 0／3，正確密碼續跑後最新 JSON 為完成及 2／1。
F-10 完成（限定案例）：最新 ZIP 根報告 9 節點／6 分、工作及靜態分析完成，ZIP 1／2、Office 2／1；累計提取 8 檔／19,196 bytes，與固定預期相符。
這是使用者提供的部署／報告與人工確認，不新增 agent-run provider 測試。
2026-10-19 Office 本機批次的原生結果為 Office 14／14、一般 v5 40／40、PDF v2 12／12；另有 57 組真實加密演算法測試。
Office 固定完整流程與演算法單元覆蓋分開記錄，見[本批紀錄](milestones/2026-10-19-office-password.json)。
該本機批次後端 233、前端 54 項通過；worker 完整回歸為 1,202 通過、3 項 PostgreSQL opt-in 跳過，
一項新增測試的 fixture 密碼預期修正後，所屬 3 項續跑測試補驗通過，共 1,203 個不同測試已有通過證據。
上述本機完整執行及補驗分開記錄；Ruff、strict mypy、lock、前端型別／lint／build 均通過。

以下 Q-06 的測試數字屬於前一批，不能代替本輪 Office 結果。
Q-06 本批以固定來源快照重新執行一般 40／40、PDF 密碼 12／12 原生案例，沒有改寫歷史 manifest。
worker 930 passed／4 skipped，補驗缺 PATH 的 7z 一案通過；餘三項 PostgreSQL opt-in 未執行。
Ruff／strict mypy 通過；本批未修改 frontend、backend、控制層，不以舊測試數字代替新驗證。
一般 PDF 名稱與 canonical opaque bytes 的解碼保留為觀察但不自動加分；真正文字、網址、
已知檔案標頭及 decoder-call 脈絡繼續分析。原生 active PDF 維持 84 分，正常 PDF 名稱為 0 分。
本批又核對使用者提供的 Job 切換與三份完成報告：正常 PDF 名稱 0、編碼網址 29、active PDF 84，
固定輸入 hash／大小、八個 Base64 候選的 bytes／offset／分類及 coverage 均符合預期。
見[本機紀錄](milestones/2026-10-19-base64-quality.json)、[雲端 smoke](milestones/2026-10-19-base64-cloud-acceptance.json)
與 [Job 更新手冊](deploy-base64-quality.md)。每個 execution 的實際映像、三筆新工作的到期清理與費用未獨立核對。
以下歷史批次的通過數字不能代替本次結果。
這份基準使用合成資料與標準 EICAR 測試字串，不是實際惡意程式樣本庫，也不能據此估計真實世界的偵測率。

2026-10-17 第二批 32／32 真實引擎案例通過，共 28 個固定 fixture。worker 717 passed／3 skipped、
backend 203 passed／1 skipped、frontend 34 passed；四個 skip 均為 PostgreSQL opt-in。
Ruff、strict mypy、前端 typecheck／lint／cloud-demo build 通過。
完整報告另以加強後的 parent 圖與編碼 URL 驗收器重新核對 32 案，沒有重跑偵測器；
原始與最終 manifest 雜湊、工具版本、逐案結果見
[2026-10-17 紀錄](milestones/2026-10-17-static-quality.json)。
歷史第一批 18／18 真實引擎完整流程及一般測試結果見
[2026-10-16 紀錄](milestones/2026-10-16-static-quality.json)，不能沿用為第二批的通過證據。
兩批品質變更的正式 worker／Pages 部署結果與三份 demo 報告已核對：正常 Office、PDF action、加密 PDF。
這些報告使用當時尚無 PDF 密碼補交的版本，不能代替本批 PDF 密碼恢復驗收。
2026-10-18 PDF 程式與本機驗證完成：最終一般原生基準 32／32、獨立 PDF 密碼原生案例 12／12、
worker 839 passed／3 skipped、
backend 203 passed／1 skipped、frontend 39 passed；skip 均為 PostgreSQL opt-in。加密支援負面檢查 38 案與
最後 AES-128 原生重跑 1／1 亦通過，證據見 [本批紀錄](milestones/2026-10-18-pdf-password.json)。
PDF 密碼首批已取得使用者提供的 Job 切換與兩組原檔／解密子檔報告。
2026-10-19 四項回饋修正已完成本輪雲端人工驗收：新畫面、兩份完成 JSON 與使用者確認共同支持錯誤提示、逐檔三次及高風險呈現通過。
逐檔獨立及第三次限制依人工確認，沒有新增自動化雲端測試；最外層 ZIP 完整報告及 Pages deployment ID 未提供。
詳見 [本輪雲端驗收紀錄](milestones/2026-10-19-pdf-feedback-acceptance.json)，其他部署可依 [Job→Worker→Pages 手冊](deploy-pdf-feedback.md)；
既有雲端驗收見 [P0 紀錄](milestones/2026-10-15-p0-acceptance.md)。

## 版本化樣本與驗收

[`worker/quality/corpus-v6.json`](../worker/quality/corpus-v6.json) 是目前一般基準，40 案例／36 fixture，使用 `msrs-v1.2`。
v6 保留全部 v5 fixture bytes、規則與分數要求，只將 Office 外部 `oleObject` 內容未取得明確列為 partial，
並要求兩條適用階段及未取得原因；不能把可見 relationship 當成已掃描遠端物件。v1–v5 歷史檔不修改。
下段八個 Base64 對照是 v5 引入的範圍，v6 繼續保留。
保留 v4 原有輸入，新增八個 PDF 名稱、真實 PDF 編碼字串、opaque bytes、padding／非標準 pad bits、
有效文字及大量雜訊前綴對照。歷史 v1–v4 均不修改。
加密 PDF 的預期改為等待密碼；其餘案例沿用已審查的行為。manifest 保存版本、每個 fixture 的 SHA-256、
生成方法、目前規則內容雜湊與案例預期。ZIP 的時間、來源權限、壓縮方法及 entry 順序固定；gzip 不寫入當前時間。
PE 與文件採有版本的生成配方，包含固定 headers、ZIP/XML 或 PDF 結構，不下載外部樣本。
fixture 的 bytes 或預期需要改變時，必須審查 diff 及更新版本，執行器不會自動接受新的雜湊。

第二批保留第一批 18 個案例並更新已變更的規則／評分預期，再新增 14 個案例：

| 類型 | 範圍 | 主要驗收 |
| --- | --- | --- |
| 正常內容 | 純文字、JSON 設定、一般網址、Java API 文件及合法程序 API 文件 | 成功的掃描、context 命中與風險命中分開檢查 |
| 測試／指標 | EICAR、PHP 字串指標、編碼 URL | 真實引擎命中、規則身份、來源與解碼證據；不執行樣本 |
| 子檔案 | 巢狀 ZIP、相同內容不同位置、ZIP／gzip 內的 EICAR | 每個 occurrence 保留身份；子檔案命中可回溯，繼承風險欄位一致 |
| PE 新增 3 案例 | 正常只讀結構、匯入／section／overlay 指標、截斷檔 | 核對 imports、headers、overlay、啟發式與 partial 原因；entry point 為零且沒有 executable section |
| 文件新增 9 案例 | 5 個 OOXML：正常、外部參照、VBA project 但無可解析來源、損壞、metadata 限制；4 個 PDF：正常、active actions、損壞、需密碼 | 核對實際頁數、XML target、巨集來源狀態、解析錯誤及受限原因 |
| Java 新增 2 案例 | 正常程序 API 文件、request＋程序執行指標 | 正常對照零 JSP 命中，指標對照保留 `jsp_webshell` 命中 |
| 失敗／限制 | 損壞 ZIP／PDF、ClamAV 缺失、YARA 空目錄／無效規則、去混淆檔案大小／候選數、深度限制 | 明確 partial、階段原因與保留證據，不能因 `infected=false` 或空命中就判定掃描成功 |

原始 [`corpus-v1.json`](../worker/quality/corpus-v1.json) 與第二批
[`corpus-v2.json`](../worker/quality/corpus-v2.json)、PDF 首批
[`corpus-v3.json`](../worker/quality/corpus-v3.json) 保留為歷史基準：固定輸入仍可重現，
舊規則／評分預期則需配合原版本使用，不應要求它在目前規則下原樣通過。
正常樣本仍可能觸發啟發式規則；基準通過代表宣告的行為與證據契約通過，沒有全面準確率保證。

## 本批修正的品質問題

第一批一般 HTTPS 網址命中 `network_iocs`，Java `getInputStream()` 文件命中 `jsp_webshell`。
規則集 `1.1.0` 保留前者的 native match 與位置，分類改為 context，不貢獻惡意風險；
後者需要 request 輸入與程序執行字串在 4,096 bytes 內共同出現，`ProcessBuilder` 分支也需要後續 start 字串。
這是有界字串共現，沒有 Java parser、taint flow 或執行證據；文件範例仍可能命中，其他語法也可能漏判。

新增正常 OOXML 對照曾只因內部 XML 的網址／domain 觀察累計到 31 分。
評分政策 `msrs-v1.1` 因此將原始 URL／domain／IP 及多類型 IOC 觀察維持零風險權重，
保留值、來源及 offset；具有額外結構或偵測證據的 findings 仍依其政策評分。
品質摘要分開列 `benign_cases_with_rule_hits`、`benign_cases_with_context_rule_hits` 與
`benign_cases_with_risk_rule_hits`，不把一般網址的 context 當作成功識別惡意程式。

真實正常 PE 對照揭露 `pefile.get_overlay()` 在沒有 overlay 時回傳 `None`，先前會使分析失敗；
目前正規化為零 bytes，正常結構保留 imports 與 headers，且不憑空產生 overlay 指標。
另外核對實際 100 MiB 大小限制的 sparse-file 測試；巨大輸入不放入小型 corpus。

文件對照修正 OOXML ZIP／XML 解析與範圍呈現：ZIP MIME 的 OOXML 仍交給 Office 分析，
relationship 依 XML 結構讀取，不把註解內範例當成外部 target；ZIP／XML 損壞、metadata 限制、
存在 VBA project 卻無可解析來源時，保留 partial 與原因。PDF 需非空密碼而無法存取內容時也為 partial，
保留 `encrypted`／`content_access=password_required`；這是第二批的歷史預期。
2026-10-18 新增的 PDF 密碼恢復會等待補交密碼，正確解鎖後建立另行掃描的子檔，
詳見 [PDF 密碼流程](pdf-password.md)。PDF 附件當時尚未提取；後續 F-03 進度與宣告範圍見上方本批說明。

## 已量測的前後差異

| 對照 | 修正前 | 本批結果 |
| --- | --- | --- |
| 一般網址文件 | 28 分／suspicious，`network_iocs` 加分 | 0 分／clean，規則仍命中，列為 context |
| Java API 文件 | 29 分／suspicious，`jsp_webshell` 命中 | 4 分／clean，不再命中 JSP 規則 |
| 正常 OOXML | 整合探測中為 31 分／suspicious | 4 分／clean，5 個 artifact 皆完整分析 |

前兩筆修正前值來自第一批紀錄；OOXML 的 31 分是本批調整 YARA 後、調整 IOC 計分前的本機整合探測，
不是先前雲端量測。PE 程序注入結構對照、Office 外部參照及 PDF active actions 仍為 84 分／suspicious，
直接 EICAR 為 100 分／malicious，ZIP／gzip 子檔命中仍繼承風險。
第二批加密 PDF 即使無命中且分數為零，靜態範圍仍為 partial，保留未取得內容的限制。
目前 v4 基準保留等待密碼要求，獨立的 PDF v2 套件再驗證補交、解密後完整掃描與逐層風險；零分仍不能取代 coverage。

## 執行完整本機基準

需要 Python 3.11、worker 的固定依賴、libmagic、實際 ClamAV scanner 與可用的病毒資料庫。
以本機 CLI scanner 為例，從 repository 的 `worker` 目錄執行：

```bash
YARA_RULES_PATH="$PWD/rules" \
CLAMAV_MODE=cli \
CLAMAV_DATABASE_PATH=/absolute/path/to/verified-clamav-databases \
SANDBOX_ENABLED=false \
poetry run python -m malscan_worker.quality \
  --manifest quality/corpus-v6.json \
  --jobs 1 \
  --output-dir /absolute/path/to/new-quality-run
```

沿用現有環境設定時，也可使用設定好的 ClamAV daemon。任一必要引擎不可用，正常案例會失敗；
失敗控制案例則實際使用不存在的執行檔、空規則目錄或語法錯誤規則，不以 mock 代替偵測器。
每個案例使用獨立 Python process、原檔及 checkpoint，避免故障控制汙染其他案例。
`--case CASE_ID` 可重複使用以定位失敗；部分選取不等於完整基準通過。
`--jobs 1` 為預設；`--jobs 2` 最多同時執行兩個獨立案例，可依 ClamAV 資料庫載入的記憶體需要選擇。

輸出目錄必須是新路徑。每個案例保留完整 report 與 runner log，根目錄的
`quality-report.json` 保存 corpus 版本、manifest／fixture／report 雜湊、耗時、
各案例 coverage／命中／失敗、已知限制與總結果。v2／v3／v4／v5／v6 核對 manifest 固定的規則內容雜湊，
並檢查報告中的指定結構欄位，不能以 parser 程序退出成功取代證據。
執行器核對執行前後的 manifest 身分與分析後原檔雜湊；程序退出碼 0 才表示所選案例皆通過。
這些案例只使用本機 stores，不呼叫 Cloud Run 或外部沙箱。

一般 worker CI 的 pytest 另外驗證固定樣本雜湊、原生 YARA 命中，以及能否拒絕
遺失階段、重複階段、錯誤來源身份、失敗掃描及互相矛盾的 report 欄位。
完整 ClamAV 容器基準與這些一般測試分開記錄。

<a id="f05-quality"></a>

## F-05 PE、LNK 與腳本驗收

十個本機案例全部通過。七案應完整完成，三案應保留部分分析及原因。離線執行使用 ClamAV 1.4.3（固定測試庫 daily 28152）與 YARA 4.5.4。兩個腳本子檔的報告皆記錄 ClamAV 與 YARA 完成，SHA-256 均為 `8871821b9dffdca1e06340048f24c7a0b7371af283bc0d4e624a427b46e43179`。12/8 正式 Demo 的單一 ZIP 涵蓋其中四個案例，操作者確認四項畫面均符合預期，根報告及執行映像核對通過。 [正式驗收紀錄](milestones/2026-12-08-f05-formats-cloud-acceptance.json) · [固定輸入及十個品質案例](../worker/quality/pe-lnk-script-v1.json) · [F-05 正式 Demo 部署與驗收](deploy-f05-formats.md)

| 測試對象 | 可在報告核對的結果 |
| --- | --- |
| PE 資源與 overlay | 一般 manifest 資源在原檔偏移 1152 處，共 54 bytes。另一個無進入點的測試檔，在資源內含 PE 檔頭，檔尾另有 22 bytes 的空 ZIP 結構。兩段各有來源位置與已讀 bytes 的 SHA-256。故意宣告過長的資源留下可讀範圍及 `resource_data_bounds`。 |
| Windows 捷徑 | 正常相對路徑與網路分享路徑各能追溯到儲存欄位。故意截斷的捷徑保留前面已讀的相對路徑，引數欄位留下解析錯誤。整個測試只讀取捷徑內容。 |
| JavaScript、PowerShell | 兩個常值分別解出同一份 21 bytes 的測試文字。可在父報告查到常值在原檔的位元組與字元位置、父子 SHA-256 及子檔 ID，再到子報告核對實際 ClamAV／YARA 階段。純文字賦值的 JS 產生零個子檔，以變數呼叫解碼器的案例列為部分分析。 |

腳本的範圍從零起算，包含起點並排除終點與兩側引號。位元組位置從檔案開頭計算，字元位置從去除 BOM 後的文字開頭計算。此批只推導單行直接呼叫或簡單賦值中的標準 Base64 常值。程式碼中混有其他語法時，無法確認的運算式保留限制原因。完成子檔掃描的依據是該子檔報告列出的階段及結果。

從 `worker` 目錄使用上方相同的 ClamAV／YARA 設定，執行下列命令。輸出目錄須為新路徑。

```bash
poetry run python -m malscan_worker.quality \
  --manifest quality/pe-lnk-script-v1.json \
  --output-dir "$(mktemp -d)/f05-results" --jobs 2
```

## F-04 壓縮檔驗收

七個固定良性樣本已在本機透過共用靜態分析流程通過 7／7。這次離線測試實際使用 ClamAV 1.4.3（daily 28152）及 YARA 4.5.4。每個案例都核對分析範圍、子檔數及對應的解壓結果。 [固定樣本與預期值](../worker/quality/archive-v1.json)

| 樣本 | 報告中可核對的結果 |
| --- | --- |
| `mixed.zip` | 整體為 `partial`。第二項 `b-damaged.txt` 的 CRC 校驗失敗。JSON 的 `archive_extract.failed_members` 記錄其路徑、`occurrence_index: 1` 及 `corrupt_zip_member`。來源樹有前後兩個成功解壓的文字子檔，合計 51 bytes。 |
| `cut.zip`、`cut.7z` | 截斷檔各只產生根節點。解壓階段為 `partial`，原因分別為 `corrupt_zip_archive`、`corrupt_7z_archive`。 |
| `layer-3.zip`、`layer-4.zip` | 預設深度下，三層 ZIP 可讀到文字子檔。四層 ZIP 在深度 3 保留最後一個可見的 ZIP，標示深度上限與部分分析。兩案均計入三個子檔。 |
| `locked.zip`、`locked.7z` | AES ZIP 與檔頭加密 7z 均在原節點等待密碼，已提取檔案數為零。 |

兩個加密樣本另以同一工作保存的 checkpoint 實測續跑。第一次送錯誤字串會繼續等待，送對後只產生一個 `reader-note.txt`，其 SHA-256、父節點、累計檔數及 bytes 均與固定樣本吻合。RAR 則以 `rarfile` 4.5 和 `unar` 驗證選定 RAR3／RAR5 solid 壓縮、RAR5 資料加密及檔頭加密案例。移除外部解壓器的測試仍能讀出同一封存檔內採儲存模式的成員，其餘受影響項目保留原因。 [密碼續跑測試](../worker/tests/test_archive_quality.py) · [RAR 相容性案例](../worker/tests/test_rar_compatibility.py)

從 `worker` 目錄執行下列指令。第一個指令需先依上節設定 ClamAV 與 YARA，輸出目錄須為新路徑。若要執行上游 RAR 相容性案例，請把 `MALSCAN_TEST_RARFILE_SDIST` 設為本機 `rarfile-4.5.tar.gz` 路徑，並讓 `unar` 可由 `PATH` 找到。測試會核對來源套件的 SHA-256。

```bash
poetry run python -m malscan_worker.quality \
  --manifest quality/archive-v1.json --jobs 1 \
  --output-dir /absolute/path/to/new-archive-quality-run
poetry run pytest -q tests/test_archive_quality.py tests/test_zip_member_coverage.py \
  tests/test_sevenz_member_coverage.py tests/test_rar_compatibility.py
```

**2026-12-02，`mixed.zip` 通過正式 Demo 驗收。** 根工作已完成，靜態及批次分析標記為 `partial`。報告與畫面均列出第 2 項 `b-damaged.txt` 的失敗，操作者可開啟兩個可讀子檔。其餘壓縮檔案例的本機結果見上表。 [正式驗收紀錄](milestones/2026-12-02-f04-archive-cloud-acceptance.json) · [正式 Demo 部署步驟](deploy-f04-archives.md)

## PDF 密碼流程的獨立驗收

[`pdf-password-v2.json`](../worker/quality/pdf-password-v2.json) 沿用 12 個真實加密 fixture（suite `pdf-password-v2.0.0`），
增加 `msrs-v1.2` 下每一層祖先的有效風險、本檔風險保存與身份核對預期；
舊 [`pdf-password-v1.json`](../worker/quality/pdf-password-v1.json) 與其歷史通過結果保留不變。
涵蓋 RC4-40、AES-128、AES-256 revision 5／6、空 user password、不同密碼 ZIP → PDF，
以及不由 catalog 引用的加密 stream。固定 bytes、大小與 SHA-256 可由標準函式庫重現。

每個需密碼案例核對 missing → wrong → correct、同一 artifact 的持久 checkpoint 恢復、
原檔 hash 不變、已完成 stages 不重跑、解密子檔的實際 AV／YARA 與適用階段、來源與 action 證據。
解密保存可讀的 active xref 物件，不只重寫 catalog 可到達的頁面；無法保存時保留 partial。
完成後再 resume 不新增第二個解密 occurrence，報告、持久 checkpoint 與日誌不能含測試密碼。
完整執行命令及資源／相容性邊界見 [PDF 密碼說明](pdf-password.md)。
這套原生測試與一般 40 案例分開記錄，不以一般 corpus 通過代替密碼恢復通過。

## Office 密碼流程的獨立驗收

[`office-password-v1.json`](../worker/quality/office-password-v1.json) 定義 14 個固定 profile（suite `office-password-v1.0.0`）。
真實加密 bytes 為 Agile AES-256 與 Standard AES-128；涵蓋 DOCX／XLSX／PPTX、
DOCM／XLSM／PPTM 的惰性巨集格式旗標、`.invalid` 外部範本、不同密碼 AES ZIP→Office、
雙 Office sibling、使用第二組 Office 密碼的 DOCX，以及不支援加密、損壞套件、損壞 Agile XML。
固定 bytes 包含不由主文件引用的 binary／embedding members，核對解密後整份 OOXML 的 bytes／SHA-256，
不能只以可見頁面或主 XML 相符代替保存原始明文。`.bin` 名稱亦依 package content types 派生正確子檔副檔名。

每個需密碼案例檢查 missing→wrong→correct、持久 checkpoint、原檔與已完成 stages 不變，
解密子檔的實際 AV／YARA 與適用格式／文件階段、來源關係、有效風險及完成後 resume 不新增 occurrence。
不同密碼與 sibling 案例用來核對密碼只送往目標 artifact，以及 ZIP／各 Office 的獨立三次契約；
不支援／損壞應保留 partial，不變成錯誤密碼或 clean。
Agile 成功必須通過 HMAC；Standard 只有 ZIP CRC 等結構檢查，格式本身沒有認證完整性。
不能因兩種固定加密案例通過，就宣稱其他可接受 AES／SHA header 或所有 Office 版本已原生驗證。

fixture 由版本化模組以標準函式庫還原，公開密碼只適用這些合成測試檔；不執行巨集、DDE、範本或檔案內容。
原生驗收另需真實 ClamAV／YARA，不以單元測試的 scanner transport stub 當成原生 AV 通過。
資源邊界、執行命令與狀態欄位見 [Office 密碼說明](office-password.md)，正式 smoke 見 [Job→Pages 手冊](deploy-office-password.md)。
本機結果與 F-10 雲端結果各自保留證據。2026-10-20 已核對使用者提供的映像切換與正式 Pages 發布輸出，
以及三個宣告 smoke 案例的完整根報告：一般 DOCX 8 節點／0 分、外部範本 DOCX 10 節點／父檔 15 分、
解密子檔 53 分、不同密碼 ZIP→Office 9 節點／6 分；另有兩份 8 節點 Office 詳細子樹。
五份報告各自宣告範圍內的靜態分析皆完成，最新 ZIP 根與本輪對應子樹的身份、明文 hash、來源及適用掃描符合固定預期。
先前三份 Office 各已用 1／剩餘 2／上限 3；本輪 Office 錯誤紅字與 1／2 有畫面，
ZIP 已用 1 時 Office 初始 0／3 依使用者確認；最終 ZIP 根 JSON 為 ZIP 1／2、Office 2／1，
累計提取 8 檔／19,196 bytes。F-10 完成限定案例驗收，見[Office 雲端驗收紀錄](milestones/2026-10-20-office-cloud-acceptance.json)。
Office 三次耗盡及其他格式未在本輪雲端演練，root 的 status／到期清理另列 P0-18；
本輪未獨立查詢每次 execution 映像或物件 bytes，不擴大為其他格式相容性或真實偵測率。

## PDF 正式回饋與風險呈現

收到的舊版完成 JSON 顯示：單一加密 PDF 本檔 4 分、聚合 29 分／低風險，解密子檔 84 分／高風險；
ZIP 內的加密 PDF 投影仍為 4 分，而解密子檔為 84 分。最外層 ZIP 完整報告未提供，不能推定 ZIP 總分。
新版政策 `msrs-v1.2` 保留 `risk.local_risk` 及來源樹 `local_score`，已驗證高風險子孫成為
PDF／ZIP 等祖先有效風險的下限；例如子檔 84 分時，包含它的祖先至少為 84 分，
不再因深度折減或未更新投影而顯示低風險。每份原始直接報告與證據仍保留，重複內容不重複計分。

高風險以紅色與文字來源提醒呈現；歷史報告由前端根據可核對身份的可見子檔提示，原始 JSON 不改寫。
此批固定 action PDF 的 84 分來自惰性 JavaScript／Launch／自動開啟結構，ClamAV／YARA 沒有命中，
不是已執行行為或已確認惡意。2026-10-19 新完成報告已核對直接上傳 PDF 與巢狀加密 PDF 子樹：
本檔分數保留為 4，有效風險及解密子檔均為 84／高風險，靜態範圍完成；兩個 PDF 節點各已用 2／剩餘 1。
父子檔的紅色呈現及逐檔獨立／三次限制另由使用者人工確認，不能從完成 JSON 反推每一步畫面或第三次拒絕。
外層 ZIP 完整報告沒有提供，不能推定其總分。

先前報告本檔 4 分來自 `/OpenAction`、`/JavaScript` 等 token 可被解碼成 opaque bytes，
序列化後出現 `/OpenActiok=`、`/JavaScrips=` 等字串。Q-06 本批以 `base64-evidence-v1` 分類來源：
缺乏可讀內容、已知標頭或 decoder-call 脈絡的候選 `score_eligible=false`，保留 bytes、offset／length、
canonical flag 與原因；`observed_techniques` 記錄所有觀察，`techniques_found` 僅列可評分候選。
評分權重、政策與 YARA 規則沒有變動；舊報告不回填。

不一律排除 PDF 或非標準 padding：有效文字／URL／腳本、已知二進位標頭及 decoder-call 脈絡仍被分析，
它們只支持編碼候選，並非惡意或執行證明。可讀的正常 Base64 文字仍可能保留既有 4 分，其他雜訊繼續列 Q-06。
候選按內容去重且有效證據優先，避免重複弱 token 耗盡數量額度；既有數量與協作時間窗仍生效，
若省略候選或超時便標示 partial。近 10 MB 重複弱 token 探測於 2 秒返回一個零分觀察與 `wall_time`，
這是單次資源控制探測，不是完整性能基準；Q-07 仍待辦。


## 子檔案與重複內容的證據

Portable runner 仍逐 occurrence 執行分析；自架版可能略過同一次提取中的相同內容派送。
每個來源位置都保留獨立節點，新的 `analysis_reference` 區分：

- `direct`：該節點的持久化報告與工作、SHA-256、大小及 root 身份相符；是否完成仍由 coverage 判斷。
- `inherited`：該 occurrence 沒有重新掃描；明確引用同 root、同 bytes、相同副檔名分析脈絡、已完成必要階段的直接來源。
- `unresolved`：缺少足夠的來源證據，維持 unknown／partial。

沿用節點的直接 `stage_coverage` 保持空白，來源階段在 `source_stage_coverage` 顯示。
`direct_finding_ids` 與 `inherited_finding_ids`、相應 evidence IDs 分開記錄。
來源未完成、缺少必要階段、identity 不符、跨 root 或循環引用都不能讓 duplicate 顯示完整分析。
這些引用在報告組裝時建立，不複製完整子報告，也不需要新增資料庫 migration。

父報告會彙整已驗證子檔案的 findings、IOC 與解碼證據。證據 ID 以 artifact 身份區隔，
避免不同檔案的 `ev-1` 相撞；來源 report 的直接評分證據不會因此被改寫或重複計分。
相同 bytes 的風險只計一次，選取最強、最近的有效 occurrence，不再受資料庫／提取排列順序影響。
報告保留所有 occurrence 的路徑，讓直接偵測與父檔繼承的風險可以分開查閱。

## 工具與規則內容

11/24 用原生 YARA 4.5.4 比較 Q-05 改動前後的 36 個固定樣本，規則命中與命中字串識別碼一致。這次對照涵蓋預設 YARA 規則。

Q-05 本批補上 [YARA 規則維護手冊](yara-rule-maintenance.md)：Git 來源脈絡、原生規則包審查、
選用的逐檔停用政策及版本化發布／回退流程。預設仍為 5 檔／15 條、`1.1.0`，內容摘要不變，沒有新增外部規則。
現行 worker 檔案加入於 `874bd482afe1cc779afe63f00a1005e6eb19ac23`；更早 `e1d5849` 的 Kubernetes ConfigMap
已有三個規則識別名稱。11/24 維護者確認目前 15 條內建規則為專案自編。11/29 正式 Demo 使用預設規則包掃描良性 URL 樣本，保留原始 URL 和一筆 `network_iocs` 資訊觀察，根檔 0 分。 [雲端驗收紀錄](milestones/2026-11-29-q05-yara-cloud-acceptance.json)

YARA 的引擎版本、規則集版本、規則內容 SHA-256 分開記錄。
[`worker/rules/manifest.json`](../worker/rules/manifest.json) 記錄目前 5 個檔案、15 條規則的
來源 commit、逐檔雜湊、規則分類及限制。`verified` 的範圍僅是本機檔案與原生解析出的
規則清單一致，不是作者身份簽章或準確率保證。

目前規則集版本為 `1.1.0`。維護者選擇維持 `NOASSERTION`，對外授權仍未聲明。
外部規則仍須取得適用範圍明確的來源與授權證據後才加入；更新／停用依上述維護流程審查。
自訂規則目錄沒有 manifest 時仍會掃描，並明確顯示 unverified；規則語法錯誤或命名空間衝突則失敗。
EICAR 規則標為 test，`network_iocs` 為 context，其餘現有規則為 heuristic，
不將「高嚴重度」直接等同已確認惡意。正式映像的發布控制要求 EICAR 規則有效且命中，不因停用政策而略過。

規則目錄可提供 `disabled-files.json`：只接受已存在的頂層檔名、每檔唯一及有效原因；格式錯誤使階段失敗。
非空停用政策下禁止 `include`，避免被停用內容重新載入；全部停用使階段 skipped／coverage 未完成，不能當成無命中完整掃描。
報告以 `disabled_files` 保留檔名、`selection_sha256` 保留政策摘要，原因文字不帶入報告；規則內容摘要識別實際活躍 bytes。
使用已安裝 worker 依賴的 Python 執行 `-m malscan_worker.rule_provenance /path/to/rules`，可核對 manifest、
原生清單、活躍數量與可見授權。未核對或活躍規則為零時退出碼為 1；授權未知與 manifest 已核對是分開的結論。
本批沒有遠端下載或 hot reload，重新發布／啟動後才載入新包；舊 Kubernetes ConfigMap 與 worker 規則包分開核對。

ClamAV 報告另外提供 `engine_version`、`database_version` 與 `database_timestamp`，
保留舊 `tool_version` 以相容既有報告。病毒庫所載時間不是線上更新檢查，也不保證當下最新。

## 後續擴充

前兩批品質變更已完成本機驗證與三份正式 demo 報告核對；PDF 密碼與回饋修正的本機回歸、
部署結果與 2026-10-19 雲端人工驗收分開記錄。病毒庫新鮮度、DO 清理、長期成本與真實回退仍獨立追蹤；新增工作的保留期尚未驗證。
Q-06 正常 PDF token／Base64 弱候選批次已完成本機及三案雲端 smoke；更多格式雜訊仍持續追蹤。
F-02 Office 密碼本批程式／本機驗證與 F-10 正式雲端 smoke 分開結案，不將固定 suite 的範圍擴大為全部 Office 相容性。
後續增加具有來源與預期的 LNK、更多 Office／PDF 變種、文件附件，以及更大正常對照集。
增加規則或 parser 前，都應同時增加正常對照與失敗案例。
真實惡意樣本偵測率、所有格式相容性與動態沙箱仍需要各自的驗收，不包含在本批合成案例的結論內。
