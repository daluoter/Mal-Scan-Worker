const messages = new Map(Object.entries({
    resource_directory_bounds: '資源目錄超出宣告或檔案可讀範圍。',
    resource_directory_layout: '資源目錄階層與 PE 結構不符。',
    resource_data_bounds: '資源資料超出檔案可讀範圍。',
    overlay_data_bounds: '無法讀取完整的檔尾附加資料。',
    resource_entry_limit: '已達資源筆數上限。',
    resource_directory_entry_limit: '已達資源目錄項目上限。',
    resource_name_limit: '資源名稱已依 UTF-16 長度上限截短。',
    resource_byte_limit: '已達單一資源的位元組檢查上限。',
    resource_total_byte_limit: '已達全部資源的位元組檢查上限。',
    overlay_byte_limit: '已達檔尾附加資料的位元組檢查上限。',
    certificate_table_bounds: 'PE 憑證表的位置或大小無效。',
    certificate_table_type_unrecognized: '憑證表含無法辨識的項目類型，這段內容保留在檔尾資料中。',
    certificate_table_layout: 'PE 憑證表的項目結構無效。',
    certificate_entry_limit: '已達 PE 憑證表的項目檢查上限。',
    pe_section_bounds: 'PE 區段超出檔案可讀範圍。',
    pe_header_bounds: 'PE 標頭宣告的大小超出檔案可讀範圍。',
    'PE analysis skipped: file exceeds 100MB limit': 'PE 檔案超過 100 MB，已略過格式分析。',
    'LNK analysis skipped: file exceeds 10MB limit': '捷徑檔案超過 10 MB，已略過格式分析。',
    'failed to parse LNK header: truncated shell link header': '捷徑標頭不完整，無法解析。',
    'failed to parse LNK header: invalid header size or CLSID': '捷徑標頭的大小或 CLSID 無效。',
    'invalid LinkInfoSize': 'LinkInfo 的大小無效。',
    'invalid LinkInfoHeaderSize': 'LinkInfo 的標頭大小無效。',
    'invalid CommonNetworkRelativeLink size': 'CommonNetworkRelativeLink 的大小無效。',
    'truncated CommonNetworkRelativeLink': 'CommonNetworkRelativeLink 的資料不完整。',
    'invalid ExtraData block size': 'ExtraData 的區塊大小無效。',
    'invalid TrackerDataBlock': 'TrackerDataBlock 的結構無效。',
    'LnkParse3 not available; using fallback parser': 'LnkParse3 無法使用，已改用備用捷徑解析器。',
    'Shortcut paths and arguments are stored text. Target resolution and execution were not performed.': '路徑與引數取自捷徑內儲存的文字。本階段僅靜態讀取，未解析實際目標或執行捷徑。',
    'ANSI strings use the assumed Windows-1252 code page.': 'ANSI 字串採用假設的 Windows-1252 字碼頁解讀。',
    'Shell item identifiers were skipped by declared size.': '已依宣告長度略過 Shell 項目識別碼。',
    'ForceNoLinkInfo disables LinkInfo target selection.': 'ForceNoLinkInfo 旗標停用了 LinkInfo 的目標選取。',
    'Bytes following the terminal block were skipped.': '已略過終止區塊之後的位元組。',
    'Additional Shell Link data blocks were skipped.': '已略過未支援的捷徑延伸資料區塊。',
    'script analysis skipped: file is not decodable text': '無法將腳本解讀為文字，已略過分析。',
    'script analysis skipped: file appears to be binary': '腳本內容疑似二進位資料，已略過分析。',
    no_match: '未找到支援的解碼運算式', complete: '完成', partial: '部分完成', unsupported: '不支援',
    submitted: '已送交分析', not_submitted: '未送交分析', skipped_cycle: '與上層檔案相同，已略過',
    skipped_duplicate: '內容重複，已略過', submission_failed: '子檔送交失敗',
    max_input_bytes: '來源位元組上限', max_items: '衍生檔案數量上限', max_single_bytes: '單檔位元組上限',
    max_total_bytes: '全部衍生檔的位元組上限',
    unsupported_script_type: '腳本類型不支援靜態解碼。', unsupported_expression: '運算式超出靜態解碼支援範圍。',
    invalid_base64: '編碼文字無法通過 Base64 格式檢查。',
    unsupported_source_encoding: '靜態解碼不支援此腳本的文字編碼。',
    input_byte_limit: '腳本來源超過位元組上限。',
    output_count_limit: '已達衍生檔數量上限。',
    output_byte_limit: '單一衍生檔超過位元組上限。',
    total_output_byte_limit: '全部衍生檔超過位元組總上限。',
    root_file_limit: '已達整份工作的檔案數量上限。', root_expanded_bytes_limit: '已達整份工作的展開位元組上限。',
    root_budget_unavailable: '無法取得整份工作的資源額度。',
    analysis_attempt_deadline: '已達本次分析時間上限。', script_output_write_failed: '衍生檔寫入失敗。',
    script_child_not_submitted: '衍生檔未能送交分析。',
    script_output_identity_mismatch: '衍生檔與來源或記錄的檔案資訊不符。',
    script_output_metadata_mismatch: '衍生檔與解碼紀錄不相符。',
    script_output_missing: '找不到待送交的衍生檔。',
}))

export function formatEvidenceText(value: string): string {
    const message = messages.get(value)
    if (message) return message
    const truncated = value.match(/^truncated (.+) at byte (\d+)$/)
    if (truncated) return `位元組 ${truncated[2]} 的 ${truncated[1]} 資料不完整。`
    const unterminated = value.match(/^unterminated (.+) at byte (\d+)$/)
    if (unterminated) return `從位元組 ${unterminated[2]} 開始的 ${unterminated[1]} 字串缺少結束符號。`
    const encoding = value.match(/^invalid (utf-16le|cp1252) in (.+) at byte (\d+)$/)
    if (encoding) return `從位元組 ${encoding[3]} 開始的 ${encoding[2]} 欄位含有無效的 ${encoding[1]} 編碼。`
    const offset = value.match(/^invalid (\w+) offset$/)
    if (offset) return `${offset[1]} 的位移無效。`
    const textLimit = value.match(/^(.+) exceeds the (\d+) unit limit\.$/)
    if (textLimit) return `${textLimit[1]} 超過 ${textLimit[2]} 個文字單位的上限。`
    const blockLimit = value.match(/^ExtraData parsing stopped at (\d+) blocks\.$/)
    if (blockLimit) return `延伸資料解析已達 ${blockLimit[1]} 個區塊上限。`
    const depthLimit = value.match(/^max depth (\d+) reached$/i)
    if (depthLimit) return `已達分析深度上限（${depthLimit[1]} 層）。`
    const subjobFailure = value.match(/^sub-job submit failed for (.+): (.+)$/)
    if (subjobFailure) return `子檔 ${subjobFailure[1]} 送交失敗（${subjobFailure[2]}）`
    for (const [prefix, label] of errorPrefixes) {
        if (value.startsWith(prefix)) return `${label}（${value.slice(prefix.length)}）`
    }
    return value
}

const errorPrefixes = [
    ['failed to stat PE file: ', '無法取得 PE 檔案資訊'],
    ['failed to stat LNK file: ', '無法取得捷徑檔案資訊'],
    ['failed to open PE file: ', '無法開啟 PE 檔案'],
    ['failed to read PE file: ', '無法讀取 PE 檔案'],
    ['failed to parse PE file: ', '無法解析 PE 檔案'],
    ['failed to read LNK file: ', '無法讀取捷徑檔案'],
    ['failed to parse LNK with LnkParse3: ', 'LnkParse3 無法解析捷徑'],
    ['failed to process LNK with LnkParse3: ', 'LnkParse3 無法處理捷徑資料'],
    ['failed to read script file: ', '無法讀取腳本檔案'],
    ['artifact submission failed: ', '衍生檔送交失敗'],
    ['artifact creation failed: ', '衍生檔記錄建立失敗'],
]
