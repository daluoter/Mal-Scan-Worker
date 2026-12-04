import { Children, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import type { ArtifactTreeNode } from '../../api/types'
import { formatEvidenceText } from './formatEvidenceText'
import { localizeStatus } from './reportText'

type Fields = Record<string, unknown>

function isRecord(value: unknown): value is Fields {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function strings(value: unknown): string[] {
    return Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string' && item !== '') : []
}

function records(value: unknown): Fields[] {
    return Array.isArray(value) ? value.filter(isRecord) : []
}

function display(value: unknown): string {
    if (typeof value === 'number' || (typeof value === 'string' && value !== '')) return String(value)
    return '未回報'
}

function Facts({ data, labels }: { data: Fields; labels: Record<string, string> }) {
    const entries = Object.entries(labels).filter(([key]) => data[key] != null)
    if (!entries.length) return null
    return (
        <dl className="grid gap-x-4 gap-y-2 text-sm sm:grid-cols-2">
            {entries.map(([key, label]) => (
                <div key={key} className="min-w-0">
                    <dt className="text-slate-400">{label}</dt>
                    <dd className="whitespace-pre-wrap break-all font-mono"><bdi>{display(data[key])}</bdi></dd>
                </div>
            ))}
        </dl>
    )
}

function Notes({ title, notes }: { title: string; notes: string[] }) {
    if (!notes.length) return null
    return (
        <div>
            <h3 className="font-semibold text-caution-yellow">{title}</h3>
            <ul className="list-disc ps-5 text-sm">
                {Array.from(new Set(notes)).map(note => <li key={note}>{formatEvidenceText(note)}</li>)}
            </ul>
        </div>
    )
}

interface SectionProps {
    name: string
    errors: string[]
    limitations?: string[]
    children: ReactNode
}

function Section({ name, errors, limitations = [], children }: SectionProps) {
    if (!errors.length && !limitations.length && !Children.toArray(children).length) return null
    return (
        <section aria-labelledby="format-evidence-title" className="glass-card mb-4 min-w-0 space-y-4 p-6 [overflow-wrap:anywhere]">
            <h2 id="format-evidence-title" className="text-lg font-bold text-neon-cyan">{name} 靜態格式證據</h2>
            <Notes title="解析錯誤與檢查限制" notes={errors} />
            {children}
            <Notes title="靜態分析限制" notes={limitations.filter(note => !errors.includes(note))} />
        </section>
    )
}

const regionLabels = {
    source: '來源', type: '資源類型', name: '資源名稱／識別碼', language: '語言',
    rva: '相對虛擬位址（RVA）', offset: '檔案位移（位元組）', size: '區域大小（位元組）',
    inspected_bytes: '已檢查位元組', inspected_sha256: '已檢查位元組的 SHA-256',
    entropy: '熵', content_hint: '標頭格式線索',
}

function Region({ region }: { region: Fields }) {
    return <>
        <Facts data={region} labels={regionLabels} />
        {typeof region.limit_reason === 'string' && <p className="mt-2 text-sm text-caution-yellow">{formatEvidenceText(region.limit_reason)}</p>}
    </>
}

const resourceLimitLabels = {
    max_entries: '資源筆數上限', max_directory_entries: '目錄項目上限',
    max_name_utf16_units: '名稱長度上限（UTF-16 單位）',
    max_inspected_bytes_per_region: '每區域位元組上限', max_inspected_resource_bytes: '資源總位元組上限',
    inspected_resource_bytes: '實際檢查的資源位元組',
}

type EvidenceProps = { features: Fields; errors: string[] }

function PeEvidence({ features, errors }: EvidenceProps) {
    const resources = records(features.resources)
    const limits = isRecord(features.resource_limits) ? features.resource_limits : {}
    const overlay = isRecord(features.overlay) ? features.overlay : {}
    const regions = records(features.overlay_regions)
    if (!regions.length && isRecord(features.overlay_evidence)) regions.push(features.overlay_evidence)
    const certificate = isRecord(overlay.excluded_certificate_table) ? overlay.excluded_certificate_table : undefined
    const overlayReported = regions.length > 0 || typeof overlay.present === 'boolean'
    return <Section name="PE" errors={[...errors, ...strings(limits.reasons)]}>
        {Array.isArray(features.resources) && <div>
            <h3 className="font-semibold">已記錄的 PE 資源（{resources.length}）</h3>
            {resources.map((region, i) => (
                <details key={i} className="mt-2 rounded border border-white/10 p-3" open={i === 0}>
                    <summary className="cursor-pointer text-sm">資源 {i + 1}{region.name != null && <> · <bdi>{display(region.name)}</bdi></>}</summary>
                    <Region region={region} />
                </details>
            ))}
        </div>}
        {overlayReported && <div>
            <h3 className="mb-1 font-semibold">檔尾附加資料（overlay）</h3>
            {regions.map((region, i) => <div key={i} className="mt-2 rounded border border-white/10 p-3">
                {regions.length > 1 && <h4 className="mb-1 text-sm">區段 {i + 1}</h4>}
                <Region region={region} />
            </div>)}
            {!regions.length && (overlay.present
                ? <><p className="text-sm">分析器記錄了檔尾附加資料。</p><Facts data={overlay} labels={regionLabels} /></>
                : <p className="text-sm">{errors.includes('pe_section_bounds') || errors.includes('pe_header_bounds')
                    ? '檔案結構不完整，分析器未記錄檔尾附加區段。' : '分析器未找到檔尾附加資料。'}</p>)}
        </div>}
        {certificate && <div>
            <h3 className="mb-1 font-semibold">從附加資料排除的憑證表</h3>
            <Facts data={certificate} labels={{ offset: '檔案位移（位元組）', size: '憑證表大小（位元組）' }} />
            {certificate.signature_verification === 'not_performed' && <p className="mt-1 text-sm">僅檢查憑證表結構，未驗證數位簽章。</p>}
        </div>}
        {Object.keys(resourceLimitLabels).some(key => limits[key] != null) && <details>
            <summary className="cursor-pointer text-sm">PE 資源檢查範圍</summary>
            <Facts data={limits} labels={resourceLimitLabels} />
        </details>}
    </Section>
}

const lnkLabels: Record<string, string> = {
    target_path: '目標路徑', arguments: '命令列引數', working_dir: '工作目錄',
    relative_path: '相對路徑', network_path: '網路路徑', local_base_path: '本機基底路徑',
    common_path_suffix: '共同路徑後綴', icon_location: '圖示位置', description: '說明',
    tracker_data: '追蹤資料', header_size: '捷徑標頭大小（位元組）', link_flags: '捷徑旗標', file_attributes: '目標檔案屬性',
    file_size: '記錄的目標大小（位元組）', creation_time: '目標建立時間',
    access_time: '目標存取時間', modification_time: '目標修改時間', show_command: '視窗顯示方式', hot_key: '快速鍵',
}

function LnkEvidence({ features, errors }: EvidenceProps) {
    const sources = isRecord(features.field_sources) ? features.field_sources : undefined
    const keys = Object.keys(lnkLabels).filter(key => {
        if (sources) return isRecord(sources[key])
        // Older reports used the shortcut's own size when the target size could not be read.
        if (key === 'file_size') return false
        const value = features[key]
        return isRecord(value) ? Object.keys(value).length > 0 : value != null && value !== ''
    })
    return <Section name="LNK" errors={errors} limitations={strings(features.limitations)}>
        {keys.length > 0 && <div>
            <h3 className="font-semibold">{sources ? '捷徑欄位與來源' : '捷徑欄位'}</h3>
            {!sources && <p className="mt-1 text-sm text-slate-300">此報告未記錄欄位來源。</p>}
            {keys.map(key => {
                const source = sources?.[key]
                const value = features[key]
                const components = isRecord(source) ? strings(source.components) : []
                return <details key={key} open={key === 'target_path' || key === 'arguments'} className="mt-2 rounded border border-white/10 p-3">
                    <summary className="cursor-pointer text-sm">{lnkLabels[key]}</summary>
                    <p className="my-2 whitespace-pre-wrap break-all font-mono text-sm"><bdi>{isRecord(value) ? JSON.stringify(value) : display(value)}</bdi></p>
                    {isRecord(source) && <Facts data={source} labels={{ structure: '來源結構', field: '來源欄位', offset: '檔案位移（位元組）', size: '欄位長度（位元組）', encoding: '文字編碼' }} />}
                    {components.length > 0 && <p className="mt-2 text-sm">組合來源：{components.map(component => lnkLabels[component] ?? component).join(' + ')}</p>}
                </details>
            })}
        </div>}
    </Section>
}

function range(start: unknown, end: unknown) {
    return typeof start === 'number' && typeof end === 'number' ? `[${start}, ${end})` : undefined
}

function ScriptChild({ item, nodes }: { item: Fields; nodes: ArtifactTreeNode[] }) {
    if (item.analysis_state !== 'submitted') return null
    const child = nodes.find(node => node.id === item.artifact_id && node.sha256 === item.sha256 && node.size === item.size)
    const status = child?.analysis?.static?.status ?? child?.analysis_status
    return <div className="mt-2 text-sm">
        <p>{status ? `子檔靜態分析狀態：${localizeStatus(status)}` : '子檔靜態分析結果尚未確認。'}</p>
        {child?.job_id && <Link to={`/jobs/${encodeURIComponent(child.job_id)}`} className="text-neon-cyan hover:underline">查看子檔分析</Link>}
    </div>
}

function ScriptEvidence({ features, errors, childNodes }: EvidenceProps & { childNodes: ArtifactTreeNode[] }) {
    const derivation = isRecord(features.script_derivation) ? features.script_derivation : {}
    const items = records(derivation.items)
    const limits = isRecord(derivation.limits) ? derivation.limits : {}
    const summary = features.script_type != null || features.line_count != null
    return <Section name="腳本" errors={errors} limitations={strings(derivation.limitations)}>
        {summary && <Facts data={features} labels={{ script_type: '腳本類型', line_count: '已讀行數' }} />}
        {typeof derivation.status === 'string' && <div>
            <h3 className="font-semibold">腳本靜態解碼</h3>
            <p className="text-sm">衍生狀態：{formatEvidenceText(derivation.status)}</p>
        </div>}
        {summary && !isRecord(features.script_derivation) && <p className="text-sm text-slate-300">此報告未記錄靜態解碼結果。</p>}
        {items.length > 0 && <p className="text-sm text-slate-300">來源範圍以 0 起算，包含起點、排除終點，對應引號內的編碼文字。字元位置從文字編碼標記（BOM）之後起算。</p>}
        {items.map((item, i) => (
            <div className="rounded border border-white/10 p-3" key={i}>
                <h4 className="mb-2 font-semibold">衍生檔案 {i + 1}{item.filename != null && <> · <bdi>{display(item.filename)}</bdi></>}</h4>
                <Facts data={{
                    ...item, byte_range: range(item.byte_start, item.byte_end), char_range: range(item.char_start, item.char_end),
                    analysis_state: typeof item.analysis_state === 'string' ? formatEvidenceText(item.analysis_state) : undefined,
                }} labels={{
                    method: '解碼方法', source: '來源', source_encoding: '原始文字編碼', byte_range: '原始位元組範圍',
                    char_range: '原始字元範圍', parent_sha256: '原始檔 SHA-256', sha256: '衍生檔 SHA-256',
                    size: '衍生檔大小（位元組）', analysis_state: '子檔送交狀態', artifact_id: '子檔識別碼',
                }} />
                <ScriptChild item={item} nodes={childNodes} />
            </div>
        ))}
        {Object.keys(limits).length > 0 && <details>
            <summary className="cursor-pointer text-sm">腳本解碼上限</summary>
            <Facts data={limits} labels={Object.fromEntries(Object.keys(limits).map(key => [key, formatEvidenceText(key)]))} />
        </details>}
    </Section>
}

export default function FormatEvidencePanel({ format, childNodes = [] }: { format?: Fields | null; childNodes?: ArtifactTreeNode[] }) {
    if (!format) return null
    const features = isRecord(format.features) ? format.features : {}
    const errors = strings(format.errors)
    switch (format.analyzer) {
        case 'pe': return <PeEvidence features={features} errors={errors} />
        case 'lnk': return <LnkEvidence features={features} errors={errors} />
        case 'script': return <ScriptEvidence features={features} errors={errors} childNodes={childNodes} />
        default: return null
    }
}
