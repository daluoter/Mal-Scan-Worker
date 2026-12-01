import type { Report } from '../../api/types'
import { stageCompleted } from './reportState'
import { localizeReportText } from './reportText'

export default function ArchiveExtractionPanel({ report }: { report: Report }) {
    const archive = report.results.archive_extract
    if (!archive?.archive_type) return null

    const completed = stageCompleted(report, 'archive-extract')
    const bytes = archive.total_extracted_bytes
    const size = bytes == null ? '未回報' : bytes.toLocaleString('zh-TW') + ' B'
    const failures = archive.failed_members ?? []

    return (
        <section className="glass-card p-6 mb-4 border-l-4 border-neon-cyan">
            <h2 className="text-lg font-bold mb-4 text-neon-cyan flex items-center gap-2">
                <span>📦 解壓縮資訊</span>
                <span className="text-xs px-2 py-0.5 rounded bg-neon-cyan/10 border border-neon-cyan/30 uppercase">
                    {archive.archive_type}
                </span>
            </h2>
            <dl className="grid grid-cols-2 md:grid-cols-4 gap-4 font-mono text-sm">
                <div>
                    <dt className="text-slate-400 mb-1">已解壓檔案數</dt>
                    <dd className="text-white text-lg font-bold">{archive.extracted_count ?? '未回報'}</dd>
                </div>
                <div>
                    <dt className="text-slate-400 mb-1">子工作數</dt>
                    <dd className="text-neon-cyan text-lg font-bold">{archive.sub_jobs_created ?? '未回報'}</dd>
                </div>
                <div>
                    <dt className="text-slate-400 mb-1">解壓後大小</dt>
                    <dd className="text-white text-lg font-bold">{size}</dd>
                </div>
                <div>
                    <dt className="text-slate-400 mb-1">解壓狀態</dt>
                    <dd className={`text-lg font-bold ${archive.malicious ? 'text-alert-red' : completed ? 'text-matrix-green' : 'text-caution-yellow'}`}>
                        {archive.malicious ? '⚠️ 警示' : completed ? '已完成解壓階段' : '尚未完整解壓'}
                    </dd>
                </div>
            </dl>
            {archive.reason && <p className="mt-4 break-words text-sm text-caution-yellow">{localizeReportText(archive.reason)}</p>}
            {failures.length > 0 && (
                <div className="mt-4">
                    <h3 className="text-sm font-semibold text-caution-yellow">未能解壓的項目（{failures.length}）</h3>
                    <ul className="mt-2 max-h-60 space-y-2 overflow-y-auto text-sm">
                        {failures.map(member => (
                            <li key={member.occurrence_index}>
                                <span className="text-slate-400">第 {member.occurrence_index + 1} 項 </span>
                                <bdi className="break-all font-mono">{member.origin_path}</bdi>
                                <p className="break-words text-slate-300">{localizeReportText(member.reason)}</p>
                            </li>
                        ))}
                    </ul>
                </div>
            )}
        </section>
    )
}
