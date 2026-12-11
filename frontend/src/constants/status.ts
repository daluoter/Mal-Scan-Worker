import type { JobStatus } from '../api/types'

type JobState = JobStatus['status']

const STATUS_LABELS: Record<JobState, string> = {
    queued: '排隊中',
    scanning: '分析中',
    password_required: '需要檔案密碼',
    done: '完成',
    failed: '失敗',
}

export const STATUS_COLORS: Record<JobState, string> = {
    queued: 'text-slate-400',
    scanning: 'text-neon-cyan',
    password_required: 'text-caution-yellow',
    done: 'text-matrix-green',
    failed: 'text-alert-red',
}

const PHASE_LABELS: Record<NonNullable<JobStatus['phase']>, string> = {
    awaiting_upload: '等待上傳檔案',
    uploading: '接收檔案中',
    dispatching: '正在派送掃描工作',
    waiting_for_worker: '派送已受理，等待掃描程序回報',
    preparing: '掃描程序準備中',
    analyzing: '正在分析檔案',
    saving_report: '正在保存報告',
}

export function jobStatusLabel(job: JobStatus, cloud: boolean): string {
    if (job.dispatch_uncertain) return '雲端執行狀態待確認'
    if (cloud && (job.status === 'queued' || job.status === 'scanning')) {
        if (job.parent_job_id) return '等待子檔狀態更新'
        const label = job.phase && PHASE_LABELS[job.phase]
        if (typeof label === 'string' && label) return label
        if (job.status === 'scanning') return '工作執行中'
    }
    return STATUS_LABELS[job.status] || job.status
}
