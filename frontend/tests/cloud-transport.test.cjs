const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const test = require('node:test')
const { File } = require('node:buffer')
const { webcrypto } = require('node:crypto')
const ts = require('typescript')

require.extensions['.ts'] = (module, filename) => {
    const { outputText } = ts.transpileModule(readFileSync(filename, 'utf8'), {
        compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 }, fileName: filename,
    })
    module._compile(outputText, filename)
}
const { CloudTransport, reportNavigation, reportReadyTiming } = require('../src/api/cloudTransport.ts')
const { jobStatusLabel } = require('../src/constants/status.ts')
const ROOT = '11111111-1111-4111-8111-111111111111'
const CHILD = '22222222-2222-5222-8222-222222222222'
const OTHER = '33333333-3333-5333-8333-333333333333'
const DISPATCH = '44444444-4444-4444-8444-444444444444'
const CAP = 'a'.repeat(64)
const TICKET = 'b'.repeat(64)
const BASE = 'https://demo.invalid'
global.crypto = webcrypto

function storage() {
    const values = new Map()
    return {
        values, getItem: (key) => values.get(key) ?? null,
        setItem: (key, value) => values.set(key, value), removeItem: (key) => values.delete(key),
    }
}
function ownedStorage() {
    const result = storage()
    result.setItem(`malscan:cloud:${BASE}:${ROOT}`, JSON.stringify({ rootId: ROOT, capability: CAP }))
    return result
}
function json(body, status = 200) { return new Response(JSON.stringify(body), { status }) }
function status(overrides = {}) {
    return { job_id: ROOT, status: 'password_required', password_required_artifacts: [CHILD],
        password_attempts: 1, password_attempts_remaining: 2, report_available: true,
        progress: { current_stage: 'password_required', percent: 0, stages_done: 0, stages_total: 1 }, ...overrides }
}
function report(overrides = {}) {
    const tree = { id: ROOT, job_id: ROOT, filename: 'root.zip', children: [
        { id: CHILD, job_id: CHILD, filename: 'inner.zip', children: [], job_status: 'password_required' },
        { id: OTHER, job_id: OTHER, filename: 'done.txt', children: [], job_status: 'done' },
    ] }
    return { job_id: ROOT, report_complete: false, job_status: 'password_required',
        password_required_artifacts: [CHILD], pending_descendants: 1, report_schema_version: 'mswr-report-v3',
        file: { original_filename: 'root.zip' }, child_jobs: [
            { job_id: CHILD, filename: 'inner.zip', status: 'password_required' },
            { job_id: OTHER, filename: 'done.txt', status: 'done' },
        ], artifact_tree: tree, artifacts: [
            { artifact_id: CHILD, status: 'password_required', report: { job_id: CHILD, file: { original_filename: 'inner.zip' } } },
            { artifact_id: OTHER, status: 'done', report: { job_id: OTHER, file: { original_filename: 'done.txt' } } },
        ], ...overrides }
}

test('ticket upload hashes the original bytes and saves ownership before sending the raw file', async (t) => {
    const saved = storage()
    const client = new CloudTransport(BASE, saved)
    const file = new File(['benign sample'], 'sample.txt')
    const calls = []
    t.mock.method(global, 'fetch', async (url, options) => {
        calls.push(url)
        assert.equal(options.redirect, 'error')
        assert.equal(options.credentials, 'omit')
        assert.equal(url.includes(CAP), false)
        if (url.endsWith('/upload-tickets')) {
            const body = JSON.parse(options.body)
            assert.equal(body.bytes, file.size)
            assert.equal(body.filename, file.name)
            assert.equal(body.sha256, Buffer.from(await webcrypto.subtle.digest('SHA-256', await file.arrayBuffer())).toString('hex'))
            assert.equal(options.headers.Authorization, undefined)
            return json({ job_id: ROOT, token: TICKET, capability_token: CAP, max_bytes: file.size, expires_at: Date.now() + 300_000 }, 201)
        }
        assert.equal(saved.values.size, 1)
        assert.equal(options.headers.Authorization, `Bearer ${TICKET}`)
        assert.equal(options.headers['Content-Type'], 'application/octet-stream')
        assert.equal(options.headers['Content-Length'], undefined)
        assert.equal(options.body, file)
        return json({ job_id: ROOT, status: 'queued' }, 201)
    })
    assert.equal((await client.upload(file)).job_id, ROOT)
    assert.deepEqual(calls, [`${BASE}/api/v1/upload-tickets`, `${BASE}/api/v1/files`])
})

test('lost upload responses retain the existing capability and expose only its public job ID for recovery', async (t) => {
    const saved = storage()
    const client = new CloudTransport(BASE, saved)
    const file = new File(['x'], 'x.txt')
    let calls = 0
    t.mock.method(global, 'fetch', async () => {
        if (++calls === 1) return json({ job_id: ROOT, token: TICKET, capability_token: CAP, max_bytes: 1, expires_at: Date.now() + 300_000 }, 201)
        throw new Error('network response lost')
    })
    await assert.rejects(client.upload(file), (error) => error.jobId === ROOT && !error.message.includes(CAP))
    assert.equal(saved.values.size, 1)
    assert.equal(calls, 2)
})

test('root JSON after refresh keeps the raw upload round trip and the matching report timing', async (t) => {
    const saved = storage()
    let now = 100
    const timing = { schema_version: 1, dispatch_sequence: 1, upload_completed_at_ms: 1500 }
    t.mock.method(performance, 'now', () => now)
    t.mock.method(global, 'fetch', async (url) => {
        if (url.endsWith('/upload-tickets')) {
            now += 500
            return json({ job_id: ROOT, token: TICKET, capability_token: CAP, max_bytes: 1, expires_at: Date.now() + 300_000 }, 201)
        }
        if (url.endsWith('/files')) {
            now += 125
            return json({ job_id: ROOT, status: 'queued' }, 201)
        }
        if (url.includes('/reports/')) return json(report({ timing }))
        return json(status({ timing }))
    })
    await new CloudTransport(BASE, saved).upload(new File(['x'], 'x.txt'))
    const client = new CloudTransport(BASE, saved)
    const downloaded = JSON.parse(JSON.stringify(await client.getReport(ROOT)))
    assert.deepEqual(downloaded.client_upload_timing, {
        request_started_at_ms: Math.round(performance.timeOrigin + 600),
        response_received_at_ms: Math.round(performance.timeOrigin + 725),
        round_trip_ms: 125,
    })
    assert.deepEqual(downloaded.timing, timing)
    const child = await client.getReport(CHILD)
    assert.equal(child.client_upload_timing, undefined)
    assert.equal(child.timing, undefined)
    assert.equal((await client.getJobStatus(CHILD)).timing, undefined)
})

test('the root result interval starts at the browser click and ends at render, without modifying wire timing', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    const timing = { schema_version: 1, dispatch_id: DISPATCH, dispatch_sequence: 1 }
    const done = status({ status: 'done', password_attempts: 0, total_password_submissions: 0, password_required_artifacts: [] })
    const click = { rootId: ROOT, clickedAt: 50.5 }
    let now = 300
    t.mock.method(performance, 'now', () => now)
    t.mock.method(global, 'fetch', async (url) => {
        now += 100
        if (url.includes('/jobs/')) return json({ ...done, timing })
        return json(report({ timing, control_status: done, report_complete: true, pending_descendants: 0,
            client_result_timing: { spoofed: true } }))
    })
    const navigation = reportNavigation(click, ROOT, await client.getJobStatus(ROOT))
    const data = await client.getReport(ROOT)
    assert.equal(data.client_result_timing, undefined)
    now += 30.25
    const result = reportReadyTiming(navigation, ROOT, data)
    assert.deepEqual(result, { dispatch_id: DISPATCH, click_to_report_ready_ms: 480 })
    assert.deepEqual(data.timing, timing)
    assert.equal(data.client_poll_timing.terminal_round_trip_ms, 100)
    const child = await client.getReport(OTHER)
    assert.equal(reportReadyTiming(navigation, OTHER, child), undefined)
    assert.equal(child.client_result_timing, undefined)
})

test('automatic report navigation requires the uploaded root and confirmed first dispatch', () => {
    const click = { rootId: ROOT, clickedAt: 100 }
    const timing = { schema_version: 1, dispatch_id: DISPATCH, dispatch_sequence: 1 }
    const done = status({ timing, status: 'done', password_attempts: 0, total_password_submissions: 0, password_required_artifacts: [] })
    assert.equal(reportNavigation(undefined, ROOT, done), undefined)
    assert.equal(reportNavigation({ ...click, rootId: OTHER }, ROOT, done), undefined)
    for (const invalid of [
        { job_id: OTHER }, { parent_job_id: OTHER }, { status: 'password_required' }, { status: 'failed' },
        { dispatch_uncertain: true }, { report_available: false }, { total_password_submissions: 1 },
        { timing: undefined }, { timing: { ...timing, dispatch_sequence: 2 } },
        { timing: { ...timing, schema_version: 2 } }, { timing: { ...timing, dispatch_id: 'invalid' } },
    ]) assert.equal(reportNavigation(click, ROOT, { ...done, ...invalid }), undefined)
})

test('manual, stale, partial, resumed and invalid-clock results are unmeasured', (t) => {
    t.mock.method(performance, 'now', () => 200)
    const navigation = { rootId: ROOT, clickedAt: 50, dispatchId: DISPATCH }
    const timing = { schema_version: 1, dispatch_id: DISPATCH, dispatch_sequence: 1 }
    const done = report({ timing, job_status: 'done', report_complete: true, execution_active: false,
        total_password_submissions: 0, pending_descendants: 0, password_required_artifacts: [] })
    assert.equal(reportReadyTiming(null, ROOT, done), undefined)
    assert.equal(reportReadyTiming(navigation, CHILD, done), undefined)
    for (const clickedAt of [200, 201, -1, '42', NaN, Infinity]) {
        assert.equal(reportReadyTiming({ ...navigation, clickedAt }, ROOT, done), undefined)
    }
    for (const invalid of [
        { job_id: OTHER }, { parent_job_id: OTHER }, { job_status: 'scanning' }, { report_complete: false },
        { requires_reconciliation: true }, { execution_active: true }, { total_password_submissions: 1 }, { pending_descendants: 1 },
        { timing: undefined }, { timing: { ...timing, dispatch_sequence: 2 } },
        { timing: { ...timing, dispatch_id: OTHER } }, { timing: { ...timing, schema_version: 2 } },
    ]) assert.equal(reportReadyTiming(navigation, ROOT, { ...done, ...invalid }), undefined)
})

test('a mismatched root status cannot be relabelled as the requested job', async (t) => {
    const saved = ownedStorage()
    const client = new CloudTransport(BASE, saved)
    t.mock.method(global, 'fetch', async () => json(status({ job_id: OTHER, status: 'done' })))
    await assert.rejects(client.getJobStatus(ROOT), /工作 ID 不符/)
    assert.equal(saved.values.size, 1)
})

test('root status polling survives reload, stops at confirmed completion and excludes child and report reads', async (t) => {
    const saved = ownedStorage()
    const timing = { schema_version: 1, dispatch_sequence: 1, dispatch_id: DISPATCH }
    let wire = status({ timing, status: 'queued' })
    let now = 100
    let polls = 0
    t.mock.method(performance, 'now', () => now)
    t.mock.method(global, 'fetch', async (url) => {
        if (url.includes('/reports/')) return json(report({ timing, control_status: wire }))
        assert.equal(url, `${BASE}/api/v1/jobs/${ROOT}`)
        now += ++polls * 10
        return json(wire)
    })
    await new CloudTransport(BASE, saved).getJobStatus(ROOT)
    const client = new CloudTransport(BASE, saved)
    await client.getJobStatus(CHILD)
    wire = status({ timing, status: 'failed', dispatch_uncertain: true })
    await client.getJobStatus(ROOT)
    const partial = await client.getReport(ROOT)
    assert.deepEqual(partial.client_poll_timing, {
        dispatch_id: DISPATCH, poll_count: 2, total_round_trip_ms: 40,
        terminal_poll_gap_ms: null, terminal_round_trip_ms: null,
    })
    now += 3000
    wire = status({ timing, status: 'done', password_required_artifacts: [] })
    await client.getJobStatus(ROOT)
    await client.getJobStatus(ROOT)
    const refreshed = new CloudTransport(BASE, saved)
    assert.deepEqual((await refreshed.getReport(ROOT)).client_poll_timing, {
        dispatch_id: DISPATCH, poll_count: 3, total_round_trip_ms: 80,
        terminal_poll_gap_ms: 3000, terminal_round_trip_ms: 40,
    })
    assert.equal((await refreshed.getReport(CHILD)).client_poll_timing, undefined)
    assert.equal(polls, 5)
})

test('password resume isolates the new dispatch and omits metrics when the matching timing is absent', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    let timing = { schema_version: 1, dispatch_sequence: 1, dispatch_id: DISPATCH }
    let wire = status({ timing })
    t.mock.method(global, 'fetch', async (url) => url.includes('/reports/')
        ? json(report({ timing, control_status: wire })) : json(wire))
    await client.getJobStatus(ROOT)
    const first = await client.getReport(ROOT)
    assert.equal(first.client_poll_timing.poll_count, 1)
    assert.ok(first.client_poll_timing.terminal_round_trip_ms >= 0)
    assert.equal(first.client_poll_timing.terminal_poll_gap_ms, null)
    timing = undefined
    assert.equal((await client.getReport(ROOT)).client_poll_timing, undefined)
    timing = { schema_version: 1, dispatch_sequence: 2, dispatch_id: '55555555-5555-4555-8555-555555555555' }
    wire = status({ timing, status: 'scanning' })
    assert.equal((await client.getReport(ROOT)).client_poll_timing, undefined)
    await client.getJobStatus(ROOT)
    const second = await client.getReport(ROOT)
    assert.equal(second.client_poll_timing.poll_count, 1)
    assert.equal(second.client_poll_timing.dispatch_id, timing.dispatch_id)
    assert.equal(second.client_poll_timing.terminal_round_trip_ms, null)
})

test('unavailable or malformed polling storage never blocks the job or exports unchecked data', async (t) => {
    const saved = ownedStorage()
    const client = new CloudTransport(BASE, saved)
    const timing = { schema_version: 1, dispatch_sequence: 1, dispatch_id: DISPATCH }
    const key = `malscan:cloud:${BASE}:${ROOT}:poll-timing:${DISPATCH}`
    const wire = status({ status: 'done', timing, password_required_artifacts: [] })
    t.mock.method(global, 'fetch', async (url) => url.includes('/reports/')
        ? json(report({ timing, control_status: wire })) : json(wire))
    const write = saved.setItem
    saved.setItem = (name, data) => {
        if (name === key) throw new Error('storage full')
        write(name, data)
    }
    assert.equal((await client.getJobStatus(ROOT)).status, 'done')
    for (const invalid of ['broken', JSON.stringify({ poll_count: -1, secret: CAP })]) {
        write(key, invalid)
        assert.equal((await client.getReport(ROOT)).client_poll_timing, undefined)
    }
})

test('a fresh transport reads the current root phase, and a projected child never inherits it', async (t) => {
    const saved = ownedStorage()
    let wire = status({ status: 'scanning', phase: 'saving_report', report_available: true,
        password_required_artifacts: [] })
    saved.setItem(`malscan:cloud:${BASE}:${CHILD}`, saved.getItem(`malscan:cloud:${BASE}:${ROOT}`))
    t.mock.method(global, 'fetch', async (url) => {
        assert.equal(url, `${BASE}/api/v1/jobs/${ROOT}`)
        return json(wire)
    })
    const client = new CloudTransport(BASE, saved)
    assert.equal((await client.getJobStatus(ROOT)).phase, 'saving_report')
    const child = await client.getJobStatus(CHILD)
    assert.equal(Object.hasOwn(child, 'phase'), false)
    assert.equal(jobStatusLabel(child, true), '等待子檔狀態更新')

    wire = status({ status: 'queued', phase: 'waiting_for_worker', report_available: true })
    const refreshed = await new CloudTransport(BASE, saved).getJobStatus(ROOT)
    assert.equal(jobStatusLabel(refreshed, true), '派送已受理，等待掃描程序回報')
})

test('only observed active cloud phases replace the job status', () => {
    for (const [jobStatus, phase, label] of [
        ['queued', 'awaiting_upload', '等待上傳檔案'],
        ['queued', 'uploading', '接收檔案中'],
        ['queued', 'dispatching', '正在派送掃描工作'],
        ['queued', 'waiting_for_worker', '派送已受理，等待掃描程序回報'],
        ['scanning', 'preparing', '掃描程序準備中'],
        ['scanning', 'analyzing', '正在分析檔案'],
        ['scanning', 'saving_report', '正在保存報告'],
        ['scanning', undefined, '工作執行中'],
        ['queued', 'future_phase', '排隊中'],
        ['failed', 'analyzing', '失敗'],
        ['done', 'saving_report', '完成'],
        ['password_required', 'analyzing', '需要檔案密碼'],
    ]) {
        assert.equal(jobStatusLabel(status({ status: jobStatus, phase }), true), label)
    }
    assert.equal(jobStatusLabel(status({ status: 'failed', phase: 'saving_report',
        report_available: true, dispatch_uncertain: true }), true), '雲端執行狀態待確認')
    assert.equal(jobStatusLabel(status({ status: 'scanning', phase: 'saving_report' }), false), '分析中')
})

test('older and resumed reports omit unavailable observations even when status has a newer dispatch', async (t) => {
    const saved = ownedStorage()
    const client = new CloudTransport(BASE, saved)
    t.mock.method(global, 'fetch', async (url) => url.includes('/reports/') ? json(report())
        : json(status({ status: 'queued', timing: { schema_version: 1, dispatch_sequence: 2 } })))
    for (const raw of [null, 'broken', '{"request_started_at_ms":3,"response_received_at_ms":1,"round_trip_ms":-2}']) {
        if (raw) saved.setItem(`malscan:cloud:${BASE}:${ROOT}:upload-timing`, raw)
        const snapshot = JSON.parse(JSON.stringify(await client.getReport(ROOT)))
        assert.equal('client_upload_timing' in snapshot, false)
        assert.equal('timing' in snapshot, false)
    }
})

test('a completed report uses its own control snapshot for the root and child downloads', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    const timing = { schema_version: 1, dispatch_sequence: 2, status_committed_at_ms: 3000 }
    const counts = { [OTHER]: { attempts_used: 1, attempts_remaining: 2, limit: 3 } }
    const completed = status({ status: 'done', password_required_artifacts: [], password_attempts_by_artifact: counts,
        total_password_submissions: 1, error_message: null })
    t.mock.method(global, 'fetch', async (url) => {
        assert.equal(url, `${BASE}/api/v1/reports/${ROOT}`)
        return json(report({ timing, control_status: completed, job_status: 'done', report_complete: true }))
    })
    const download = await client.getReport(ROOT)
    assert.equal(download.job_status, 'done')
    assert.equal(download.report_complete, true)
    assert.deepEqual(download.timing, timing)
    assert.equal(download.execution_active, false)
    assert.deepEqual(download.password_required_artifacts, [])
    assert.deepEqual(download.password_attempts_by_artifact, counts)
    assert.equal(download.total_password_submissions, 1)
    assert.equal('control_status' in download, false)
    const child = await client.getReport(OTHER)
    assert.equal(child.job_status, 'done')
    assert.equal(child.report_complete, true)
    assert.deepEqual(child.password_attempts_by_artifact, counts)
    assert.equal(child.timing, undefined)
})

test('status polling uses the newer report snapshot when a password wait ends between reads', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    const timing = { schema_version: 1, dispatch_sequence: 2, status_committed_at_ms: 4000 }
    const completed = status({ status: 'done', password_required_artifacts: [], error_message: null,
        password_attempts: 2, password_attempts_remaining: 1, progress: { current_stage: 'done', percent: 100 } })
    const calls = []
    t.mock.method(global, 'fetch', async (url) => {
        calls.push(url)
        if (url.includes('/jobs/')) return json(status({ error_message: 'wrong_password' }))
        return json(report({ timing, job_status: 'done', report_complete: true, control_status: completed }))
    })
    const observed = await client.getJobStatus(ROOT)
    assert.deepEqual(calls, [`${BASE}/api/v1/jobs/${ROOT}`, `${BASE}/api/v1/reports/${ROOT}`])
    assert.equal(observed.status, 'done')
    assert.equal(observed.progress.percent, 100)
    assert.deepEqual(observed.timing, timing)
    assert.equal(observed.password_attempts, 2)
    assert.deepEqual(observed.password_required_artifacts, [])
    assert.equal(observed.error_message, null)
    assert.equal(observed.password_target, undefined)
})

test('an optional timing write failure preserves a successful upload receipt', async (t) => {
    const saved = storage()
    const originalSet = saved.setItem
    saved.setItem = (key, value) => {
        if (key.endsWith(':upload-timing')) throw new Error('storage full')
        originalSet(key, value)
    }
    t.mock.method(global, 'fetch', async (url) => url.endsWith('/upload-tickets')
        ? json({ job_id: ROOT, token: TICKET, capability_token: CAP, max_bytes: 1, expires_at: Date.now() + 300_000 }, 201)
        : json({ job_id: ROOT, status: 'queued' }, 201))
    assert.equal((await new CloudTransport(BASE, saved).upload(new File(['x'], 'x.txt'))).job_id, ROOT)
    assert.equal(saved.values.size, 1)
})

test('blocked browser storage and oversized files are rejected before taking an upload ticket', async (t) => {
    let calls = 0
    t.mock.method(global, 'fetch', async () => { calls++; throw new Error('unexpected request') })
    const client = new CloudTransport(BASE, { setItem: () => { throw new Error('storage denied') } })
    await assert.rejects(client.upload(new File(['x'], 'x.txt')), /sessionStorage/)
    await assert.rejects(client.upload({ size: 20_000_001 }), /20,000,000/)
    assert.equal(calls, 0)
})

test('root signed password IDs authorize child polling and child password POST with the root capability', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    const calls = []
    t.mock.method(global, 'fetch', async (url, options) => {
        calls.push(url)
        assert.equal(options.headers.Authorization, `Bearer ${CAP}`)
        assert.equal(url.includes(CAP), false)
        if (options.method === 'POST') {
            assert.equal(url, `${BASE}/api/v1/jobs/${CHILD}/password`)
            assert.deepEqual(JSON.parse(options.body), { password: 'inner password' })
            return json({ job_id: CHILD, status: 'queued', password_attempts: 2, password_attempts_remaining: 1 })
        }
        if (url.includes('/reports/')) return json(report())
        assert.equal(url, `${BASE}/api/v1/jobs/${ROOT}`)
        return json(status())
    })
    await client.getJobStatus(ROOT)
    const child = await client.getJobStatus(CHILD)
    assert.equal(child.status, 'password_required')
    assert.equal(child.parent_job_id, ROOT)
    assert.equal(child.password_attempts_remaining, 2)
    assert.equal((await client.submitPassword(CHILD, 'inner password')).password_attempts_remaining, 1)
    assert.equal(calls.length, 4)
})

test('encrypted PDF password retries use the existing target route and original root ownership', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    let attempts = 1
    let active = false
    let submitted
    const calls = []
    const encrypted = report({
        child_jobs: [{ job_id: CHILD, filename: 'locked.pdf', status: 'password_required' }],
        artifacts: [{ artifact_id: CHILD, status: 'password_required', reason: 'wrong_password', report: {
            job_id: CHILD, file: { original_filename: 'locked.pdf', mime: 'application/pdf' },
            results: { format_analysis: { analyzer: 'pdf', features: { encrypted: true, content_access: 'wrong_password' } } },
        } }],
    })
    t.mock.method(global, 'fetch', async (url, options) => {
        calls.push(url)
        assert.equal(options.headers.Authorization, `Bearer ${CAP}`)
        assert.equal(options.redirect, 'error')
        assert.equal(url.includes(CAP), false)
        if (options.method === 'POST') {
            assert.equal(url, `${BASE}/api/v1/jobs/${CHILD}/password`)
            assert.equal(options.headers['Content-Type'], 'application/json')
            submitted = JSON.parse(options.body)
            assert.deepEqual(submitted, { password: 'PDF user password' })
            attempts++
            active = true
            return json({ job_id: CHILD, status: 'queued', password_attempts: attempts, password_attempts_remaining: 3 - attempts })
        }
        if (url.includes('/reports/')) {
            assert.equal(url, `${BASE}/api/v1/reports/${ROOT}`)
            return json(encrypted)
        }
        assert.equal(url, `${BASE}/api/v1/jobs/${ROOT}`)
        return json(status({ status: active ? 'queued' : 'password_required', password_attempts: attempts, password_attempts_remaining: 3 - attempts }))
    })
    await client.getReport(ROOT)
    const child = await client.getReport(CHILD)
    assert.equal(child.file.original_filename, 'locked.pdf')
    assert.equal(child.job_status, 'password_required')
    assert.equal(child.parent_job_id, ROOT)
    assert.equal(child.results.format_analysis.features.content_access, 'wrong_password')
    assert.equal((await client.getJobStatus(CHILD)).password_attempts_remaining, 2)
    assert.equal((await client.submitPassword(CHILD, 'PDF user password')).password_attempts_remaining, 1)
    const queued = await client.getReport(CHILD)
    assert.equal(queued.job_status, 'queued')
    assert.deepEqual(queued.password_required_artifacts, [])
    assert.equal(queued.results.format_analysis.features.content_access, 'wrong_password')
    assert.equal(calls.filter((url) => url.endsWith('/password')).length, 1)
})

test('status-page polling exposes wrong PDF password and refreshes only when a new submission completes', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    let submitted = 0
    let active = false
    let reportReads = 0
    t.mock.method(global, 'fetch', async (url, options) => {
        if (options.method === 'POST') {
            submitted++
            active = true
            return json({ job_id: ROOT, status: 'queued', password_attempts: submitted, password_attempts_remaining: 3 - submitted })
        }
        if (url.includes('/reports/')) {
            reportReads++
            return json(report({
                file: { original_filename: 'locked.pdf' }, password_required_artifacts: [ROOT],
                artifact_tree: { id: ROOT, job_id: ROOT, filename: 'locked.pdf', job_status: 'password_required', children: [] },
                artifacts: [{ artifact_id: ROOT, status: 'password_required', reason: submitted ? 'wrong_password' : 'password_required' }],
            }))
        }
        return json(status({ status: active ? 'queued' : 'password_required', error_message: null,
            password_required_artifacts: [ROOT], password_attempts: submitted, password_attempts_remaining: 3 - submitted,
            password_attempts_scope: 'artifact', total_password_submissions: submitted }))
    })
    const initial = await client.getJobStatus(ROOT)
    assert.equal(initial.error_message, null)
    assert.equal(initial.password_target.filename, 'locked.pdf')
    await client.getJobStatus(ROOT)
    assert.equal(reportReads, 1)
    await client.submitPassword(ROOT, 'incorrect-public-fixture-credential')
    assert.equal((await client.getJobStatus(ROOT)).error_message, null)
    active = false
    const rejected = await client.getJobStatus(ROOT)
    assert.equal(rejected.error_message, 'wrong_password')
    assert.equal(rejected.password_attempts_remaining, 2)
    assert.equal(reportReads, 2)
})

test('nested file status uses its own three submissions rather than the already-unlocked ZIP count', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    let count = 0
    t.mock.method(global, 'fetch', async (url) => {
        if (url.includes('/reports/')) return json(report({ artifacts: [{ artifact_id: CHILD, status: 'password_required', reason: count ? 'wrong_password' : 'password_required' }] }))
        return json(status({ password_attempts: 1, password_attempts_remaining: 2, error_message: null,
            password_attempts_scope: 'artifact', total_password_submissions: 1 + count,
            password_attempts_by_artifact: {
                [ROOT]: { attempts_used: 1, attempts_remaining: 2, limit: 3 },
                [CHILD]: { attempts_used: count, attempts_remaining: 3 - count, limit: 3 },
            } }))
    })
    await client.getJobStatus(ROOT)
    const initial = await client.getJobStatus(CHILD)
    assert.equal(initial.password_attempts, 0)
    assert.equal(initial.password_attempts_remaining, 3)
    count = 1
    const rejected = await client.getJobStatus(CHILD)
    assert.equal(rejected.password_attempts, 1)
    assert.equal(rejected.password_attempts_remaining, 2)
    assert.equal(rejected.error_message, 'wrong_password')
    assert.equal(rejected.password_target.path, undefined)
    assert.equal(rejected.password_target.filename, 'inner.zip')
})

test('temporary report failure preserves a password wait without inventing a wrong-password result', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    t.mock.method(global, 'fetch', async (url) => url.includes('/reports/') ? json({ error: 'unavailable' }, 503)
        : json(status({ error_message: null })))
    const job = await client.getJobStatus(ROOT)
    assert.equal(job.status, 'password_required')
    assert.match(job.error_message, /重新查詢/)
    assert.notEqual(job.error_message, 'wrong_password')
})

test('downloadable reports retain per-file audit counts and child projections include only their subtree', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    const counts = {
        [ROOT]: { attempts_used: 1, attempts_remaining: 2, limit: 3 },
        [CHILD]: { attempts_used: 2, attempts_remaining: 1, limit: 3 },
        [OTHER]: { attempts_used: 0, attempts_remaining: 3, limit: 3 },
    }
    t.mock.method(global, 'fetch', async (url) => url.includes('/reports/') ? json(report())
        : json(status({ password_attempts_by_artifact: counts, password_attempts_scope: 'artifact',
            total_password_submissions: 3, legacy_password_submissions: 0 })))
    const root = await client.getReport(ROOT)
    assert.deepEqual(root.password_attempts_by_artifact, counts)
    assert.equal(root.password_attempts_scope, 'artifact')
    assert.equal(root.total_password_submissions, 3)
    const child = await client.getReport(CHILD)
    assert.deepEqual(child.password_attempts_by_artifact, { [CHILD]: counts[CHILD] })
    assert.equal(child.password_attempts_scope, 'artifact')
})

test('a child reload fetches the root snapshot rather than a nonexistent child GET route', async (t) => {
    const saved = ownedStorage()
    saved.setItem(`malscan:cloud:${BASE}:${OTHER}`, saved.getItem(`malscan:cloud:${BASE}:${ROOT}`))
    const client = new CloudTransport(BASE, saved)
    t.mock.method(global, 'fetch', async (url) => {
        if (url === `${BASE}/api/v1/reports/${ROOT}`) return json(report())
        assert.equal(url, `${BASE}/api/v1/jobs/${ROOT}`)
        return json(status())
    })
    assert.equal((await client.getJobStatus(OTHER)).status, 'done')
    const childReport = await client.getReport(OTHER)
    assert.equal(childReport.job_id, OTHER)
    assert.equal(childReport.report_complete, true)
    assert.equal(childReport.parent_job_id, ROOT)
})

test('queued password resumption clears stale snapshot password targets and keeps partial results readable', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    t.mock.method(global, 'fetch', async (url) => url.includes('/reports/')
        ? json(report()) : json(status({ status: 'queued', password_required_artifacts: [CHILD] })))
    const snapshot = await client.getReport(ROOT)
    assert.equal(snapshot.job_status, 'queued')
    assert.equal(snapshot.report_complete, false)
    assert.equal(snapshot.execution_active, true)
    assert.deepEqual(snapshot.password_required_artifacts, [])
    assert.equal(snapshot.artifacts.length, 2)
})

test('child polling refreshes an earlier queued snapshot after the root finishes', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    let completed = false
    t.mock.method(global, 'fetch', async (url) => {
        if (url.includes('/reports/')) return json(report({
            artifacts: [{ artifact_id: CHILD, status: completed ? 'done' : 'queued', report: { job_id: CHILD } }],
            report_complete: completed,
        }))
        return json(status({ status: completed ? 'done' : 'scanning', password_required_artifacts: [] }))
    })
    await client.getReport(ROOT)
    completed = true
    assert.equal((await client.getJobStatus(CHILD)).status, 'done')
})

test('archive diagnostics on the root and projected child keep their own member evidence', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    const rootExtract = { archive_type: 'zip', extracted_count: 2, failed_members: [] }
    const childExtract = { archive_type: 'rar', reason: 'rar_decoder_unavailable', failed_members: [
        { origin_path: 'folder/note.txt', occurrence_index: 2, reason: 'rar_decoder_unavailable' },
    ] }
    const data = report({ results: { archive_extract: rootExtract } })
    data.artifacts[0].report.results = { archive_extract: childExtract }
    t.mock.method(global, 'fetch', async (url) => url.includes('/reports/')
        ? json(data) : json(status({ status: 'done' })))
    assert.deepEqual((await client.getReport(ROOT)).results.archive_extract, rootExtract)
    assert.deepEqual((await client.getReport(CHILD)).results.archive_extract, childExtract)
})

test('a missing child report is not replaced by the root report', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    t.mock.method(global, 'fetch', async (url) => url.includes('/reports/')
        ? json(report({ artifacts: [] })) : json(status()))
    await client.getReport(ROOT)
    await assert.rejects(client.getReport(CHILD), (error) => error.status === 409)
})

test('unknown ownership never sends a request, and invalid passwords never send their content', async (t) => {
    const client = new CloudTransport(BASE, ownedStorage())
    let calls = 0
    t.mock.method(global, 'fetch', async () => { calls++; throw new Error('unexpected request') })
    await assert.rejects(client.getJobStatus(CHILD), /原上傳分頁/)
    await assert.rejects(client.submitPassword(ROOT, 'x'.repeat(257)), /256/)
    assert.equal(calls, 0)
})
