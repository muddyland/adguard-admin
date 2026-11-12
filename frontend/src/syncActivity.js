// Live view of the background sync jobs.
//
// Saving a record, setting or server queues a push on the backend, which
// applies it to the affected servers a moment later without the request
// waiting for it. This store polls /sync/status only while such work is in
// flight, so the UI can say "pushing to 3 servers…" and then what happened,
// and views can reload when it settles.
import { reactive } from 'vue'
import api, { onMutation } from './api'

export const syncActivity = reactive({
  status: null,       // last /sync/status payload
  busy: false,        // a push or drift check is queued or running
  summary: null,      // { at, count, failed: [{ id, name, error }] } of the last settled push
})

const listeners = new Set()
// Called with the status payload each time the background work settles.
export function onSyncSettled(fn) {
  listeners.add(fn)
  return () => listeners.delete(fn)
}

// Endpoints whose success changes desired state (and so queues a push).
const PUSHING = [
  /^\/?records/, /^\/?upstreams/, /^\/?forward-zones/, /^\/?filters/,
  /^\/?blocked-services/, /^\/?zones/, /^\/?sync\/run/,
  /^\/?servers(\/\d+)?$/, /^\/?servers\/\d+\/import/,
]

const POLL_MS = 1000
// Give up watching after this long; the drift check carries on regardless.
const MAX_MS = 120000
// Pushes wait SYNC_PUSH_DELAY_SECONDS before starting; don't call it settled
// before then just because nothing shows as running yet.
const graceMs = () => ((syncActivity.status?.settings?.push_delay_seconds ?? 1) * 1000) + 1500

let timer = null
let startedAt = 0
let sawBusy = false
let baseline = {}

function isBusy(s) {
  return !!(s.push_pending || s.cycle_running || s.cycle_requested || s.running?.length || s.queued?.length)
}

export function serverActivity(id) {
  const s = syncActivity.status
  if (!s) return null
  if (s.running?.includes(id)) return 'running'
  if (s.queued?.includes(id)) return 'queued'
  return null
}

export function serverResult(id) {
  return syncActivity.status?.servers?.[String(id)] || null
}

function finishedMap(s) {
  const out = {}
  for (const [id, r] of Object.entries(s?.servers || {})) out[id] = r.finished_at
  return out
}

function stop() {
  clearTimeout(timer)
  timer = null
}

function settle(data) {
  stop()
  // Results that changed since we started watching are this push's.
  const fresh = Object.entries(data.servers || {})
    .filter(([id, r]) => r.finished_at && r.finished_at !== baseline[id])
    .map(([, r]) => r)
  if (fresh.length) {
    const failed = fresh
      .filter((r) => r.error || r.errors?.length)
      .map((r) => ({ id: r.server_id, name: r.server_name, error: r.error || r.errors[0] }))
    syncActivity.summary = { at: Date.now(), count: fresh.length, failed }
  }
  listeners.forEach((fn) => { try { fn(data) } catch { /* a view's reload failing is its own business */ } })
}

async function poll() {
  try {
    const { data } = await api.get('/sync/status')
    syncActivity.status = data
    const busy = isBusy(data)
    syncActivity.busy = busy
    if (busy) sawBusy = true
    const elapsed = Date.now() - startedAt
    if (!busy && (sawBusy || elapsed > graceMs())) return settle(data)
    if (elapsed > MAX_MS) { syncActivity.busy = false; return stop() }
  } catch { /* transient; try again */ }
  timer = setTimeout(poll, POLL_MS)
}

// Start (or extend) watching the background jobs.
export async function watchSync() {
  if (!timer) {
    sawBusy = false
    if (!syncActivity.status) {
      try { syncActivity.status = (await api.get('/sync/status')).data } catch { /* poll will retry */ }
    }
    baseline = finishedMap(syncActivity.status)
  }
  startedAt = Date.now()
  syncActivity.busy = true
  stop()
  timer = setTimeout(poll, 400)
}

// Load the status once (settings, latest results) without starting a watch.
export async function refreshSyncStatus() {
  try { syncActivity.status = (await api.get('/sync/status')).data } catch { /* optional context */ }
  return syncActivity.status
}

export function dismissSummary() {
  syncActivity.summary = null
}

// Every successful save that changes desired state starts the watch.
onMutation((config) => {
  const url = (config.url || '').replace(/^\/api/, '')
  if (PUSHING.some((re) => re.test(url))) watchSync()
})
