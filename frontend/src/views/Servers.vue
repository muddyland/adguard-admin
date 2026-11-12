<script setup>
import { ref, onMounted, onBeforeUnmount, computed } from 'vue'
import api from '../api'
import { syncActivity, serverActivity, onSyncSettled, refreshSyncStatus } from '../syncActivity'
import { useAuth } from '../stores/auth'
import Modal from '../components/Modal.vue'
import ActionMenu from '../components/ActionMenu.vue'
import ZoneBadge from '../components/ZoneBadge.vue'

const auth = useAuth()
const servers = ref([])
const zones = ref([])
const agents = ref([])
const showModal = ref(false)
const editing = ref(null)
const form = ref({})
const error = ref('')
const testResult = ref({})
const syncingId = ref(null)
const updatingId = ref(null)
const msg = ref('')
// Sorting (defaults to zone)
const sortKey = ref('zone')
const sortDir = ref(1)
function sortBy(key) {
  if (sortKey.value === key) sortDir.value *= -1
  else { sortKey.value = key; sortDir.value = 1 }
}
const sortArrow = (key) => (sortKey.value === key ? (sortDir.value === 1 ? ' ▲' : ' ▼') : '')
const sortedServers = computed(() => {
  const val = (s) =>
    sortKey.value === 'zone' ? zoneName(s.zone_id)
    : sortKey.value === 'status' ? s.status
    : sortKey.value === 'version' ? (s.version || '')
    : s.name
  return [...servers.value].sort((a, b) => {
    const av = String(val(a)).toLowerCase(), bv = String(val(b)).toLowerCase()
    if (av !== bv) return av < bv ? -sortDir.value : sortDir.value
    return a.name.localeCompare(b.name)  // stable tiebreak by name
  })
})
// Standalone "import from existing server" modals
const importTarget = ref(null)
const importScope = ref('global')
const settingsTarget = ref(null)
const settingsScope = ref('global')
const filteringTarget = ref(null)
const filteringScope = ref('global')
const importing = ref(false)
// Credentials modal
const credsTarget = ref(null)
const creds = ref(null)
const credsReveal = ref(false)
const credsCopied = ref('')
const credsError = ref('')
// Unmanaged rewrites modal
const unmanagedTarget = ref(null)
const cleaning = ref(false)
const syncSettings = computed(() => syncActivity.status?.settings || {})
// Embedded AdGuard UI modal
const uiTarget = ref(null)
const uiSrc = ref('')
const uiError = ref('')
// Fallback if an older backend doesn't send one. Note the absence of
// allow-same-origin: that is what keeps the proxied UI out of our origin.
const DEFAULT_UI_SANDBOX = 'allow-scripts allow-forms allow-popups allow-downloads'
const uiSandbox = ref(DEFAULT_UI_SANDBOX)

function openTab(s) {
  window.open(s.url, '_blank', 'noopener')
}

async function openUi(s) {
  uiError.value = ''
  uiSrc.value = ''
  uiTarget.value = s
  try {
    // Mint the path-scoped cookie, then point the iframe at the proxy.
    const { data } = await api.post(`/servers/${s.id}/ui-session`)
    uiSrc.value = data.src
    // The backend decides the sandbox. It deliberately omits allow-same-origin
    // so the remote AdGuard UI runs in an opaque origin and cannot read this
    // app's localStorage (which holds the admin token).
    uiSandbox.value = data.sandbox || DEFAULT_UI_SANDBOX
  } catch (e) {
    uiError.value = e.response?.data?.detail || 'Could not start UI session'
  }
}

const zoneName = (id) => zones.value.find((z) => z.id === id)?.name || 'Unzoned'

async function load() {
  const [s, z] = await Promise.all([api.get('/servers'), api.get('/zones')])
  servers.value = s.data
  zones.value = z.data
  // Hosts are optional context (a server added by URL has none).
  try { agents.value = (await api.get('/agents')).data } catch { agents.value = [] }
}

const agentOf = (id) => agents.value.find((a) => a.id === id)
const hostName = (s) => agentOf(s.agent_id)?.name || (s.agent_id ? `host #${s.agent_id}` : null)
// The AdGuard role as the agent reports it; only worth showing when it is not simply ready.
function roleState(s) {
  const st = s.agent_state
  if (!s.agent_id || !st || !st.state || st.state === 'ready') return null
  return st
}
function roleClass(state) {
  return state === 'error' ? 'error' : state === 'stopped' || state === 'absent' ? 'offline' : 'provisioning'
}
function lbSummary(s) {
  const l = s.lb_state
  if (!l || !Array.isArray(l.balancers) || !l.balancers.length) return null
  return l
}

function openCreate() {
  editing.value = null
  form.value = { name: '', url: '', username: '', password: '', zone_id: null, enabled: true,
                 prune: !!syncSettings.value.default_prune,
                 manage_upstreams: false, manage_filtering: false,
                 auto_update: false, install_method: null,
                 import_records: false, import_scope: 'global',
                 import_settings: false, import_settings_scope: 'global',
                 import_filtering: false, import_filtering_scope: 'global' }
  error.value = ''
  showModal.value = true
}
function openEdit(s) {
  editing.value = s
  form.value = { name: s.name, url: s.url, username: s.username || '', password: '', zone_id: s.zone_id,
                 enabled: s.enabled, prune: s.prune, manage_upstreams: s.manage_upstreams,
                 manage_filtering: s.manage_filtering, auto_update: s.auto_update,
                 install_method: s.install_method, agent_id: s.agent_id || null,
                 dns_port: s.dns_port ?? 53, expose_web_ui: !!s.expose_web_ui }
  error.value = ''
  showModal.value = true
}

async function save() {
  error.value = ''
  const payload = { ...form.value }
  const wantImport = !editing.value && payload.import_records
  const wantSettings = !editing.value && payload.import_settings
  const wantFiltering = !editing.value && payload.import_filtering
  const importScopeChoice = payload.import_scope
  const settingsScopeChoice = payload.import_settings_scope
  const filteringScopeChoice = payload.import_filtering_scope
  for (const k of ['import_records', 'import_scope', 'import_settings', 'import_settings_scope', 'import_filtering', 'import_filtering_scope']) delete payload[k]
  if (editing.value && !payload.password) delete payload.password // keep existing
  if (payload.agent_id) {
    // Agent-managed: the control plane owns the URL and credentials; only the
    // knobs the agent applies are editable.
    for (const k of ['url', 'username', 'password']) delete payload[k]
  } else {
    delete payload.dns_port
    delete payload.expose_web_ui
  }
  delete payload.agent_id
  try {
    let created = null
    if (editing.value) {
      await api.patch(`/servers/${editing.value.id}`, payload)
    } else {
      created = (await api.post('/servers', payload)).data
    }
    showModal.value = false
    const notes = []
    if (created && wantImport) {
      try {
        const { data } = await api.post(`/servers/${created.id}/import`, null, { params: { scope: importScopeChoice } })
        notes.push(`${data.imported} record(s) imported`)
      } catch (e) { notes.push(`record import failed: ${e.response?.data?.detail || 'error'}`) }
    }
    if (created && wantSettings) {
      try {
        const { data } = await api.post(`/servers/${created.id}/import-settings`, null, { params: { scope: settingsScopeChoice } })
        notes.push(`${data.upstreams_imported} upstream(s), ${data.forward_zones_imported} forward zone(s) imported`)
      } catch (e) { notes.push(`settings import failed: ${e.response?.data?.detail || 'error'}`) }
    }
    if (created && wantFiltering) {
      try {
        const { data } = await api.post(`/servers/${created.id}/import-filtering`, null, { params: { scope: filteringScopeChoice } })
        notes.push(`${data.filters_imported} list(s), ${data.blocked_services_imported} blocked service(s) imported`)
      } catch (e) { notes.push(`filtering import failed: ${e.response?.data?.detail || 'error'}`) }
    }
    if (notes.length) msg.value = `${created.name}: ${notes.join('; ')}.`
    await load()
  } catch (e) { error.value = e.response?.data?.detail || 'Save failed' }
}

function openImport(s) {
  importTarget.value = s
  importScope.value = s.zone_id ? 'zone' : 'global'
}

async function runImport() {
  importing.value = true
  try {
    const { data } = await api.post(`/servers/${importTarget.value.id}/import`, null, { params: { scope: importScope.value } })
    msg.value = `Imported ${data.imported} record(s) from ${importTarget.value.name}; ${data.skipped} already existed.`
    importTarget.value = null
    await load()
  } catch (e) {
    msg.value = `Import failed: ${e.response?.data?.detail || 'unknown error'}`
  } finally {
    importing.value = false
  }
}

function openImportSettings(s) {
  settingsTarget.value = s
  settingsScope.value = s.zone_id ? 'zone' : 'global'
}

async function runImportSettings() {
  importing.value = true
  try {
    const { data } = await api.post(`/servers/${settingsTarget.value.id}/import-settings`, null, { params: { scope: settingsScope.value } })
    msg.value = `Imported ${data.upstreams_imported} upstream(s) and ${data.forward_zones_imported} forward zone(s) from ${settingsTarget.value.name}.`
    settingsTarget.value = null
    await load()
  } catch (e) {
    msg.value = `Settings import failed: ${e.response?.data?.detail || 'unknown error'}`
  } finally {
    importing.value = false
  }
}

function openImportFiltering(s) {
  filteringTarget.value = s
  filteringScope.value = s.zone_id ? 'zone' : 'global'
}

async function runImportFiltering() {
  importing.value = true
  try {
    const { data } = await api.post(`/servers/${filteringTarget.value.id}/import-filtering`, null, { params: { scope: filteringScope.value } })
    msg.value = `Imported ${data.filters_imported} list(s) and ${data.blocked_services_imported} blocked service(s) from ${filteringTarget.value.name}.`
    filteringTarget.value = null
    await load()
  } catch (e) {
    msg.value = `Filtering import failed: ${e.response?.data?.detail || 'unknown error'}`
  } finally {
    importing.value = false
  }
}

async function openCreds(s) {
  credsTarget.value = s
  creds.value = null
  credsError.value = ''
  credsReveal.value = false
  credsCopied.value = ''
  try {
    // POST, not GET: a credential read must not be recorded in browser history
    // or any access log along the way. Admin-only and audit-logged server-side.
    creds.value = (await api.post(`/servers/${s.id}/credentials`)).data
  } catch (e) {
    credsError.value = e.response?.status === 403
      ? 'Only administrators can reveal stored server credentials.'
      : e.response?.data?.detail || 'Could not read credentials'
  }
}

async function copyCred(text, which) {
  try {
    await navigator.clipboard.writeText(text)
    credsCopied.value = which
    setTimeout(() => (credsCopied.value = ''), 1500)
  } catch { /* clipboard blocked */ }
}

async function remove(s) {
  if (!confirm(`Delete server "${s.name}"?`)) return
  await api.delete(`/servers/${s.id}`)
  await load()
}

async function test(s) {
  testResult.value = { ...testResult.value, [s.id]: { loading: true } }
  const { data } = await api.post(`/servers/${s.id}/test`)
  testResult.value = { ...testResult.value, [s.id]: data }
}

// Queues a sync and returns at once; the toast and the Sync column follow it,
// and the table reloads when it settles.
async function sync(s) {
  syncingId.value = s.id
  try { await api.post(`/sync/run/${s.id}`) }
  catch (e) { msg.value = `Sync failed to start: ${e.response?.data?.detail || 'unknown error'}` }
  finally { syncingId.value = null }
}

const busy = (s) => syncingId.value === s.id || !!serverActivity(s.id)

function openUnmanaged(s) {
  unmanagedTarget.value = s
}

async function removeUnmanaged() {
  const s = unmanagedTarget.value
  const n = s.unmanaged_rewrites.length
  if (!confirm(`Remove ${n} rewrite${n === 1 ? '' : 's'} from ${s.name}? They were not created by AdGuard Admin, so this cannot be undone from here.`)) return
  cleaning.value = true
  try {
    await api.post(`/sync/run/${s.id}/remove-unmanaged`)
    msg.value = `Removing ${n} unmanaged rewrite${n === 1 ? '' : 's'} from ${s.name}…`
    unmanagedTarget.value = null
  } catch (e) {
    msg.value = `Could not start the cleanup: ${e.response?.data?.detail || 'unknown error'}`
  } finally { cleaning.value = false }
}

async function update(s) {
  if (!confirm(`Update ${s.name} to AdGuard Home ${s.latest_version}? AdGuard restarts, briefly interrupting DNS on this server.`)) return
  updatingId.value = s.id
  try {
    const { data } = await api.post(`/updates/${s.id}/run`)
    msg.value = `${data.server_name}: ${data.message}`
    await load()
  } catch (e) {
    msg.value = `Update failed: ${e.response?.data?.detail || 'unknown error'}`
  } finally { updatingId.value = null }
}

async function reinstall(s) {
  const ok = confirm(
    `Reinstall AdGuard Home on ${s.name}?\n\n` +
    `This deletes the instance's own settings, query log and statistics on that host, ` +
    `then re-runs AdGuard's first-run setup. The control plane's records and settings are re-applied afterwards.`
  )
  if (!ok) return
  try {
    await api.post(`/servers/${s.id}/reinstall`)
    msg.value = `Reinstall started on ${s.name}; the host re-runs AdGuard's first-run setup.`
    await load()
  } catch (e) {
    msg.value = `Reinstall failed: ${e.response?.data?.detail || 'unknown error'}`
  }
}

function fmt(d) { return d ? new Date(d).toLocaleString() : '—' }

let unsubscribe = null
onMounted(() => {
  load()
  refreshSyncStatus()
  unsubscribe = onSyncSettled(load)
})
onBeforeUnmount(() => unsubscribe && unsubscribe())
</script>

<template>
  <div class="topbar">
    <h1>Servers</h1>
    <button v-if="auth.isEditor" class="btn btn-primary" @click="openCreate">+ Add server</button>
  </div>
  <div class="content">
    <div v-if="msg" class="alert alert-success" @click="msg = ''">{{ msg }}</div>
    <div class="card">
      <table>
        <thead><tr>
          <th style="cursor:pointer" @click="sortBy('status')">Status{{ sortArrow('status') }}</th>
          <th style="cursor:pointer" @click="sortBy('name')">Server{{ sortArrow('name') }}</th>
          <th style="cursor:pointer" @click="sortBy('zone')">Zone{{ sortArrow('zone') }}</th>
          <th>Host</th>
          <th style="cursor:pointer" @click="sortBy('version')">Version{{ sortArrow('version') }}</th>
          <th>Sync</th><th>Balancer</th><th>Manages</th><th>Last synced</th><th></th>
        </tr></thead>
        <tbody>
          <tr v-for="s in sortedServers" :key="s.id">
            <td><span class="badge" :class="s.status"><span class="dot"></span>{{ s.status }}</span></td>
            <td>
              <strong>{{ s.name }}</strong>
              <span v-if="!s.enabled" class="badge offline" style="margin-left:6px">disabled</span>
              <div class="muted mono">{{ s.url }}</div>
              <div v-if="roleState(s)" class="hint">
                <span class="badge" :class="roleClass(roleState(s).state)">{{ roleState(s).state }}</span>
                <span v-if="roleState(s).message" :style="roleState(s).state === 'error' ? 'color:var(--red)' : ''" style="margin-left:6px">{{ roleState(s).message }}</span>
              </div>
              <div v-if="s.last_error" class="hint" style="color:var(--red)">{{ s.last_error }}</div>
              <div v-if="testResult[s.id]" class="hint">
                <span v-if="testResult[s.id].loading">Testing…</span>
                <span v-else-if="testResult[s.id].ok" style="color:var(--green-dark)">✓ v{{ testResult[s.id].version }}, {{ testResult[s.id].rewrite_count }} rewrites</span>
                <span v-else style="color:var(--red)">✗ {{ testResult[s.id].error }}</span>
              </div>
            </td>
            <td><ZoneBadge :id="s.zone_id" :label="zoneName(s.zone_id)" /></td>
            <td>
              <template v-if="s.agent_id">
                <router-link to="/hosts" style="font-weight:600">{{ hostName(s) }}</router-link>
                <div class="hint">agent-managed · DNS :{{ s.dns_port ?? 53 }}<span v-if="s.expose_web_ui"> · UI on LAN</span></div>
              </template>
              <span v-else class="badge offline" title="Added by URL; managed over AdGuard's own API">direct</span>
            </td>
            <td>
              <span class="mono">{{ s.version || '—' }}</span>
              <router-link v-if="s.update_available" class="badge drift" style="margin-left:6px"
                 :title="`Update available: ${s.latest_version}`" to="/updates">↑ {{ s.latest_version }}</router-link>
              <span v-if="s.auto_update" class="badge global" style="margin-left:4px"
                    :title="s.install_method === 'docker' && !s.agent_id
                      ? 'Kept up to date by the on-box updater'
                      : 'Kept up to date by AdGuard Admin'">auto-update</span>
            </td>
            <td>
              <span v-if="serverActivity(s.id) === 'running'" class="badge syncing"><span class="spinner dark"></span>Syncing</span>
              <span v-else-if="serverActivity(s.id) === 'queued'" class="badge syncing">Queued</span>
              <span v-else-if="!s.enabled" class="badge offline" title="Sync is off for this server">Off</span>
              <span v-else-if="s.in_sync" class="badge synced">In sync</span>
              <span v-else class="badge drift" :title="s.last_error || 'Differs from what is defined here; the next sync repairs it'">Drift</span>
              <div v-if="s.unmanaged_rewrites?.length" class="hint">
                <a href="#" @click.prevent="openUnmanaged(s)"
                   title="Rewrites on the server that AdGuard Admin did not create">{{ s.unmanaged_rewrites.length }} unmanaged</a>
              </div>
            </td>
            <td>
              <template v-if="lbSummary(s)">
                <span v-if="lbSummary(s).drained" class="badge drained">drained</span>
                <span v-else-if="lbSummary(s).down && !lbSummary(s).up" class="badge down" title="Every balancer marks this server down">down</span>
                <span v-else-if="lbSummary(s).down" class="badge drift" :title="`${lbSummary(s).up} balancer(s) see it up, ${lbSummary(s).down} down`">partly down</span>
                <span v-else class="badge up">up</span>
                <div class="hint">{{ lbSummary(s).qps != null ? Number(lbSummary(s).qps).toFixed(1) + ' qps · ' : '' }}{{ lbSummary(s).balancers.map((b) => b.mode ? `${b.name} (${b.mode})` : b.name).join(', ') }}</div>
              </template>
              <span v-else class="muted">—</span>
            </td>
            <td>
              <span class="badges">
                <span class="badge global">records</span>
                <span v-if="s.manage_upstreams" class="badge global">DNS settings</span>
                <span v-if="s.manage_filtering" class="badge global">filtering</span>
                <span v-if="s.prune" class="badge drift" title="Mirror: also removes entries added by hand on the server">mirror</span>
              </span>
            </td>
            <td class="muted">{{ fmt(s.last_synced) }}</td>
            <td class="row-actions">
              <button class="btn btn-sm" @click="openUi(s)">Open UI</button>
              <ActionMenu>
                <button class="menu-item" @click="openUi(s)">Open UI (embedded)</button>
                <button class="menu-item" @click="openTab(s)">Open UI in new tab ↗</button>
                <button class="menu-item" @click="test(s)">Test connection</button>
                <template v-if="auth.isEditor">
                  <button class="menu-item" :disabled="busy(s) || !s.enabled" @click="sync(s)">
                    {{ busy(s) ? 'Syncing…' : 'Sync now' }}
                  </button>
                  <button v-if="s.unmanaged_rewrites?.length" class="menu-item" @click="openUnmanaged(s)">
                    Review {{ s.unmanaged_rewrites.length }} unmanaged rewrite{{ s.unmanaged_rewrites.length === 1 ? '' : 's' }}
                  </button>
                  <button class="menu-item" :disabled="!s.update_available || updatingId === s.id" @click="update(s)">
                    {{ updatingId === s.id ? 'Updating…' : (s.update_available ? `Update to ${s.latest_version}` : 'No update available') }}
                  </button>
                  <button v-if="auth.isAdmin" class="menu-item" @click="openCreds(s)">Show credentials</button>
                  <div class="menu-divider"></div>
                  <button class="menu-item" @click="openImport(s)">Import records</button>
                  <button class="menu-item" @click="openImportSettings(s)">Import DNS settings</button>
                  <button class="menu-item" @click="openImportFiltering(s)">Import filtering</button>
                  <div class="menu-divider"></div>
                  <button class="menu-item" @click="openEdit(s)">Edit</button>
                  <button v-if="auth.isAdmin && s.agent_id != null" class="menu-item danger" @click="reinstall(s)">Reinstall AdGuard (wipe)</button>
                  <button class="menu-item danger" @click="remove(s)">Delete</button>
                </template>
              </ActionMenu>
            </td>
          </tr>
          <tr v-if="!servers.length"><td colspan="10" class="empty">No servers yet. Add your AdGuard Home instances.</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <Modal v-if="showModal" :title="editing ? 'Edit server' : 'Add server'" @close="showModal = false">
    <div v-if="error" class="alert alert-error">{{ error }}</div>
    <div class="form-row">
      <label>Name</label>
      <input v-model="form.name" placeholder="pi-hole-iot" />
    </div>
    <div v-if="form.agent_id" class="alert alert-success" style="margin-bottom:14px">
      Managed by the agent on <strong>{{ hostName(editing) }}</strong>. The URL and credentials are owned by
      AdGuard Admin and reach the box over mutual TLS; what you change below is pushed to the host as soon as you save.
    </div>
    <div class="form-row">
      <label>URL</label>
      <input v-model="form.url" placeholder="http://10.0.0.2:3000" :disabled="!!form.agent_id" />
    </div>
    <div class="form-grid">
      <div class="form-row">
        <label>AdGuard username</label>
        <input v-model="form.username" autocomplete="off" :disabled="!!form.agent_id" />
      </div>
      <div class="form-row">
        <label>AdGuard password</label>
        <input v-model="form.password" type="password" autocomplete="new-password" :placeholder="editing ? 'unchanged' : ''" :disabled="!!form.agent_id" />
      </div>
    </div>
    <template v-if="form.agent_id">
      <div class="form-grid">
        <div class="form-row">
          <label>DNS port</label>
          <input v-model.number="form.dns_port" type="number" min="1" max="65535" />
          <div class="hint">Ignored while a balancer on the same host owns port 53 (AdGuard then listens on loopback :5335).</div>
        </div>
        <div class="form-row">
          <label>Web UI</label>
          <label class="checkbox-row" style="font-weight:400;margin-top:8px">
            <input type="checkbox" v-model="form.expose_web_ui" /> Expose AdGuard's web UI on the LAN
          </label>
          <div class="hint">Off keeps it on loopback; you still reach it through <strong>Open UI</strong> here.</div>
        </div>
      </div>
    </template>
    <div class="form-row">
      <label>Zone</label>
      <select v-model="form.zone_id">
        <option :value="null">— Unzoned (global records only) —</option>
        <option v-for="z in zones" :key="z.id" :value="z.id">{{ z.name }}</option>
      </select>
    </div>
    <fieldset class="form-section">
      <legend>Sync</legend>
      <div class="form-row checkbox-row" style="margin-bottom:4px">
        <input type="checkbox" id="enabled" v-model="form.enabled" />
        <label for="enabled" style="margin:0">Keep this server in sync</label>
      </div>
      <div class="hint" style="margin-bottom:12px">Off: AdGuard Admin leaves the server alone entirely.</div>
      <template v-if="form.enabled">
        <label>What AdGuard Admin manages here</label>
        <div class="form-row checkbox-row" style="margin:6px 0 4px">
          <input type="checkbox" id="manage-records" checked disabled />
          <label for="manage-records" style="margin:0">DNS records (rewrites): always</label>
        </div>
        <div class="form-row checkbox-row" style="margin-bottom:4px">
          <input type="checkbox" id="manage-up" v-model="form.manage_upstreams" />
          <label for="manage-up" style="margin:0">DNS settings (upstreams &amp; forward zones)</label>
        </div>
        <div class="form-row checkbox-row" style="margin-bottom:12px">
          <input type="checkbox" id="manage-filtering" v-model="form.manage_filtering" />
          <label for="manage-filtering" style="margin:0">Filtering (blocklists, allowlists &amp; blocked services)</label>
        </div>
        <label>When something is removed in AdGuard Admin</label>
        <label class="radio-row" style="margin-top:6px">
          <input type="radio" name="prune" :value="false" v-model="form.prune" />
          <span>Remove only what AdGuard Admin added <span class="muted">(recommended)</span>
            <span class="hint" style="display:block">Entries created by hand on the server are left alone.</span></span>
        </label>
        <label class="radio-row">
          <input type="radio" name="prune" :value="true" v-model="form.prune" />
          <span>Mirror exactly
            <span class="hint" style="display:block">Also removes rewrites, lists and blocked services added by hand on the server.</span></span>
        </label>
      </template>
      <div class="hint" style="margin-bottom:10px">
        Saving anything here pushes it to the server within
        {{ syncSettings.push_delay_seconds ?? 1 }}s. Every {{ syncSettings.interval_seconds ?? 60 }}s a drift
        check also repairs edits made directly on the server.
      </div>
    </fieldset>
    <div class="form-row checkbox-row">
      <input type="checkbox" id="auto-update" v-model="form.auto_update" />
      <label for="auto-update" style="margin:0">Keep AdGuard Home up to date automatically</label>
    </div>
    <div class="form-row">
      <label>How AdGuard Home is installed here</label>
      <select v-model="form.install_method">
        <option :value="null">— Unknown —</option>
        <option value="docker">Docker container</option>
        <option value="bare_metal">Bare-metal (native install)</option>
      </select>
      <div class="hint">
        Decides who performs the upgrade. A bare-metal server is upgraded by this app over
        AdGuard's control API; a container is upgraded by the on-box updater, because a
        container can't replace its own image. See <router-link to="/updates">Updates</router-link>.
      </div>
    </div>
    <template v-if="!editing">
      <div class="form-row checkbox-row" style="margin-top:14px">
        <input type="checkbox" id="import-on-add" v-model="form.import_records" />
        <label for="import-on-add" style="margin:0">Import this server's existing DNS records on add</label>
      </div>
      <div class="form-row" v-if="form.import_records">
        <label>Import records as</label>
        <select v-model="form.import_scope">
          <option value="global">Global records (apply to all servers)</option>
          <option value="zone" :disabled="!form.zone_id">Records scoped to this server's zone</option>
        </select>
      </div>
      <div class="form-row checkbox-row">
        <input type="checkbox" id="import-settings-on-add" v-model="form.import_settings" />
        <label for="import-settings-on-add" style="margin:0">Import this server's existing DNS settings on add</label>
      </div>
      <div class="form-row" v-if="form.import_settings">
        <label>Import settings as</label>
        <select v-model="form.import_settings_scope">
          <option value="global">Global (apply to all servers)</option>
          <option value="zone" :disabled="!form.zone_id">Scoped to this server's zone</option>
          <option value="server">Scoped to this server only</option>
        </select>
        <div class="hint">Reads upstreams &amp; forward zones into the admin app. Duplicates are skipped.</div>
      </div>
      <div class="form-row checkbox-row">
        <input type="checkbox" id="import-filtering-on-add" v-model="form.import_filtering" />
        <label for="import-filtering-on-add" style="margin:0">Import this server's existing filtering on add</label>
      </div>
      <div class="form-row" v-if="form.import_filtering">
        <label>Import filtering as</label>
        <select v-model="form.import_filtering_scope">
          <option value="global">Global (apply to all servers)</option>
          <option value="zone" :disabled="!form.zone_id">Scoped to this server's zone</option>
          <option value="server">Scoped to this server only</option>
        </select>
        <div class="hint">Reads blocklists, allowlists &amp; blocked services into the admin app. Duplicates are skipped.</div>
      </div>
    </template>
    <template #footer>
      <button class="btn" @click="showModal = false">Cancel</button>
      <button class="btn btn-primary" @click="save">Save</button>
    </template>
  </Modal>

  <Modal v-if="importTarget" :title="`Import records from ${importTarget.name}`" @close="importTarget = null">
    <p class="muted" style="margin-top:0">Reads the server's current DNS rewrites into the admin app as records. Existing records (same domain, answer &amp; scope) are skipped.</p>
    <div class="form-row">
      <label>Import as</label>
      <select v-model="importScope">
        <option value="global">Global records (apply to all servers)</option>
        <option value="zone" :disabled="!importTarget.zone_id">Records scoped to this server's zone</option>
      </select>
      <div v-if="!importTarget.zone_id" class="hint">This server isn't in a zone, so only global import is available.</div>
    </div>
    <template #footer>
      <button class="btn" @click="importTarget = null">Cancel</button>
      <button class="btn btn-primary" :disabled="importing" @click="runImport">
        <span v-if="importing" class="spinner"></span><span>Import</span>
      </button>
    </template>
  </Modal>

  <Modal v-if="unmanagedTarget" :title="`Unmanaged rewrites on ${unmanagedTarget.name}`" @close="unmanagedTarget = null">
    <p class="muted" style="margin-top:0">
      These rewrites are on the server but are not defined in AdGuard Admin, and AdGuard Admin did not create
      them: they were made by hand on the server, or were left over from before AdGuard Admin tracked what it added.
      They are kept because this server is not set to mirror. To keep one, add it as a record, or import the server's records.
    </p>
    <pre class="log-box">{{ unmanagedTarget.unmanaged_rewrites.join('\n') }}</pre>
    <template #footer>
      <button class="btn" @click="unmanagedTarget = null">Close</button>
      <button v-if="auth.isEditor" class="btn btn-danger" :disabled="cleaning" @click="removeUnmanaged">
        <span v-if="cleaning" class="spinner"></span><span>Remove from server</span>
      </button>
    </template>
  </Modal>

  <div v-if="uiTarget" class="modal-overlay" @click.self="uiTarget = null">
    <div class="ui-frame-wrap">
      <div class="ui-frame-header">
        <strong>{{ uiTarget.name }}</strong>
        <span class="muted mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{ uiTarget.url }}</span>
        <div class="flex" style="gap:8px;margin-left:auto">
          <a class="btn btn-sm" :href="uiTarget.url" target="_blank" rel="noopener">Open in new tab ↗</a>
          <button class="btn btn-sm" @click="uiTarget = null">Close</button>
        </div>
      </div>
      <div v-if="uiError" class="alert alert-error" style="margin:12px">{{ uiError }}</div>
      <iframe
        v-else-if="uiSrc"
        :src="uiSrc"
        :sandbox="uiSandbox"
        referrerpolicy="no-referrer"
        class="ui-frame"
        title="AdGuard Home"
      ></iframe>
      <div v-else class="ui-frame" style="display:grid;place-items:center"><span class="muted">Starting session…</span></div>
      <div class="ui-frame-note muted">
        Proxied through AdGuard Admin with auto-login. If the panel stays blank, this instance’s UI
        couldn’t be embedded — use <strong>Open in new tab</strong>.
      </div>
    </div>
  </div>

  <Modal v-if="credsTarget" :title="`Credentials — ${credsTarget.name}`" @close="credsTarget = null">
    <p class="muted" style="margin-top:0">AdGuard Home login the admin app uses for this server. Open its UI at
      <a :href="creds?.url" target="_blank" rel="noopener">{{ creds?.url }}</a>.</p>
    <template v-if="creds">
      <div class="form-row">
        <label>Username</label>
        <div class="flex gap-between">
          <span class="mono">{{ creds.username || '— none set —' }}</span>
          <button v-if="creds.username" class="btn btn-sm" @click="copyCred(creds.username, 'user')">
            {{ credsCopied === 'user' ? 'Copied!' : 'Copy' }}
          </button>
        </div>
      </div>
      <div class="form-row">
        <label>Password</label>
        <div v-if="creds.has_password" class="flex gap-between">
          <span class="mono">{{ credsReveal ? creds.password : '••••••••••••' }}</span>
          <div class="flex" style="gap:6px">
            <button class="btn btn-sm" @click="credsReveal = !credsReveal">{{ credsReveal ? 'Hide' : 'Reveal' }}</button>
            <button class="btn btn-sm" @click="copyCred(creds.password, 'pass')">{{ credsCopied === 'pass' ? 'Copied!' : 'Copy' }}</button>
          </div>
        </div>
        <span v-else class="muted">No password stored for this server.</span>
      </div>
    </template>
    <div v-else-if="credsError" class="alert alert-error">{{ credsError }}</div>
    <div v-else class="muted">Loading…</div>
    <template #footer>
      <button class="btn btn-primary" @click="credsTarget = null">Close</button>
    </template>
  </Modal>

  <Modal v-if="settingsTarget" :title="`Import DNS settings from ${settingsTarget.name}`" @close="settingsTarget = null">
    <p class="muted" style="margin-top:0">Reads the server's upstream DNS config — general upstreams and per-domain forward zones — into the admin app. Existing entries (same scope &amp; target) are skipped.</p>
    <div class="form-row">
      <label>Import as</label>
      <select v-model="settingsScope">
        <option value="global">Global (apply to all servers)</option>
        <option value="zone" :disabled="!settingsTarget.zone_id">Scoped to this server's zone</option>
        <option value="server">Scoped to this server only</option>
      </select>
    </div>
    <template #footer>
      <button class="btn" @click="settingsTarget = null">Cancel</button>
      <button class="btn btn-primary" :disabled="importing" @click="runImportSettings">
        <span v-if="importing" class="spinner"></span><span>Import</span>
      </button>
    </template>
  </Modal>

  <Modal v-if="filteringTarget" :title="`Import filtering from ${filteringTarget.name}`" @close="filteringTarget = null">
    <p class="muted" style="margin-top:0">Reads the server's blocklists, allowlists and blocked services into the admin app. Existing entries (same scope &amp; target) are skipped.</p>
    <div class="form-row">
      <label>Import as</label>
      <select v-model="filteringScope">
        <option value="global">Global (apply to all servers)</option>
        <option value="zone" :disabled="!filteringTarget.zone_id">Scoped to this server's zone</option>
        <option value="server">Scoped to this server only</option>
      </select>
    </div>
    <template #footer>
      <button class="btn" @click="filteringTarget = null">Cancel</button>
      <button class="btn btn-primary" :disabled="importing" @click="runImportFiltering">
        <span v-if="importing" class="spinner"></span><span>Import</span>
      </button>
    </template>
  </Modal>
</template>
