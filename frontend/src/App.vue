<script setup>
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuth } from './stores/auth'
import { theme, toggleTheme } from './theme'
import { syncActivity, dismissSummary } from './syncActivity'

const route = useRoute()
const router = useRouter()
const auth = useAuth()

const showShell = computed(() => route.name !== 'login' && auth.isAuthenticated)
const navOpen = ref(false)
// Close the mobile drawer on navigation.
watch(() => route.fullPath, () => { navOpen.value = false })

const nav = [
  { to: '/', label: 'Dashboard', icon: '▤' },
  { to: '/traffic', label: 'Traffic', icon: '∿' },
  { to: '/zones', label: 'Zones', icon: '◈' },
  { to: '/hosts', label: 'Hosts', icon: '▣' },
  { to: '/servers', label: 'Servers', icon: '⛁' },
  { to: '/load-balancers', label: 'Load Balancers', icon: '⇄' },
  { to: '/records', label: 'DNS Records', icon: '⚲' },
  { to: '/dns-settings', label: 'DNS Settings', icon: '⚙' },
  { to: '/filtering', label: 'Filtering', icon: '⛒' },
  { to: '/query-log', label: 'Query Log', icon: '☰' },
  { to: '/updates', label: 'Updates', icon: '⇧' },
]
const editorNav = [
  { to: '/provision', label: 'Provisioning', icon: '✦' },
]

// The "pushing changes" toast. Success fades on its own; a failure stays until
// dismissed, because it means a server did not get the change.
const syncToast = computed(() => {
  const s = syncActivity
  if (s.busy) {
    const n = (s.status?.running?.length || 0) + (s.status?.queued?.length || 0)
    return { kind: 'busy', text: n ? `Pushing changes to ${n} server${n === 1 ? '' : 's'}…` : 'Pushing changes…' }
  }
  const sum = s.summary
  if (!sum) return null
  if (sum.failed.length) {
    const first = sum.failed[0]
    const more = sum.failed.length > 1 ? ` (+${sum.failed.length - 1} more)` : ''
    return { kind: 'failed', text: `${sum.failed.length} of ${sum.count} server${sum.count === 1 ? '' : 's'} not fully updated — ${first.name}: ${first.error}${more}` }
  }
  return { kind: 'ok', text: `Changes pushed to ${sum.count} server${sum.count === 1 ? '' : 's'}` }
})
let fadeTimer = null
watch(() => syncActivity.summary, (sum) => {
  clearTimeout(fadeTimer)
  if (sum && !sum.failed.length) fadeTimer = setTimeout(dismissSummary, 4000)
})
function openFailed() {
  dismissSummary()
  router.push('/servers')
}

function logout() {
  auth.logout()
  router.push('/login')
}
</script>

<template>
  <div v-if="showShell" class="layout">
    <!-- Mobile top bar with hamburger -->
    <header class="mobile-topbar">
      <button class="hamburger" aria-label="Menu" @click="navOpen = !navOpen">☰</button>
      <img src="/icon.svg" class="brand-icon" alt="" />
      <span style="font-weight:700">AdGuard Admin</span>
    </header>
    <div v-if="navOpen" class="nav-overlay" @click="navOpen = false"></div>

    <aside class="sidebar" :class="{ open: navOpen }">
      <div class="brand">
        <img src="/icon.svg" class="brand-icon" alt="" />
        <span>AdGuard Admin</span>
      </div>
      <nav class="nav">
        <div class="section-label">Manage</div>
        <router-link v-for="item in nav" :key="item.to" :to="item.to">
          <span class="icon">{{ item.icon }}</span>{{ item.label }}
        </router-link>
        <template v-if="auth.isEditor">
          <router-link v-for="item in editorNav" :key="item.to" :to="item.to">
            <span class="icon">{{ item.icon }}</span>{{ item.label }}
          </router-link>
        </template>
        <template v-if="auth.isAdmin">
          <div class="section-label">Administration</div>
          <router-link to="/users"><span class="icon">⚇</span>Users</router-link>
        </template>
      </nav>
      <div class="sidebar-footer">
        <div class="flex gap-between">
          <div>
            <div class="user">{{ auth.user?.username }}</div>
            <div class="role">{{ auth.user?.role }}</div>
          </div>
          <div class="flex" style="gap:6px">
            <button class="btn btn-sm btn-icon" :title="theme === 'dark' ? 'Light mode' : 'Dark mode'" @click="toggleTheme">
              {{ theme === 'dark' ? '☀' : '☾' }}
            </button>
            <button class="btn btn-sm" @click="logout">Sign out</button>
          </div>
        </div>
      </div>
    </aside>
    <div class="main">
      <router-view />
    </div>
    <div v-if="syncToast" class="sync-toast" :class="syncToast.kind" role="status" aria-live="polite">
      <span v-if="syncToast.kind === 'busy'" class="spinner dark"></span>
      <span v-else-if="syncToast.kind === 'ok'">✓</span>
      <span v-else>⚠</span>
      <span class="sync-toast-text" :title="syncToast.text">{{ syncToast.text }}</span>
      <button v-if="syncToast.kind === 'failed'" class="btn btn-sm" @click="openFailed">Servers</button>
      <button v-if="syncToast.kind !== 'busy'" class="btn btn-sm btn-icon" aria-label="Dismiss" @click="dismissSummary">×</button>
    </div>
  </div>
  <router-view v-else />
</template>
