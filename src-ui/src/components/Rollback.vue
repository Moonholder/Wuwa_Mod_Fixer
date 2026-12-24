<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { useI18n } from 'vue-i18n'
import { useFixStore } from '../stores/fix'
import { useSettingsStore } from '../stores/settings'
import { useAppStore } from '../stores/app'
import { formatIpcError } from '../utils/errorFormat'
import { formatBackupBytes, formatGroupKey } from '../utils/backupFormat'
import type {
  BackupGroupPayload,
  PackageBackupSummaryPayload,
  PackageRollbackResultPayload,
  RollbackOverviewPayload,
} from '../types/ipc'
import RollbackPackageList from './rollback/RollbackPackageList.vue'
import RollbackSessionList from './rollback/RollbackSessionList.vue'
import RollbackAdvancedPanel from './rollback/RollbackAdvancedPanel.vue'

defineEmits<{
  back: []
}>()

const fix = useFixStore()
const settings = useSettingsStore()
const app = useAppStore()
const { t } = useI18n()

const backups = ref<BackupGroupPayload[]>([])
const packageBackups = ref<PackageBackupSummaryPayload[]>([])
const viewMode = ref<'package' | 'session'>('session')
const selectedPackageGroup = ref<Record<string, string>>({})
const pendingPackageRollback = ref<string | null>(null)
const pendingRollback = ref<string | null>(null)
const loading = ref(false)
const rollingBack = ref(false)
const searchQuery = ref('')
const backupSizeBytes = ref(0)
const backupCount = ref(0)
const cleanLoading = ref(false)
let scanGeneration = 0

const backupSizeText = computed(() =>
  backupCount.value === 0 ? '' : formatBackupBytes(backupSizeBytes.value)
)

const isBusy = computed(() => loading.value || rollingBack.value || cleanLoading.value)

const filteredPackageBackups = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return packageBackups.value
  return packageBackups.value.filter(
    (pkg) =>
      pkg.display_name.toLowerCase().includes(q) ||
      pkg.package_root.toLowerCase().includes(q) ||
      pkg.groups.some(
        (g) =>
          formatGroupKey(g.group_key).toLowerCase().includes(q) ||
          g.files.some((f) => (f?.original_path ?? '').toLowerCase().includes(q))
      )
  )
})

const filteredBackups = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return backups.value
  return backups.value.filter(
    (g) =>
      formatGroupKey(g.group_key).toLowerCase().includes(q) ||
      g.group_key.toLowerCase().includes(q) ||
      g.files.some((f) => (f?.original_path ?? '').toLowerCase().includes(q))
  )
})

const showSearch = computed(
  () => packageBackups.value.length > 3 || backups.value.length > 3 || searchQuery.value.length > 0
)

function setViewMode(mode: 'package' | 'session') {
  if (rollingBack.value) return
  pendingRollback.value = null
  pendingPackageRollback.value = null
  viewMode.value = mode
}

function normalizePathKey(p: string): string {
  return p.replace(/[\\/]+/g, '/').toLowerCase()
}

function syncViewMode(autoSelectView: boolean) {
  if (autoSelectView) {
    viewMode.value = packageBackups.value.length > 1 ? 'package' : 'session'
  } else if (viewMode.value === 'package' && packageBackups.value.length === 0 && backups.value.length > 0) {
    viewMode.value = 'session'
  } else if (packageBackups.value.length === 0 && backups.value.length === 0) {
    viewMode.value = 'session'
  }
}

async function refreshBackups(autoSelectView = false) {
  pendingRollback.value = null
  pendingPackageRollback.value = null
  const gen = ++scanGeneration
  const targetFolder = settings.last_folder
  if (!targetFolder) {
    backups.value = []
    packageBackups.value = []
    selectedPackageGroup.value = {}
    backupSizeBytes.value = 0
    backupCount.value = 0
    searchQuery.value = ''
    return
  }
  loading.value = true
  try {
    const overview = await invoke<RollbackOverviewPayload>('scan_rollback_overview', {
      path: targetFolder,
    })
    if (gen !== scanGeneration) return

    backups.value = Array.isArray(overview?.groups)
      ? [...overview.groups].sort((a, b) => (b.group_key || '').localeCompare(a.group_key || ''))
      : []
    packageBackups.value = Array.isArray(overview?.packages) ? overview.packages : []
    backupCount.value = overview?.total_backup_files ?? 0
    backupSizeBytes.value = overview?.total_size_bytes ?? 0

    // Preserve user-selected group_key per package if that backup point still exists.
    const nextSelected: Record<string, string> = {}
    for (const pkg of packageBackups.value) {
      const prevKey = selectedPackageGroup.value[pkg.package_root]
      const stillValid = prevKey && pkg.groups.some((g) => g.group_key === prevKey)
      nextSelected[pkg.package_root] = stillValid ? prevKey : pkg.latest_group_key
    }
    selectedPackageGroup.value = nextSelected
    syncViewMode(autoSelectView)
  } catch {
    if (gen !== scanGeneration) return
    backups.value = []
    packageBackups.value = []
    backupSizeBytes.value = 0
    backupCount.value = 0
  } finally {
    if (gen === scanGeneration) {
      loading.value = false
    }
  }
}

function selectPackageGroup(packageRoot: string, groupKey: string) {
  selectedPackageGroup.value = { ...selectedPackageGroup.value, [packageRoot]: groupKey }
}

function applyPackageRollbackDelta(
  pkg: PackageBackupSummaryPayload,
  result: PackageRollbackResultPayload
) {
  const pkgRootKey = normalizePathKey(pkg.package_root)
  const targetKey = result.rolled_back_group_key

  // Collect exact (group_key, original_path) entries removed from this package.
  const removedByGroup = new Map<string, Set<string>>()
  for (const g of pkg.groups) {
    if (g.group_key >= targetKey) {
      const set = removedByGroup.get(g.group_key) ?? new Set<string>()
      for (const f of g.files) {
        set.add(normalizePathKey(f.original_path))
      }
      removedByGroup.set(g.group_key, set)
    }
  }

  // Update package list in place without rescanning the parent Mods folder.
  if (result.remaining_package) {
    const updatedPkg = result.remaining_package
    packageBackups.value = packageBackups.value.map((item) =>
      normalizePathKey(item.package_root) === pkgRootKey ? updatedPkg : item
    )
    selectedPackageGroup.value = {
      ...selectedPackageGroup.value,
      [updatedPkg.package_root]: updatedPkg.latest_group_key,
    }
  } else {
    packageBackups.value = packageBackups.value.filter(
      (item) => normalizePathKey(item.package_root) !== pkgRootKey
    )
    const nextSelected = { ...selectedPackageGroup.value }
    delete nextSelected[pkg.package_root]
    selectedPackageGroup.value = nextSelected
  }

  // Update session view incrementally.
  const nextBackups: BackupGroupPayload[] = []
  for (const g of backups.value) {
    const removedPaths = removedByGroup.get(g.group_key)
    if (!removedPaths) {
      nextBackups.push(g)
      continue
    }
    const remainingFiles = g.files.filter((f) => !removedPaths.has(normalizePathKey(f.original_path)))
    if (remainingFiles.length > 0) {
      nextBackups.push({ ...g, files: remainingFiles })
    }
  }
  backups.value = nextBackups

  backupCount.value = Math.max(0, backupCount.value - result.removed_backup_files)
  backupSizeBytes.value = Math.max(0, backupSizeBytes.value - result.freed_bytes)
  syncViewMode(false)
}

async function executeRollback(groupKey: string) {
  if (!settings.last_folder || rollingBack.value) return
  const targetKey = groupKey === '__RESTORE_ALL__' && backups.value.length > 0
    ? backups.value[backups.value.length - 1].group_key
    : groupKey

  rollingBack.value = true
  try {
    pendingRollback.value = null
    fix.pushLog('INFO', `<< Reverting state to ${targetKey} ...`)
    await invoke('do_rollback', { path: settings.last_folder, groupKey: targetKey })
    fix.pushLog('INFO', '[OK] Rollback success.')
    app.showToast(t('rollback.restore_success') || 'Rollback completed!', 'success')
    await refreshBackups(false)
  } catch (e) {
    const msg = formatIpcError(e)
    fix.pushLog('ERROR', `[ERR] Rollback failed: ${msg}`)
    app.showToast(`${t('rollback.restore_failed') || 'Rollback failed'}: ${msg}`, 'error')
  } finally {
    rollingBack.value = false
  }
}

async function executePackageRollback(pkg: PackageBackupSummaryPayload) {
  if (!settings.last_folder || rollingBack.value) return
  const targetKey = selectedPackageGroup.value[pkg.package_root] || pkg.latest_group_key
  rollingBack.value = true
  try {
    pendingPackageRollback.value = null
    fix.pushLog('INFO', `<< Reverting package ${pkg.display_name} to ${targetKey} ...`)
    const result = await invoke<PackageRollbackResultPayload>('rollback_package', {
      path: settings.last_folder,
      packageRoot: pkg.package_root,
      groupKey: targetKey,
    })
    fix.pushLog('INFO', `[OK] Package rollback success: ${pkg.display_name}`)
    app.showToast(t('rollback.restore_package_success', { name: pkg.display_name }) || `Restored ${pkg.display_name}`, 'success')
    applyPackageRollbackDelta(pkg, result)
  } catch (e) {
    const msg = formatIpcError(e)
    fix.pushLog('ERROR', `[ERR] Package rollback failed (${pkg.display_name}): ${msg}`)
    app.showToast(`${t('rollback.restore_failed') || 'Rollback failed'}: ${msg}`, 'error')
  } finally {
    rollingBack.value = false
  }
}

async function executeCleanBackups() {
  if (!settings.last_folder) return
  cleanLoading.value = true
  try {
    await invoke('clean_backups', { path: settings.last_folder })
    app.showToast(t('rollback.clean_success') || 'Backup files cleaned successfully!', 'success')
    backups.value = []
    packageBackups.value = []
    selectedPackageGroup.value = {}
    backupCount.value = 0
    backupSizeBytes.value = 0
    syncViewMode(false)
  } catch (e) {
    app.showToast(`Clean failed: ${formatIpcError(e)}`, 'error')
  } finally {
    cleanLoading.value = false
  }
}

watch(
  () => settings.last_folder,
  () => {
    searchQuery.value = ''
    refreshBackups(true)
  },
  { immediate: true }
)
</script>

<template>
  <div class="h-full flex-1 min-h-0 flex flex-col bg-white dark:bg-zinc-900/50 relative select-none rounded-t-none rounded-b-xl overflow-hidden">
    <!-- Toolbar -->
    <div class="px-3.5 py-2.5 border-b border-zinc-200/80 dark:border-white/[0.06] flex flex-wrap items-center justify-between bg-zinc-50/90 dark:bg-[#13161e]/90 shrink-0 gap-2">
      <div class="flex items-center gap-2 min-w-0">
        <button @click="refreshBackups(false)" class="px-2.5 py-1.5 bg-white dark:bg-[#1c202a] border border-zinc-200/80 dark:border-white/[0.08] hover:bg-zinc-50 dark:hover:bg-[#232836] text-zinc-700 dark:text-zinc-200 rounded-lg text-[11px] font-medium transition-all flex items-center gap-1.5 shadow-sm active:scale-[0.98] shrink-0" :disabled="isBusy">
          <svg class="w-3.5 h-3.5" :class="{'animate-spin': loading}" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15"></path></svg>
          {{ $t('rollback.refresh') || 'Refresh' }}
        </button>

        <div v-if="packageBackups.length > 0" class="inline-flex bg-zinc-200/60 dark:bg-[#0d0f15] p-0.5 rounded-lg border border-black/5 dark:border-white/[0.06]">
          <button
            @click="setViewMode('package')"
            :disabled="rollingBack"
            class="px-2.5 py-1 text-[11px] font-medium rounded-md transition-all whitespace-nowrap"
            :class="viewMode === 'package' ? 'bg-white dark:bg-[#222633] text-zinc-900 dark:text-zinc-100 shadow-sm ring-1 ring-black/5 dark:ring-white/[0.08]' : 'text-zinc-500 dark:text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200'"
          >
            {{ $t('rollback.view_by_package') }} ({{ packageBackups.length }})
          </button>
          <button
            @click="setViewMode('session')"
            :disabled="rollingBack"
            class="px-2.5 py-1 text-[11px] font-medium rounded-md transition-all whitespace-nowrap"
            :class="viewMode === 'session' ? 'bg-white dark:bg-[#222633] text-zinc-900 dark:text-zinc-100 shadow-sm ring-1 ring-black/5 dark:ring-white/[0.08]' : 'text-zinc-500 dark:text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200'"
          >
            {{ $t('rollback.view_by_session') }} ({{ backups.length }})
          </button>
        </div>
      </div>

      <!-- Backup volume info -->
      <div v-if="settings.last_folder && backupCount > 0" class="flex items-center gap-1.5 text-[11px] text-zinc-500 dark:text-zinc-400 select-none shrink-0">
        <svg class="w-3.5 h-3.5 opacity-70" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M5 8h14M5 8a2 2 0 110-4h14a2 2 0 110 4M5 8v10a2 2 0 002 2h10a2 2 0 002-2V8m-9 4h4"/></svg>
        <span class="font-mono text-zinc-700 dark:text-zinc-300 font-semibold">{{ backupSizeText }}</span>
      </div>
    </div>

    <!-- Search Bar (when list is large) -->
    <div v-if="showSearch" class="px-3.5 py-2 border-b border-zinc-200/70 dark:border-white/[0.05] bg-zinc-50/50 dark:bg-[#11141c]/80 shrink-0">
      <div class="relative flex items-center">
        <svg class="w-3.5 h-3.5 text-zinc-400 absolute left-2.5 pointer-events-none" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
        </svg>
        <input
          v-model="searchQuery"
          type="text"
          :placeholder="$t('rollback.search_placeholder')"
          class="w-full pl-8 pr-16 py-1.5 text-[11px] rounded-lg bg-white dark:bg-[#181b24] border border-zinc-200/80 dark:border-white/[0.08] text-zinc-800 dark:text-zinc-100 placeholder:text-zinc-400 dark:placeholder:text-zinc-500 transition-all focus:outline-none focus:border-sky-400 focus:ring-2 focus:ring-sky-500/20"
        />
        <div v-if="searchQuery" class="absolute right-2 flex items-center gap-1.5">
          <span class="font-mono text-[10px] text-zinc-500 dark:text-zinc-400">
            {{ viewMode === 'package' ? filteredPackageBackups.length : filteredBackups.length }}/{{ viewMode === 'package' ? packageBackups.length : backups.length }}
          </span>
          <button
            @click="searchQuery = ''"
            class="text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200"
            :aria-label="$t('common.cancel')"
          >
            <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>
      </div>
    </div>

    <!-- Backup List (keep mounted across refreshes to preserve scroll & avoid flicker) -->
    <div class="flex-1 overflow-y-auto p-3 min-h-0 bg-transparent transition-opacity duration-150" :class="{ 'opacity-65 pointer-events-none': loading && backups.length > 0 }">
      <div v-if="loading && backups.length === 0" class="text-center text-zinc-400 py-10 animate-pulse text-sm font-medium">{{ $t('rollback.scanning') || 'Scanning file histories...' }}</div>

      <div v-else-if="backups.length === 0" class="flex flex-col items-center justify-center h-full text-zinc-400">
        <svg class="w-12 h-12 mb-4 opacity-20" fill="currentColor" viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"></path></svg>
        <span class="font-medium text-xs">{{ $t('rollback.no_backups') || 'No backup files (.BAK) found in target folder' }}</span>
      </div>

      <template v-else-if="viewMode === 'package' && packageBackups.length > 0">
        <div v-if="filteredPackageBackups.length === 0" class="text-center text-zinc-400 py-10 text-xs">
          {{ $t('rollback.no_search_match') }}
        </div>
        <RollbackPackageList
          v-else
          :packages="filteredPackageBackups"
          :selected-groups="selectedPackageGroup"
          :pending-package-root="pendingPackageRollback"
          :busy="isBusy"
          @select-group="selectPackageGroup"
          @request-rollback="pendingPackageRollback = $event"
          @confirm-rollback="executePackageRollback"
        />
      </template>

      <template v-else>
        <div v-if="filteredBackups.length === 0" class="text-center text-zinc-400 py-10 text-xs">
          {{ $t('rollback.no_search_match') }}
        </div>
        <RollbackSessionList
          v-else
          :groups="filteredBackups"
          :base-folder="settings.last_folder || ''"
          :pending-group-key="pendingRollback"
          :busy="isBusy"
          @request-rollback="pendingRollback = $event"
          @confirm-rollback="executeRollback"
        />
      </template>
    </div>

    <RollbackAdvancedPanel
      :backup-group-count="backups.length"
      :backup-file-count="backupCount"
      :pending-restore-all="pendingRollback === '__RESTORE_ALL__'"
      :clean-loading="cleanLoading"
      @request-restore-all="pendingRollback = '__RESTORE_ALL__'"
      @cancel-restore-all="pendingRollback = null"
      @confirm-restore-all="executeRollback('__RESTORE_ALL__')"
      @confirm-clean="executeCleanBackups"
    />
  </div>
</template>
