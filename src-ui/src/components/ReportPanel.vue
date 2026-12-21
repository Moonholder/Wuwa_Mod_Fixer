<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { useFixStore } from '../stores/fix'
import { useEditorStore } from '../stores/editor'
import type { ModPackageReportPayload, ModPackageStatus } from '../types/ipc'

type PackageFilter = 'all' | 'changed' | 'issues' | 'skipped'

const emit = defineEmits<{
  (e: 'apply-preview'): void
  (e: 'verify-directory'): void
  (e: 'switch-console'): void
}>()

const fix = useFixStore()
const editor = useEditorStore()
const expandedPackages = ref<Record<string, boolean>>({})
const statusFilter = ref<PackageFilter>('all')
const searchQuery = ref('')

function hasIssue(pkg: ModPackageReportPayload): boolean {
  return pkg.status === 'failed' || pkg.status === 'partial_error' || pkg.diagnostics.length > 0
}

function isChanged(pkg: ModPackageReportPayload): boolean {
  return pkg.status === 'fixed' || pkg.status === 'preview_modified'
}

function isSkipped(pkg: ModPackageReportPayload): boolean {
  return pkg.status === 'skipped' || pkg.status === 'preview_clean'
}

function packagePriority(pkg: ModPackageReportPayload): number {
  if (hasIssue(pkg)) return 0
  if (isChanged(pkg)) return 1
  return 2
}

watch(
  () => fix.lastReport,
  (report) => {
    statusFilter.value = 'all'
    searchQuery.value = ''
    if (!report) {
      expandedPackages.value = {}
      return
    }
    const nextExpanded: Record<string, boolean> = {}
    for (const pkg of report.packages) {
      if (hasIssue(pkg)) {
        nextExpanded[pkg.root_dir] = true
      }
    }
    expandedPackages.value = nextExpanded
  },
  { immediate: true }
)

const sortedPackages = computed(() => {
  if (!fix.lastReport) return []
  return [...fix.lastReport.packages].sort((a, b) => {
    const pDiff = packagePriority(a) - packagePriority(b)
    if (pDiff !== 0) return pDiff
    return a.display_name.localeCompare(b.display_name)
  })
})

const filterCounts = computed(() => {
  const pkgs = fix.lastReport?.packages ?? []
  return {
    all: pkgs.length,
    changed: pkgs.filter(isChanged).length,
    issues: pkgs.filter(hasIssue).length,
    skipped: pkgs.filter(isSkipped).length,
  }
})

const filteredPackages = computed(() => {
  let list = sortedPackages.value
  if (statusFilter.value === 'changed') {
    list = list.filter(isChanged)
  } else if (statusFilter.value === 'issues') {
    list = list.filter(hasIssue)
  } else if (statusFilter.value === 'skipped') {
    list = list.filter(isSkipped)
  }
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return list
  return list.filter(
    (pkg) =>
      pkg.display_name.toLowerCase().includes(q) ||
      pkg.matched_characters.some((c) => c.toLowerCase().includes(q)) ||
      pkg.modified_inis.some((p) => p.toLowerCase().includes(q)) ||
      pkg.failed_inis.some((p) => p.toLowerCase().includes(q)) ||
      pkg.applied_fixers.some((f) => f.toLowerCase().includes(q))
  )
})

const allFilteredExpanded = computed(
  () => filteredPackages.value.length > 0 && filteredPackages.value.every((p) => !!expandedPackages.value[p.root_dir])
)

function toggleAllExpanded() {
  const target = !allFilteredExpanded.value
  const next = { ...expandedPackages.value }
  for (const pkg of filteredPackages.value) {
    next[pkg.root_dir] = target
  }
  expandedPackages.value = next
}

function togglePackage(rootDir: string) {
  expandedPackages.value = {
    ...expandedPackages.value,
    [rootDir]: !expandedPackages.value[rootDir],
  }
}

function relativeToPackage(fullPath: string, rootDir: string): string {
  const normFull = fullPath.replace(/\\/g, '/')
  const normRoot = rootDir.replace(/\\/g, '/').replace(/\/+$/, '')
  if (normRoot && normFull.toLowerCase().startsWith(normRoot.toLowerCase() + '/')) {
    return normFull.slice(normRoot.length + 1)
  }
  const parts = normFull.split('/')
  return parts[parts.length - 1] || fullPath
}

function statusBadgeClass(status: ModPackageStatus): string {
  switch (status) {
    case 'fixed':
    case 'preview_modified':
      return 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20'
    case 'partial_error':
      return 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/20'
    case 'failed':
      return 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20'
    default:
      return 'bg-zinc-500/10 text-zinc-500 dark:text-zinc-400 border-zinc-500/20'
  }
}

async function openPackageFolder(path: string) {
  try {
    await invoke('open_path', { path })
  } catch (e) {
    console.warn('Failed to open package path:', e)
  }
}
</script>

<template>
  <div class="flex-1 overflow-y-auto p-4 space-y-4 min-h-0 font-sans select-none">
    <!-- Live Running / Verifying State (when no previous report is shown yet) -->
    <div
      v-if="(fix.running || fix.isVerifying) && !fix.lastReport && !fix.lastVerifyReport"
      class="h-full flex flex-col items-center justify-center text-center text-zinc-500 dark:text-zinc-400 px-6 py-10 space-y-3"
    >
      <div class="w-9 h-9 rounded-full border-2 border-sky-500/25 border-t-sky-500 animate-spin" />
      <div class="text-xs font-semibold text-zinc-700 dark:text-zinc-200">
        {{ fix.isVerifying ? $t('app.verifying') : fix.activeStage || $t('app.fixing') }}
      </div>
      <div v-if="fix.running && fix.progress.total > 0" class="text-[11px] font-mono text-zinc-400">
        {{ fix.progress.current }} / {{ fix.progress.total }} ({{ fix.progressPct }}%)
      </div>
      <button
        @click="emit('switch-console')"
        class="px-3 py-1 rounded-lg border border-zinc-200 dark:border-white/10 text-[11px] font-medium hover:bg-zinc-100 dark:hover:bg-white/5 transition-colors"
      >
        {{ $t('workbench.view_live_console') }}
      </button>
    </div>

    <!-- Empty State -->
    <div
      v-else-if="!fix.lastReport && !fix.lastVerifyReport"
      class="h-full flex flex-col items-center justify-center text-center text-zinc-400 dark:text-zinc-500 px-6 py-10"
    >
      <svg class="w-10 h-10 mb-3 opacity-35" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M9 17v-2m3 2v-4m3 4v-6m2 10H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
      </svg>
      <div class="text-xs font-semibold text-zinc-500 dark:text-zinc-400">
        {{ $t('workbench.empty_title') }}
      </div>
      <div class="text-[11px] mt-1 max-w-sm leading-relaxed opacity-80">
        {{ $t('workbench.empty_desc') }}
      </div>
    </div>

    <!-- Static Verify Report (placed at top so post-fix verification stays immediately visible) -->
    <template v-if="fix.lastVerifyReport">
      <div class="p-3.5 rounded-xl border border-zinc-200/80 dark:border-white/5 bg-white/70 dark:bg-[#101115]/70 space-y-2.5">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="text-xs font-bold text-zinc-800 dark:text-zinc-100 flex items-center gap-2">
            <span
              class="w-2 h-2 rounded-full"
              :class="fix.lastVerifyReport.files_with_errors > 0 ? 'bg-rose-500' : fix.lastVerifyReport.files_with_warnings > 0 ? 'bg-amber-500' : 'bg-emerald-500'"
            />
            {{ $t('workbench.verify_title') }}
          </div>
          <div class="flex items-center gap-2">
            <div class="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
              {{ $t('workbench.verify_summary', {
                total: fix.lastVerifyReport.total_files,
                clean: fix.lastVerifyReport.clean_files,
                errors: fix.lastVerifyReport.files_with_errors,
                warnings: fix.lastVerifyReport.files_with_warnings
              }) }}
            </div>
            <button
              @click="fix.clearVerifyReport()"
              class="p-1 rounded hover:bg-zinc-200/70 dark:hover:bg-zinc-800 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
              :title="$t('common.cancel')"
            >
              <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2">
                <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" />
              </svg>
            </button>
          </div>
        </div>

        <div
          v-if="fix.lastVerifyReport.files_with_errors === 0 && fix.lastVerifyReport.files_with_warnings === 0"
          class="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-600 dark:text-emerald-300 text-xs font-medium"
        >
          {{ $t('workbench.verify_all_clean') }}
        </div>

        <div v-else class="space-y-2">
          <div
            v-for="file in fix.lastVerifyReport.files.filter(f => f.diagnostics.length > 0)"
            :key="file.path"
            class="p-2.5 rounded-lg bg-zinc-50 dark:bg-[#08090d] border border-zinc-200/70 dark:border-white/5 space-y-1.5"
          >
            <button
              @click="editor.openWorkbench({ packageOrFilePath: file.path, tab: 'code', focusFile: file.path, line: 1 })"
              class="text-left text-[11px] font-mono font-semibold text-zinc-700 dark:text-zinc-200 hover:text-sky-600 dark:hover:text-sky-400 break-all cursor-pointer"
            >
              {{ file.path }}
            </button>
            <button
              v-for="(diag, idx) in file.diagnostics"
              :key="idx"
              @click="editor.openWorkbench({ packageOrFilePath: file.path, tab: 'code', focusFile: file.path, line: diag.line ?? 1 })"
              class="block w-full text-left text-[10.5px] font-mono hover:underline cursor-pointer"
              :class="diag.severity === 'error' ? 'text-rose-500' : 'text-amber-500'"
            >
              [{{ diag.severity.toUpperCase() }}]
              <span v-if="diag.line" class="text-sky-600 dark:text-sky-400">L{{ diag.line }} </span>
              {{ diag.code }}<span v-if="diag.section"> [{{ diag.section }}]</span>: {{ diag.message }}
            </button>
          </div>
        </div>
      </div>
    </template>

    <!-- Structured Fix / Preview Report -->
    <template v-if="fix.lastReport">
      <div
        class="p-3.5 rounded-xl border transition-colors"
        :class="
          fix.lastReport.dry_run
            ? 'bg-sky-500/[0.06] border-sky-400/30 dark:border-sky-500/25'
            : 'bg-emerald-500/[0.06] border-emerald-400/30 dark:border-emerald-500/25'
        "
      >
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2">
            <span
              class="px-2 py-0.5 rounded-md text-[10.5px] font-bold uppercase tracking-wider border"
              :class="
                fix.lastReport.dry_run
                  ? 'bg-sky-500/15 text-sky-600 dark:text-sky-300 border-sky-500/25'
                  : 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border-emerald-500/25'
              "
            >
              {{ fix.lastReport.dry_run ? $t('workbench.mode_preview') : $t('workbench.mode_execute') }}
            </span>
            <span
              v-if="fix.lastReport.cancelled"
              class="px-2 py-0.5 rounded-md text-[10px] font-bold uppercase border bg-amber-500/15 text-amber-600 dark:text-amber-300 border-amber-500/25"
            >
              {{ $t('workbench.cancelled_badge') }}
            </span>
            <span class="text-[11px] font-mono text-zinc-500 dark:text-zinc-400">
              {{ fix.lastReport.summary.elapsed_ms }}ms
            </span>
          </div>

          <div class="flex items-center gap-2">
            <button
              v-if="fix.lastReport.dry_run && fix.lastReport.summary.success_count > 0 && !fix.running"
              @click="emit('apply-preview')"
              class="px-3 py-1.5 rounded-lg bg-[#0066ff] dark:bg-[#0a84ff] hover:bg-blue-500 text-white text-[11px] font-semibold shadow-sm active:scale-[0.98] transition-all flex items-center gap-1.5"
            >
              <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2.5">
                <path stroke-linecap="round" stroke-linejoin="round" d="M5 13l4 4L19 7" />
              </svg>
              {{ $t('workbench.apply_preview') }}
            </button>
            <button
              v-else-if="!fix.lastReport.dry_run && !fix.running"
              @click="emit('verify-directory')"
              :disabled="fix.isVerifying"
              class="px-2.5 py-1 rounded-lg border border-zinc-200/80 dark:border-white/10 bg-white/80 dark:bg-[#1a1c24] hover:bg-zinc-100 dark:hover:bg-[#232631] text-zinc-700 dark:text-zinc-200 text-[11px] font-semibold transition-all disabled:opacity-50"
            >
              {{ fix.isVerifying ? $t('app.verifying') : $t('workbench.run_verify') }}
            </button>
          </div>
        </div>

        <div class="grid grid-cols-4 gap-2 mt-3 text-center">
          <div class="p-2 rounded-lg bg-white/70 dark:bg-[#0b0c11]/70 border border-zinc-200/70 dark:border-white/5">
            <div class="text-[10px] text-zinc-400">{{ $t('workbench.stat_total') }}</div>
            <div class="text-sm font-bold font-mono text-zinc-800 dark:text-zinc-100">{{ fix.lastReport.summary.total_files }}</div>
          </div>
          <div class="p-2 rounded-lg bg-white/70 dark:bg-[#0b0c11]/70 border border-zinc-200/70 dark:border-white/5">
            <div class="text-[10px] text-emerald-500">{{ fix.lastReport.dry_run ? $t('workbench.stat_would_fix') : $t('workbench.stat_fixed') }}</div>
            <div class="text-sm font-bold font-mono text-emerald-600 dark:text-emerald-400">{{ fix.lastReport.summary.success_count }}</div>
          </div>
          <div class="p-2 rounded-lg bg-white/70 dark:bg-[#0b0c11]/70 border border-zinc-200/70 dark:border-white/5">
            <div class="text-[10px] text-zinc-400">{{ $t('workbench.stat_skipped') }}</div>
            <div class="text-sm font-bold font-mono text-zinc-500 dark:text-zinc-400">{{ fix.lastReport.summary.skipped_count }}</div>
          </div>
          <div class="p-2 rounded-lg bg-white/70 dark:bg-[#0b0c11]/70 border border-zinc-200/70 dark:border-white/5">
            <div class="text-[10px] text-rose-500">{{ $t('workbench.stat_failed') }}</div>
            <div class="text-sm font-bold font-mono text-rose-600 dark:text-rose-400">{{ fix.lastReport.summary.failure_count }}</div>
          </div>
        </div>
      </div>

      <!-- Filter & Search Controls -->
      <div v-if="fix.lastReport.packages.length > 0" class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex flex-wrap items-center gap-1.5">
          <button
            @click="statusFilter = 'all'"
            class="px-2 py-1 rounded-md text-[10.5px] font-semibold border transition-colors"
            :class="statusFilter === 'all' ? 'bg-zinc-900 dark:bg-white text-white dark:text-zinc-900 border-transparent' : 'bg-white/60 dark:bg-[#101115]/60 text-zinc-600 dark:text-zinc-400 border-zinc-200/80 dark:border-white/10 hover:text-zinc-900 dark:hover:text-zinc-200'"
          >
            {{ $t('workbench.filter_all') }} ({{ filterCounts.all }})
          </button>
          <button
            v-if="filterCounts.changed > 0"
            @click="statusFilter = 'changed'"
            class="px-2 py-1 rounded-md text-[10.5px] font-semibold border transition-colors"
            :class="statusFilter === 'changed' ? 'bg-emerald-600 text-white border-transparent' : 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/20'"
          >
            {{ fix.lastReport.dry_run ? $t('workbench.stat_would_fix') : $t('workbench.filter_changed') }} ({{ filterCounts.changed }})
          </button>
          <button
            v-if="filterCounts.issues > 0"
            @click="statusFilter = 'issues'"
            class="px-2 py-1 rounded-md text-[10.5px] font-semibold border transition-colors"
            :class="statusFilter === 'issues' ? 'bg-rose-600 text-white border-transparent' : 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/20'"
          >
            {{ $t('workbench.filter_issues') }} ({{ filterCounts.issues }})
          </button>
          <button
            v-if="filterCounts.skipped > 0"
            @click="statusFilter = 'skipped'"
            class="px-2 py-1 rounded-md text-[10.5px] font-semibold border transition-colors"
            :class="statusFilter === 'skipped' ? 'bg-zinc-700 text-white border-transparent' : 'bg-zinc-500/10 text-zinc-500 dark:text-zinc-400 border-zinc-500/20'"
          >
            {{ $t('workbench.filter_skipped') }} ({{ filterCounts.skipped }})
          </button>
        </div>

        <div class="flex items-center gap-2 ml-auto">
          <div v-if="fix.lastReport.packages.length > 3" class="relative">
            <input
              v-model="searchQuery"
              type="text"
              :placeholder="$t('workbench.search_placeholder')"
              class="w-40 sm:w-48 pl-2.5 pr-6 py-1 text-[11px] rounded-md bg-white/80 dark:bg-[#101115] border border-zinc-200/80 dark:border-white/10 text-zinc-800 dark:text-zinc-100 placeholder:text-zinc-400 focus:outline-none focus:border-sky-400"
            />
            <button
              v-if="searchQuery"
              @click="searchQuery = ''"
              class="absolute right-1.5 top-1/2 -translate-y-1/2 text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-200"
            >
              <svg class="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M6 18L18 6M6 6l12 12" />
              </svg>
            </button>
          </div>
          <button
            v-if="filteredPackages.length > 1"
            @click="toggleAllExpanded"
            class="px-2 py-1 rounded-md text-[10.5px] font-medium border border-zinc-200/80 dark:border-white/10 bg-white/70 dark:bg-[#101115] text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-white/5"
          >
            {{ allFilteredExpanded ? $t('workbench.collapse_all') : $t('workbench.expand_all') }}
          </button>
        </div>
      </div>

      <!-- Per-Package Cards -->
      <div class="space-y-2.5">
        <div
          v-if="filteredPackages.length === 0 && fix.lastReport.packages.length > 0"
          class="text-center text-xs text-zinc-400 py-8"
        >
          {{ $t('workbench.no_filter_match') }}
        </div>
        <div
          v-for="pkg in filteredPackages"
          :key="pkg.root_dir"
          class="rounded-xl border border-zinc-200/80 dark:border-white/5 bg-white/70 dark:bg-[#101115]/70 overflow-hidden"
        >
          <div
            @click="togglePackage(pkg.root_dir)"
            class="px-3.5 py-2.5 flex items-center justify-between gap-2 cursor-pointer hover:bg-zinc-50 dark:hover:bg-white/[0.03] transition-colors"
          >
            <div class="flex items-center gap-2 min-w-0">
              <svg
                class="w-3.5 h-3.5 text-zinc-400 shrink-0 transition-transform duration-150"
                :class="{ 'rotate-90': expandedPackages[pkg.root_dir] }"
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
                stroke-width="2.5"
              >
                <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7" />
              </svg>
              <span
                class="px-1.5 py-0.5 rounded text-[10px] font-bold uppercase border shrink-0"
                :class="statusBadgeClass(pkg.status)"
              >
                {{ $t(`workbench.pkg_status_${pkg.status}`) }}
              </span>
              <span class="text-xs font-semibold text-zinc-800 dark:text-zinc-100 truncate select-text" :title="pkg.root_dir">
                {{ pkg.display_name }}
              </span>
            </div>

            <div class="flex items-center gap-2 shrink-0 text-[10.5px] font-mono text-zinc-500 dark:text-zinc-400">
              <span
                v-for="ch in pkg.matched_characters"
                :key="ch"
                class="px-1.5 py-0.5 rounded bg-sky-500/10 text-sky-600 dark:text-sky-300 border border-sky-500/20 font-semibold"
              >
                {{ ch }}
              </span>
              <span>{{ pkg.modified_inis.length }} INI</span>
              <span v-if="pkg.asset_changes.length > 0">{{ pkg.asset_changes.length }} AST</span>
              <button
                @click.stop="editor.openWorkbench({ packageOrFilePath: pkg.root_dir, tab: 'visual' })"
                :title="$t('editor.inspect_package_hint')"
                class="px-2 py-0.5 rounded-md border border-sky-500/30 bg-sky-500/10 hover:bg-sky-500/20 text-sky-600 dark:text-sky-300 text-[10px] font-sans font-semibold cursor-pointer transition-colors"
              >
                {{ $t('editor.inspect_btn') }}
              </button>
              <button
                @click.stop="openPackageFolder(pkg.root_dir)"
                :title="$t('slot.open_folder_hint')"
                class="p-1 rounded hover:bg-zinc-200/70 dark:hover:bg-zinc-800 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200"
              >
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
                </svg>
              </button>
            </div>
          </div>

          <div
            v-if="expandedPackages[pkg.root_dir]"
            class="px-3.5 pb-3 pt-2 border-t border-zinc-100 dark:border-white/5 space-y-2 text-[11px] bg-zinc-50/60 dark:bg-[#08090d]/70"
          >
            <div v-if="pkg.applied_fixers.length > 0" class="flex flex-wrap gap-1.5">
              <span class="text-zinc-400 font-semibold mr-1">{{ $t('workbench.applied_fixers') }}:</span>
              <span
                v-for="fx in pkg.applied_fixers"
                :key="fx"
                class="px-1.5 py-0.5 rounded bg-zinc-200/70 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300 font-mono text-[10px]"
              >
                {{ fx }}
              </span>
            </div>

            <div v-if="pkg.modified_inis.length > 0" class="space-y-1 font-mono text-[10.5px]">
              <div class="text-zinc-400 font-sans font-semibold">{{ $t('workbench.modified_inis') }}:</div>
              <div class="flex flex-wrap gap-1.5">
                <button
                  v-for="iniPath in pkg.modified_inis"
                  :key="iniPath"
                  @click="
                    editor.openWorkbench({
                      packageOrFilePath: pkg.root_dir,
                      tab: 'diff',
                      focusFile: iniPath,
                      diffMode: fix.lastReport?.dry_run ? 'dry_run_preview' : 'latest_backup',
                      backupGroupKey: fix.lastReport?.dry_run ? null : (fix.lastReport?.summary.session_ts || null),
                    })
                  "
                  class="px-1.5 py-0.5 rounded bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-700 dark:text-emerald-300 border border-emerald-500/20 hover:border-emerald-500/45 cursor-pointer transition-colors"
                  :title="`${iniPath} (${$t('editor.view_diff_hint')})`"
                >
                  {{ relativeToPackage(iniPath, pkg.root_dir) }}
                </button>
              </div>
            </div>

            <div v-if="pkg.failed_inis.length > 0" class="space-y-1 font-mono text-[10.5px]">
              <div class="text-rose-500 font-sans font-semibold">{{ $t('workbench.failed_inis') }}:</div>
              <div class="flex flex-wrap gap-1.5">
                <button
                  v-for="iniPath in pkg.failed_inis"
                  :key="iniPath"
                  @click="
                    editor.openWorkbench({
                      packageOrFilePath: pkg.root_dir,
                      tab: 'code',
                      focusFile: iniPath,
                    })
                  "
                  class="px-1.5 py-0.5 rounded bg-rose-500/10 hover:bg-rose-500/20 text-rose-600 dark:text-rose-300 border border-rose-500/20 hover:border-rose-500/45 cursor-pointer transition-colors"
                  :title="iniPath"
                >
                  {{ relativeToPackage(iniPath, pkg.root_dir) }}
                </button>
              </div>
            </div>

            <div v-if="pkg.asset_changes.length > 0" class="space-y-1 font-mono text-[10.5px]">
              <div class="text-zinc-400 font-sans font-semibold">{{ $t('workbench.asset_changes') }}:</div>
              <div v-for="asset in pkg.asset_changes" :key="asset.path" class="flex items-center gap-1.5 text-zinc-600 dark:text-zinc-300 break-all select-text">
                <span class="px-1 rounded text-[9.5px] uppercase font-bold" :class="asset.kind === 'created' ? 'bg-emerald-500/15 text-emerald-500' : 'bg-sky-500/15 text-sky-400'">
                  {{ asset.kind }}
                </span>
                <span>{{ asset.path }}</span>
              </div>
            </div>

            <div v-if="pkg.diagnostics.length > 0" class="space-y-1">
              <div
                v-for="(diag, dIdx) in pkg.diagnostics"
                :key="dIdx"
                @click="
                  diag.path &&
                    editor.openWorkbench({
                      packageOrFilePath: pkg.root_dir,
                      tab: 'code',
                      focusFile: diag.path,
                      line: diag.line ?? 1,
                    })
                "
                class="p-2 rounded-lg border text-[11px] font-mono select-text transition-colors"
                :class="[
                  diag.severity === 'error'
                    ? 'bg-rose-500/10 border-rose-500/25 text-rose-600 dark:text-rose-300'
                    : 'bg-amber-500/10 border-amber-500/25 text-amber-600 dark:text-amber-300',
                  diag.path ? 'cursor-pointer hover:brightness-110' : '',
                ]"
              >
                <span class="font-bold">[{{ diag.severity.toUpperCase() }}]</span>
                <span v-if="diag.line" class="ml-1 px-1 py-0.2 rounded bg-sky-500/20 text-sky-600 dark:text-sky-300 text-[9.5px]">
                  L{{ diag.line }}
                </span>
                {{ diag.code }}
                <span v-if="diag.section"> [{{ diag.section }}]</span>: {{ diag.message }}
              </div>
            </div>
          </div>
        </div>
      </div>
    </template>
  </div>
</template>
