<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { invoke } from '@tauri-apps/api/core'
import { useEditorStore } from '../../stores/editor'
import type { BackupGroupPayload, PackageBackupSummaryPayload } from '../../types/ipc'
import { formatGroupKey, splitPackageDisplayName } from '../../utils/backupFormat'
import BackupFileTree from './BackupFileTree.vue'

const editor = useEditorStore()

const props = defineProps<{
  packages: PackageBackupSummaryPayload[]
  selectedGroups: Record<string, string>
  pendingPackageRoot: string | null
  busy?: boolean
}>()

const emit = defineEmits<{
  'select-group': [packageRoot: string, groupKey: string]
  'request-rollback': [packageRoot: string | null]
  'confirm-rollback': [pkg: PackageBackupSummaryPayload]
}>()

const PAGE_SIZE = 80
const visibleCount = ref(PAGE_SIZE)
const expandedRoots = ref<Record<string, boolean>>({})

const visiblePackages = computed(() => props.packages.slice(0, visibleCount.value))
const remainingCount = computed(() => Math.max(0, props.packages.length - visibleCount.value))

watch(
  () => props.packages.length,
  (len) => {
    if (len <= PAGE_SIZE) {
      visibleCount.value = PAGE_SIZE
    }
  }
)

function toggleExpanded(packageRoot: string) {
  expandedRoots.value = {
    ...expandedRoots.value,
    [packageRoot]: !expandedRoots.value[packageRoot],
  }
}

function activeGroupKey(pkg: PackageBackupSummaryPayload): string {
  return props.selectedGroups[pkg.package_root] || pkg.latest_group_key
}

function activePackageGroup(pkg: PackageBackupSummaryPayload): BackupGroupPayload | undefined {
  const key = activeGroupKey(pkg)
  return pkg.groups.find((g) => g.group_key === key) || pkg.groups[0]
}

function isHistoricalSelected(pkg: PackageBackupSummaryPayload): boolean {
  return activeGroupKey(pkg) !== pkg.latest_group_key
}

function onSelectGroup(packageRoot: string, event: Event) {
  emit('select-group', packageRoot, (event.target as HTMLSelectElement).value)
}

function firstIniInActiveGroup(pkg: PackageBackupSummaryPayload): string | undefined {
  return activePackageGroup(pkg)?.files.find((f) =>
    f.original_path.toLowerCase().endsWith('.ini')
  )?.original_path
}

function compactFileLabel(pkg: PackageBackupSummaryPayload): string {
  const files = activePackageGroup(pkg)?.files ?? []
  if (files.length === 0) return ''
  const primary =
    files.find((f) => f.original_path.toLowerCase().endsWith('.ini')) || files[0]
  const parts = primary.original_path.split(/[\\/]/)
  const firstName = parts[parts.length - 1] || primary.original_path
  if (files.length === 1) return firstName
  return `${firstName} +${files.length - 1}`
}

function openDiffForFile(pkg: PackageBackupSummaryPayload, filePath: string) {
  editor.openWorkbench({
    packageOrFilePath: pkg.package_root,
    tab: 'diff',
    focusFile: filePath,
    diffMode: 'latest_backup',
    backupGroupKey: activeGroupKey(pkg),
  })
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
  <div class="space-y-1.5">
    <div
      v-for="pkg in visiblePackages"
      :key="pkg.package_root"
      class="bg-white dark:bg-[#161922]/90 rounded-lg border transition-colors duration-150 overflow-hidden"
      :class="
        pendingPackageRoot === pkg.package_root
          ? 'border-amber-400/80 dark:border-amber-500/50 ring-1 ring-amber-400/20'
          : 'border-zinc-200/80 dark:border-white/[0.07] hover:bg-zinc-50/60 dark:hover:bg-[#1a1e28] hover:border-zinc-300 dark:hover:border-white/[0.12]'
      "
    >
      <div class="px-3 py-2 flex flex-col gap-1.5">
        <!-- Row 1: Full-width uniform single-line title + quiet folder icon -->
        <div class="flex items-center justify-between gap-2 min-w-0">
          <button
            @click="toggleExpanded(pkg.package_root)"
            class="min-w-0 flex-1 flex items-center gap-1.5 text-left group cursor-pointer"
            :title="pkg.package_root"
            :aria-expanded="!!expandedRoots[pkg.package_root]"
          >
            <svg
              class="w-3.5 h-3.5 text-zinc-400 group-hover:text-zinc-700 dark:group-hover:text-zinc-200 transition-transform duration-150 shrink-0"
              :class="{ 'rotate-90': expandedRoots[pkg.package_root] }"
              fill="none"
              stroke="currentColor"
              viewBox="0 0 24 24"
            >
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7" />
            </svg>

            <span class="text-[12.5px] font-medium text-zinc-800 dark:text-zinc-100/90 truncate select-text">
              {{ splitPackageDisplayName(pkg.display_name).leaf }}
            </span>

            <span
              v-if="splitPackageDisplayName(pkg.display_name).parent"
              class="text-[11px] text-zinc-500 dark:text-zinc-400 truncate shrink min-w-0"
            >
              · {{ splitPackageDisplayName(pkg.display_name).parent }}
            </span>
          </button>

          <button
            @click.stop="openPackageFolder(pkg.package_root)"
            :title="$t('slot.open_folder_hint')"
            class="p-1 -mr-1 rounded text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-200/60 dark:hover:bg-white/[0.06] shrink-0 transition-colors cursor-pointer"
          >
            <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="1.8">
              <path stroke-linecap="round" stroke-linejoin="round" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
            </svg>
          </button>
        </div>

        <!-- Row 2: Compact version selector + .ini-first file summary (left) | Actions (right) -->
        <div class="pl-5 flex items-center justify-between gap-2 min-w-0">
          <div class="flex items-center gap-1.5 min-w-0 flex-1">
            <div v-if="pkg.groups.length > 1" class="relative inline-flex items-center shrink-0">
              <select
                :value="activeGroupKey(pkg)"
                @change="onSelectGroup(pkg.package_root, $event)"
                class="appearance-none font-mono text-[10.5px] pl-2 pr-5 py-0.5 rounded border transition-all focus:outline-none cursor-pointer"
                :class="
                  isHistoricalSelected(pkg)
                    ? 'text-amber-700 dark:text-amber-300 bg-amber-500/10 border-amber-500/30 focus:border-amber-400 focus:ring-2 focus:ring-amber-500/20'
                    : 'text-zinc-600 dark:text-zinc-300 bg-zinc-100/80 dark:bg-white/[0.05] border-zinc-200/80 dark:border-white/[0.08] hover:border-zinc-300 dark:hover:border-white/[0.15] focus:border-sky-400 focus:ring-2 focus:ring-sky-500/20'
                "
              >
                <option
                  v-for="g in pkg.groups"
                  :key="g.group_key"
                  :value="g.group_key"
                  class="bg-white dark:bg-zinc-900 text-zinc-800 dark:text-zinc-100"
                >
                  {{ formatGroupKey(g.group_key) }}
                </option>
              </select>
              <svg
                class="w-3 h-3 absolute right-1.5 pointer-events-none"
                :class="isHistoricalSelected(pkg) ? 'text-amber-500' : 'text-zinc-400'"
                fill="none"
                stroke="currentColor"
                viewBox="0 0 24 24"
              >
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7" />
              </svg>
            </div>
            <span
              v-else
              class="font-mono text-[10.5px] text-zinc-500 dark:text-zinc-400 shrink-0"
            >
              {{ formatGroupKey(pkg.latest_group_key) }}
            </span>

            <span class="text-zinc-300 dark:text-zinc-600 select-none shrink-0">·</span>

            <button
              @click="toggleExpanded(pkg.package_root)"
              class="text-[10.5px] text-zinc-500 dark:text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 transition-colors truncate font-mono min-w-0 cursor-pointer"
              :title="$t('rollback.file_count', { n: activePackageGroup(pkg)?.files.length ?? pkg.total_files })"
            >
              {{ compactFileLabel(pkg) }}
            </button>
          </div>

          <div class="flex items-center gap-1 shrink-0 select-none">
            <template v-if="pendingPackageRoot === pkg.package_root">
              <button
                :disabled="busy"
                @click="emit('confirm-rollback', pkg)"
                class="px-2.5 py-1 bg-rose-600 text-white rounded-md text-[11px] font-medium transition-colors hover:bg-rose-500 active:scale-[0.98] disabled:opacity-50 disabled:pointer-events-none cursor-pointer"
              >
                {{ $t('rollback.confirm_restore') || 'Confirm' }}
              </button>
              <button
                :disabled="busy"
                @click="emit('request-rollback', null)"
                class="px-2 py-1 text-zinc-500 dark:text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-white/[0.06] rounded-md text-[11px] font-medium transition-colors active:scale-[0.98] disabled:opacity-50 disabled:pointer-events-none cursor-pointer"
              >
                {{ $t('common.cancel') || 'Cancel' }}
              </button>
            </template>
            <template v-else>
              <button
                v-if="firstIniInActiveGroup(pkg)"
                :disabled="busy"
                @click="openDiffForFile(pkg, firstIniInActiveGroup(pkg)!)"
                class="px-2 py-1 text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-white/[0.06] rounded-md text-[11px] font-medium transition-colors active:scale-[0.98] disabled:opacity-50 disabled:pointer-events-none cursor-pointer whitespace-nowrap"
                :title="$t('editor.view_diff_hint')"
              >
                {{ $t('editor.compare_diff_btn') }}
              </button>
              <button
                :disabled="busy"
                @click="emit('request-rollback', pkg.package_root)"
                class="px-2 py-1 bg-sky-50/70 dark:bg-sky-500/[0.08] border border-sky-200/70 dark:border-sky-400/20 hover:bg-sky-100/80 dark:hover:bg-sky-500/20 hover:border-sky-300 dark:hover:border-sky-400/40 text-sky-700 dark:text-sky-300 rounded-md text-[11px] font-medium transition-colors active:scale-[0.98] flex items-center gap-1 disabled:opacity-50 disabled:pointer-events-none cursor-pointer whitespace-nowrap"
              >
                <svg class="w-3 h-3 shrink-0 opacity-80" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.2" d="M12.066 11.2a1 1 0 000 1.6l5.334 4A1 1 0 0019 16V8a1 1 0 00-1.6-.8l-5.334 4z" />
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.2" d="M4.066 11.2a1 1 0 000 1.6l5.334 4A1 1 0 0011 16V8a1 1 0 00-1.6-.8l-5.334 4z" />
                </svg>
                {{ $t('rollback.restore') || 'Restore' }}
              </button>
            </template>
          </div>
        </div>

        <!-- Revert Warning Indicator -->
        <div
          v-if="pendingPackageRoot === pkg.package_root"
          class="bg-amber-500/8 text-amber-700 dark:text-amber-400 text-[11px] px-2.5 py-2 rounded-md border border-amber-500/25 flex items-start gap-2 mt-0.5"
        >
          <svg class="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
          </svg>
          <div class="font-medium leading-relaxed flex-1">
            {{ $t('rollback.warn_restore_package', { name: pkg.display_name }) }}
          </div>
        </div>
      </div>

      <!-- Shared Collapsible File Tree Drawer -->
      <BackupFileTree
        v-if="expandedRoots[pkg.package_root]"
        :files="activePackageGroup(pkg)?.files"
        :base-path="pkg.package_root"
        @open-diff="(filePath) => openDiffForFile(pkg, filePath)"
      />
    </div>

    <div v-if="remainingCount > 0" class="pt-1.5 flex items-center justify-center gap-2">
      <button
        type="button"
        @click="visibleCount += PAGE_SIZE"
        class="px-3 py-1.5 text-[11px] font-medium rounded-lg bg-white dark:bg-[#1c202a] border border-zinc-200/80 dark:border-white/[0.08] hover:bg-zinc-50 dark:hover:bg-[#232836] text-zinc-700 dark:text-zinc-200 transition-colors cursor-pointer"
      >
        +{{ Math.min(PAGE_SIZE, remainingCount) }} ({{ visiblePackages.length }}/{{ packages.length }})
      </button>
      <button
        type="button"
        @click="visibleCount = packages.length"
        class="px-2.5 py-1.5 text-[11px] font-medium rounded-lg text-zinc-500 dark:text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 hover:bg-zinc-100 dark:hover:bg-white/[0.06] transition-colors cursor-pointer"
      >
        {{ packages.length }}
      </button>
    </div>
  </div>
</template>
