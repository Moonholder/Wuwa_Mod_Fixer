<script setup lang="ts">
import { invoke } from '@tauri-apps/api/core'
import type { BackupGroupPayload, PackageBackupSummaryPayload } from '../../types/ipc'
import { formatGroupKey, groupFilesByDir } from '../../utils/backupFormat'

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

function activePackageGroup(pkg: PackageBackupSummaryPayload): BackupGroupPayload | undefined {
  const key = props.selectedGroups[pkg.package_root] || pkg.latest_group_key
  return pkg.groups.find((g) => g.group_key === key) || pkg.groups[0]
}

function isLatestSelected(pkg: PackageBackupSummaryPayload): boolean {
  const key = props.selectedGroups[pkg.package_root] || pkg.latest_group_key
  return key === pkg.latest_group_key
}

function onSelectGroup(packageRoot: string, event: Event) {
  emit('select-group', packageRoot, (event.target as HTMLSelectElement).value)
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
  <div class="space-y-3">
    <div
      v-for="pkg in packages"
      :key="pkg.package_root"
      class="bg-white/70 dark:bg-[#101115]/60 rounded-[10px] border shadow-sm overflow-hidden transition-all duration-200"
      :class="pendingPackageRoot === pkg.package_root ? 'border-amber-400/80 dark:border-amber-500/50 ring-1 ring-amber-400/20' : 'border-zinc-200/80 dark:border-white/5'"
    >
      <div class="p-3.5 flex flex-col gap-2.5">
        <div class="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-zinc-100 dark:border-zinc-800/60">
          <div class="min-w-0 flex-1 space-y-1.5">
            <div class="flex items-center gap-1.5 min-w-0">
              <span class="text-xs font-bold text-zinc-800 dark:text-zinc-100 truncate select-text" :title="pkg.package_root">
                {{ pkg.display_name }}
              </span>
              <button
                @click.stop="openPackageFolder(pkg.package_root)"
                :title="$t('slot.open_folder_hint')"
                class="p-0.5 rounded hover:bg-zinc-200/70 dark:hover:bg-zinc-800 text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 shrink-0 transition-colors"
              >
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
                </svg>
              </button>
            </div>

            <div class="flex flex-wrap items-center gap-1.5">
              <select
                v-if="pkg.groups.length > 1"
                :value="selectedGroups[pkg.package_root] || pkg.latest_group_key"
                @change="onSelectGroup(pkg.package_root, $event)"
                class="font-mono text-[10px] font-bold text-sky-600 dark:text-sky-400 bg-sky-50 dark:bg-sky-950/40 px-2 py-0.5 rounded border border-sky-200/50 dark:border-sky-500/20 shadow-sm focus:outline-none focus:border-sky-400 cursor-pointer"
              >
                <option v-for="g in pkg.groups" :key="g.group_key" :value="g.group_key" class="bg-white dark:bg-zinc-900 text-zinc-800 dark:text-zinc-100">
                  {{ formatGroupKey(g.group_key) }} ({{ g.files.length }})
                </option>
              </select>
              <span v-else class="font-mono text-[10px] font-bold text-sky-600 dark:text-sky-400 bg-sky-50 dark:bg-sky-950/40 px-2 py-0.5 rounded border border-sky-200/50 dark:border-sky-500/20 shadow-sm leading-relaxed">
                {{ formatGroupKey(pkg.latest_group_key) }}
              </span>

              <span class="text-[9.5px] font-semibold px-1.5 py-0.5 rounded bg-zinc-100 dark:bg-zinc-800 text-zinc-500 dark:text-zinc-400 border border-zinc-200/80 dark:border-zinc-700/60 leading-none select-none">
                {{ $t('rollback.file_count', { n: activePackageGroup(pkg)?.files.length ?? pkg.total_files }) }}
              </span>

              <span v-if="isLatestSelected(pkg)" class="px-1.5 py-0.5 bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 text-[9px] font-black rounded uppercase tracking-wider leading-none select-none border border-emerald-500/20">
                {{ $t('rollback.latest_state') || 'Latest' }}
              </span>
            </div>
          </div>

          <div class="flex items-center gap-1.5 justify-end shrink-0 select-none">
            <div v-if="pendingPackageRoot === pkg.package_root" class="flex gap-1.5">
              <button
                :disabled="busy"
                @click="emit('confirm-rollback', pkg)"
                class="px-3 py-1.5 bg-rose-600 text-white rounded-[8px] text-[11px] font-medium transition-all shadow-[inset_0_1px_0_rgba(255,255,255,0.2),0_1px_2px_rgba(0,0,0,0.1)] active:scale-[0.98] hover:bg-rose-500 disabled:opacity-50 disabled:pointer-events-none"
              >
                {{ $t('rollback.confirm_restore') || 'Confirm' }}
              </button>
              <button
                :disabled="busy"
                @click="emit('request-rollback', null)"
                class="px-3 py-1.5 bg-white dark:bg-[#1f2128] border border-zinc-200/80 dark:border-white/5 hover:bg-zinc-50 dark:hover:bg-[#252830] text-zinc-700 dark:text-zinc-200 rounded-[8px] text-[11px] font-medium transition-all active:scale-[0.98] shadow-sm disabled:opacity-50 disabled:pointer-events-none"
              >
                {{ $t('common.cancel') || 'Cancel' }}
              </button>
            </div>
            <button
              v-else
              :disabled="busy"
              @click="emit('request-rollback', pkg.package_root)"
              class="px-3 py-1.5 bg-white dark:bg-[#1f2128] border border-zinc-200/80 dark:border-white/5 hover:bg-sky-50 dark:hover:bg-sky-500/10 hover:text-sky-600 dark:hover:text-sky-400 hover:border-sky-200 dark:hover:border-sky-500/30 text-zinc-700 dark:text-zinc-200 rounded-[8px] text-[11px] font-medium transition-all shadow-sm active:scale-[0.98] flex items-center gap-1 disabled:opacity-50 disabled:pointer-events-none"
            >
              <svg class="w-3.5 h-3.5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M12.066 11.2a1 1 0 000 1.6l5.334 4A1 1 0 0019 16V8a1 1 0 00-1.6-.8l-5.334 4z"></path><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M4.066 11.2a1 1 0 000 1.6l5.334 4A1 1 0 0011 16V8a1 1 0 00-1.6-.8l-5.334 4z"></path></svg>
              {{ $t('rollback.restore_package') }}
            </button>
          </div>
        </div>

        <!-- Files List -->
        <div class="bg-zinc-50 dark:bg-[#08090a] rounded-[8px] p-2.5 border border-zinc-200/60 dark:border-white/5 shadow-inner max-h-[136px] overflow-y-auto space-y-2">
          <div v-for="[dir, files] in groupFilesByDir(activePackageGroup(pkg)?.files, pkg.package_root)" :key="dir" class="text-[10.5px] font-mono leading-normal flex flex-col">
            <span class="text-sky-600 dark:text-sky-400 font-bold flex items-center gap-1 select-all break-all mb-0.5">
              <svg class="w-3 h-3 shrink-0 text-sky-500/80" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z"></path></svg>
              {{ dir }}/
            </span>
            <span class="text-zinc-500 dark:text-zinc-400 break-all pl-4 select-text leading-relaxed">
              {{ files.join(', ') }}
            </span>
          </div>
        </div>

        <!-- Revert Warning Indicator -->
        <div v-if="pendingPackageRoot === pkg.package_root" class="bg-amber-500/5 text-amber-600 dark:text-amber-400 text-[11px] p-2.5 rounded-lg border border-amber-500/20 flex items-start gap-2">
          <svg class="w-4 h-4 shrink-0 mt-0.5 text-amber-500" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"></path></svg>
          <div class="font-bold leading-relaxed flex-1">
            {{ $t('rollback.warn_restore_package', { name: pkg.display_name }) }}
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
