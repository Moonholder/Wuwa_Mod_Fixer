<script setup lang="ts">
import { ref } from 'vue'
import { useEditorStore } from '../../stores/editor'
import type { BackupGroupPayload } from '../../types/ipc'
import { formatGroupKey } from '../../utils/backupFormat'
import BackupFileTree from './BackupFileTree.vue'

const editor = useEditorStore()

defineProps<{
  groups: BackupGroupPayload[]
  baseFolder: string
  pendingGroupKey: string | null
  busy?: boolean
}>()

const emit = defineEmits<{
  'request-rollback': [groupKey: string | null]
  'confirm-rollback': [groupKey: string]
}>()

const expandedGroups = ref<Record<string, boolean>>({})

function toggleExpanded(groupKey: string) {
  expandedGroups.value = {
    ...expandedGroups.value,
    [groupKey]: !expandedGroups.value[groupKey],
  }
}

function firstIniInGroup(group: BackupGroupPayload): string | undefined {
  return group.files.find((f) => f.original_path.toLowerCase().endsWith('.ini'))?.original_path
}

function openDiffForFile(groupKey: string, filePath: string) {
  editor.openWorkbench({
    packageOrFilePath: filePath,
    tab: 'diff',
    focusFile: filePath,
    diffMode: 'latest_backup',
    backupGroupKey: groupKey,
  })
}
</script>

<template>
  <div class="space-y-1.5">
    <div
      v-for="(group, idx) in groups"
      :key="group.group_key"
      class="bg-white dark:bg-[#161922]/90 rounded-lg border transition-colors duration-150 overflow-hidden"
      :class="
        pendingGroupKey === group.group_key
          ? 'border-amber-400/80 dark:border-amber-500/50 ring-1 ring-amber-400/20'
          : 'border-zinc-200/80 dark:border-white/[0.07] hover:bg-zinc-50/60 dark:hover:bg-[#1a1e28] hover:border-zinc-300 dark:hover:border-white/[0.12]'
      "
    >
      <div class="px-3 py-2 flex flex-col gap-1.5">
        <!-- Consistent 2-row header rhythm matching RollbackPackageList -->
        <div class="flex items-center justify-between gap-2">
          <button
            @click="toggleExpanded(group.group_key)"
            class="min-w-0 flex-1 flex items-center gap-1.5 text-left group cursor-pointer"
            :aria-expanded="!!expandedGroups[group.group_key]"
          >
            <svg
              class="w-3.5 h-3.5 text-zinc-400 group-hover:text-zinc-700 dark:group-hover:text-zinc-200 transition-transform duration-150 shrink-0"
              :class="{ 'rotate-90': expandedGroups[group.group_key] }"
              fill="none"
              stroke="currentColor"
              viewBox="0 0 24 24"
            >
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M9 5l7 7-7 7" />
            </svg>

            <span class="font-mono text-[12.5px] font-medium text-zinc-800 dark:text-zinc-100/90 leading-tight">
              {{ formatGroupKey(group.group_key) }}
            </span>

            <span
              v-if="idx === 0"
              class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 text-[9.5px] font-medium leading-none whitespace-nowrap"
            >
              <span class="w-1.5 h-1.5 rounded-full bg-emerald-500 shrink-0" />
              {{ $t('rollback.latest_state') || 'Latest' }}
            </span>
          </button>
        </div>

        <div class="pl-5 flex items-center justify-between gap-2 min-w-0">
          <button
            @click="toggleExpanded(group.group_key)"
            class="text-[10.5px] text-zinc-500 dark:text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-200 transition-colors truncate font-mono min-w-0 cursor-pointer"
          >
            {{ $t('rollback.file_count', { n: group.files.length }) || `${group.files.length} files` }}
          </button>

          <!-- Action Buttons (identical style & position to RollbackPackageList) -->
          <div class="flex items-center gap-1 shrink-0 select-none">
            <template v-if="pendingGroupKey === group.group_key">
              <button
                :disabled="busy"
                @click="emit('confirm-rollback', group.group_key)"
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
                v-if="firstIniInGroup(group)"
                :disabled="busy"
                @click="openDiffForFile(group.group_key, firstIniInGroup(group)!)"
                class="px-2 py-1 text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 hover:bg-zinc-100 dark:hover:bg-white/[0.06] rounded-md text-[11px] font-medium transition-colors active:scale-[0.98] disabled:opacity-50 disabled:pointer-events-none cursor-pointer whitespace-nowrap"
                :title="$t('editor.view_diff_hint')"
              >
                {{ $t('editor.compare_diff_btn') }}
              </button>
              <button
                :disabled="busy"
                @click="emit('request-rollback', group.group_key)"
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
          v-if="pendingGroupKey === group.group_key"
          class="bg-amber-500/8 text-amber-700 dark:text-amber-400 text-[11px] px-2.5 py-2 rounded-md border border-amber-500/25 flex items-start gap-2 mt-0.5"
        >
          <svg class="w-3.5 h-3.5 shrink-0 mt-0.5 text-amber-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
          </svg>
          <div class="font-medium leading-relaxed flex-1">
            {{ $t('rollback.warn_restore') || 'Will restore files to this state.' }}
            <span v-if="idx > 0" class="block mt-0.5 text-[10px] text-amber-600/90 dark:text-amber-400/80 font-normal">
              {{ $t('rollback.warn_clean_newer', { n: idx }) || `(+${idx} newer backups will be cleaned)` }}
            </span>
          </div>
        </div>
      </div>

      <!-- Shared Collapsible File Tree Drawer -->
      <BackupFileTree
        v-if="expandedGroups[group.group_key]"
        :files="group.files"
        :base-path="baseFolder"
        @open-diff="(filePath) => openDiffForFile(group.group_key, filePath)"
      />
    </div>
  </div>
</template>
