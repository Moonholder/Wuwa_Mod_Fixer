<script setup lang="ts">
import type { BackupFilePayload } from '../../types/ipc'
import { groupBackupFilesByDir } from '../../utils/backupFormat'

defineProps<{
  files: BackupFilePayload[] | undefined
  basePath: string
}>()

const emit = defineEmits<{
  'open-diff': [filePath: string]
}>()
</script>

<template>
  <div
    class="border-t border-zinc-100 dark:border-white/[0.06] bg-zinc-50/80 dark:bg-[#101218]/90 pl-8 pr-3 py-2 max-h-56 overflow-y-auto space-y-1.5"
  >
    <div
      v-for="[dir, items] in groupBackupFilesByDir(files, basePath)"
      :key="dir"
      class="text-[11px] font-mono leading-relaxed"
    >
      <!-- Root-level files -->
      <div v-if="dir === '.'" class="flex flex-wrap gap-1.5">
        <template v-for="file in items" :key="file.originalPath">
          <button
            v-if="file.isIni"
            @click="emit('open-diff', file.originalPath)"
            :title="$t('editor.view_diff_hint')"
            class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-sky-500/10 dark:bg-sky-400/[0.12] text-sky-700 dark:text-sky-300/95 hover:bg-sky-500/15 dark:hover:bg-sky-400/20 transition-colors cursor-pointer break-all"
          >
            <svg class="w-3 h-3 shrink-0 opacity-75" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
            </svg>
            {{ file.name }}
          </button>
          <span
            v-else
            class="inline-flex items-center px-1.5 py-0.5 text-zinc-500 dark:text-zinc-400 break-all select-text"
          >
            {{ file.name }}
          </span>
        </template>
      </div>

      <!-- Subdirectory with tree indentation -->
      <template v-else>
        <div class="text-zinc-500 dark:text-zinc-400 flex items-center gap-1 break-all">
          <svg class="w-3 h-3 shrink-0 text-zinc-400/80" fill="none" stroke="currentColor" viewBox="0 0 24 24">
            <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
          </svg>
          <span>{{ dir }}/</span>
        </div>
        <div class="ml-1.5 pl-3 mt-0.5 border-l border-zinc-200 dark:border-white/[0.08] flex flex-wrap gap-1.5">
          <template v-for="file in items" :key="file.originalPath">
            <button
              v-if="file.isIni"
              @click="emit('open-diff', file.originalPath)"
              :title="$t('editor.view_diff_hint')"
              class="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-sky-500/10 dark:bg-sky-400/[0.12] text-sky-700 dark:text-sky-300/95 hover:bg-sky-500/15 dark:hover:bg-sky-400/20 transition-colors cursor-pointer break-all"
            >
              <svg class="w-3 h-3 shrink-0 opacity-75" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.8" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
              </svg>
              {{ file.name }}
            </button>
            <span
              v-else
              class="inline-flex items-center px-1.5 py-0.5 text-zinc-500 dark:text-zinc-400 break-all select-text"
            >
              {{ file.name }}
            </span>
          </template>
        </div>
      </template>
    </div>
  </div>
</template>
