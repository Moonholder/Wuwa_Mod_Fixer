<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useEditorStore } from '../../stores/editor'
import { formatGroupKey } from '../../utils/backupFormat'
import type { DiffHunk, DiffLine, IniDiffMode } from '../../types/editor'

const editor = useEditorStore()
const activeHunkIdx = ref(0)

interface SplitRow {
  left: DiffLine | null
  right: DiffLine | null
}

function buildSplitRows(hunk: DiffHunk): SplitRow[] {
  const rows: SplitRow[] = []
  let i = 0
  const lines = hunk.lines
  while (i < lines.length) {
    const cur = lines[i]
    if (cur.kind === 'context') {
      rows.push({ left: cur, right: cur })
      i += 1
    } else {
      const removals: DiffLine[] = []
      const additions: DiffLine[] = []
      while (i < lines.length && lines[i].kind === 'remove') {
        removals.push(lines[i])
        i += 1
      }
      while (i < lines.length && lines[i].kind === 'add') {
        additions.push(lines[i])
        i += 1
      }
      const pairCount = Math.max(removals.length, additions.length)
      for (let k = 0; k < pairCount; k++) {
        rows.push({
          left: removals[k] ?? null,
          right: additions[k] ?? null,
        })
      }
    }
  }
  return rows
}

const splitHunks = computed(() => {
  const payload = editor.diffPayload
  if (!payload) return []
  return payload.hunks.map((h) => ({
    hunk: h,
    rows: buildSplitRows(h),
  }))
})

watch(
  () => editor.diffPayload,
  () => {
    activeHunkIdx.value = 0
  }
)

function switchMode(mode: IniDiffMode) {
  activeHunkIdx.value = 0
  void editor.loadDiff(mode)
}

function onSelectDiffFile(event: Event) {
  const value = (event.target as HTMLSelectElement).value
  if (!value) return
  activeHunkIdx.value = 0
  void editor.selectDiffFile(value)
}

function onSelectBackupGroup(event: Event) {
  const value = (event.target as HTMLSelectElement).value
  activeHunkIdx.value = 0
  void editor.selectDiffBackup(value || null)
}

function stepHunk(delta: number) {
  const total = editor.diffPayload?.hunks.length ?? 0
  if (total === 0) return
  const next = (activeHunkIdx.value + delta + total) % total
  activeHunkIdx.value = next
  const el = document.getElementById(`diff-hunk-${next}`)
  el?.scrollIntoView({ behavior: 'smooth', block: 'start' })
}

const emptyStateTitleKey = computed(() => {
  if (editor.diffMode === 'latest_backup') {
    if (editor.diffAvailableBackups.length === 0 || editor.diffPayload?.note === 'no_backup_found') {
      return 'editor.diff_no_backup'
    }
    return 'editor.diff_no_changed_files'
  }
  if (editor.diffMode === 'dry_run_preview') {
    return 'editor.diff_no_pipeline_changes'
  }
  return 'editor.diff_identical'
})
</script>

<template>
  <div class="h-full flex flex-col overflow-hidden text-xs">
    <!-- Diff toolbar -->
    <div class="px-4 py-2.5 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/50 flex items-center justify-between gap-3 flex-wrap shrink-0">
      <div class="flex items-center gap-2 flex-wrap">
        <!-- Backup version selector (only in backup comparison mode when backups exist) -->
        <select
          v-if="editor.diffMode === 'latest_backup' && editor.diffAvailableBackups.length > 0"
          :value="editor.diffBackupGroupKey ?? editor.diffAvailableBackups[0]?.group_key ?? ''"
          @change="onSelectBackupGroup"
          :title="$t('editor.diff_backup_select_hint')"
          class="px-2 py-1 rounded-lg border border-sky-200 dark:border-sky-500/30 bg-sky-50/80 dark:bg-sky-950/40 font-mono text-[11px] font-medium text-sky-700 dark:text-sky-300 max-w-52 cursor-pointer"
        >
          <option
            v-for="bk in editor.diffAvailableBackups"
            :key="bk.group_key"
            :value="bk.group_key"
            class="bg-white dark:bg-zinc-900 text-zinc-800 dark:text-zinc-100"
          >
            {{ formatGroupKey(bk.group_key) }} ({{ bk.ini_count }})
          </option>
        </select>

        <!-- File selector: strictly lists files that actually have diffs -->
        <select
          v-if="editor.diffFiles.length > 1"
          :value="editor.activeDiffFilePath ?? ''"
          @change="onSelectDiffFile"
          class="px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 font-mono text-[11px] text-zinc-800 dark:text-zinc-200 max-w-60 cursor-pointer"
        >
          <option v-for="f in editor.diffFiles" :key="f.file_path" :value="f.file_path">
            {{ f.rel_path }} (+{{ f.added_lines }} / -{{ f.removed_lines }})
          </option>
        </select>
        <span
          v-else-if="editor.diffFiles.length === 1"
          class="px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white/80 dark:bg-zinc-950/80 font-mono text-[11px] text-zinc-700 dark:text-zinc-300 max-w-60 truncate"
          :title="editor.diffFiles[0].rel_path"
        >
          {{ editor.diffFiles[0].rel_path }}
        </span>

        <!-- Mode pills -->
        <div class="flex items-center rounded-lg bg-zinc-200/70 dark:bg-zinc-800 p-0.5">
          <button
            @click="switchMode('latest_backup')"
            :class="[
              'px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors cursor-pointer',
              editor.diffMode === 'latest_backup'
                ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200',
            ]"
          >
            {{ $t('editor.diff_mode_backup') }}
          </button>
          <button
            @click="switchMode('dry_run_preview')"
            :class="[
              'px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors cursor-pointer',
              editor.diffMode === 'dry_run_preview'
                ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200',
            ]"
          >
            {{ $t('editor.diff_mode_dryrun') }}
          </button>
          <button
            @click="switchMode('unsaved_draft')"
            :class="[
              'px-2.5 py-1 rounded-md text-[11px] font-medium transition-colors cursor-pointer',
              editor.diffMode === 'unsaved_draft'
                ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200',
            ]"
          >
            {{ $t('editor.diff_mode_draft') }}
            <span v-if="editor.isCodeDirty" class="ml-1 inline-block w-1.5 h-1.5 rounded-full bg-amber-500" />
          </button>
        </div>
      </div>

      <div class="flex items-center gap-2">
        <div v-if="editor.diffPayload?.has_changes" class="flex items-center gap-1.5 font-mono text-[11px]">
          <span class="text-emerald-600 dark:text-emerald-400 font-semibold">+{{ editor.diffPayload.added_lines }}</span>
          <span class="text-red-500 dark:text-red-400 font-semibold">-{{ editor.diffPayload.removed_lines }}</span>
          <template v-if="editor.diffPayload.hunks.length > 1">
            <span class="text-[10px] text-zinc-400 tabular-nums px-1">
              {{ activeHunkIdx + 1 }}/{{ editor.diffPayload.hunks.length }}
            </span>
            <button
              @click="stepHunk(-1)"
              class="px-1.5 py-0.5 rounded border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 cursor-pointer"
            >
              ↑
            </button>
            <button
              @click="stepHunk(1)"
              class="px-1.5 py-0.5 rounded border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 cursor-pointer"
            >
              ↓
            </button>
          </template>
        </div>

        <div class="flex items-center rounded-lg bg-zinc-200/70 dark:bg-zinc-800 p-0.5">
          <button
            @click="editor.diffLayout = 'unified'"
            :class="[
              'px-2 py-0.5 rounded-md text-[11px] cursor-pointer transition-colors',
              editor.diffLayout === 'unified'
                ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 font-medium shadow-xs'
                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200',
            ]"
          >
            {{ $t('editor.diff_unified') }}
          </button>
          <button
            @click="editor.diffLayout = 'split'"
            :class="[
              'px-2 py-0.5 rounded-md text-[11px] cursor-pointer transition-colors',
              editor.diffLayout === 'split'
                ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 font-medium shadow-xs'
                : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200',
            ]"
          >
            {{ $t('editor.diff_split') }}
          </button>
        </div>
      </div>
    </div>

    <!-- Diff body -->
    <div class="flex-1 overflow-auto p-4 font-mono text-[12px] leading-relaxed">
      <div v-if="editor.loadingDiff" class="py-12 text-center text-zinc-400">
        {{ $t('editor.loading_diff') }}
      </div>

      <div
        v-else-if="!editor.diffPayload || !editor.diffPayload.has_changes"
        class="py-14 text-center space-y-1.5 text-zinc-500 dark:text-zinc-400"
      >
        <div class="font-sans text-sm font-medium text-zinc-700 dark:text-zinc-300">
          {{ $t(emptyStateTitleKey) }}
        </div>
        <div v-if="editor.diffPayload?.rel_path || editor.snapshot?.display_name" class="font-sans text-xs text-zinc-400">
          {{ editor.diffPayload?.rel_path || editor.snapshot?.display_name }}
        </div>
      </div>

      <!-- Unified layout -->
      <div v-else-if="editor.diffLayout === 'unified'" class="space-y-4">
        <div class="flex items-center justify-between text-[11px] font-sans text-zinc-500 dark:text-zinc-400 px-1">
          <span>{{ editor.diffPayload.left_label }} → {{ editor.diffPayload.right_label }}</span>
          <span class="font-mono">{{ editor.diffPayload.rel_path }}</span>
        </div>

        <div
          v-for="(hunk, idx) in editor.diffPayload.hunks"
          :key="idx"
          :id="`diff-hunk-${idx}`"
          class="rounded-xl border border-zinc-200 dark:border-zinc-800 overflow-hidden"
        >
          <div class="px-3 py-1 bg-zinc-100/90 dark:bg-zinc-900 border-b border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-500 dark:text-zinc-400 flex items-center justify-between">
            <span>@@ -{{ hunk.old_start }},{{ hunk.old_lines }} +{{ hunk.new_start }},{{ hunk.new_lines }} @@</span>
            <button
              @click="editor.jumpToLocation(editor.diffPayload.file_path, hunk.new_start, 'code')"
              class="font-sans text-[10px] text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
            >
              {{ $t('editor.jump_to_code') }}
            </button>
          </div>
          <div>
            <div
              v-for="(line, lidx) in hunk.lines"
              :key="lidx"
              :class="[
                'flex items-stretch whitespace-pre',
                line.kind === 'add'
                  ? 'bg-emerald-500/12 text-emerald-900 dark:text-emerald-200'
                  : line.kind === 'remove'
                    ? 'bg-red-500/12 text-red-900 dark:text-red-200'
                    : 'text-zinc-700 dark:text-zinc-300',
              ]"
            >
              <span class="w-11 shrink-0 px-2 py-0.5 text-right select-none text-[11px] text-zinc-400 border-r border-zinc-200/70 dark:border-zinc-800/70">
                {{ line.old_line ?? '' }}
              </span>
              <span class="w-11 shrink-0 px-2 py-0.5 text-right select-none text-[11px] text-zinc-400 border-r border-zinc-200/70 dark:border-zinc-800/70">
                {{ line.new_line ?? '' }}
              </span>
              <span class="w-5 shrink-0 text-center py-0.5 select-none font-bold">
                {{ line.kind === 'add' ? '+' : line.kind === 'remove' ? '-' : ' ' }}
              </span>
              <span class="px-2 py-0.5 flex-1 overflow-x-auto">{{ line.text }}</span>
            </div>
          </div>
        </div>
      </div>

      <!-- Side-by-side split layout -->
      <div v-else class="space-y-4">
        <div class="grid grid-cols-2 gap-2 text-[11px] font-sans text-zinc-500 dark:text-zinc-400 px-1">
          <span>{{ editor.diffPayload.left_label }}</span>
          <span>{{ editor.diffPayload.right_label }}</span>
        </div>

        <div
          v-for="(item, idx) in splitHunks"
          :key="idx"
          :id="`diff-hunk-${idx}`"
          class="rounded-xl border border-zinc-200 dark:border-zinc-800 overflow-hidden"
        >
          <div class="px-3 py-1 bg-zinc-100/90 dark:bg-zinc-900 border-b border-zinc-200 dark:border-zinc-800 text-[11px] text-zinc-500 dark:text-zinc-400 flex items-center justify-between">
            <span>@@ -{{ item.hunk.old_start }},{{ item.hunk.old_lines }} +{{ item.hunk.new_start }},{{ item.hunk.new_lines }} @@</span>
            <button
              @click="editor.jumpToLocation(editor.diffPayload.file_path, item.hunk.new_start, 'code')"
              class="font-sans text-[10px] text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
            >
              {{ $t('editor.jump_to_code') }}
            </button>
          </div>
          <div>
            <div
              v-for="(row, ridx) in item.rows"
              :key="ridx"
              class="grid grid-cols-2 divide-x divide-zinc-200 dark:divide-zinc-800"
            >
              <!-- Left column -->
              <div
                :class="[
                  'flex items-stretch whitespace-pre min-w-0',
                  row.left?.kind === 'remove'
                    ? 'bg-red-500/12 text-red-900 dark:text-red-200'
                    : row.left
                      ? 'text-zinc-700 dark:text-zinc-300'
                      : 'bg-zinc-100/40 dark:bg-zinc-900/40',
                ]"
              >
                <span class="w-10 shrink-0 px-1.5 py-0.5 text-right select-none text-[11px] text-zinc-400 border-r border-zinc-200/60 dark:border-zinc-800/60">
                  {{ row.left?.old_line ?? '' }}
                </span>
                <span class="px-2 py-0.5 flex-1 overflow-x-auto">{{ row.left?.text ?? '' }}</span>
              </div>

              <!-- Right column -->
              <div
                :class="[
                  'flex items-stretch whitespace-pre min-w-0',
                  row.right?.kind === 'add'
                    ? 'bg-emerald-500/12 text-emerald-900 dark:text-emerald-200'
                    : row.right
                      ? 'text-zinc-700 dark:text-zinc-300'
                      : 'bg-zinc-100/40 dark:bg-zinc-900/40',
                ]"
              >
                <span class="w-10 shrink-0 px-1.5 py-0.5 text-right select-none text-[11px] text-zinc-400 border-r border-zinc-200/60 dark:border-zinc-800/60">
                  {{ row.right?.new_line ?? '' }}
                </span>
                <span class="px-2 py-0.5 flex-1 overflow-x-auto">{{ row.right?.text ?? '' }}</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
