<script setup lang="ts">
import { useFixStore } from '../stores/fix'
import { useSettingsStore } from '../stores/settings'
import { useUpdateStore } from '../stores/update'
import { useAppStore } from '../stores/app'
import { useEditorStore } from '../stores/editor'

defineProps<{
  fixFinished: boolean
}>()

const emit = defineEmits<{
  'start-fix': []
  'preview-fix': []
  'verify-directory': []
  'dismiss-finished': []
}>()

const fix = useFixStore()
const settings = useSettingsStore()
const update = useUpdateStore()
const app = useAppStore()
const editor = useEditorStore()

function handleMainButtonClick() {
  if (!settings.last_folder) {
    app.pickFolder()
  } else {
    emit('start-fix')
  }
}
</script>

<template>
  <div class="p-4 shrink-0 border-t border-zinc-200/80 dark:border-white/5 bg-zinc-50/50 dark:bg-[#101115]/30 rounded-b-xl">
    <!-- Re-entry point: pending slot-state confirmations -->
    <button
      v-if="fix.slotItems.length > 0 && !fix.running"
      @click="fix.slotDrawerOpen = true"
      class="w-full mb-3 px-3 py-2 rounded-[10px] border border-sky-400/40 dark:border-sky-500/30 bg-sky-500/[0.06] dark:bg-sky-500/[0.08] hover:bg-sky-500/[0.12] dark:hover:bg-sky-500/[0.14] transition-colors flex items-center gap-2 text-left active:scale-[0.99]"
    >
      <span class="shrink-0 min-w-[1.35rem] h-[1.35rem] px-1 rounded-md bg-sky-500/15 text-sky-600 dark:text-sky-300 text-[10.5px] font-bold flex items-center justify-center">
        {{ fix.slotModCount }}
      </span>
      <span class="flex-1 min-w-0 text-[11.5px] font-medium text-sky-700 dark:text-sky-300 truncate">
        {{ $t('slot.pending_banner', { count: fix.slotModCount }) }}
      </span>
      <span class="shrink-0 text-[10.5px] font-semibold text-sky-600 dark:text-sky-400 flex items-center gap-0.5">
        {{ $t('slot.pending_banner_action') }}
        <svg class="w-3 h-3" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="2.5">
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7" />
        </svg>
      </span>
    </button>

    <!-- Secondary Workflow Actions: Dry-Run Preview & Static Verify -->
    <div
      v-if="settings.last_folder && !fix.running && !fix.isCancelling"
      class="grid grid-cols-2 gap-2 mb-2.5"
    >
      <button
        @click="emit('preview-fix')"
        :disabled="fix.isVerifying || update.status?.mandatory"
        class="py-2 px-3 rounded-[9px] border border-zinc-200/90 dark:border-white/10 bg-white/80 dark:bg-[#1a1c24] hover:bg-sky-50 dark:hover:bg-sky-500/10 hover:border-sky-300 dark:hover:border-sky-500/30 text-zinc-700 dark:text-zinc-200 hover:text-sky-600 dark:hover:text-sky-300 text-[11.5px] font-semibold transition-all active:scale-[0.98] disabled:opacity-50 disabled:pointer-events-none flex items-center justify-center gap-1.5"
      >
        <svg class="w-3.5 h-3.5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
          <path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
        </svg>
        <span class="truncate">{{ $t('app.preview_fix') }}</span>
      </button>

      <button
        @click="emit('verify-directory')"
        :disabled="fix.isVerifying || update.status?.mandatory"
        class="py-2 px-3 rounded-[9px] border border-zinc-200/90 dark:border-white/10 bg-white/80 dark:bg-[#1a1c24] hover:bg-emerald-50 dark:hover:bg-emerald-500/10 hover:border-emerald-300 dark:hover:border-emerald-500/30 text-zinc-700 dark:text-zinc-200 hover:text-emerald-600 dark:hover:text-emerald-300 text-[11.5px] font-semibold transition-all active:scale-[0.98] disabled:opacity-50 disabled:pointer-events-none flex items-center justify-center gap-1.5"
      >
        <svg v-if="fix.isVerifying" class="w-3.5 h-3.5 animate-spin shrink-0" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="3" />
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
        </svg>
        <svg v-else class="w-3.5 h-3.5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
        <span class="truncate">{{ fix.isVerifying ? $t('app.verifying') : $t('app.verify_inis') }}</span>
      </button>

      <button
        @click="editor.openFromWorkspacePicker()"
        :disabled="fix.isVerifying || update.status?.mandatory"
        class="col-span-2 py-1.5 px-3 rounded-[9px] border border-zinc-200/90 dark:border-white/10 bg-white/60 dark:bg-[#161820] hover:bg-sky-50 dark:hover:bg-sky-500/10 hover:border-sky-300 dark:hover:border-sky-500/30 text-zinc-700 dark:text-zinc-200 hover:text-sky-600 dark:hover:text-sky-300 text-[11px] font-medium transition-all active:scale-[0.99] disabled:opacity-50 disabled:pointer-events-none flex items-center justify-center gap-1.5"
      >
        <svg class="w-3.5 h-3.5 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2">
          <path stroke-linecap="round" stroke-linejoin="round" d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" />
        </svg>
        <span class="truncate">{{ $t('editor.open_workbench_btn') }}</span>
      </button>
    </div>

    <!-- Cancelling state -->
    <button
      v-if="fix.isCancelling"
      disabled
      class="w-full relative overflow-hidden bg-amber-600 text-white font-medium py-3 rounded-[10px] shadow-[inset_0_1px_0_rgba(255,255,255,0.2),0_1px_2px_rgba(0,0,0,0.1)] cursor-not-allowed opacity-80 flex items-center justify-center gap-2"
    >
      <svg class="animate-spin h-5 w-5 text-white" fill="none" viewBox="0 0 24 24">
        <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="4" />
        <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
      </svg>
      {{ $t('app.cancelling') }}
    </button>

    <!-- Running state -->
    <button
      v-else-if="fix.running"
      @click="fix.cancelFix()"
      class="group w-full relative overflow-hidden bg-rose-600 text-white font-medium py-3 rounded-[10px] shadow-[inset_0_1px_0_rgba(255,255,255,0.2),0_1px_2px_rgba(0,0,0,0.1)] active:scale-[0.98] transition-all hover:bg-rose-500 duration-200 flex items-center justify-center gap-2"
    >
      <svg class="w-5 h-5 text-rose-200 group-hover:text-white transition-colors" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M6 18L18 6M6 6l12 12" />
      </svg>
      {{ $t('app.stop_fix') }}
    </button>

    <!-- Completed state -->
    <button
      v-else-if="fixFinished"
      @click="emit('dismiss-finished')"
      class="group w-full relative overflow-hidden bg-emerald-600 dark:bg-emerald-600 text-white font-medium py-3 rounded-[10px] shadow-[inset_0_1px_0_rgba(255,255,255,0.2),0_1px_2px_rgba(0,0,0,0.1)] active:scale-[0.98] transition-all hover:bg-emerald-500 dark:hover:bg-emerald-500 duration-200 flex items-center justify-center gap-2"
    >
      <svg class="w-5 h-5 text-emerald-250 dark:text-emerald-200 group-hover:text-white transition-colors" fill="none" stroke="currentColor" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M5 13l4 4L19 7" />
      </svg>
      {{ $t('app.fix_done') || 'Completed!' }}
    </button>

    <!-- Idle state -->
    <button
      v-else
      @click="handleMainButtonClick"
      :disabled="update.status?.mandatory"
      :title="!settings.last_folder ? $t('app.click_to_select') : ''"
      class="group w-full relative overflow-hidden bg-[#0066ff] dark:bg-[#0a84ff] text-white font-medium py-3 rounded-[10px] shadow-[inset_0_1px_0_rgba(255,255,255,0.2),0_1px_2px_rgba(0,0,0,0.1)] active:scale-[0.98] transition-all hover:bg-blue-500 disabled:cursor-not-allowed disabled:active:scale-100 disabled:bg-zinc-200 dark:disabled:bg-zinc-800 disabled:text-zinc-400 dark:disabled:text-zinc-500 disabled:shadow-none duration-200 flex items-center justify-center gap-2"
    >
      <span class="relative z-10 flex justify-center items-center gap-1.5 tracking-wider text-sm font-semibold">
        {{
          update.status?.mandatory
            ? $t('update.mandatory_btn_text') || 'Update Required'
            : (!settings.last_folder
                ? $t('app.select_directory_first') || 'Select Mod Directory'
                : $t('app.start_fix'))
        }}
        <svg v-if="!settings.last_folder" class="w-4 h-4 text-blue-100 dark:text-blue-100 transition-transform group-hover:scale-110" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2.5">
          <path stroke-linecap="round" stroke-linejoin="round" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
        </svg>
        <svg v-else class="w-4 h-4 transform group-hover:translate-x-0.5 transition-transform duration-200 text-blue-200 dark:text-blue-200 group-disabled:text-zinc-400 dark:group-disabled:text-zinc-600" fill="none" viewBox="0 0 24 24" stroke="currentColor" stroke-width="3">
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7" />
        </svg>
      </span>
    </button>
  </div>
</template>
