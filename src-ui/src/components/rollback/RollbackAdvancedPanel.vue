<script setup lang="ts">
import { ref, watch } from 'vue'

const props = defineProps<{
  backupGroupCount: number
  backupFileCount: number
  pendingRestoreAll: boolean
  cleanLoading: boolean
}>()

const emit = defineEmits<{
  'request-restore-all': []
  'cancel-restore-all': []
  'confirm-restore-all': []
  'confirm-clean': []
}>()

const showAdvanced = ref(false)
const showCleanConfirm = ref(false)
const cleanConfirmInput = ref('')

watch(showCleanConfirm, (val) => {
  if (!val) cleanConfirmInput.value = ''
})

watch(showAdvanced, (val) => {
  if (!val) showCleanConfirm.value = false
})

watch(() => props.cleanLoading, (loading, wasLoading) => {
  if (wasLoading && !loading) {
    showCleanConfirm.value = false
  }
})

watch(() => props.backupFileCount, (count) => {
  if (count === 0) {
    showCleanConfirm.value = false
  }
})
</script>

<template>
  <div class="shrink-0 border-t border-zinc-200 dark:border-zinc-800 rounded-b-xl">
    <!-- Toggle Header -->
    <button
      @click="showAdvanced = !showAdvanced"
      class="w-full px-6 py-2.5 flex items-center gap-2 text-xs text-zinc-400 hover:text-zinc-600 dark:hover:text-zinc-300 hover:bg-zinc-50 dark:hover:bg-zinc-900/40 transition-colors select-none"
    >
      <svg class="w-3 h-3 transition-transform duration-200" :class="showAdvanced ? 'rotate-90' : ''" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M9 5l7 7-7 7"/></svg>
      <span class="font-semibold">{{ $t('rollback.advanced') || 'Advanced' }}</span>
      <span class="ml-auto font-normal opacity-60 text-[10px]">{{ $t('rollback.advanced_hint') || 'Destructive operations' }}</span>
    </button>

    <!-- Advanced Panel -->
    <div v-if="showAdvanced" class="px-6 pb-5 pt-3 bg-zinc-50/60 dark:bg-zinc-950/40 space-y-3 animate-in slide-in-from-bottom-1 duration-150 rounded-b-xl">
      <!-- Restore to Oldest -->
      <div class="flex items-start gap-3 p-3 rounded-lg border border-zinc-200 dark:border-zinc-800/80 bg-white dark:bg-zinc-900/60">
        <div class="flex-1 min-w-0">
          <p class="text-xs font-bold text-zinc-700 dark:text-zinc-200">{{ $t('rollback.restore_all') || 'Restore to Oldest Backup' }}</p>
          <p class="text-[10px] text-zinc-400 mt-0.5 leading-relaxed">{{ $t('rollback.restore_all_desc') || 'Reverts all files to the oldest recorded state and removes all intermediate backups.' }}</p>
        </div>
        <div v-if="backupGroupCount > 0">
          <div v-if="pendingRestoreAll" class="flex flex-col items-end gap-1.5">
            <span class="text-[10px] text-rose-500 font-bold">{{ $t('rollback.warn_delete_all', { n: backupGroupCount }) || `All ${backupGroupCount} backups will be removed` }}</span>
            <div class="flex gap-1.5">
              <button @click="emit('confirm-restore-all')" class="px-3 py-1 bg-rose-500 hover:bg-rose-600 text-white rounded-md text-[10px] font-bold transition-all shadow-sm active:scale-95">
                {{ $t('common.confirm') || 'Confirm' }}
              </button>
              <button @click="emit('cancel-restore-all')" class="px-3 py-1 bg-zinc-200 dark:bg-zinc-700 hover:bg-zinc-300 dark:hover:bg-zinc-600 text-zinc-700 dark:text-zinc-300 rounded-md text-[10px] font-bold transition-all active:scale-95">
                {{ $t('common.cancel') || 'Cancel' }}
              </button>
            </div>
          </div>
          <button v-else @click="emit('request-restore-all')" class="px-3 py-1.5 text-[11px] font-bold text-amber-600 dark:text-amber-400 border border-amber-400/40 rounded-lg hover:bg-amber-500/10 transition-colors active:scale-95">
            {{ $t('rollback.restore_all_action') || 'Restore...' }}
          </button>
        </div>
        <span v-else class="text-[10px] text-zinc-400 italic self-center">{{ $t('rollback.no_backups_short') || 'No backups' }}</span>
      </div>

      <!-- Delete All Backups -->
      <div class="flex items-start gap-3 p-3 rounded-lg border border-rose-200/50 dark:border-rose-900/40 bg-rose-50/40 dark:bg-rose-950/10">
        <div class="flex-1 min-w-0">
          <p class="text-xs font-bold text-zinc-700 dark:text-zinc-200">{{ $t('rollback.clean_backups') || 'Delete All Backup Files' }}</p>
          <p class="text-[10px] text-zinc-400 mt-0.5 leading-relaxed">{{ $t('rollback.clean_backups_desc') || 'Permanently removes all .BAK files from the target folder. This cannot be undone.' }}</p>
        </div>
        <div v-if="backupFileCount > 0">
          <div v-if="showCleanConfirm" class="flex flex-col items-end gap-1.5 animate-in fade-in duration-150">
            <span class="text-[10px] text-rose-500 font-bold">{{ $t('rollback.warn_clean') || 'Type WIPE to confirm:' }}</span>
            <div class="flex items-center gap-1.5">
              <input
                type="text"
                v-model="cleanConfirmInput"
                placeholder="WIPE"
                class="w-14 px-1.5 py-1 text-[10px] font-mono uppercase font-bold text-center border rounded-md bg-white dark:bg-zinc-900 border-zinc-300 dark:border-zinc-700 focus:outline-none focus:border-rose-500 transition-colors"
              />
              <button
                @click="emit('confirm-clean')"
                :disabled="cleanLoading || cleanConfirmInput.toUpperCase() !== 'WIPE'"
                class="px-3 py-1 text-[10px] font-bold bg-rose-500 hover:bg-rose-600 disabled:bg-zinc-200 dark:disabled:bg-zinc-800 disabled:text-zinc-400 text-white rounded-md shadow-sm active:scale-95 transition-colors disabled:pointer-events-none"
              >
                {{ $t('common.confirm') || 'Delete' }}
              </button>
              <button @click="showCleanConfirm = false" class="px-3 py-1 text-[10px] font-bold bg-zinc-200 dark:bg-zinc-800 hover:bg-zinc-300 dark:hover:bg-zinc-700 text-zinc-700 dark:text-zinc-300 rounded-md shadow-sm active:scale-95 transition-colors">
                {{ $t('common.cancel') || 'Cancel' }}
              </button>
            </div>
          </div>
          <button v-else @click="showCleanConfirm = true" class="px-3 py-1.5 text-[11px] font-bold text-rose-600 dark:text-rose-400 border border-rose-400/40 rounded-lg hover:bg-rose-500/10 transition-colors active:scale-95">
            {{ $t('rollback.clean_action') || 'Delete...' }}
          </button>
        </div>
        <span v-else class="text-[10px] text-zinc-400 italic self-center">{{ $t('rollback.no_backups_short') || 'No backups' }}</span>
      </div>
    </div>
  </div>
</template>
