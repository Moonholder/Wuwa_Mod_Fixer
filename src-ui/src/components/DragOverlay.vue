<script setup lang="ts">
import { useAppStore } from '../stores/app'

const app = useAppStore()
</script>

<template>
  <Transition name="fade">
    <div
      v-if="app.isDragging"
      class="fixed inset-x-0 top-8 bottom-0 z-[80] bg-zinc-950/50 dark:bg-black/70 backdrop-blur-md flex items-center justify-center p-6 select-none pointer-events-none"
    >
      <div class="max-w-sm w-full bg-white/95 dark:bg-[#12141c]/95 border-2 border-dashed border-sky-500/80 dark:border-sky-400/80 rounded-2xl p-7 flex flex-col items-center gap-3.5 text-center shadow-2xl shadow-sky-500/10">
        <div class="w-14 h-14 rounded-2xl bg-sky-500/10 dark:bg-sky-400/10 border border-sky-500/20 dark:border-sky-400/20 flex items-center justify-center text-sky-500 dark:text-sky-400 shadow-inner">
          <svg class="w-7 h-7 animate-pulse" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2">
            <path stroke-linecap="round" stroke-linejoin="round" d="M3 7v10a2 2 0 002 2h14a2 2 0 002-2V9a2 2 0 00-2-2h-6l-2-2H5a2 2 0 00-2 2z" />
            <path stroke-linecap="round" stroke-linejoin="round" d="M12 11v6m-3-3l3 3 3-3" />
          </svg>
        </div>
        <div>
          <h3 class="text-base font-bold text-zinc-900 dark:text-white tracking-wide">
            {{ $t('app.drop_folder_here') }}
          </h3>
          <p class="text-[11.5px] text-zinc-500 dark:text-zinc-400 mt-1 font-mono">
            {{ $t('app.drag_hint') }}
          </p>
        </div>
      </div>
    </div>
  </Transition>
</template>
