<script setup lang="ts">
import { useAppStore } from '../stores/app'

const app = useAppStore()
</script>

<template>
  <div class="fixed top-12 right-4 z-[999] flex flex-col gap-2 pointer-events-none max-w-sm w-full px-4 select-none">
    <TransitionGroup name="toast" tag="div" class="flex flex-col gap-2 w-full items-end">
      <div
        v-for="t in app.toasts"
        :key="t.id"
        class="pointer-events-auto px-4 py-2.5 rounded-xl border border-zinc-200 dark:border-zinc-800 backdrop-blur-md shadow-lg flex items-center gap-2.5 animate-in slide-in-from-right duration-200 font-sans text-xs font-bold leading-none"
        :class="[
          t.type === 'success'
            ? 'bg-emerald-500/10 border-emerald-500/20 text-emerald-600 dark:text-emerald-400 shadow-emerald-500/5'
            : t.type === 'error'
              ? 'bg-rose-500/10 border-rose-500/20 text-rose-600 dark:text-rose-400 shadow-rose-500/5'
              : 'bg-sky-500/10 border-sky-500/20 text-sky-600 dark:text-sky-400 shadow-sky-500/5'
        ]"
      >
        <svg v-if="t.type === 'success'" class="w-4 h-4 text-emerald-500 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
        <svg v-else-if="t.type === 'error'" class="w-4 h-4 text-rose-500 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M10 14l2-2m0 0l2-2m-2 2l-2-2m2 2l2 2m7-2a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
        <svg v-else class="w-4 h-4 text-sky-500 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2.5" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
        <span class="truncate pr-1">{{ t.message }}</span>
      </div>
    </TransitionGroup>
  </div>
</template>
