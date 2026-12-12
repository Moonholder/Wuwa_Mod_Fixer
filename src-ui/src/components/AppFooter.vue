<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { useFixStore } from '../stores/fix'
import { useSettingsStore } from '../stores/settings'
import { useUpdateStore } from '../stores/update'
import { useAppStore } from '../stores/app'

defineProps<{
  isDev: boolean
  showUpToDateFeedback: boolean
}>()

const emit = defineEmits<{
  'check-update': []
  'change-lang': [lang: string]
  'toggle-theme': []
}>()

const fix = useFixStore()
const settings = useSettingsStore()
const update = useUpdateStore()
const app = useAppStore()
const { locale } = useI18n()

function onLanguageChange(e: Event) {
  emit('change-lang', (e.target as HTMLSelectElement).value)
}
</script>

<template>
  <footer class="mt-2 flex justify-between items-center text-xs text-zinc-500 dark:text-zinc-400 shrink-0 px-1.5 select-none">
    <!-- Status indicator & Version info -->
    <div class="flex items-center gap-3">
      <div class="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider">
        <span
          class="w-1.5 h-1.5 rounded-full"
          :class="[fix.running ? 'bg-sky-500 animate-pulse' : (fix.isCancelling ? 'bg-amber-500 animate-pulse' : 'bg-emerald-500')]"
        />
        <span class="text-zinc-500 dark:text-zinc-400 font-mono tracking-widest">
          {{ fix.running ? 'FIXING' : (fix.isCancelling ? 'CANCELLING' : 'READY') }}
        </span>
      </div>
      <span class="text-zinc-300 dark:text-zinc-800">|</span>
      <span class="text-[10px] font-mono text-zinc-400 dark:text-zinc-500 font-semibold">
        v{{ app.configMeta.app_version }} (cfg: {{ app.configMeta.version }})
        <span v-if="app.configMeta.build_tag" class="text-sky-500 dark:text-sky-400 font-bold ml-1">
          [TEST {{ app.configMeta.build_tag }}]
        </span>
        <span v-else-if="isDev" class="text-amber-500 dark:text-amber-400 font-bold ml-1">
          [DEV]
        </span>
      </span>
    </div>

    <div class="flex items-center gap-2.5">
      <!-- Support button -->
      <button
        @click="app.openSupport"
        class="group px-2.5 py-1 rounded-full border border-pink-400/20 dark:border-pink-500/20 bg-pink-500/5 text-pink-600 dark:text-pink-400 hover:bg-pink-500/15 dark:hover:bg-pink-500/25 hover:border-pink-400/40 dark:hover:border-pink-500/40 transition-all font-bold text-[10px] flex items-center gap-1 select-none"
      >
        <svg class="w-3 h-3 group-hover:scale-110 transition-transform" fill="currentColor" viewBox="0 0 24 24">
          <path d="M12 21.35l-1.45-1.32C5.4 15.36 2 12.28 2 8.5 2 5.42 4.42 3 7.5 3c1.74 0 3.41.81 4.5 2.09C13.09 3.81 14.76 3 16.5 3 19.58 3 22 5.42 22 8.5c0 3.78-3.4 6.86-8.55 11.54L12 21.35z" />
        </svg>
        {{ $t('app.support') }}
      </button>

      <!-- Check Update button -->
      <button
        @click="emit('check-update')"
        :disabled="update.checking || showUpToDateFeedback"
        class="group px-2.5 py-1 rounded-full border transition-all font-bold text-[10px] flex items-center gap-1 active:scale-[0.97]"
        :class="[
          update.checking
            ? 'border-zinc-200 dark:border-zinc-800 bg-zinc-100/50 dark:bg-zinc-900/50 text-zinc-400 dark:text-zinc-500 cursor-not-allowed'
            : showUpToDateFeedback
              ? 'border-emerald-500 bg-emerald-500 text-white shadow-emerald-500/20'
              : 'border-sky-400/30 dark:border-sky-500/30 bg-sky-500/5 text-sky-600 dark:text-sky-400 hover:bg-sky-500/15 dark:hover:bg-sky-500/25 hover:border-sky-400/50 dark:hover:border-sky-500/50'
        ]"
      >
        <svg v-if="update.checking" class="w-3 h-3 animate-spin" fill="none" viewBox="0 0 24 24">
          <circle class="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" stroke-width="3" />
          <path class="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4zm2 5.291A7.962 7.962 0 014 12H0c0 3.042 1.135 5.824 3 7.938l3-2.647z" />
        </svg>
        <svg v-else-if="showUpToDateFeedback" class="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="3" d="M5 13l4 4L19 7" />
        </svg>
        <svg v-else class="w-3 h-3 group-hover:rotate-180 transition-transform duration-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
        </svg>
        <span>
          {{
            update.checking
              ? $t('update.checking')
              : showUpToDateFeedback
                ? $t('update.up_to_date')
                : $t('update.check')
          }}
        </span>
      </button>

      <span class="text-zinc-300 dark:text-zinc-800">|</span>

      <!-- Language select -->
      <div class="flex items-center gap-1.5">
        <svg class="w-3.5 h-3.5 text-zinc-400 dark:text-zinc-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M3 5h12M9 3v2m1.048 9.5A18.022 18.022 0 016.412 9m6.088 9h7M11 21l5-10 5 10M12.751 5C11.783 10.77 8.07 15.61 3 18.129" />
        </svg>
        <select
          :value="locale"
          @change="onLanguageChange"
          class="bg-transparent border-none outline-none font-bold cursor-pointer appearance-none text-zinc-500 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-white transition-colors text-[11px]"
        >
          <option value="en" class="bg-white dark:bg-zinc-800 text-zinc-900 dark:text-white">English</option>
          <option value="zh" class="bg-white dark:bg-zinc-800 text-zinc-900 dark:text-white">简体中文</option>
          <option value="zh-Hant" class="bg-white dark:bg-zinc-800 text-zinc-900 dark:text-white">繁體中文</option>
          <option value="ja" class="bg-white dark:bg-zinc-800 text-zinc-900 dark:text-white">日本語</option>
          <option value="ko" class="bg-white dark:bg-zinc-800 text-zinc-900 dark:text-white">한국어</option>
          <option value="ua" class="bg-white dark:bg-zinc-800 text-zinc-900 dark:text-white">Українська</option>
        </select>
      </div>

      <span class="text-zinc-300 dark:text-zinc-800">|</span>

      <!-- GitHub button -->
      <button
        @click="app.openGithub"
        class="flex items-center justify-center w-6 h-6 hover:text-zinc-900 dark:hover:text-white transition-colors rounded hover:bg-zinc-200/60 dark:hover:bg-zinc-800/60"
        title="GitHub Repository"
      >
        <svg class="w-3.5 h-3.5" fill="currentColor" viewBox="0 0 24 24">
          <path d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12" />
        </svg>
      </button>

      <!-- Theme toggle button -->
      <button
        @click="emit('toggle-theme')"
        class="flex items-center justify-center w-6 h-6 hover:text-zinc-900 dark:hover:text-white transition-colors rounded hover:bg-zinc-200/60 dark:hover:bg-zinc-800/60"
        :title="$t('settings.theme')"
      >
        <svg v-if="!settings.light_theme" class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 3v1m0 16v1m9-9h-1M4 12H3m15.364 6.364l-.707-.707M6.343 6.343l-.707-.707m12.728 0l-.707.707M6.343 17.657l-.707.707M16 12a4 4 0 11-8 0 4 4 0 018 0z" />
        </svg>
        <svg v-else class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M20.354 15.354A9 9 0 018.646 3.646 9.003 9.003 0 0012 21a9.003 9.003 0 008.354-5.646z" />
        </svg>
      </button>
    </div>
  </footer>
</template>
