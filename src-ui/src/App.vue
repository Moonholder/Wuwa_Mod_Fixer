<script setup lang="ts">
import { computed, defineAsyncComponent, ref, onMounted, onUnmounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useFixStore } from './stores/fix'
import { useSettingsStore } from './stores/settings'
import { useUpdateStore } from './stores/update'
import { useAppStore } from './stores/app'
import { useEditorStore } from './stores/editor'
import { useAppWindow } from './composables/useAppWindow'
import { normalizeSlotPolicy, type FixRequestPayload } from './types/ipc'
import TitleBar from './components/TitleBar.vue'
import ModDropZone from './components/ModDropZone.vue'
import FixOptions from './components/FixOptions.vue'
import FixActionBar from './components/FixActionBar.vue'
import UpdateModal from './components/UpdateModal.vue'
import LogConsole from './components/LogConsole.vue'
import Rollback from './components/Rollback.vue'
import SlotOverlapDrawer from './components/SlotOverlapDrawer.vue'
import AppFooter from './components/AppFooter.vue'
import DragOverlay from './components/DragOverlay.vue'
import ToastStack from './components/ToastStack.vue'

const PackageEditorModal = defineAsyncComponent(() => import('./components/editor/PackageEditorModal.vue'))

const fix = useFixStore()
const settings = useSettingsStore()
const update = useUpdateStore()
const app = useAppStore()
const editor = useEditorStore()
const { t, locale } = useI18n()
const { os, isMaximized, initWindow, cleanupWindow } = useAppWindow()

const isDev = import.meta.env.DEV
const fixFinished = ref(false)
const showUpToDateFeedback = ref(false)

watch(locale, async () => {
  await app.fetchAndPrintIntroLogs(true, locale.value)
})

watch(
  () => settings.last_folder,
  (nextFolder, prevFolder) => {
    if (nextFolder !== prevFolder) {
      fix.clearReports()
      void editor.handleWorkspaceFolderChange(nextFolder ?? null)
    }
  }
)

const optionsInfo = computed(() => {
  const parts = [
    `dHash=${app.options.enableDhashConvert}`,
    `slotPolicy=${normalizeSlotPolicy(settings.slot_overlap_policy)}`,
    ...(app.options.enableDhashConvert ? [] : [`derived=${app.options.enableTextureOverride}`]),
    `rendering33=${app.options.enableRendering33Fix}`,
    `aemeath=${app.options.enableFixAemeathMech}`,
    `aeroMode=${app.options.aeroFixMode}`,
  ]
  return parts.join(', ')
})

function buildFixRequest(dryRun: boolean): FixRequestPayload {
  return {
    target_dir: settings.last_folder ?? '',
    dry_run: dryRun,
    options: {
      enable_texture_override: app.options.enableDhashConvert ? false : app.options.enableTextureOverride,
      enable_stable_texture: false,
      enable_fix_aemeath_mech: app.options.enableFixAemeathMech,
      enable_rendering33_fix: app.options.enableRendering33Fix,
      aero_fix_mode: app.options.aeroFixMode,
      enable_dhash_convert: app.options.enableDhashConvert,
      slot_overlap_policy: normalizeSlotPolicy(settings.slot_overlap_policy),
      dry_run: dryRun,
    },
  }
}

async function startFix() {
  if (!settings.last_folder) return
  fixFinished.value = false
  await fix.startFix(buildFixRequest(false))
  fixFinished.value = true
  setTimeout(() => {
    fixFinished.value = false
  }, 3500)
}

async function previewFix() {
  if (!settings.last_folder || fix.running || fix.isVerifying) return
  await fix.previewFix(buildFixRequest(true))
}

async function verifyDirectory() {
  if (!settings.last_folder || fix.running || fix.isVerifying) return
  await fix.verifyDirectory(settings.last_folder)
}

function changeLang(lang: string) {
  settings.setLanguage(lang)
}

function applyTheme(isLight: boolean) {
  if (isLight) {
    document.documentElement.classList.remove('dark')
  } else {
    document.documentElement.classList.add('dark')
  }
}

function toggleTheme() {
  settings.light_theme = !settings.light_theme
  applyTheme(settings.light_theme)
  settings.save()
}

async function manualCheckUpdate() {
  if (update.checking) return
  showUpToDateFeedback.value = false
  const success = await update.checkUpdate(true)
  if (!success) {
    app.showToast(t('console.config_failed') || 'Failed to check updates', 'error')
    return
  }
  if (!update.status || !update.status.available) {
    showUpToDateFeedback.value = true
    setTimeout(() => {
      showUpToDateFeedback.value = false
    }, 2500)
  }
}

async function handleConfigUpdated(fromManual = false) {
  await app.fetchConfigMeta()
  await app.fetchAndPrintIntroLogs(true, locale.value)
  if (!fromManual && isDev) {
    app.showToast(t('console.config_updated') || '配置已热重载', 'success')
    fix.pushLog('SUCCESS', `[DEV] ${t('console.config_updated')} (v${app.configMeta.version})`)
  }
}

onMounted(async () => {
  try {
    await settings.load()
    app.syncFromSettings(settings.enable_dhash_convert)
    applyTheme(settings.light_theme ?? false)
    await initWindow(handleConfigUpdated)
  } catch (e) {
    console.error('Window initialization failed:', e)
  }

  await app.fetchConfigMeta()
  await app.detectMainland()
  await app.fetchAndPrintIntroLogs(false, locale.value)

  if (!isDev) {
    update.checkUpdate()
  }
})

onUnmounted(() => {
  cleanupWindow()
})
</script>

<template>
  <div
    :class="[
      'bg-[#f4f5f6] dark:bg-[#0a0b0d] text-zinc-900 dark:text-zinc-100 font-sans overflow-hidden transition-colors duration-300 flex flex-col',
      (os === 'linux' || isMaximized)
        ? 'absolute inset-0 rounded-none ring-0 shadow-none'
        : 'absolute inset-0 rounded-none border border-zinc-300/60 dark:border-zinc-800/80 shadow-none'
    ]"
  >
    <TitleBar />

    <!-- Ambient background glow -->
    <div class="absolute top-0 right-0 w-[40%] h-[40%] bg-gradient-to-br from-sky-500/5 to-transparent blur-[120px] pointer-events-none" />

    <div class="flex-1 flex flex-col px-3 lg:px-4 pb-3 w-full relative z-10 min-h-0">
      <main class="flex-1 flex flex-col lg:flex-row gap-3 min-h-0 w-full overflow-y-auto lg:overflow-hidden hide-scrollbar pt-3">
        <!-- Left options panel -->
        <div class="w-full lg:w-[45%] lg:min-w-[400px] lg:max-w-[480px] shrink-0 flex flex-col bg-white/80 dark:bg-[#14161d]/85 backdrop-blur-2xl rounded-xl border border-zinc-200/80 dark:border-white/5 shadow-sm shadow-zinc-950/5 h-[55vh] max-h-[calc(100vh-160px)] lg:max-h-none lg:h-full overflow-hidden">
          <!-- Shared Panel Header with Segmented Control -->
          <div class="px-4 py-3 shrink-0 flex select-none border-b border-zinc-200/80 dark:border-white/5 rounded-t-xl bg-zinc-50/80 dark:bg-[#101115]/80 justify-center">
            <div class="w-full grid grid-cols-2 bg-zinc-200/50 dark:bg-[#0a0b0d] p-1 rounded-[10px] border border-black/5 dark:border-white/5 shadow-inner">
              <button
                @click="app.currentView = 'main'"
                class="py-1.5 text-[12px] rounded-md transition-all font-medium duration-200 flex justify-center items-center gap-1.5"
                :class="app.currentView === 'main' ? 'bg-white dark:bg-[#1f2128] text-zinc-900 dark:text-white shadow-sm ring-1 ring-black/5 dark:ring-white/5' : 'text-zinc-500 dark:text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-300'"
              >
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2.2">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
                  <path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
                </svg>
                {{ $t('app.tab_fix') }}
              </button>
              <button
                @click="app.currentView = 'rollback'"
                class="py-1.5 text-[12px] rounded-md transition-all font-medium duration-200 flex justify-center items-center gap-1.5"
                :class="app.currentView === 'rollback' ? 'bg-white dark:bg-[#1f2128] text-zinc-900 dark:text-white shadow-sm ring-1 ring-black/5 dark:ring-white/5' : 'text-zinc-500 dark:text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-300'"
              >
                <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24" stroke-width="2.2">
                  <path stroke-linecap="round" stroke-linejoin="round" d="M12 8v4l3 3m6-3a9 9 0 11-18 0 9 9 0 0118 0z" />
                </svg>
                {{ $t('app.tab_rollback') }}
              </button>
            </div>
          </div>

          <div class="flex-1 min-h-0 flex flex-col relative">
            <Transition name="fade" mode="out-in">
              <div v-if="app.currentView === 'main'" key="main-view" class="flex flex-col flex-1 min-h-0 w-full">
                <ModDropZone />
                <FixOptions />
                <FixActionBar
                  :fix-finished="fixFinished"
                  @start-fix="startFix"
                  @preview-fix="previewFix"
                  @verify-directory="verifyDirectory"
                  @dismiss-finished="fixFinished = false"
                />
              </div>

              <Rollback v-else key="rollback-view" @back="app.currentView = 'main'" />
            </Transition>
          </div>
        </div>

        <!-- Right console panel -->
        <div class="w-full lg:flex-1 h-[40vh] min-h-[250px] lg:h-full shrink-0 lg:shrink min-h-0 min-w-0">
          <LogConsole :modPath="settings.last_folder" :optionsInfo="optionsInfo" @apply-preview="startFix" @verify-directory="verifyDirectory" @config-updated="() => handleConfigUpdated(true)" />
        </div>
      </main>

      <AppFooter
        :is-dev="isDev"
        :show-up-to-date-feedback="showUpToDateFeedback"
        @check-update="manualCheckUpdate"
        @change-lang="changeLang"
        @toggle-theme="toggleTheme"
      />
    </div>
  </div>

  <UpdateModal />
  <SlotOverlapDrawer />
  <PackageEditorModal />
  <DragOverlay />
  <ToastStack />
</template>
