<script setup lang="ts">
import { defineAsyncComponent, onMounted, onUnmounted } from 'vue'
import { useEditorStore } from '../../stores/editor'

const EditorVisualPanel = defineAsyncComponent(() => import('./EditorVisualPanel.vue'))
const EditorDiffPanel = defineAsyncComponent(() => import('./EditorDiffPanel.vue'))
const EditorCodePanel = defineAsyncComponent(() => import('./EditorCodePanel.vue'))

const editor = useEditorStore()

function onWindowKeydown(e: KeyboardEvent) {
  if (!editor.isOpen) return
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
    if (editor.activeTab === 'visual' && editor.hasVisualChanges) {
      e.preventDefault()
      void editor.saveVisualChanges()
      return
    }
    if (editor.activeTab === 'code' && editor.isCodeDirty) {
      e.preventDefault()
      void editor.saveActiveCode()
      return
    }
  }
  if (e.key === 'Escape') {
    if (editor.previewTexturePath) {
      e.preventDefault()
      editor.closeTexturePreview()
      return
    }
    if (editor.showPackagePicker && editor.snapshot) {
      e.preventDefault()
      editor.showPackagePicker = false
      return
    }
    if (editor.unsavedActionConfirm) {
      e.preventDefault()
      editor.cancelUnsavedPrompt()
      return
    }
    e.preventDefault()
    editor.requestClose()
  }
}

onMounted(() => {
  window.addEventListener('keydown', onWindowKeydown)
})

onUnmounted(() => {
  window.removeEventListener('keydown', onWindowKeydown)
})
</script>

<template>
  <Teleport to="body">
    <div
      v-if="editor.isOpen"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/55 backdrop-blur-xs p-3 sm:p-5"
    >
      <div
        class="w-full max-w-6xl h-[88vh] rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 shadow-2xl flex flex-col overflow-hidden"
      >
        <!-- Workbench Header -->
        <header class="px-4 py-3 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-900/70 flex items-center justify-between gap-3 shrink-0 flex-wrap">
          <div class="flex items-center gap-2.5 min-w-0">
            <div class="w-7 h-7 rounded-lg bg-sky-500/15 text-sky-600 dark:text-sky-400 flex items-center justify-center font-mono font-bold text-xs shrink-0">
              INI
            </div>
            <div class="min-w-0">
              <div class="flex items-center gap-2">
                <h2 class="text-sm font-bold truncate">
                  {{ editor.snapshot?.display_name || $t('editor.workbench_title') }}
                </h2>
                <button
                  v-if="editor.availablePackages.length > 1"
                  @click="editor.showPackagePicker = !editor.showPackagePicker"
                  class="px-2 py-0.5 rounded-md border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 text-[11px] text-zinc-600 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer shrink-0"
                >
                  {{ $t('editor.switch_package') }}
                </button>
              </div>
              <p class="text-[11px] font-mono text-zinc-400 truncate">
                {{ editor.snapshot?.root_dir || editor.workspaceRoot }}
              </p>
            </div>
          </div>

          <!-- Mode tabs & save controls -->
          <div class="flex items-center gap-2.5 flex-wrap">
            <!-- Tabs -->
            <div class="flex items-center rounded-xl bg-zinc-200/80 dark:bg-zinc-800 p-0.5 text-xs">
              <button
                @click="editor.setTab('visual')"
                :class="[
                  'px-3 py-1 rounded-lg font-medium transition-colors cursor-pointer flex items-center gap-1.5',
                  editor.activeTab === 'visual'
                    ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200',
                ]"
              >
                <span>{{ $t('editor.tab_visual') }}</span>
                <span
                  v-if="editor.hasVisualChanges"
                  class="px-1.5 rounded-full bg-sky-500 text-white text-[10px] font-mono"
                >
                  {{ editor.pendingVisualCount }}
                </span>
              </button>
              <button
                @click="editor.setTab('diff')"
                :class="[
                  'px-3 py-1 rounded-lg font-medium transition-colors cursor-pointer',
                  editor.activeTab === 'diff'
                    ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200',
                ]"
              >
                {{ $t('editor.tab_diff') }}
              </button>
              <button
                @click="editor.setTab('code')"
                :class="[
                  'px-3 py-1 rounded-lg font-medium transition-colors cursor-pointer flex items-center gap-1.5',
                  editor.activeTab === 'code'
                    ? 'bg-white dark:bg-zinc-900 text-zinc-900 dark:text-zinc-100 shadow-xs'
                    : 'text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200',
                ]"
              >
                <span>{{ $t('editor.tab_code') }}</span>
                <span
                  v-if="editor.isCodeDirty"
                  class="w-1.5 h-1.5 rounded-full bg-amber-500"
                />
              </button>
            </div>

            <!-- Backup toggle -->
            <label
              class="flex items-center gap-1.5 text-[11px] text-zinc-600 dark:text-zinc-400 cursor-pointer select-none px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white/70 dark:bg-zinc-900/70"
            >
              <input
                v-model="editor.createBackupOnSave"
                type="checkbox"
                class="rounded accent-sky-600 cursor-pointer"
              />
              <span>{{ $t('editor.create_backup_toggle') }}</span>
            </label>

            <!-- Save active button -->
            <button
              v-if="editor.activeTab === 'code'"
              @click="editor.saveActiveCode()"
              :disabled="editor.saving || !editor.isCodeDirty"
              class="px-3 py-1.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer transition-colors"
            >
              {{ editor.saving ? $t('editor.saving') : $t('editor.save_file') }}
            </button>
            <button
              v-else-if="editor.activeTab === 'visual' && editor.hasVisualChanges"
              @click="editor.saveVisualChanges()"
              :disabled="editor.saving"
              class="px-3 py-1.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer transition-colors"
            >
              {{ editor.saving ? $t('editor.saving') : $t('editor.apply_batch_save') }}
            </button>

            <!-- Close -->
            <button
              @click="editor.requestClose()"
              class="p-1.5 rounded-lg text-zinc-400 hover:text-zinc-800 dark:hover:text-zinc-100 hover:bg-zinc-200/70 dark:hover:bg-zinc-800 cursor-pointer transition-colors"
              :title="$t('editor.close')"
            >
              <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
                <path stroke-linecap="round" stroke-linejoin="round" d="M6 18L18 6M6 6l12 12" />
              </svg>
            </button>
          </div>
        </header>

        <!-- Revision conflict bar -->
        <div
          v-if="editor.revisionConflictMsg"
          class="px-4 py-2 bg-red-500/12 border-b border-red-500/30 text-xs text-red-700 dark:text-red-300 flex items-center justify-between gap-2 shrink-0"
        >
          <span>{{ $t('editor.revision_conflict_banner') }}</span>
          <button
            @click="editor.reloadActiveFileFromDisk()"
            class="px-2.5 py-1 rounded-md bg-red-600 text-white font-medium hover:bg-red-500 cursor-pointer shrink-0"
          >
            {{ $t('editor.reload_from_disk') }}
          </button>
        </div>

        <!-- Unsaved changes inline confirmation bar -->
        <div
          v-if="editor.unsavedActionConfirm"
          class="px-4 py-2 bg-amber-500/15 border-b border-amber-500/35 text-xs text-amber-800 dark:text-amber-200 flex items-center justify-between gap-2 shrink-0"
        >
          <span>{{ $t('editor.unsaved_confirm_prompt') }}</span>
          <div class="flex items-center gap-2 shrink-0">
            <button
              @click="editor.cancelUnsavedPrompt()"
              class="px-2.5 py-1 rounded-md border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 cursor-pointer"
            >
              {{ $t('editor.cancel') }}
            </button>
            <button
              @click="editor.confirmDiscardAndProceed()"
              class="px-2.5 py-1 rounded-md bg-amber-600 text-white font-medium hover:bg-amber-500 cursor-pointer"
            >
              {{ $t('editor.discard_and_continue') }}
            </button>
          </div>
        </div>

        <!-- Workspace Package Picker Drawer (when switching between mods) -->
        <div
          v-if="editor.showPackagePicker"
          class="border-b border-zinc-200 dark:border-zinc-800 bg-zinc-100/70 dark:bg-zinc-900/80 px-4 py-3 max-h-56 overflow-y-auto shrink-0"
        >
          <div class="flex items-center justify-between mb-2">
            <span class="text-xs font-semibold text-zinc-700 dark:text-zinc-200">
              {{ $t('editor.select_package_title') }} ({{ editor.availablePackages.length }})
            </span>
            <button
              v-if="editor.snapshot"
              @click="editor.showPackagePicker = false"
              class="text-xs text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 cursor-pointer"
            >
              {{ $t('editor.close') }}
            </button>
          </div>
          <div v-if="editor.loadingPackages" class="text-xs text-zinc-400 py-3">
            {{ $t('editor.loading') }}
          </div>
          <div v-else class="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2">
            <button
              v-for="pkg in editor.availablePackages"
              :key="pkg.root_dir"
              @click="editor.requestSwitchPackage(pkg.root_dir)"
              class="text-left px-3 py-2 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 hover:border-sky-500/50 transition-colors cursor-pointer"
            >
              <div class="font-medium text-xs text-zinc-800 dark:text-zinc-100 truncate">
                {{ pkg.display_name }}
              </div>
              <div class="text-[10px] font-mono text-zinc-400 mt-0.5">
                {{ pkg.ini_count }} INI
              </div>
            </button>
          </div>
        </div>

        <!-- Body content -->
        <main class="flex-1 min-h-0 overflow-hidden relative">
          <div
            v-if="editor.loadingSnapshot"
            class="h-full flex items-center justify-center text-sm text-zinc-400"
          >
            {{ $t('editor.loading') }}
          </div>
          <div
            v-else-if="editor.loadError"
            class="h-full flex flex-col items-center justify-center p-6 text-center space-y-2"
          >
            <div class="text-sm font-medium text-red-500">{{ editor.loadError }}</div>
          </div>
          <template v-else-if="editor.snapshot">
            <EditorVisualPanel v-if="editor.activeTab === 'visual'" />
            <EditorDiffPanel v-else-if="editor.activeTab === 'diff'" />
            <EditorCodePanel v-else />
          </template>
          <div
            v-else
            class="h-full flex items-center justify-center text-xs text-zinc-400"
          >
            {{ $t('editor.no_packages_found') }}
          </div>

          <!-- Texture Preview Overlay Lightbox -->
          <div
            v-if="editor.previewTexturePath"
            class="absolute inset-0 z-30 bg-black/70 backdrop-blur-xs flex items-center justify-center p-6"
            @click.self="editor.closeTexturePreview()"
          >
            <div class="w-full max-w-md rounded-2xl border border-zinc-700 bg-zinc-950 text-zinc-100 shadow-2xl overflow-hidden">
              <div class="px-4 py-2.5 border-b border-zinc-800 flex items-center justify-between gap-2">
                <span class="font-mono text-xs font-semibold truncate">{{ editor.previewTextureTitle }}</span>
                <button
                  @click="editor.closeTexturePreview()"
                  class="text-zinc-400 hover:text-white text-xs cursor-pointer"
                >
                  ✕
                </button>
              </div>
              <div class="p-4 flex flex-col items-center gap-3">
                <div v-if="editor.loadingTexture" class="py-12 text-xs text-zinc-400">
                  {{ $t('editor.loading') }}
                </div>
                <template v-else-if="editor.previewTexture">
                  <div
                    v-if="editor.previewTexture.data_url"
                    class="w-72 h-72 rounded-xl border border-zinc-800 overflow-hidden flex items-center justify-center bg-[repeating-conic-gradient(#27272a_0%_25%,#18181b_0%_50%)] bg-[length:16px_16px]"
                  >
                    <img
                      :src="editor.previewTexture.data_url"
                      :alt="editor.previewTextureTitle"
                      class="max-w-full max-h-full object-contain"
                    />
                  </div>
                  <div
                    v-else
                    class="w-72 py-10 px-4 rounded-xl border border-red-500/30 bg-red-500/10 text-center text-xs text-red-300"
                  >
                    {{ editor.previewTexture.decode_error || $t('editor.preview_decode_failed') }}
                  </div>

                  <div class="w-full grid grid-cols-3 gap-2 text-center text-[11px] font-mono bg-zinc-900 rounded-xl p-2.5 border border-zinc-800">
                    <div>
                      <div class="text-[9px] text-zinc-500 uppercase">Size</div>
                      <div>{{ editor.previewTexture.width }}×{{ editor.previewTexture.height }}</div>
                    </div>
                    <div>
                      <div class="text-[9px] text-zinc-500 uppercase">Format</div>
                      <div>{{ editor.previewTexture.format_name || 'N/A' }}</div>
                    </div>
                    <div>
                      <div class="text-[9px] text-zinc-500 uppercase">Space</div>
                      <div>{{ editor.previewTexture.is_srgb === true ? 'sRGB' : editor.previewTexture.is_srgb === false ? 'Linear' : '-' }}</div>
                    </div>
                  </div>
                </template>
              </div>
            </div>
          </div>
        </main>
      </div>
    </div>
  </Teleport>
</template>
