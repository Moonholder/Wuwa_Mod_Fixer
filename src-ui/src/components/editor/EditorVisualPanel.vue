<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue'
import { useEditorStore } from '../../stores/editor'
import { formatKeyboardEventTo3DMigoto, SPECIAL_3DMIGOTO_KEYS } from '../../utils/keybindRecorder'
import type { ResourceAssetEntry } from '../../types/editor'

const editor = useEditorStore()

const recordingKeyId = ref<string | null>(null)
const resourceFilter = ref<'all' | 'texture' | 'buffer' | 'missing'>('all')
const activeSpecialPicker = ref<string | null>(null)

function keyCardId(iniPath: string, sectionName: string): string {
  return `${iniPath}::${sectionName}`
}

let activeKeyListener: ((e: KeyboardEvent) => void) | null = null

function stopRecording() {
  if (activeKeyListener) {
    window.removeEventListener('keydown', activeKeyListener, true)
    activeKeyListener = null
  }
  recordingKeyId.value = null
}

function startRecording(iniPath: string, sectionName: string) {
  stopRecording()
  const id = keyCardId(iniPath, sectionName)
  recordingKeyId.value = id
  activeSpecialPicker.value = null

  activeKeyListener = (e: KeyboardEvent) => {
    e.preventDefault()
    e.stopPropagation()
    if (e.code === 'Escape') {
      stopRecording()
      return
    }
    const mapped = formatKeyboardEventTo3DMigoto(e)
    if (mapped) {
      editor.setKeybindDraft(iniPath, sectionName, mapped)
      stopRecording()
    }
  }
  window.addEventListener('keydown', activeKeyListener, true)
}

function toggleSpecialPicker(iniPath: string, sectionName: string) {
  const id = keyCardId(iniPath, sectionName)
  activeSpecialPicker.value = activeSpecialPicker.value === id ? null : id
}

function selectSpecialKey(iniPath: string, sectionName: string, keyName: string) {
  editor.setKeybindDraft(iniPath, sectionName, keyName)
  activeSpecialPicker.value = null
}

function onManualKeyInput(iniPath: string, sectionName: string, event: Event) {
  const value = (event.target as HTMLInputElement).value
  editor.setKeybindDraft(iniPath, sectionName, value)
}

function isKeyDirty(iniPath: string, sectionName: string): boolean {
  const norm = `${iniPath.replace(/\\/g, '/').toLowerCase()}::${sectionName.toLowerCase()}`
  return norm in editor.pendingKeyEdits
}

function isVarDirty(iniPath: string, varName: string): boolean {
  const norm = `${iniPath.replace(/\\/g, '/').toLowerCase()}::${varName.toLowerCase()}`
  return norm in editor.pendingVarEdits
}

function isPreviewable(entry: ResourceAssetEntry): boolean {
  if (entry.kind !== 'texture' || entry.status !== 'ok' || !entry.resolved_path) return false
  return /\.(dds|png|jpe?g|tga|webp|bmp)$/i.test(entry.resolved_path)
}

function formatBytes(bytes?: number | null): string | null {
  if (!bytes || bytes <= 0) return null
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function formatResourceSpecs(res: ResourceAssetEntry): string {
  if (res.kind === 'buffer') {
    return [
      res.format_name,
      res.stride ? `stride ${res.stride}` : null,
      formatBytes(res.file_size),
    ]
      .filter(Boolean)
      .join(' · ')
  }
  return [
    res.format_name,
    res.width && res.height ? `${res.width}×${res.height}` : null,
    res.is_srgb ? 'sRGB' : null,
    !res.width && res.file_size ? formatBytes(res.file_size) : null,
  ]
    .filter(Boolean)
    .join(' · ')
}

const filteredResources = computed(() => {
  const list = editor.snapshot?.resources ?? []
  if (resourceFilter.value === 'texture') {
    return list.filter((r) => r.kind === 'texture')
  }
  if (resourceFilter.value === 'buffer') {
    return list.filter((r) => r.kind === 'buffer')
  }
  if (resourceFilter.value === 'missing') {
    return list.filter((r) => r.status === 'missing_file' || r.status === 'invalid_path')
  }
  return list
})

const textureCount = computed(
  () => (editor.snapshot?.resources ?? []).filter((r) => r.kind === 'texture').length
)

const bufferCount = computed(
  () => (editor.snapshot?.resources ?? []).filter((r) => r.kind === 'buffer').length
)

const missingCount = computed(() => {
  return (editor.snapshot?.resources ?? []).filter(
    (r) => r.status === 'missing_file' || r.status === 'invalid_path'
  ).length
})

const groupedResourcesByIni = computed(() => {
  const map = new Map<string, ResourceAssetEntry[]>()
  for (const r of filteredResources.value) {
    const arr = map.get(r.rel_ini_path) ?? []
    arr.push(r)
    map.set(r.rel_ini_path, arr)
  }
  return Array.from(map.entries())
})

onUnmounted(() => {
  stopRecording()
})
</script>

<template>
  <div class="h-full overflow-y-auto p-4 space-y-5 text-xs">
    <!-- Pending visual edits batch commit bar -->
    <div
      v-if="editor.hasVisualChanges"
      class="sticky top-0 z-10 flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-sky-500/12 border border-sky-500/35 backdrop-blur-sm shadow-sm"
    >
      <div class="flex items-center gap-2 text-sky-700 dark:text-sky-300 font-medium">
        <span class="w-2 h-2 rounded-full bg-sky-500 animate-pulse" />
        <span>{{ $t('editor.visual_pending_banner', { count: editor.pendingVisualCount }) }}</span>
      </div>
      <div class="flex items-center gap-2">
        <button
          @click="editor.clearVisualDrafts()"
          :disabled="editor.saving"
          class="px-2.5 py-1 rounded-lg border border-zinc-300 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
        >
          {{ $t('editor.discard_changes') }}
        </button>
        <button
          @click="editor.saveVisualChanges()"
          :disabled="editor.saving"
          class="px-3 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white font-semibold shadow-sm transition-colors cursor-pointer"
        >
          {{ editor.saving ? $t('editor.saving') : $t('editor.apply_batch_save') }}
        </button>
      </div>
    </div>

    <!-- Section 1: Keybindings -->
    <section class="space-y-2.5">
      <div class="flex items-center justify-between">
        <h3 class="text-[11px] font-bold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
          {{ $t('editor.keybinds_heading') }} ({{ editor.snapshot?.keybinds.length ?? 0 }})
        </h3>
      </div>

      <div
        v-if="!editor.snapshot?.keybinds.length"
        class="px-3.5 py-3 rounded-xl border border-dashed border-zinc-200 dark:border-zinc-800 text-zinc-400 text-center"
      >
        {{ $t('editor.no_keybinds') }}
      </div>

      <div v-else class="grid grid-cols-1 md:grid-cols-2 gap-2.5">
        <div
          v-for="kb in editor.snapshot.keybinds"
          :key="keyCardId(kb.ini_path, kb.section_name)"
          :class="[
            'rounded-xl border p-3 space-y-2 transition-colors',
            isKeyDirty(kb.ini_path, kb.section_name)
              ? 'border-sky-500/60 bg-sky-500/5'
              : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/50',
          ]"
        >
          <div class="flex items-start justify-between gap-2">
            <div class="min-w-0">
              <div class="flex items-center gap-1.5 flex-wrap">
                <span class="font-mono font-semibold text-zinc-900 dark:text-zinc-100 truncate">
                  [{{ kb.section_name }}]
                </span>
                <span
                  v-if="kb.key_type"
                  class="px-1.5 py-0.5 rounded bg-zinc-200/70 dark:bg-zinc-800 text-[10px] text-zinc-600 dark:text-zinc-400"
                >
                  {{ kb.key_type }}
                </span>
                <span
                  v-if="isKeyDirty(kb.ini_path, kb.section_name)"
                  class="px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-600 dark:text-sky-300 text-[10px] font-medium"
                >
                  {{ $t('editor.modified_badge') }}
                </span>
              </div>
              <button
                @click="editor.jumpToLocation(kb.ini_path, kb.header_line, 'code')"
                class="mt-0.5 text-[10px] font-mono text-zinc-400 hover:text-sky-500 transition-colors cursor-pointer"
                :title="$t('editor.jump_to_code')"
              >
                {{ kb.rel_ini_path }}:L{{ kb.header_line }}
              </button>
            </div>

            <button
              v-if="isKeyDirty(kb.ini_path, kb.section_name)"
              @click="editor.setKeybindDraft(kb.ini_path, kb.section_name, kb.key)"
              class="text-[10px] text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 cursor-pointer shrink-0"
            >
              {{ $t('editor.reset') }}
            </button>
          </div>

          <div class="flex items-center gap-1.5">
            <input
              type="text"
              :value="editor.getEffectiveKey(kb.ini_path, kb.section_name, kb.key)"
              @input="onManualKeyInput(kb.ini_path, kb.section_name, $event)"
              spellcheck="false"
              class="flex-1 min-w-0 px-2.5 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 font-mono text-xs text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-1 focus:ring-sky-500"
            />
            <button
              @click="
                recordingKeyId === keyCardId(kb.ini_path, kb.section_name)
                  ? stopRecording()
                  : startRecording(kb.ini_path, kb.section_name)
              "
              :class="[
                'px-2.5 py-1.5 rounded-lg font-medium border transition-colors cursor-pointer shrink-0',
                recordingKeyId === keyCardId(kb.ini_path, kb.section_name)
                  ? 'bg-amber-500/20 border-amber-500 text-amber-600 dark:text-amber-300 animate-pulse'
                  : 'bg-zinc-100 dark:bg-zinc-800 border-zinc-200 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 hover:bg-zinc-200 dark:hover:bg-zinc-700',
              ]"
            >
              {{
                recordingKeyId === keyCardId(kb.ini_path, kb.section_name)
                  ? $t('editor.press_key')
                  : $t('editor.record_key')
              }}
            </button>
            <button
              @click="toggleSpecialPicker(kb.ini_path, kb.section_name)"
              class="px-2 py-1.5 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-zinc-100 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100 cursor-pointer shrink-0"
              :title="$t('editor.special_keys_hint')"
            >
              VK...
            </button>
          </div>

          <div
            v-if="activeSpecialPicker === keyCardId(kb.ini_path, kb.section_name)"
            class="flex flex-wrap gap-1 pt-1"
          >
            <button
              v-for="vk in SPECIAL_3DMIGOTO_KEYS"
              :key="vk"
              @click="selectSpecialKey(kb.ini_path, kb.section_name, vk)"
              class="px-1.5 py-0.5 rounded bg-zinc-200/80 dark:bg-zinc-800 hover:bg-sky-500/20 hover:text-sky-600 dark:hover:text-sky-300 font-mono text-[10px] text-zinc-700 dark:text-zinc-300 cursor-pointer"
            >
              {{ vk }}
            </button>
          </div>

          <div v-if="kb.assignments.length" class="flex flex-wrap gap-1.5 pt-0.5">
            <span
              v-for="(asgn, idx) in kb.assignments"
              :key="idx"
              class="px-1.5 py-0.5 rounded bg-zinc-200/50 dark:bg-zinc-800/70 font-mono text-[10px] text-zinc-600 dark:text-zinc-400"
            >
              {{ asgn.var_name }} = {{ asgn.value_expr }}
            </span>
          </div>
        </div>
      </div>
    </section>

    <!-- Section 2: Persistent Variables -->
    <section class="space-y-2.5">
      <h3 class="text-[11px] font-bold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
        {{ $t('editor.persist_vars_heading') }} ({{ editor.snapshot?.persist_vars.length ?? 0 }})
      </h3>

      <div
        v-if="!editor.snapshot?.persist_vars.length"
        class="px-3.5 py-3 rounded-xl border border-dashed border-zinc-200 dark:border-zinc-800 text-zinc-400 text-center"
      >
        {{ $t('editor.no_persist_vars') }}
      </div>

      <div v-else class="space-y-1.5">
        <div
          v-for="pv in editor.snapshot.persist_vars"
          :key="`${pv.ini_path}::${pv.var_name}`"
          :class="[
            'flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-3 py-2.5 rounded-xl border transition-colors',
            isVarDirty(pv.ini_path, pv.var_name)
              ? 'border-sky-500/60 bg-sky-500/5'
              : 'border-zinc-200 dark:border-zinc-800 bg-zinc-50/70 dark:bg-zinc-900/50',
          ]"
        >
          <div class="min-w-0 space-y-0.5">
            <div class="flex items-center gap-1.5 flex-wrap">
              <span class="font-mono font-semibold text-amber-600 dark:text-amber-400">
                {{ pv.var_name }}
              </span>
              <span
                v-if="pv.is_persist"
                class="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 text-[10px] font-medium"
              >
                persist
              </span>
              <span
                v-for="sec in pv.linked_key_sections"
                :key="sec"
                class="px-1.5 py-0.5 rounded bg-zinc-200/70 dark:bg-zinc-800 font-mono text-[10px] text-zinc-600 dark:text-zinc-400"
              >
                [{{ sec }}]
              </span>
              <button
                @click="editor.jumpToLocation(pv.ini_path, pv.line, 'code')"
                class="text-[10px] font-mono text-zinc-400 hover:text-sky-500 cursor-pointer"
              >
                {{ pv.rel_ini_path }}:L{{ pv.line }}
              </button>
            </div>
            <div v-if="pv.comment" class="text-[11px] text-zinc-500 dark:text-zinc-400">
              {{ pv.comment }}
            </div>
          </div>

          <div class="flex items-center gap-1.5 shrink-0">
            <!-- Cycle value quick pills -->
            <template v-if="pv.cycle_values.length > 0 && pv.cycle_values.length <= 10">
              <div class="flex items-center rounded-lg bg-zinc-200/70 dark:bg-zinc-800 p-0.5">
                <button
                  v-for="val in pv.cycle_values"
                  :key="val"
                  @click="editor.setPersistVarDraft(pv.ini_path, pv.var_name, val)"
                  :class="[
                    'px-2 py-0.5 rounded-md font-mono text-[11px] transition-colors cursor-pointer',
                    editor.getEffectiveVarValue(pv.ini_path, pv.var_name, pv.current_value) === val
                      ? 'bg-sky-600 text-white font-semibold shadow-xs'
                      : 'text-zinc-600 dark:text-zinc-400 hover:text-zinc-900 dark:hover:text-zinc-100',
                  ]"
                >
                  {{ val }}
                </button>
              </div>
            </template>

            <input
              type="text"
              :value="editor.getEffectiveVarValue(pv.ini_path, pv.var_name, pv.current_value)"
              @input="editor.setPersistVarDraft(pv.ini_path, pv.var_name, ($event.target as HTMLInputElement).value)"
              spellcheck="false"
              class="w-20 px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-950 font-mono text-xs text-center text-zinc-900 dark:text-zinc-100 focus:outline-none focus:ring-1 focus:ring-sky-500"
            />
          </div>
        </div>
      </div>
    </section>

    <!-- Section 3: Resource Health & Textures -->
    <section class="space-y-2.5">
      <div class="flex items-center justify-between gap-2 flex-wrap">
        <h3 class="text-[11px] font-bold uppercase tracking-wider text-zinc-500 dark:text-zinc-400">
          {{ $t('editor.resources_heading') }} ({{ editor.snapshot?.resources.length ?? 0 }})
        </h3>
        <div class="flex items-center gap-1 rounded-lg bg-zinc-100 dark:bg-zinc-900 p-0.5 border border-zinc-200 dark:border-zinc-800">
          <button
            @click="resourceFilter = 'all'"
            :class="[
              'px-2 py-0.5 rounded-md text-[11px] cursor-pointer transition-colors',
              resourceFilter === 'all'
                ? 'bg-white dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 font-medium shadow-xs'
                : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300',
            ]"
          >
            {{ $t('editor.filter_all') }}
          </button>
          <button
            v-if="textureCount > 0"
            @click="resourceFilter = 'texture'"
            :class="[
              'px-2 py-0.5 rounded-md text-[11px] cursor-pointer transition-colors',
              resourceFilter === 'texture'
                ? 'bg-pink-500/20 text-pink-600 dark:text-pink-300 font-medium'
                : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300',
            ]"
          >
            {{ $t('editor.filter_textures') }} ({{ textureCount }})
          </button>
          <button
            v-if="bufferCount > 0"
            @click="resourceFilter = 'buffer'"
            :class="[
              'px-2 py-0.5 rounded-md text-[11px] cursor-pointer transition-colors',
              resourceFilter === 'buffer'
                ? 'bg-cyan-500/20 text-cyan-600 dark:text-cyan-300 font-medium'
                : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300',
            ]"
          >
            {{ $t('editor.filter_buffers') }} ({{ bufferCount }})
          </button>
          <button
            @click="resourceFilter = 'missing'"
            :class="[
              'px-2 py-0.5 rounded-md text-[11px] cursor-pointer transition-colors',
              resourceFilter === 'missing'
                ? 'bg-amber-500/20 text-amber-600 dark:text-amber-300 font-medium'
                : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300',
            ]"
          >
            {{ $t('editor.filter_missing') }} ({{ missingCount }})
          </button>
        </div>
      </div>

      <div
        v-if="!filteredResources.length"
        class="px-3.5 py-3 rounded-xl border border-dashed border-zinc-200 dark:border-zinc-800 text-zinc-400 text-center"
      >
        {{ $t('editor.no_resources_matching') }}
      </div>

      <div v-else class="space-y-3">
        <div
          v-for="[relIni, items] in groupedResourcesByIni"
          :key="relIni"
          class="rounded-xl border border-zinc-200 dark:border-zinc-800 overflow-hidden"
        >
          <div class="px-3 py-1.5 bg-zinc-100/80 dark:bg-zinc-900/90 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between text-[11px] font-mono text-zinc-600 dark:text-zinc-400">
            <span>{{ relIni }}</span>
            <span>{{ items.length }}</span>
          </div>

          <div class="divide-y divide-zinc-100 dark:divide-zinc-800/70">
            <div
              v-for="res in items"
              :key="`${res.ini_path}::${res.section_name}::${res.line}`"
              class="px-3 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-zinc-50 dark:hover:bg-zinc-900/40"
            >
              <div class="min-w-0 space-y-0.5">
                <div class="flex items-center gap-2 flex-wrap">
                  <span
                    :class="[
                      'px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase',
                      res.kind === 'texture'
                        ? 'bg-pink-500/15 text-pink-600 dark:text-pink-300'
                        : res.kind === 'buffer'
                          ? 'bg-cyan-500/15 text-cyan-600 dark:text-cyan-300'
                          : 'bg-zinc-200/80 dark:bg-zinc-800 text-zinc-600 dark:text-zinc-400',
                    ]"
                  >
                    {{
                      res.kind === 'texture'
                        ? $t('editor.kind_texture')
                        : res.kind === 'buffer'
                          ? $t('editor.kind_buffer')
                          : $t('editor.kind_other')
                    }}
                  </span>
                  <span
                    :class="[
                      'px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase',
                      res.status === 'ok'
                        ? 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400'
                        : res.status === 'inline'
                          ? 'bg-sky-500/15 text-sky-600 dark:text-sky-400'
                          : 'bg-red-500/15 text-red-600 dark:text-red-400',
                    ]"
                  >
                    {{ res.status === 'ok' ? 'OK' : res.status === 'inline' ? 'RUNTIME' : 'MISSING' }}
                  </span>
                  <button
                    @click="editor.jumpToLocation(res.ini_path, res.line, 'code')"
                    class="font-mono font-medium text-zinc-800 dark:text-zinc-200 hover:text-sky-500 truncate cursor-pointer"
                  >
                    [{{ res.section_name }}]
                  </button>
                  <span
                    v-if="formatResourceSpecs(res)"
                    class="text-[10px] font-mono text-zinc-500 dark:text-zinc-400"
                  >
                    {{ formatResourceSpecs(res) }}
                  </span>
                </div>

                <div v-if="res.filename_raw" class="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                  {{ res.filename_raw }}
                </div>

                <!-- Missing file suggested match bar -->
                <div
                  v-if="res.status === 'missing_file' && res.suggested_matches.length"
                  class="flex items-center gap-1.5 flex-wrap pt-1"
                >
                  <span class="text-[10px] text-amber-600 dark:text-amber-400">
                    {{ $t('editor.suggested_match') }}:
                  </span>
                  <button
                    v-for="cand in res.suggested_matches"
                    :key="cand"
                    @click="editor.applySuggestedResourceFix(res.ini_path, res.line, res.section_name, cand)"
                    :disabled="editor.saving"
                    class="px-2 py-0.5 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-700 dark:text-amber-300 font-mono text-[10px] transition-colors cursor-pointer"
                  >
                    {{ $t('editor.apply_fix_prefix') }} {{ cand }}
                  </button>
                </div>
              </div>

              <div class="flex items-center gap-1.5 shrink-0">
                <button
                  v-if="isPreviewable(res)"
                  @click="editor.openTexturePreview(res.resolved_path!, `[${res.section_name}]`)"
                  class="px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300 font-medium cursor-pointer transition-colors"
                >
                  {{ $t('editor.preview_texture') }}
                </button>
                <button
                  @click="editor.jumpToLocation(res.ini_path, res.line, 'code')"
                  class="px-2 py-1 rounded-lg border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-500 dark:text-zinc-400 font-mono text-[11px] cursor-pointer"
                  :title="$t('editor.jump_to_code')"
                >
                  L{{ res.line }}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>
