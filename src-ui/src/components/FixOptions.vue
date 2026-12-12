<script setup lang="ts">
import { computed, ref } from 'vue'
import { useAppStore } from '../stores/app'
import { useFixStore } from '../stores/fix'
import { useSettingsStore } from '../stores/settings'
import { normalizeSlotPolicy, type SlotOverlapPolicyPayload } from '../types/ipc'

const app = useAppStore()
const fix = useFixStore()
const settings = useSettingsStore()

const showTargeted = ref(false)

const currentSlotPolicy = computed<SlotOverlapPolicyPayload>(() =>
  normalizeSlotPolicy(settings.slot_overlap_policy)
)

const activeTargetedCount = computed(() => {
  let count = 0
  if (app.options.enableRendering33Fix) count += 1
  if (app.options.enableFixAemeathMech) count += 1
  if (app.options.aeroFixMode > 0) count += 1
  return count
})

const policyOptions: { value: SlotOverlapPolicyPayload; labelKey: string }[] = [
  { value: 'ask', labelKey: 'options.slot_policy_ask' },
  { value: 'shift_all', labelKey: 'options.slot_policy_shift' },
  { value: 'keep_all_and_pin', labelKey: 'options.slot_policy_keep' },
  { value: 'skip_all', labelKey: 'options.slot_policy_skip' },
]

function selectSlotPolicy(policy: SlotOverlapPolicyPayload) {
  if (fix.running) return
  settings.setSlotOverlapPolicy(policy)
}
</script>

<template>
  <div class="flex-1 overflow-y-auto p-4 space-y-3">
    <!-- Environment Preference: dHash Auto Conversion (XXMI-DLL v1.4.6 / v1.3.3+) -->
    <div
      id="dhash-convert-card"
      @click="!fix.running && app.toggleDhashConvert()"
      class="cursor-pointer p-4 rounded-[10px] border border-zinc-200/80 dark:border-white/5 bg-white/50 dark:bg-[#101115]/50 transition-all hover:bg-zinc-50 dark:hover:bg-[#1a1b22] active:scale-[0.99] duration-200 select-none"
      :class="{ 'pointer-events-none opacity-60': fix.running }"
    >
      <div class="flex gap-4 items-start">
        <div class="flex-1">
          <div class="flex items-center gap-2 flex-wrap">
            <span class="text-[13px] font-semibold text-zinc-800 dark:text-zinc-200">
              {{ $t('options.dhash_convert') }}
            </span>
            <span class="px-1.5 py-0.5 text-[10px] font-mono font-semibold rounded bg-sky-500/10 text-sky-600 dark:text-sky-400 border border-sky-500/20">
              {{ $t('options.dhash_convert_badge') }}
            </span>
          </div>
          <div class="text-[11px] text-zinc-500 mt-1 leading-relaxed">
            {{ $t('options.dhash_convert_desc') }}
          </div>
        </div>
        <button
          class="pointer-events-none relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out shadow-inner mt-0.5"
          :class="app.options.enableDhashConvert ? (fix.running ? 'bg-blue-600/40 dark:bg-blue-500/30' : 'bg-blue-600 dark:bg-blue-500') : 'bg-zinc-200 dark:bg-zinc-700'"
        >
          <span
            class="inline-block h-4 w-4 transform rounded-full bg-white shadow-sm ring-1 ring-black/5 transition-transform duration-200 ease-in-out"
            :class="app.options.enableDhashConvert ? 'translate-x-4' : 'translate-x-0'"
          />
        </button>
      </div>

      <div
        v-if="app.options.enableDhashConvert"
        class="mt-2.5 pt-2.5 border-t border-zinc-100 dark:border-white/5 text-[10.5px] text-sky-600 dark:text-sky-400 font-medium leading-relaxed flex items-start gap-1.5"
      >
        <svg class="w-3.5 h-3.5 shrink-0 mt-[1px]" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
        </svg>
        <span class="flex-1">{{ $t('options.dhash_convert_warn') }}</span>
      </div>
    </div>

    <!-- Workflow Preference: Slot Overlap Policy (Persisted) -->
    <div
      class="p-4 rounded-[10px] border border-zinc-200/80 dark:border-white/5 bg-white/50 dark:bg-[#101115]/50 select-none"
      :class="{ 'pointer-events-none opacity-60': fix.running }"
    >
      <div class="text-[13px] font-semibold text-zinc-800 dark:text-zinc-200">
        {{ $t('options.slot_policy_title') }}
      </div>
      <div class="text-[11px] text-zinc-500 mt-0.5 leading-relaxed">
        {{ $t('options.slot_policy_desc') }}
      </div>
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-1 mt-2.5 p-1 bg-zinc-200/50 dark:bg-[#0a0b0d] rounded-lg border border-black/5 dark:border-white/5 shadow-inner">
        <button
          v-for="opt in policyOptions"
          :key="opt.value"
          @click="selectSlotPolicy(opt.value)"
          class="py-1.5 px-1 text-[11px] font-medium rounded-md transition-all truncate"
          :class="
            currentSlotPolicy === opt.value
              ? 'bg-white dark:bg-[#1f2128] shadow-sm ring-1 ring-black/5 dark:ring-white/5 text-zinc-900 dark:text-white'
              : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300'
          "
        >
          {{ $t(opt.labelKey) }}
        </button>
      </div>
    </div>

    <!-- Legacy Fallback Only: Derived Hashes (shown when dHash conversion is turned off) -->
    <div
      v-if="!app.options.enableDhashConvert"
      @click="!fix.running && app.toggleTextureOverride()"
      class="cursor-pointer p-4 rounded-[10px] border border-zinc-200/80 dark:border-white/5 bg-white/50 dark:bg-[#101115]/50 transition-all hover:bg-zinc-50 dark:hover:bg-[#1a1b22] active:scale-[0.99] duration-200 flex gap-4 items-start"
      :class="{ 'opacity-50 pointer-events-none': fix.running }"
    >
      <div class="flex-1">
        <div class="text-[13px] font-semibold text-zinc-800 dark:text-zinc-200">
          {{ $t('options.derived_hashes') }}
        </div>
        <div class="text-[11px] text-zinc-500 mt-0.5 leading-relaxed">
          {{ $t('options.derived_hashes_desc') }}
        </div>
      </div>
      <button
        class="pointer-events-none relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out shadow-inner"
        :class="app.options.enableTextureOverride ? (fix.running ? 'bg-blue-600/40 dark:bg-blue-500/30' : 'bg-blue-600 dark:bg-blue-500') : 'bg-zinc-200 dark:bg-zinc-700'"
      >
        <span
          class="inline-block h-4 w-4 transform rounded-full bg-white shadow-sm ring-1 ring-black/5 transition-transform duration-200 ease-in-out"
          :class="app.options.enableTextureOverride ? 'translate-x-4' : 'translate-x-0'"
        />
      </button>
    </div>

    <!-- Collapsible Section: Targeted / Hazardous One-Shot Fixes (Never Persisted) -->
    <div class="rounded-[10px] border border-zinc-200/80 dark:border-white/5 bg-white/40 dark:bg-[#101115]/40 overflow-hidden">
      <button
        @click="showTargeted = !showTargeted"
        class="w-full px-4 py-3 flex items-center gap-2 text-left hover:bg-zinc-50 dark:hover:bg-[#1a1b22]/60 transition-colors select-none"
      >
        <svg
          class="w-3.5 h-3.5 text-zinc-400 transition-transform duration-150 shrink-0"
          :class="{ 'rotate-90': showTargeted || activeTargetedCount > 0 }"
          fill="none"
          stroke="currentColor"
          viewBox="0 0 24 24"
          stroke-width="2.5"
        >
          <path stroke-linecap="round" stroke-linejoin="round" d="M9 5l7 7-7 7" />
        </svg>
        <div class="flex-1 min-w-0">
          <div class="flex items-center gap-2">
            <span class="text-[12.5px] font-semibold text-zinc-700 dark:text-zinc-200">
              {{ $t('options.targeted_fixes_title') }}
            </span>
            <span
              v-if="activeTargetedCount > 0"
              class="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/25 text-[10px] font-bold"
            >
              {{ $t('options.targeted_active_badge', { count: activeTargetedCount }) }}
            </span>
          </div>
          <div class="text-[10.5px] text-zinc-400 mt-0.5 truncate">
            {{ $t('options.targeted_fixes_hint') }}
          </div>
        </div>
      </button>

      <div v-if="showTargeted || activeTargetedCount > 0" class="px-3 pb-3 space-y-2.5 border-t border-zinc-100 dark:border-white/5 pt-2.5">
        <!-- Rendering 3.3 -->
        <div
          id="rendering-33-fix-card"
          @click="!fix.running && app.toggleRendering33Fix()"
          class="cursor-pointer p-3.5 rounded-[10px] border border-zinc-200/80 dark:border-white/5 bg-white/60 dark:bg-[#101115]/70 transition-all hover:bg-zinc-50 dark:hover:bg-[#1a1b22] active:scale-[0.99] duration-200 select-none"
          :class="{ 'pointer-events-none opacity-60': fix.running }"
        >
          <div class="flex gap-4 items-start">
            <div class="flex-1">
              <div class="text-[13px] font-semibold text-zinc-800 dark:text-zinc-200">
                {{ $t('options.rendering_3_3') }}
              </div>
              <div v-if="app.options.enableRendering33Fix" class="text-[11px] text-amber-600 dark:text-amber-400 mt-0.5 font-medium leading-tight">
                {{ $t('options.rendering_3_3_warn') }}
              </div>
            </div>

            <button
              class="pointer-events-none relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out shadow-inner mt-0.5"
              :class="app.options.enableRendering33Fix ? (fix.running ? 'bg-amber-600/40 dark:bg-amber-500/30' : 'bg-amber-500 dark:bg-amber-500') : 'bg-zinc-200 dark:bg-zinc-700'"
            >
              <span
                class="inline-block h-4 w-4 transform rounded-full bg-white shadow-sm ring-1 ring-black/5 transition-transform duration-200 ease-in-out"
                :class="app.options.enableRendering33Fix ? 'translate-x-4' : 'translate-x-0'"
              />
            </button>
          </div>

          <div v-if="app.options.enableRendering33Fix" @click.stop class="mt-2.5 animate-in fade-in duration-200">
            <div class="pt-2 border-t border-zinc-100 dark:border-white/5 text-[10.5px] text-zinc-500 dark:text-zinc-400 font-normal leading-relaxed flex items-start gap-1.5">
              <svg class="w-3.5 h-3.5 shrink-0 mt-[1px] text-amber-500/80" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
              </svg>
              <span class="flex-1">{{ $t('options.rendering_3_3_desc') }}</span>
            </div>
          </div>
        </div>

        <!-- Fix Aemeath Mech -->
        <div
          @click="!fix.running && app.toggleFixAemeathMech()"
          class="cursor-pointer p-3.5 rounded-[10px] border border-zinc-200/80 dark:border-white/5 bg-white/60 dark:bg-[#101115]/70 transition-all hover:bg-zinc-50 dark:hover:bg-[#1a1b22] active:scale-[0.99] duration-200 flex gap-4 items-start"
          :class="{ 'pointer-events-none opacity-60': fix.running }"
        >
          <div class="flex-1">
            <div class="text-[13px] font-semibold text-zinc-800 dark:text-zinc-200">
              {{ $t('options.aemeath_mech') || 'Fix Aemeath Mech' }}
            </div>
            <div class="text-[11px] text-zinc-500 mt-0.5 leading-relaxed">
              {{ $t('options.aemeath_mech_desc') || 'Fix abnormal model geometry for Aemeath Mech.' }}
            </div>
          </div>
          <button
            class="pointer-events-none relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out shadow-inner"
            :class="app.options.enableFixAemeathMech ? (fix.running ? 'bg-rose-600/40 dark:bg-rose-500/30' : 'bg-rose-600 dark:bg-rose-500') : 'bg-zinc-200 dark:bg-zinc-700'"
          >
            <span
              class="inline-block h-4 w-4 transform rounded-full bg-white shadow-sm ring-1 ring-black/5 transition-transform duration-200 ease-in-out"
              :class="app.options.enableFixAemeathMech ? 'translate-x-4' : 'translate-x-0'"
            />
          </button>
        </div>

        <!-- Aero Eye Fix -->
        <div
          id="aero-fix-card"
          @click="!fix.running && app.toggleAeroFixMode()"
          class="cursor-pointer p-3.5 rounded-[10px] border border-zinc-200/80 dark:border-white/5 bg-white/60 dark:bg-[#101115]/70 transition-all hover:bg-zinc-50 dark:hover:bg-[#1a1b22] active:scale-[0.99] duration-200"
          :class="{ 'pointer-events-none opacity-60': fix.running }"
        >
          <div class="flex gap-4 items-start">
            <div class="flex-1">
              <div class="text-[13px] font-semibold text-zinc-800 dark:text-zinc-200">
                {{ $t('options.aero_eye') }}
              </div>
              <div v-if="app.options.aeroFixMode > 0" class="text-[11px] text-rose-600 dark:text-rose-400 mt-0.5 font-medium">
                {{ $t('options.aero_eye_warn') }}
              </div>
            </div>
            <button
              class="pointer-events-none relative inline-flex h-5 w-9 shrink-0 rounded-full border-2 border-transparent transition-colors duration-200 ease-in-out shadow-inner"
              :class="app.options.aeroFixMode > 0 ? (fix.running ? 'bg-rose-600/40 dark:bg-rose-500/30' : 'bg-rose-600 dark:bg-rose-500') : 'bg-zinc-200 dark:bg-zinc-700'"
            >
              <span
                class="inline-block h-4 w-4 transform rounded-full bg-white shadow-sm ring-1 ring-black/5 transition-transform duration-200 ease-in-out"
                :class="app.options.aeroFixMode > 0 ? 'translate-x-4' : 'translate-x-0'"
              />
            </button>
          </div>

          <div v-if="app.options.aeroFixMode > 0" @click.stop class="mt-3 animate-in fade-in duration-200">
            <div class="flex p-1 bg-zinc-200/50 dark:bg-[#0a0b0d] rounded-lg border border-black/5 dark:border-white/5 shadow-inner">
              <button
                @click="app.setAeroFixMode(1)"
                class="flex-1 py-1.5 text-xs font-medium rounded-md transition-all"
                :class="app.options.aeroFixMode === 1 ? 'bg-white dark:bg-[#1f2128] shadow-sm ring-1 ring-black/5 dark:ring-white/5 text-zinc-900 dark:text-white' : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300'"
              >
                {{ $t('options.aero_mode_1') }}
              </button>
              <button
                @click="app.setAeroFixMode(2)"
                class="flex-1 py-1.5 text-xs font-medium rounded-md transition-all"
                :class="app.options.aeroFixMode === 2 ? 'bg-white dark:bg-[#1f2128] shadow-sm ring-1 ring-black/5 dark:ring-white/5 text-zinc-900 dark:text-white' : 'text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300'"
              >
                {{ $t('options.aero_mode_2') }}
              </button>
            </div>

            <div class="mt-2.5 text-[10.5px] text-zinc-500 dark:text-zinc-400 font-normal leading-relaxed flex items-start gap-1.5">
              <svg class="w-3.5 h-3.5 shrink-0 mt-[1px]" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
              </svg>
              <span class="flex-1">{{ $t('options.aero_eye_tip') }}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
