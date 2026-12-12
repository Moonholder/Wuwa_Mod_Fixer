import { defineStore } from 'pinia'
import { invoke } from '@tauri-apps/api/core'
import { setCurrentLocale } from '../i18n'
import type { SlotOverlapPolicyPayload } from '../types/ipc'

export interface Settings {
  last_folder:           string | null
  light_theme:           boolean | null
  window_width:          number | null
  window_height:         number | null
  window_x:              number | null
  window_y:              number | null
  proxy_node:            string | null
  language:              string | null
  enable_dhash_convert:  boolean | null
  slot_overlap_policy:   string | null
}

export const useSettingsStore = defineStore('settings', {
  state: (): Settings => ({
    last_folder: null, light_theme: null,
    window_width: null, window_height: null,
    window_x: null, window_y: null,
    proxy_node: 'direct',
    language: null,
    enable_dhash_convert: null,
    slot_overlap_policy: null,
  }),

  actions: {
    async load() {
      const s = await invoke<Settings>('get_settings')
      Object.assign(this, s)
      if (this.language) {
        setCurrentLocale(this.language)
      } else {
        // Ask the Rust backend for the system-detected locale
        // (uses sys_locale which reads the real OS setting)
        try {
          const detected = await invoke<string>('get_detected_locale')
          setCurrentLocale(detected)
        } catch {
          setCurrentLocale(navigator.language)
        }
      }
    },
    async save() {
      await invoke('save_settings', { settings: { ...this.$state } })
    },
    async setProxy(node: string) {
      this.proxy_node = node
      await this.save()
    },
    async setLanguage(lang: string) {
      this.language = setCurrentLocale(lang)
      await this.save()
    },
    async setSlotOverlapPolicy(policy: SlotOverlapPolicyPayload) {
      this.slot_overlap_policy = policy
      await this.save()
    }
  },
})
