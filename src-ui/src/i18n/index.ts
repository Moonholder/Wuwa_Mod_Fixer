import { createI18n } from 'vue-i18n'
import en from './locales/en.json'
import zh from './locales/zh.json'
import zhHant from './locales/zh-Hant.json'
import ja from './locales/ja.json'
import ko from './locales/ko.json'
import ua from './locales/ua.json'

export const SUPPORTED_LOCALES = ['en', 'zh', 'zh-Hant', 'ja', 'ko', 'ua'] as const
export type SupportedLocale = (typeof SUPPORTED_LOCALES)[number]

export const i18n = createI18n({
  legacy: false, // For Vue 3 Composition API
  locale: 'en',  // Default, will be updated by settings
  fallbackLocale: 'en',
  messages: {
    en,
    zh,
    'zh-Hant': zhHant,
    ja,
    ko,
    ua
  }
})

export function normalizeLocale(raw: string | null | undefined): SupportedLocale {
  const normalized = (raw ?? '').trim()
  if ((SUPPORTED_LOCALES as readonly string[]).includes(normalized)) {
    return normalized as SupportedLocale
  }
  const upper = normalized.toUpperCase()
  if (upper.startsWith('ZH')) {
    if (upper.includes('TW') || upper.includes('HK') || upper.includes('HANT')) {
      return 'zh-Hant'
    }
    return 'zh'
  }
  if (upper.startsWith('JA')) return 'ja'
  if (upper.startsWith('KO')) return 'ko'
  if (upper.startsWith('UA') || upper.startsWith('UK')) return 'ua'
  return 'en'
}

export function getCurrentLocale(): SupportedLocale {
  return normalizeLocale(i18n.global.locale.value)
}

export function setCurrentLocale(raw: string | null | undefined): SupportedLocale {
  const next = normalizeLocale(raw)
  i18n.global.locale.value = next
  return next
}
