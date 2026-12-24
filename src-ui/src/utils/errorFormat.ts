import { i18n } from '../i18n'

/**
 * Formats structured Tauri IPC errors, standard Error instances, or arbitrary thrown values
 * into a concise diagnostic string with localized IO troubleshooting hints.
 */
function appendIoErrorAdvice(message: string): string {
  // Backend-formatted IO errors already append ` — <localized advice>`.
  if (message.includes(' — ')) {
    return message
  }
  const lower = message.toLowerCase()
  if (
    lower.includes('os error 5') ||
    lower.includes('permissiondenied') ||
    lower.includes('permission denied') ||
    lower.includes('access is denied') ||
    message.includes('拒绝访问') ||
    message.includes('拒絕存取')
  ) {
    return `${message} — ${i18n.global.t('errors.io_permission_denied')}`
  }
  if (
    lower.includes('os error 32') ||
    lower.includes('os error 33') ||
    message.includes('另一个程序正在使用') ||
    message.includes('另一個處理程序正在使用')
  ) {
    return `${message} — ${i18n.global.t('errors.io_file_in_use')}`
  }
  if (
    lower.includes('os error 2') ||
    lower.includes('os error 3') ||
    lower.includes('cannot find the file specified') ||
    lower.includes('cannot find the path specified') ||
    message.includes('系统找不到指定的文件') ||
    message.includes('系统找不到指定的路径')
  ) {
    return `${message} — ${i18n.global.t('errors.io_not_found')}`
  }
  return message
}

export function formatIpcError(err: unknown): string {
  if (err === null || err === undefined) return ''
  if (typeof err === 'string') return appendIoErrorAdvice(err)
  if (err instanceof Error) return appendIoErrorAdvice(err.message)

  if (typeof err === 'object') {
    const record = err as Record<string, unknown>
    const kind = typeof record.kind === 'string' ? record.kind : null
    const message = typeof record.message === 'string' ? record.message : null

    if (message) {
      const formatted = kind ? `[${kind}] ${message}` : message
      return appendIoErrorAdvice(formatted)
    }
    if (kind) return kind

    const keys = Object.keys(record)
    if (keys.length === 1) {
      const onlyKey = keys[0]
      return appendIoErrorAdvice(`${onlyKey}: ${String(record[onlyKey])}`)
    }

    try {
      return JSON.stringify(err)
    } catch {
      return String(err)
    }
  }

  return String(err)
}
