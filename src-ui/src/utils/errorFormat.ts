/**
 * Formats structured Tauri IPC errors, standard Error instances, or arbitrary thrown values
 * into a concise diagnostic string.
 */
export function formatIpcError(err: unknown): string {
  if (err === null || err === undefined) return ''
  if (typeof err === 'string') return err
  if (err instanceof Error) return err.message

  if (typeof err === 'object') {
    const record = err as Record<string, unknown>
    const kind = typeof record.kind === 'string' ? record.kind : null
    const message = typeof record.message === 'string' ? record.message : null

    if (message) {
      return kind ? `[${kind}] ${message}` : message
    }
    if (kind) return kind

    const keys = Object.keys(record)
    if (keys.length === 1) {
      const onlyKey = keys[0]
      return `${onlyKey}: ${String(record[onlyKey])}`
    }

    try {
      return JSON.stringify(err)
    } catch {
      return String(err)
    }
  }

  return String(err)
}
