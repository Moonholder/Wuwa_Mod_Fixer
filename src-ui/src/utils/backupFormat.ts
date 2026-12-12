import type { BackupFilePayload } from '../types/ipc'

export function formatGroupKey(key: string): string {
  return key.replace(/(\d{2})-(\d{2})-(\d{2})$/, '$1:$2:$3')
}

export function formatBackupBytes(sizeBytes: number): string {
  return sizeBytes > 1048576
    ? `${(sizeBytes / 1048576).toFixed(1)} MB`
    : `${(sizeBytes / 1024).toFixed(1)} KB`
}

export function groupFilesByDir(
  files: BackupFilePayload[] | undefined,
  basePath: string
): Map<string, string[]> {
  const map = new Map<string, string[]>()
  if (!files || !Array.isArray(files)) return map
  for (const f of files) {
    if (!f || typeof f.original_path !== 'string') continue
    const relPath = f.original_path.replace(basePath, '').replace(/^[\\\/]/, '')
    const parts = relPath.split(/[\\\/]/)
    const fileName = parts.pop() || ''
    const dirName = parts.length > 0 ? parts.join('/') : '.'
    const bucket = map.get(dirName)
    if (bucket) {
      bucket.push(fileName)
    } else {
      map.set(dirName, [fileName])
    }
  }
  return map
}
