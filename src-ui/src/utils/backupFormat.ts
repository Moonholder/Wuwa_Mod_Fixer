import type { BackupFilePayload } from '../types/ipc'

export interface GroupedBackupFile {
  name: string
  originalPath: string
  isIni: boolean
}

export function formatGroupKey(key: string): string {
  return key.replace(/(\d{2})-(\d{2})-(\d{2})$/, '$1:$2:$3')
}

export function formatBackupBytes(sizeBytes: number): string {
  return sizeBytes > 1048576
    ? `${(sizeBytes / 1048576).toFixed(1)} MB`
    : `${(sizeBytes / 1024).toFixed(1)} KB`
}

function normalizeSegmentForCompare(s: string): string {
  return s
    .trim()
    .replace(/\.(zip|7z|rar)$/i, '')
    .replace(/[\s_-]+/g, ' ')
    .toLowerCase()
}

export function splitPackageDisplayName(displayName: string): { leaf: string; parent: string } {
  const normalized = (displayName || '').replace(/\\/g, '/').replace(/\/+$/, '')
  const lastSlash = normalized.lastIndexOf('/')
  if (lastSlash <= 0) {
    return { leaf: normalized || displayName, parent: '' }
  }
  const parent = normalized.slice(0, lastSlash)
  const leaf = normalized.slice(lastSlash + 1)
  const lastParentSeg = parent.split('/').pop() || parent
  // Suppress redundant nested wrapper folder when parent & child share the same name
  if (normalizeSegmentForCompare(lastParentSeg) === normalizeSegmentForCompare(leaf)) {
    const outerParent = parent.includes('/') ? parent.slice(0, parent.lastIndexOf('/')) : ''
    return { leaf, parent: outerParent }
  }
  return { parent, leaf }
}

function stripBasePath(fullPath: string, basePath: string): string {
  if (!basePath) return fullPath.replace(/^[\\/]+/, '')
  const normFull = fullPath.replace(/\\/g, '/')
  const normBase = basePath.replace(/\\/g, '/').replace(/\/+$/, '')
  if (normFull.toLowerCase().startsWith(normBase.toLowerCase() + '/')) {
    return normFull.slice(normBase.length + 1)
  }
  return fullPath.replace(basePath, '').replace(/^[\\/]+/, '')
}

export function groupBackupFilesByDir(
  files: BackupFilePayload[] | undefined,
  basePath: string
): Map<string, GroupedBackupFile[]> {
  const raw = new Map<string, GroupedBackupFile[]>()
  if (!files || !Array.isArray(files)) return raw
  for (const f of files) {
    if (!f || typeof f.original_path !== 'string') continue
    const relPath = stripBasePath(f.original_path, basePath)
    const parts = relPath.split(/[\\/]/)
    const fileName = parts.pop() || ''
    const dirName = parts.length > 0 ? parts.join('/') : '.'
    const entry: GroupedBackupFile = {
      name: fileName,
      originalPath: f.original_path,
      isIni: fileName.toLowerCase().endsWith('.ini'),
    }
    const bucket = raw.get(dirName)
    if (bucket) {
      bucket.push(entry)
    } else {
      raw.set(dirName, [entry])
    }
  }

  // Sort directories with root '.' first, and within each dir put .ini files first
  const sortedDirs = Array.from(raw.keys()).sort((a, b) => {
    if (a === '.') return -1
    if (b === '.') return 1
    return a.localeCompare(b)
  })
  const result = new Map<string, GroupedBackupFile[]>()
  for (const dir of sortedDirs) {
    const items = raw.get(dir)!.slice().sort((a, b) => {
      if (a.isIni !== b.isIni) return a.isIni ? -1 : 1
      return a.name.localeCompare(b.name)
    })
    result.set(dir, items)
  }
  return result
}

export function groupFilesByDir(
  files: BackupFilePayload[] | undefined,
  basePath: string
): Map<string, string[]> {
  const detailed = groupBackupFilesByDir(files, basePath)
  const map = new Map<string, string[]>()
  for (const [dir, items] of detailed.entries()) {
    map.set(dir, items.map((i) => i.name))
  }
  return map
}
