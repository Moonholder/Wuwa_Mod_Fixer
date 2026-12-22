<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Compartment, EditorState, Prec } from '@codemirror/state'
import {
  EditorView,
  drawSelection,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  hoverTooltip,
  keymap,
  lineNumbers,
  type ViewUpdate,
} from '@codemirror/view'
import { defaultKeymap, history, historyKeymap, indentWithTab, redo, toggleLineComment, undo } from '@codemirror/commands'
import { highlightSelectionMatches, openSearchPanel, searchKeymap } from '@codemirror/search'
import { bracketMatching, foldGutter } from '@codemirror/language'
import { lintGutter, setDiagnostics, type Diagnostic as CmDiagnostic } from '@codemirror/lint'
import { useEditorStore, samePath } from '../../stores/editor'
import { useSettingsStore } from '../../stores/settings'
import { buildWwmiThemeExtensions, wwmiIniLanguage } from '../../utils/wwmiLanguage'
import type {
  CrossFileSymbolTarget,
  QuickFixAction,
  ResourceAssetEntry,
  SymbolCategory,
} from '../../types/editor'
import type { DiagnosticPayload } from '../../types/ipc'

const { t } = useI18n()
const editor = useEditorStore()
const settings = useSettingsStore()

const editorHost = ref<HTMLElement | null>(null)
const showSidebar = ref(true)
const showDiagnosticsBar = ref(true)
const outlineFilter = ref('')
const cursorLine = ref(1)
const diagSeverityFilter = ref<'all' | 'error' | 'warning' | 'info'>('all')
const diagScope = ref<'file' | 'package'>('file')
const expandedDiagGroups = ref<Set<string>>(new Set())
const copiedDiagKey = ref<string | null>(null)

let view: EditorView | null = null
const themeCompartment = new Compartment()
let validateTimer: number | null = null
let syncingFromStore = false

const isDarkTheme = computed(() => !settings.light_theme)

function categoryDotClass(cat: SymbolCategory): string {
  switch (cat) {
    case 'constants':
      return 'bg-amber-400'
    case 'key':
      return 'bg-purple-400'
    case 'component':
      return 'bg-sky-400'
    case 'texture_override':
      return 'bg-blue-400'
    case 'command_list':
      return 'bg-emerald-400'
    case 'resource':
      return 'bg-pink-400'
    case 'filter':
      return 'bg-cyan-400'
    default:
      return 'bg-zinc-400'
  }
}

const filteredOutline = computed(() => {
  const q = outlineFilter.value.trim().toLowerCase()
  const list = editor.currentOutline
  if (!q) return list
  return list.filter((item) => item.name.toLowerCase().includes(q))
})

function findCursorResourceEntry(): ResourceAssetEntry | null {
  if (!editor.snapshot || !editor.activeFilePath) return null
  const lineIdx = cursorLine.value
  const lines = editor.draftContent.replace(/\r\n/g, '\n').split('\n')
  const lineText = lines[lineIdx - 1] ?? ''

  // Direct hit on the resource line inside this INI
  for (const res of editor.snapshot.resources) {
    if (!samePath(res.ini_path, editor.activeFilePath)) continue
    if (res.line === lineIdx) {
      return res
    }
  }

  // Enclosing [Resource*] section hit
  const outlineHit = editor.currentOutline.find(
    (o) => o.category === 'resource' && lineIdx >= o.start_line && lineIdx <= o.end_line
  )
  if (outlineHit) {
    const byOutline = editor.snapshot.resources.find(
      (r) =>
        samePath(r.ini_path, editor.activeFilePath) &&
        r.section_name.toLowerCase() === outlineHit.name.toLowerCase()
    )
    if (byOutline) return byOutline
  }

  // Token reference hit (e.g. `ps-t0 = ResourceBodyD` or `vb0 = ResourceBlendBuffer`)
  const refMatch = lineText.match(/\b(Resource[A-Za-z0-9_.-]+)\b/i)
  if (refMatch) {
    const targetName = refMatch[1].toLowerCase()
    const hit = editor.snapshot.resources.find((r) => r.section_name.toLowerCase() === targetName)
    if (hit) return hit
  }

  return null
}

const cursorTextureMatch = computed(() => {
  const res = findCursorResourceEntry()
  if (!res || res.kind !== 'texture' || res.status !== 'ok' || !res.resolved_path) {
    return null
  }
  return /\.(dds|png|jpe?g|tga|webp|bmp)$/i.test(res.resolved_path) ? res : null
})

const cursorBufferMatch = computed(() => {
  const res = findCursorResourceEntry()
  if (!res || res.kind !== 'buffer') {
    return null
  }
  return res
})

function formatBytes(bytes?: number | null): string | null {
  if (!bytes || bytes <= 0) return null
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function findSymbolForWord(token: string): CrossFileSymbolTarget | null {
  const clean = token.trim().replace(/^["'\\]+|["']+$/g, '')
  if (!clean) return null
  const low = clean.toLowerCase()
  const syms = editor.currentSymbols

  // Exact section name match (e.g. CommandListHair, ResourceBodyD)
  const exact = syms.find((s) => s.section_name.toLowerCase() === low)
  if (exact) return exact

  // Handle namespaced 3DMigoto call syntax like CommandList\Namespace\Helper -> CommandListHelper
  if (clean.includes('\\')) {
    const parts = clean.split('\\').filter(Boolean)
    if (parts.length >= 2) {
      const prefix = parts[0].toLowerCase()
      const suffix = parts[parts.length - 1].toLowerCase()
      const combined = `${prefix}${suffix}`
      const hit = syms.find(
        (s) => s.section_name.toLowerCase() === combined || s.section_name.toLowerCase() === suffix
      )
      if (hit) return hit
    }
  }

  return null
}

function handleCtrlClickNavigation(event: MouseEvent, cmView: EditorView): boolean {
  if (!(event.ctrlKey || event.metaKey) || event.button !== 0) {
    return false
  }
  const pos = cmView.posAtCoords({ x: event.clientX, y: event.clientY })
  if (pos === null) return false
  const line = cmView.state.doc.lineAt(pos)
  const offset = pos - line.from

  // Expand token boundary including backslashes for namespaced symbols
  let left = offset
  let right = offset
  const isIdent = (ch: string) => /[A-Za-z0-9_\\.-]/.test(ch)
  while (left > 0 && isIdent(line.text[left - 1])) left--
  while (right < line.text.length && isIdent(line.text[right])) right++
  let clickedToken = line.text.slice(left, right)
  if (line.text.slice(0, left).toLowerCase().endsWith('ps-t[')) {
    clickedToken = clickedToken.replace(/]$/, '')
  }

  const sym = findSymbolForWord(clickedToken)
  if (sym) {
    event.preventDefault()
    void editor.jumpToLocation(sym.file_path, sym.line, 'code')
    return true
  }
  return false
}

function resolveDiagnosticRange(
  lineText: string,
  lineFrom: number,
  message: string
): { from: number; to: number } {
  const leadingWs = lineText.length - lineText.trimStart().length
  const trailingWs = lineText.length - lineText.trimEnd().length
  const fallbackFrom = lineFrom + leadingWs
  const fallbackTo = Math.max(fallbackFrom, lineFrom + lineText.length - trailingWs)

  // Prefer highlighting the exact backticked token (e.g. `$sw`, `endif`, `CommandListMissing`) when present.
  const tickMatch = message.match(/`([^`]+)`/)
  if (tickMatch && tickMatch[1].length > 0 && tickMatch[1].length <= 64) {
    const token = tickMatch[1]
    const idx = lineText.indexOf(token)
    if (idx !== -1) {
      return { from: lineFrom + idx, to: lineFrom + idx + token.length }
    }
  }
  return { from: fallbackFrom, to: fallbackTo }
}

const BUILTIN_3DMIGOTO_VARS = new Set([
  'window_width',
  'window_height',
  'rt_width',
  'rt_height',
  'res_width',
  'res_height',
  'sc_width',
  'sc_height',
  'bb_width',
  'bb_height',
  'cursor_x',
  'cursor_y',
  'cursor_window_x',
  'cursor_window_y',
  'cursor_showing',
  'time',
  'hunting',
  'frame_analysis',
  'stereo_available',
  'stereo_active',
  'separation',
  'convergence',
  'raw_separation',
  'raw_convergence',
  'eye',
  'effective_dpi',
  'costume_mods',
  'active',
  'ps',
  'vs',
  'gs',
  'hs',
  'ds',
  'cs',
  'ib',
  'vb0',
  'vb1',
  'vb2',
  'vb3',
  'o0',
  'o1',
  'o2',
  'o3',
  'od',
  'this',
])

function buildSymbolHoverTooltip() {
  return hoverTooltip((cmView, pos) => {
    const line = cmView.state.doc.lineAt(pos)
    const offset = pos - line.from
    const isIdent = (ch: string) => /[A-Za-z0-9_$\\.-]/.test(ch)
    let left = offset
    let right = offset
    while (left > 0 && isIdent(line.text[left - 1])) left--
    while (right < line.text.length && isIdent(line.text[right])) right++
    if (left === right) return null

    let token = line.text.slice(left, right)
    if (line.text.slice(0, left).toLowerCase().endsWith('ps-t[')) {
      token = token.replace(/]$/, '')
    }

    // 1. `$var` Hover tooltip (built-in 3DMigoto var or `[Constants]` declaration + linked `[Key*]`)
    if (token.startsWith('$') && token.length > 1) {
      const bareName = token.slice(1).toLowerCase()
      const isBuiltin = !bareName.includes('\\') && BUILTIN_3DMIGOTO_VARS.has(bareName)
      const varEntry = editor.snapshot?.persist_vars.find(
        (v) => v.var_name.toLowerCase() === token.toLowerCase()
      )
      const linkedKeys = (editor.snapshot?.keybinds ?? [])
        .filter((kb) => kb.assignments.some((a) => a.var_name.toLowerCase() === token.toLowerCase()))
        .map((kb) => `[${kb.section_name}] (${kb.key || '?'})`)

      if (!isBuiltin && !varEntry && linkedKeys.length === 0) {
        return null
      }

      return {
        pos: line.from + left,
        end: line.from + right,
        above: true,
        create() {
          const dom = document.createElement('div')
          dom.style.padding = '6px 10px'
          dom.style.fontSize = '11px'
          dom.style.lineHeight = '1.45'

          const title = document.createElement('div')
          title.style.fontFamily = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace'
          title.style.fontWeight = '700'
          title.textContent = varEntry
            ? `${varEntry.is_persist ? 'global persist ' : 'global '}${varEntry.var_name} = ${varEntry.current_value}`
            : token
          dom.appendChild(title)

          if (isBuiltin) {
            const sub = document.createElement('div')
            sub.style.opacity = '0.8'
            sub.style.fontSize = '10.5px'
            sub.textContent = t('editor.hover_builtin_var')
            dom.appendChild(sub)
          } else if (varEntry) {
            const loc = document.createElement('div')
            loc.style.opacity = '0.75'
            loc.style.fontSize = '10.5px'
            loc.textContent = `${varEntry.rel_ini_path}:${varEntry.line}${varEntry.comment ? ` · ${varEntry.comment}` : ''}`
            dom.appendChild(loc)
          }

          if (linkedKeys.length > 0) {
            const keysRow = document.createElement('div')
            keysRow.style.marginTop = '2px'
            keysRow.style.opacity = '0.85'
            keysRow.style.fontFamily = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace'
            keysRow.style.fontSize = '10px'
            keysRow.textContent = `${t('editor.hover_var_keys')}: ${linkedKeys.slice(0, 4).join(', ')}`
            dom.appendChild(keysRow)
          }

          return { dom }
        },
      }
    }

    // 2. Cross-file section symbol Hover tooltip
    const sym = findSymbolForWord(token)
    if (!sym) return null

    const resEntry = editor.snapshot?.resources.find(
      (r) =>
        r.section_name.toLowerCase() === sym.section_name.toLowerCase() &&
        samePath(r.ini_path, sym.file_path)
    )

    return {
      pos: line.from + left,
      end: line.from + right,
      above: true,
      create() {
        const dom = document.createElement('div')
        dom.style.padding = '6px 10px'
        dom.style.fontSize = '11px'
        dom.style.lineHeight = '1.45'

        const title = document.createElement('div')
        title.style.fontFamily = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace'
        title.style.fontWeight = '700'
        title.textContent = `[${sym.section_name}]`
        dom.appendChild(title)

        const loc = document.createElement('div')
        loc.style.opacity = '0.75'
        loc.style.fontSize = '10.5px'
        loc.textContent = `${sym.rel_path}:${sym.line} · ${sym.category} (${t('editor.hover_ctrl_click')})`
        dom.appendChild(loc)

        if (resEntry) {
          const metaParts: string[] = []
          if (resEntry.format_name) metaParts.push(resEntry.format_name)
          if (resEntry.width && resEntry.height) metaParts.push(`${resEntry.width}x${resEntry.height}`)
          if (resEntry.stride) metaParts.push(`stride ${resEntry.stride}`)
          const size = formatBytes(resEntry.file_size)
          if (size) metaParts.push(size)
          if (metaParts.length > 0) {
            const meta = document.createElement('div')
            meta.style.marginTop = '2px'
            meta.style.opacity = '0.85'
            meta.style.fontFamily = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace'
            meta.style.fontSize = '10px'
            meta.textContent = metaParts.join(' · ')
            dom.appendChild(meta)
          }
        }

        return { dom }
      },
    }
  })
}

function syncDiagnosticsToView() {
  if (!view) return
  const doc = view.state.doc
  const totalLines = doc.lines
  const cmDiags: CmDiagnostic[] = []

  for (const d of editor.currentDiagnostics) {
    const lineNo = Math.max(1, Math.min(d.line ?? 1, totalLines))
    const endLineNo = Math.max(lineNo, Math.min(d.end_line ?? lineNo, totalLines))
    const startLineObj = doc.line(lineNo)
    const endLineObj = doc.line(endLineNo)
    const range =
      lineNo === endLineNo
        ? resolveDiagnosticRange(startLineObj.text, startLineObj.from, d.message)
        : { from: startLineObj.from, to: Math.max(startLineObj.from, endLineObj.to) }

    const qf = matchingQuickFixForDiag(d)
    cmDiags.push({
      from: range.from,
      to: range.to,
      severity: d.severity === 'error' ? 'error' : d.severity === 'warning' ? 'warning' : 'info',
      message: d.section ? `[${d.section}] ${d.message}` : d.message,
      source: d.code,
      actions: qf
        ? [
            {
              name: qf.title,
              apply() {
                editor.applyQuickFixLocally(qf)
              },
            },
          ]
        : undefined,
    })
  }

  view.dispatch(setDiagnostics(view.state, cmDiags))
}

function scrollToLine(lineNo: number) {
  if (!view) return
  const clamped = Math.max(1, Math.min(lineNo, view.state.doc.lines))
  const line = view.state.doc.line(clamped)
  view.dispatch({
    selection: { anchor: line.from },
    effects: EditorView.scrollIntoView(line.from, { y: 'center' }),
  })
  view.focus()
}

function scheduleDebouncedValidation() {
  if (validateTimer !== null) {
    window.clearTimeout(validateTimer)
  }
  validateTimer = window.setTimeout(() => {
    validateTimer = null
    void editor.validateActiveDraft()
  }, 250)
}

function mountEditor() {
  if (!editorHost.value) return
  if (view) {
    view.destroy()
    view = null
  }

  const state = EditorState.create({
    doc: editor.draftContent,
    extensions: [
      lineNumbers(),
      highlightActiveLineGutter(),
      highlightSpecialChars(),
      history(),
      foldGutter(),
      drawSelection(),
      bracketMatching(),
      highlightActiveLine(),
      highlightSelectionMatches(),
      lintGutter(),
      buildSymbolHoverTooltip(),
      wwmiIniLanguage,
      themeCompartment.of(buildWwmiThemeExtensions(isDarkTheme.value)),
      Prec.highest(
        keymap.of([
          {
            key: 'Mod-s',
            run: () => {
              void editor.saveActiveCode()
              return true
            },
          },
          {
            key: 'Mod-/',
            run: toggleLineComment,
          },
          {
            key: 'F8',
            run: () => jumpToAdjacentDiagnostic(1),
          },
          {
            key: 'Shift-F8',
            run: () => jumpToAdjacentDiagnostic(-1),
          },
        ])
      ),
      keymap.of([...defaultKeymap, ...searchKeymap, ...historyKeymap, indentWithTab]),
      EditorView.domEventHandlers({
        mousedown(event, cmView) {
          return handleCtrlClickNavigation(event, cmView)
        },
      }),
      EditorView.updateListener.of((update: ViewUpdate) => {
        if (update.selectionSet || update.docChanged) {
          const head = update.state.selection.main.head
          cursorLine.value = update.state.doc.lineAt(head).number
        }
        if (update.docChanged && !syncingFromStore) {
          editor.updateDraftContent(update.state.doc.toString())
          scheduleDebouncedValidation()
        }
      }),
    ],
  })

  view = new EditorView({
    state,
    parent: editorHost.value,
  })
  syncDiagnosticsToView()
  if (editor.pendingJumpLine !== null) {
    const lineToJump = editor.pendingJumpLine
    editor.pendingJumpLine = null
    scrollToLine(lineToJump)
  }
}

function matchingQuickFixForDiag(diag: DiagnosticPayload): QuickFixAction | undefined {
  if (diag.path && !samePath(diag.path, editor.activeFilePath)) return undefined
  return editor.currentQuickFixes.find((qf) => {
    if (qf.code !== diag.code) return false
    if (diag.code === 'undeclared_variable') {
      const m = diag.message.match(/`(\$[^`]+)`/)
      if (m && qf.title.includes(m[1])) return true
    }
    if (diag.section && qf.section) {
      if (qf.section.toLowerCase() !== diag.section.toLowerCase()) return false
    } else if (diag.section) {
      if (!qf.title.includes(`[${diag.section}]`)) return false
    }
    if (diag.line && qf.target_line && qf.target_line !== diag.line) {
      return false
    }
    return true
  })
}

const scopedDiagnostics = computed<DiagnosticPayload[]>(() => {
  if (diagScope.value === 'file') return editor.currentDiagnostics
  const otherFileDiags = (editor.snapshot?.diagnostics ?? []).filter(
    (d) => !d.path || !samePath(d.path, editor.activeFilePath)
  )
  return [...editor.currentDiagnostics, ...otherFileDiags]
})

const diagSeverityCounts = computed(() => {
  let error = 0
  let warning = 0
  let info = 0
  for (const d of scopedDiagnostics.value) {
    if (d.severity === 'error') error++
    else if (d.severity === 'warning') warning++
    else info++
  }
  return { error, warning, info, total: scopedDiagnostics.value.length }
})

const filteredDiagnostics = computed(() => {
  const filter = diagSeverityFilter.value
  const list =
    filter === 'all'
      ? scopedDiagnostics.value
      : scopedDiagnostics.value.filter((d) => d.severity === filter)
  const rank = (s: DiagnosticPayload['severity']) => (s === 'error' ? 0 : s === 'warning' ? 1 : 2)
  return [...list].sort(
    (a, b) =>
      rank(a.severity) - rank(b.severity) ||
      (a.path ?? '').localeCompare(b.path ?? '') ||
      (a.line ?? 0) - (b.line ?? 0)
  )
})

interface DiagnosticGroup {
  key: string
  code: string
  severity: DiagnosticPayload['severity']
  items: DiagnosticPayload[]
}

const groupedDiagnostics = computed<DiagnosticGroup[]>(() => {
  const map = new Map<string, DiagnosticGroup>()
  for (const d of filteredDiagnostics.value) {
    const key = `${d.severity}:${d.code}`
    let group = map.get(key)
    if (!group) {
      group = { key, code: d.code, severity: d.severity, items: [] }
      map.set(key, group)
    }
    group.items.push(d)
  }
  return Array.from(map.values())
})

function formatDiagMessage(diag: DiagnosticPayload): string {
  const msg = diag.message ?? ''
  if (!diag.section) return msg
  const prefix = `[${diag.section}]`
  if (msg.toLowerCase().startsWith(prefix.toLowerCase())) {
    return msg
  }
  return `${prefix} ${msg}`
}

async function copyDiagnosticText(diag: DiagnosticPayload, key: string) {
  const rel = diagScope.value === 'package' ? relPathForDiagnostic(diag) : null
  const loc = diag.line ? `L${diag.line}` : ''
  const header = [rel, loc].filter(Boolean).join(':') || ''
  const text = `${diag.severity.toUpperCase()} ${header ? `${header} ` : ''}${formatDiagMessage(diag)}`
  let copied = false
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      copied = true
    }
  } catch {
    copied = false
  }
  if (!copied) {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      ta.style.pointerEvents = 'none'
      document.body.appendChild(ta)
      ta.select()
      copied = document.execCommand('copy')
      document.body.removeChild(ta)
    } catch {
      copied = false
    }
  }
  if (copied) {
    copiedDiagKey.value = key
    window.setTimeout(() => {
      if (copiedDiagKey.value === key) copiedDiagKey.value = null
    }, 1500)
  }
}

function relPathForDiagnostic(diag: DiagnosticPayload): string | null {
  if (!diag.path) return null
  const match = editor.snapshot?.ini_files.find((f) => samePath(f.path, diag.path!))
  return match?.rel_path ?? null
}

function jumpToDiagnostic(diag: DiagnosticPayload) {
  if (diag.path && !samePath(diag.path, editor.activeFilePath)) {
    void editor.jumpToLocation(diag.path, diag.line ?? 1, 'code')
    return
  }
  scrollToLine(diag.line ?? 1)
}

function groupQuickFixes(group: DiagnosticGroup): QuickFixAction[] {
  const seen = new Set<string>()
  const result: QuickFixAction[] = []
  for (const item of group.items) {
    const qf = matchingQuickFixForDiag(item)
    if (qf && !seen.has(qf.id)) {
      seen.add(qf.id)
      result.push(qf)
    }
  }
  return result
}

function fixAllInGroup(group: DiagnosticGroup) {
  const actions = groupQuickFixes(group)
  if (actions.length > 0) {
    editor.applyQuickFixesLocally(actions)
  }
}

function jumpToAdjacentDiagnostic(direction: 1 | -1): boolean {
  const diags = [...editor.currentDiagnostics]
    .filter((d) => (d.line ?? 0) > 0)
    .sort((a, b) => (a.line ?? 1) - (b.line ?? 1))
  if (diags.length === 0) return false
  const cur = cursorLine.value
  let target: DiagnosticPayload | undefined
  if (direction === 1) {
    target = diags.find((d) => (d.line ?? 1) > cur) ?? diags[0]
  } else {
    for (let i = diags.length - 1; i >= 0; i--) {
      if ((diags[i].line ?? 1) < cur) {
        target = diags[i]
        break
      }
    }
    if (!target) target = diags[diags.length - 1]
  }
  scrollToLine(target.line ?? 1)
  return true
}

function toggleDiagGroup(key: string) {
  const next = new Set(expandedDiagGroups.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  expandedDiagGroups.value = next
}

function setDiagFilter(filter: 'all' | 'error' | 'warning' | 'info') {
  diagSeverityFilter.value = diagSeverityFilter.value === filter && filter !== 'all' ? 'all' : filter
  showDiagnosticsBar.value = true
}

function triggerSearch() {
  if (view) {
    openSearchPanel(view)
    view.focus()
  }
}

function triggerUndo() {
  if (view) {
    undo(view)
    view.focus()
  }
}

function triggerRedo() {
  if (view) {
    redo(view)
    view.focus()
  }
}

watch(isDarkTheme, (dark) => {
  if (!view) return
  view.dispatch({
    effects: themeCompartment.reconfigure(buildWwmiThemeExtensions(dark)),
  })
})

watch(
  () => editor.activeFilePath,
  async () => {
    await nextTick()
    mountEditor()
  }
)

watch(
  () => editor.draftContent,
  (nextContent) => {
    if (!view) return
    const currentDoc = view.state.doc.toString()
    if (currentDoc !== nextContent) {
      syncingFromStore = true
      view.dispatch({
        changes: { from: 0, to: currentDoc.length, insert: nextContent },
      })
      syncingFromStore = false
    }
  }
)

watch(
  () => [editor.liveValidation, editor.loadedFile],
  () => {
    syncDiagnosticsToView()
  }
)

watch(
  () => editor.pendingJumpLine,
  async (lineNo) => {
    if (lineNo !== null) {
      await nextTick()
      scrollToLine(lineNo)
      editor.pendingJumpLine = null
    }
  }
)

onMounted(() => {
  mountEditor()
})

onUnmounted(() => {
  if (validateTimer !== null) {
    window.clearTimeout(validateTimer)
  }
  if (view) {
    view.destroy()
    view = null
  }
})
</script>

<template>
  <div class="h-full flex flex-col overflow-hidden text-xs">
    <!-- Sub-toolbar -->
    <div class="px-3 py-1.5 border-b border-zinc-200 dark:border-zinc-800 bg-zinc-50/80 dark:bg-zinc-900/60 flex items-center justify-between gap-2 shrink-0 flex-wrap">
      <div class="flex items-center gap-2 min-w-0">
        <button
          @click="showSidebar = !showSidebar"
          class="px-2 py-1 rounded-md border border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-300 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 cursor-pointer"
        >
          {{ showSidebar ? $t('editor.hide_outline') : $t('editor.show_outline') }}
        </button>

        <span class="font-mono text-[11px] text-zinc-700 dark:text-zinc-300 truncate">
          {{ editor.loadedFile?.rel_path ?? '' }}
        </span>

        <span class="text-[10px] font-mono text-zinc-400 shrink-0">
          Ln {{ cursorLine }} · {{ editor.loadedFile?.line_ending.toUpperCase() ?? 'LF' }}
        </span>

        <button
          v-if="cursorTextureMatch"
          @click="editor.openTexturePreview(cursorTextureMatch.resolved_path!, `[${cursorTextureMatch.section_name}]`)"
          class="px-2 py-0.5 rounded-md bg-pink-500/15 border border-pink-500/35 text-pink-600 dark:text-pink-300 text-[11px] font-medium hover:bg-pink-500/25 cursor-pointer transition-colors"
        >
          {{ $t('editor.preview_texture') }}: [{{ cursorTextureMatch.section_name }}]
        </button>

        <span
          v-else-if="cursorBufferMatch"
          class="px-2 py-0.5 rounded-md bg-cyan-500/12 border border-cyan-500/30 text-cyan-700 dark:text-cyan-300 text-[11px] font-mono"
        >
          {{ $t('editor.kind_buffer') }}: [{{ cursorBufferMatch.section_name }}]{{
            [
              cursorBufferMatch.stride ? `stride ${cursorBufferMatch.stride}` : null,
              formatBytes(cursorBufferMatch.file_size),
            ]
              .filter(Boolean)
              .map((s) => ` · ${s}`)
              .join('')
          }}
        </span>
      </div>

      <div class="flex items-center gap-1.5">
        <span
          v-if="editor.validating"
          class="text-[10px] text-sky-500 animate-pulse mr-1"
        >
          {{ $t('editor.validating') }}
        </span>
        <button
          @click="triggerUndo"
          class="px-2 py-1 rounded-md border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 cursor-pointer"
          title="Ctrl+Z"
        >
          {{ $t('editor.undo') }}
        </button>
        <button
          @click="triggerRedo"
          class="px-2 py-1 rounded-md border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 cursor-pointer"
          title="Ctrl+Y"
        >
          {{ $t('editor.redo') }}
        </button>
        <button
          @click="triggerSearch"
          class="px-2 py-1 rounded-md border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 cursor-pointer"
          title="Ctrl+F"
        >
          {{ $t('editor.find') }}
        </button>
        <button
          @click="editor.setTab('diff')"
          class="px-2 py-1 rounded-md border border-zinc-200 dark:border-zinc-700 hover:bg-zinc-200/60 dark:hover:bg-zinc-800 text-zinc-600 dark:text-zinc-300 cursor-pointer"
        >
          {{ $t('editor.compare_draft') }}
        </button>
      </div>
    </div>

    <!-- Main workspace area -->
    <div class="flex-1 flex min-h-0 overflow-hidden">
      <!-- File tree & section outline rail -->
      <aside
        v-if="showSidebar"
        class="w-60 shrink-0 border-r border-zinc-200 dark:border-zinc-800 bg-zinc-50/50 dark:bg-zinc-950/60 flex flex-col overflow-hidden"
      >
        <!-- Package INI files -->
        <div class="p-2 border-b border-zinc-200 dark:border-zinc-800 max-h-40 overflow-y-auto space-y-0.5">
          <div class="px-1.5 pb-1 text-[10px] font-bold uppercase tracking-wider text-zinc-400">
            {{ $t('editor.files_heading') }} ({{ editor.snapshot?.ini_files.length ?? 0 }})
          </div>
          <button
            v-for="file in editor.snapshot?.ini_files"
            :key="file.path"
            @click="editor.selectFile(file.path)"
            :class="[
              'w-full text-left px-2 py-1 rounded-md font-mono text-[11px] flex items-center justify-between gap-1.5 cursor-pointer transition-colors',
              samePath(file.path, editor.activeFilePath)
                ? 'bg-sky-500/15 text-sky-700 dark:text-sky-300 font-semibold'
                : 'text-zinc-600 dark:text-zinc-400 hover:bg-zinc-200/50 dark:hover:bg-zinc-800/60',
            ]"
          >
            <span class="truncate">{{ file.rel_path }}</span>
            <span class="flex items-center gap-1 shrink-0">
              <span
                v-if="samePath(file.path, editor.activeFilePath) && editor.isCodeDirty"
                class="w-1.5 h-1.5 rounded-full bg-amber-500"
              />
              <span
                v-if="file.error_count > 0"
                class="px-1 rounded bg-red-500/20 text-red-600 dark:text-red-400 text-[9px]"
              >
                {{ file.error_count }}
              </span>
              <span
                v-else-if="file.warning_count > 0"
                class="px-1 rounded bg-amber-500/20 text-amber-600 dark:text-amber-300 text-[9px]"
              >
                {{ file.warning_count }}
              </span>
            </span>
          </button>
        </div>

        <!-- Symbol outline -->
        <div class="flex-1 flex flex-col min-h-0 p-2 space-y-1.5">
          <div class="px-1.5 text-[10px] font-bold uppercase tracking-wider text-zinc-400 flex items-center justify-between">
            <span>{{ $t('editor.outline_heading') }}</span>
            <span class="font-mono">{{ filteredOutline.length }}</span>
          </div>
          <input
            v-model="outlineFilter"
            type="text"
            :placeholder="$t('editor.filter_outline')"
            class="px-2 py-1 rounded-md border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 text-[11px] text-zinc-800 dark:text-zinc-200 focus:outline-none focus:ring-1 focus:ring-sky-500"
          />
          <div class="flex-1 overflow-y-auto space-y-0.5 pr-0.5">
            <button
              v-for="item in filteredOutline"
              :key="`${item.name}-${item.start_line}`"
              @click="scrollToLine(item.start_line)"
              class="w-full text-left px-1.5 py-1 rounded-md hover:bg-zinc-200/60 dark:hover:bg-zinc-800/70 flex items-center justify-between gap-1.5 cursor-pointer group"
            >
              <span class="flex items-center gap-1.5 min-w-0">
                <span :class="['w-1.5 h-1.5 rounded-full shrink-0', categoryDotClass(item.category)]" />
                <span class="font-mono text-[11px] text-zinc-700 dark:text-zinc-300 truncate group-hover:text-sky-600 dark:group-hover:text-sky-300">
                  {{ item.name }}
                </span>
              </span>
              <span class="font-mono text-[9px] text-zinc-400 shrink-0">L{{ item.start_line }}</span>
            </button>
          </div>
          <div class="text-[10px] text-zinc-400 px-1 pt-1 border-t border-zinc-200 dark:border-zinc-800">
            {{ $t('editor.ctrl_click_hint') }}
          </div>
        </div>
      </aside>

      <!-- CodeMirror container + Bottom Diagnostics -->
      <div class="flex-1 flex flex-col min-w-0 overflow-hidden">
        <div ref="editorHost" class="flex-1 min-h-0 overflow-hidden" />

        <!-- Bottom Diagnostics & Quick Fix panel -->
        <div class="border-t border-zinc-200 dark:border-zinc-800 bg-zinc-50/90 dark:bg-zinc-950/90 shrink-0">
          <div
            @click="showDiagnosticsBar = !showDiagnosticsBar"
            class="px-3 py-1.5 flex items-center justify-between gap-2 cursor-pointer select-none hover:bg-zinc-100 dark:hover:bg-zinc-900"
          >
            <div class="flex items-center gap-1.5 font-medium flex-wrap">
              <span class="text-zinc-600 dark:text-zinc-300 mr-0.5">{{ $t('editor.diagnostics_heading') }}</span>
              <span
                v-if="diagSeverityCounts.total === 0"
                class="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 text-[10px]"
              >
                {{ $t('editor.clean_status') }}
              </span>
              <template v-else>
                <button
                  v-if="diagSeverityCounts.error > 0"
                  @click.stop="setDiagFilter('error')"
                  :class="[
                    'px-1.5 py-0.5 rounded text-[10px] font-mono cursor-pointer transition-colors border',
                    diagSeverityFilter === 'error'
                      ? 'bg-red-500/25 border-red-500/60 text-red-700 dark:text-red-300'
                      : 'bg-red-500/12 border-transparent text-red-600 dark:text-red-400 hover:bg-red-500/20',
                  ]"
                >
                  Error {{ diagSeverityCounts.error }}
                </button>
                <button
                  v-if="diagSeverityCounts.warning > 0"
                  @click.stop="setDiagFilter('warning')"
                  :class="[
                    'px-1.5 py-0.5 rounded text-[10px] font-mono cursor-pointer transition-colors border',
                    diagSeverityFilter === 'warning'
                      ? 'bg-amber-500/25 border-amber-500/60 text-amber-800 dark:text-amber-200'
                      : 'bg-amber-500/12 border-transparent text-amber-600 dark:text-amber-300 hover:bg-amber-500/20',
                  ]"
                >
                  Warn {{ diagSeverityCounts.warning }}
                </button>
                <button
                  v-if="diagSeverityCounts.info > 0"
                  @click.stop="setDiagFilter('info')"
                  :class="[
                    'px-1.5 py-0.5 rounded text-[10px] font-mono cursor-pointer transition-colors border',
                    diagSeverityFilter === 'info'
                      ? 'bg-sky-500/25 border-sky-500/60 text-sky-700 dark:text-sky-200'
                      : 'bg-sky-500/12 border-transparent text-sky-600 dark:text-sky-300 hover:bg-sky-500/20',
                  ]"
                >
                  Info {{ diagSeverityCounts.info }}
                </button>
                <button
                  v-if="diagSeverityFilter !== 'all'"
                  @click.stop="setDiagFilter('all')"
                  class="px-1.5 py-0.5 rounded text-[10px] text-zinc-500 hover:text-zinc-700 dark:hover:text-zinc-300 cursor-pointer"
                >
                  {{ $t('editor.diag_reset_filter') }}
                </button>
              </template>
            </div>
            <div class="flex items-center gap-2 shrink-0">
              <div
                v-if="(editor.snapshot?.ini_files.length ?? 0) > 1"
                @click.stop
                class="inline-flex rounded border border-zinc-300/80 dark:border-zinc-700/80 overflow-hidden text-[10px]"
              >
                <button
                  @click="diagScope = 'file'; showDiagnosticsBar = true"
                  :class="[
                    'px-1.5 py-0.5 cursor-pointer transition-colors',
                    diagScope === 'file'
                      ? 'bg-sky-500/20 text-sky-700 dark:text-sky-300 font-medium'
                      : 'text-zinc-500 hover:bg-zinc-200/60 dark:hover:bg-zinc-800/60',
                  ]"
                >
                  {{ $t('editor.diag_scope_file') }}
                </button>
                <button
                  @click="diagScope = 'package'; showDiagnosticsBar = true"
                  :class="[
                    'px-1.5 py-0.5 cursor-pointer transition-colors border-l border-zinc-300/80 dark:border-zinc-700/80',
                    diagScope === 'package'
                      ? 'bg-sky-500/20 text-sky-700 dark:text-sky-300 font-medium'
                      : 'text-zinc-500 hover:bg-zinc-200/60 dark:hover:bg-zinc-800/60',
                  ]"
                >
                  {{ $t('editor.diag_scope_package') }}
                </button>
              </div>
              <span class="text-[10px] text-zinc-400">{{ showDiagnosticsBar ? '▾' : '▸' }}</span>
            </div>
          </div>

          <div
            v-if="showDiagnosticsBar && groupedDiagnostics.length > 0"
            class="max-h-44 overflow-y-auto divide-y divide-zinc-200/70 dark:divide-zinc-800/70 border-t border-zinc-200 dark:border-zinc-800"
          >
            <template v-for="group in groupedDiagnostics" :key="group.key">
              <!-- Single item group renders flat -->
              <div
                v-if="group.items.length === 1"
                class="px-3 py-1.5 flex items-center justify-between gap-2 hover:bg-zinc-100/70 dark:hover:bg-zinc-900/60"
              >
                <div
                  @click="jumpToDiagnostic(group.items[0])"
                  class="flex items-center gap-2 min-w-0 flex-1 text-left cursor-pointer"
                >
                  <span
                    :class="[
                      'px-1.5 py-0.5 rounded text-[9px] font-bold uppercase shrink-0',
                      group.severity === 'error'
                        ? 'bg-red-500/20 text-red-600 dark:text-red-400'
                        : group.severity === 'info'
                          ? 'bg-sky-500/20 text-sky-600 dark:text-sky-300'
                          : 'bg-amber-500/20 text-amber-600 dark:text-amber-300',
                    ]"
                  >
                    {{ group.severity }}
                  </span>
                  <span
                    v-if="diagScope === 'package' && relPathForDiagnostic(group.items[0])"
                    class="px-1.5 py-0.5 rounded bg-zinc-200/80 dark:bg-zinc-800 font-mono text-[9.5px] text-zinc-600 dark:text-zinc-300 shrink-0 max-w-40 truncate"
                    :title="relPathForDiagnostic(group.items[0]) ?? ''"
                  >
                    {{ relPathForDiagnostic(group.items[0]) }}
                  </span>
                  <span v-if="group.items[0].line" class="font-mono text-[10px] text-sky-600 dark:text-sky-400 shrink-0">
                    L{{ group.items[0].line }}
                  </span>
                  <span class="text-zinc-700 dark:text-zinc-300 truncate select-text" :title="formatDiagMessage(group.items[0])">
                    {{ formatDiagMessage(group.items[0]) }}
                  </span>
                </div>

                <div class="flex items-center gap-1.5 shrink-0">
                  <button
                    @click.stop="copyDiagnosticText(group.items[0], `${group.key}-0`)"
                    class="px-1.5 py-0.5 rounded text-[10px] text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-200/70 dark:hover:bg-zinc-800/70 cursor-pointer"
                    :title="copiedDiagKey === `${group.key}-0` ? 'Copied' : 'Copy'"
                  >
                    {{ copiedDiagKey === `${group.key}-0` ? '✓' : '⧉' }}
                  </button>
                  <button
                    v-if="matchingQuickFixForDiag(group.items[0])"
                    @click.stop="editor.applyQuickFixLocally(matchingQuickFixForDiag(group.items[0])!)"
                    :title="matchingQuickFixForDiag(group.items[0])!.title"
                    class="px-2 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-600 dark:text-sky-300 text-[10px] font-medium shrink-0 max-w-52 truncate cursor-pointer"
                  >
                    {{ $t('editor.quick_fix_btn') }}: {{ matchingQuickFixForDiag(group.items[0])!.title }}
                  </button>
                </div>
              </div>

              <!-- Multi-item group renders collapsible header + indented children -->
              <div v-else>
                <div
                  @click="toggleDiagGroup(group.key)"
                  class="px-3 py-1.5 flex items-center justify-between gap-2 cursor-pointer hover:bg-zinc-100/70 dark:hover:bg-zinc-900/60"
                >
                  <div class="flex items-center gap-2 min-w-0">
                    <span class="text-[10px] text-zinc-400 w-3 shrink-0">
                      {{ expandedDiagGroups.has(group.key) ? '▾' : '▸' }}
                    </span>
                    <span
                      :class="[
                        'px-1.5 py-0.5 rounded text-[9px] font-bold uppercase shrink-0',
                        group.severity === 'error'
                          ? 'bg-red-500/20 text-red-600 dark:text-red-400'
                          : group.severity === 'info'
                            ? 'bg-sky-500/20 text-sky-600 dark:text-sky-300'
                            : 'bg-amber-500/20 text-amber-600 dark:text-amber-300',
                      ]"
                    >
                      {{ group.severity }}
                    </span>
                    <span class="font-mono text-[10.5px] text-zinc-700 dark:text-zinc-200 truncate">
                      {{ group.code }}
                    </span>
                    <span class="px-1.5 py-0 rounded-full bg-zinc-200/80 dark:bg-zinc-800 text-[9.5px] font-mono text-zinc-600 dark:text-zinc-400 shrink-0">
                      ×{{ group.items.length }}
                    </span>
                  </div>

                  <div class="flex items-center gap-2 shrink-0">
                    <button
                      v-if="groupQuickFixes(group).length > 0"
                      @click.stop="fixAllInGroup(group)"
                      class="px-2 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-600 dark:text-sky-300 text-[10px] font-medium shrink-0 cursor-pointer"
                    >
                      {{ $t('editor.fix_all_btn') }} ({{ groupQuickFixes(group).length }})
                    </button>
                    <button
                      @click.stop="jumpToDiagnostic(group.items[0])"
                      class="font-mono text-[10px] text-sky-600 dark:text-sky-400 hover:underline shrink-0 cursor-pointer"
                    >
                      {{ $t('editor.diag_first_hit') }} L{{ group.items[0].line ?? 1 }}
                    </button>
                  </div>
                </div>

                <div
                  v-if="expandedDiagGroups.has(group.key)"
                  class="bg-zinc-100/40 dark:bg-zinc-900/35 divide-y divide-zinc-200/50 dark:divide-zinc-800/50"
                >
                  <div
                    v-for="(diag, idx) in group.items"
                    :key="`${group.key}-${idx}`"
                    class="pl-8 pr-3 py-1 flex items-center justify-between gap-2 hover:bg-zinc-200/40 dark:hover:bg-zinc-800/40"
                  >
                    <div
                      @click="jumpToDiagnostic(diag)"
                      class="flex items-center gap-2 min-w-0 flex-1 text-left cursor-pointer"
                    >
                      <span
                        v-if="diagScope === 'package' && relPathForDiagnostic(diag)"
                        class="px-1.5 py-0.5 rounded bg-zinc-200/80 dark:bg-zinc-800 font-mono text-[9.5px] text-zinc-600 dark:text-zinc-300 shrink-0 max-w-40 truncate"
                        :title="relPathForDiagnostic(diag) ?? ''"
                      >
                        {{ relPathForDiagnostic(diag) }}
                      </span>
                      <span v-if="diag.line" class="font-mono text-[10px] text-sky-600 dark:text-sky-400 shrink-0">
                        L{{ diag.line }}
                      </span>
                      <span class="text-zinc-600 dark:text-zinc-300 truncate text-[11px] select-text" :title="formatDiagMessage(diag)">
                        {{ formatDiagMessage(diag) }}
                      </span>
                    </div>

                    <div class="flex items-center gap-1.5 shrink-0">
                      <button
                        @click.stop="copyDiagnosticText(diag, `${group.key}-${idx}`)"
                        class="px-1.5 py-0.5 rounded text-[10px] text-zinc-400 hover:text-zinc-700 dark:hover:text-zinc-200 hover:bg-zinc-200/70 dark:hover:bg-zinc-800/70 cursor-pointer"
                        :title="copiedDiagKey === `${group.key}-${idx}` ? 'Copied' : 'Copy'"
                      >
                        {{ copiedDiagKey === `${group.key}-${idx}` ? '✓' : '⧉' }}
                      </button>
                      <button
                        v-if="matchingQuickFixForDiag(diag)"
                        @click.stop="editor.applyQuickFixLocally(matchingQuickFixForDiag(diag)!)"
                        :title="matchingQuickFixForDiag(diag)!.title"
                        class="px-2 py-0.5 rounded bg-sky-500/15 hover:bg-sky-500/25 border border-sky-500/35 text-sky-600 dark:text-sky-300 text-[10px] font-medium shrink-0 max-w-48 truncate cursor-pointer"
                      >
                        {{ $t('editor.quick_fix_btn') }}: {{ matchingQuickFixForDiag(diag)!.title }}
                      </button>
                    </div>
                  </div>
                </div>
              </div>
            </template>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
