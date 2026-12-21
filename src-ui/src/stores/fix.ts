import { defineStore } from 'pinia'
import { invoke } from '@tauri-apps/api/core'
import { listen, type UnlistenFn } from '@tauri-apps/api/event'
import { i18n } from '../i18n'
import { preformatLog, renderMarkdown } from '../utils/logFormatter'
import { formatIpcError } from '../utils/errorFormat'
import type {
  AmbiguousSlotItem,
  FixReportPayload,
  FixRequestPayload,
  FixSummaryPayload,
  LogEntry,
  PipelineEvent,
  SlotDecision,
  VerifyReportPayload,
} from '../types/ipc'

export * from '../types/ipc'
export { renderMarkdown } from '../utils/logFormatter'

let globalLogId = 0
let pendingLogs: LogEntry[] = []
let rafId: number | null = null

const MAX_LOGS = 500

// Flush pending log entries at most once per animation frame (~16ms) to avoid blocking Vue reactivity.
function scheduleFlush(store: ReturnType<typeof useFixStore>) {
  if (rafId !== null) return
  rafId = requestAnimationFrame(() => {
    if (pendingLogs.length === 0) {
      rafId = null
      return
    }
    let merged = [...store.logs, ...pendingLogs]
    if (merged.length > MAX_LOGS) merged = merged.slice(merged.length - MAX_LOGS)
    store.logs = merged
    pendingLogs = []
    rafId = null
  })
}

export const useFixStore = defineStore('fix', {
  state: () => ({
    isProcessing: false,
    isVerifying: false,
    isCancelling: false,
    logs: [] as readonly LogEntry[],
    progress: { current: 0, total: 0 },
    currentFile: '',
    activeStage: '',
    summary: null as FixSummaryPayload | null,
    lastReport: null as FixReportPayload | null,
    lastVerifyReport: null as VerifyReportPayload | null,
    activeRightTab: 'console' as 'console' | 'report',
    autoScroll: true,
    // Two-phase slot overlap session
    slotDrawerOpen: false,
    slotSessionTs: '',
    slotItems: [] as AmbiguousSlotItem[],
    // Leave every decision unset until explicitly chosen by the user.
    slotDecisions: {} as Partial<Record<string, SlotDecision>>,
    isApplyingSlot: false,
  }),

  getters: {
    progressPct: (s) => (s.progress.total ? Math.round((s.progress.current / s.progress.total) * 100) : 0),
    running: (s) => s.isProcessing,
    hasSlotItems: (s) => s.slotItems.length > 0,
    slotModCount: (s) => {
      const folders = new Set<string>()
      for (const item of s.slotItems) {
        const folder = item.mod_folder_name || item.rel_ini_path.split(/[/\\]/)[0] || item.rel_ini_path
        folders.add(folder)
      }
      return folders.size
    },
    slotDecidedCount: (s) => s.slotItems.filter((i) => !!s.slotDecisions[i.item_id]).length,
    slotAllDecided: (s) => s.slotItems.length > 0 && s.slotItems.every((i) => !!s.slotDecisions[i.item_id]),
    hasReportData: (s) => !!(s.lastReport || s.lastVerifyReport),
  },

  actions: {
    pushLog(level: string, message: string) {
      const entry = Object.freeze({
        id: globalLogId++,
        level: level as LogEntry['level'],
        messageHtml: preformatLog(message),
        ts: Date.now(),
        rawText: message,
      })

      const newLogs = [...this.logs, entry]
      if (newLogs.length > MAX_LOGS) newLogs.splice(0, newLogs.length - MAX_LOGS)
      this.logs = newLogs
    },

    pushMarkdownLog(content: string, level = 'INFO') {
      const entry = Object.freeze({
        id: globalLogId++,
        level: level as LogEntry['level'],
        messageHtml: renderMarkdown(content),
        ts: Date.now(),
        isMarkdown: true,
        rawText: content,
      })

      const newLogs = [...this.logs, entry]
      if (newLogs.length > MAX_LOGS) newLogs.splice(0, newLogs.length - MAX_LOGS)
      this.logs = newLogs
    },

    clearLogs() {
      this.logs = []
    },

    setActiveRightTab(tab: 'console' | 'report') {
      this.activeRightTab = tab
    },

    clearVerifyReport() {
      this.lastVerifyReport = null
    },

    clearReports() {
      if (this.isProcessing) return
      this.summary = null
      this.lastReport = null
      this.lastVerifyReport = null
      this.activeRightTab = 'console'
      this.resetSlotSession()
    },

    buildDiagnosticExportText(): string {
      const lines = this.logs.map((l) => {
        if (l.rawText) return l.rawText
        if (typeof document !== 'undefined') {
          const txt = document.createElement('textarea')
          txt.innerHTML = l.messageHtml.replace(/<[^>]+>/g, '')
          return txt.value
        }
        return l.messageHtml.replace(/<[^>]+>/g, '')
      })

      const sections = [lines.join('\n')]
      if (this.lastReport) {
        sections.push('\n=== Structured FixReport ===\n' + JSON.stringify(this.lastReport, null, 2))
      }
      if (this.lastVerifyReport) {
        sections.push('\n=== Structured VerifyReport ===\n' + JSON.stringify(this.lastVerifyReport, null, 2))
      }
      return sections.filter(Boolean).join('\n')
    },

    async runFixCommand(command: 'start_fix' | 'preview_fix', request: FixRequestPayload): Promise<FixReportPayload | null> {
      if (!request.target_dir) return null
      this.isProcessing = true
      this.isCancelling = false
      this.logs = []
      this.progress = { current: 0, total: 0 }
      this.currentFile = ''
      this.activeStage = ''
      this.summary = null
      this.lastReport = null
      this.lastVerifyReport = null
      this.resetSlotSession()
      if (command === 'start_fix') {
        this.activeRightTab = 'console'
      }

      pendingLogs = []
      if (rafId !== null) {
        cancelAnimationFrame(rafId)
        rafId = null
      }

      const flushPendingLogs = () => {
        if (pendingLogs.length > 0) {
          let merged = [...this.logs, ...pendingLogs]
          if (merged.length > MAX_LOGS) merged = merged.slice(merged.length - MAX_LOGS)
          this.logs = merged
          pendingLogs = []
        }
        if (rafId !== null) {
          cancelAnimationFrame(rafId)
          rafId = null
        }
      }

      const unlisteners: UnlistenFn[] = []

      unlisteners.push(
        await listen<PipelineEvent>('fix:pipeline_event', (e) => {
          const ev = e.payload
          if (ev.event === 'start') {
            this.progress = { current: 0, total: ev.total ?? 0 }
          } else if (ev.event === 'progress') {
            this.progress = { current: ev.current ?? 0, total: ev.total ?? 0 }
          } else if (ev.event === 'file_start' && ev.path) {
            this.currentFile = ev.path
          } else if (ev.event === 'stage' && ev.description) {
            this.activeStage = ev.description
          } else if (ev.event === 'finish' && ev.summary) {
            this.summary = ev.summary
            if (!request.dry_run && !request.options.dry_run) {
              this.ingestSlotOverlay(ev.summary)
            }
          }
        })
      )

      unlisteners.push(
        await listen<{ level: string; message: string }[]>('fix:logs', (e) => {
          const now = Date.now()
          for (const log of e.payload) {
            pendingLogs.push(
              Object.freeze({
                id: globalLogId++,
                level: log.level as LogEntry['level'],
                messageHtml: preformatLog(log.message),
                ts: now,
                rawText: log.message,
              })
            )
          }
          scheduleFlush(this)
        })
      )

      unlisteners.push(
        await listen<FixReportPayload>('fix:report', (e) => {
          this.lastReport = e.payload
          if (!this.summary) {
            this.summary = e.payload.summary
          }
        })
      )

      unlisteners.push(
        await listen('fix:done', () => {
          flushPendingLogs()
        })
      )

      try {
        const report = await invoke<FixReportPayload>(command, { request })
        flushPendingLogs()
        this.lastReport = report
        this.summary = report.summary
        this.activeRightTab = 'report'
        if (!report.dry_run && this.slotItems.length === 0) {
          this.ingestSlotOverlay(report.summary)
        }
        this.pushLog(
          'INFO',
          `✓ ${i18n.global.t('console.fix_done')} [${report.summary.success_count} OK, ${report.summary.skipped_count} Skip, ${report.summary.failure_count} Fail, ${report.summary.elapsed_ms}ms]`
        )
        return report
      } catch (e) {
        flushPendingLogs()
        this.pushLog('ERROR', formatIpcError(e))
        return null
      } finally {
        this.isProcessing = false
        this.isCancelling = false
        unlisteners.forEach((unlisten) => unlisten())
      }
    },

    async startFix(request: FixRequestPayload): Promise<FixReportPayload | null> {
      return this.runFixCommand('start_fix', {
        ...request,
        dry_run: false,
        options: { ...request.options, dry_run: false },
      })
    },

    async previewFix(request: FixRequestPayload): Promise<FixReportPayload | null> {
      return this.runFixCommand('preview_fix', {
        ...request,
        dry_run: true,
        options: { ...request.options, dry_run: true },
      })
    },

    async verifyDirectory(path: string): Promise<VerifyReportPayload | null> {
      if (!path || this.isVerifying || this.isProcessing) return null
      this.isVerifying = true
      this.lastVerifyReport = null
      try {
        const report = await invoke<VerifyReportPayload>('verify_directory', { path })
        this.lastVerifyReport = report
        this.activeRightTab = 'report'
        const level = report.files_with_errors > 0 ? 'ERROR' : report.files_with_warnings > 0 ? 'WARN' : 'INFO'
        this.pushLog(
          level,
          `[VERIFY] ${report.total_files} files: ${report.clean_files} clean, ${report.files_with_errors} errors, ${report.files_with_warnings} warnings.`
        )
        return report
      } catch (e) {
        this.pushLog('ERROR', formatIpcError(e))
        return null
      } finally {
        this.isVerifying = false
      }
    },

    // Phase 2: ambiguous slot overlay resolution
    resetSlotSession() {
      this.slotDrawerOpen = false
      this.slotSessionTs = ''
      this.slotItems = []
      this.slotDecisions = {}
      this.isApplyingSlot = false
    },

    /**
     * Populates the drawer from the `finish` summary of phase 1.
     * Deliberately leaves every decision unset so the user explicitly chooses the mod's layout generation.
     */
    ingestSlotOverlay(summary: FixSummaryPayload | null | undefined) {
      const items = summary?.ambiguous_items ?? []
      if (items.length === 0) return
      this.slotItems = items
      this.slotSessionTs = summary?.session_ts ?? ''
      this.slotDecisions = {}
      this.slotDrawerOpen = true
      const modCount = new Set(
        items.map((i) => i.mod_folder_name || i.rel_ini_path.split(/[/\\]/)[0] || i.rel_ini_path)
      ).size
      this.pushLog('WARN', i18n.global.t('slot.pending_log', { count: modCount }) as string)
    },

    setSlotDecision(itemId: string, decision: SlotDecision) {
      this.slotDecisions = { ...this.slotDecisions, [itemId]: decision }
    },

    setSlotDecisionForFolder(folder: string, decision: SlotDecision) {
      const next = { ...this.slotDecisions }
      for (const item of this.slotItems) {
        const key = item.mod_folder_name || item.rel_ini_path
        if (key === folder) next[item.item_id] = decision
      }
      this.slotDecisions = next
    },

    setAllSlotDecisions(decision: SlotDecision) {
      const next: Partial<Record<string, SlotDecision>> = {}
      for (const item of this.slotItems) next[item.item_id] = decision
      this.slotDecisions = next
    },

    dismissSlotDrawer() {
      this.slotDrawerOpen = false
      if (this.slotItems.length > 0) {
        this.pushLog('INFO', i18n.global.t('slot.skipped_hint') as string)
      }
    },

    async applySlotDecisions(): Promise<boolean> {
      if (this.isApplyingSlot || !this.slotSessionTs) return false
      if (!this.slotItems.every((i) => !!this.slotDecisions[i.item_id])) {
        this.pushLog('WARN', i18n.global.t('slot.choose_required') as string)
        return false
      }
      this.isApplyingSlot = true
      const shiftIds: string[] = []
      const keepIds: string[] = []
      for (const item of this.slotItems) {
        if (this.slotDecisions[item.item_id] === 'update') shiftIds.push(item.item_id)
        else keepIds.push(item.item_id)
      }
      try {
        const res = await invoke<{
          session_ts: string
          touched: number
          changed: number
          modified_inis?: string[]
        }>('resolve_ambiguous_slots', {
          sessionTs: this.slotSessionTs,
          shiftIds,
          keepIds,
        })
        this._syncReportAfterSlotResolve(res.modified_inis ?? [])
        this.pushLog('INFO', `✓ ${i18n.global.t('slot.done', { changed: res.changed, touched: res.touched })}`)
        this.resetSlotSession()
        return true
      } catch (e) {
        this.pushLog('ERROR', `${i18n.global.t('slot.failed')} ${formatIpcError(e)}`)
        return false
      } finally {
        this.isApplyingSlot = false
      }
    },

    _syncReportAfterSlotResolve(modifiedInis: string[]) {
      const norm = (p: string) => p.replace(/\\/g, '/').toLowerCase()
      const report = this.lastReport
      if (!report) {
        if (this.summary) {
          this.summary = { ...this.summary, ambiguous_items: [] }
        }
        return
      }

      let newlyModifiedCount = 0
      const updatedPackages = report.packages.map((pkg) => {
        const pkgRootNorm = norm(pkg.root_dir).replace(/\/+$/, '')
        const matchedPaths = modifiedInis.filter((iniPath) => {
          const iniNorm = norm(iniPath)
          if (pkg.modified_inis.some((p) => norm(p) === iniNorm)) return true
          if (pkg.skipped_inis.some((p) => norm(p) === iniNorm)) return true
          return !!pkgRootNorm && iniNorm.startsWith(pkgRootNorm + '/')
        })
        if (matchedPaths.length === 0) return pkg

        const nextModified = [...pkg.modified_inis]
        let nextSkipped = [...pkg.skipped_inis]
        for (const iniPath of matchedPaths) {
          const iniNorm = norm(iniPath)
          const alreadyModified = nextModified.some((p) => norm(p) === iniNorm)
          if (!alreadyModified) {
            nextModified.push(iniPath)
            const beforeLen = nextSkipped.length
            nextSkipped = nextSkipped.filter((p) => norm(p) !== iniNorm)
            if (nextSkipped.length < beforeLen || pkg.status === 'skipped') {
              newlyModifiedCount += 1
            }
          }
        }

        const nextFixers = pkg.applied_fixers.includes('SlotFixer')
          ? pkg.applied_fixers
          : [...pkg.applied_fixers, 'SlotFixer']
        const nextStatus = pkg.status === 'skipped' ? 'fixed' : pkg.status

        return {
          ...pkg,
          status: nextStatus,
          applied_fixers: nextFixers,
          modified_inis: nextModified,
          skipped_inis: nextSkipped,
        }
      })

      const nextSummary: FixSummaryPayload = {
        ...report.summary,
        success_count: report.summary.success_count + newlyModifiedCount,
        skipped_count: Math.max(0, report.summary.skipped_count - newlyModifiedCount),
        ambiguous_items: [],
      }

      this.lastReport = {
        ...report,
        summary: nextSummary,
        packages: updatedPackages,
      }
      this.summary = nextSummary
    },

    async cancelFix() {
      if (!this.isProcessing || this.isCancelling) return
      this.isCancelling = true
      this.pushLog('WARN', i18n.global.t('console.cancelling') as string)
      await invoke('cancel_fix')
    },
  },
})
