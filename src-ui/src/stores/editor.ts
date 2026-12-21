// src-ui/src/stores/editor.ts
import { invoke } from '@tauri-apps/api/core'
import { defineStore } from 'pinia'
import { useAppStore } from './app'
import { useSettingsStore } from './settings'
import { formatIpcError } from '../utils/errorFormat'
import { i18n } from '../i18n'
import type {
  DiffBackupOption,
  DiffFileSummary,
  EditorValidationResult,
  IniDiffMode,
  IniDiffPayload,
  IniFileContent,
  OpenWorkbenchOptions,
  PackageDiffSummary,
  PackageEditorSnapshot,
  PackageListItem,
  QuickFixAction,
  SaveIniResult,
  SaveStructuredPatchesResult,
  StructuredPatchFileInput,
  TexturePreviewPayload,
  WorkbenchTab,
} from '../types/editor'
import type { FixerOptionsPayload } from '../types/ipc'

export interface PendingKeyEdit {
  filePath: string
  sectionName: string
  newKey: string
  newBack?: string | null
}

export interface PendingVarEdit {
  filePath: string
  varName: string
  newValue: string
}

export function samePath(a: string | null | undefined, b: string | null | undefined): boolean {
  if (!a || !b) return false
  return a.replace(/\\/g, '/').toLowerCase() === b.replace(/\\/g, '/').toLowerCase()
}

export function normalizeLineEndings(text: string, eol: 'crlf' | 'lf'): string {
  const lf = text.replace(/\r\n/g, '\n')
  return eol === 'crlf' ? lf.replace(/\n/g, '\r\n') : lf
}

function keyEditId(filePath: string, sectionName: string): string {
  return `${filePath.replace(/\\/g, '/').toLowerCase()}::${sectionName.toLowerCase()}`
}

function varEditId(filePath: string, varName: string): string {
  return `${filePath.replace(/\\/g, '/').toLowerCase()}::${varName.toLowerCase()}`
}

export const useEditorStore = defineStore('editor', {
  state: () => ({
    isOpen: false,
    showPackagePicker: false,
    activeTab: 'visual' as WorkbenchTab,
    workspaceRoot: '',
    availablePackages: [] as PackageListItem[],
    loadingPackages: false,
    snapshot: null as PackageEditorSnapshot | null,
    loadingSnapshot: false,
    loadError: null as string | null,

    activeFilePath: null as string | null,
    loadedFile: null as IniFileContent | null,
    loadingFile: false,
    draftContent: '',
    savedContent: '',

    createBackupOnSave: true,
    saving: false,
    revisionConflictMsg: null as string | null,

    liveValidation: null as EditorValidationResult | null,
    validating: false,

    pendingKeyEdits: {} as Record<string, PendingKeyEdit>,
    pendingVarEdits: {} as Record<string, PendingVarEdit>,

    diffMode: 'latest_backup' as IniDiffMode,
    diffLayout: 'unified' as 'unified' | 'split',
    diffBackupGroupKey: null as string | null,
    diffAvailableBackups: [] as DiffBackupOption[],
    diffFiles: [] as DiffFileSummary[],
    activeDiffFilePath: null as string | null,
    diffPayload: null as IniDiffPayload | null,
    loadingDiff: false,

    previewTexture: null as TexturePreviewPayload | null,
    previewTextureTitle: '',
    previewTexturePath: null as string | null,
    loadingTexture: false,

    pendingJumpLine: null as number | null,
    unsavedActionConfirm: null as
      | 'close'
      | { switchFile: string }
      | { switchPackage: string }
      | { switchWorkspace: string }
      | null,
  }),

  getters: {
    isCodeDirty(state): boolean {
      if (!state.loadedFile) return false
      return (
        normalizeLineEndings(state.draftContent, state.loadedFile.line_ending) !== state.savedContent
      )
    },
    pendingVisualCount(state): number {
      return Object.keys(state.pendingKeyEdits).length + Object.keys(state.pendingVarEdits).length
    },
    hasVisualChanges(state): boolean {
      return (
        Object.keys(state.pendingKeyEdits).length + Object.keys(state.pendingVarEdits).length > 0
      )
    },
    activeFileDescriptor(state) {
      if (!state.snapshot || !state.activeFilePath) return null
      return state.snapshot.ini_files.find((f) => samePath(f.path, state.activeFilePath)) ?? null
    },
    currentDiagnostics(state) {
      if (state.liveValidation) return state.liveValidation.diagnostics
      if (state.loadedFile) return state.loadedFile.diagnostics
      return []
    },
    currentQuickFixes(state): QuickFixAction[] {
      if (state.liveValidation) return state.liveValidation.quick_fixes
      if (state.loadedFile) return state.loadedFile.quick_fixes
      return []
    },
    currentOutline(state) {
      if (state.liveValidation) return state.liveValidation.outline
      if (state.loadedFile) return state.loadedFile.outline
      return []
    },
    currentSymbols(state) {
      if (state.liveValidation) return state.liveValidation.symbols
      if (state.snapshot) return state.snapshot.symbols
      return []
    },
  },

  actions: {
    _rootDir(): string {
      const settings = useSettingsStore()
      return this.workspaceRoot || settings.last_folder || ''
    },

    _toast(message: string, type: 'success' | 'info' | 'error' = 'info') {
      useAppStore().showToast(message, type)
    },

    _t(key: string, params?: Record<string, unknown>): string {
      return String((i18n.global as { t: (k: string, p?: Record<string, unknown>) => string }).t(key, params ?? {}))
    },

    clearVisualDrafts() {
      this.pendingKeyEdits = {}
      this.pendingVarEdits = {}
    },

    resetWorkspaceData() {
      this.snapshot = null
      this.availablePackages = []
      this.activeFilePath = null
      this.loadedFile = null
      this.draftContent = ''
      this.savedContent = ''
      this.liveValidation = null
      this.diffBackupGroupKey = null
      this.diffAvailableBackups = []
      this.diffFiles = []
      this.activeDiffFilePath = null
      this.diffPayload = null
      this.previewTexture = null
      this.previewTexturePath = null
      this.loadError = null
      this.revisionConflictMsg = null
      this.unsavedActionConfirm = null
      this.clearVisualDrafts()
    },

    async handleWorkspaceFolderChange(newFolder: string | null, force = false) {
      if (!force && newFolder && this.workspaceRoot && samePath(newFolder, this.workspaceRoot)) {
        return
      }
      if (!this.isOpen) {
        this.resetWorkspaceData()
        this.workspaceRoot = newFolder ?? ''
        return
      }
      if (!newFolder) {
        this._forceClose()
        this.resetWorkspaceData()
        this.workspaceRoot = ''
        return
      }
      if (this.isCodeDirty || this.hasVisualChanges) {
        this.unsavedActionConfirm = { switchWorkspace: newFolder }
        return
      }
      this.resetWorkspaceData()
      await this.openFromWorkspacePicker(newFolder)
    },

    async openFromWorkspacePicker(rootDir?: string) {
      const settings = useSettingsStore()
      const targetRoot = rootDir || settings.last_folder
      if (!targetRoot) return

      if (this.workspaceRoot && !samePath(this.workspaceRoot, targetRoot)) {
        this.resetWorkspaceData()
      }
      this.workspaceRoot = targetRoot
      this.isOpen = true
      this.loadingPackages = true
      this.loadError = null
      this.unsavedActionConfirm = null

      try {
        const list = await invoke<PackageListItem[]>('editor_list_packages', {
          rootDir: targetRoot,
        })
        this.availablePackages = list
        if (list.length === 1) {
          this.showPackagePicker = false
          await this.openWorkbench({ packageOrFilePath: list[0].root_dir, tab: 'visual' })
        } else if (list.length > 1) {
          this.showPackagePicker = !this.snapshot
          if (!this.snapshot) {
            await this.openWorkbench({ packageOrFilePath: list[0].root_dir, tab: 'visual' })
            this.showPackagePicker = true
          }
        } else {
          this.snapshot = null
          this.showPackagePicker = true
        }
      } catch (e) {
        this.loadError = formatIpcError(e)
      } finally {
        this.loadingPackages = false
      }
    },

    async refreshPackageList() {
      const rootDir = this._rootDir()
      if (!rootDir) return
      try {
        this.availablePackages = await invoke<PackageListItem[]>('editor_list_packages', {
          rootDir,
        })
      } catch {
        // Non-fatal package selector list refresh
      }
    },

    async requestSwitchPackage(packageRoot: string) {
      if (samePath(this.snapshot?.root_dir, packageRoot)) {
        this.showPackagePicker = false
        return
      }
      if (this.isCodeDirty || this.hasVisualChanges) {
        this.unsavedActionConfirm = { switchPackage: packageRoot }
        return
      }
      await this.openWorkbench({ packageOrFilePath: packageRoot, tab: this.activeTab })
    },

    async openWorkbench(opts: OpenWorkbenchOptions) {
      const settings = useSettingsStore()
      const rootDir = settings.last_folder || this.workspaceRoot
      if (!rootDir) {
        this._toast(this._t('editor.no_workspace_folder'), 'error')
        return
      }

      this.workspaceRoot = rootDir
      this.isOpen = true
      this.showPackagePicker = false
      this.loadError = null
      this.revisionConflictMsg = null
      this.unsavedActionConfirm = null
      this.diffAvailableBackups = []
      this.diffFiles = []
      this.activeDiffFilePath = null
      this.diffPayload = null
      this.clearVisualDrafts()

      if (opts.tab) {
        this.activeTab = opts.tab
      } else {
        this.activeTab = 'visual'
      }
      if (opts.diffMode) {
        this.diffMode = opts.diffMode
      }
      this.diffBackupGroupKey = opts.backupGroupKey ?? null

      this.loadingSnapshot = true
      try {
        const snap = await invoke<PackageEditorSnapshot>('editor_inspect_package', {
          rootDir,
          packagePath: opts.packageOrFilePath,
        })
        this.snapshot = snap

        let desiredFile = opts.focusFile
        if (!desiredFile && opts.packageOrFilePath.toLowerCase().endsWith('.ini')) {
          desiredFile = opts.packageOrFilePath
        }
        if (!desiredFile && snap.ini_files.length > 0) {
          const withErrors = snap.ini_files.find((f) => f.error_count > 0 || f.warning_count > 0)
          desiredFile = (withErrors ?? snap.ini_files[0]).path
        }

        if (desiredFile) {
          await this._loadFileRaw(desiredFile, opts.line ?? null)
        } else {
          this.activeFilePath = null
          this.loadedFile = null
          this.draftContent = ''
          this.savedContent = ''
        }

        if (this.activeTab === 'diff') {
          await this.loadDiff(this.diffMode, this.diffBackupGroupKey, desiredFile ?? null)
        }
      } catch (e) {
        this.loadError = formatIpcError(e)
      } finally {
        this.loadingSnapshot = false
      }

      void this.refreshPackageList()
    },

    async reloadSnapshotOnly() {
      const rootDir = this._rootDir()
      const pkgPath = this.snapshot?.root_dir || this.activeFilePath
      if (!rootDir || !pkgPath) return
      try {
        this.snapshot = await invoke<PackageEditorSnapshot>('editor_inspect_package', {
          rootDir,
          packagePath: pkgPath,
        })
      } catch (e) {
        this.loadError = formatIpcError(e)
      }
    },

    async selectFile(filePath: string, jumpLine: number | null = null) {
      if (samePath(this.activeFilePath, filePath) && this.loadedFile) {
        if (jumpLine !== null) {
          this.pendingJumpLine = jumpLine
        }
        return
      }
      if (this.isCodeDirty) {
        this.unsavedActionConfirm = { switchFile: filePath }
        return
      }
      await this._loadFileRaw(filePath, jumpLine)
      if (this.activeTab === 'diff') {
        await this.loadDiff(this.diffMode, this.diffBackupGroupKey, filePath)
      }
    },

    async jumpToLocation(filePath: string, line: number, targetTab: WorkbenchTab = 'code') {
      this.activeTab = targetTab
      if (samePath(this.activeFilePath, filePath) && this.loadedFile) {
        this.pendingJumpLine = null
        requestAnimationFrame(() => {
          this.pendingJumpLine = line
        })
        return
      }
      if (this.isCodeDirty) {
        this.unsavedActionConfirm = { switchFile: filePath }
        this.pendingJumpLine = line
        return
      }
      await this._loadFileRaw(filePath, line)
    },

    async _loadFileRaw(filePath: string, jumpLine: number | null = null) {
      const rootDir = this._rootDir()
      if (!rootDir) return
      this.loadingFile = true
      this.revisionConflictMsg = null
      this.unsavedActionConfirm = null

      try {
        const res = await invoke<IniFileContent>('editor_read_ini', {
          rootDir,
          filePath,
        })
        this.activeFilePath = res.path
        this.loadedFile = res
        this.savedContent = res.content
        this.draftContent = res.content.replace(/\r\n/g, '\n')
        this.liveValidation = null
        if (jumpLine !== null) {
          this.pendingJumpLine = null
          requestAnimationFrame(() => {
            this.pendingJumpLine = jumpLine
          })
        }
      } catch (e) {
        this.loadError = formatIpcError(e)
      } finally {
        this.loadingFile = false
      }
    },

    async confirmDiscardAndProceed() {
      const action = this.unsavedActionConfirm
      this.unsavedActionConfirm = null
      if (!action) return
      if (action === 'close') {
        this._forceClose()
        return
      }
      if ('switchWorkspace' in action) {
        this.resetWorkspaceData()
        await this.openFromWorkspacePicker(action.switchWorkspace)
        return
      }
      if ('switchPackage' in action) {
        await this.openWorkbench({ packageOrFilePath: action.switchPackage, tab: this.activeTab })
        return
      }
      const line = this.pendingJumpLine
      await this._loadFileRaw(action.switchFile, line)
      if (this.activeTab === 'diff') {
        await this.loadDiff(this.diffMode, this.diffBackupGroupKey, action.switchFile)
      }
    },

    cancelUnsavedPrompt() {
      this.unsavedActionConfirm = null
    },

    requestClose() {
      if (this.isCodeDirty || this.hasVisualChanges) {
        this.unsavedActionConfirm = 'close'
        return
      }
      this._forceClose()
    },

    _forceClose() {
      this.isOpen = false
      this.showPackagePicker = false
      this.unsavedActionConfirm = null
      this.previewTexture = null
      this.previewTexturePath = null
      this.clearVisualDrafts()
    },

    async setTab(tab: WorkbenchTab) {
      this.activeTab = tab
      if (tab === 'diff') {
        if (this.isCodeDirty && this.diffMode !== 'unsaved_draft') {
          this.diffMode = 'unsaved_draft'
        }
        await this.loadDiff(this.diffMode, this.diffBackupGroupKey, this.activeFilePath)
      }
    },

    updateDraftContent(text: string) {
      this.draftContent = text
      this.revisionConflictMsg = null
    },

    async validateActiveDraft() {
      const rootDir = this._rootDir()
      if (!rootDir || !this.loadedFile) return
      this.validating = true
      try {
        const diskFormatted = normalizeLineEndings(this.draftContent, this.loadedFile.line_ending)
        this.liveValidation = await invoke<EditorValidationResult>('editor_validate_buffer', {
          rootDir,
          filePath: this.loadedFile.path,
          draftContent: diskFormatted,
        })
      } catch {
        // Ignore transient validation IPC failure while user is actively typing
      } finally {
        this.validating = false
      }
    },

    applyQuickFixLocally(action: QuickFixAction): boolean {
      return this.applyQuickFixesLocally([action]) > 0
    },

    applyQuickFixesLocally(actions: QuickFixAction[]): number {
      if (!this.loadedFile || actions.length === 0) {
        return 0
      }
      const valid = actions.filter((a) => samePath(a.file_path, this.loadedFile!.path))
      if (valid.length === 0) {
        return 0
      }

      // Flatten edits, deduplicate identical edits, and apply bottom-up skipping overlapping line ranges.
      const seenKey = new Set<string>()
      const allEdits: QuickFixAction['edits'] = []
      for (const action of valid) {
        for (const edit of action.edits) {
          const key = `${edit.start_line}:${edit.delete_count}:${edit.insert_lines.join('\n')}`
          if (seenKey.has(key)) continue
          seenKey.add(key)
          allEdits.push(edit)
        }
      }

      const sorted = [...allEdits].sort((a, b) => b.start_line - a.start_line || b.delete_count - a.delete_count)
      const lines = this.draftContent.replace(/\r\n/g, '\n').split('\n')
      let appliedCount = 0
      let lastTouchedStart = Number.POSITIVE_INFINITY

      for (const edit of sorted) {
        const endLine = edit.delete_count > 0 ? edit.start_line + edit.delete_count - 1 : edit.start_line
        if (edit.delete_count > 0 && endLine >= lastTouchedStart) {
          continue
        }
        const idx = Math.max(0, Math.min(edit.start_line - 1, lines.length))
        lines.splice(idx, edit.delete_count, ...edit.insert_lines)
        lastTouchedStart = Math.min(lastTouchedStart, edit.start_line)
        appliedCount++
      }

      if (appliedCount === 0) {
        return 0
      }
      this.draftContent = lines.join('\n')
      void this.validateActiveDraft()
      this._toast(this._t('editor.quick_fix_applied'), 'success')
      return appliedCount
    },

    async saveActiveCode(): Promise<boolean> {
      const rootDir = this._rootDir()
      if (!rootDir || !this.loadedFile || this.saving) return false

      const diskFormatted = normalizeLineEndings(this.draftContent, this.loadedFile.line_ending)
      if (diskFormatted === this.savedContent) {
        this._toast(this._t('editor.no_changes_to_save'), 'info')
        return true
      }

      this.saving = true
      this.revisionConflictMsg = null
      try {
        const res = await invoke<SaveIniResult>('editor_save_ini', {
          request: {
            root_dir: rootDir,
            file_path: this.loadedFile.path,
            new_content: diskFormatted,
            expected_revision: this.loadedFile.revision_hash,
            create_backup: this.createBackupOnSave,
          },
        })

        this.savedContent = diskFormatted
        this.loadedFile = {
          ...this.loadedFile,
          content: diskFormatted,
          revision_hash: res.new_revision,
          diagnostics: res.validation.diagnostics,
          outline: res.validation.outline,
          quick_fixes: res.validation.quick_fixes,
        }
        this.liveValidation = res.validation

        await this.reloadSnapshotOnly()
        this._toast(
          res.backup_created
            ? this._t('editor.save_success_with_backup')
            : this._t('editor.save_success'),
          'success'
        )
        return true
      } catch (e) {
        const msg = formatIpcError(e)
        if (msg.toLowerCase().includes('revision conflict')) {
          this.revisionConflictMsg = msg
        }
        this._toast(msg, 'error')
        return false
      } finally {
        this.saving = false
      }
    },

    async reloadActiveFileFromDisk() {
      if (!this.activeFilePath) return
      const line = this.pendingJumpLine
      await this._loadFileRaw(this.activeFilePath, line)
      await this.reloadSnapshotOnly()
    },

    setKeybindDraft(filePath: string, sectionName: string, newKey: string, newBack?: string | null) {
      const id = keyEditId(filePath, sectionName)
      const orig = this.snapshot?.keybinds.find(
        (k) => samePath(k.ini_path, filePath) && k.section_name.toLowerCase() === sectionName.toLowerCase()
      )
      const origBack = orig?.back ?? null
      const normBack = newBack === undefined ? origBack : newBack
      if (orig && orig.key.trim() === newKey.trim() && (origBack ?? '') === (normBack ?? '')) {
        delete this.pendingKeyEdits[id]
        return
      }
      this.pendingKeyEdits[id] = {
        filePath,
        sectionName,
        newKey: newKey.trim(),
        newBack: newBack,
      }
    },

    getEffectiveKey(filePath: string, sectionName: string, fallback: string): string {
      const id = keyEditId(filePath, sectionName)
      return this.pendingKeyEdits[id]?.newKey ?? fallback
    },

    setPersistVarDraft(filePath: string, varName: string, newValue: string) {
      const id = varEditId(filePath, varName)
      const orig = this.snapshot?.persist_vars.find(
        (v) => samePath(v.ini_path, filePath) && v.var_name.toLowerCase() === varName.toLowerCase()
      )
      if (orig && orig.current_value.trim() === newValue.trim()) {
        delete this.pendingVarEdits[id]
        return
      }
      this.pendingVarEdits[id] = {
        filePath,
        varName,
        newValue: newValue.trim(),
      }
    },

    getEffectiveVarValue(filePath: string, varName: string, fallback: string): string {
      const id = varEditId(filePath, varName)
      return this.pendingVarEdits[id]?.newValue ?? fallback
    },

    async saveVisualChanges(): Promise<boolean> {
      const rootDir = this._rootDir()
      if (!rootDir || !this.snapshot || !this.hasVisualChanges || this.saving) return false

      // Group pending patches by INI path so multi-file edits share one atomic backup session
      const grouped = new Map<string, StructuredPatchFileInput>()
      const findRevision = (path: string) =>
        this.snapshot?.ini_files.find((f) => samePath(f.path, path))?.revision_hash ?? ''

      for (const kp of Object.values(this.pendingKeyEdits)) {
        const key = kp.filePath.replace(/\\/g, '/').toLowerCase()
        let entry = grouped.get(key)
        if (!entry) {
          entry = {
            file_path: kp.filePath,
            expected_revision: findRevision(kp.filePath),
            key_patches: [],
            var_patches: [],
          }
          grouped.set(key, entry)
        }
        entry.key_patches.push({
          section_name: kp.sectionName,
          new_key: kp.newKey,
          new_back: kp.newBack ?? undefined,
        })
      }

      for (const vp of Object.values(this.pendingVarEdits)) {
        const key = vp.filePath.replace(/\\/g, '/').toLowerCase()
        let entry = grouped.get(key)
        if (!entry) {
          entry = {
            file_path: vp.filePath,
            expected_revision: findRevision(vp.filePath),
            key_patches: [],
            var_patches: [],
          }
          grouped.set(key, entry)
        }
        entry.var_patches.push({
          var_name: vp.varName,
          new_value: vp.newValue,
        })
      }

      this.saving = true
      this.revisionConflictMsg = null
      try {
        const res = await invoke<SaveStructuredPatchesResult>('editor_save_structured_patches', {
          request: {
            root_dir: rootDir,
            package_root: this.snapshot.root_dir,
            patches: Array.from(grouped.values()),
            create_backup: this.createBackupOnSave,
          },
        })
        this.snapshot = res.snapshot
        this.clearVisualDrafts()

        // Reload active code buffer if its backing file was mutated by structured save
        if (
          this.activeFilePath &&
          res.saved_files.some((f) => samePath(f.file_path, this.activeFilePath))
        ) {
          await this._loadFileRaw(this.activeFilePath, null)
        }

        const anyBackup = res.saved_files.some((f) => f.backup_created)
        this._toast(
          anyBackup
            ? this._t('editor.save_success_with_backup')
            : this._t('editor.save_success'),
          'success'
        )
        return true
      } catch (e) {
        const msg = formatIpcError(e)
        if (msg.toLowerCase().includes('revision conflict')) {
          this.revisionConflictMsg = msg
        }
        this._toast(msg, 'error')
        return false
      } finally {
        this.saving = false
      }
    },

    async applySuggestedResourceFix(iniPath: string, line: number, sectionName: string, suggestedRel: string) {
      const rootDir = this._rootDir()
      if (!rootDir || this.saving) return

      try {
        const file = await invoke<IniFileContent>('editor_read_ini', {
          rootDir,
          filePath: iniPath,
        })
        const lines = file.content.replace(/\r\n/g, '\n').split('\n')
        const idx = line - 1
        if (idx < 0 || idx >= lines.length) return

        const origLine = lines[idx]
        const semiIdx = origLine.indexOf(';')
        const codePart = semiIdx >= 0 ? origLine.slice(0, semiIdx) : origLine
        const commentPart = semiIdx >= 0 ? ' ' + origLine.slice(semiIdx).trim() : ''
        const eqIdx = codePart.indexOf('=')
        if (eqIdx < 0) return

        const lhs = codePart.slice(0, eqIdx).trimEnd()
        lines[idx] = `${lhs} = ${suggestedRel}${commentPart}`
        const updatedContent = normalizeLineEndings(lines.join('\n'), file.line_ending)

        await invoke<SaveIniResult>('editor_save_ini', {
          request: {
            root_dir: rootDir,
            file_path: file.path,
            new_content: updatedContent,
            expected_revision: file.revision_hash,
            create_backup: this.createBackupOnSave,
          },
        })

        await this.reloadSnapshotOnly()
        if (samePath(this.activeFilePath, file.path)) {
          await this._loadFileRaw(file.path, line)
        }
        this._toast(
          this._t('editor.resource_fixed', { section: sectionName }),
          'success'
        )
      } catch (e) {
        this._toast(formatIpcError(e), 'error')
      }
    },

    _buildPreviewOptions(): FixerOptionsPayload {
      const app = useAppStore()
      return {
        enable_texture_override: app.options.enableTextureOverride,
        enable_stable_texture: app.options.enableStableTexture,
        enable_fix_aemeath_mech: app.options.enableFixAemeathMech,
        enable_rendering33_fix: app.options.enableRendering33Fix,
        aero_fix_mode: app.options.aeroFixMode,
        enable_dhash_convert: app.options.enableDhashConvert,
        slot_overlap_policy: 'ask',
        dry_run: true,
      }
    },

    async _loadSingleFileDiff(
      filePath: string,
      mode: IniDiffMode,
      backupGroupKey: string | null
    ) {
      const rootDir = this._rootDir()
      if (!rootDir || !filePath) return

      const app = useAppStore()
      let draftPayload: string | null = null
      if (mode === 'unsaved_draft' && this.loadedFile && samePath(this.loadedFile.path, filePath)) {
        draftPayload = normalizeLineEndings(this.draftContent, this.loadedFile.line_ending)
      }

      this.activeDiffFilePath = filePath
      this.diffPayload = await invoke<IniDiffPayload>('editor_diff_ini', {
        request: {
          root_dir: rootDir,
          file_path: filePath,
          mode,
          draft_content: draftPayload,
          dhash_convert: app.options.enableDhashConvert,
          backup_group_key: mode === 'latest_backup' ? backupGroupKey : null,
          options: mode === 'dry_run_preview' ? this._buildPreviewOptions() : null,
        },
      })
    },

    async selectDiffFile(filePath: string) {
      if (!filePath || samePath(this.activeDiffFilePath, filePath)) return
      this.loadingDiff = true
      try {
        await this._loadSingleFileDiff(filePath, this.diffMode, this.diffBackupGroupKey)
      } catch (e) {
        this._toast(formatIpcError(e), 'error')
      } finally {
        this.loadingDiff = false
      }
    },

    async selectDiffBackup(groupKey: string | null) {
      this.diffBackupGroupKey = groupKey
      await this.loadDiff('latest_backup', groupKey)
    },

    async loadDiff(
      mode?: IniDiffMode,
      backupGroupKey?: string | null,
      preferredFilePath?: string | null
    ) {
      const rootDir = this._rootDir()
      const packagePath = this.snapshot?.root_dir || this.activeFilePath
      if (!rootDir || !packagePath) return

      const chosenMode = mode ?? this.diffMode
      this.diffMode = chosenMode
      const requestedBackup = backupGroupKey !== undefined ? backupGroupKey : this.diffBackupGroupKey
      this.loadingDiff = true

      const app = useAppStore()
      try {
        let draftPayload: string | null = null
        let draftFilePath: string | null = null
        if (chosenMode === 'unsaved_draft' && this.loadedFile) {
          draftFilePath = this.loadedFile.path
          draftPayload = normalizeLineEndings(this.draftContent, this.loadedFile.line_ending)
        }

        const summary = await invoke<PackageDiffSummary>('editor_list_diff_files', {
          request: {
            root_dir: rootDir,
            package_path: packagePath,
            mode: chosenMode,
            backup_group_key: chosenMode === 'latest_backup' ? requestedBackup : null,
            draft_file_path: draftFilePath,
            draft_content: draftPayload,
            dhash_convert: app.options.enableDhashConvert,
            options: chosenMode === 'dry_run_preview' ? this._buildPreviewOptions() : null,
          },
        })

        this.diffAvailableBackups = summary.available_backups
        this.diffFiles = summary.files
        if (chosenMode === 'latest_backup') {
          this.diffBackupGroupKey = summary.effective_backup_group_key ?? null
        }

        if (summary.files.length === 0) {
          this.activeDiffFilePath = null
          this.diffPayload = null
          return
        }

        const preferred = preferredFilePath ?? this.activeDiffFilePath ?? this.activeFilePath
        const matched = preferred
          ? summary.files.find((f) => samePath(f.file_path, preferred))
          : undefined
        const targetFile = (matched ?? summary.files[0]).file_path

        await this._loadSingleFileDiff(
          targetFile,
          chosenMode,
          chosenMode === 'latest_backup' ? this.diffBackupGroupKey : null
        )
      } catch (e) {
        this._toast(formatIpcError(e), 'error')
      } finally {
        this.loadingDiff = false
      }
    },

    async openTexturePreview(texturePath: string, title = '') {
      const rootDir = this._rootDir()
      if (!rootDir || !texturePath) return

      this.previewTexturePath = texturePath
      this.previewTextureTitle = title || texturePath.split(/[\\/]/).pop() || texturePath
      this.loadingTexture = true
      this.previewTexture = null

      try {
        this.previewTexture = await invoke<TexturePreviewPayload>('editor_preview_texture', {
          rootDir,
          texturePath,
          maxSize: 320,
        })
      } catch (e) {
        this._toast(formatIpcError(e), 'error')
        this.previewTexturePath = null
      } finally {
        this.loadingTexture = false
      }
    },

    closeTexturePreview() {
      this.previewTexture = null
      this.previewTexturePath = null
    },
  },
})
