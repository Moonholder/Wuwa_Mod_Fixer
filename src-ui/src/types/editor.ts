// src-ui/src/types/editor.ts
import type { DiagnosticPayload } from './ipc'

export type SymbolCategory =
  | 'constants'
  | 'key'
  | 'component'
  | 'command_list'
  | 'texture_override'
  | 'filter'
  | 'resource'
  | 'shader'
  | 'present'
  | 'other'

export type IniDiffMode = 'latest_backup' | 'dry_run_preview' | 'unsaved_draft'

export type DiffLineKind = 'context' | 'add' | 'remove'

export interface DiffLine {
  kind: DiffLineKind
  old_line?: number
  new_line?: number
  text: string
}

export interface DiffHunk {
  old_start: number
  old_lines: number
  new_start: number
  new_lines: number
  lines: DiffLine[]
}

export interface IniDiffPayload {
  file_path: string
  rel_path: string
  mode: IniDiffMode
  left_label: string
  right_label: string
  has_changes: boolean
  added_lines: number
  removed_lines: number
  hunks: DiffHunk[]
  note?: string | null
}

export interface KeyAssignment {
  var_name: string
  value_expr: string
  cycle_values: string[]
}

export interface KeyBindingEntry {
  ini_path: string
  rel_ini_path: string
  section_name: string
  header_line: number
  key_line?: number | null
  key: string
  back?: string | null
  key_type?: string | null
  condition?: string | null
  assignments: KeyAssignment[]
}

export interface PersistVarEntry {
  ini_path: string
  rel_ini_path: string
  var_name: string
  is_persist: boolean
  current_value: string
  line: number
  cycle_values: string[]
  linked_key_sections: string[]
  comment?: string | null
}

export interface KeyBindPatch {
  section_name: string
  new_key: string
  new_back?: string | null
}

export interface PersistVarPatch {
  var_name: string
  new_value: string
}

export interface TextLineEdit {
  start_line: number
  delete_count: number
  insert_lines: string[]
}

export interface QuickFixAction {
  id: string
  title: string
  code: string
  file_path: string
  section?: string | null
  target_line?: number | null
  edits: TextLineEdit[]
}

export interface SymbolOutlineItem {
  name: string
  category: SymbolCategory
  start_line: number
  end_line: number
}

export interface CrossFileSymbolTarget {
  file_path: string
  rel_path: string
  section_name: string
  line: number
  category: SymbolCategory
}

export type ResourceAssetStatus = 'ok' | 'inline' | 'missing_file' | 'invalid_path'

export type ResourceAssetKind = 'texture' | 'buffer' | 'other'

export interface ResourceAssetEntry {
  ini_path: string
  rel_ini_path: string
  section_name: string
  kind: ResourceAssetKind
  line: number
  filename_raw?: string | null
  resolved_path?: string | null
  status: ResourceAssetStatus
  format_name?: string | null
  is_srgb?: boolean | null
  width?: number | null
  height?: number | null
  stride?: number | null
  file_size?: number | null
  suggested_matches: string[]
}

export interface IniFileDescriptor {
  path: string
  rel_path: string
  line_count: number
  revision_hash: string
  symbol_count: number
  error_count: number
  warning_count: number
  outline: SymbolOutlineItem[]
}

export interface PackageEditorSnapshot {
  root_dir: string
  display_name: string
  ini_files: IniFileDescriptor[]
  keybinds: KeyBindingEntry[]
  persist_vars: PersistVarEntry[]
  resources: ResourceAssetEntry[]
  diagnostics: DiagnosticPayload[]
  symbols: CrossFileSymbolTarget[]
  quick_fixes: QuickFixAction[]
}

export interface EditorValidationResult {
  diagnostics: DiagnosticPayload[]
  outline: SymbolOutlineItem[]
  quick_fixes: QuickFixAction[]
  symbols: CrossFileSymbolTarget[]
}

export interface PackageListItem {
  root_dir: string
  display_name: string
  ini_count: number
  ini_files: string[]
}

export interface IniFileContent {
  path: string
  rel_path: string
  package_root: string
  content: string
  line_ending: 'crlf' | 'lf'
  revision_hash: string
  outline: SymbolOutlineItem[]
  diagnostics: DiagnosticPayload[]
  quick_fixes: QuickFixAction[]
}

export interface SaveIniRequest {
  root_dir: string
  file_path: string
  new_content: string
  expected_revision: string
  create_backup: boolean
}

export interface SaveIniResult {
  saved: boolean
  file_path: string
  new_revision: string
  backup_created: boolean
  session_ts?: string | null
  validation: EditorValidationResult
}

export interface StructuredPatchFileInput {
  file_path: string
  expected_revision: string
  key_patches: KeyBindPatch[]
  var_patches: PersistVarPatch[]
}

export interface SaveStructuredPatchesRequest {
  root_dir: string
  package_root: string
  patches: StructuredPatchFileInput[]
  create_backup: boolean
}

export interface SavedFileSummary {
  file_path: string
  new_revision: string
  backup_created: boolean
}

export interface SaveStructuredPatchesResult {
  saved_files: SavedFileSummary[]
  session_ts?: string | null
  snapshot: PackageEditorSnapshot
}

export interface DiffBackupOption {
  group_key: string
  ini_count: number
}

export interface DiffFileSummary {
  file_path: string
  rel_path: string
  added_lines: number
  removed_lines: number
}

export interface PackageDiffSummary {
  mode: IniDiffMode
  effective_backup_group_key?: string | null
  available_backups: DiffBackupOption[]
  files: DiffFileSummary[]
}

export interface DiffIniRequest {
  root_dir: string
  file_path: string
  mode: IniDiffMode
  draft_content?: string | null
  dhash_convert?: boolean | null
  backup_group_key?: string | null
  options?: import('./ipc').FixerOptionsPayload | null
}

export interface TexturePreviewPayload {
  file_path: string
  format_name?: string | null
  is_srgb?: boolean | null
  width: number
  height: number
  preview_width: number
  preview_height: number
  data_url: string
  decode_error?: string | null
}

export type WorkbenchTab = 'visual' | 'diff' | 'code'

export interface OpenWorkbenchOptions {
  packageOrFilePath: string
  tab?: WorkbenchTab
  focusFile?: string
  line?: number
  diffMode?: IniDiffMode
  backupGroupKey?: string | null
}
