// Shared TypeScript IPC payload contracts mirroring src-core::app and src-core::rollback.

export type SlotOverlapPolicyPayload = 'ask' | 'shift_all' | 'keep_all_and_pin' | 'skip_all'

export function normalizeSlotPolicy(raw: string | null | undefined): SlotOverlapPolicyPayload {
  switch ((raw ?? '').trim().toLowerCase()) {
    case 'shift':
    case 'shift_all':
      return 'shift_all'
    case 'keep':
    case 'keep_all_and_pin':
      return 'keep_all_and_pin'
    case 'skip':
    case 'skip_all':
      return 'skip_all'
    default:
      return 'ask'
  }
}

export interface FixerOptionsPayload {
  enable_texture_override: boolean
  enable_stable_texture: boolean
  enable_fix_aemeath_mech: boolean
  enable_rendering33_fix: boolean
  aero_fix_mode: number
  enable_dhash_convert: boolean
  slot_overlap_policy: SlotOverlapPolicyPayload
  dry_run: boolean
}

export interface FixRequestPayload {
  target_dir: string
  options: FixerOptionsPayload
  dry_run: boolean
}

export interface DiagnosticPayload {
  severity: 'error' | 'warning' | 'info'
  code: string
  message: string
  path?: string
  section?: string
  line?: number
  end_line?: number
}

export interface AssetChangePayload {
  path: string
  kind: 'modified' | 'created'
}

export type ModPackageStatus =
  | 'fixed'
  | 'skipped'
  | 'partial_error'
  | 'failed'
  | 'preview_modified'
  | 'preview_clean'

export interface ModPackageReportPayload {
  root_dir: string
  display_name: string
  status: ModPackageStatus
  matched_characters: string[]
  applied_fixers: string[]
  modified_inis: string[]
  skipped_inis: string[]
  failed_inis: string[]
  asset_changes: AssetChangePayload[]
  diagnostics: DiagnosticPayload[]
}

export interface VerifyFileReportPayload {
  path: string
  clean: boolean
  error_count: number
  warning_count: number
  diagnostics: DiagnosticPayload[]
}

export interface VerifyReportPayload {
  target_dir: string
  total_files: number
  clean_files: number
  files_with_errors: number
  files_with_warnings: number
  files: VerifyFileReportPayload[]
}

export interface BackupFilePayload {
  original_path: string
}

export interface BackupGroupPayload {
  group_key: string
  files: BackupFilePayload[]
}

export interface PackageBackupSummaryPayload {
  package_root: string
  display_name: string
  latest_group_key: string
  groups: BackupGroupPayload[]
  total_files: number
}

export interface RollbackOverviewPayload {
  groups: BackupGroupPayload[]
  packages: PackageBackupSummaryPayload[]
  total_size_bytes: number
  total_backup_files: number
}

export interface PackageRollbackResultPayload {
  package_root: string
  remaining_package: PackageBackupSummaryPayload | null
  removed_backup_files: number
  freed_bytes: number
  rolled_back_group_key: string
}

export interface AmbiguousLinePreview {
  line_number: number
  raw_code: string
  current_slot: string
  if_shifted_slot: string
  if_kept_orig_slot: string
  epoch_targets?: Record<number, string>
}

export interface AmbiguousSlotItem {
  item_id: string
  mod_folder_name: string
  rel_ini_path: string
  abs_ini_path: string
  section_name: string
  rule_id: string
  character: string
  rev: number
  affected_lines: AmbiguousLinePreview[]
  candidate_epochs?: number[]
  conflict_reason?: string
}

export type SlotDecision = 'keep' | 'update'

export interface FixSummaryPayload {
  total_files: number
  success_count: number
  skipped_count: number
  failure_count: number
  elapsed_ms: number
  session_ts?: string
  ambiguous_items?: AmbiguousSlotItem[]
}

export interface FixReportPayload {
  target_dir: string
  dry_run: boolean
  cancelled: boolean
  summary: FixSummaryPayload
  packages: ModPackageReportPayload[]
  diagnostics: DiagnosticPayload[]
}

export interface PipelineEvent {
  event:
    | 'start'
    | 'stage'
    | 'file_start'
    | 'file_step'
    | 'file_success'
    | 'file_skipped'
    | 'file_error'
    | 'progress'
    | 'log'
    | 'slot_fix'
    | 'task_cancelled'
    | 'finish'
  path?: string
  current?: number
  total?: number
  percent?: number
  mode?: string
  stage?: string
  description?: string
  character?: string
  reason?: string
  reason_key?: string
  error?: string
  error_key?: string
  message_key?: string
  message?: string
  status?: 'applied' | 'pinned_existing' | 'ambiguous_pending' | 'mixed_epoch_conflict'
  item_id?: string
  mod_folder?: string
  file?: string
  section?: string
  rule_id?: string
  rev?: number
  summary?: FixSummaryPayload
}

export interface LogEntry {
  id: number
  level: 'INFO' | 'WARN' | 'ERROR' | 'DEBUG'
  messageHtml: string
  ts: number
  isMarkdown?: boolean
  rawText?: string
}
