// src-core/src/domain/editor/mod.rs

pub mod diff;
pub mod inspector;
pub mod keybind;
pub mod quick_fix;
pub mod span_index;

pub use diff::{DiffHunk, DiffLine, DiffLineKind, IniDiffMode, IniDiffPayload, compute_line_diff};
pub use inspector::{
    CrossFileSymbolTarget, EditorValidationResult, IniFileDescriptor, PackageEditorSnapshot, ResourceAssetEntry,
    ResourceAssetKind, ResourceAssetStatus, SymbolOutlineItem, inspect_package, inspect_package_from_disk,
    validate_draft_buffer,
};
pub use keybind::{
    KeyAssignment, KeyBindPatch, KeyBindingEntry, PersistVarEntry, PersistVarPatch, apply_structured_patches,
    extract_keybinds_and_vars,
};
pub use quick_fix::{QuickFixAction, TextLineEdit, apply_text_edits, collect_quick_fixes};
pub use span_index::{SectionSpan, SymbolCategory, compute_section_spans, split_raw_lines};
