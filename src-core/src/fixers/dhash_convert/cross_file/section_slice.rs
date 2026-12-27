use crate::domain::cst::IniCstDocument;

use super::super::state_trigger::parse_filter_ref_line;
use super::ini_eval::strip_elif_condition;
enum SliceStmt {
    FilterBind {
        line: String,
        fmt_u: String,
        dh_l: String,
    },
    IfChain {
        branches: Vec<SliceBranch>,
        is_boilerplate: bool,
    },
}

struct SliceBranch {
    header: String,
    body: Vec<SliceStmt>,
}

pub(super) fn slice_section_for_dhash(
    doc: &IniCstDocument,
    sec_idx: usize,
    target_fmt_u: &str,
    target_dh_l: &str,
) -> Vec<String> {
    let Some(sec) = doc.sections.get(sec_idx) else {
        return Vec::new();
    };
    let mut root: Vec<SliceStmt> = Vec::new();
    let mut stack: Vec<(Vec<SliceBranch>, bool)> = Vec::new();

    let push_stmt = |stmt: SliceStmt, root: &mut Vec<SliceStmt>, stack: &mut [(Vec<SliceBranch>, bool)]| {
        if let Some((branches, _)) = stack.last_mut() {
            if let Some(br) = branches.last_mut() {
                br.body.push(stmt);
                return;
            }
        }
        root.push(stmt);
    };

    for raw_line in &sec.lines {
        let code = raw_line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let low = code.to_ascii_lowercase();
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "if")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            let expr_low = rest.trim().to_ascii_lowercase();
            let is_boilerplate = crate::domain::scope_tree::is_boilerplate_component_guard(&expr_low)
                || expr_low.contains("resourcemergedskeleton");
            stack.push((
                vec![SliceBranch {
                    header: code.to_string(),
                    body: Vec::new(),
                }],
                is_boilerplate,
            ));
            continue;
        }
        if strip_elif_condition(code).is_some() {
            if let Some((branches, is_bp)) = stack.last_mut() {
                *is_bp = false;
                branches.push(SliceBranch {
                    header: code.to_string(),
                    body: Vec::new(),
                });
            }
            continue;
        }
        if low == "else" {
            if let Some((branches, is_bp)) = stack.last_mut() {
                *is_bp = false;
                branches.push(SliceBranch {
                    header: "else".to_string(),
                    body: Vec::new(),
                });
            }
            continue;
        }
        if low == "endif" {
            if let Some((branches, is_boilerplate)) = stack.pop() {
                push_stmt(
                    SliceStmt::IfChain {
                        branches,
                        is_boilerplate,
                    },
                    &mut root,
                    &mut stack,
                );
            }
            continue;
        }

        if let Some((filter_name, f_low, res_ref)) = parse_filter_ref_line(raw_line) {
            if f_low.starts_with("filtersibling_")
                || res_ref.eq_ignore_ascii_case("null")
                || res_ref.contains('\\')
                || res_ref.contains('/')
            {
                continue;
            }
            if let Some(f_sec) = doc.get_section(&filter_name) {
                if let (Some(fmt), Some(dh)) = (f_sec.get_value_ref("match_format"), f_sec.get_value_ref("match_dhash"))
                {
                    push_stmt(
                        SliceStmt::FilterBind {
                            line: code.to_string(),
                            fmt_u: fmt.trim().to_ascii_uppercase(),
                            dh_l: dh.trim().to_ascii_lowercase(),
                        },
                        &mut root,
                        &mut stack,
                    );
                }
            }
        }
    }
    while let Some((branches, is_boilerplate)) = stack.pop() {
        push_stmt(
            SliceStmt::IfChain {
                branches,
                is_boilerplate,
            },
            &mut root,
            &mut stack,
        );
    }

    fn emit_sliced(
        stmts: &[SliceStmt],
        target_fmt_u: &str,
        target_dh_l: &str,
        indent_level: usize,
        out: &mut Vec<String>,
    ) {
        let indent = "    ".repeat(indent_level);
        for stmt in stmts {
            match stmt {
                SliceStmt::FilterBind { line, fmt_u, dh_l } => {
                    if fmt_u == target_fmt_u && dh_l == target_dh_l {
                        out.push(format!("{indent}{line}"));
                    }
                }
                SliceStmt::IfChain {
                    branches,
                    is_boilerplate,
                } => {
                    if *is_boilerplate && branches.len() == 1 {
                        emit_sliced(&branches[0].body, target_fmt_u, target_dh_l, indent_level, out);
                        continue;
                    }
                    let rendered: Vec<Vec<String>> = branches
                        .iter()
                        .map(|br| {
                            let mut buf = Vec::new();
                            emit_sliced(&br.body, target_fmt_u, target_dh_l, indent_level + 1, &mut buf);
                            buf
                        })
                        .collect();
                    let Some(last_non_empty) = rendered.iter().rposition(|b| !b.is_empty()) else {
                        continue;
                    };
                    for idx in 0..=last_non_empty {
                        out.push(format!("{indent}{}", branches[idx].header));
                        out.extend(rendered[idx].iter().cloned());
                    }
                    out.push(format!("{indent}endif"));
                }
            }
        }
    }

    let mut out = Vec::new();
    emit_sliced(&root, target_fmt_u, target_dh_l, 0, &mut out);
    out
}
