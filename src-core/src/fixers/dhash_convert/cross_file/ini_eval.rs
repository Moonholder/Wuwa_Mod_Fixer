use std::collections::HashMap;

use crate::{domain::cst::IniCstDocument, infra::ini_syntax::parse_line_ref};
pub(super) fn collect_constants_initial_values(doc: &IniCstDocument) -> HashMap<String, f64> {
    let mut out = HashMap::new();
    let Some(consts) = doc.get_section("Constants") else {
        return out;
    };
    for line in &consts.lines {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            continue;
        };
        let mut lhs = k.trim();
        loop {
            let mut stripped = false;
            for prefix in ["global", "persist", "local"] {
                if let Some(after) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(lhs, prefix) {
                    if after.starts_with(char::is_whitespace) {
                        lhs = after.trim_start();
                        stripped = true;
                        break;
                    }
                }
            }
            if !stripped {
                break;
            }
        }
        if lhs.starts_with('$') {
            if let Ok(val) = v.trim().parse::<f64>() {
                out.insert(lhs.to_ascii_lowercase(), val);
            }
        }
    }
    out
}

const MAX_INI_COND_DEPTH: usize = 64;

fn eval_simple_ini_atom(expr: &str, vars: &HashMap<String, f64>, depth: usize) -> Option<bool> {
    if depth >= MAX_INI_COND_DEPTH {
        return None;
    }
    let mut s = expr.trim();
    let original_len = s.len();
    while s.starts_with('(') && s.ends_with(')') {
        let inner = &s[1..s.len() - 1];
        let mut paren_depth = 0i32;
        let mut wraps_all = true;
        for ch in inner.chars() {
            match ch {
                '(' => paren_depth += 1,
                ')' => {
                    paren_depth -= 1;
                    if paren_depth < 0 {
                        wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if wraps_all && paren_depth == 0 {
            s = inner.trim();
        } else {
            break;
        }
    }
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('!') {
        let rest = rest.trim_start();
        if !rest.starts_with('=') && !rest.is_empty() {
            return eval_simple_ini_cond_inner(rest, vars, depth + 1).map(|v| !v);
        }
    }
    if s.contains("||") || s.contains("&&") {
        // Only recurse if stripping outer parentheses strictly shrank `s`; otherwise
        // `eval_simple_ini_cond_inner` would hand the exact same slice right back here
        // (e.g. unbalanced parens like `($a && $b` or `($a && $b) == 1`) and overflow the stack.
        if s.len() < original_len {
            return eval_simple_ini_cond_inner(s, vars, depth + 1);
        }
        return None;
    }
    let resolve_val = |tok: &str| -> Option<f64> {
        let t = tok.trim();
        if t.starts_with('$') {
            vars.get(&t.to_ascii_lowercase()).copied()
        } else {
            t.parse::<f64>().ok()
        }
    };
    for op in ["==", "!=", "<=", ">=", "<", ">"] {
        if let Some((lhs, rhs)) = s.split_once(op) {
            let l = resolve_val(lhs)?;
            let r = resolve_val(rhs)?;
            return Some(match op {
                "==" => (l - r).abs() < 1e-6,
                "!=" => (l - r).abs() >= 1e-6,
                "<=" => l <= r,
                ">=" => l >= r,
                "<" => l < r,
                ">" => l > r,
                _ => return None,
            });
        }
    }
    resolve_val(s).map(|v| v.abs() >= 1e-6)
}

fn split_top_level_op<'a>(expr: &'a str, op: &str) -> Vec<&'a str> {
    let bytes = expr.as_bytes();
    let op_bytes = op.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                if depth > 0 {
                    depth -= 1;
                }
            }
            _ if depth == 0 && bytes[i..].starts_with(op_bytes) => {
                parts.push(&expr[start..i]);
                i += op_bytes.len();
                start = i;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&expr[start..]);
    parts
}

pub(super) fn eval_simple_ini_cond(expr: &str, vars: &HashMap<String, f64>) -> Option<bool> {
    eval_simple_ini_cond_inner(expr, vars, 0)
}

fn eval_simple_ini_cond_inner(expr: &str, vars: &HashMap<String, f64>, depth: usize) -> Option<bool> {
    if depth >= MAX_INI_COND_DEPTH {
        return None;
    }
    let s = expr.trim();
    if s.is_empty() {
        return None;
    }
    let or_parts = split_top_level_op(s, "||");
    if or_parts.len() > 1 {
        let mut any_true = false;
        let mut all_known = true;
        for part in or_parts {
            match eval_simple_ini_cond_inner(part, vars, depth + 1) {
                Some(true) => any_true = true,
                Some(false) => {}
                None => all_known = false,
            }
        }
        return if any_true {
            Some(true)
        } else if all_known {
            Some(false)
        } else {
            None
        };
    }
    let and_parts = split_top_level_op(s, "&&");
    if and_parts.len() > 1 {
        let mut any_false = false;
        let mut all_known = true;
        for part in and_parts {
            match eval_simple_ini_cond_inner(part, vars, depth + 1) {
                Some(false) => any_false = true,
                Some(true) => {}
                None => all_known = false,
            }
        }
        return if any_false {
            Some(false)
        } else if all_known {
            Some(true)
        } else {
            None
        };
    }
    eval_simple_ini_atom(s, vars, depth + 1)
}

/// Propagates sibling-package dHash texture filters (e.g. `UP/mod.ini`, `down/mod.ini` for
/// `Zani_Upper` / `Zani_Lower`) into textureless split-skeleton documents in the same package
/// (e.g. `ALL/mod.ini` for `Zani_Interface`) whose active-draw components previously relied on
/// the siblings' global `[TextureOverrideTexture*]` hash overrides.
pub(super) fn strip_elif_condition(code: &str) -> Option<&str> {
    if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "elif")
        .filter(|r| r.starts_with(char::is_whitespace))
    {
        return Some(rest);
    }
    if let Some(after_else) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "else")
        .filter(|r| r.starts_with(char::is_whitespace))
    {
        let trimmed = after_else.trim_start();
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(trimmed, "if")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            return Some(rest);
        }
    }
    None
}
