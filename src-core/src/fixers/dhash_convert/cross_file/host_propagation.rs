use std::collections::{BTreeSet, HashSet};

use crate::{
    domain::{asset_inventory::collect_host_components, cst::IniCstDocument, package_workspace::PackageWorkspace},
    infra::ini_syntax::parse_line_ref,
};

use super::super::state_trigger::{leading_whitespace, parse_filter_ref_line};
use super::{collect_constants_vars, extract_raw_namespace, qualify_namespaced_resource_name};
/// Collects all non-framework namespaces referenced by `$\ns\var` or `Resource\ns\name` tokens.
fn collect_referenced_namespaces(doc: &IniCstDocument) -> HashSet<String> {
    let mut out = HashSet::new();
    for sec in &doc.sections {
        for line in &sec.lines {
            let code = line.split(';').next().unwrap_or("");
            let bytes = code.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                    let start = i + 2;
                    let mut end = start;
                    while end < bytes.len()
                        && !bytes[end].is_ascii_whitespace()
                        && !matches!(bytes[end], b'=' | b')' | b'(' | b',' | b'&' | b'|' | b'!' | b'<' | b'>')
                    {
                        end += 1;
                    }
                    if let Some((ns, _)) = code[start..end].rsplit_once('\\') {
                        let ns_low = ns.to_ascii_lowercase();
                        if !ns_low.is_empty() && !matches!(ns_low.as_str(), "wwmiv1" | "rabbitfx" | "orfix") {
                            out.insert(ns_low);
                        }
                    }
                    i = end;
                    continue;
                }
                i += 1;
            }
            let low = code.to_ascii_lowercase();
            let marker = "resource\\";
            let mut pos = 0usize;
            while let Some(rel) = low[pos..].find(marker) {
                let start = pos + rel + marker.len();
                let mut end = start;
                while end < low.len()
                    && !low.as_bytes()[end].is_ascii_whitespace()
                    && !matches!(low.as_bytes()[end], b'=' | b')' | b'(' | b',' | b'&' | b'|')
                {
                    end += 1;
                }
                if let Some((ns, _)) = low[start..end].rsplit_once('\\') {
                    if !ns.is_empty() && !matches!(ns, "wwmiv1" | "rabbitfx" | "orfix") {
                        out.insert(ns.to_string());
                    }
                }
                pos = end;
            }
        }
    }
    out
}

fn qualify_host_vars_in_expr(expr: &str, host_ns: &str, host_consts: &HashSet<String>) -> Option<String> {
    if expr.contains('@') {
        return None;
    }
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len() + 16);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                let start = i;
                i += 2;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'\\')) {
                    i += 1;
                }
                out.push_str(&expr[start..i]);
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end == start {
                return None;
            }
            let bare = &expr[start..end];
            let key_low = format!("${}", bare.to_ascii_lowercase());
            if !host_consts.contains(&key_low) {
                return None;
            }
            out.push_str(&format!("$\\{host_ns}\\{bare}"));
            i = end;
            continue;
        }
        let ch = expr[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

enum HostFilterNode {
    Bind {
        filter_name: String,
        res_name: String,
    },
    IfChain {
        branches: Vec<(&'static str, Option<String>, Vec<HostFilterNode>)>,
    },
}

fn extract_host_filter_nodes(
    lines: &[String],
    host_ns: &str,
    host_consts: &HashSet<String>,
    host_doc: &IniCstDocument,
) -> Vec<HostFilterNode> {
    enum Frame {
        Root(Vec<HostFilterNode>),
        Chain {
            branches: Vec<(&'static str, Option<String>, Vec<HostFilterNode>)>,
            cur_kw: &'static str,
            cur_cond: Option<String>,
            cur_body: Vec<HostFilterNode>,
        },
    }

    fn push_node(stack: &mut [Frame], node: HostFilterNode) {
        match stack.last_mut().unwrap() {
            Frame::Root(v) => v.push(node),
            Frame::Chain { cur_body, .. } => cur_body.push(node),
        }
    }

    let mut stack = vec![Frame::Root(Vec::new())];
    let mut seen_draw = false;
    for line in lines {
        let code = line.split(';').next().unwrap_or("").trim();
        if code.is_empty() {
            continue;
        }
        let low = code.to_ascii_lowercase();
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "if")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            let cond = qualify_host_vars_in_expr(rest.trim(), host_ns, host_consts);
            stack.push(Frame::Chain {
                branches: Vec::new(),
                cur_kw: "if",
                cur_cond: cond,
                cur_body: Vec::new(),
            });
            continue;
        }
        if let Some(rest) = crate::infra::ini_syntax::strip_ascii_prefix_ignore_case(code, "elif")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            if let Some(Frame::Chain {
                branches,
                cur_kw,
                cur_cond,
                cur_body,
            }) = stack.last_mut()
            {
                let finished_body = std::mem::take(cur_body);
                branches.push((*cur_kw, cur_cond.take(), finished_body));
                *cur_kw = "elif";
                *cur_cond = qualify_host_vars_in_expr(rest.trim(), host_ns, host_consts);
            }
            continue;
        }
        if low == "else" {
            if let Some(Frame::Chain {
                branches,
                cur_kw,
                cur_cond,
                cur_body,
            }) = stack.last_mut()
            {
                let finished_body = std::mem::take(cur_body);
                branches.push((*cur_kw, cur_cond.take(), finished_body));
                *cur_kw = "else";
                *cur_cond = None;
            }
            continue;
        }
        if low == "endif" {
            if stack.len() > 1 {
                if let Some(Frame::Chain {
                    mut branches,
                    cur_kw,
                    cur_cond,
                    cur_body,
                }) = stack.pop()
                {
                    branches.push((cur_kw, cur_cond, cur_body));
                    let all_valid = branches.iter().all(|(kw, cond, _)| *kw == "else" || cond.is_some());
                    let any_non_empty = branches.iter().any(|(_, _, body)| !body.is_empty());
                    if all_valid && any_non_empty {
                        // Drop trailing empty branches; preserve empty earlier branches so elif semantics hold.
                        while branches.last().is_some_and(|(_, _, body)| body.is_empty()) {
                            branches.pop();
                        }
                        if !branches.is_empty() {
                            push_node(&mut stack, HostFilterNode::IfChain { branches });
                        }
                    }
                }
            }
            continue;
        }
        if let (Some(k), v, _) = parse_line_ref(line) {
            let key_low = k.trim().to_ascii_lowercase();
            if matches!(
                key_low.as_str(),
                "drawindexed" | "draw" | "drawauto" | "drawindexedinstanced"
            ) || (key_low == "run"
                && v.is_some_and(|val| val.trim().to_ascii_lowercase().starts_with("customshader")))
            {
                seen_draw = true;
                continue;
            }
        }
        if seen_draw {
            continue;
        }
        if let Some((filter_raw, _, res_raw)) = parse_filter_ref_line(line) {
            if host_doc.get_section(&res_raw).is_some() && host_doc.get_section(&filter_raw).is_some() {
                push_node(
                    &mut stack,
                    HostFilterNode::Bind {
                        filter_name: filter_raw,
                        res_name: res_raw,
                    },
                );
            }
        }
    }

    match stack.into_iter().next() {
        Some(Frame::Root(v)) => v,
        _ => Vec::new(),
    }
}

fn filter_section_specs(sec: &crate::domain::cst::IniCstSection) -> (String, String, String) {
    (
        sec.get_value_ref("match_format")
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase(),
        sec.get_value_ref("match_dhash")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase(),
        sec.get_value_ref("match_confidence").unwrap_or("").trim().to_string(),
    )
}

fn ensure_host_filter_in_companion(
    comp_doc: &mut IniCstDocument,
    host_filter: &crate::domain::cst::IniCstSection,
    pending_filters: &mut Vec<crate::domain::cst::IniCstSection>,
) -> String {
    let want_specs = filter_section_specs(host_filter);
    let mut candidate = host_filter.name.clone();
    let mut idx = 0usize;
    loop {
        if let Some(existing) = comp_doc
            .get_section(&candidate)
            .or_else(|| pending_filters.iter().find(|s| s.name.eq_ignore_ascii_case(&candidate)))
        {
            if filter_section_specs(existing) == want_specs {
                return existing.name.clone();
            }
            idx += 1;
            candidate = if idx == 1 {
                format!("{}_Host", host_filter.name)
            } else {
                format!("{}_Host{idx}", host_filter.name)
            };
        } else {
            let mut copy = host_filter.clone();
            copy.name = candidate.clone();
            copy.lines.retain(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with(';')
            });
            pending_filters.push(copy);
            return candidate;
        }
    }
}

fn render_host_filter_nodes(
    nodes: &[HostFilterNode],
    indent: &str,
    host_ns: &str,
    host_doc: &IniCstDocument,
    comp_doc: &mut IniCstDocument,
    pending_filters: &mut Vec<crate::domain::cst::IniCstSection>,
    out: &mut Vec<String>,
) {
    for node in nodes {
        match node {
            HostFilterNode::Bind { filter_name, res_name } => {
                let Some(host_filter) = host_doc.get_section(filter_name) else {
                    continue;
                };
                let local_filter = ensure_host_filter_in_companion(comp_doc, host_filter, pending_filters);
                let qualified_res = qualify_namespaced_resource_name(host_ns, res_name);
                out.push(format!("{indent}ps-t[{local_filter}] = ref {qualified_res}"));
            }
            HostFilterNode::IfChain { branches } => {
                for (kw, cond, body) in branches {
                    if *kw == "else" {
                        out.push(format!("{indent}else"));
                    } else if let Some(expr) = cond {
                        out.push(format!("{indent}{kw} {expr}"));
                    }
                    let inner = format!("{indent}    ");
                    render_host_filter_nodes(body, &inner, host_ns, host_doc, comp_doc, pending_filters, out);
                }
                out.push(format!("{indent}endif"));
            }
        }
    }
}

pub(super) fn section_has_active_draw(
    doc: &IniCstDocument,
    sec: &crate::domain::cst::IniCstSection,
    visited: &mut HashSet<String>,
) -> bool {
    let sec_low = sec.name.to_ascii_lowercase();
    if !visited.insert(sec_low) {
        return false;
    }
    for line in &sec.lines {
        let code = line.split(';').next().unwrap_or("").trim();
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            continue;
        };
        if k.eq_ignore_ascii_case("drawindexed") {
            return true;
        }
        if k.eq_ignore_ascii_case("run") {
            let target = v.trim();
            let t_low = target.to_ascii_lowercase();
            if t_low.contains('\\')
                || matches!(
                    t_low.as_str(),
                    "snapshotinitialtextures"
                        | "restoreinitialtextures"
                        | "commandlisttriggerresourceoverrides"
                        | "commandlistoverridesharedresources"
                        | "commandlistcleanupsharedresources"
                )
            {
                continue;
            }
            if let Some(sub) = doc.get_section(target) {
                if section_has_active_draw(doc, sub, visited) {
                    return true;
                }
            }
        }
    }
    false
}

pub(super) fn component_uses_texture_override_triggers(
    doc: &IniCstDocument,
    sec: &crate::domain::cst::IniCstSection,
) -> bool {
    let Some((prefix, _)) = crate::domain::cst::IniCstSection::parse_component_header(&sec.name) else {
        return false;
    };
    let trigger_name = crate::domain::cst::IniCstSection::trigger_commandlist_name(prefix);
    let trigger_checks = doc.get_section(&trigger_name).is_some_and(|tsec| {
        tsec.lines.iter().any(|l| {
            let code = l.split(';').next().unwrap_or("").trim();
            matches!(
                parse_line_ref(code),
                (Some(k), Some(v), _)
                    if k.eq_ignore_ascii_case("checktextureoverride")
                        && v.trim().to_ascii_lowercase().starts_with("ps-t")
            )
        })
    });
    sec.lines.iter().any(|l| {
        let code = l.split(';').next().unwrap_or("").trim();
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            return false;
        };
        (k.eq_ignore_ascii_case("checktextureoverride") && v.trim().to_ascii_lowercase().starts_with("ps-t"))
            || (trigger_checks && k.eq_ignore_ascii_case("run") && v.trim().eq_ignore_ascii_case(&trigger_name))
    })
}

pub(super) fn find_companion_filter_insert_pos(sec: &crate::domain::cst::IniCstSection) -> Option<(usize, String)> {
    let mut override_shared = None;
    let mut trigger_call = None;
    let mut handling_skip = None;
    for (idx, line) in sec.lines.iter().enumerate() {
        let code = line.split(';').next().unwrap_or("").trim();
        let (Some(k), Some(v), _) = parse_line_ref(code) else {
            continue;
        };
        if k.eq_ignore_ascii_case("run") && v.trim().eq_ignore_ascii_case("CommandListOverrideSharedResources") {
            override_shared = Some((idx + 1, leading_whitespace(line).to_string()));
            break;
        }
        if trigger_call.is_none()
            && k.eq_ignore_ascii_case("run")
            && v.trim().eq_ignore_ascii_case("CommandListTriggerResourceOverrides")
        {
            trigger_call = Some((idx + 1, leading_whitespace(line).to_string()));
        }
        if handling_skip.is_none() && k.eq_ignore_ascii_case("handling") && v.trim().eq_ignore_ascii_case("skip") {
            handling_skip = Some((idx + 1, leading_whitespace(line).to_string()));
        }
    }
    override_shared.or(trigger_call).or(handling_skip)
}

/// Propagates host component `ps-t[Filter_*]` bindings into companion component overlays that
/// still draw geometry through `CommandListTriggerResourceOverrides` (e.g. fallback branches
/// like `$activeD == 2` after pressing R or when an overlay toggle is off), because the host's
/// converted filters no longer fire via global `CheckTextureOverride` callbacks.
pub(crate) fn propagate_host_filters_to_companion_components_in_package(
    workspace: &mut PackageWorkspace,
    doc_chars: &[Vec<String>],
) -> bool {
    if !workspace.options.enable_dhash_convert || workspace.docs.len() < 2 {
        return false;
    }

    let mut host_entries: Vec<(usize, String)> = Vec::new();
    for (doc_idx, doc) in workspace.docs.iter().enumerate() {
        if doc.read_error.is_some() {
            continue;
        }
        if !collect_host_components(&doc.ini).0.is_empty() {
            if let Some(ns) = extract_raw_namespace(&doc.ini) {
                host_entries.push((doc_idx, ns));
            }
        }
    }
    if host_entries.is_empty() {
        return false;
    }

    let mut any_modified = false;
    let mut dirty_docs = Vec::new();

    for comp_idx in 0..workspace.docs.len() {
        if workspace.docs[comp_idx].read_error.is_some() {
            continue;
        }
        let ref_namespaces = collect_referenced_namespaces(&workspace.docs[comp_idx].ini);
        if ref_namespaces.is_empty() {
            continue;
        }
        let candidate_hosts: Vec<(usize, String)> = host_entries
            .iter()
            .filter(|(h_idx, ns)| {
                *h_idx != comp_idx
                    && ref_namespaces.contains(&ns.to_ascii_lowercase())
                    && doc_chars[*h_idx]
                        .iter()
                        .any(|c| doc_chars[comp_idx].iter().any(|cc| cc == c))
            })
            .cloned()
            .collect();
        if candidate_hosts.len() != 1 {
            continue;
        }
        let (host_idx, host_ns) = &candidate_hosts[0];
        let host_snapshot = workspace.docs[*host_idx].ini.clone();
        let host_consts = collect_constants_vars(&host_snapshot);

        struct InjectionPlan {
            comp_sec_idx: usize,
            insert_idx: usize,
            lines: Vec<String>,
            prefix: Option<String>,
        }

        let mut plans = Vec::new();
        let mut pending_filters = Vec::new();
        let mut comp_doc = workspace.docs[comp_idx].ini.clone();

        for (comp_sec_idx, comp_sec) in workspace.docs[comp_idx].ini.sections.iter().enumerate() {
            let Some((prefix, cid)) = crate::domain::cst::IniCstSection::parse_component_header(&comp_sec.name) else {
                continue;
            };
            let has_filters_already = comp_sec.lines.iter().any(|l| parse_filter_ref_line(l).is_some());
            if has_filters_already {
                continue;
            }
            if !component_uses_texture_override_triggers(&workspace.docs[comp_idx].ini, comp_sec) {
                continue;
            }
            let mut visited = HashSet::new();
            if !section_has_active_draw(&workspace.docs[comp_idx].ini, comp_sec, &mut visited) {
                continue;
            }
            let Some((insert_idx, indent)) = find_companion_filter_insert_pos(comp_sec) else {
                continue;
            };
            let comp_hash = comp_sec.get_value_ref("hash").map(|h| h.trim().to_ascii_lowercase());
            let Some(host_sec) = host_snapshot.sections.iter().find(|hs| {
                hs.component_id() == Some(cid)
                    && hs.lines.iter().any(|l| parse_filter_ref_line(l).is_some())
                    && match (&comp_hash, hs.get_value_ref("hash")) {
                        (Some(ch), Some(hh)) => ch == &hh.trim().to_ascii_lowercase(),
                        _ => false,
                    }
            }) else {
                continue;
            };

            let nodes = extract_host_filter_nodes(&host_sec.lines, host_ns, &host_consts, &host_snapshot);
            if nodes.is_empty() {
                continue;
            }
            let mut rendered = Vec::new();
            render_host_filter_nodes(
                &nodes,
                &indent,
                host_ns,
                &host_snapshot,
                &mut comp_doc,
                &mut pending_filters,
                &mut rendered,
            );
            if rendered.is_empty() {
                continue;
            }
            plans.push(InjectionPlan {
                comp_sec_idx,
                insert_idx,
                lines: rendered,
                prefix: prefix.map(str::to_string),
            });
        }

        if plans.is_empty() {
            continue;
        }

        let mut modified = false;
        let mut lifecycle_prefixes = BTreeSet::new();
        for plan in plans {
            comp_doc.sections[plan.comp_sec_idx]
                .lines
                .splice(plan.insert_idx..plan.insert_idx, plan.lines);
            lifecycle_prefixes.insert(plan.prefix);
            modified = true;
        }

        // Pair snapshot/restore around the companion's injected filters using the canonical 3A
        // Trigger/Cleanup placement so the host component running afterward sees clean vanilla slots.
        for prefix in lifecycle_prefixes {
            let trigger_name = crate::domain::cst::IniCstSection::trigger_commandlist_name(prefix.as_deref());
            let cleanup_name = crate::domain::cst::IniCstSection::cleanup_commandlist_name(prefix.as_deref());
            if let Some(mut trigger_view) = comp_doc.as_command_list_mut(&trigger_name) {
                if trigger_view.ensure_run_at_top("SnapshotInitialTextures") {
                    modified = true;
                }
            }
            if let Some(mut cleanup_view) = comp_doc.as_command_list_mut(&cleanup_name) {
                if cleanup_view.ensure_run_at_end("RestoreInitialTextures") {
                    modified = true;
                }
            }
        }

        if !pending_filters.is_empty() {
            // Insert before trailing Resource sections so EOF autogenerated WWMI comments stay intact.
            let insert_at = comp_doc
                .sections
                .iter()
                .rposition(|s| s.component_id().is_some())
                .map(|i| i + 1)
                .unwrap_or(comp_doc.sections.len());
            comp_doc.sections.splice(insert_at..insert_at, pending_filters);
            modified = true;
        }

        if modified {
            workspace.docs[comp_idx].ini = comp_doc;
            workspace.docs[comp_idx].mark_ini_modified();
            workspace.docs[comp_idx].record_applied_fixer("DHashConvertFixer");
            dirty_docs.push(comp_idx);
            any_modified = true;
        }
    }

    for doc_idx in dirty_docs {
        workspace.refresh_graph_for_doc(doc_idx);
    }

    any_modified
}
