//! Static `meson.build` strategy for the `cpp` analyzer (spec §7.3, §8.2; WP-3.1).

use std::collections::{BTreeMap, BTreeSet};

use super::{
    DeclaredProject, MAX_FINDINGS_PER_FILE, RawFinding, is_clean_project_name,
    is_clean_project_version, is_valid_dep_token, is_valid_header_path, is_valid_pkg_config_module,
    line_at, line_offsets, split_pkg_spec,
};
use crate::model::{DependencyKind, RequirementKind, VersionConstraint};

const MAX_EXPR_DEPTH: usize = 4;

#[derive(Debug, Clone)]
enum MesonExpr {
    Str(String),
    Bool(bool),
    List(Vec<MesonExpr>),
    Other,
}

#[derive(Debug, Clone)]
struct MesonCall {
    has_receiver: bool,
    name: String,
    positional: Vec<MesonExpr>,
    kwargs: BTreeMap<String, MesonExpr>,
    start_line: u64,
    end_line: u64,
}

/// Extracts `project('name', ..., version: 'x.y.z')` from a `meson.build` file.
pub(super) fn extract_project(source: &str) -> DeclaredProject {
    let calls = parse_meson_calls(source);
    let mut proj = DeclaredProject::default();
    for call in calls {
        if !call.has_receiver && call.name == "project" {
            if let Some(MesonExpr::Str(name)) = call.positional.first() {
                let trimmed = name.trim();
                if is_clean_project_name(trimmed) {
                    proj.name = Some(trimmed.to_string());
                }
            }
            if let Some(MesonExpr::Str(ver)) = call.kwargs.get("version") {
                let trimmed = ver.trim();
                if is_clean_project_version(trimmed) {
                    proj.version = Some(trimmed.to_string());
                }
            }
            if proj.name.is_some() {
                break;
            }
        }
    }
    proj
}

/// Scans a `meson.build` file for `dependency()`, `find_library()`,
/// `find_program()`, and `check_header()` / `has_header()` calls.
pub(super) fn scan_meson(source: &str) -> Vec<RawFinding> {
    let calls = parse_meson_calls(source);
    let mut findings = Vec::new();

    for call in calls {
        if findings.len() >= MAX_FINDINGS_PER_FILE {
            break;
        }
        match call.name.as_str() {
            "dependency" if !call.has_receiver => handle_dependency(&call, &mut findings),
            "find_library" => handle_find_library(&call, &mut findings),
            "find_program" if !call.has_receiver => handle_find_program(&call, &mut findings),
            "check_header" | "has_header" | "check_headers" if call.has_receiver => {
                handle_headers(&call, &mut findings);
            }
            _ => {}
        }
    }

    findings
}

fn handle_dependency(call: &MesonCall, findings: &mut Vec<RawFinding>) {
    let native_only = matches!(call.kwargs.get("native"), Some(MesonExpr::Bool(true)));
    let dep_kinds = if native_only {
        BTreeSet::from([DependencyKind::Build])
    } else {
        BTreeSet::from([DependencyKind::Build, DependencyKind::Normal])
    };
    let is_cmake_method = matches!(
        call.kwargs.get("method"),
        Some(MesonExpr::Str(m)) if m.eq_ignore_ascii_case("cmake")
    );
    let version_req = call.kwargs.get("version").and_then(parse_meson_version);

    let Some(MesonExpr::Str(raw_name)) = call.positional.first() else {
        return;
    };
    let name = raw_name.trim();
    if name.is_empty() {
        return;
    }

    if name.eq_ignore_ascii_case("threads") {
        push_bounded(
            findings,
            RawFinding {
                start_line: call.start_line,
                end_line: call.end_line,
                kind: RequirementKind::Soname,
                name: "pthread".to_string(),
                version_req: None,
                dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                detail: "dependency('threads') in meson.build".to_string(),
            },
        );
        return;
    }

    if is_cmake_method {
        if !is_valid_dep_token(name) {
            return;
        }
    } else if !is_valid_pkg_config_module(name) {
        return;
    }

    let kind = if is_cmake_method {
        RequirementKind::Generic
    } else {
        RequirementKind::PkgConfig
    };
    push_bounded(
        findings,
        RawFinding {
            start_line: call.start_line,
            end_line: call.end_line,
            kind,
            name: name.to_string(),
            version_req,
            dep_kinds,
            detail: format!("dependency('{name}') in meson.build"),
        },
    );
}

fn handle_find_library(call: &MesonCall, findings: &mut Vec<RawFinding>) {
    let Some(MesonExpr::Str(raw_name)) = call.positional.first() else {
        return;
    };
    let name = raw_name.trim();
    if is_valid_dep_token(name) {
        push_bounded(
            findings,
            RawFinding {
                start_line: call.start_line,
                end_line: call.end_line,
                kind: RequirementKind::Soname,
                name: name.to_string(),
                version_req: None,
                dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                detail: format!("find_library('{name}') in meson.build"),
            },
        );
    }

    if let Some(hdr_expr) = call.kwargs.get("has_headers") {
        let mut hdrs = Vec::new();
        match hdr_expr {
            MesonExpr::Str(s) => hdrs.push(s.as_str()),
            MesonExpr::List(items) => {
                for item in items {
                    if let MesonExpr::Str(s) = item {
                        hdrs.push(s.as_str());
                    }
                }
            }
            _ => {}
        }
        for hdr in hdrs {
            let trimmed = hdr.trim();
            if is_valid_header_path(trimmed) {
                push_bounded(
                    findings,
                    RawFinding {
                        start_line: call.start_line,
                        end_line: call.end_line,
                        kind: RequirementKind::Header,
                        name: trimmed.to_string(),
                        version_req: None,
                        dep_kinds: BTreeSet::from([DependencyKind::Build]),
                        detail: format!("find_library(has_headers: '{trimmed}') in meson.build"),
                    },
                );
            }
        }
    }
}

fn handle_find_program(call: &MesonCall, findings: &mut Vec<RawFinding>) {
    let Some(MesonExpr::Str(raw_prog)) = call.positional.first() else {
        return;
    };
    let prog = raw_prog.trim();
    if !prog.contains('/') && !prog.contains('\\') && is_valid_dep_token(prog) {
        push_bounded(
            findings,
            RawFinding {
                start_line: call.start_line,
                end_line: call.end_line,
                kind: RequirementKind::Tool,
                name: prog.to_string(),
                version_req: None,
                dep_kinds: BTreeSet::from([DependencyKind::Build]),
                detail: format!("find_program('{prog}') in meson.build"),
            },
        );
    }
}

fn handle_headers(call: &MesonCall, findings: &mut Vec<RawFinding>) {
    for expr in &call.positional {
        if let MesonExpr::Str(raw_hdr) = expr {
            let hdr = raw_hdr.trim();
            if is_valid_header_path(hdr) {
                push_bounded(
                    findings,
                    RawFinding {
                        start_line: call.start_line,
                        end_line: call.end_line,
                        kind: RequirementKind::Header,
                        name: hdr.to_string(),
                        version_req: None,
                        dep_kinds: BTreeSet::from([DependencyKind::Build]),
                        detail: format!("{}('{hdr}') in meson.build", call.name),
                    },
                );
            }
        }
    }
}

fn parse_meson_version(expr: &MesonExpr) -> Option<VersionConstraint> {
    let raw_specs: Vec<&str> = match expr {
        MesonExpr::Str(s) => vec![s.as_str()],
        MesonExpr::List(items) => items
            .iter()
            .filter_map(|item| match item {
                MesonExpr::Str(s) => Some(s.as_str()),
                _ => None,
            })
            .collect(),
        _ => return None,
    };
    if raw_specs.is_empty() {
        return None;
    }

    if raw_specs.len() > 1 {
        let joined: String = raw_specs
            .iter()
            .map(|s| s.chars().filter(|c| !c.is_whitespace()).collect::<String>())
            .collect::<Vec<_>>()
            .join(", ");
        if let Ok(req) = joined.parse::<semver::VersionReq>() {
            let candidate = VersionConstraint::SemVer(req);
            let text = candidate.requirement_text();
            if VersionConstraint::from_requirement_text(&text)
                .ok()
                .as_ref()
                == Some(&candidate)
            {
                return Some(candidate);
            }
        }
    }

    parse_single_meson_constraint(raw_specs[0])
}

fn parse_single_meson_constraint(raw: &str) -> Option<VersionConstraint> {
    let trimmed = raw.trim();
    for op in [">=", "<=", "==", "!=", ">", "<", "="] {
        if let Some(rest) = trimmed.strip_prefix(op) {
            if op == "!=" {
                return None;
            }
            return super::parse_version_spec(op, rest.trim());
        }
    }
    split_pkg_spec(trimmed).and_then(|(_, req)| req)
}

fn push_bounded(findings: &mut Vec<RawFinding>, item: RawFinding) {
    if findings.len() < MAX_FINDINGS_PER_FILE {
        findings.push(item);
    }
}

// --- Linear-time Meson call scanner ---

#[derive(Debug, Clone)]
enum TokenKind {
    Ident(String),
    Str(String),
    Dot,
    Comma,
    Colon,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LBrace,
    RBrace,
    Other,
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    start: usize,
    end: usize,
}

fn tokenize_meson(source: &str) -> Vec<Token> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut tokens = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'f' && bytes.get(i + 1).copied() == Some(b'\'') {
            let start = i;
            i += 1;
            let _ = read_meson_string(source, &mut i);
            tokens.push(Token {
                kind: TokenKind::Other,
                start,
                end: i,
            });
            continue;
        }
        if b == b'\'' {
            let start = i;
            let s = read_meson_string(source, &mut i);
            tokens.push(Token {
                kind: TokenKind::Str(s),
                start,
                end: i,
            });
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Ident(source[start..i].to_string()),
                start,
                end: i,
            });
            continue;
        }
        let start = i;
        let kind = match b {
            b'.' => {
                i += 1;
                TokenKind::Dot
            }
            b',' => {
                i += 1;
                TokenKind::Comma
            }
            b':' => {
                i += 1;
                TokenKind::Colon
            }
            b'(' => {
                i += 1;
                TokenKind::LParen
            }
            b')' => {
                i += 1;
                TokenKind::RParen
            }
            b'[' => {
                i += 1;
                TokenKind::LBracket
            }
            b']' => {
                i += 1;
                TokenKind::RBracket
            }
            b'{' => {
                i += 1;
                TokenKind::LBrace
            }
            b'}' => {
                i += 1;
                TokenKind::RBrace
            }
            _ => {
                i += source[i..].chars().next().map_or(1, char::len_utf8);
                TokenKind::Other
            }
        };
        tokens.push(Token {
            kind,
            start,
            end: i,
        });
    }

    tokens
}

fn read_meson_string(source: &str, i: &mut usize) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    if bytes.get(*i..*i + 3) == Some(b"'''") {
        *i += 3;
        let start = *i;
        while *i < len {
            if bytes.get(*i..*i + 3) == Some(b"'''") {
                let s = source[start..*i].to_string();
                *i += 3;
                return s;
            }
            *i += source[*i..].chars().next().map_or(1, char::len_utf8);
        }
        return source[start..].to_string();
    }

    *i += 1; // single '\''
    let mut out = String::new();
    while *i < len {
        let ch = source[*i..].chars().next().unwrap_or('\0');
        *i += ch.len_utf8();
        match ch {
            '\'' => break,
            '\\' if *i < len => {
                let esc = source[*i..].chars().next().unwrap_or('\0');
                *i += esc.len_utf8();
                match esc {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Precomputes matching closing delimiter indices in one `O(N)` stack pass so
/// deeply nested or unterminated `a(a(a(...` inputs never rescan the token
/// stream quadratically.
fn precompute_matching_delims(tokens: &[Token]) -> Vec<Option<usize>> {
    let mut matching = vec![None; tokens.len()];
    let mut stack: Vec<(u8, usize)> = Vec::new();

    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            TokenKind::LParen => stack.push((b')', idx)),
            TokenKind::LBracket => stack.push((b']', idx)),
            TokenKind::LBrace => stack.push((b'}', idx)),
            TokenKind::RParen => {
                if let Some(&(_, open_idx)) = stack.last().filter(|(exp, _)| *exp == b')') {
                    let _ = stack.pop();
                    matching[open_idx] = Some(idx);
                }
            }
            TokenKind::RBracket => {
                if let Some(&(_, open_idx)) = stack.last().filter(|(exp, _)| *exp == b']') {
                    let _ = stack.pop();
                    matching[open_idx] = Some(idx);
                }
            }
            TokenKind::RBrace => {
                if let Some(&(_, open_idx)) = stack.last().filter(|(exp, _)| *exp == b'}') {
                    let _ = stack.pop();
                    matching[open_idx] = Some(idx);
                }
            }
            _ => {}
        }
    }

    matching
}

fn is_tracked_meson_call(name: &str) -> bool {
    matches!(
        name,
        "project"
            | "dependency"
            | "find_library"
            | "find_program"
            | "check_header"
            | "has_header"
            | "check_headers"
    )
}

fn parse_meson_calls(source: &str) -> Vec<MesonCall> {
    let offsets = line_offsets(source);
    let tokens = tokenize_meson(source);
    let matching = precompute_matching_delims(&tokens);
    let mut calls = Vec::new();

    for idx in 0..tokens.len() {
        let TokenKind::Ident(ref fn_name) = tokens[idx].kind else {
            continue;
        };
        if !is_tracked_meson_call(fn_name) {
            continue;
        }
        let Some(next_tok) = tokens.get(idx + 1) else {
            continue;
        };
        if !matches!(next_tok.kind, TokenKind::LParen) {
            continue;
        }
        let Some(close_idx) = matching[idx + 1] else {
            continue;
        };

        let has_receiver = idx > 0 && matches!(tokens[idx - 1].kind, TokenKind::Dot);
        let call_start = if has_receiver && idx >= 2 {
            tokens[idx - 2].start
        } else {
            tokens[idx].start
        };
        let call_end = tokens[close_idx].end.saturating_sub(1).max(call_start);

        let (positional, kwargs) = parse_call_arguments(&tokens, &matching, idx + 2, close_idx);
        calls.push(MesonCall {
            has_receiver,
            name: fn_name.clone(),
            positional,
            kwargs,
            start_line: line_at(&offsets, call_start),
            end_line: line_at(&offsets, call_end),
        });
    }

    calls
}

fn parse_call_arguments(
    tokens: &[Token],
    matching: &[Option<usize>],
    start_idx: usize,
    end_idx: usize,
) -> (Vec<MesonExpr>, BTreeMap<String, MesonExpr>) {
    let mut positional = Vec::new();
    let mut kwargs = BTreeMap::new();

    for (seg_start, seg_end) in split_top_level_ranges(tokens, matching, start_idx, end_idx) {
        if seg_start >= seg_end {
            continue;
        }
        if seg_end - seg_start >= 2
            && let TokenKind::Ident(ref key) = tokens[seg_start].kind
            && matches!(tokens[seg_start + 1].kind, TokenKind::Colon)
        {
            kwargs.insert(
                key.clone(),
                parse_expr(tokens, matching, seg_start + 2, seg_end, 0),
            );
        } else {
            positional.push(parse_expr(tokens, matching, seg_start, seg_end, 0));
        }
    }

    (positional, kwargs)
}

/// Splits `tokens[start_idx..end_idx]` on top-level commas, jumping over nested
/// `(…)`, `[…]`, and `{…}` blocks in `O(1)` via `matching`.
fn split_top_level_ranges(
    tokens: &[Token],
    matching: &[Option<usize>],
    start_idx: usize,
    end_idx: usize,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut seg_start = start_idx;
    let mut idx = start_idx;

    while idx < end_idx {
        match tokens[idx].kind {
            TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                if let Some(close) = matching[idx]
                    && close < end_idx
                {
                    idx = close + 1;
                    continue;
                }
                idx += 1;
            }
            TokenKind::Comma => {
                ranges.push((seg_start, idx));
                seg_start = idx + 1;
                idx += 1;
            }
            _ => idx += 1,
        }
    }
    ranges.push((seg_start, end_idx));
    ranges
}

fn parse_expr(
    tokens: &[Token],
    matching: &[Option<usize>],
    start_idx: usize,
    end_idx: usize,
    depth: usize,
) -> MesonExpr {
    if depth > MAX_EXPR_DEPTH || start_idx >= end_idx {
        return MesonExpr::Other;
    }
    let slice = &tokens[start_idx..end_idx];
    match slice {
        [
            Token {
                kind: TokenKind::Str(s),
                ..
            },
        ] => MesonExpr::Str(s.clone()),
        [
            Token {
                kind: TokenKind::Ident(id),
                ..
            },
        ] if id == "true" => MesonExpr::Bool(true),
        [
            Token {
                kind: TokenKind::Ident(id),
                ..
            },
        ] if id == "false" => MesonExpr::Bool(false),
        _ if matches!(tokens[start_idx].kind, TokenKind::LBracket)
            && matching[start_idx] == Some(end_idx - 1) =>
        {
            let items = split_top_level_ranges(tokens, matching, start_idx + 1, end_idx - 1)
                .into_iter()
                .filter(|(s, e)| s < e)
                .map(|(s, e)| parse_expr(tokens, matching, s, e, depth + 1))
                .collect();
            MesonExpr::List(items)
        }
        _ => MesonExpr::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meson_project_dependency_find_library_and_headers() {
        let meson = r#"
# dependency('commented_out')
project('demo_meson', 'c', version : '0.9.2')

cc = meson.get_compiler('c')
zlib_dep = dependency('zlib', version : '>= 1.2.8', required : true)
glib_dep = dependency('glib-2.0', version : ['>= 2.56.0', '< 3.0.0'])
cmake_dep = dependency('fmt', method : 'cmake')
threads_dep = dependency('threads')
bogus_pc = dependency('evil.pc')
math_lib = cc.find_library('m', has_headers : ['math.h'])
py = find_program('python3', native : true)
cc.check_header('sys/epoll.h')
"#;
        let proj = extract_project(meson);
        assert_eq!(proj.name.as_deref(), Some("demo_meson"));
        assert_eq!(proj.version.as_deref(), Some("0.9.2"));

        let findings = scan_meson(meson);
        assert!(
            !findings
                .iter()
                .any(|f| f.name == "commented_out" || f.name == "evil.pc")
        );
        assert!(findings.iter().any(|f| {
            f.kind == RequirementKind::PkgConfig
                && f.name == "zlib"
                && f.version_req
                    .as_ref()
                    .map(VersionConstraint::requirement_text)
                    .as_deref()
                    == Some(">= 1.2.8")
        }));
        assert!(findings.iter().any(|f| {
            f.kind == RequirementKind::PkgConfig
                && f.name == "glib-2.0"
                && f.version_req
                    .as_ref()
                    .map(VersionConstraint::requirement_text)
                    .as_deref()
                    == Some(">=2.56.0, <3.0.0")
        }));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Generic && f.name == "fmt")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Soname && f.name == "pthread")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Soname && f.name == "m")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Header && f.name == "math.h")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Header && f.name == "sys/epoll.h")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Tool && f.name == "python3")
        );
    }

    #[test]
    fn deeply_nested_unterminated_calls_finish_in_linear_time() {
        let start = std::time::Instant::now();
        let nested = format!("{}dependency('zlib')", "a(".repeat(60_000));
        let findings = scan_meson(&nested);
        assert!(findings.iter().any(|f| f.name == "zlib"));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "expected O(N) Meson scan, took {:?}",
            start.elapsed()
        );
    }
}
