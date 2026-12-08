//! Static Autotools (`configure.ac`, `configure.in`, `configure`) strategy for
//! the `cpp` analyzer (spec §7.3, §8.2; WP-3.1).

use std::collections::BTreeSet;

use super::{
    DeclaredProject, MAX_FINDINGS_PER_FILE, RawFinding, is_clean_project_name,
    is_clean_project_version, is_valid_dep_token, is_valid_header_path, is_valid_pkg_config_module,
    line_at, line_offsets, parse_version_spec, split_pkg_spec,
};
use crate::model::{DependencyKind, RequirementKind, VersionConstraint};

#[derive(Debug, Clone)]
struct M4Call {
    name: String,
    args: Vec<String>,
    start_line: u64,
    end_line: u64,
}

/// Extracts `AC_INIT([name], [version], ...)` from `configure.ac` / `configure.in`.
pub(super) fn extract_configure_ac_project(source: &str) -> DeclaredProject {
    let stripped = strip_m4_comments(source);
    let calls = parse_m4_calls(&stripped);
    let mut proj = DeclaredProject::default();
    for call in calls {
        if call.name == "AC_INIT" {
            if let Some(name) = call.args.first().map(|s| unquote_m4(s).trim().to_string())
                && is_clean_project_name(&name)
            {
                proj.name = Some(name);
            }
            if let Some(ver) = call.args.get(1).map(|s| unquote_m4(s).trim().to_string())
                && is_clean_project_version(&ver)
            {
                proj.version = Some(ver);
            }
            if proj.name.is_some() {
                break;
            }
        }
    }
    proj
}

/// Extracts `PACKAGE_NAME=` and `PACKAGE_VERSION=` from a standalone `configure` script.
pub(super) fn extract_configure_script_project(source: &str) -> DeclaredProject {
    let mut proj = DeclaredProject::default();
    for line in source.lines() {
        let trimmed = line.trim();
        if proj.name.is_none()
            && let Some(val) = trimmed.strip_prefix("PACKAGE_NAME=")
        {
            let clean = unquote_shell(val.trim()).trim();
            if is_clean_project_name(clean) {
                proj.name = Some(clean.to_string());
            }
        }
        if proj.version.is_none()
            && let Some(val) = trimmed.strip_prefix("PACKAGE_VERSION=")
        {
            let clean = unquote_shell(val.trim()).trim();
            if is_clean_project_version(clean) {
                proj.version = Some(clean.to_string());
            }
        }
        if proj.name.is_some() && proj.version.is_some() {
            break;
        }
    }
    proj
}

/// Scans `configure.ac` / `configure.in` (including macros nested inside
/// `AS_IF`, `AC_ARG_WITH`, `AC_ARG_ENABLE`, `m4_if`, etc.) for
/// `PKG_CHECK_MODULES`, `AC_CHECK_LIB`, `AC_SEARCH_LIBS`,
/// `AC_CHECK_HEADERS` / `AC_CHECK_HEADER`, and `AC_CHECK_PROG*` / `AC_PATH_PROG*`.
pub(super) fn scan_configure_ac(source: &str, filename: &str) -> Vec<RawFinding> {
    let stripped = strip_m4_comments(source);
    let calls = parse_m4_calls(&stripped);
    let mut findings = Vec::new();

    for call in calls {
        if findings.len() >= MAX_FINDINGS_PER_FILE {
            break;
        }
        match call.name.as_str() {
            "PKG_CHECK_MODULES" | "PKG_CHECK_MODULES_STATIC" => {
                push_bounded(
                    &mut findings,
                    RawFinding {
                        start_line: call.start_line,
                        end_line: call.end_line,
                        kind: RequirementKind::Tool,
                        name: "pkg-config".to_string(),
                        version_req: None,
                        dep_kinds: BTreeSet::from([DependencyKind::Build]),
                        detail: format!("{} in {filename}", call.name),
                    },
                );
                if let Some(raw_mods) = call.args.get(1) {
                    let mods_text = unquote_m4(raw_mods);
                    for (module, version_req) in parse_pkg_module_list(&mods_text) {
                        push_bounded(
                            &mut findings,
                            RawFinding {
                                start_line: call.start_line,
                                end_line: call.end_line,
                                kind: RequirementKind::PkgConfig,
                                name: module.clone(),
                                version_req,
                                dep_kinds: BTreeSet::from([
                                    DependencyKind::Build,
                                    DependencyKind::Normal,
                                ]),
                                detail: format!("{}({module}) in {filename}", call.name),
                            },
                        );
                    }
                }
            }
            "PKG_PROG_PKG_CONFIG" => {
                push_bounded(
                    &mut findings,
                    RawFinding {
                        start_line: call.start_line,
                        end_line: call.end_line,
                        kind: RequirementKind::Tool,
                        name: "pkg-config".to_string(),
                        version_req: None,
                        dep_kinds: BTreeSet::from([DependencyKind::Build]),
                        detail: format!("PKG_PROG_PKG_CONFIG in {filename}"),
                    },
                );
            }
            "AC_CHECK_LIB" => {
                if let Some(raw_lib) = call.args.first() {
                    let lib = unquote_m4(raw_lib).trim().to_string();
                    if !contains_m4_or_shell_expansion(&lib) && is_valid_dep_token(&lib) {
                        push_bounded(
                            &mut findings,
                            RawFinding {
                                start_line: call.start_line,
                                end_line: call.end_line,
                                kind: RequirementKind::Soname,
                                name: lib.clone(),
                                version_req: None,
                                dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                                detail: format!("AC_CHECK_LIB({lib}) in {filename}"),
                            },
                        );
                    }
                }
            }
            "AC_SEARCH_LIBS" => {
                if let Some(raw_libs) = call.args.get(1) {
                    let libs = unquote_m4(raw_libs);
                    for token in libs.split_whitespace() {
                        if !contains_m4_or_shell_expansion(token) && is_valid_dep_token(token) {
                            push_bounded(
                                &mut findings,
                                RawFinding {
                                    start_line: call.start_line,
                                    end_line: call.end_line,
                                    kind: RequirementKind::Soname,
                                    name: token.to_string(),
                                    version_req: None,
                                    dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                                    detail: format!("AC_SEARCH_LIBS({token}) in {filename}"),
                                },
                            );
                        }
                    }
                }
            }
            "AC_CHECK_HEADERS" | "AC_CHECK_HEADER" | "AC_CHECK_HEADERS_ONCE" => {
                if let Some(raw_hdrs) = call.args.first() {
                    let hdrs = unquote_m4(raw_hdrs);
                    for token in hdrs.split_whitespace() {
                        let hdr = token.trim_matches(',');
                        if !contains_m4_or_shell_expansion(hdr) && is_valid_header_path(hdr) {
                            push_bounded(
                                &mut findings,
                                RawFinding {
                                    start_line: call.start_line,
                                    end_line: call.end_line,
                                    kind: RequirementKind::Header,
                                    name: hdr.to_string(),
                                    version_req: None,
                                    dep_kinds: BTreeSet::from([DependencyKind::Build]),
                                    detail: format!("{}({hdr}) in {filename}", call.name),
                                },
                            );
                        }
                    }
                }
            }
            "AC_CHECK_PROG" | "AC_PATH_PROG" => {
                if let Some(raw_prog) = call.args.get(1) {
                    let prog = unquote_m4(raw_prog).trim().to_string();
                    if !contains_m4_or_shell_expansion(&prog) && is_valid_dep_token(&prog) {
                        push_bounded(
                            &mut findings,
                            RawFinding {
                                start_line: call.start_line,
                                end_line: call.end_line,
                                kind: RequirementKind::Tool,
                                name: prog.clone(),
                                version_req: None,
                                dep_kinds: BTreeSet::from([DependencyKind::Build]),
                                detail: format!("{}({prog}) in {filename}", call.name),
                            },
                        );
                    }
                }
            }
            "AC_CHECK_PROGS" | "AC_PATH_PROGS" => {
                if let Some(raw_progs) = call.args.get(1) {
                    let progs = unquote_m4(raw_progs);
                    if let Some(first) = progs.split_whitespace().next()
                        && !contains_m4_or_shell_expansion(first)
                        && is_valid_dep_token(first)
                    {
                        push_bounded(
                            &mut findings,
                            RawFinding {
                                start_line: call.start_line,
                                end_line: call.end_line,
                                kind: RequirementKind::Tool,
                                name: first.to_string(),
                                version_req: None,
                                dep_kinds: BTreeSet::from([DependencyKind::Build]),
                                detail: format!("{}({first}) in {filename}", call.name),
                            },
                        );
                    }
                }
            }
            _ => {}
        }
    }

    findings
}

/// Scans a standalone `configure` script (when no `configure.ac` / `configure.in`
/// is present in the same directory) for explicit `pkg-config` module checks and
/// `-l<lib>` link probes.
pub(super) fn scan_configure_script(source: &str) -> Vec<RawFinding> {
    super::make::scan_shell_or_make_lines(source, "configure")
}

fn parse_pkg_module_list(text: &str) -> Vec<(String, Option<VersionConstraint>)> {
    let cleaned = text.replace(',', " ");
    let raw_tokens: Vec<&str> = cleaned
        .split_whitespace()
        .map(|t| t.trim_matches(|c| c == '[' || c == ']'))
        .filter(|t| !t.is_empty())
        .collect();

    let mut out = Vec::new();
    let mut i = 0;
    while i < raw_tokens.len() {
        let tok = raw_tokens[i];
        if contains_m4_or_shell_expansion(tok) {
            i += 1;
            continue;
        }
        if i + 2 < raw_tokens.len()
            && matches!(
                raw_tokens[i + 1],
                ">=" | "<=" | "=" | "==" | ">" | "<" | ">>" | "<<"
            )
            && is_valid_pkg_config_module(tok)
        {
            let ver = if contains_m4_or_shell_expansion(raw_tokens[i + 2]) {
                None
            } else {
                parse_version_spec(raw_tokens[i + 1], raw_tokens[i + 2])
            };
            out.push((tok.to_string(), ver));
            i += 3;
            continue;
        }
        if let Some((module, req)) = split_pkg_spec(tok)
            && is_valid_pkg_config_module(&module)
        {
            out.push((module, req));
        }
        i += 1;
    }
    out
}

fn unquote_m4(raw: &str) -> String {
    let mut s = raw.trim();
    while let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        if !is_single_outer_bracket(s) {
            break;
        }
        s = inner.trim();
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        s = inner;
    }
    s.to_string()
}

fn is_single_outer_bracket(s: &str) -> bool {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx + ch.len_utf8() < s.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn unquote_shell(raw: &str) -> &str {
    raw.strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(raw)
}

fn contains_m4_or_shell_expansion(s: &str) -> bool {
    s.contains('$') || s.contains('@') || s.contains('`') || s.contains('(') || s.contains(')')
}

fn push_bounded(findings: &mut Vec<RawFinding>, item: RawFinding) {
    if findings.len() < MAX_FINDINGS_PER_FILE {
        findings.push(item);
    }
}

/// Replaces `dnl ...` and top-level `# ...` comments with spaces while
/// preserving every newline so byte offsets map to exact 1-based line numbers.
fn strip_m4_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    let mut bracket_depth: usize = 0;
    let mut in_double_quote = false;

    while i < len {
        let b = bytes[i];
        if in_double_quote {
            let ch = source[i..].chars().next().unwrap_or('\0');
            i += ch.len_utf8();
            out.push(ch);
            if ch == '\\' && i < len {
                let esc = source[i..].chars().next().unwrap_or('\0');
                i += esc.len_utf8();
                out.push(esc);
            } else if ch == '"' {
                in_double_quote = false;
            }
            continue;
        }

        if b == b'[' {
            bracket_depth += 1;
            out.push('[');
            i += 1;
            continue;
        }
        if b == b']' {
            bracket_depth = bracket_depth.saturating_sub(1);
            out.push(']');
            i += 1;
            continue;
        }
        if b == b'"' && bracket_depth == 0 {
            in_double_quote = true;
            out.push('"');
            i += 1;
            continue;
        }

        if b == b'#' && bracket_depth == 0 {
            while i < len && bytes[i] != b'\n' {
                out.push(' ');
                i += source[i..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }

        if bytes.get(i..i + 3) == Some(b"dnl") {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_ok =
                i + 3 == len || !(bytes[i + 3].is_ascii_alphanumeric() || bytes[i + 3] == b'_');
            if prev_ok && next_ok {
                while i < len && bytes[i] != b'\n' {
                    out.push(' ');
                    i += source[i..].chars().next().map_or(1, char::len_utf8);
                }
                continue;
            }
        }

        let ch = source[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
        out.push(ch);
    }

    out
}

fn is_tracked_m4_macro(name: &str) -> bool {
    matches!(
        name,
        "AC_INIT"
            | "PKG_CHECK_MODULES"
            | "PKG_CHECK_MODULES_STATIC"
            | "PKG_PROG_PKG_CONFIG"
            | "AC_CHECK_LIB"
            | "AC_SEARCH_LIBS"
            | "AC_CHECK_HEADERS"
            | "AC_CHECK_HEADER"
            | "AC_CHECK_HEADERS_ONCE"
            | "AC_CHECK_PROG"
            | "AC_CHECK_PROGS"
            | "AC_PATH_PROG"
            | "AC_PATH_PROGS"
    )
}

/// Precomputes matching closing byte indices for `[` -> `]` and (outside M4
/// `[...]` quotes, relative to the enclosing `[...]` scope) `(` -> `)` in a
/// single `O(N)` pass so nested macros inside `AS_IF([...])`,
/// `AC_ARG_WITH([...])`, etc. are discovered in linear time.
fn precompute_m4_delims(stripped: &str) -> Vec<Option<usize>> {
    let bytes = stripped.as_bytes();
    let mut matching = vec![None; bytes.len()];
    // Stack entries: `(expected_close, open_idx, bracket_depth_at_open)`.
    let mut bracket_stack: Vec<usize> = Vec::new();
    // Each M4 `[...]` quote level has its own independent `(...)` balance so an
    // unbalanced `case foo)` shell pattern inside `[...]` never corrupts outer
    // macro argument parentheses!
    let mut paren_stacks: Vec<Vec<usize>> = vec![Vec::new()];

    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => {
                bracket_stack.push(i);
                paren_stacks.push(Vec::new());
                i += 1;
            }
            b']' => {
                if paren_stacks.len() > 1 {
                    let _ = paren_stacks.pop();
                }
                if let Some(open_idx) = bracket_stack.pop() {
                    matching[open_idx] = Some(i);
                }
                i += 1;
            }
            b'(' => {
                if let Some(pstack) = paren_stacks.last_mut() {
                    pstack.push(i);
                }
                i += 1;
            }
            b')' => {
                if let Some(pstack) = paren_stacks.last_mut()
                    && let Some(open_idx) = pstack.pop()
                {
                    matching[open_idx] = Some(i);
                }
                i += 1;
            }
            _ => {
                i += stripped[i..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }

    matching
}

fn parse_m4_calls(stripped: &str) -> Vec<M4Call> {
    let offsets = line_offsets(stripped);
    let matching = precompute_m4_delims(stripped);
    let bytes = stripped.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut calls = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let name = &stripped[start..i];
            if i < len && bytes[i] == b'(' {
                let open_paren = i;
                // Advance past `(` (NOT past `close_paren`!) so macros nested
                // inside `AS_IF([...])` or `AC_ARG_WITH([...])` are scanned too.
                i += 1;
                if is_tracked_m4_macro(name)
                    && let Some(close_paren) = matching[open_paren]
                {
                    let start_line = line_at(&offsets, start);
                    let end_line = line_at(&offsets, close_paren);
                    let args = split_m4_args(stripped, &matching, open_paren + 1, close_paren);
                    calls.push(M4Call {
                        name: name.to_string(),
                        args,
                        start_line,
                        end_line,
                    });
                }
                continue;
            }
        } else {
            i += stripped[i..].chars().next().map_or(1, char::len_utf8);
        }
    }

    calls
}

/// Splits `stripped[start..end]` on top-level commas, jumping over nested
/// `[...]` and `(...)` spans in `O(1)` via `matching`.
fn split_m4_args(
    stripped: &str,
    matching: &[Option<usize>],
    start: usize,
    end: usize,
) -> Vec<String> {
    let bytes = stripped.as_bytes();
    let mut args = Vec::new();
    let mut seg_start = start;
    let mut idx = start;

    while idx < end {
        match bytes[idx] {
            b'[' | b'(' => {
                if let Some(close) = matching[idx]
                    && close < end
                {
                    idx = close + 1;
                    continue;
                }
                idx += 1;
            }
            b',' => {
                args.push(stripped[seg_start..idx].to_string());
                seg_start = idx + 1;
                idx += 1;
            }
            _ => {
                idx += stripped[idx..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    args.push(stripped[seg_start..end].to_string());
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_configure_ac_macros_and_strips_dnl_and_hash_comments() {
        let ac = r#"
dnl PKG_CHECK_MODULES([IGNORED], [bogus >= 1.0])
# AC_CHECK_LIB([commented], [init])
AC_PREREQ([2.69])
AC_INIT([demo_auto], [1.4.0], [bugs@example.invalid])
AS_IF([test "x$with_zlib" != "xno"], [
    case $host_os in
      linux*) ;; # unmatched ')' inside M4 quote must not break outer parens!
    esac
    PKG_CHECK_MODULES([DEPS], [
        zlib >= 1.2.11
        libssl >= 3.0
        evil.pc
    ])
])
AC_ARG_WITH([math], [AS_HELP_STRING([--with-math], [use libm])], [
    AC_CHECK_LIB([m], [cos], [], [AC_MSG_ERROR([missing libm])])
])
AC_SEARCH_LIBS([dlopen], [dl])
AC_CHECK_HEADERS([zlib.h openssl/ssl.h])
AC_CHECK_PROG([BISON], [bison], [yes])
"#;
        let proj = extract_configure_ac_project(ac);
        assert_eq!(proj.name.as_deref(), Some("demo_auto"));
        assert_eq!(proj.version.as_deref(), Some("1.4.0"));

        let findings = scan_configure_ac(ac, "configure.ac");
        assert!(
            !findings
                .iter()
                .any(|f| f.name == "bogus" || f.name == "commented" || f.name == "evil.pc")
        );
        assert!(findings.iter().any(|f| {
            f.kind == RequirementKind::PkgConfig
                && f.name == "zlib"
                && f.version_req
                    .as_ref()
                    .map(VersionConstraint::requirement_text)
                    .as_deref()
                    == Some(">= 1.2.11")
        }));
        assert!(findings.iter().any(|f| {
            f.kind == RequirementKind::PkgConfig
                && f.name == "libssl"
                && f.version_req
                    .as_ref()
                    .map(VersionConstraint::requirement_text)
                    .as_deref()
                    == Some(">= 3.0")
        }));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Soname && f.name == "m")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Soname && f.name == "dl")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Header && f.name == "zlib.h")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Header && f.name == "openssl/ssl.h")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Tool && f.name == "bison")
        );
    }

    #[test]
    fn malformed_quotes_and_m4_esyscmd_versions_never_panic_or_leak_macros() {
        for tricky in [
            "PACKAGE_NAME='\nPACKAGE_VERSION=\"\n",
            "PACKAGE_NAME=''\nPACKAGE_VERSION=\"\"\n",
            "PACKAGE_NAME='\n",
            "\"",
            "'",
        ] {
            let p = extract_configure_script_project(tricky);
            assert!(p.name.is_none());
            assert!(p.version.is_none());
        }

        let dyn_ver = "AC_INIT([foo], m4_esyscmd([./git-version-gen]))\n";
        let p = extract_configure_ac_project(dyn_ver);
        assert_eq!(p.name.as_deref(), Some("foo"));
        assert!(p.version.is_none());
    }
}
