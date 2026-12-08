//! Static `CMakeLists.txt` strategy for the `cpp` analyzer (spec §7.3, §8.2; WP-3.1).

use std::collections::BTreeSet;

use super::{
    DeclaredProject, MAX_FINDINGS_PER_FILE, RawFinding, is_clean_project_name,
    is_clean_project_version, is_valid_dep_token, is_valid_header_path, is_valid_pkg_config_module,
    line_at, line_offsets, parse_version_spec, split_pkg_spec,
};
use crate::model::{DependencyKind, RequirementKind, VersionConstraint};

/// Workspace-wide CMake context collected across all `CMakeLists.txt` files in
/// a root before scanning link directives.
#[derive(Debug, Clone, Default)]
pub(super) struct CmakeContext {
    /// Target names defined via `add_library` / `add_executable` (excluding
    /// `IMPORTED` and `ALIAS` targets).
    pub(super) in_tree_targets: BTreeSet<String>,
    /// Lowercased package names already declared via `find_package(<Pkg> ...)`
    /// so `target_link_libraries(... <Pkg>::<Target>)` does not emit a
    /// duplicate unversioned `Generic(<Pkg>)` edge.
    pub(super) declared_packages_lower: BTreeSet<String>,
}

/// A single argument inside a `CMakeLists.txt` command invocation.
#[derive(Debug, Clone)]
struct CmakeArg {
    text: String,
}

/// A parsed `name(arg1 arg2 ...)` command invocation in `CMakeLists.txt`.
#[derive(Debug, Clone)]
struct CmakeCall {
    name_lower: String,
    args: Vec<CmakeArg>,
    start_line: u64,
    end_line: u64,
}

/// Collects project identity (`project(...)`), in-tree build target names
/// (`add_library` / `add_executable`), and declared `find_package` names from
/// one `CMakeLists.txt` file.
pub(super) fn collect_targets_and_project(source: &str, ctx: &mut CmakeContext) -> DeclaredProject {
    let calls = parse_cmake_calls(source);
    let mut project = DeclaredProject::default();

    for call in &calls {
        match call.name_lower.as_str() {
            "project" if project.name.is_none() => {
                if let Some(first) = call.args.first()
                    && is_clean_project_name(&first.text)
                {
                    project.name = Some(first.text.clone());
                    let mut idx = 1;
                    while idx < call.args.len() {
                        if call.args[idx].text.eq_ignore_ascii_case("VERSION")
                            && let Some(ver) = call.args.get(idx + 1)
                            && is_clean_project_version(&ver.text)
                        {
                            project.version = Some(ver.text.clone());
                            break;
                        }
                        idx += 1;
                    }
                }
            }
            "add_library" | "add_executable" => {
                if let Some(target) = call.args.first() {
                    let is_imported_or_alias = call.args.iter().skip(1).any(|arg| {
                        arg.text.eq_ignore_ascii_case("IMPORTED")
                            || arg.text.eq_ignore_ascii_case("ALIAS")
                    });
                    if !is_imported_or_alias && !contains_expansion(&target.text) {
                        ctx.in_tree_targets.insert(target.text.clone());
                    }
                }
            }
            "find_package" => {
                if let Some(pkg_arg) = call.args.first() {
                    let pkg = pkg_arg.text.trim();
                    if !contains_expansion(pkg)
                        && !pkg.eq_ignore_ascii_case("PkgConfig")
                        && !pkg.eq_ignore_ascii_case("Threads")
                        && is_valid_dep_token(pkg)
                    {
                        ctx.declared_packages_lower.insert(pkg.to_ascii_lowercase());
                    }
                }
            }
            _ => {}
        }
    }

    project
}

/// Scans one `CMakeLists.txt` source text for `find_package`,
/// `pkg_check_modules`, `target_link_libraries`, `link_libraries`,
/// `find_library`, `find_program`, and `check_include_file*` calls.
pub(super) fn scan_cmake(source: &str, ctx: &CmakeContext) -> Vec<RawFinding> {
    let calls = parse_cmake_calls(source);
    let mut findings = Vec::new();

    for call in calls {
        if findings.len() >= MAX_FINDINGS_PER_FILE {
            break;
        }
        match call.name_lower.as_str() {
            "find_package" => handle_find_package(&call, &mut findings),
            "pkg_check_modules" => handle_pkg_check_modules(&call, false, &mut findings),
            "pkg_search_module" => handle_pkg_check_modules(&call, true, &mut findings),
            "target_link_libraries" => {
                handle_link_libraries(&call, 1, ctx, &mut findings);
            }
            "link_libraries" => {
                handle_link_libraries(&call, 0, ctx, &mut findings);
            }
            "find_library" => handle_find_item(
                &call,
                RequirementKind::Soname,
                BTreeSet::from([DependencyKind::Normal]),
                "find_library",
                &mut findings,
            ),
            "find_program" => handle_find_item(
                &call,
                RequirementKind::Tool,
                BTreeSet::from([DependencyKind::Build]),
                "find_program",
                &mut findings,
            ),
            "check_include_file" | "check_include_file_cxx" | "check_include_files" => {
                handle_check_include(&call, &mut findings);
            }
            _ => {}
        }
    }

    findings
}

fn handle_find_package(call: &CmakeCall, findings: &mut Vec<RawFinding>) {
    let Some(pkg_arg) = call.args.first() else {
        return;
    };
    let pkg = pkg_arg.text.trim();
    if contains_expansion(pkg) {
        return;
    }

    if pkg.eq_ignore_ascii_case("PkgConfig") {
        push_bounded(
            findings,
            RawFinding {
                start_line: call.start_line,
                end_line: call.end_line,
                kind: RequirementKind::Tool,
                name: "pkg-config".to_string(),
                version_req: None,
                dep_kinds: BTreeSet::from([DependencyKind::Build]),
                detail: "find_package(PkgConfig) in CMakeLists.txt".to_string(),
            },
        );
        return;
    }

    if pkg.eq_ignore_ascii_case("Threads") {
        push_bounded(
            findings,
            RawFinding {
                start_line: call.start_line,
                end_line: call.end_line,
                kind: RequirementKind::Soname,
                name: "pthread".to_string(),
                version_req: None,
                dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                detail: "find_package(Threads) in CMakeLists.txt".to_string(),
            },
        );
        return;
    }

    if !is_valid_dep_token(pkg) {
        return;
    }

    let exact = call
        .args
        .iter()
        .skip(1)
        .any(|a| a.text.eq_ignore_ascii_case("EXACT"));
    let version_req = call
        .args
        .get(1)
        .filter(|a| {
            a.text.chars().next().is_some_and(|ch| ch.is_ascii_digit())
                && !contains_expansion(&a.text)
        })
        .and_then(|ver| parse_version_spec(if exact { "=" } else { ">=" }, &ver.text));

    push_bounded(
        findings,
        RawFinding {
            start_line: call.start_line,
            end_line: call.end_line,
            kind: RequirementKind::Generic,
            name: pkg.to_string(),
            version_req,
            dep_kinds: BTreeSet::from([DependencyKind::Build, DependencyKind::Normal]),
            detail: format!("find_package({pkg}) in CMakeLists.txt"),
        },
    );
}

fn handle_pkg_check_modules(call: &CmakeCall, first_only: bool, findings: &mut Vec<RawFinding>) {
    if call.args.len() < 2 {
        return;
    }
    push_bounded(
        findings,
        RawFinding {
            start_line: call.start_line,
            end_line: call.end_line,
            kind: RequirementKind::Tool,
            name: "pkg-config".to_string(),
            version_req: None,
            dep_kinds: BTreeSet::from([DependencyKind::Build]),
            detail: format!("{}() in CMakeLists.txt", call.name_lower),
        },
    );

    const KEYWORDS: &[&str] = &[
        "REQUIRED",
        "QUIET",
        "NO_CMAKE_PATH",
        "NO_CMAKE_ENVIRONMENT_PATH",
        "IMPORTED_TARGET",
        "GLOBAL",
    ];

    let rest: Vec<&str> = call
        .args
        .iter()
        .skip(1)
        .map(|a| a.text.trim())
        .filter(|t| !t.is_empty() && !KEYWORDS.iter().any(|kw| t.eq_ignore_ascii_case(kw)))
        .collect();

    let specs = parse_pkg_module_tokens(&rest);
    for (module, version_req) in specs {
        push_bounded(
            findings,
            RawFinding {
                start_line: call.start_line,
                end_line: call.end_line,
                kind: RequirementKind::PkgConfig,
                name: module.clone(),
                version_req,
                dep_kinds: BTreeSet::from([DependencyKind::Build, DependencyKind::Normal]),
                detail: format!("{}({module}) in CMakeLists.txt", call.name_lower),
            },
        );
        if first_only {
            break;
        }
    }
}

fn parse_pkg_module_tokens(tokens: &[&str]) -> Vec<(String, Option<VersionConstraint>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if contains_expansion(tok) {
            i += 1;
            continue;
        }
        if i + 2 < tokens.len()
            && matches!(
                tokens[i + 1],
                ">=" | "<=" | "=" | "==" | ">" | "<" | ">>" | "<<"
            )
            && is_valid_pkg_config_module(tok)
        {
            let ver = if contains_expansion(tokens[i + 2]) {
                None
            } else {
                parse_version_spec(tokens[i + 1], tokens[i + 2])
            };
            out.push((tok.to_string(), ver));
            i += 3;
            continue;
        }
        for piece in tok.split_whitespace() {
            if let Some((module, req)) = split_pkg_spec(piece)
                && is_valid_pkg_config_module(&module)
            {
                out.push((module, req));
            }
        }
        i += 1;
    }
    out
}

fn handle_link_libraries(
    call: &CmakeCall,
    start_idx: usize,
    ctx: &CmakeContext,
    findings: &mut Vec<RawFinding>,
) {
    const KEYWORDS: &[&str] = &[
        "PUBLIC",
        "PRIVATE",
        "INTERFACE",
        "LINK_PUBLIC",
        "LINK_PRIVATE",
        "LINK_INTERFACE_LIBRARIES",
        "debug",
        "optimized",
        "general",
    ];

    for arg in call.args.iter().skip(start_idx) {
        let item = arg.text.trim();
        if item.is_empty()
            || contains_expansion(item)
            || KEYWORDS.iter().any(|kw| item.eq_ignore_ascii_case(kw))
            || ctx.in_tree_targets.contains(item)
        {
            continue;
        }

        if item.eq_ignore_ascii_case("Threads::Threads")
            || item == "-pthread"
            || item == "-lpthread"
        {
            push_bounded(
                findings,
                RawFinding {
                    start_line: call.start_line,
                    end_line: call.end_line,
                    kind: RequirementKind::Soname,
                    name: "pthread".to_string(),
                    version_req: None,
                    dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                    detail: format!("{}({item}) in CMakeLists.txt", call.name_lower),
                },
            );
            continue;
        }

        if let Some((ns, _target)) = item.split_once("::") {
            if ns.eq_ignore_ascii_case("PkgConfig")
                || ctx.in_tree_targets.contains(ns)
                || ctx
                    .declared_packages_lower
                    .contains(&ns.to_ascii_lowercase())
            {
                continue;
            }
            if is_valid_dep_token(ns) {
                push_bounded(
                    findings,
                    RawFinding {
                        start_line: call.start_line,
                        end_line: call.end_line,
                        kind: RequirementKind::Generic,
                        name: ns.to_string(),
                        version_req: None,
                        dep_kinds: BTreeSet::from([DependencyKind::Build, DependencyKind::Normal]),
                        detail: format!(
                            "{}({item}) imported target in CMakeLists.txt",
                            call.name_lower
                        ),
                    },
                );
            }
            continue;
        }

        if let Some(lib) = item.strip_prefix("-l") {
            let lib = lib.strip_prefix(':').unwrap_or(lib);
            if is_valid_dep_token(lib) && !ctx.in_tree_targets.contains(lib) {
                push_bounded(
                    findings,
                    RawFinding {
                        start_line: call.start_line,
                        end_line: call.end_line,
                        kind: RequirementKind::Soname,
                        name: lib.to_string(),
                        version_req: None,
                        dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                        detail: format!("{}({item}) in CMakeLists.txt", call.name_lower),
                    },
                );
            }
            continue;
        }

        if item.starts_with('-') || item.contains('/') || item.contains('\\') {
            continue;
        }

        let normalized = strip_lib_filename(item).unwrap_or(item);
        if is_valid_dep_token(normalized) && !ctx.in_tree_targets.contains(normalized) {
            push_bounded(
                findings,
                RawFinding {
                    start_line: call.start_line,
                    end_line: call.end_line,
                    kind: RequirementKind::Soname,
                    name: normalized.to_string(),
                    version_req: None,
                    dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                    detail: format!("{}({item}) in CMakeLists.txt", call.name_lower),
                },
            );
        }
    }
}

fn handle_find_item(
    call: &CmakeCall,
    kind: RequirementKind,
    dep_kinds: BTreeSet<DependencyKind>,
    fn_label: &str,
    findings: &mut Vec<RawFinding>,
) {
    if call.args.len() < 2 {
        return;
    }
    const STOP_WORDS: &[&str] = &[
        "NAMES",
        "HINTS",
        "PATHS",
        "PATH_SUFFIXES",
        "DOC",
        "NO_DEFAULT_PATH",
        "NO_PACKAGE_ROOT_PATH",
        "NO_CMAKE_PATH",
        "NO_CMAKE_ENVIRONMENT_PATH",
        "NO_SYSTEM_ENVIRONMENT_PATH",
        "NO_CMAKE_SYSTEM_PATH",
        "CMAKE_FIND_ROOT_PATH_BOTH",
        "ONLY_CMAKE_FIND_ROOT_PATH",
        "NO_CMAKE_FIND_ROOT_PATH",
        "REQUIRED",
        "NAMES_PER_DIR",
        "VALIDATOR",
        "REGISTRY_VIEW",
    ];

    let mut idx = 1;
    if call
        .args
        .get(1)
        .is_some_and(|a| a.text.eq_ignore_ascii_case("NAMES"))
    {
        idx = 2;
    }
    if let Some(candidate) = call.args.get(idx) {
        let raw = candidate.text.trim();
        if !STOP_WORDS.iter().any(|kw| raw.eq_ignore_ascii_case(kw)) && !contains_expansion(raw) {
            let name = if kind == RequirementKind::Soname {
                strip_lib_filename(raw).unwrap_or(raw)
            } else {
                raw
            };
            if is_valid_dep_token(name) {
                push_bounded(
                    findings,
                    RawFinding {
                        start_line: call.start_line,
                        end_line: call.end_line,
                        kind,
                        name: name.to_string(),
                        version_req: None,
                        dep_kinds,
                        detail: format!("{fn_label}({name}) in CMakeLists.txt"),
                    },
                );
            }
        }
    }
}

fn handle_check_include(call: &CmakeCall, findings: &mut Vec<RawFinding>) {
    let Some(first) = call.args.first() else {
        return;
    };
    if contains_expansion(&first.text) {
        return;
    }
    for part in first.text.split(';') {
        let hdr = part.trim();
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
                    detail: format!("{}({hdr}) in CMakeLists.txt", call.name_lower),
                },
            );
        }
    }
}

fn strip_lib_filename(item: &str) -> Option<&str> {
    let stem = item
        .strip_prefix("lib")
        .and_then(|rest| rest.strip_suffix(".so").or_else(|| rest.strip_suffix(".a")))?;
    (!stem.is_empty()).then_some(stem)
}

fn contains_expansion(text: &str) -> bool {
    text.contains("${") || text.contains("$<") || text.contains("$ENV{") || text.contains('@')
}

fn push_bounded(findings: &mut Vec<RawFinding>, item: RawFinding) {
    if findings.len() < MAX_FINDINGS_PER_FILE {
        findings.push(item);
    }
}

/// Parses CMake command invocations while skipping `#` line comments and
/// `#[[...]]` / `#=[...]=]` bracket comments and preserving 1-based line spans.
fn parse_cmake_calls(source: &str) -> Vec<CmakeCall> {
    let offsets = line_offsets(source);
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut calls = Vec::new();

    while i < len {
        skip_ws_and_comments(source, &mut i);
        if i >= len {
            break;
        }

        if is_ident_start(bytes[i]) {
            let ident_start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            let ident = &source[ident_start..i];
            skip_ws_and_comments(source, &mut i);
            if i < len && bytes[i] == b'(' {
                let start_line = line_at(&offsets, ident_start);
                i += 1; // consume '('
                let args = parse_arg_list(source, &mut i);
                let end_offset = i.saturating_sub(1).max(ident_start);
                let end_line = line_at(&offsets, end_offset);
                calls.push(CmakeCall {
                    name_lower: ident.to_ascii_lowercase(),
                    args,
                    start_line,
                    end_line,
                });
                continue;
            }
        } else {
            i += source[i..].chars().next().map_or(1, char::len_utf8);
        }
    }

    calls
}

fn parse_arg_list(source: &str, i: &mut usize) -> Vec<CmakeArg> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut args = Vec::new();
    let mut paren_depth: usize = 1;

    while *i < len && paren_depth > 0 {
        skip_ws_and_comments(source, i);
        if *i >= len {
            break;
        }
        match bytes[*i] {
            b')' => {
                *i += 1;
                paren_depth -= 1;
            }
            b'(' => {
                *i += 1;
                paren_depth += 1;
            }
            b'"' => {
                let text = read_quoted_arg(source, i);
                args.push(CmakeArg { text });
            }
            b'[' if bracket_open_eq_count(&bytes[*i..]).is_some() => {
                let text = read_bracket_arg(source, i);
                args.push(CmakeArg { text });
            }
            _ => {
                let text = read_unquoted_arg(source, i);
                if !text.is_empty() {
                    args.push(CmakeArg { text });
                }
            }
        }
    }

    args
}

fn skip_ws_and_comments(source: &str, i: &mut usize) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    while *i < len {
        let b = bytes[*i];
        if b.is_ascii_whitespace() || b == b';' {
            *i += 1;
            continue;
        }
        if b == b'#' {
            *i += 1;
            if *i < len && bytes[*i] == b'[' && bracket_open_eq_count(&bytes[*i..]).is_some() {
                let _ = read_bracket_arg(source, i);
            } else {
                while *i < len && bytes[*i] != b'\n' {
                    *i += 1;
                }
            }
            continue;
        }
        break;
    }
}

fn bracket_open_eq_count(slice: &[u8]) -> Option<usize> {
    if slice.first().copied() != Some(b'[') {
        return None;
    }
    let mut idx = 1;
    while idx < slice.len() && slice[idx] == b'=' {
        idx += 1;
    }
    (idx < slice.len() && slice[idx] == b'[').then_some(idx - 1)
}

fn read_bracket_arg(source: &str, i: &mut usize) -> String {
    let bytes = source.as_bytes();
    let Some(eq_count) = bracket_open_eq_count(&bytes[*i..]) else {
        *i += 1;
        return String::new();
    };
    *i += eq_count + 2; // '[' + '=' * eq_count + '['
    let content_start = *i;
    let len = bytes.len();
    while *i < len {
        if bytes[*i] == b']' {
            let mut ok = true;
            for k in 0..eq_count {
                if bytes.get(*i + 1 + k).copied() != Some(b'=') {
                    ok = false;
                    break;
                }
            }
            if ok && bytes.get(*i + 1 + eq_count).copied() == Some(b']') {
                let content = source[content_start..*i].to_string();
                *i += eq_count + 2;
                return content;
            }
        }
        *i += source[*i..].chars().next().map_or(1, char::len_utf8);
    }
    source[content_start..].to_string()
}

fn read_quoted_arg(source: &str, i: &mut usize) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    *i += 1; // skip opening '"'
    let mut out = String::new();
    while *i < len {
        let ch = source[*i..].chars().next().unwrap_or('\0');
        *i += ch.len_utf8();
        match ch {
            '"' => break,
            '\\' if *i < len => {
                let escaped = source[*i..].chars().next().unwrap_or('\0');
                *i += escaped.len_utf8();
                match escaped {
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

fn read_unquoted_arg(source: &str, i: &mut usize) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::new();
    while *i < len {
        let b = bytes[*i];
        if b.is_ascii_whitespace() || matches!(b, b'(' | b')' | b'#' | b'"' | b';') {
            break;
        }
        if b == b'\\' && *i + 1 < len {
            *i += 1;
            let escaped = source[*i..].chars().next().unwrap_or('\0');
            *i += escaped.len_utf8();
            out.push(escaped);
            continue;
        }
        let ch = source[*i..].chars().next().unwrap_or('\0');
        *i += ch.len_utf8();
        out.push(ch);
    }
    out
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_find_package_pkg_check_modules_and_filters_internal_and_duplicate_targets() {
        let cmake = r#"
#[[
  find_package(BogusInBracketComment REQUIRED)
]]
cmake_minimum_required(VERSION 3.20)
PROJECT(demo_cmake VERSION 2.4.1 LANGUAGES C)

# find_package(CommentedOut REQUIRED)
find_package(PkgConfig REQUIRED)
find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)
pkg_check_modules(ZLIB REQUIRED IMPORTED_TARGET zlib>=1.2.11 libcurl >= 7.80)

add_library(internal_helper STATIC src/helper.c)
add_executable(app src/main.c)
target_link_libraries(
    app
    PRIVATE
    internal_helper
    PkgConfig::ZLIB
    OpenSSL::SSL
    UnfoundsPkg::Lib
    Threads::Threads
    m
    -ldl
)
"#;
        let mut ctx = CmakeContext::default();
        let proj = collect_targets_and_project(cmake, &mut ctx);
        assert_eq!(proj.name.as_deref(), Some("demo_cmake"));
        assert_eq!(proj.version.as_deref(), Some("2.4.1"));
        assert!(ctx.in_tree_targets.contains("internal_helper"));
        assert!(ctx.in_tree_targets.contains("app"));

        let findings = scan_cmake(cmake, &ctx);
        assert!(
            !findings
                .iter()
                .any(|f| f.name.contains("Comment") || f.name == "internal_helper")
        );
        // `OpenSSL` was declared by `find_package(OpenSSL 3.0)` so `OpenSSL::SSL`
        // does not emit a duplicate unversioned `OpenSSL` finding.
        let openssl_findings: Vec<_> = findings.iter().filter(|f| f.name == "OpenSSL").collect();
        assert_eq!(openssl_findings.len(), 1);
        assert_eq!(
            openssl_findings[0]
                .version_req
                .as_ref()
                .map(VersionConstraint::requirement_text)
                .as_deref(),
            Some(">= 3.0")
        );
        // `UnfoundsPkg::Lib` had no `find_package`, so its namespace is emitted.
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Generic && f.name == "UnfoundsPkg")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Tool && f.name == "pkg-config")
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
                && f.name == "libcurl"
                && f.version_req
                    .as_ref()
                    .map(VersionConstraint::requirement_text)
                    .as_deref()
                    == Some(">= 7.80")
        }));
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
                .any(|f| f.kind == RequirementKind::Soname && f.name == "dl")
        );
    }
}
