//! Static Make (`GNUmakefile`, `makefile`, `Makefile`) strategy for the `cpp`
//! analyzer (spec §7.3, §8.2; WP-3.1).

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    MAX_FINDINGS_PER_FILE, RawFinding, is_valid_dep_token, is_valid_pkg_config_module,
    parse_version_spec, split_pkg_spec,
};
use crate::model::{DependencyKind, RequirementKind, VersionConstraint};

static LINK_FLAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[\s='`(,;])-l:?([A-Za-z0-9_+.-]+)").expect("static regex is valid")
});

static PTHREAD_FLAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[\s='`(,;])-pthread(?:\s|$|[)'`,;])").expect("static regex is valid")
});

static PKG_CONFIG_CMD_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[\s(`=;])(?:pkg-config|\$\(PKG_CONFIG\)|\$\{PKG_CONFIG\})\s+([^\r\n`)]+)")
        .expect("static regex is valid")
});

static LOCAL_LIB_TARGET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:[\w./-]+/)?lib([A-Za-z0-9_+.-]+)\.(?:a|so(?:\.[0-9]+)*)\s*:")
        .expect("static regex is valid")
});

static LINKER_VAR_ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:export\s+|override\s+)*(?:[A-Za-z0-9_]*_)?(?:LDLIBS|LDFLAGS|LIBS|LDADD|LIBADD)\s*(?:\+|:|\?|!)?=",
    )
    .expect("static regex is valid")
});

static COMPILER_DRIVER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|[\s;|&`(])(?:\$\((?:CC|CXX|LD|LINK|FC)\)|\$\{(?:CC|CXX|LD|LINK|FC)\}|(?:[A-Za-z0-9_.-]+-)?(?:gcc|g\+\+|clang|clang\+\+|cc|c\+\+|ld|lld|libtool)\b)",
    )
    .expect("static regex is valid")
});

/// Scans a `Makefile` / `GNUmakefile` / `makefile` for `-l` link flags and
/// `pkg-config` invocations.
pub(super) fn scan_makefile(source: &str, filename: &str) -> Vec<RawFinding> {
    scan_shell_or_make_lines(source, filename)
}

pub(super) fn scan_shell_or_make_lines(source: &str, label: &str) -> Vec<RawFinding> {
    let logical_lines = join_logical_lines(source);
    let mut local_libs = BTreeSet::new();
    for (_, _, text) in &logical_lines {
        if let Some(cap) = LOCAL_LIB_TARGET_RE.captures(text)
            && let Some(m) = cap.get(1)
        {
            local_libs.insert(m.as_str().to_string());
        }
    }

    let mut findings = Vec::new();
    for (start_line, end_line, line) in logical_lines {
        if findings.len() >= MAX_FINDINGS_PER_FILE {
            break;
        }

        for cap in PKG_CONFIG_CMD_RE.captures_iter(&line) {
            let Some(args_match) = cap.get(1) else {
                continue;
            };
            let parsed_mods = parse_pkg_config_cli_args(args_match.as_str());
            push_bounded(
                &mut findings,
                RawFinding {
                    start_line,
                    end_line,
                    kind: RequirementKind::Tool,
                    name: "pkg-config".to_string(),
                    version_req: None,
                    dep_kinds: BTreeSet::from([DependencyKind::Build]),
                    detail: format!("pkg-config invocation in {label}"),
                },
            );
            for (module, version_req) in parsed_mods {
                push_bounded(
                    &mut findings,
                    RawFinding {
                        start_line,
                        end_line,
                        kind: RequirementKind::PkgConfig,
                        name: module.clone(),
                        version_req,
                        dep_kinds: BTreeSet::from([DependencyKind::Build, DependencyKind::Normal]),
                        detail: format!("pkg-config module '{module}' in {label}"),
                    },
                );
            }
        }

        // Only scan `-l<lib>` / `-pthread` on linker variable assignments or
        // compiler/linker command segments so shell utilities like `ls -la`,
        // `grep -lr`, or `wc -l` never produce false-positive sonames.
        for segment in link_candidate_segments(&line) {
            for cap in LINK_FLAG_RE.captures_iter(segment) {
                let Some(lib_match) = cap.get(1) else {
                    continue;
                };
                let after = &segment[lib_match.end()..];
                if after.starts_with('$') {
                    continue;
                }
                let raw_lib = lib_match.as_str();
                // Autoconf's own generic boilerplate tests `-lc`; ignore bare `c`
                // inside standalone `configure` scripts unless explicitly linked in Make.
                if label == "configure" && raw_lib == "c" {
                    continue;
                }
                let lib = strip_lib_filename(raw_lib).unwrap_or(raw_lib);
                if is_valid_dep_token(lib) && !local_libs.contains(lib) {
                    push_bounded(
                        &mut findings,
                        RawFinding {
                            start_line,
                            end_line,
                            kind: RequirementKind::Soname,
                            name: lib.to_string(),
                            version_req: None,
                            dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                            detail: format!("-l{raw_lib} link flag in {label}"),
                        },
                    );
                }
            }

            if PTHREAD_FLAG_RE.is_match(segment) {
                push_bounded(
                    &mut findings,
                    RawFinding {
                        start_line,
                        end_line,
                        kind: RequirementKind::Soname,
                        name: "pthread".to_string(),
                        version_req: None,
                        dep_kinds: BTreeSet::from([DependencyKind::Normal]),
                        detail: format!("-pthread flag in {label}"),
                    },
                );
            }
        }
    }

    findings
}

/// Returns slices of `line` that occur in a linker variable assignment or a
/// compiler/linker command invocation, excluding non-linker shell utilities
/// (`ls -la`, `grep -lr`, `wc -l`, `ulimit -l`, etc.).
fn link_candidate_segments(line: &str) -> Vec<&str> {
    if LINKER_VAR_ASSIGN_RE.is_match(line) {
        return vec![line];
    }

    let mut out = Vec::new();
    for seg in line.split([';', '|']) {
        for sub in seg.split("&&") {
            let trimmed = sub.trim_start_matches(['\t', ' ', '@', '-']);
            if trimmed.is_empty() || starts_with_non_linker_utility(trimmed) {
                continue;
            }
            if COMPILER_DRIVER_RE.is_match(trimmed)
                || LINKER_VAR_ASSIGN_RE.is_match(trimmed)
                || trimmed.contains("-Wl,")
                || trimmed.contains("-shared")
            {
                out.push(trimmed);
            }
        }
    }
    out
}

fn starts_with_non_linker_utility(cmd: &str) -> bool {
    let Some(first) = cmd.split_whitespace().next() else {
        return false;
    };
    let base = first.rsplit('/').next().unwrap_or(first);
    matches!(
        base,
        "ls" | "grep"
            | "egrep"
            | "fgrep"
            | "rg"
            | "find"
            | "sed"
            | "awk"
            | "wc"
            | "head"
            | "tail"
            | "sort"
            | "cut"
            | "tr"
            | "chmod"
            | "chown"
            | "cp"
            | "mv"
            | "rm"
            | "ln"
            | "mkdir"
            | "rmdir"
            | "install"
            | "tar"
            | "gzip"
            | "xz"
            | "git"
            | "echo"
            | "printf"
            | "test"
            | "ulimit"
            | "uname"
            | "date"
            | "cat"
            | "touch"
    )
}

fn strip_lib_filename(item: &str) -> Option<&str> {
    let stem = item
        .strip_prefix("lib")
        .and_then(|rest| rest.strip_suffix(".so").or_else(|| rest.strip_suffix(".a")))?;
    (!stem.is_empty()).then_some(stem)
}

fn parse_pkg_config_cli_args(raw_args: &str) -> Vec<(String, Option<VersionConstraint>)> {
    let truncated = raw_args
        .split([';', '|'])
        .next()
        .unwrap_or(raw_args)
        .split("&&")
        .next()
        .unwrap_or(raw_args)
        .split("2>")
        .next()
        .unwrap_or(raw_args);

    let tokens = split_shell_words(truncated);
    let mut out = Vec::new();
    let mut pending_version: Option<(&str, String)> = None;
    let mut i = 0;

    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok.contains('$') || tok.contains('@') {
            i += 1;
            continue;
        }
        if let Some(ver) = tok.strip_prefix("--atleast-version=") {
            pending_version = Some((">=", ver.to_string()));
            i += 1;
            continue;
        }
        if let Some(ver) = tok.strip_prefix("--exact-version=") {
            pending_version = Some(("=", ver.to_string()));
            i += 1;
            continue;
        }
        if let Some(ver) = tok.strip_prefix("--max-version=") {
            pending_version = Some(("<=", ver.to_string()));
            i += 1;
            continue;
        }
        if matches!(
            tok,
            "--atleast-version" | "--exact-version" | "--max-version"
        ) && let Some(ver) = tokens.get(i + 1)
        {
            let op = match tok {
                "--atleast-version" => ">=",
                "--exact-version" => "=",
                _ => "<=",
            };
            pending_version = Some((op, ver.clone()));
            i += 2;
            continue;
        }
        if matches!(
            tok,
            "--variable" | "--define-variable" | "--with-path" | "--atleast-pkgconfig-version"
        ) {
            i += 2;
            continue;
        }
        if tok == "--" {
            i += 1;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }

        if i + 2 < tokens.len()
            && matches!(
                tokens[i + 1].as_str(),
                ">=" | "<=" | "=" | "==" | ">" | "<" | ">>" | "<<"
            )
            && is_valid_pkg_config_module(tok)
        {
            let req = parse_version_spec(&tokens[i + 1], &tokens[i + 2]);
            out.push((tok.to_string(), req));
            pending_version = None;
            i += 3;
            continue;
        }

        let sub_tokens: Vec<&str> = tok.split_whitespace().collect();
        if sub_tokens.len() >= 3
            && matches!(
                sub_tokens[1],
                ">=" | "<=" | "=" | "==" | ">" | "<" | ">>" | "<<"
            )
            && is_valid_pkg_config_module(sub_tokens[0])
        {
            let req = parse_version_spec(sub_tokens[1], sub_tokens[2]);
            out.push((sub_tokens[0].to_string(), req));
            pending_version = None;
            i += 1;
            continue;
        }

        for piece in sub_tokens {
            if let Some((module, inline_req)) = split_pkg_spec(piece)
                && is_valid_pkg_config_module(&module)
            {
                let req = inline_req.or_else(|| {
                    pending_version
                        .take()
                        .and_then(|(op, ver)| parse_version_spec(op, &ver))
                });
                out.push((module, req));
            }
        }
        i += 1;
    }

    out
}

fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut chars = input.chars().peekable();
    let mut quote: Option<char> = None;

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if ch == '\\' && q == '"' {
                if let Some(esc) = chars.next() {
                    cur.push(esc);
                }
            } else {
                cur.push(ch);
            }
            continue;
        }

        match ch {
            '\'' | '"' => quote = Some(ch),
            '\\' => {
                if let Some(esc) = chars.next() {
                    cur.push(esc);
                }
            }
            c if c.is_ascii_whitespace() => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            other => cur.push(other),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Strips unescaped `# ...` comments per physical line and joins trailing `\`
/// continuations, returning `(start_line, end_line, joined_text)` (1-based).
fn join_logical_lines(source: &str) -> Vec<(u64, u64, String)> {
    let raw_lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut idx = 0usize;

    while idx < raw_lines.len() {
        let start_line = (idx + 1) as u64;
        let mut combined = String::new();
        let end_line: u64;

        loop {
            let stripped = strip_make_comment(raw_lines[idx]);
            let clean = stripped.trim_end();
            if let Some(without_slash) = clean.strip_suffix('\\') {
                combined.push_str(without_slash);
                combined.push(' ');
                idx += 1;
                if idx >= raw_lines.len() {
                    end_line = idx as u64;
                    break;
                }
            } else {
                combined.push_str(clean);
                end_line = (idx + 1) as u64;
                idx += 1;
                break;
            }
        }

        if !combined.trim().is_empty() {
            out.push((start_line, end_line, combined));
        }
    }

    out
}

fn strip_make_comment(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut quote: Option<char> = None;

    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            out.push(ch);
            if ch == '\\' && q == '"' {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => {
                quote = Some(ch);
                out.push(ch);
            }
            '\\' => {
                if chars.peek().copied() == Some('#') {
                    let _ = chars.next();
                    out.push('#');
                } else {
                    out.push('\\');
                    if let Some(esc) = chars.next() {
                        out.push(esc);
                    }
                }
            }
            '#' => break,
            other => out.push(other),
        }
    }

    out
}

fn push_bounded(findings: &mut Vec<RawFinding>, item: RawFinding) {
    if findings.len() < MAX_FINDINGS_PER_FILE {
        findings.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_make_link_flags_ignores_shell_utilities_and_parses_pkg_config() {
        let makefile = r#"
# LDLIBS = -lcommented
PKG_CONFIG ?= pkg-config
CFLAGS := $(shell $(PKG_CONFIG) --cflags 'zlib >= 1.2' libpng16 evil.pc)
LDFLAGS := `pkg-config --atleast-version=3.0 --libs openssl`
LDLIBS = -lm \
         -ldl \
         -l$(DYNAMIC_VAR) \
         -linternal_util -pthread

libinternal_util.a: util.o
	ar rcs $@ $^

check-files:
	ls -la src/
	grep -lr "TODO" src/ | wc -l

app: main.o libinternal_util.a
	$(CC) $(CFLAGS) -o $@ main.o $(LDFLAGS) $(LDLIBS) -llzma
"#;
        let findings = scan_makefile(makefile, "Makefile");
        assert!(!findings.iter().any(|f| {
            matches!(
                f.name.as_str(),
                "commented" | "internal_util" | "a" | "r" | "evil.pc"
            ) || f.name.contains('$')
        }));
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
                    == Some(">= 1.2")
        }));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::PkgConfig && f.name == "libpng16")
        );
        assert!(findings.iter().any(|f| {
            f.kind == RequirementKind::PkgConfig
                && f.name == "openssl"
                && f.version_req
                    .as_ref()
                    .map(VersionConstraint::requirement_text)
                    .as_deref()
                    == Some(">= 3.0")
        }));
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Soname && f.name == "m" && f.start_line == 6)
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Soname && f.name == "dl")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Soname && f.name == "lzma")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.kind == RequirementKind::Soname && f.name == "pthread")
        );
    }
}
