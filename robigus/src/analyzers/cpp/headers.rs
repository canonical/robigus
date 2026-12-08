//! `#include <...>` system-header scanning for the `cpp` analyzer
//! (spec §8.2; WP-3.2).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use std::sync::LazyLock;

use regex::Regex;

use super::{MAX_FINDINGS_PER_FILE, RawFinding, is_valid_header_path, line_at, line_offsets};
use crate::model::{DependencyKind, RequirementKind};

/// Maximum number of distinct source files recorded as evidence locations for a
/// single `#include <...>` header across one analyzed root.
pub(super) const MAX_LOCATIONS_PER_HEADER: usize = 16;

static SYSTEM_INCLUDE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*#[ \t]*(include(?:_next)?)[ \t]*<[ \t]*([^>\r\n]+?)[ \t]*>")
        .expect("static regex is valid")
});

/// True when `path` has a C, C++, or preprocessed-assembly file extension that
/// may contain `#include <...>` preprocessor directives.
pub(super) fn is_header_scannable_source(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    if ext == "S" {
        return true;
    }
    if ext == "s" {
        return false;
    }
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "c" | "h"
            | "cc"
            | "cpp"
            | "cxx"
            | "c++"
            | "hh"
            | "hpp"
            | "hxx"
            | "h++"
            | "inl"
            | "inc"
            | "ipp"
    )
}

/// True when `path` is an in-tree C/C++ header file (`.h`, `.hpp`, etc.).
pub(super) fn is_header_file_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "h" | "hh" | "hpp" | "hxx" | "h++" | "inl" | "inc" | "ipp"
    )
}

/// Records normalized `/` suffixes by which an in-tree header `rel_to_pkg` may
/// be included with `#include <...>` via `-I.` or `-I.../include`.
pub(super) fn collect_in_tree_header_spellings(rel_to_pkg: &Path, out: &mut BTreeSet<String>) {
    let segments: Vec<String> = rel_to_pkg
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str().map(str::to_owned),
            _ => None,
        })
        .collect();
    if segments.is_empty() {
        return;
    }
    // Full package-relative spelling (`-I.`).
    out.insert(segments.join("/"));
    // Any suffix immediately following an `include` or `inc` directory (`-Iinclude`, `-Inative/include`).
    for (idx, seg) in segments.iter().enumerate() {
        if matches!(seg.to_ascii_lowercase().as_str(), "include" | "inc")
            && idx + 1 < segments.len()
        {
            out.insert(segments[idx + 1..].join("/"));
        }
    }
}

/// Scans C/C++/preprocessed-assembly `source` text for `#include <...>` and
/// `#include_next <...>` directives without filtering in-tree headers (used by
/// the standalone [`crate::analyzers::scan_headers`] helper).
pub(super) fn scan_system_includes(source: &str) -> Vec<RawFinding> {
    scan_system_includes_filtered(source, &BTreeSet::new())
}

/// Like [`scan_system_includes`], skipping plain `#include <...>` directives
/// that resolve to an in-tree header in `in_tree_headers` while always retaining
/// `#include_next <...>` wrapper directives.
pub(super) fn scan_system_includes_filtered(
    source: &str,
    in_tree_headers: &BTreeSet<String>,
) -> Vec<RawFinding> {
    let stripped = strip_c_comments_and_strings(source);
    let offsets = line_offsets(&stripped);
    let mut by_header: BTreeMap<String, RawFinding> = BTreeMap::new();

    for cap in SYSTEM_INCLUDE_RE.captures_iter(&stripped) {
        if by_header.len() >= MAX_FINDINGS_PER_FILE {
            break;
        }
        let (Some(whole), Some(dir_match), Some(hdr_match)) = (cap.get(0), cap.get(1), cap.get(2))
        else {
            continue;
        };
        let directive = dir_match.as_str();
        let raw_hdr = hdr_match.as_str().trim();
        if !is_valid_header_path(raw_hdr) {
            continue;
        }
        if directive == "include" && in_tree_headers.contains(raw_hdr) {
            continue;
        }
        let line = line_at(&offsets, whole.start());
        by_header
            .entry(raw_hdr.to_string())
            .and_modify(|existing| {
                if line < existing.start_line {
                    existing.start_line = line;
                    existing.end_line = line;
                    existing.detail = format!("#{directive} <{raw_hdr}>");
                }
            })
            .or_insert_with(|| RawFinding {
                start_line: line,
                end_line: line,
                kind: RequirementKind::Header,
                name: raw_hdr.to_string(),
                version_req: None,
                dep_kinds: BTreeSet::from([DependencyKind::Build]),
                detail: format!("#{directive} <{raw_hdr}>"),
            });
    }

    by_header.into_values().collect()
}

/// Blanks out `// ...` comments, `/* ... */` block comments, and `"..."` / `'...'`
/// string/character literal contents with spaces while preserving every `\n`.
fn strip_c_comments_and_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            out.push_str("  ");
            i += 2;
            while i < len {
                if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'\n') {
                    out.push(' ');
                    out.push('\n');
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\\'
                    && bytes.get(i + 1) == Some(&b'\r')
                    && bytes.get(i + 2) == Some(&b'\n')
                {
                    out.push_str(" \r\n");
                    i += 3;
                    continue;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                    break;
                }
                out.push(' ');
                i += source[i..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }

        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push_str("  ");
            i += 2;
            while i < len {
                if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    out.push_str("  ");
                    i += 2;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                } else {
                    out.push(' ');
                    i += source[i..].chars().next().map_or(1, char::len_utf8);
                }
            }
            continue;
        }

        if b == b'"' || b == b'\'' {
            let quote = b;
            out.push(quote as char);
            i += 1;
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    out.push(' ');
                    i += 1;
                    if bytes[i] == b'\n' {
                        out.push('\n');
                        i += 1;
                    } else {
                        out.push(' ');
                        i += source[i..].chars().next().map_or(1, char::len_utf8);
                    }
                    continue;
                }
                if bytes[i] == quote {
                    out.push(quote as char);
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                    break;
                }
                out.push(' ');
                i += source[i..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }

        let ch = source[i..].chars().next().unwrap_or('\0');
        i += ch.len_utf8();
        out.push(ch);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_angle_includes_filters_in_tree_headers_and_retains_include_next() {
        let mut in_tree = BTreeSet::new();
        collect_in_tree_header_spellings(Path::new("native/include/shim.h"), &mut in_tree);
        collect_in_tree_header_spellings(Path::new("include/zlib.h"), &mut in_tree);

        let c_src = r#"
/*
 * #include <commented_block.h>
 */
// #include <commented_line.h>
#include "local_header.h"
#include <shim.h>
#include_next <zlib.h>
#  include <openssl/ssl.h>
#include <stdint.h>
const char *s = "\n#include <inside_string.h>\n";
"#;
        let findings = scan_system_includes_filtered(c_src, &in_tree);
        let names: Vec<&str> = findings.iter().map(|f| f.name.as_str()).collect();
        // `shim.h` was skipped as in-tree; `#include_next <zlib.h>` was retained!
        assert_eq!(names, vec!["openssl/ssl.h", "stdint.h", "zlib.h"]);
    }
}
