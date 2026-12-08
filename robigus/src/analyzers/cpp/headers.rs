//! `#include <...>` system-header scanning for the `cpp` analyzer
//! (spec §8.2; WP-3.2).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::{MAX_FINDINGS_PER_FILE, RawFinding, is_valid_header_path, line_at, line_offsets};
use crate::model::{DependencyKind, RequirementKind};

/// Maximum number of distinct source files recorded as evidence locations for a
/// single `#include <...>` header across one analyzed root.
pub(super) const MAX_LOCATIONS_PER_HEADER: usize = 16;

static SYSTEM_INCLUDE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*#[ \t]*include(?:_next)?[ \t]*<[ \t]*([^>\r\n]+?)[ \t]*>")
        .expect("static regex is valid")
});

/// True when `path` has a C, C++, or preprocessed-assembly file extension that
/// may contain `#include <...>` preprocessor directives.
pub(super) fn is_header_scannable_source(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    // Uppercase `.S` is preprocessed by `cc`, whereas lowercase `.s` is raw
    // assembler input.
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

/// Scans C/C++/preprocessed-assembly `source` text for `#include <...>` and
/// `#include_next <...>` directives, stripping `//` and `/* ... */` comments
/// and string/character literals while preserving 1-based line numbers.
///
/// Deduplicates repeated includes of the same header within the file, keeping
/// the earliest occurrence.
pub(super) fn scan_system_includes(source: &str) -> Vec<RawFinding> {
    let stripped = strip_c_comments_and_strings(source);
    let offsets = line_offsets(&stripped);
    let mut by_header: BTreeMap<String, RawFinding> = BTreeMap::new();

    for cap in SYSTEM_INCLUDE_RE.captures_iter(&stripped) {
        if by_header.len() >= MAX_FINDINGS_PER_FILE {
            break;
        }
        let (Some(whole), Some(hdr_match)) = (cap.get(0), cap.get(1)) else {
            continue;
        };
        let raw_hdr = hdr_match.as_str().trim();
        if !is_valid_header_path(raw_hdr) {
            continue;
        }
        let line = line_at(&offsets, whole.start());
        by_header
            .entry(raw_hdr.to_string())
            .and_modify(|existing| {
                if line < existing.start_line {
                    existing.start_line = line;
                    existing.end_line = line;
                }
            })
            .or_insert_with(|| RawFinding {
                start_line: line,
                end_line: line,
                kind: RequirementKind::Header,
                name: raw_hdr.to_string(),
                version_req: None,
                dep_kinds: BTreeSet::from([DependencyKind::Build]),
                detail: format!("#include <{raw_hdr}>"),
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
        // Line comment `// ...` (including backslash-continued lines).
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

        // Block comment `/* ... */`.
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

        // String or char literal — blank interior so `#include <fake.h>` inside a
        // multiline C string literal cannot misfire, EXCEPT on an `#include "..."`
        // directive line (which uses `"` rather than `<` anyway).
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
    fn scans_angle_includes_ignores_quotes_and_comments_and_deduplicates() {
        let c_src = r#"
/*
 * #include <commented_block.h>
 */
// #include <commented_line.h>
#include "local_header.h"
#include <zlib.h>
#  include <openssl/ssl.h>
#include_next <stdint.h>
#include <zlib.h>
const char *s = "\n#include <inside_string.h>\n";
"#;
        let findings = scan_system_includes(c_src);
        let names: Vec<&str> = findings.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec!["openssl/ssl.h", "stdint.h", "zlib.h"]);

        let zlib = findings.iter().find(|f| f.name == "zlib.h").unwrap();
        assert_eq!(zlib.start_line, 7);
        assert_eq!(zlib.end_line, 7);
    }
}
