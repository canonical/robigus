//! Construct/AST-level anchor verification, no-code-reproduction checks, and
//! prompt secret scrubbing for LLM sub-agents (spec §7.6, §17; WP-3.6).

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::analyzers::cpp::is_valid_pkg_config_module;
use crate::model::{RequirementKind, SourceLocation};
use crate::registry::validate_crate_name;

use super::{SubagentClaim, SubagentResponse};

/// Maximum number of lines a single LLM claim anchor may span.
pub const MAX_ANCHOR_SPAN_LINES: u64 = 64;
/// Maximum number of identifiers a single claim may attach.
pub const MAX_CLAIM_IDENTIFIERS: usize = 16;
/// Maximum number of claims accepted in one sub-agent response.
pub const MAX_RESPONSE_CLAIMS: usize = 64;
/// Maximum summary length (in Unicode scalar values) permitted per claim.
pub const MAX_SUMMARY_CHARS: usize = 320;
/// Minimum whitespace-normalized verbatim overlap (in characters) with a
/// source file that triggers a no-code-reproduction rejection.
pub const MIN_VERBATIM_QUOTE_CHARS: usize = 80;

/// Syntactic construct family expected at an anchored source span (spec §7.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorConstruct {
    /// CMake dependency/build command invocation (`find_package`,
    /// `pkg_check_modules`, `target_link_libraries`, etc.).
    CmakeCall,
    /// Meson dependency/build call (`dependency()`, `find_library()`,
    /// `find_program()`, `has_header()`, `subproject()`).
    MesonCall,
    /// Autoconf/Automake macro (`PKG_CHECK_MODULES`, `AC_CHECK_LIB`,
    /// `AC_CHECK_HEADER`, `AC_CHECK_PROG`, etc.) or configure probe command.
    AutoconfMacro,
    /// Makefile link/flag variable assignment (`LDLIBS`, `LIBS`, `CFLAGS`,
    /// `PKG_CONFIG*`) or recipe build command.
    MakeConstruct,
    /// C/C++ `#include <...>` / `#include "..."` directive or `dlopen(...)` call.
    CIncludeOrDlopen,
    /// Parsed TOML dependency entry or `package.links` key in `Cargo.toml`.
    CargoTomlEntry,
    /// Rust build-script call/macro (`pkg_config::...`, `cc::Build`,
    /// `println!("cargo:...")`) or `#[link(...)]` / `extern crate` / `use` item.
    RustConstruct,
    /// Structured documentation item (list item, table row, build command
    /// block, or paragraph inside a build/dependency/install section).
    DocSectionItem,
}

impl AnchorConstruct {
    /// Stable snake_case identifier for diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CmakeCall => "cmake_call",
            Self::MesonCall => "meson_call",
            Self::AutoconfMacro => "autoconf_macro",
            Self::MakeConstruct => "make_construct",
            Self::CIncludeOrDlopen => "c_include_or_dlopen",
            Self::CargoTomlEntry => "cargo_toml_entry",
            Self::RustConstruct => "rust_construct",
            Self::DocSectionItem => "doc_section_item",
        }
    }
}

/// Reason a single [`SubagentClaim`] failed §7.6 anchor verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{path}:{start_line}-{end_line}: {reason}")]
pub struct AnchorVerificationError {
    /// Claimed relative path.
    pub path: String,
    /// Claimed 1-based start line.
    pub start_line: u64,
    /// Claimed 1-based end line.
    pub end_line: u64,
    /// Specific construct, line-span, identifier, or file-read failure.
    pub reason: String,
}

impl AnchorVerificationError {
    fn new(claim: &SubagentClaim, reason: impl Into<String>) -> Self {
        Self {
            path: claim.path.to_string_lossy().into_owned(),
            start_line: claim.start_line,
            end_line: claim.end_line,
            reason: reason.into(),
        }
    }
}

/// Reason an entire [`SubagentResponse`] violated the §7.6 no-code-reproduction
/// constraint.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("no-code-reproduction violation: {reason}")]
pub struct NoCodeReproductionError {
    /// Explanation of the rejected verbatim quote or oversized block.
    pub reason: String,
}

#[derive(Debug, Clone)]
struct ParsedSpan {
    start_line: u64,
    end_line: u64,
    live_text: String,
}

/// Checks an entire [`SubagentResponse`] against the §7.6 no-code-reproduction
/// rule, rejecting responses that include fenced code blocks, multi-line code
/// dumps, oversized summaries, or verbatim source excerpts.
pub fn check_no_code_reproduction(
    root_dir: &Path,
    response: &SubagentResponse,
    max_file_bytes: u64,
) -> Result<(), NoCodeReproductionError> {
    if response.claims.len() > MAX_RESPONSE_CLAIMS {
        return Err(NoCodeReproductionError {
            reason: format!(
                "response contains {} claims (limit {MAX_RESPONSE_CLAIMS})",
                response.claims.len()
            ),
        });
    }

    for claim in &response.claims {
        let trimmed = claim.summary.trim();
        if trimmed.is_empty() {
            return Err(NoCodeReproductionError {
                reason: format!(
                    "claim for '{}' has an empty summary; sub-agents must summarize logic in prose",
                    claim.requirement_name
                ),
            });
        }
        let char_count = trimmed.chars().count();
        if char_count > MAX_SUMMARY_CHARS {
            return Err(NoCodeReproductionError {
                reason: format!(
                    "claim summary for '{}' is {char_count} chars (limit {MAX_SUMMARY_CHARS})",
                    claim.requirement_name
                ),
            });
        }
        if trimmed.contains("```") || trimmed.contains("~~~") {
            return Err(NoCodeReproductionError {
                reason: format!(
                    "claim summary for '{}' contains a fenced code block",
                    claim.requirement_name
                ),
            });
        }
        let non_empty_lines = trimmed.lines().filter(|l| !l.trim().is_empty()).count();
        if non_empty_lines > 2 {
            return Err(NoCodeReproductionError {
                reason: format!(
                    "claim summary for '{}' spans {non_empty_lines} lines (limit 2)",
                    claim.requirement_name
                ),
            });
        }

        if let Ok(source_text) = read_regular_utf8_nofollow(root_dir, &claim.path, max_file_bytes)
            && contains_verbatim_source_quote(trimmed, &source_text)
        {
            return Err(NoCodeReproductionError {
                reason: format!(
                    "claim summary for '{}' reproduces verbatim source text from '{}'",
                    claim.requirement_name,
                    claim.path.display()
                ),
            });
        }
    }

    Ok(())
}

fn contains_verbatim_source_quote(summary: &str, source_text: &str) -> bool {
    let norm_summary = collapse_ws(summary);
    let norm_source = collapse_ws(source_text);

    // 1. Any contiguous >= 80-char whitespace-normalized excerpt copied from the file
    //    (computed in O(N + M) via a HashSet of summary windows and one linear pass
    //    over `norm_source`'s char offsets).
    let summary_offsets: Vec<usize> = norm_summary
        .char_indices()
        .map(|(i, _)| i)
        .chain(std::iter::once(norm_summary.len()))
        .collect();
    if summary_offsets.len().saturating_sub(1) >= MIN_VERBATIM_QUOTE_CHARS {
        let mut summary_windows = std::collections::HashSet::with_capacity(
            summary_offsets.len() - MIN_VERBATIM_QUOTE_CHARS,
        );
        for i in 0..=(summary_offsets.len() - 1 - MIN_VERBATIM_QUOTE_CHARS) {
            let start = summary_offsets[i];
            let end = summary_offsets[i + MIN_VERBATIM_QUOTE_CHARS];
            summary_windows.insert(&norm_summary[start..end]);
        }
        let source_offsets: Vec<usize> = norm_source
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(norm_source.len()))
            .collect();
        if source_offsets.len().saturating_sub(1) >= MIN_VERBATIM_QUOTE_CHARS {
            for i in 0..=(source_offsets.len() - 1 - MIN_VERBATIM_QUOTE_CHARS) {
                let start = source_offsets[i];
                let end = source_offsets[i + MIN_VERBATIM_QUOTE_CHARS];
                if summary_windows.contains(&norm_source[start..end]) {
                    return true;
                }
            }
        }
    }

    // 2. Two or more consecutive non-empty source lines copied verbatim totaling >= 40 non-ws chars.
    let src_lines: Vec<&str> = source_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    for pair in src_lines.windows(2) {
        let non_ws_len: usize = pair
            .iter()
            .map(|l| l.chars().filter(|c| !c.is_whitespace()).count())
            .sum();
        if non_ws_len >= 40 {
            let joined = collapse_ws(&format!("{} {}", pair[0], pair[1]));
            if !joined.is_empty() && norm_summary.contains(&joined) {
                return true;
            }
        }
    }

    false
}

fn collapse_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Verifies a single [`SubagentClaim`] against `root_dir` at both the line
/// level and the syntactic construct/AST level (spec §7.6).
pub fn verify_claim_anchor(
    root_dir: &Path,
    claim: &SubagentClaim,
    max_file_bytes: u64,
) -> Result<SourceLocation, AnchorVerificationError> {
    validate_claim_fields(claim)?;
    validate_file_matches_construct(&claim.path, claim.construct)
        .map_err(|reason| AnchorVerificationError::new(claim, reason))?;

    let content = read_regular_utf8_nofollow(root_dir, &claim.path, max_file_bytes)
        .map_err(|reason| AnchorVerificationError::new(claim, reason))?;

    let lines: Vec<&str> = content.lines().collect();
    let total_lines = u64::try_from(lines.len()).unwrap_or(u64::MAX);
    if total_lines == 0 {
        return Err(AnchorVerificationError::new(claim, "file is empty"));
    }
    if claim.start_line == 0 || claim.end_line < claim.start_line {
        return Err(AnchorVerificationError::new(
            claim,
            "invalid line range (require 1 <= start_line <= end_line)",
        ));
    }
    if claim.end_line > total_lines {
        return Err(AnchorVerificationError::new(
            claim,
            format!(
                "end_line {} exceeds file length ({total_lines} lines)",
                claim.end_line
            ),
        ));
    }
    let span_len = claim.end_line - claim.start_line + 1;
    if span_len > MAX_ANCHOR_SPAN_LINES {
        return Err(AnchorVerificationError::new(
            claim,
            format!("anchor span ({span_len} lines) exceeds limit ({MAX_ANCHOR_SPAN_LINES})"),
        ));
    }

    let constructs = extract_constructs(&content, claim.construct)
        .map_err(|reason| AnchorVerificationError::new(claim, reason))?;

    // Collect every construct of the expected syntactic family that overlaps `[start_line..=end_line]`.
    let overlapping: Vec<&ParsedSpan> = constructs
        .iter()
        .filter(|span| span.start_line <= claim.end_line && span.end_line >= claim.start_line)
        .collect();
    if overlapping.is_empty() {
        return Err(AnchorVerificationError::new(
            claim,
            format!(
                "no verified {} construct spans lines {}-{}",
                claim.construct.as_str(),
                claim.start_line,
                claim.end_line
            ),
        ));
    }

    let combined_live = overlapping
        .iter()
        .map(|s| s.live_text.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    // Also require every identifier to appear within the exact anchored slice
    // AND inside the live (non-comment) AST construct text.
    let start_idx = usize::try_from(claim.start_line - 1).unwrap_or(0);
    let end_idx = usize::try_from(claim.end_line).unwrap_or(lines.len());
    let raw_slice = lines[start_idx..end_idx].join("\n");

    for ident in &claim.identifiers {
        if !raw_slice.contains(ident.as_str()) || !combined_live.contains(ident.as_str()) {
            return Err(AnchorVerificationError::new(
                claim,
                format!(
                    "identifier '{ident}' not found in live {} construct at lines {}-{}",
                    claim.construct.as_str(),
                    claim.start_line,
                    claim.end_line
                ),
            ));
        }
    }

    if !requirement_matches_construct_text(&claim.requirement_name, &combined_live) {
        return Err(AnchorVerificationError::new(
            claim,
            format!(
                "requirement '{}' is not grounded in the live {} construct tokens",
                claim.requirement_name,
                claim.construct.as_str()
            ),
        ));
    }

    Ok(SourceLocation {
        path: normalize_rel_path(&claim.path)?,
        start_line: Some(claim.start_line),
        end_line: Some(claim.end_line),
    })
}

fn validate_claim_fields(claim: &SubagentClaim) -> Result<(), AnchorVerificationError> {
    let req_name = claim.requirement_name.trim();
    if req_name.is_empty() || req_name.len() > 256 || req_name.chars().any(char::is_control) {
        return Err(AnchorVerificationError::new(
            claim,
            "invalid or empty requirement_name",
        ));
    }
    if req_name.starts_with('/') || req_name.contains("..") || req_name.contains('\\') {
        return Err(AnchorVerificationError::new(
            claim,
            "requirement_name must not contain path traversal or backslashes",
        ));
    }
    match claim.requirement_kind {
        RequirementKind::PkgConfig if !is_valid_pkg_config_module(req_name) => {
            return Err(AnchorVerificationError::new(
                claim,
                format!("'{req_name}' is not a valid pkg-config module name"),
            ));
        }
        RequirementKind::Crate if validate_crate_name(req_name).is_err() => {
            return Err(AnchorVerificationError::new(
                claim,
                format!("'{req_name}' is not a valid Cargo crate name"),
            ));
        }
        _ => {}
    }

    if claim.identifiers.is_empty() || claim.identifiers.len() > MAX_CLAIM_IDENTIFIERS {
        return Err(AnchorVerificationError::new(
            claim,
            format!("claim must supply 1..={MAX_CLAIM_IDENTIFIERS} identifiers"),
        ));
    }
    for ident in &claim.identifiers {
        if ident.trim().is_empty() || ident.len() > 128 || ident.chars().any(char::is_control) {
            return Err(AnchorVerificationError::new(
                claim,
                "claim contains an empty, oversized, or control-character identifier",
            ));
        }
    }
    Ok(())
}

fn normalize_rel_path(rel: &Path) -> Result<PathBuf, AnchorVerificationError> {
    let bad = |msg: &str| AnchorVerificationError {
        path: rel.to_string_lossy().into_owned(),
        start_line: 0,
        end_line: 0,
        reason: msg.to_string(),
    };
    if rel.as_os_str().is_empty() || rel.is_absolute() {
        return Err(bad("anchor path must be a non-empty relative path"));
    }
    let raw_bytes = rel.as_os_str().as_encoded_bytes();
    if raw_bytes
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(bad("anchor path must not contain '.' or '..'"));
    }
    let mut clean = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            _ => return Err(bad("anchor path contains non-normal path components")),
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(bad("anchor path is empty"));
    }
    Ok(clean)
}

fn validate_file_matches_construct(path: &Path, construct: AnchorConstruct) -> Result<(), String> {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let ok = match construct {
        AnchorConstruct::CmakeCall => file_name == "CMakeLists.txt" || ext == "cmake",
        AnchorConstruct::MesonCall => {
            matches!(
                file_name,
                "meson.build" | "meson_options.txt" | "meson.options"
            )
        }
        AnchorConstruct::AutoconfMacro => {
            matches!(
                file_name,
                "configure.ac" | "configure.in" | "configure" | "Makefile.am"
            ) || ext == "m4"
                || ext == "ac"
        }
        AnchorConstruct::MakeConstruct => {
            matches!(file_name, "Makefile" | "GNUmakefile" | "makefile")
                || ext == "mk"
                || file_name.starts_with("Makefile.")
        }
        AnchorConstruct::CIncludeOrDlopen => matches!(
            ext.as_str(),
            "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" | "inc"
        ),
        AnchorConstruct::CargoTomlEntry => file_name == "Cargo.toml",
        AnchorConstruct::RustConstruct => ext == "rs",
        AnchorConstruct::DocSectionItem => {
            let upper = file_name.to_ascii_uppercase();
            upper.starts_with("README")
                || upper.starts_with("INSTALL")
                || upper.starts_with("BUILDING")
                || upper.starts_with("HACKING")
                || upper.starts_with("CONTRIBUTING")
                || matches!(ext.as_str(), "md" | "markdown" | "rst" | "txt" | "adoc")
        }
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "construct '{}' is not valid for file '{}'",
            construct.as_str(),
            path.display()
        ))
    }
}

fn read_regular_utf8_nofollow(
    root_dir: &Path,
    rel: &Path,
    max_bytes: u64,
) -> Result<String, String> {
    let clean_rel = normalize_rel_path(rel).map_err(|e| e.reason)?;
    #[cfg(unix)]
    {
        use rustix::fs::{FileType, Mode, OFlags, fstat, openat};
        let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let cur = rustix::fs::open(root_dir, dir_flags, Mode::empty())
            .map_err(|e| format!("cannot open root directory: {e}"))?;
        let comps: Vec<_> = clean_rel.components().collect();
        let mut dir_fd = cur;
        for comp in &comps[..comps.len() - 1] {
            let Component::Normal(seg) = comp else {
                return Err("non-normal path component".into());
            };
            dir_fd = openat(&dir_fd, *seg, dir_flags, Mode::empty())
                .map_err(|e| format!("cannot traverse '{}': {e}", clean_rel.display()))?;
        }
        let Component::Normal(leaf) = comps[comps.len() - 1] else {
            return Err("missing leaf file name".into());
        };
        let leaf_fd = openat(
            &dir_fd,
            leaf,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("cannot open '{}': {e}", clean_rel.display()))?;
        let st =
            fstat(&leaf_fd).map_err(|e| format!("cannot stat '{}': {e}", clean_rel.display()))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(format!("'{}' is not a regular file", clean_rel.display()));
        }
        let file_len = u64::try_from(st.st_size).unwrap_or(u64::MAX);
        if file_len > max_bytes {
            return Err(format!(
                "'{}' ({file_len} bytes) exceeds max_file_bytes ({max_bytes})",
                clean_rel.display()
            ));
        }
        let mut file = std::fs::File::from(leaf_fd);
        let mut buf = Vec::new();
        (&mut file)
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read '{}': {e}", clean_rel.display()))?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(format!(
                "'{}' exceeds max_file_bytes ({max_bytes})",
                clean_rel.display()
            ));
        }
        String::from_utf8(buf).map_err(|_| format!("'{}' is not valid UTF-8", clean_rel.display()))
    }
    #[cfg(not(unix))]
    {
        let full = root_dir.join(&clean_rel);
        let meta = std::fs::symlink_metadata(&full)
            .map_err(|e| format!("cannot stat '{}': {e}", clean_rel.display()))?;
        if !meta.file_type().is_file() || meta.len() > max_bytes {
            return Err(format!("'{}' rejected", clean_rel.display()));
        }
        std::fs::read_to_string(&full)
            .map_err(|e| format!("cannot read '{}': {e}", clean_rel.display()))
    }
}

fn requirement_matches_construct_text(requirement_name: &str, construct_text: &str) -> bool {
    let hay = normalize_stem_chars(construct_text);
    for candidate in candidate_requirement_stems(requirement_name) {
        if !candidate.is_empty() && contains_token_or_stem(&hay, &candidate) {
            return true;
        }
    }
    false
}

fn candidate_requirement_stems(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = raw.trim().to_ascii_lowercase();
    out.push(normalize_stem_chars(&lower));

    // Header paths like `openssl/ssl.h` or `zlib.h`: accept full normalized path,
    // directory stem (`openssl`), and header basename stem (`ssl`, `zlib`).
    if let Some((_, file)) = lower.rsplit_once('/') {
        let base = file
            .strip_suffix(".hpp")
            .or_else(|| file.strip_suffix(".hxx"))
            .or_else(|| file.strip_suffix(".hh"))
            .or_else(|| file.strip_suffix(".h"))
            .unwrap_or(file);
        out.push(normalize_stem_chars(base));
    }
    let no_hdr = lower
        .strip_suffix(".hpp")
        .or_else(|| lower.strip_suffix(".hxx"))
        .or_else(|| lower.strip_suffix(".hh"))
        .or_else(|| lower.strip_suffix(".h"))
        .unwrap_or(&lower);
    out.push(normalize_stem_chars(no_hdr));

    // Sonames / Debian `-dev` names like `libz.so.1`, `libssl-dev`, `liblzma`:
    let no_dev = no_hdr.strip_suffix("-dev").unwrap_or(no_hdr);
    let before_so = match no_dev.find(".so") {
        Some(idx) => &no_dev[..idx],
        None => no_dev,
    };
    out.push(normalize_stem_chars(before_so));
    if let Some(stripped_lib) = before_so.strip_prefix("lib")
        && !stripped_lib.is_empty()
    {
        out.push(normalize_stem_chars(stripped_lib));
    }
    out.sort();
    out.dedup();
    out
}

fn normalize_stem_chars(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else if c == '-' || c == '_' {
                '_'
            } else {
                ' '
            }
        })
        .collect()
}

fn contains_token_or_stem(normalized_hay: &str, needle: &str) -> bool {
    let trimmed = needle.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains(' ') {
        let hay_words: Vec<&str> = normalized_hay.split_whitespace().collect();
        let needle_words: Vec<&str> = trimmed.split_whitespace().collect();
        if needle_words.is_empty() || hay_words.len() < needle_words.len() {
            return false;
        }
        return hay_words
            .windows(needle_words.len())
            .any(|win| win == needle_words.as_slice());
    }
    let dash_l = format!("_l{trimmed}");
    if trimmed.len() <= 2 {
        normalized_hay
            .split_whitespace()
            .any(|tok| tok == trimmed || tok == dash_l)
    } else {
        normalized_hay.split_whitespace().any(|tok| {
            tok == trimmed
                || tok == dash_l
                || tok.strip_prefix("lib") == Some(trimmed)
                || tok.strip_suffix("_dev") == Some(trimmed)
                || tok.strip_prefix("lib").and_then(|s| s.strip_suffix("_dev")) == Some(trimmed)
        })
    }
}

fn extract_constructs(
    content: &str,
    construct: AnchorConstruct,
) -> Result<Vec<ParsedSpan>, String> {
    match construct {
        AnchorConstruct::CmakeCall => Ok(parse_cmake_calls(content)),
        AnchorConstruct::MesonCall => Ok(parse_meson_calls(content)),
        AnchorConstruct::AutoconfMacro => Ok(parse_autoconf_constructs(content)),
        AnchorConstruct::MakeConstruct => Ok(parse_make_constructs(content)),
        AnchorConstruct::CIncludeOrDlopen => Ok(parse_c_constructs(content)),
        AnchorConstruct::CargoTomlEntry => parse_cargo_toml_entries(content),
        AnchorConstruct::RustConstruct => Ok(parse_rust_constructs(content)),
        AnchorConstruct::DocSectionItem => Ok(parse_doc_section_items(content)),
    }
}

fn is_allowed_cmake_command(cmd: &str) -> bool {
    matches!(
        cmd.to_ascii_lowercase().as_str(),
        "find_package"
            | "find_library"
            | "find_path"
            | "find_program"
            | "pkg_check_modules"
            | "pkg_search_module"
            | "target_link_libraries"
            | "link_libraries"
            | "target_include_directories"
            | "include_directories"
            | "fetchcontent_declare"
            | "externalproject_add"
            | "check_include_file"
            | "check_include_files"
            | "check_include_file_cxx"
            | "check_library_exists"
    )
}

fn parse_cmake_calls(content: &str) -> Vec<ParsedSpan> {
    let cleaned = strip_cmake_comments(content);
    parse_paren_invocations(
        &cleaned,
        ParenQuoteStyle::DoubleOnly,
        is_allowed_cmake_command,
    )
}

fn strip_cmake_comments(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    let mut in_quote = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                push_char_at(content, &mut i, &mut out);
                continue;
            }
            if b == b'"' {
                in_quote = false;
            }
            push_char_at(content, &mut i, &mut out);
            continue;
        }
        if b == b'"' {
            in_quote = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'#' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'[' && bytes[i + 2] == b'[' {
                i += 3;
                while i < bytes.len() {
                    if i + 1 < bytes.len() && bytes[i] == b']' && bytes[i + 1] == b']' {
                        i += 2;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                continue;
            }
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        push_char_at(content, &mut i, &mut out);
    }
    out
}

fn is_allowed_meson_call(name: &str) -> bool {
    let tail = name.rsplit('.').next().unwrap_or(name);
    matches!(
        tail,
        "dependency"
            | "find_library"
            | "find_program"
            | "has_header"
            | "has_header_symbol"
            | "check_header"
            | "subproject"
    )
}

fn parse_meson_calls(content: &str) -> Vec<ParsedSpan> {
    let cleaned = strip_hash_comments_with_quotes(content);
    parse_paren_invocations(&cleaned, ParenQuoteStyle::Meson, is_allowed_meson_call)
}

fn strip_hash_comments_with_quotes(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut triple_single = false;
    while i < bytes.len() {
        if triple_single {
            if i + 2 < bytes.len() && &bytes[i..i + 3] == b"'''" {
                out.push_str("'''");
                i += 3;
                triple_single = false;
                continue;
            }
            push_char_at(content, &mut i, &mut out);
            continue;
        }
        if let Some(q) = quote {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                push_char_at(content, &mut i, &mut out);
                continue;
            }
            if bytes[i] == q {
                quote = None;
            }
            push_char_at(content, &mut i, &mut out);
            continue;
        }
        if i + 2 < bytes.len() && &bytes[i..i + 3] == b"'''" {
            triple_single = true;
            out.push_str("'''");
            i += 3;
            continue;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            quote = Some(bytes[i]);
            out.push(char::from(bytes[i]));
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        push_char_at(content, &mut i, &mut out);
    }
    out
}

fn parse_autoconf_constructs(content: &str) -> Vec<ParsedSpan> {
    let mut cleaned = String::with_capacity(content.len());
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with('#')
            || trimmed == "dnl"
            || trimmed.starts_with("dnl ")
            || trimmed.starts_with("dnl\t")
        {
            cleaned.push('\n');
            continue;
        }
        let without_dnl = match line.find("dnl ") {
            Some(idx) => &line[..idx],
            None => line,
        };
        cleaned.push_str(without_dnl);
        cleaned.push('\n');
    }

    let mut spans = parse_paren_invocations(&cleaned, ParenQuoteStyle::DoubleOnly, |name| {
        let up = name.to_ascii_uppercase();
        matches!(
            up.as_str(),
            "PKG_CHECK_MODULES"
                | "PKG_CHECK_MODULES_STATIC"
                | "PKG_CHECK_EXISTS"
                | "AC_CHECK_LIB"
                | "AC_SEARCH_LIBS"
                | "AC_CHECK_HEADER"
                | "AC_CHECK_HEADERS"
                | "AC_CHECK_PROG"
                | "AC_CHECK_PROGS"
                | "AC_PATH_PROG"
                | "AC_PATH_PROGS"
        ) || up.starts_with("AM_PATH_")
            || up.starts_with("AX_")
    });

    // Also recognize configure shell lines invoking `pkg-config` or setting `LIBS`/`LDFLAGS`.
    for (idx, line) in cleaned.lines().enumerate() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let is_pkg_config_probe = t.split_whitespace().any(|w| {
            w == "pkg-config"
                || w.ends_with("/pkg-config")
                || w == "$PKG_CONFIG"
                || w == "\"$PKG_CONFIG\""
                || w == "${PKG_CONFIG}"
        });
        let is_libs_assign = t.starts_with("LIBS=")
            || t.starts_with("LDFLAGS=")
            || t.starts_with("PKG_LIBS=")
            || t.starts_with("LDLIBS=");
        if is_pkg_config_probe || is_libs_assign {
            let ln = u64::try_from(idx + 1).unwrap_or(1);
            spans.push(ParsedSpan {
                start_line: ln,
                end_line: ln,
                live_text: t.to_string(),
            });
        }
    }

    spans
}

fn parse_make_constructs(content: &str) -> Vec<ParsedSpan> {
    let raw_lines: Vec<&str> = content.lines().collect();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < raw_lines.len() {
        let start_line = u64::try_from(i + 1).unwrap_or(1);
        let is_recipe = raw_lines[i].starts_with('\t');
        let mut logical = String::new();
        let mut end_idx = i;
        loop {
            let line_no_comment = strip_unquoted_hash(raw_lines[end_idx]);
            if let Some(stripped) = line_no_comment.trim_end().strip_suffix('\\') {
                logical.push_str(stripped);
                logical.push(' ');
                if end_idx + 1 < raw_lines.len() {
                    end_idx += 1;
                    continue;
                }
            } else {
                logical.push_str(line_no_comment);
            }
            break;
        }
        let end_line = u64::try_from(end_idx + 1).unwrap_or(start_line);
        let trimmed = logical.trim();
        if !trimmed.is_empty() {
            let is_dep_var = find_make_assignment_lhs(trimmed).is_some_and(|lhs| {
                let up = lhs.to_ascii_uppercase();
                up.contains("LIB")
                    || up.contains("FLAG")
                    || up.contains("PKG_CONFIG")
                    || up.contains("INC")
                    || matches!(up.as_str(), "CC" | "CXX" | "CMAKE" | "MESON")
            });
            let is_dep_recipe = is_recipe
                && (trimmed.contains("pkg-config")
                    || trimmed.contains("PKG_CONFIG")
                    || trimmed.split_whitespace().any(|tok| {
                        (tok.starts_with("-l") || tok.starts_with("-I")) && tok.len() > 2
                    }));
            if is_dep_var || is_dep_recipe {
                spans.push(ParsedSpan {
                    start_line,
                    end_line,
                    live_text: trimmed.to_string(),
                });
            }
        }
        i = end_idx + 1;
    }
    spans
}

fn strip_unquoted_hash(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                i += 1;
                i += line[i..].chars().next().map_or(1, char::len_utf8);
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'#' {
            i += 2;
            continue;
        } else if b == b'\'' || b == b'"' {
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += line[i..].chars().next().map_or(1, char::len_utf8);
    }
    line
}

fn find_make_assignment_lhs(line: &str) -> Option<&str> {
    for op in [":=", "+=", "?=", "="] {
        if let Some((lhs, _)) = line.split_once(op) {
            let name = lhs.trim();
            if !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            {
                return Some(name);
            }
        }
    }
    None
}

fn parse_c_constructs(content: &str) -> Vec<ParsedSpan> {
    // Strip `//` and `/* ... */` comments while masking non-directive string literals
    // so `#include <fake.h>` inside a comment or C string literal is never accepted.
    let stripped = strip_c_comments_preserving_lines(content);
    let mut spans = Vec::new();
    for (idx, line) in stripped.lines().enumerate() {
        let ln = u64::try_from(idx + 1).unwrap_or(1);
        let trimmed = line.trim_start();
        if let Some(after_hash) = trimmed.strip_prefix('#') {
            let directive = after_hash.trim_start();
            if let Some(rest) = directive.strip_prefix("include")
                && (rest.starts_with(|c: char| c.is_whitespace())
                    || rest.starts_with('<')
                    || rest.starts_with('"'))
            {
                let arg = rest.trim();
                if (arg.starts_with('<') && arg.contains('>'))
                    || (arg.starts_with('"') && arg[1..].contains('"'))
                {
                    spans.push(ParsedSpan {
                        start_line: ln,
                        end_line: ln,
                        live_text: trimmed.to_string(),
                    });
                }
            }
        }
    }
    spans.extend(parse_paren_invocations(
        &stripped,
        ParenQuoteStyle::CLike,
        |name| matches!(name, "dlopen" | "dlsym"),
    ));
    spans
}

fn strip_c_comments_preserving_lines(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    let mut in_block_comment = false;
    let mut in_line_comment = false;
    let mut quote: Option<u8> = None;
    let mut line_is_directive = true;
    let mut seen_non_ws_on_line = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_block_comment {
            if i + 1 < bytes.len() && b == b'*' && bytes[i + 1] == b'/' {
                out.push_str("  ");
                i += 2;
                in_block_comment = false;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
                seen_non_ws_on_line = false;
                line_is_directive = false;
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if in_line_comment {
            if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                out.push('\n');
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
                in_line_comment = false;
                seen_non_ws_on_line = false;
                line_is_directive = false;
            }
            i += 1;
            continue;
        }
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                if bytes[i] == b'\n' {
                    out.push('\n');
                    i += 1;
                } else if line_is_directive || q == b'"' {
                    out.push('\\');
                    push_char_at(content, &mut i, &mut out);
                } else {
                    out.push(' ');
                    i += content[i..].chars().next().map_or(1, char::len_utf8);
                }
                continue;
            }
            if b == q {
                quote = None;
                out.push(char::from(b));
                i += 1;
                continue;
            }
            if b == b'\n' {
                quote = None;
                out.push('\n');
                seen_non_ws_on_line = false;
                line_is_directive = false;
                i += 1;
                continue;
            }
            push_char_at(content, &mut i, &mut out);
            continue;
        }

        if b == b'\n' {
            out.push('\n');
            seen_non_ws_on_line = false;
            line_is_directive = false;
            i += 1;
            continue;
        }
        if !seen_non_ws_on_line && !b.is_ascii_whitespace() {
            seen_non_ws_on_line = true;
            line_is_directive = b == b'#';
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            in_block_comment = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            out.push(char::from(b));
            i += 1;
            continue;
        }
        push_char_at(content, &mut i, &mut out);
    }
    out
}

fn parse_cargo_toml_entries(content: &str) -> Result<Vec<ParsedSpan>, String> {
    let doc: toml_edit::DocumentMut = content
        .parse()
        .map_err(|_| "Cargo.toml is not syntactically valid TOML".to_string())?;
    let line_starts = compute_line_starts(content);
    let mut spans = Vec::new();

    let mut collect_dep_table = |item: &toml_edit::Item| {
        if let Some(tbl) = item.as_table_like() {
            for (dep_key, dep_val) in tbl.iter() {
                let start_byte = tbl
                    .key(dep_key)
                    .and_then(|k| k.span())
                    .map(|r| r.start)
                    .or_else(|| dep_val.span().map(|r| r.start));
                let end_byte = dep_val
                    .span()
                    .map(|r| r.end)
                    .or_else(|| tbl.key(dep_key).and_then(|k| k.span()).map(|r| r.end));
                if let (Some(sb), Some(eb)) = (start_byte, end_byte) {
                    let start_line = byte_offset_to_line(&line_starts, sb);
                    let end_line = byte_offset_to_line(&line_starts, eb.saturating_sub(1).max(sb));
                    let slice = content.get(sb..eb.min(content.len())).unwrap_or(dep_key);
                    spans.push(ParsedSpan {
                        start_line,
                        end_line,
                        live_text: format!("{dep_key} {slice}"),
                    });
                }
            }
        }
    };

    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(item) = doc.get(section) {
            collect_dep_table(item);
        }
    }
    if let Some(ws) = doc.get("workspace")
        && let Some(deps) = ws.get("dependencies")
    {
        collect_dep_table(deps);
    }
    if let Some(targets) = doc.get("target").and_then(|t| t.as_table_like()) {
        for (_, target_item) in targets.iter() {
            if let Some(target_tbl) = target_item.as_table_like() {
                for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(dep_item) = target_tbl.get(section) {
                        collect_dep_table(dep_item);
                    }
                }
            }
        }
    }
    if let Some(pkg) = doc.get("package").and_then(|p| p.as_table_like())
        && let Some(links_item) = pkg.get("links")
        && let Some(r) = links_item.span()
    {
        let start_line = byte_offset_to_line(&line_starts, r.start);
        let end_line = byte_offset_to_line(&line_starts, r.end.saturating_sub(1).max(r.start));
        let slice = content.get(r.start..r.end.min(content.len())).unwrap_or("");
        spans.push(ParsedSpan {
            start_line,
            end_line,
            live_text: format!("links = {slice}"),
        });
    }

    Ok(spans)
}

fn parse_rust_constructs(content: &str) -> Vec<ParsedSpan> {
    let stripped = strip_rust_comments_preserving_lines(content);
    let mut spans = parse_paren_invocations(&stripped, ParenQuoteStyle::DoubleOnly, |callee| {
        let clean = callee.trim_end_matches('!');
        clean.contains("pkg_config")
            || clean.contains("cc::")
            || clean.contains("Build")
            || clean.contains("bindgen")
            || clean.contains("cmake")
            || clean.contains("autotools")
            || clean.contains("meson")
            || clean.contains("system_deps")
            || clean.contains("vcpkg")
            || matches!(
                clean,
                "println" | "eprintln" | "probe_library" | "find_package"
            )
    });

    // Also parse `#[link(...)]` attributes, `extern crate ...;`, and `use ...;`.
    let line_starts = compute_line_starts(&stripped);
    for (idx, line) in stripped.lines().enumerate() {
        let ln = u64::try_from(idx + 1).unwrap_or(1);
        let t = line.trim();
        if (t.starts_with("#[link(") && t.contains(')'))
            || (t.starts_with("extern crate ") && t.contains(';'))
            || ((t.starts_with("use ") || t.starts_with("pub use ")) && t.contains(';'))
        {
            spans.push(ParsedSpan {
                start_line: ln,
                end_line: ln,
                live_text: t.to_string(),
            });
        }
    }
    let _ = line_starts;
    spans
}

fn strip_rust_comments_preserving_lines(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    let mut block_depth: usize = 0;
    let mut in_line_comment = false;
    let mut in_string = false;
    let mut raw_hashes: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if block_depth > 0 {
            if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && b == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if in_line_comment {
            if b == b'\n' {
                out.push('\n');
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if let Some(hashes) = raw_hashes {
            if b == b'"'
                && i + 1 + hashes <= bytes.len()
                && bytes[i + 1..i + 1 + hashes].iter().all(|&h| h == b'#')
            {
                out.push('"');
                for _ in 0..hashes {
                    out.push('#');
                }
                i += 1 + hashes;
                raw_hashes = None;
                continue;
            }
            push_char_at(content, &mut i, &mut out);
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                push_char_at(content, &mut i, &mut out);
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            push_char_at(content, &mut i, &mut out);
            continue;
        }

        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && b == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if b == b'\'' {
            let mut chars = content[i + 1..].chars();
            match chars.next() {
                Some('\\') => {
                    if let Some(esc) = chars.next()
                        && esc != '\n'
                        && chars.next() == Some('\'')
                    {
                        let lit_len = 1 + 1 + esc.len_utf8() + 1;
                        out.push_str(&content[i..i + lit_len]);
                        i += lit_len;
                        continue;
                    }
                }
                Some(ch) if ch != '\'' && ch != '\n' && chars.next() == Some('\'') => {
                    let lit_len = 1 + ch.len_utf8() + 1;
                    out.push_str(&content[i..i + lit_len]);
                    i += lit_len;
                    continue;
                }
                _ => {}
            }
        }
        if b == b'r' {
            let mut j = i + 1;
            let mut hashes = 0;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                out.push('r');
                for _ in 0..hashes {
                    out.push('#');
                }
                out.push('"');
                i = j + 1;
                raw_hashes = Some(hashes);
                continue;
            }
        }
        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }
        push_char_at(content, &mut i, &mut out);
    }
    out
}

fn parse_doc_section_items(content: &str) -> Vec<ParsedSpan> {
    let cleaned = strip_html_comments_preserving_lines(content);
    let lines: Vec<&str> = cleaned.lines().collect();
    let mut spans = Vec::new();
    let mut in_dep_section = false;
    let mut in_fence = false;
    let mut fence_start: u64 = 1;
    let mut fence_buf = String::new();

    for idx in 0..lines.len() {
        let ln = u64::try_from(idx + 1).unwrap_or(1);
        let raw = lines[idx];
        let trimmed = raw.trim();

        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            if in_fence {
                in_fence = false;
                if in_dep_section && !fence_buf.trim().is_empty() {
                    spans.push(ParsedSpan {
                        start_line: fence_start,
                        end_line: ln,
                        live_text: std::mem::take(&mut fence_buf),
                    });
                } else {
                    fence_buf.clear();
                }
            } else {
                in_fence = true;
                fence_start = ln;
                fence_buf.clear();
            }
            continue;
        }
        if in_fence {
            fence_buf.push_str(raw);
            fence_buf.push('\n');
            continue;
        }

        // ATX heading `# ...`
        if let Some(h) = trimmed.strip_prefix('#') {
            let heading = h.trim_start_matches('#').trim();
            if !heading.is_empty() {
                in_dep_section = is_dependency_or_build_heading(heading);
            }
            continue;
        }
        // Setext heading `Heading\n===` or `Heading\n---`
        if idx + 1 < lines.len() {
            let next = lines[idx + 1].trim();
            if !trimmed.is_empty()
                && next.len() >= 3
                && (next.bytes().all(|b| b == b'=') || next.bytes().all(|b| b == b'-'))
            {
                in_dep_section = is_dependency_or_build_heading(trimmed);
                continue;
            }
        }
        if trimmed.len() >= 3
            && (trimmed.bytes().all(|b| b == b'=') || trimmed.bytes().all(|b| b == b'-'))
        {
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }

        let is_list_item = trimmed.starts_with("- ")
            || trimmed.starts_with("* ")
            || trimmed.starts_with("+ ")
            || trimmed
                .split_once(". ")
                .is_some_and(|(num, _)| !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()));
        let is_table_row = trimmed.starts_with('|') && trimmed.ends_with('|');

        // Require BOTH an enclosing dependency/prerequisite/build heading AND a
        // structured list or table item so arbitrary prose or non-dependency
        // bullet lists cannot satisfy `DocSectionItem`.
        if in_dep_section && (is_list_item || is_table_row) {
            spans.push(ParsedSpan {
                start_line: ln,
                end_line: ln,
                live_text: trimmed.to_string(),
            });
        }
    }

    spans
}

fn is_dependency_or_build_heading(heading: &str) -> bool {
    let lower = heading.to_ascii_lowercase();
    [
        "depend", "prereq", "require", "build", "install", "compil", "package", "librar",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn strip_html_comments_preserving_lines(content: &str) -> String {
    let bytes = content.as_bytes();
    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    let mut in_comment = false;
    while i < bytes.len() {
        if in_comment {
            if i + 2 < bytes.len() && &bytes[i..i + 3] == b"-->" {
                out.push_str("   ");
                i += 3;
                in_comment = false;
                continue;
            }
            out.push(if bytes[i] == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if i + 3 < bytes.len() && &bytes[i..i + 4] == b"<!--" {
            in_comment = true;
            out.push_str("    ");
            i += 4;
            continue;
        }
        push_char_at(content, &mut i, &mut out);
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParenQuoteStyle {
    /// Only `"..."` quotes delimit strings (CMake, Autoconf, Rust where `'`
    /// may be an apostrophe or lifetime).
    DoubleOnly,
    /// Meson `'...'`, `'''...'''`, and `"..."` string literals.
    Meson,
    /// C `"..."` and `'...'` literals (terminated on unescaped newline).
    CLike,
}

fn parse_paren_invocations<F>(
    cleaned: &str,
    quote_style: ParenQuoteStyle,
    accept_callee: F,
) -> Vec<ParsedSpan>
where
    F: Fn(&str) -> bool,
{
    let bytes = cleaned.as_bytes();
    let line_starts = compute_line_starts(cleaned);
    let (matching_close, in_quote) = precompute_parens_and_quotes(cleaned, quote_style);
    let mut spans = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if in_quote[i] {
            i += cleaned[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if is_ident_start(bytes[i]) {
            let ident_start = i;
            i += 1;
            while i < bytes.len() && !in_quote[i] && is_callee_char(bytes[i]) {
                i += 1;
            }
            let callee = &cleaned[ident_start..i];
            let mut ws = i;
            while ws < bytes.len() && !in_quote[ws] && matches!(bytes[ws], b' ' | b'\t') {
                ws += 1;
            }
            if ws < bytes.len()
                && !in_quote[ws]
                && bytes[ws] == b'('
                && accept_callee(callee)
                && let Some(close_idx) = matching_close[ws]
            {
                let start_line = byte_offset_to_line(&line_starts, ident_start);
                let end_line = byte_offset_to_line(&line_starts, close_idx);
                spans.push(ParsedSpan {
                    start_line,
                    end_line,
                    live_text: cleaned[ident_start..=close_idx].to_string(),
                });
                i = close_idx + 1;
                continue;
            }
            continue;
        }
        i += cleaned[i..].chars().next().map_or(1, char::len_utf8);
    }
    spans
}

/// Precomputes matching `(` → `)` offsets and quoted-byte masks in a single
/// `O(N)` UTF-8-safe pass so unbalanced parentheses cannot cause quadratic
/// scans and string literals cannot forge AST call constructs.
fn precompute_parens_and_quotes(
    text: &str,
    style: ParenQuoteStyle,
) -> (Vec<Option<usize>>, Vec<bool>) {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut matching = vec![None; len];
    let mut in_quote = vec![false; len];
    let mut open_stack: Vec<usize> = Vec::new();
    let mut quote: Option<u8> = None;
    let mut triple_single = false;
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if triple_single {
            if i + 2 < len && &bytes[i..i + 3] == b"'''" {
                in_quote[i..i + 3].fill(true);
                i += 3;
                triple_single = false;
                continue;
            }
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            in_quote[i..i + step].fill(true);
            i += step;
            continue;
        }
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < len {
                let esc_step = 1 + text[i + 1..].chars().next().map_or(1, char::len_utf8);
                in_quote[i..i + esc_step].fill(true);
                i += esc_step;
                continue;
            }
            if b == q {
                in_quote[i] = true;
                quote = None;
                i += 1;
                continue;
            }
            if style == ParenQuoteStyle::CLike && b == b'\n' {
                quote = None;
                i += 1;
                continue;
            }
            let step = text[i..].chars().next().map_or(1, char::len_utf8);
            in_quote[i..i + step].fill(true);
            i += step;
            continue;
        }

        if style == ParenQuoteStyle::Meson && i + 2 < len && &bytes[i..i + 3] == b"'''" {
            triple_single = true;
            in_quote[i..i + 3].fill(true);
            i += 3;
            continue;
        }
        let opens_quote = match style {
            ParenQuoteStyle::DoubleOnly => b == b'"',
            ParenQuoteStyle::Meson | ParenQuoteStyle::CLike => b == b'"' || b == b'\'',
        };
        if opens_quote {
            quote = Some(b);
            in_quote[i] = true;
            i += 1;
            continue;
        }
        if b == b'(' {
            open_stack.push(i);
            i += 1;
            continue;
        }
        if b == b')' {
            if let Some(open_idx) = open_stack.pop() {
                matching[open_idx] = Some(i);
            }
            i += 1;
            continue;
        }
        i += text[i..].chars().next().map_or(1, char::len_utf8);
    }

    (matching, in_quote)
}

/// In-memory fuzz helper exercising all eight `AnchorConstruct` parsers,
/// verbatim-quote detection, and stem grounding directly on lossy UTF-8 text.
pub(super) fn fuzz_anchor_verifiers_in_memory(text: &str, raw: &[u8]) {
    for construct in [
        AnchorConstruct::CmakeCall,
        AnchorConstruct::MesonCall,
        AnchorConstruct::AutoconfMacro,
        AnchorConstruct::MakeConstruct,
        AnchorConstruct::CIncludeOrDlopen,
        AnchorConstruct::CargoTomlEntry,
        AnchorConstruct::RustConstruct,
        AnchorConstruct::DocSectionItem,
    ] {
        if let Ok(spans) = extract_constructs(text, construct) {
            for span in spans {
                assert!(span.start_line >= 1);
                assert!(span.end_line >= span.start_line);
            }
        }
    }
    let mid = raw.len() / 2;
    let lhs = String::from_utf8_lossy(&raw[..mid]);
    let rhs = String::from_utf8_lossy(&raw[mid..]);
    let _ = contains_verbatim_source_quote(&lhs, &rhs);
    let _ = contains_verbatim_source_quote(text, text);
    let _ = requirement_matches_construct_text(&lhs, &rhs);
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_callee_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'!')
}

fn compute_line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_offset_to_line(line_starts: &[usize], offset: usize) -> u64 {
    let pos = line_starts.partition_point(|&start| start <= offset);
    u64::try_from(pos.max(1)).unwrap_or(1)
}

fn push_char_at(src: &str, idx: &mut usize, out: &mut String) {
    if let Some(ch) = src[*idx..].chars().next() {
        out.push(ch);
        *idx += ch.len_utf8();
    } else {
        *idx += 1;
    }
}

/// Scrubs accidental credential-like substrings (URL userinfo, bearer headers,
/// PEM private keys, common API key prefixes, and `ROBIGUS_*` tokens) from text
/// placed into an LLM prompt (spec §17; WP-3.6).
pub fn scrub_prompt_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_pem_key = false;
    for line in raw.lines() {
        if line.contains("-----BEGIN") && line.contains("PRIVATE KEY-----") {
            in_pem_key = true;
            out.push_str("<redacted-private-key>\n");
            continue;
        }
        if in_pem_key {
            if line.contains("-----END") && line.contains("PRIVATE KEY-----") {
                in_pem_key = false;
            }
            continue;
        }
        out.push_str(&scrub_line_tokens(line));
        out.push('\n');
    }
    if !raw.ends_with('\n') && out.ends_with('\n') {
        out.pop();
    }
    out
}

fn scrub_line_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    if let Some(pos) = lower.find("authorization:") {
        let prefix = &line[..pos + "authorization:".len()];
        return format!("{prefix} <redacted>");
    }

    line.split_inclusive(|c: char| c.is_whitespace())
        .map(|chunk| {
            let trimmed = chunk.trim_end();
            let trailing = &chunk[trimmed.len()..];
            let clean = scrub_single_token(trimmed);
            format!("{clean}{trailing}")
        })
        .collect()
}

fn scrub_single_token(token: &str) -> String {
    // Scrub `https://user:pass@host/...` userinfo.
    for scheme in ["https://", "http://", "ssh://", "git+https://"] {
        if let Some(rest) = token.strip_prefix(scheme)
            && let Some(at_pos) = rest.find('@')
        {
            let host_and_path = &rest[at_pos + 1..];
            if !rest[..at_pos].contains('/') {
                return format!("{scheme}<redacted>@{host_and_path}");
            }
        }
    }
    let unquoted = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
    if unquoted.starts_with("sk-") && unquoted.len() >= 20
        || unquoted.starts_with("ghp_") && unquoted.len() >= 20
        || unquoted.starts_with("github_pat_") && unquoted.len() >= 20
        || unquoted.starts_with("glpat-") && unquoted.len() >= 20
        || unquoted.contains("ROBIGUS_REGISTRY_") && unquoted.contains('=')
        || unquoted.contains("ROBIGUS_SUBAGENT_API_KEY") && unquoted.contains('=')
    {
        if let Some((lhs, _)) = token.split_once('=') {
            return format!("{lhs}=<redacted>");
        }
        return "<redacted>".to_string();
    }
    token.to_string()
}
