//! Guards the specification against drift (Phase 2 plan, WP-4.0 review).
//!
//! `robigus/AGENTS.md` §12 says it wins when it and
//! `plans/phase_2_plan.md` disagree, so an omission when the plan is
//! condensed into the spec silently changes binding behaviour. These checks
//! pin the review decisions that were found missing or contradicted, plus
//! structural invariants (decision numbering, section cross-references,
//! licence text). They read the documents from the repository and need no
//! network or sandbox.

use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_file(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn spec() -> String {
    repo_file("robigus/AGENTS.md")
}

fn plan() -> String {
    repo_file("robigus/plans/phase_2_plan.md")
}

fn rapt_spec() -> String {
    repo_file("rapt/AGENTS.md")
}

/// The Markdown heading level of `line` (`## x` -> 2), or `None`.
fn heading_level(line: &str) -> Option<usize> {
    let hashes = line.chars().take_while(|c| *c == '#').count();
    (hashes > 0 && line[hashes..].starts_with(' ')).then_some(hashes)
}

/// The lines of `document` that are outside fenced code blocks, with their
/// byte offsets. Comment lines in TOML or shell examples (`# ...`) are
/// therefore never mistaken for headings.
fn prose_lines(document: &str) -> Vec<(usize, &str)> {
    let mut in_fence = false;
    let mut offset = 0;
    let mut lines = Vec::new();
    for line in document.split_inclusive('\n') {
        let text = line.trim_end_matches('\n');
        if text.trim_start().starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence {
            lines.push((offset, text));
        }
        offset += line.len();
    }
    lines
}

/// The text of the section that starts with the heading line beginning with
/// `heading`, up to the next heading of the same or a higher level.
fn section<'a>(document: &'a str, heading: &str) -> &'a str {
    let level = heading_level(heading).expect("heading must start with #");
    let lines = prose_lines(document);
    let start = lines
        .iter()
        .position(|(_, line)| line.starts_with(heading))
        .unwrap_or_else(|| panic!("missing heading {heading:?}"));
    let end = lines[start + 1..]
        .iter()
        .find(|(_, line)| heading_level(line).is_some_and(|l| l <= level))
        .map_or(document.len(), |(offset, _)| *offset);
    &document[lines[start].0..end]
}

#[track_caller]
fn assert_contains(haystack: &str, needle: &str, context: &str) {
    assert!(
        haystack.contains(needle),
        "{context}: expected to find {needle:?}"
    );
}

#[track_caller]
fn assert_lacks(haystack: &str, needle: &str, context: &str) {
    assert!(
        !haystack.contains(needle),
        "{context}: must not contain {needle:?}"
    );
}

#[test]
fn licence_is_gpl_3_or_later_everywhere() {
    for file in [
        "README.md",
        "robigus/AGENTS.md",
        "rapt/AGENTS.md",
        "deny.toml",
        "robigus/Cargo.toml",
        "rapt/Cargo.toml",
    ] {
        // Decision 45 records the change and may name the superseded licence.
        let text: String = repo_file(file)
            .lines()
            .filter(|line| !line.starts_with("45. "))
            .collect::<Vec<_>>()
            .join("\n");
        assert_lacks(&text, "GPL-3.0-only", file);
    }
    assert_contains(
        section(&spec(), "## 22. Recorded Decisions"),
        "45. The project licence is **GPL-3.0-or-later**",
        "decision 45",
    );
    assert_contains(&repo_file("README.md"), "GPL-3.0-or-later", "README.md");
    assert_contains(&repo_file("deny.toml"), "\"GPL-3.0-or-later\"", "deny.toml");
}

#[test]
fn recorded_decisions_are_numbered_consecutively() {
    let spec = spec();
    let decisions = section(&spec, "## 22. Recorded Decisions");
    let numbers: Vec<u32> = decisions
        .lines()
        .filter_map(|line| line.split_once(". ").and_then(|(n, _)| n.parse().ok()))
        .collect();
    let expected: Vec<u32> = (1..=46).collect();
    assert_eq!(numbers, expected);
}

#[test]
fn spec_section_references_resolve() {
    let spec = spec();
    // `## 12. Title` -> "12"; `### 12.4 Title` -> "12.4".
    let headings: BTreeSet<String> = prose_lines(&spec)
        .into_iter()
        .filter_map(|(_, line)| {
            let level = heading_level(line)?;
            let number = line[level..].trim_start().split(' ').next()?;
            let number = number.trim_end_matches('.');
            number
                .starts_with(|c: char| c.is_ascii_digit())
                .then(|| number.to_string())
        })
        .collect();
    assert!(headings.contains("12.13") && headings.contains("14.1"));
    let mut missing = BTreeSet::new();
    for (index, _) in spec.match_indices('§') {
        let reference: String = spec[index + '§'.len_utf8()..]
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let reference = reference.trim_end_matches('.');
        // §22.N references a recorded decision; other documents' sections
        // (the plan's "§6.6", Debian Policy "§7.1") are preceded by context.
        let before = &spec[..index];
        let foreign = ["plan (", "Policy ", "plan §", "Phase 2 plan (", "plan, "]
            .iter()
            .any(|prefix| before.ends_with(prefix));
        if reference.is_empty() || reference.starts_with("22.") || foreign {
            continue;
        }
        if !headings.contains(reference) {
            missing.insert(reference.to_string());
        }
    }
    assert!(missing.is_empty(), "unresolved § references: {missing:?}");
}

#[test]
fn section_helper_ignores_code_fences_and_stops_at_the_next_heading() {
    let doc = "## 1. A\ntext\n```toml\n# not a heading\n## also not\n```\nmore\n### 1.1 Sub\nsub\n## 2. B\nb\n";
    let one = section(doc, "## 1. A");
    assert!(one.contains("# not a heading") && one.contains("sub"));
    assert!(!one.contains("## 2. B"));
    assert_eq!(section(doc, "### 1.1 Sub"), "### 1.1 Sub\nsub\n");
}

/// H1: inputs that become URLs or cache paths are validated first, and the
/// cache trust boundary is explicit.
#[test]
fn archive_inputs_are_validated_and_cache_trust_is_scoped() {
    let spec = spec();
    let trust = section(&spec, "### 12.2 Archive trust and acquisition");
    for needle in [
        "is_valid_codename",
        "64 lowercase hexadecimal",
        "no `.` or `..` segment",
        "MUST NOT carry userinfo",
        "ISO table",
        "MUST be a regular file",
        "sorted and comma-joined",
        "never fetches the `dists/devel` alias",
    ] {
        assert_contains(trust, needle, "spec §12.2");
    }
    let cache = section(&spec, "### 12.3 Archive index cache");
    for needle in [
        "normalized effective base URL",
        "after any snapshot rewrite",
        "SHA-256 of their own body",
        "mode `0700`",
        "never follows symlinks",
        "no fallback to a shared directory",
        "relative `XDG_CACHE_HOME` or `HOME` values, are ignored",
    ] {
        assert_contains(cache, needle, "spec §12.3");
    }
    let security = section(&spec, "## 17. Security");
    assert_contains(security, "**cold** cache", "spec §17");
    assert_contains(security, "same-user tampering", "spec §17");

    let rapt = rapt_spec();
    for needle in [
        "is_valid_codename",
        "There is no fallback to a shared directory",
        "`--offline`",
        "Rejected without `--offline`",
        "sorted, comma-joined primary-key fingerprints",
        "first 32 hex characters",
    ] {
        assert_contains(&rapt, needle, "rapt/AGENTS.md");
    }

    let plan = plan();
    assert_lacks(
        &plan,
        "sha256(normalized base URL or snapshot id)",
        "plan §6.2",
    );
    assert_contains(
        &plan,
        "first 32 hex chars of sha256(normalized effective base URL)",
        "plan §6.2",
    );
}

/// H2: the plan must not claim that `SourceKind::Apt` avoids serializing
/// `SeriesInfo`.
#[test]
fn suite_serialization_fact_is_recorded() {
    let plan = plan();
    assert_lacks(
        &plan,
        "Neither crate serializes `SeriesInfo` today",
        "plan §6.12",
    );
    assert_contains(&plan, "**`Suite` serializes `SeriesInfo`.**", "plan §6.12");
    let spec = spec();
    let runs = section(&spec, "### 12.12 Mapping runs");
    assert_contains(
        runs,
        "never persists a `Suite` or `SourceKind::Apt`",
        "spec §12.12",
    );
}

/// H3: a missing requirement with a resolved target uses the target's
/// compat key; without one it is `version_unconstrained`.
#[test]
fn missing_crate_requirement_uses_the_resolved_compat_key() {
    let spec = spec();
    let crates = section(&spec, "### 12.6 Rust crate rules");
    assert_contains(crates, "`SemverCompatKey::of(v)`", "spec §12.6");
    assert_contains(crates, "never `Satisfied` by `syn 1.x`", "spec §12.6");
    assert_contains(crates, "`version_unconstrained`", "spec §12.6");
    assert_contains(crates, "**corroborated**", "spec §12.6");
    assert_contains(
        &plan(),
        "**With `to` set, `*` is not matched literally.**",
        "plan §6.5.2",
    );
}

/// H4: adjusted, `Missing`, and `Unmapped` rows in relationships and the
/// solver.
#[test]
fn relationships_and_solver_handle_every_classification() {
    let spec = spec();
    let relations = section(&spec, "### 12.10 Debian relationships");
    assert_contains(relations, "the **relaxed** requirement", "spec §12.10");
    assert_contains(relations, "`to_be_packaged`", "spec §12.10");
    assert_contains(
        relations,
        "`DebRelationship.unrepresentable`",
        "spec §12.10",
    );
    let solver = section(&spec, "### 12.11 Co-installability solver");
    for needle in [
        "**Only archive-backed selections are solved:**",
        "`build_nocheck`: the same, evaluated with the `nocheck` profile",
        "**every other real provider** of `V`",
        "an unversioned `Provides` never satisfies a versioned relation",
    ] {
        assert_contains(solver, needle, "spec §12.11");
    }
    assert_contains(
        section(&spec, "### 15.1 Mapping API"),
        "`to_be_packaged`",
        "spec §15.1 annotations",
    );
}

/// M2: published architectures are a union over archives; lifecycle uses
/// the current or snapshot date; `devel` is resolved before fetching.
#[test]
fn archive_semantics_match_the_real_archive() {
    let spec = spec();
    let contents = section(&spec, "### 12.4 Contents indices and mapped architectures");
    assert_contains(contents, "**union**", "spec §12.4");
    assert_contains(
        contents,
        "split at its **last** whitespace run",
        "spec §12.4",
    );
    let runs = section(&spec, "### 12.12 Mapping runs");
    assert_contains(
        runs,
        "never evaluated at an `InRelease` `Date`",
        "spec §12.12",
    );
    assert_contains(runs, "rapt never requests `dists/devel`", "spec §12.12");
    assert_lacks(runs, "lifecycle at the archive's `Date`", "spec §12.12");

    let plan = plan();
    assert_lacks(
        plan.as_str(),
        "`Lifecycle` as of the run's archive `Date`",
        "plan §6.12",
    );
    assert_contains(
        &plan,
        "as of the **current date** in normal mode",
        "plan §6.12",
    );
}

/// M4 / L1 / L2: configuration conventions, limits, overrides, and API
/// details that were dropped or ambiguous.
#[test]
fn cli_configuration_and_api_details_are_complete() {
    let spec = spec();
    let cli = section(&spec, "### 14.1 `tsp-mapper` (Phase 2)");
    for needle in [
        "[--jobs N]",
        "solver_max_packages",
        "max_index_bytes",
        "[limits.archive]",
        "durations there are positive integer **seconds**",
        "an unknown `--run` ID",
        "# arches",
        "# classification",
    ] {
        assert_contains(cli, needle, "spec §14.1");
    }
    for stale in [
        "wall-clock = \"30m\"",
        "release-ttl = \"1h\"",
        "conflicting run",
    ] {
        assert_lacks(cli, stale, "spec §14.1");
    }
    let api = section(&spec, "### 15.1 Mapping API");
    assert_contains(api, "pub source_cache: Option<PathBuf>", "spec §15.1");
    assert_contains(api, "pub jobs: NonZeroUsize", "spec §15.1");
    assert_contains(
        api,
        "Parsed { relations: Vec<Relation>, diagnostics",
        "spec §15.1",
    );
    let ranking = section(
        &spec,
        "### 12.7 System requirement rules, overrides, and ranking",
    );
    assert_contains(ranking, "section is `oldlibs`", "spec §12.7");
    assert_contains(ranking, "`transitional_selected`", "spec §12.7");
}

/// N2: Phase 1 is recorded as released.
#[test]
fn v0_1_0_is_recorded_as_released() {
    let phase_1 = repo_file("robigus/plans/phase_1_plan.md");
    assert_lacks(&phase_1, "pending `v0.1.0` tag", "phase_1_plan.md");
    assert_lacks(&phase_1, "- [ ] Tag `v0.1.0`", "phase_1_plan.md");
    for file in ["SECURITY.md", "robigus/SECURITY.md"] {
        assert_lacks(&repo_file(file), "(unreleased)", file);
    }
}
