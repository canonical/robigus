//! Cross-method dependency validation (`AnalysisStrategy::Validation`,
//! spec §7.6, §8.1; WP-3.7).
//!
//! Independently re-analyzes packages with a second method, diffs the resulting
//! dependency edge sets, and records disagreements in both `analysis_plan`
//! (`PlanRow.detail`), `metadata.options["validation_findings"]`, and
//! [`crate::ExpansionReport::validation_findings`]:
//!
//! 1. **General two-method edge diffing** ([`diff_node_edge_sets`]): compares
//!    two [`Edge`] slices for a [`PackageId`] across presence, resolved target,
//!    normalized version requirement, [`DependencyKind`] set, and canonical
//!    [`Predicate`].
//! 2. **`cargo metadata` vs. `toml_edit`** (`CargoMetadataVsTomlEdit`): compares
//!    sandboxed `cargo metadata` declarations and resolved in-tree targets
//!    against pure host-side `toml_edit` manifest parsing (surfacing `.cargo`
//!    `paths` / `[patch]` overrides and manifest-vs-resolver divergences).
//! 3. **`cargo metadata --filter-platform <triple>` vs. unfiltered [`Evaluator`]**
//!    (`CargoFilterPlatform`): runs `cargo metadata --filter-platform=<triple>`
//!    for representative Ubuntu target triples and compares Cargo/`rustc`'s
//!    resolved active dependency set against [`Evaluator`] predicate evaluation
//!    over the unfiltered graph (surfacing `rustc`-intrinsic `cfg(...)` atoms
//!    such as `target_has_atomic` or `panic` not modeled in static
//!    [`Configuration`] tables).
//! 4. **C/C++ static manifest vs. observed/tool output** (`CppManifestVsObserved`):
//!    cross-checks static CMake/Meson/Autotools/Make `PkgConfig` version
//!    constraints against sandboxed `pkg-config --modversion` and static
//!    declarations against completed build-observation runs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use cargo_metadata::{DependencyKind as CargoDepKind, Metadata, PackageId as CargoPackageId};
use serde::{Deserialize, Serialize};
use ubuntu_info_rust::Architecture;

use crate::analyzers::cargo::cfg::platform_to_predicate;
use crate::analyzers::{AnalysisContext, AnalyzerDiagnostic, AnalyzerOutput};
use crate::credentials::bounded;
use crate::dpkg::DpkgVersion;
use crate::model::{
    AnalysisStrategy, AnalyzerId, BuildSystem, DebianOperator, DependencyKind, Edge,
    EvidenceMethod, MachineArch, PackageId, PlanRow, PlanStatus, PlanSubject, RequirementKind,
    VersionConstraint,
};
use crate::predicate::{Atom, Configuration, Evaluator, Predicate, rust_target_triple};

/// Default maximum number of `--filter-platform <triple>` Cargo runs per root
/// when validation is enabled (2).
pub const DEFAULT_MAX_VALIDATION_PLATFORMS: usize = 2;

/// Hard upper bound on `--filter-platform <triple>` Cargo runs per root (8).
pub const MAX_VALIDATION_PLATFORMS: usize = 8;

/// Prefix written at the start of [`ValidationReport::plan_detail`] whenever
/// one or more disagreements were recorded (`"disagreements=<N>; ..."`).
pub(crate) const DISAGREEMENT_DETAIL_PREFIX: &str = "disagreements=";

/// Which cross-validation check produced a [`ValidationFinding`] (spec §7.6, §8.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationCheckKind {
    /// Unfiltered `cargo metadata` vs. host-side `toml_edit` manifest parser.
    CargoMetadataVsTomlEdit,
    /// `cargo metadata --filter-platform <triple>` vs. unfiltered [`Evaluator`].
    CargoFilterPlatform {
        /// Rust target triple passed to `--filter-platform` (for example
        /// `"x86_64-unknown-linux-gnu"`).
        triple: String,
    },
    /// C/C++ static manifest declarations vs. sandboxed `pkg-config` version
    /// probes or completed build-observation output.
    CppManifestVsObserved,
    /// Generic comparison between two named analysis methods.
    CrossMethod {
        /// Label of the primary method.
        primary: String,
        /// Label of the secondary method.
        secondary: String,
    },
}

impl fmt::Display for ValidationCheckKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CargoMetadataVsTomlEdit => f.write_str("cargo_metadata_vs_toml_edit"),
            Self::CargoFilterPlatform { triple } => {
                write!(f, "cargo_filter_platform[{}]", bounded(triple))
            }
            Self::CppManifestVsObserved => f.write_str("cpp_manifest_vs_observed"),
            Self::CrossMethod { primary, secondary } => {
                write!(
                    f,
                    "cross_method[{}_vs_{}]",
                    bounded(primary),
                    bounded(secondary)
                )
            }
        }
    }
}

/// Category of disagreement between two analysis methods on one requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationDisagreementKind {
    /// Present in the primary method's edge set, absent from the secondary method.
    OnlyInPrimary,
    /// Present in the secondary method's edge set, absent from the primary method.
    OnlyInSecondary,
    /// Both methods found the dependency, but resolved it to different target packages.
    TargetMismatch,
    /// Declared or resolved version constraints disagree.
    VersionReqMismatch,
    /// Dependency kind sets (`normal`, `build`, `development`, `runtime`) disagree.
    KindsMismatch,
    /// Canonical activation predicates disagree.
    PredicateMismatch,
}

impl ValidationDisagreementKind {
    /// Snake-case label for diagnostics and plan details.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OnlyInPrimary => "only_in_primary",
            Self::OnlyInSecondary => "only_in_secondary",
            Self::TargetMismatch => "target_mismatch",
            Self::VersionReqMismatch => "version_req_mismatch",
            Self::KindsMismatch => "kinds_mismatch",
            Self::PredicateMismatch => "predicate_mismatch",
        }
    }
}

/// One recorded disagreement discovered while cross-validating `package` (WP-3.7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ValidationFinding {
    /// Package whose outgoing dependency edges disagreed.
    pub package: PackageId,
    /// Cross-check that detected the divergence.
    pub check: ValidationCheckKind,
    /// Specific disagreement category.
    pub disagreement: ValidationDisagreementKind,
    /// Requirement namespace (`crate`, `pkg_config`, `soname`, etc.).
    pub requirement_kind: RequirementKind,
    /// Requirement name (`serde`, `zlib`, etc.).
    pub requirement_name: String,
    /// Summary of what the primary method produced.
    pub primary_summary: String,
    /// Summary of what the secondary method produced.
    pub secondary_summary: String,
}

impl fmt::Display for ValidationFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} on {}:{} ({}): primary={}, secondary={}",
            self.check,
            self.disagreement.as_str(),
            self.requirement_kind.as_str(),
            bounded(&self.requirement_name),
            bounded(&self.package.name),
            bounded(&self.primary_summary),
            bounded(&self.secondary_summary),
        )
    }
}

/// Aggregated validation summary for a single [`PackageId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Validated package identity.
    pub package: PackageId,
    /// Cross-checks that completed for `package`.
    pub checks_run: Vec<ValidationCheckKind>,
    /// Cross-checks attempted for `package` that failed or were skipped, with
    /// their bounded reason.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_checks: Vec<(ValidationCheckKind, String)>,
    /// Sorted, deduplicated disagreements found across `checks_run`.
    pub findings: Vec<ValidationFinding>,
}

impl ValidationReport {
    /// True when at least one check ran, no checks failed/skipped, and zero
    /// disagreements were found.
    pub fn is_clean(&self) -> bool {
        !self.checks_run.is_empty() && self.skipped_checks.is_empty() && self.findings.is_empty()
    }

    /// Resulting [`PlanStatus`] (`Skipped` when no check completed at all,
    /// `Complete` otherwise).
    pub fn plan_status(&self) -> PlanStatus {
        if self.checks_run.is_empty() {
            PlanStatus::Skipped
        } else {
            PlanStatus::Complete
        }
    }

    /// Formats the canonical `analysis_plan.detail` string for [`AnalysisStrategy::Validation`].
    ///
    /// When `findings` is non-empty, starts with `"disagreements=<N>; "` before
    /// any untrusted text so [`crate::Store::check`] can always identify the
    /// exact count even when `bounded()` truncates long lists at 512 characters.
    pub fn plan_detail(&self) -> String {
        let skipped_suffix = if self.skipped_checks.is_empty() {
            String::new()
        } else {
            let parts: Vec<String> = self
                .skipped_checks
                .iter()
                .map(|(chk, reason)| format!("{chk}: {}", bounded(reason)))
                .collect();
            format!(
                "; {} check(s) skipped/failed ({})",
                self.skipped_checks.len(),
                parts.join(", ")
            )
        };

        if self.checks_run.is_empty() {
            return bounded(&format!("no validation checks completed{skipped_suffix}"));
        }

        let check_names: Vec<String> = self.checks_run.iter().map(ToString::to_string).collect();
        let checks_label = check_names.join(", ");
        if self.findings.is_empty() {
            bounded(&format!(
                "validated {} check(s) ({checks_label}): 0 disagreement(s){skipped_suffix}",
                self.checks_run.len()
            ))
        } else {
            let items: Vec<String> = self.findings.iter().map(ToString::to_string).collect();
            bounded(&format!(
                "{DISAGREEMENT_DETAIL_PREFIX}{}; validated {} check(s) ({checks_label}){skipped_suffix}: {}",
                self.findings.len(),
                self.checks_run.len(),
                items.join("; ")
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ComparableEdgeSig {
    version_req: Option<String>,
    kinds: BTreeSet<DependencyKind>,
    predicate: String,
    to: Option<PackageId>,
}

impl ComparableEdgeSig {
    fn from_edge(edge: &Edge) -> Self {
        Self {
            version_req: normalize_version_req_text(edge.requirement.version_req.as_ref()),
            kinds: edge.kinds.clone(),
            predicate: edge.predicate.canonicalized().canonical_text(),
            to: edge.to.clone(),
        }
    }

    fn matches_declaration(&self, other: &Self) -> bool {
        let target_ok = match (&self.to, &other.to) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
        self.version_req == other.version_req
            && self.kinds == other.kinds
            && self.predicate == other.predicate
            && target_ok
    }

    fn summary(&self) -> String {
        let ver = self.version_req.as_deref().unwrap_or("none");
        let kinds = format_kinds(&self.kinds);
        match &self.to {
            Some(target) => format!(
                "version_req={ver}, kinds=[{kinds}], predicate={}, to={} {}",
                self.predicate, target.name, target.version
            ),
            None => format!(
                "version_req={ver}, kinds=[{kinds}], predicate={}",
                self.predicate
            ),
        }
    }
}

/// Diffs two outgoing [`Edge`] sets for `package` and returns sorted,
/// deduplicated [`ValidationFinding`]s (spec §7.6; WP-3.7).
///
/// When one method resolves targets (`to = Some(...)`) while the other is
/// declaration-only (`to = None`), `to` is compared only when both sides carry
/// `Some(...)`.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeSet;
/// use robigus::model::{Confidence, Ecosystem, PackageVersion};
/// use robigus::{
///     DependencyKind, Edge, PackageId, Predicate, Requirement, RequirementKind, SourceId,
///     SourceKind, ValidationCheckKind, ValidationDisagreementKind, diff_node_edge_sets,
/// };
///
/// let pkg = PackageId {
///     name: "demo".into(),
///     version: PackageVersion::from_stored_text(Ecosystem::Rust, "0.1.0"),
///     source_id: SourceId {
///         kind: SourceKind::Path { path: "/src/demo".into() },
///         precise: None,
///     },
///     ecosystem: Ecosystem::Rust,
/// };
/// let primary = vec![Edge {
///     from: pkg.clone(),
///     to: None,
///     requirement: Requirement {
///         kind: RequirementKind::Crate,
///         name: "serde".into(),
///         version_req: None,
///     },
///     kinds: BTreeSet::from([DependencyKind::Normal]),
///     predicate: Predicate::TRUE,
///     confidence: Confidence::new(75),
///     evidence: Vec::new(),
/// }];
/// let secondary = Vec::new();
///
/// let findings = diff_node_edge_sets(
///     &pkg,
///     ValidationCheckKind::CargoMetadataVsTomlEdit,
///     &primary,
///     &secondary,
/// );
/// assert_eq!(findings.len(), 1);
/// assert_eq!(findings[0].disagreement, ValidationDisagreementKind::OnlyInPrimary);
/// ```
pub fn diff_node_edge_sets(
    package: &PackageId,
    check: ValidationCheckKind,
    primary_edges: &[Edge],
    secondary_edges: &[Edge],
) -> Vec<ValidationFinding> {
    let mut by_req_primary: BTreeMap<(RequirementKind, String), Vec<ComparableEdgeSig>> =
        BTreeMap::new();
    for edge in primary_edges {
        if &edge.from == package {
            by_req_primary
                .entry((edge.requirement.kind, edge.requirement.name.clone()))
                .or_default()
                .push(ComparableEdgeSig::from_edge(edge));
        }
    }
    let mut by_req_secondary: BTreeMap<(RequirementKind, String), Vec<ComparableEdgeSig>> =
        BTreeMap::new();
    for edge in secondary_edges {
        if &edge.from == package {
            by_req_secondary
                .entry((edge.requirement.kind, edge.requirement.name.clone()))
                .or_default()
                .push(ComparableEdgeSig::from_edge(edge));
        }
    }

    let all_keys: BTreeSet<(RequirementKind, String)> = by_req_primary
        .keys()
        .chain(by_req_secondary.keys())
        .cloned()
        .collect();

    let mut findings = Vec::new();
    for (req_kind, req_name) in all_keys {
        let mut p_list = by_req_primary
            .remove(&(req_kind, req_name.clone()))
            .unwrap_or_default();
        let mut s_list = by_req_secondary
            .remove(&(req_kind, req_name.clone()))
            .unwrap_or_default();
        p_list.sort();
        p_list.dedup();
        s_list.sort();
        s_list.dedup();

        // Remove exact 1-to-1 declaration matches first.
        let mut s_used = vec![false; s_list.len()];
        let mut p_unmatched = Vec::new();
        for p_sig in p_list {
            if let Some(pos) = s_list
                .iter()
                .enumerate()
                .position(|(idx, s_sig)| !s_used[idx] && p_sig.matches_declaration(s_sig))
            {
                s_used[pos] = true;
            } else {
                p_unmatched.push(p_sig);
            }
        }
        let s_unmatched: Vec<ComparableEdgeSig> = s_list
            .into_iter()
            .enumerate()
            .filter_map(|(idx, s)| (!s_used[idx]).then_some(s))
            .collect();

        if p_unmatched.len() == 1 && s_unmatched.len() == 1 {
            let p = &p_unmatched[0];
            let s = &s_unmatched[0];
            let disagreement = if p.version_req == s.version_req
                && p.kinds == s.kinds
                && p.predicate == s.predicate
                && p.to != s.to
            {
                ValidationDisagreementKind::TargetMismatch
            } else if p.version_req != s.version_req {
                ValidationDisagreementKind::VersionReqMismatch
            } else if p.kinds != s.kinds {
                ValidationDisagreementKind::KindsMismatch
            } else {
                ValidationDisagreementKind::PredicateMismatch
            };
            findings.push(ValidationFinding {
                package: package.clone(),
                check: check.clone(),
                disagreement,
                requirement_kind: req_kind,
                requirement_name: req_name,
                primary_summary: p.summary(),
                secondary_summary: s.summary(),
            });
            continue;
        }

        for p in p_unmatched {
            findings.push(ValidationFinding {
                package: package.clone(),
                check: check.clone(),
                disagreement: ValidationDisagreementKind::OnlyInPrimary,
                requirement_kind: req_kind,
                requirement_name: req_name.clone(),
                primary_summary: p.summary(),
                secondary_summary: "absent".into(),
            });
        }
        for s in s_unmatched {
            findings.push(ValidationFinding {
                package: package.clone(),
                check: check.clone(),
                disagreement: ValidationDisagreementKind::OnlyInSecondary,
                requirement_kind: req_kind,
                requirement_name: req_name.clone(),
                primary_summary: "absent".into(),
                secondary_summary: s.summary(),
            });
        }
    }

    findings.sort();
    findings.dedup();
    findings
}

/// Cross-checks `cargo metadata` crate edges on `package` against `toml_edit`
/// (`build_offline_output` + in-tree `path = "…"` target expectations).
pub(crate) fn diff_cargo_metadata_vs_toml_edit(
    package: &PackageId,
    metadata_edges: &[Edge],
    toml_edit_edges: &[Edge],
    expected_in_tree_targets: &BTreeMap<(PackageId, String), PackageId>,
) -> Vec<ValidationFinding> {
    let meta_crates: Vec<Edge> = metadata_edges
        .iter()
        .filter(|e| &e.from == package && e.requirement.kind == RequirementKind::Crate)
        .cloned()
        .collect();
    let toml_crates: Vec<Edge> = toml_edit_edges
        .iter()
        .filter(|e| &e.from == package && e.requirement.kind == RequirementKind::Crate)
        .cloned()
        .collect();

    let mut findings = diff_node_edge_sets(
        package,
        ValidationCheckKind::CargoMetadataVsTomlEdit,
        &meta_crates,
        &toml_crates,
    );

    // Also verify in-tree `path = "…"` targets against `.cargo/config.toml`
    // `paths` or `[patch]` overrides that redirect resolution to a different
    // crate identity or version than `Cargo.toml` declared directly.
    for edge in &meta_crates {
        if let Some(actual_to) = &edge.to
            && let Some(expected_to) =
                expected_in_tree_targets.get(&(package.clone(), edge.requirement.name.clone()))
            && actual_to != expected_to
        {
            findings.push(ValidationFinding {
                package: package.clone(),
                check: ValidationCheckKind::CargoMetadataVsTomlEdit,
                disagreement: ValidationDisagreementKind::TargetMismatch,
                requirement_kind: RequirementKind::Crate,
                requirement_name: edge.requirement.name.clone(),
                primary_summary: format!("resolved to {} {}", actual_to.name, actual_to.version),
                secondary_summary: format!(
                    "manifest path points to {} {}",
                    expected_to.name, expected_to.version
                ),
            });
        }
    }

    findings.sort();
    findings.dedup();
    findings
}

/// Selects up to `max_platforms.min(MAX_VALIDATION_PLATFORMS)` distinct
/// `(Architecture, target_triple)` pairs from `configuration` for
/// `cargo metadata --filter-platform <triple>` cross-validation.
pub(crate) fn select_cargo_validation_platforms(
    configuration: &Configuration,
    edges: &[Edge],
    max_platforms: usize,
) -> Vec<(Architecture, &'static str)> {
    let cap = max_platforms.min(MAX_VALIDATION_PLATFORMS);
    if cap == 0 || configuration.platform != "linux" {
        return Vec::new();
    }

    let mut available: Vec<Architecture> = Vec::new();
    let mut seen_triples: BTreeSet<&'static str> = BTreeSet::new();
    for arch in configuration.arches.iter().flat_map(|a| a.expand()) {
        if let MachineArch::Ubuntu(uarch) = arch {
            let triple = rust_target_triple(uarch);
            if seen_triples.insert(triple) {
                available.push(uarch);
            }
        }
    }
    if available.is_empty() {
        return Vec::new();
    }
    if available.len() == 1 {
        let only = available[0];
        return vec![(only, rust_target_triple(only))];
    }

    let mut selected: Vec<(Architecture, &'static str)> = Vec::new();
    let mut push_arch = |cand: Architecture| {
        if selected.len() < cap
            && available.contains(&cand)
            && !selected.iter().any(|(_, t)| *t == rust_target_triple(cand))
        {
            selected.push((cand, rust_target_triple(cand)));
        }
    };

    // Honor any explicit `target_cfg["target"]` or `target_cfg["target_arch"]` override first.
    if let Some(explicit_triple) = configuration.target_cfg.get("target") {
        for &cand in &available {
            if rust_target_triple(cand) == explicit_triple.as_str() {
                push_arch(cand);
            }
        }
    }
    if let Some(explicit_arch) = configuration.target_cfg.get("target_arch") {
        for cand in arch_candidates_for_cfg_pair("target_arch", explicit_arch) {
            push_arch(cand);
        }
    }

    push_arch(Architecture::Amd64);
    for edge in edges {
        for hinted in hinted_architectures_in_predicate(&edge.predicate) {
            push_arch(hinted);
        }
    }
    if selected.is_empty()
        && let Some(&fallback) = available.first()
    {
        selected.push((fallback, rust_target_triple(fallback)));
    }

    selected
}

fn hinted_architectures_in_predicate(pred: &Predicate) -> Vec<Architecture> {
    let mut out = Vec::new();
    collect_arch_hints(pred, &mut out);
    out
}

fn collect_arch_hints(pred: &Predicate, out: &mut Vec<Architecture>) {
    match pred {
        Predicate::And(ops) | Predicate::Or(ops) => {
            for op in ops {
                collect_arch_hints(op, out);
            }
        }
        Predicate::Not(inner) => collect_arch_hints(inner, out),
        Predicate::Atom(Atom::Arch(MachineArch::Ubuntu(a))) => out.push(*a),
        Predicate::Atom(Atom::Cfg { key, value }) => {
            out.extend(arch_candidates_for_cfg_pair(key, value));
        }
        Predicate::Atom(_) => {}
    }
}

fn arch_candidates_for_cfg_pair(key: &str, value: &str) -> Vec<Architecture> {
    match (key, value) {
        ("target_arch", "aarch64") | ("target", "aarch64-unknown-linux-gnu") => {
            vec![Architecture::Arm64]
        }
        ("target_arch", "s390x")
        | ("target", "s390x-unknown-linux-gnu")
        | ("target_endian", "big") => vec![Architecture::S390x],
        ("target_arch", "arm") | ("target", "armv7-unknown-linux-gnueabihf") => {
            vec![Architecture::Armhf]
        }
        ("target_arch", "x86") | ("target", "i686-unknown-linux-gnu") => {
            vec![Architecture::I386]
        }
        // Both `armhf` and `i386` are 32-bit; `push_arch` intersects with `available`.
        ("target_pointer_width", "32") => vec![Architecture::Armhf, Architecture::I386],
        ("target_arch", "powerpc64") | ("target", "powerpc64le-unknown-linux-gnu") => {
            vec![Architecture::Ppc64el]
        }
        ("target_arch", "riscv64") | ("target", "riscv64gc-unknown-linux-gnu") => {
            vec![Architecture::Riscv64]
        }
        ("target_arch", "x86_64") | ("target", "x86_64-unknown-linux-gnu") => {
            vec![Architecture::Amd64]
        }
        _ => Vec::new(),
    }
}

/// Compares active dependencies in `filtered_metadata.resolve` (`cargo metadata
/// --filter-platform=<triple>`) for workspace member `package` against
/// [`Evaluator`] predicate evaluation over `unfiltered_edges` (spec §8.1; WP-3.7).
#[allow(clippy::too_many_arguments)]
pub(crate) fn diff_cargo_filter_platform_vs_evaluator(
    package: &PackageId,
    expected_pkg_rel_dir: &Path,
    sandbox_source_root: &Path,
    canonical_host_root: &Path,
    is_workspace_member: bool,
    arch: Architecture,
    triple: &str,
    base_configuration: &Configuration,
    active_features_by_pkg: &BTreeMap<String, BTreeSet<String>>,
    unfiltered_edges: &[Edge],
    filtered_metadata: &Metadata,
) -> Result<Vec<ValidationFinding>, String> {
    let check = ValidationCheckKind::CargoFilterPlatform {
        triple: triple.to_string(),
    };

    // 1. Build single-architecture `Configuration` for `arch` overlaid with
    //    `base_configuration` and unified `active_features` so `Evaluator` can
    //    evaluate both `unfiltered_edges` AND per-`DepKindInfo` `target` filters.
    let mut eval_cfg = Configuration::for_arch(MachineArch::Ubuntu(arch));
    eval_cfg.build_profiles = base_configuration.build_profiles.clone();
    eval_cfg.env = base_configuration.env.clone();
    eval_cfg.series = base_configuration.series.clone();
    for (k, v) in &base_configuration.target_cfg {
        if !matches!(
            k.as_str(),
            "target_arch" | "target" | "target_endian" | "target_pointer_width"
        ) {
            eval_cfg.target_cfg.insert(k.clone(), v.clone());
        }
    }
    eval_cfg.features = active_features_by_pkg.clone();
    for (pkg_name, feats) in &base_configuration.features {
        eval_cfg
            .features
            .entry(pkg_name.clone())
            .or_default()
            .extend(feats.iter().cloned());
    }
    let evaluator = Evaluator::new(eval_cfg);

    // 2. Match `package` strictly by workspace membership, `source.is_none()`,
    //    and manifest directory relative to `sandbox_source_root` so a registry
    //    or `[patch]` crate with the same `(name, version)` can never shadow it.
    let ws_member_set: BTreeSet<&CargoPackageId> =
        filtered_metadata.workspace_members.iter().collect();
    let pkgs_by_id: BTreeMap<_, _> = filtered_metadata
        .packages
        .iter()
        .map(|p| (&p.id, p))
        .collect();
    let cargo_pkg = filtered_metadata
        .packages
        .iter()
        .find(|p| {
            if is_workspace_member && !ws_member_set.contains(&p.id) {
                return false;
            }
            if p.source.is_some()
                || p.name != package.name
                || package.version.to_string() != p.version.to_string()
            {
                return false;
            }
            let Some(manifest_dir) = p.manifest_path.as_std_path().parent() else {
                return false;
            };
            let rel = manifest_dir
                .strip_prefix(sandbox_source_root)
                .or_else(|_| manifest_dir.strip_prefix(canonical_host_root));
            rel.is_ok_and(|r| r == expected_pkg_rel_dir)
        })
        .ok_or_else(|| {
            format!(
                "package '{} {}' at '{}' missing from cargo metadata --filter-platform={triple}",
                package.name,
                package.version,
                expected_pkg_rel_dir.display()
            )
        })?;

    let resolve = filtered_metadata.resolve.as_ref().ok_or_else(|| {
        format!("cargo metadata --filter-platform={triple} returned no resolve graph")
    })?;
    let rnode = resolve
        .nodes
        .iter()
        .find(|n| n.id == cargo_pkg.id)
        .ok_or_else(|| {
            format!(
                "package '{} {}' missing from --filter-platform={triple} resolve nodes",
                package.name, package.version
            )
        })?;

    let mut cargo_active: BTreeMap<String, BTreeSet<DependencyKind>> = BTreeMap::new();
    for dep in &rnode.deps {
        let Some(target_pkg) = pkgs_by_id.get(&dep.pkg) else {
            continue;
        };
        let mut filtered_kinds = BTreeSet::new();
        let mut all_declared_kinds = BTreeSet::new();
        if dep.dep_kinds.is_empty() {
            filtered_kinds.insert(DependencyKind::Normal);
            all_declared_kinds.insert(DependencyKind::Normal);
        } else {
            for dk in &dep.dep_kinds {
                let Some(mapped) = map_cargo_dep_kind(dk.kind) else {
                    continue;
                };
                if !is_workspace_member && mapped == DependencyKind::Development {
                    continue;
                }
                all_declared_kinds.insert(mapped);
                // Cargo filters which `NodeDep` entries appear in `rnode.deps` by
                // `--filter-platform`, but retains all `DepKindInfo` entries on an
                // included `NodeDep` (for example `{Normal, cfg(unix)}` alongside
                // `{Build, cfg(windows)}`). Filter per-kind `dk.target` here; if
                // every `dk.target` evaluated to `false` under `evaluator`, Cargo
                // included `dep` via a `rustc`-intrinsic `cfg` atom (e.g.
                // `target_has_atomic`), so keep `all_declared_kinds` to surface
                // the divergence!
                let target_active = match &dk.target {
                    None => true,
                    Some(platform) => platform_to_predicate(platform)
                        .is_ok_and(|pred| evaluator.evaluate(&pred, Some(&package.name))),
                };
                if target_active {
                    filtered_kinds.insert(mapped);
                }
            }
        }
        let effective = if !filtered_kinds.is_empty() {
            filtered_kinds
        } else {
            all_declared_kinds
        };
        if !effective.is_empty() {
            cargo_active
                .entry(target_pkg.name.to_string())
                .or_default()
                .extend(effective);
        }
    }

    let mut eval_active: BTreeMap<String, BTreeSet<DependencyKind>> = BTreeMap::new();
    for edge in unfiltered_edges {
        if &edge.from != package || edge.requirement.kind != RequirementKind::Crate {
            continue;
        }
        if evaluator.evaluate(&edge.predicate, Some(&package.name)) {
            let mut kinds = edge.kinds.clone();
            if !is_workspace_member {
                kinds.remove(&DependencyKind::Development);
            }
            if !kinds.is_empty() {
                eval_active
                    .entry(edge.requirement.name.clone())
                    .or_default()
                    .extend(kinds);
            }
        }
    }

    let all_crates: BTreeSet<String> = cargo_active
        .keys()
        .chain(eval_active.keys())
        .cloned()
        .collect();

    let mut findings = Vec::new();
    for crate_name in all_crates {
        match (cargo_active.get(&crate_name), eval_active.get(&crate_name)) {
            (Some(c_kinds), Some(e_kinds)) if c_kinds == e_kinds => {}
            (Some(c_kinds), Some(e_kinds)) => {
                findings.push(ValidationFinding {
                    package: package.clone(),
                    check: check.clone(),
                    disagreement: ValidationDisagreementKind::KindsMismatch,
                    requirement_kind: RequirementKind::Crate,
                    requirement_name: crate_name,
                    primary_summary: format!("active kinds=[{}]", format_kinds(c_kinds)),
                    secondary_summary: format!("evaluated kinds=[{}]", format_kinds(e_kinds)),
                });
            }
            (Some(c_kinds), None) => {
                let preds: Vec<String> = unfiltered_edges
                    .iter()
                    .filter(|e| {
                        &e.from == package
                            && e.requirement.kind == RequirementKind::Crate
                            && e.requirement.name == crate_name
                    })
                    .map(|e| e.predicate.canonicalized().canonical_text())
                    .collect();
                let pred_desc = if preds.is_empty() {
                    "unrecorded".to_string()
                } else {
                    preds.join(" | ")
                };
                findings.push(ValidationFinding {
                    package: package.clone(),
                    check: check.clone(),
                    disagreement: ValidationDisagreementKind::OnlyInPrimary,
                    requirement_kind: RequirementKind::Crate,
                    requirement_name: crate_name,
                    primary_summary: format!(
                        "active on {triple} (kinds=[{}])",
                        format_kinds(c_kinds)
                    ),
                    secondary_summary: format!("Evaluator evaluated ({pred_desc}) to false"),
                });
            }
            (None, Some(e_kinds)) => {
                findings.push(ValidationFinding {
                    package: package.clone(),
                    check: check.clone(),
                    disagreement: ValidationDisagreementKind::OnlyInSecondary,
                    requirement_kind: RequirementKind::Crate,
                    requirement_name: crate_name,
                    primary_summary: format!("inactive on {triple}"),
                    secondary_summary: format!(
                        "Evaluator evaluated active (kinds=[{}])",
                        format_kinds(e_kinds)
                    ),
                });
            }
            (None, None) => {}
        }
    }

    findings.sort();
    findings.dedup();
    Ok(findings)
}

fn map_cargo_dep_kind(kind: CargoDepKind) -> Option<DependencyKind> {
    match kind {
        CargoDepKind::Normal => Some(DependencyKind::Normal),
        CargoDepKind::Build => Some(DependencyKind::Build),
        CargoDepKind::Development => Some(DependencyKind::Development),
        _ => None,
    }
}

/// Cross-validates C/C++ packages in `output` when `ctx.limits.validate` is
/// enabled, using explicit typed outcomes from `resolve_pkg_config_modules` and
/// `observe_cpp_packages`:
/// - When `pkg-config` resolved `.pc` module versions (`resolved_pc_by_pkg`),
///   verifies that each resolved version satisfies any static manifest
///   `VersionConstraint::Debian` (without flagging host-missing `.pc` modules
///   as analyzer disagreements).
/// - When `BuildObservation` succeeded (`observed_ok_pkgs`), diffs static
///   `PkgConfig` declarations against observed `PkgConfig` calls.
pub(crate) fn validate_cpp_packages(
    pkg_dirs_and_systems: &BTreeMap<PackageId, (PathBuf, BTreeSet<BuildSystem>)>,
    resolved_pc_by_pkg: &BTreeMap<PackageId, BTreeMap<String, String>>,
    observed_ok_pkgs: &BTreeSet<PackageId>,
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) {
    if !ctx.limits.validate || pkg_dirs_and_systems.is_empty() {
        return;
    }

    for (pkg_id, (pkg_rel_dir, _)) in pkg_dirs_and_systems {
        let obs_completed = observed_ok_pkgs.contains(pkg_id);
        let pc_versions = resolved_pc_by_pkg.get(pkg_id);

        if !obs_completed && pc_versions.is_none() {
            let mut row = PlanRow::new(
                PlanSubject::Package(pkg_id.clone()),
                AnalyzerId::Cpp,
                AnalysisStrategy::Validation,
                None,
                PlanStatus::Skipped,
            );
            row.detail = Some(
                "no completed secondary pkg-config or build-observation pass: C/C++ cross-validation skipped"
                    .into(),
            );
            output.plan.push(row);
            continue;
        }

        let mut findings = Vec::new();

        // 1. Check static `VersionConstraint::Debian` against `pkg-config --modversion`
        //    for modules actually resolved in the sandbox (missing host `.pc` files
        //    are normal Phase 2 archive-mapping inputs, not method disagreements).
        if let Some(ver_map) = pc_versions {
            for edge in &output.edges {
                if &edge.from != pkg_id || edge.requirement.kind != RequirementKind::PkgConfig {
                    continue;
                }
                let has_static = edge
                    .evidence
                    .iter()
                    .any(|ev| ev.method == EvidenceMethod::SourceScan);
                if !has_static {
                    continue;
                }
                if let (Some(VersionConstraint::Debian { op, target_version }), Some(actual_raw)) = (
                    &edge.requirement.version_req,
                    ver_map.get(&edge.requirement.name),
                ) && let (Ok(req_ver), Ok(act_ver)) = (
                    DpkgVersion::parse(target_version),
                    DpkgVersion::parse(actual_raw),
                ) && !satisfies_debian_op(&act_ver, *op, &req_ver)
                {
                    findings.push(ValidationFinding {
                        package: pkg_id.clone(),
                        check: ValidationCheckKind::CppManifestVsObserved,
                        disagreement: ValidationDisagreementKind::VersionReqMismatch,
                        requirement_kind: RequirementKind::PkgConfig,
                        requirement_name: edge.requirement.name.clone(),
                        primary_summary: format!(
                            "static manifest requires {} {}",
                            op.as_str(),
                            target_version
                        ),
                        secondary_summary: format!(
                            "sandbox pkg-config resolved version {}",
                            bounded(actual_raw)
                        ),
                    });
                }
            }
        }

        // 2. When `BuildObservation` exited `0`, compare static `PkgConfig`
        //    declarations against observed `pkg-config` invocations.
        if obs_completed {
            for edge in &output.edges {
                if &edge.from != pkg_id || edge.requirement.kind != RequirementKind::PkgConfig {
                    continue;
                }
                let has_static = edge
                    .evidence
                    .iter()
                    .any(|ev| ev.method == EvidenceMethod::SourceScan);
                let has_observed = edge
                    .evidence
                    .iter()
                    .any(|ev| ev.method == EvidenceMethod::BuildObservation);
                match (has_static, has_observed) {
                    (true, false) => findings.push(ValidationFinding {
                        package: pkg_id.clone(),
                        check: ValidationCheckKind::CppManifestVsObserved,
                        disagreement: ValidationDisagreementKind::OnlyInPrimary,
                        requirement_kind: RequirementKind::PkgConfig,
                        requirement_name: edge.requirement.name.clone(),
                        primary_summary: "declared in static build description".into(),
                        secondary_summary: "not queried during successful build observation".into(),
                    }),
                    (false, true) => findings.push(ValidationFinding {
                        package: pkg_id.clone(),
                        check: ValidationCheckKind::CppManifestVsObserved,
                        disagreement: ValidationDisagreementKind::OnlyInSecondary,
                        requirement_kind: RequirementKind::PkgConfig,
                        requirement_name: edge.requirement.name.clone(),
                        primary_summary: "absent from static build description".into(),
                        secondary_summary: "queried during successful build observation".into(),
                    }),
                    _ => {}
                }
            }
        }

        findings.sort();
        findings.dedup();
        for f in &findings {
            output.diagnostics.push(AnalyzerDiagnostic {
                path: pkg_rel_dir.clone(),
                message: f.to_string(),
            });
        }
        let report = ValidationReport {
            package: pkg_id.clone(),
            checks_run: vec![ValidationCheckKind::CppManifestVsObserved],
            skipped_checks: Vec::new(),
            findings: findings.clone(),
        };
        output.validation_findings.extend(findings);

        let mut row = PlanRow::new(
            PlanSubject::Package(pkg_id.clone()),
            AnalyzerId::Cpp,
            AnalysisStrategy::Validation,
            None,
            report.plan_status(),
        );
        row.attempts = 1;
        row.detail = Some(report.plan_detail());
        output.plan.push(row);
    }
}

fn satisfies_debian_op(actual: &DpkgVersion, op: DebianOperator, target: &DpkgVersion) -> bool {
    match op {
        DebianOperator::Lt => actual < target,
        DebianOperator::Le => actual <= target,
        DebianOperator::Eq => actual == target,
        DebianOperator::Ge => actual >= target,
        DebianOperator::Gt => actual > target,
    }
}

fn normalize_version_req_text(constraint: Option<&VersionConstraint>) -> Option<String> {
    let c = constraint?;
    match c {
        VersionConstraint::Any => Some("*".to_string()),
        VersionConstraint::SemVer(req) if *req == semver::VersionReq::STAR => Some("*".to_string()),
        VersionConstraint::SemVer(req) => Some(req.to_string()),
        other => Some(other.requirement_text()),
    }
}

fn format_kinds(kinds: &BTreeSet<DependencyKind>) -> String {
    kinds
        .iter()
        .map(|k| match k {
            DependencyKind::Normal => "normal",
            DependencyKind::Build => "build",
            DependencyKind::Development => "development",
            DependencyKind::Runtime => "runtime",
        })
        .collect::<Vec<_>>()
        .join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Confidence, Ecosystem, PackageVersion, Requirement, SourceId, SourceKind};

    #[test]
    fn platform_selection_caps_at_max_honors_target_cfg_and_handles_32bit_arches() {
        let mut cfg = Configuration::default_analysis();
        cfg.arches.insert(MachineArch::Ubuntu(Architecture::I386));
        cfg.target_cfg
            .insert("target_arch".into(), "aarch64".into());

        let dummy_pkg = PackageId {
            name: "p".into(),
            version: PackageVersion::from_stored_text(Ecosystem::Rust, "0.1.0"),
            source_id: SourceId {
                kind: SourceKind::Path { path: "/p".into() },
                precise: None,
            },
            ecosystem: Ecosystem::Rust,
        };
        let ptr32_edge = Edge {
            from: dummy_pkg,
            to: None,
            requirement: Requirement {
                kind: RequirementKind::Crate,
                name: "x".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Normal]),
            predicate: Predicate::cfg("target_pointer_width", "32"),
            confidence: Confidence::new(75),
            evidence: Vec::new(),
        };

        // L1: requesting 999 platforms clamps at `MAX_VALIDATION_PLATFORMS` (8).
        let capped = select_cargo_validation_platforms(&cfg, &[ptr32_edge], 999);
        assert!(capped.len() <= MAX_VALIDATION_PLATFORMS);
        // L4: explicit `target_cfg["target_arch"] = "aarch64"` comes first!
        assert_eq!(capped[0].0, Architecture::Arm64);
        // L4: both 32-bit architectures (`Armhf` and `I386`) are included when in `cfg.arches`!
        assert!(capped.iter().any(|(a, _)| *a == Architecture::Armhf));
        assert!(capped.iter().any(|(a, _)| *a == Architecture::I386));
    }
}
