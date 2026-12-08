//! C/C++/assembly project analyzer and build-system strategies
//! (spec §7.3, §8.2; WP-3.1, WP-3.2, WP-3.3).
//!
//! CMake (`CMakeLists.txt`), Meson (`meson.build`), Autotools (`configure.ac` /
//! `configure`), and Make (`GNUmakefile`, `makefile`, `Makefile`) are executed
//! as static strategies inside this analyzer, paired with `#include <...>`
//! system-header scanning over C/C++/preprocessed-assembly sources and optional
//! sandboxed `pkg-config --exists` / `--modversion` introspection when a
//! [`crate::Sandbox`] is provided.
//!
//! Discovered native dependencies are emitted as unresolved [`Edge`]s
//! (`to = None`) carrying [`EvidenceMethod::SourceScan`] at tier L2 (and
//! cross-validated [`EvidenceMethod::ToolOutput`] when `pkg-config` resolves a
//! module inside the sandbox) for Phase 2 Ubuntu archive mapping.

mod autotools;
mod cmake;
mod headers;
mod make;
mod meson;
mod pkg_config;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use semver::Version;
use serde::Serialize;

use self::headers::{MAX_LOCATIONS_PER_HEADER, is_header_scannable_source, scan_system_includes};
use crate::analyzers::cargo::{
    find_ancestor_workspace_version, is_contained_regular_file, node_rel_path,
    read_contained_bytes, read_contained_utf8, resolve_contained_file_path, resolve_contained_path,
};
use crate::analyzers::{
    AnalysisContext, AnalyzerDiagnostic, AnalyzerLimits, AnalyzerOutput, NetworkMode,
};
use crate::detect::{DetectionLimits, ProjectTree, detect};
use crate::error::AnalyzerError;
use crate::fetch::FetchedSource;
use crate::model::{
    AnalysisStrategy, AnalyzerId, BuildSystem, Confidence, DebianOperator, DependencyKind,
    Ecosystem, Edge, Evidence, EvidenceMethod, Node, PackageId, PackageVersion, PlanRow,
    PlanStatus, PlanSubject, Requirement, RequirementKind, SourceId, SourceLocation,
    VersionConstraint,
};
use crate::predicate::Predicate;
use crate::sandbox::NetworkAccess;

/// Per-file cap on findings so generated or hostile build files cannot flood
/// the graph.
pub(super) const MAX_FINDINGS_PER_FILE: usize = 2_000;

/// Maximum number of source/header files scanned per root for `#include <...>`.
const MAX_SOURCE_FILES_SCANNED: usize = 50_000;

/// Tier L2 confidence for declarations in `CMakeLists.txt`, `meson.build`,
/// `configure.ac`, and `Makefile` (spec §5.3).
const BUILD_FILE_CONFIDENCE: Confidence = Confidence::new(50);

/// Tier L2 confidence for `#include <...>` preprocessor scans (spec §5.3).
const HEADER_SCAN_CONFIDENCE: Confidence = Confidence::new(45);

/// One requirement statically discovered by the `cpp` analyzer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CppFinding {
    /// Tree-relative path of the file containing the declaration.
    pub path: PathBuf,
    /// 1-based starting line of the construct.
    pub start_line: u64,
    /// 1-based ending line of the construct.
    pub end_line: u64,
    /// Requirement kind (`PkgConfig`, `Header`, `Soname`, `Tool`, `Generic`).
    pub kind: RequirementKind,
    /// Module, header path, library soname, tool, or package name.
    pub name: String,
    /// Optional version constraint declared on the requirement.
    pub version_req: Option<VersionConstraint>,
    /// Dependency categories (`Build`, `Normal`, …).
    pub dep_kinds: BTreeSet<DependencyKind>,
    /// Human-readable provenance summary stored in [`Evidence::detail`].
    pub detail: String,
}

#[derive(Debug, Clone)]
pub(super) struct RawFinding {
    pub(super) start_line: u64,
    pub(super) end_line: u64,
    pub(super) kind: RequirementKind,
    pub(super) name: String,
    pub(super) version_req: Option<VersionConstraint>,
    pub(super) dep_kinds: BTreeSet<DependencyKind>,
    pub(super) detail: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct DeclaredProject {
    pub(super) name: Option<String>,
    pub(super) version: Option<String>,
}

/// Scans C, C++, or preprocessed-assembly `source` text from `relative_path`
/// for `#include <...>` and `#include_next <...>` system headers, returning
/// deterministic, deduplicated [`CppFinding`]s (spec §8.2; WP-3.2).
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use robigus::RequirementKind;
/// use robigus::analyzers::scan_headers;
///
/// let src = r#"
/// // #include <commented.h>
/// #include "local.h"
/// #include <zlib.h>
/// #include <openssl/ssl.h>
/// "#;
/// let findings = scan_headers(src, Path::new("src/demo.c"));
/// assert_eq!(findings.len(), 2);
/// assert!(findings.iter().all(|f| f.kind == RequirementKind::Header));
/// assert!(findings.iter().any(|f| f.name == "zlib.h"));
/// assert!(findings.iter().any(|f| f.name == "openssl/ssl.h"));
/// ```
pub fn scan_headers(source: &str, relative_path: &Path) -> Vec<CppFinding> {
    scan_system_includes(source)
        .into_iter()
        .map(|f| CppFinding {
            path: relative_path.to_path_buf(),
            start_line: f.start_line,
            end_line: f.end_line,
            kind: f.kind,
            name: f.name,
            version_req: f.version_req,
            dep_kinds: f.dep_kinds,
            detail: f.detail,
        })
        .collect()
}

/// Pre-discovers the standalone C/C++ root [`Node`] at `ctx.root` when no Cargo
/// `[package]` already owns `ctx.root`, allowing [`crate::expand`] to persist
/// `Started` status before tool introspection runs (spec §7.7, §22.23).
pub(crate) async fn seed_roots(ctx: &AnalysisContext<'_>) -> Result<Vec<Node>, AnalyzerError> {
    let source = ctx.source.clone();
    let root_rel = ctx.root.to_path_buf();
    let limits = ctx.limits;
    tokio::task::spawn_blocking(move || {
        let canonical_tree_root = std::fs::canonicalize(&source.tree).map_err(|error| {
            AnalyzerError::Project(format!("cannot resolve source tree root: {error}"))
        })?;
        let clean_root = resolve_contained_path(&canonical_tree_root, Path::new(""), &root_rel)
            .map_err(AnalyzerError::Project)?;

        // If `Cargo.toml` defines a Cargo `[package]` at `clean_root`,
        // `CargoAnalyzer::seed_roots` already owns root seeding for that package.
        if try_load_cargo_root_package_id(
            &canonical_tree_root,
            &clean_root,
            &source.source_id(),
            limits.max_file_bytes,
        )
        .is_some()
        {
            return Ok(Vec::new());
        }

        let walked = walk_cpp_files(&canonical_tree_root, &clean_root, true, &limits)?;
        let declared = probe_declared_project(&canonical_tree_root, &walked, limits.max_file_bytes);
        let pkg_id = build_system_c_package_id(&source, &clean_root, &declared);
        let mut node = Node::new(pkg_id);
        node.path = Some(node_rel_path(&clean_root));
        Ok(vec![node])
    })
    .await
    .map_err(|error| AnalyzerError::Task(error.to_string()))?
}

/// Runs the C/C++ analyzer on a detected project root (spec §7.3, §8.2).
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use robigus::fetch::fetch_path;
/// use robigus::{
///     AnalysisContext, AnalyzerLimits, Configuration, NetworkAccess, RequirementKind, Store,
/// };
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let dir = tempfile::tempdir()?;
/// let proj = dir.path().join("native_demo");
/// std::fs::create_dir_all(proj.join("src"))?;
/// std::fs::write(
///     proj.join("CMakeLists.txt"),
///     "cmake_minimum_required(VERSION 3.16)\n\
///      project(native_demo VERSION 1.0.0 C)\n\
///      find_package(PkgConfig REQUIRED)\n\
///      pkg_check_modules(ZLIB REQUIRED zlib>=1.2)\n",
/// )?;
/// std::fs::write(proj.join("src/demo.c"), "#include <zlib.h>\n")?;
///
/// let fetched = fetch_path(&proj).await?;
/// let store = Store::open(&dir.path().join("demo.db")).await?;
/// let ws = dir.path().join("work");
/// std::fs::create_dir_all(&ws)?;
/// let config = Configuration::default();
/// let ctx = AnalysisContext {
///     source: &fetched,
///     root: Path::new(""),
///     configuration: &config,
///     registries: &[],
///     network: &NetworkAccess::Offline,
///     sandbox: None,
///     store: &store,
///     workspace: &ws,
///     limits: AnalyzerLimits::default(),
/// };
///
/// let output = robigus::analyzers::cpp::analyze(&ctx).await?;
/// assert!(output.edges.iter().any(|e| {
///     e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "zlib"
/// }));
/// assert!(output.edges.iter().any(|e| {
///     e.requirement.kind == RequirementKind::Header && e.requirement.name == "zlib.h"
/// }));
/// # Ok(())
/// # }
/// ```
pub async fn analyze(ctx: &AnalysisContext<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
    analyze_impl(None, ctx).await
}

/// Inspects a single already-resolved dependency package (`package`) at
/// `ctx.source` / `ctx.root` for embedded C/C++ build descriptions and
/// `#include <...>` headers (spec §7.7, §8.2).
pub(crate) async fn analyze_package(
    package: &PackageId,
    ctx: &AnalysisContext<'_>,
) -> Result<AnalyzerOutput, AnalyzerError> {
    analyze_impl(Some(package.clone()), ctx).await
}

async fn analyze_impl(
    explicit_package: Option<PackageId>,
    ctx: &AnalysisContext<'_>,
) -> Result<AnalyzerOutput, AnalyzerError> {
    let is_root = explicit_package.is_none();
    let source = ctx.source.clone();
    let root_rel = ctx.root.to_path_buf();
    let limits = ctx.limits;
    let network_mode = if matches!(ctx.network, NetworkAccess::Offline) {
        NetworkMode::Offline
    } else {
        NetworkMode::Allowlist
    };

    let (pkg_id, canonical_tree_root, mut output) = tokio::task::spawn_blocking(move || {
        analyze_static_blocking(
            explicit_package,
            is_root,
            &source,
            &root_rel,
            &limits,
            network_mode,
        )
    })
    .await
    .map_err(|error| AnalyzerError::Task(error.to_string()))??;

    pkg_config::resolve_pkg_config_modules(&pkg_id, &canonical_tree_root, ctx, &mut output).await?;
    output.normalize();
    Ok(output)
}

#[derive(Default)]
struct WalkedCppTree {
    build_files: BTreeMap<BuildSystem, Vec<PathBuf>>,
    source_files: Vec<PathBuf>,
    diagnostics: Vec<AnalyzerDiagnostic>,
}

fn analyze_static_blocking(
    explicit_package: Option<PackageId>,
    is_root: bool,
    source: &FetchedSource,
    root_rel: &Path,
    limits: &AnalyzerLimits,
    network_mode: NetworkMode,
) -> Result<(PackageId, PathBuf, AnalyzerOutput), AnalyzerError> {
    let canonical_tree_root = std::fs::canonicalize(&source.tree).map_err(|error| {
        AnalyzerError::Project(format!("cannot resolve source tree root: {error}"))
    })?;
    let clean_root = resolve_contained_path(&canonical_tree_root, Path::new(""), root_rel)
        .map_err(AnalyzerError::Project)?;

    let walked = walk_cpp_files(&canonical_tree_root, &clean_root, is_root, limits)?;

    // Pass 1: read all readable build-system files once so we can both infer
    // standalone project identity (`project(...)` / `AC_INIT(...)`) and collect
    // workspace-wide CMake in-tree target names before scanning link edges.
    let mut loaded_build_files: BTreeMap<BuildSystem, Vec<(PathBuf, String)>> = BTreeMap::new();
    let mut build_system_errors: BTreeMap<BuildSystem, Vec<String>> = BTreeMap::new();
    let mut diagnostics = walked.diagnostics;

    // Directories that contain `configure.ac` so a sibling generated `configure`
    // shell script is not redundantly scanned.
    let configure_ac_dirs: BTreeSet<PathBuf> = walked
        .build_files
        .get(&BuildSystem::Autotools)
        .into_iter()
        .flatten()
        .filter(|rel| rel.file_name().and_then(|n| n.to_str()) == Some("configure.ac"))
        .map(|rel| rel.parent().unwrap_or_else(|| Path::new("")).to_path_buf())
        .collect();

    for (bs, files) in &walked.build_files {
        let entry_list = loaded_build_files.entry(*bs).or_default();
        for rel in files {
            if *bs == BuildSystem::Autotools
                && rel.file_name().and_then(|n| n.to_str()) == Some("configure")
            {
                let parent = rel.parent().unwrap_or_else(|| Path::new(""));
                if configure_ac_dirs.contains(parent) {
                    continue;
                }
            }
            match read_contained_utf8(
                &canonical_tree_root,
                Path::new(""),
                rel,
                limits.max_file_bytes,
            ) {
                Ok(text) => entry_list.push((rel.clone(), text)),
                Err(reason) => {
                    let msg = format!("could not read '{}': {reason}", rel.display());
                    diagnostics.push(AnalyzerDiagnostic {
                        path: rel.clone(),
                        message: msg.clone(),
                    });
                    build_system_errors.entry(*bs).or_default().push(msg);
                }
            }
        }
    }

    let mut cmake_in_tree_targets = BTreeSet::new();
    let mut declared = DeclaredProject::default();

    if let Some(cmake_files) = loaded_build_files.get(&BuildSystem::Cmake) {
        for (_, text) in cmake_files {
            let proj = cmake::collect_targets_and_project(text, &mut cmake_in_tree_targets);
            merge_declared_project(&mut declared, proj);
        }
    }
    if let Some(meson_files) = loaded_build_files.get(&BuildSystem::Meson) {
        for (_, text) in meson_files {
            merge_declared_project(&mut declared, meson::extract_project(text));
        }
    }
    if let Some(auto_files) = loaded_build_files.get(&BuildSystem::Autotools) {
        for (rel, text) in auto_files {
            let proj = if rel.file_name().and_then(|n| n.to_str()) == Some("configure.ac") {
                autotools::extract_configure_ac_project(text)
            } else {
                autotools::extract_configure_script_project(text)
            };
            merge_declared_project(&mut declared, proj);
        }
    }

    let (pkg_id, should_set_root_path) = if let Some(explicit) = explicit_package {
        (explicit, false)
    } else if let Some(cargo_pkg) = try_load_cargo_root_package_id(
        &canonical_tree_root,
        &clean_root,
        &source.source_id(),
        limits.max_file_bytes,
    ) {
        (cargo_pkg, true)
    } else {
        (
            build_system_c_package_id(source, &clean_root, &declared),
            true,
        )
    };

    let mut output = AnalyzerOutput {
        network_mode,
        diagnostics,
        ..AnalyzerOutput::default()
    };

    let mut node = Node::new(pkg_id.clone());
    if should_set_root_path {
        node.path = Some(node_rel_path(&clean_root));
        output.roots.insert(pkg_id.clone());
    }
    output.nodes.push(node);

    // Pass 2: scan each build-system strategy (WP-3.1) and record its plan row.
    for bs in walked.build_files.keys().copied() {
        if let Some(files) = loaded_build_files.get(&bs) {
            for (rel, text) in files {
                let raw_findings = match bs {
                    BuildSystem::Cmake => cmake::scan_cmake(text, &cmake_in_tree_targets),
                    BuildSystem::Meson => meson::scan_meson(text),
                    BuildSystem::Autotools => {
                        if rel.file_name().and_then(|n| n.to_str()) == Some("configure.ac") {
                            autotools::scan_configure_ac(text)
                        } else {
                            autotools::scan_configure_script(text)
                        }
                    }
                    BuildSystem::Make => {
                        let fname = rel
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("Makefile");
                        make::scan_makefile(text, fname)
                    }
                    BuildSystem::BuildScript => Vec::new(),
                };
                append_findings_as_edges(
                    &pkg_id,
                    rel,
                    &raw_findings,
                    BUILD_FILE_CONFIDENCE,
                    &mut output,
                );
            }
        }

        let errors = build_system_errors.remove(&bs).unwrap_or_default();
        let mut bs_row = PlanRow::new(
            PlanSubject::Package(pkg_id.clone()),
            AnalyzerId::Cpp,
            AnalysisStrategy::Manifest,
            Some(bs),
            if errors.is_empty() {
                PlanStatus::Complete
            } else {
                PlanStatus::Failed
            },
        );
        bs_row.attempts = 1;
        if !errors.is_empty() {
            bs_row.error = Some(errors.join("; "));
        }
        output.plan.push(bs_row);
    }

    // Pass 3: scan `#include <...>` across C/C++/preprocessed-assembly sources (WP-3.2).
    let mut header_location_counts: BTreeMap<String, usize> = BTreeMap::new();
    for rel in &walked.source_files {
        let bytes = match read_contained_bytes(
            &canonical_tree_root,
            Path::new(""),
            rel,
            limits.max_file_bytes,
        ) {
            Ok(b) => b,
            Err(reason) => {
                output.diagnostics.push(AnalyzerDiagnostic {
                    path: rel.clone(),
                    message: format!(
                        "source file '{}' skipped during header scan: {reason}",
                        rel.display()
                    ),
                });
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let findings = scan_system_includes(&text);
        let mut capped = Vec::new();
        for finding in findings {
            let count = header_location_counts
                .entry(finding.name.clone())
                .or_insert(0);
            if *count < MAX_LOCATIONS_PER_HEADER {
                *count += 1;
                capped.push(finding);
            }
        }
        append_findings_as_edges(&pkg_id, rel, &capped, HEADER_SCAN_CONFIDENCE, &mut output);
    }

    // Package-level `Manifest` (`build_system: None`) row covering the `cpp`
    // source/header scan (and completing any pre-seeded `Running` row on resume
    // or standalone `SystemC` roots).
    let mut base_row = PlanRow::new(
        PlanSubject::Package(pkg_id.clone()),
        AnalyzerId::Cpp,
        AnalysisStrategy::Manifest,
        None,
        PlanStatus::Complete,
    );
    base_row.attempts = 1;
    output.plan.push(base_row);

    Ok((pkg_id, canonical_tree_root, output))
}

fn append_findings_as_edges(
    from: &PackageId,
    rel_path: &Path,
    findings: &[RawFinding],
    confidence: Confidence,
    output: &mut AnalyzerOutput,
) {
    // Deduplicate within a single file by `(kind, name, version_req_text)` while
    // keeping the earliest source line and unioning `dep_kinds`.
    let mut deduped: BTreeMap<(RequirementKind, String, String), RawFinding> = BTreeMap::new();
    for finding in findings {
        let req_text = finding
            .version_req
            .as_ref()
            .map(VersionConstraint::requirement_text)
            .unwrap_or_default();
        let key = (finding.kind, finding.name.clone(), req_text);
        deduped
            .entry(key)
            .and_modify(|existing| {
                if finding.start_line < existing.start_line {
                    existing.start_line = finding.start_line;
                    existing.end_line = finding.end_line;
                    existing.detail = finding.detail.clone();
                }
                existing.dep_kinds.extend(finding.dep_kinds.iter().copied());
            })
            .or_insert_with(|| finding.clone());
    }

    for finding in deduped.into_values() {
        let kinds = if finding.dep_kinds.is_empty() {
            BTreeSet::from([DependencyKind::Normal])
        } else {
            finding.dep_kinds
        };
        output.edges.push(Edge {
            from: from.clone(),
            to: None,
            requirement: Requirement {
                kind: finding.kind,
                name: finding.name,
                version_req: finding.version_req,
            },
            kinds,
            predicate: Predicate::TRUE,
            confidence,
            evidence: vec![Evidence {
                method: EvidenceMethod::SourceScan,
                confidence,
                location: Some(SourceLocation {
                    path: rel_path.to_path_buf(),
                    start_line: Some(finding.start_line),
                    end_line: Some(finding.end_line),
                }),
                detail: Some(finding.detail),
            }],
        });
    }
}

fn walk_cpp_files(
    canonical_tree_root: &Path,
    clean_root: &Path,
    is_root: bool,
    limits: &AnalyzerLimits,
) -> Result<WalkedCppTree, AnalyzerError> {
    let det_limits = DetectionLimits::default();
    let nested_roots: BTreeSet<PathBuf> = if is_root {
        match ProjectTree::discover_blocking(canonical_tree_root, &det_limits) {
            Ok(tree) => detect(&tree)
                .roots
                .into_iter()
                .map(|r| r.path)
                .filter(|p| p != clean_root && p.starts_with(clean_root))
                .collect(),
            Err(_) => BTreeSet::new(),
        }
    } else {
        BTreeSet::new()
    };

    let scan_dir = canonical_tree_root.join(clean_root);
    if !scan_dir.is_dir() {
        return Err(AnalyzerError::Project(format!(
            "cpp analysis root '{}' is not a directory",
            clean_root.display()
        )));
    }

    let mut walked = WalkedCppTree::default();
    let tree_root_for_filter = canonical_tree_root.to_path_buf();
    let nested_for_filter = nested_roots.clone();

    let mut builder = WalkBuilder::new(&scan_dir);
    builder
        .standard_filters(true)
        .parents(false)
        .git_global(false)
        .require_git(false)
        .max_depth(det_limits.max_depth.map(|d| d + 1))
        .filter_entry(move |entry| {
            if entry.depth() == 0 {
                return true;
            }
            let name = entry.file_name().to_string_lossy();
            if matches!(name.as_ref(), "target" | "vendor" | "node_modules" | ".git") {
                return false;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir())
                && let Ok(rel) = entry.path().strip_prefix(&tree_root_for_filter)
                && nested_for_filter.contains(rel)
            {
                return false;
            }
            true
        });

    let mut entries: u64 = 0;
    let mut build_file_count: usize = 0;

    for result in builder.build() {
        let entry = match result {
            Ok(e) => e,
            Err(error) => {
                let path = match &error {
                    ignore::Error::WithPath { path, .. } => path
                        .strip_prefix(canonical_tree_root)
                        .unwrap_or(path)
                        .to_path_buf(),
                    _ => clean_root.to_path_buf(),
                };
                walked.diagnostics.push(AnalyzerDiagnostic {
                    path,
                    message: format!("could not read directory entry: {error}"),
                });
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        entries += 1;
        if entries > det_limits.max_entries {
            return Err(AnalyzerError::Project(format!(
                "source tree exceeds {}-entry walk limit",
                det_limits.max_entries
            )));
        }
        if det_limits.max_depth.is_some_and(|max| entry.depth() > max) {
            continue;
        }

        let Some(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            continue;
        }

        let Ok(rel) = entry.path().strip_prefix(canonical_tree_root) else {
            continue;
        };
        let rel_buf = rel.to_path_buf();
        let Some(filename) = rel_buf.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        if let Some(bs) = cpp_marker_build_system(filename) {
            if build_file_count >= limits.max_manifests {
                walked.diagnostics.push(AnalyzerDiagnostic {
                    path: rel_buf,
                    message: format!(
                        "build description limit ({}) reached; remaining files skipped",
                        limits.max_manifests
                    ),
                });
                continue;
            }
            build_file_count += 1;
            walked.build_files.entry(bs).or_default().push(rel_buf);
            continue;
        }

        if is_header_scannable_source(&rel_buf) {
            if !ft.is_file() || !is_contained_regular_file(canonical_tree_root, &rel_buf) {
                walked.diagnostics.push(AnalyzerDiagnostic {
                    path: rel_buf.clone(),
                    message: format!(
                        "refusing symlink or non-regular source file '{}'",
                        rel_buf.display()
                    ),
                });
                continue;
            }
            if walked.source_files.len() < MAX_SOURCE_FILES_SCANNED {
                walked.source_files.push(rel_buf);
            }
        }
    }

    for files in walked.build_files.values_mut() {
        files.sort_by(|a, b| {
            a.components()
                .count()
                .cmp(&b.components().count())
                .then_with(|| a.cmp(b))
        });
    }
    walked.source_files.sort();
    Ok(walked)
}

fn cpp_marker_build_system(filename: &str) -> Option<BuildSystem> {
    match filename {
        "CMakeLists.txt" => Some(BuildSystem::Cmake),
        "meson.build" => Some(BuildSystem::Meson),
        "configure.ac" | "configure" => Some(BuildSystem::Autotools),
        "GNUmakefile" | "makefile" | "Makefile" => Some(BuildSystem::Make),
        _ => None,
    }
}

fn probe_declared_project(
    canonical_tree_root: &Path,
    walked: &WalkedCppTree,
    max_file_bytes: u64,
) -> DeclaredProject {
    let mut declared = DeclaredProject::default();
    let mut dummy_targets = BTreeSet::new();

    for bs in [
        BuildSystem::Cmake,
        BuildSystem::Meson,
        BuildSystem::Autotools,
    ] {
        let Some(files) = walked.build_files.get(&bs) else {
            continue;
        };
        for rel in files {
            let Ok(text) =
                read_contained_utf8(canonical_tree_root, Path::new(""), rel, max_file_bytes)
            else {
                continue;
            };
            let proj = match bs {
                BuildSystem::Cmake => cmake::collect_targets_and_project(&text, &mut dummy_targets),
                BuildSystem::Meson => meson::extract_project(&text),
                BuildSystem::Autotools => {
                    if rel.file_name().and_then(|n| n.to_str()) == Some("configure.ac") {
                        autotools::extract_configure_ac_project(&text)
                    } else {
                        autotools::extract_configure_script_project(&text)
                    }
                }
                _ => DeclaredProject::default(),
            };
            merge_declared_project(&mut declared, proj);
            if declared.name.is_some() && declared.version.is_some() {
                return declared;
            }
        }
    }

    declared
}

fn merge_declared_project(dst: &mut DeclaredProject, incoming: DeclaredProject) {
    if dst.name.is_none() {
        dst.name = incoming.name;
    }
    if dst.version.is_none() {
        dst.version = incoming.version;
    }
}

fn try_load_cargo_root_package_id(
    canonical_tree_root: &Path,
    clean_root: &Path,
    source_id: &SourceId,
    max_file_bytes: u64,
) -> Option<PackageId> {
    let manifest_rel = clean_root.join("Cargo.toml");
    let clean_manifest =
        resolve_contained_file_path(canonical_tree_root, Path::new(""), &manifest_rel).ok()?;
    if !is_contained_regular_file(canonical_tree_root, &clean_manifest) {
        return None;
    }
    let text = read_contained_utf8(
        canonical_tree_root,
        Path::new(""),
        &clean_manifest,
        max_file_bytes,
    )
    .ok()?;
    let doc = text.parse::<toml_edit::Document<String>>().ok()?;
    let pkg = doc.get("package")?.as_table_like()?;
    let name = pkg.get("name")?.as_str()?.trim();
    if name.is_empty() {
        return None;
    }

    let raw_version = match pkg.get("version") {
        Some(v) if v.is_str() => v.as_str().map(str::to_owned),
        Some(v)
            if v.as_table_like()
                .and_then(|t| t.get("workspace"))
                .and_then(|b| b.as_bool())
                == Some(true) =>
        {
            doc.get("workspace")
                .and_then(|ws| ws.get("package"))
                .and_then(|wp| wp.get("version"))
                .and_then(|ver| ver.as_str())
                .map(str::to_owned)
                .or_else(|| {
                    find_ancestor_workspace_version(
                        canonical_tree_root,
                        clean_root,
                        &doc,
                        max_file_bytes,
                    )
                })
        }
        None => Some("0.0.0".to_string()),
        _ => None,
    }?;
    let semver = raw_version.trim().parse::<Version>().ok()?;

    Some(PackageId {
        name: name.to_string(),
        version: PackageVersion::SemVer(semver),
        source_id: source_id.clone(),
        ecosystem: Ecosystem::Rust,
    })
}

fn build_system_c_package_id(
    source: &FetchedSource,
    clean_root: &Path,
    declared: &DeclaredProject,
) -> PackageId {
    let fallback_name = clean_root
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            source
                .tree
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty() && !s.starts_with(".tmp"))
        })
        .unwrap_or("project");

    let name = declared
        .name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name)
        .to_string();
    let version = declared
        .version
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or("0.0.0")
        .to_string();

    PackageId {
        name,
        version: PackageVersion::Opaque(version),
        source_id: source.source_id(),
        ecosystem: Ecosystem::SystemC,
    }
}

pub(super) fn is_valid_dep_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('-')
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'.'))
}

pub(super) fn is_valid_header_path(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 512
        || s.starts_with('/')
        || s.starts_with('-')
        || s.ends_with('/')
        || s.contains('\\')
        || s.contains('$')
        || s.contains('@')
        || s.contains('"')
        || s.contains('<')
        || s.contains('>')
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    s.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

pub(super) fn parse_version_spec(op_str: &str, ver_str: &str) -> Option<VersionConstraint> {
    let op = match op_str.trim() {
        ">=" => DebianOperator::Ge,
        "<=" => DebianOperator::Le,
        ">" | ">>" => DebianOperator::Gt,
        "<" | "<<" => DebianOperator::Lt,
        "=" | "==" => DebianOperator::Eq,
        _ => return None,
    };
    let target_version = ver_str.trim();
    if target_version.is_empty()
        || target_version.len() > 128
        || target_version
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let candidate = VersionConstraint::Debian {
        op,
        target_version: target_version.to_string(),
    };
    let text = candidate.requirement_text();
    (VersionConstraint::from_requirement_text(&text)
        .ok()
        .as_ref()
        == Some(&candidate))
    .then_some(candidate)
}

pub(super) fn split_pkg_spec(spec: &str) -> Option<(String, Option<VersionConstraint>)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.contains('$') || trimmed.contains('@') {
        return None;
    }
    for op in [">=", "<=", "==", "!=", ">>", "<<", ">", "<", "="] {
        if let Some((name, ver)) = trimmed.split_once(op) {
            let name = name.trim();
            if !is_valid_dep_token(name) {
                return None;
            }
            if op == "!=" {
                return Some((name.to_string(), None));
            }
            return Some((name.to_string(), parse_version_spec(op, ver)));
        }
    }
    is_valid_dep_token(trimmed).then(|| (trimmed.to_string(), None))
}

pub(super) fn line_offsets(text: &str) -> Vec<usize> {
    let mut offsets = vec![0];
    for (idx, b) in text.bytes().enumerate() {
        if b == b'\n' {
            offsets.push(idx + 1);
        }
    }
    offsets
}

pub(super) fn line_at(offsets: &[usize], byte_idx: usize) -> u64 {
    offsets.partition_point(|&start| start <= byte_idx) as u64
}
