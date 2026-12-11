//! C/C++/assembly project analyzer and build-system strategies
//! (spec §7.3, §8.2; WP-3.1, WP-3.2, WP-3.3).
//!
//! CMake (`CMakeLists.txt`), Meson (`meson.build`), Autotools (`configure.ac`,
//! `configure.in`, `configure`), and Make (`GNUmakefile`, `makefile`,
//! `Makefile`) are executed as static strategies inside this analyzer, paired
//! with `#include <...>` system-header scanning over C/C++/preprocessed-assembly
//! sources and optional sandboxed `pkg-config --exists` / `--modversion`
//! introspection when a [`crate::Sandbox`] is provided.
//!
//! Discovered native dependencies are emitted as unresolved [`Edge`]s
//! (`to = None`) carrying [`EvidenceMethod::SourceScan`] at tier L2 (and
//! tier-L3 [`EvidenceMethod::ToolOutput`] when `pkg-config` resolves a module
//! inside the sandbox) for Phase 2 Ubuntu archive mapping.

mod autotools;
mod cmake;
mod headers;
mod make;
mod meson;
pub(crate) mod pkg_config;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use serde::Serialize;

use self::cmake::CmakeContext;
use self::headers::{
    MAX_LOCATIONS_PER_HEADER, collect_in_tree_header_spellings, is_header_file_extension,
    is_header_scannable_source, scan_system_includes, scan_system_includes_filtered,
};
use crate::analyzers::cargo::{
    in_tree_cargo_packages, is_contained_regular_file, node_rel_path, read_contained_bytes,
    resolve_contained_path,
};
use crate::analyzers::{
    AnalysisContext, AnalyzerDiagnostic, AnalyzerLimits, AnalyzerOutput, NetworkMode,
};
use crate::detect::{DetectionLimits, ProjectTree, detect};
use crate::error::{AnalyzerError, DetectError};
use crate::fetch::FetchedSource;
use crate::model::{
    AnalysisStrategy, AnalyzerId, BuildSystem, Confidence, DebianOperator, DependencyKind,
    Ecosystem, Edge, Evidence, EvidenceMethod, Node, PackageId, PackageVersion, PlanRow,
    PlanStatus, PlanSubject, Requirement, RequirementKind, SourceLocation, VersionConstraint,
};
use crate::predicate::Predicate;
use crate::sandbox::NetworkAccess;

/// Per-file cap on findings so generated or hostile build files cannot flood
/// the graph.
pub(super) const MAX_FINDINGS_PER_FILE: usize = 2_000;

/// Per-package cap on findings emitted across all build and source files so a
/// `-sys` crate vendoring a large C tree stays bounded.
const MAX_FINDINGS_PER_PACKAGE: usize = 5_000;

/// Maximum number of source/header files scanned per root for `#include <...>`.
const MAX_SOURCE_FILES_SCANNED: usize = 50_000;

/// Tier L2 confidence for declarations in `CMakeLists.txt`, `meson.build`,
/// `configure.ac` / `configure.in`, and `Makefile` (spec §5.3).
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

/// Fuzz-target entry point exercising every `cpp` static parser (`CMake`,
/// `Meson`, `Autotools` `configure.ac` + `configure`, `Make`, and `#include`
/// header scanning) on arbitrary untrusted bytes, asserting structural and
/// round-trip invariants without panicking.
#[doc(hidden)]
pub fn fuzz_cpp_parsers(data: &[u8]) {
    let text = String::from_utf8_lossy(data);

    let mut cmake_ctx = CmakeContext::default();
    let cmake_proj = cmake::collect_targets_and_project(&text, &mut cmake_ctx);
    let cmake_findings = cmake::scan_cmake(&text, &cmake_ctx);

    let meson_proj = meson::extract_project(&text);
    let meson_findings = meson::scan_meson(&text);

    let ac_proj = autotools::extract_configure_ac_project(&text);
    let ac_findings = autotools::scan_configure_ac(&text, "configure.ac");

    let sh_proj = autotools::extract_configure_script_project(&text);
    let sh_findings = autotools::scan_configure_script(&text);

    let make_findings = make::scan_makefile(&text, "Makefile");
    let hdr_findings = scan_system_includes(&text);
    let _ = crate::analyzers::observation::parse_elf_artifact(data, Path::new("fuzz.so"));
    let fuzz_argv: Vec<String> = text
        .split_whitespace()
        .take(32)
        .map(str::to_string)
        .collect();
    let _ = crate::analyzers::observation::parse_pkg_config_invocation(&fuzz_argv);

    for proj in [&cmake_proj, &meson_proj, &ac_proj, &sh_proj] {
        if let Some(name) = &proj.name {
            assert!(is_clean_project_name(name), "dirty project name: {name:?}");
        }
        if let Some(ver) = &proj.version {
            assert!(
                is_clean_project_version(ver),
                "dirty project version: {ver:?}"
            );
        }
    }

    for finding in cmake_findings
        .iter()
        .chain(&meson_findings)
        .chain(&ac_findings)
        .chain(&sh_findings)
        .chain(&make_findings)
        .chain(&hdr_findings)
    {
        assert!(finding.start_line >= 1);
        assert!(finding.end_line >= finding.start_line);
        if finding.kind == RequirementKind::PkgConfig {
            assert!(
                is_valid_pkg_config_module(&finding.name),
                "invalid pkg-config module: {:?}",
                finding.name
            );
        }
        if let Some(req) = &finding.version_req {
            let encoded = req.requirement_text();
            assert_eq!(
                VersionConstraint::from_requirement_text(&encoded)
                    .ok()
                    .as_ref(),
                Some(req),
                "version constraint did not round-trip: {req:?}"
            );
        }
    }
}

/// Pre-discovers the standalone C/C++ root [`Node`] at `ctx.root` when C/C++
/// files at `ctx.root` are not already owned by Cargo packages, allowing
/// [`crate::expand`] to persist `Started` status before tool introspection runs
/// (spec §7.7, §22.23).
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

        let cargo_pkgs = in_tree_cargo_packages(
            &canonical_tree_root,
            &source.source_id(),
            &clean_root,
            &limits,
        );
        let walked = walk_cpp_files(&canonical_tree_root, &clean_root, true, &limits)?;
        let effective_build_files = filter_effective_build_files(&walked.build_files);

        if let Some(ref pkgs) = cargo_pkgs {
            let any_unowned = effective_build_files
                .values()
                .flatten()
                .chain(walked.source_files.iter())
                .any(|rel| nearest_cargo_package(pkgs, rel).is_none());
            if !any_unowned {
                return Ok(Vec::new());
            }
        }

        let declared = probe_declared_project(
            &canonical_tree_root,
            &effective_build_files,
            cargo_pkgs.as_ref(),
            limits.max_file_bytes,
        );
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

    let (touched_pkgs, pkg_dirs_and_systems, canonical_tree_root, mut output) =
        tokio::task::spawn_blocking(move || {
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

    let resolved_pc_by_pkg = pkg_config::resolve_pkg_config_modules(
        &touched_pkgs,
        &canonical_tree_root,
        ctx,
        &mut output,
    )
    .await?;
    let observed_ok_pkgs = crate::analyzers::observation::observe_cpp_packages(
        &pkg_dirs_and_systems,
        &canonical_tree_root,
        ctx,
        &mut output,
    )
    .await;
    crate::analyzers::validation::validate_cpp_packages(
        &pkg_dirs_and_systems,
        &resolved_pc_by_pkg,
        &observed_ok_pkgs,
        ctx,
        &mut output,
    );
    output.normalize();
    Ok(output)
}

#[derive(Default)]
struct WalkedCppTree {
    build_files: BTreeMap<BuildSystem, Vec<PathBuf>>,
    source_files: Vec<PathBuf>,
    diagnostics: Vec<AnalyzerDiagnostic>,
}

type CppStaticResult = (
    BTreeSet<PackageId>,
    BTreeMap<PackageId, (PathBuf, BTreeSet<BuildSystem>)>,
    PathBuf,
    AnalyzerOutput,
);

fn analyze_static_blocking(
    explicit_package: Option<PackageId>,
    is_root: bool,
    source: &FetchedSource,
    root_rel: &Path,
    limits: &AnalyzerLimits,
    network_mode: NetworkMode,
) -> Result<CppStaticResult, AnalyzerError> {
    let canonical_tree_root = std::fs::canonicalize(&source.tree).map_err(|error| {
        AnalyzerError::Project(format!("cannot resolve source tree root: {error}"))
    })?;
    let clean_root = resolve_contained_path(&canonical_tree_root, Path::new(""), root_rel)
        .map_err(AnalyzerError::Project)?;

    let walked = walk_cpp_files(&canonical_tree_root, &clean_root, is_root, limits)?;
    let effective_build_files = filter_effective_build_files(&walked.build_files);

    let cargo_pkgs = if explicit_package.is_none() {
        in_tree_cargo_packages(
            &canonical_tree_root,
            &source.source_id(),
            &clean_root,
            limits,
        )
    } else {
        None
    };

    // Pass 1: read all build-system files (using lossy UTF-8 so legacy Latin-1
    // comments in `Makefile` or `configure.ac` do not fail the package).
    let mut loaded_build_files: BTreeMap<BuildSystem, Vec<(PathBuf, String)>> = BTreeMap::new();
    let mut build_system_errors: BTreeMap<(PackageId, BuildSystem), Vec<String>> = BTreeMap::new();
    let mut failed_unowned_files: Vec<(BuildSystem, String)> = Vec::new();
    let mut diagnostics = walked.diagnostics;

    for (bs, files) in &effective_build_files {
        let entry_list = loaded_build_files.entry(*bs).or_default();
        for rel in files {
            match read_contained_bytes(
                &canonical_tree_root,
                Path::new(""),
                rel,
                limits.max_file_bytes,
            ) {
                Ok(bytes) => {
                    entry_list.push((rel.clone(), String::from_utf8_lossy(&bytes).into_owned()));
                }
                Err(reason) => {
                    let msg = format!("could not read '{}': {reason}", rel.display());
                    diagnostics.push(AnalyzerDiagnostic {
                        path: rel.clone(),
                        message: msg.clone(),
                    });
                    if let Some(ref explicit) = explicit_package {
                        build_system_errors
                            .entry((explicit.clone(), *bs))
                            .or_default()
                            .push(msg);
                    } else if let Some((_, cargo_id)) = cargo_pkgs
                        .as_ref()
                        .and_then(|pkgs| nearest_cargo_package(pkgs, rel))
                    {
                        build_system_errors
                            .entry((cargo_id.clone(), *bs))
                            .or_default()
                            .push(msg);
                    } else {
                        failed_unowned_files.push((*bs, msg));
                    }
                }
            }
        }
    }

    // Collect workspace-wide CMake context and standalone C/C++ project identity
    // (using the exact same unowned-file filter as `seed_roots` so `seed_roots`
    // and `analyze` always agree on root `PackageId`).
    let mut cmake_ctx = CmakeContext::default();
    let mut unowned_declared = DeclaredProject::default();

    if let Some(cmake_files) = loaded_build_files.get(&BuildSystem::Cmake) {
        for (rel, text) in cmake_files {
            let proj = cmake::collect_targets_and_project(text, &mut cmake_ctx);
            if cargo_pkgs
                .as_ref()
                .and_then(|pkgs| nearest_cargo_package(pkgs, rel))
                .is_none()
            {
                merge_declared_project(&mut unowned_declared, proj);
            }
        }
    }
    if let Some(meson_files) = loaded_build_files.get(&BuildSystem::Meson) {
        for (rel, text) in meson_files {
            if cargo_pkgs
                .as_ref()
                .and_then(|pkgs| nearest_cargo_package(pkgs, rel))
                .is_none()
            {
                merge_declared_project(&mut unowned_declared, meson::extract_project(text));
            }
        }
    }
    if let Some(auto_files) = loaded_build_files.get(&BuildSystem::Autotools) {
        for (rel, text) in auto_files {
            if cargo_pkgs
                .as_ref()
                .and_then(|pkgs| nearest_cargo_package(pkgs, rel))
                .is_none()
            {
                let proj = if is_configure_ac_like_path(rel) {
                    autotools::extract_configure_ac_project(text)
                } else {
                    autotools::extract_configure_script_project(text)
                };
                merge_declared_project(&mut unowned_declared, proj);
            }
        }
    }

    let fallback_system_c_id = build_system_c_package_id(source, &clean_root, &unowned_declared);
    for (bs, msg) in failed_unowned_files {
        build_system_errors
            .entry((fallback_system_c_id.clone(), bs))
            .or_default()
            .push(msg);
    }

    let resolve_owner = |rel: &Path| -> (PathBuf, PackageId, bool) {
        if let Some(ref explicit) = explicit_package {
            return (clean_root.clone(), explicit.clone(), false);
        }
        if let Some((pkg_dir, cargo_id)) = cargo_pkgs
            .as_ref()
            .and_then(|pkgs| nearest_cargo_package(pkgs, rel))
        {
            return (pkg_dir.clone(), cargo_id.clone(), true);
        }
        (clean_root.clone(), fallback_system_c_id.clone(), true)
    };

    let mut output = AnalyzerOutput {
        network_mode,
        diagnostics,
        ..AnalyzerOutput::default()
    };

    // Track `(pkg_id -> (pkg_rel_dir, is_root_member))` for every package that
    // owns at least one C/C++ build description or source file.
    let mut touched_packages: BTreeMap<PackageId, (PathBuf, bool)> = BTreeMap::new();
    let mut pkg_build_systems: BTreeMap<PackageId, BTreeSet<BuildSystem>> = BTreeMap::new();

    for (bs, files) in &walked.build_files {
        for rel in files {
            let (owner_dir, owner_id, as_root) = resolve_owner(rel);
            touched_packages
                .entry(owner_id.clone())
                .or_insert((owner_dir, as_root));
            pkg_build_systems.entry(owner_id).or_default().insert(*bs);
        }
    }
    for rel in &walked.source_files {
        let (owner_dir, owner_id, as_root) = resolve_owner(rel);
        touched_packages
            .entry(owner_id)
            .or_insert((owner_dir, as_root));
    }

    // Ensure at least one package node is emitted even when `CppAnalyzer` is
    // called directly on an empty directory.
    if touched_packages.is_empty() {
        if let Some(explicit) = explicit_package.clone() {
            touched_packages.insert(explicit, (clean_root.clone(), false));
        } else if let Some(root_cargo_id) = cargo_pkgs
            .as_ref()
            .and_then(|pkgs| pkgs.get(&clean_root))
            .cloned()
        {
            touched_packages.insert(root_cargo_id, (clean_root.clone(), true));
        } else {
            touched_packages.insert(fallback_system_c_id.clone(), (clean_root.clone(), true));
        }
    }

    for (pkg_id, (pkg_dir, as_root)) in &touched_packages {
        let mut node = Node::new(pkg_id.clone());
        if *as_root {
            node.path = Some(node_rel_path(pkg_dir));
            output.roots.insert(pkg_id.clone());
        }
        output.nodes.push(node);
    }

    let mut findings_count_by_pkg: BTreeMap<PackageId, usize> = BTreeMap::new();
    let mut capped_pkgs: BTreeSet<PackageId> = BTreeSet::new();

    // Pass 2: scan each build-system strategy (WP-3.1).
    for (bs, files) in &loaded_build_files {
        for (rel, text) in files {
            let (_, owner_id, _) = resolve_owner(rel);
            let fname = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let raw_findings = match bs {
                BuildSystem::Cmake => cmake::scan_cmake(text, &cmake_ctx),
                BuildSystem::Meson => meson::scan_meson(text),
                BuildSystem::Autotools => {
                    if is_configure_ac_like(fname) {
                        autotools::scan_configure_ac(text, fname)
                    } else {
                        autotools::scan_configure_script(text)
                    }
                }
                BuildSystem::Make => {
                    let label = if fname.is_empty() { "Makefile" } else { fname };
                    make::scan_makefile(text, label)
                }
                BuildSystem::BuildScript => Vec::new(),
            };
            append_findings_as_edges(
                &owner_id,
                rel,
                &raw_findings,
                BUILD_FILE_CONFIDENCE,
                &mut findings_count_by_pkg,
                &mut capped_pkgs,
                &mut output,
            );
        }
    }

    // Collect in-tree header spellings per owning package so `#include <foo.h>`
    // resolving to an in-tree header is not misreported as a system dependency.
    let mut in_tree_headers_by_pkg: BTreeMap<PackageId, BTreeSet<String>> = BTreeMap::new();
    for rel in &walked.source_files {
        if is_header_file_extension(rel) {
            let (owner_dir, owner_id, _) = resolve_owner(rel);
            let rel_to_pkg = rel.strip_prefix(&owner_dir).unwrap_or(rel);
            collect_in_tree_header_spellings(
                rel_to_pkg,
                in_tree_headers_by_pkg.entry(owner_id).or_default(),
            );
        }
    }

    // Pass 3: scan `#include <...>` across C/C++/preprocessed-assembly sources (WP-3.2).
    let mut header_location_counts: BTreeMap<(PackageId, String), usize> = BTreeMap::new();
    for rel in &walked.source_files {
        let (_, owner_id, _) = resolve_owner(rel);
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
        let empty_set = BTreeSet::new();
        let in_tree_set = in_tree_headers_by_pkg.get(&owner_id).unwrap_or(&empty_set);
        let findings = scan_system_includes_filtered(&text, in_tree_set);
        let mut capped = Vec::new();
        for finding in findings {
            let count = header_location_counts
                .entry((owner_id.clone(), finding.name.clone()))
                .or_insert(0);
            if *count < MAX_LOCATIONS_PER_HEADER {
                *count += 1;
                capped.push(finding);
            }
        }
        append_findings_as_edges(
            &owner_id,
            rel,
            &capped,
            HEADER_SCAN_CONFIDENCE,
            &mut findings_count_by_pkg,
            &mut capped_pkgs,
            &mut output,
        );
    }

    // Emit per-package `Manifest` plan rows (both per-`BuildSystem` and base `None`).
    for (pkg_id, (pkg_dir, _)) in &touched_packages {
        if capped_pkgs.contains(pkg_id) {
            output.diagnostics.push(AnalyzerDiagnostic {
                path: pkg_dir.clone(),
                message: format!(
                    "package '{pkg_id}' exceeded {MAX_FINDINGS_PER_PACKAGE}-finding cap; excess C/C++ findings omitted"
                ),
            });
        }

        if let Some(systems) = pkg_build_systems.get(pkg_id) {
            for &bs in systems {
                let errors = build_system_errors
                    .remove(&(pkg_id.clone(), bs))
                    .unwrap_or_default();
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
        }

        let mut base_row = PlanRow::new(
            PlanSubject::Package(pkg_id.clone()),
            AnalyzerId::Cpp,
            AnalysisStrategy::Manifest,
            None,
            PlanStatus::Complete,
        );
        base_row.attempts = 1;
        output.plan.push(base_row);
    }

    let mut pkg_dirs_and_systems: BTreeMap<PackageId, (PathBuf, BTreeSet<BuildSystem>)> =
        BTreeMap::new();
    let mut touched_set = BTreeSet::new();
    for (pkg_id, (pkg_dir, _)) in touched_packages {
        let systems = pkg_build_systems.remove(&pkg_id).unwrap_or_default();
        pkg_dirs_and_systems.insert(pkg_id.clone(), (pkg_dir, systems));
        touched_set.insert(pkg_id);
    }
    Ok((
        touched_set,
        pkg_dirs_and_systems,
        canonical_tree_root,
        output,
    ))
}

fn append_findings_as_edges(
    from: &PackageId,
    rel_path: &Path,
    findings: &[RawFinding],
    confidence: Confidence,
    findings_count_by_pkg: &mut BTreeMap<PackageId, usize>,
    capped_pkgs: &mut BTreeSet<PackageId>,
    output: &mut AnalyzerOutput,
) {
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

    let emitted = findings_count_by_pkg.entry(from.clone()).or_insert(0);
    for finding in deduped.into_values() {
        if *emitted >= MAX_FINDINGS_PER_PACKAGE {
            capped_pkgs.insert(from.clone());
            break;
        }
        *emitted += 1;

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

/// Filters out generated `configure` scripts when a sibling `configure.ac` or
/// `configure.in` exists in the same directory. Used identically by both
/// [`seed_roots`] and [`analyze_static_blocking`].
fn filter_effective_build_files(
    raw: &BTreeMap<BuildSystem, Vec<PathBuf>>,
) -> BTreeMap<BuildSystem, Vec<PathBuf>> {
    let configure_ac_dirs: BTreeSet<PathBuf> = raw
        .get(&BuildSystem::Autotools)
        .into_iter()
        .flatten()
        .filter(|rel| is_configure_ac_like_path(rel))
        .map(|rel| rel.parent().unwrap_or_else(|| Path::new("")).to_path_buf())
        .collect();

    let mut filtered = BTreeMap::new();
    for (bs, files) in raw {
        let kept: Vec<PathBuf> = files
            .iter()
            .filter(|rel| {
                if *bs == BuildSystem::Autotools
                    && rel.file_name().and_then(|n| n.to_str()) == Some("configure")
                {
                    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
                    return !configure_ac_dirs.contains(parent);
                }
                true
            })
            .cloned()
            .collect();
        if !kept.is_empty() {
            filtered.insert(*bs, kept);
        }
    }
    filtered
}

fn nearest_cargo_package<'a>(
    cargo_pkgs: &'a BTreeMap<PathBuf, PackageId>,
    file_rel: &Path,
) -> Option<(&'a PathBuf, &'a PackageId)> {
    cargo_pkgs
        .iter()
        .filter(|(pkg_dir, _)| file_rel.starts_with(pkg_dir))
        .max_by_key(|(pkg_dir, _)| pkg_dir.components().count())
}

fn walk_cpp_files(
    canonical_tree_root: &Path,
    clean_root: &Path,
    is_root: bool,
    limits: &AnalyzerLimits,
) -> Result<WalkedCppTree, AnalyzerError> {
    let scan_dir = canonical_tree_root.join(clean_root);
    if !scan_dir.is_dir() {
        return Err(AnalyzerError::Project(format!(
            "cpp analysis root '{}' is not a directory",
            clean_root.display()
        )));
    }

    let det_limits = DetectionLimits::default();
    let mut walked = WalkedCppTree::default();

    // Exclude nested independent `ProjectRoot`s and unrooted `non_member_crates`
    // (such as excluded sub-workspaces or unreferenced example crates) so root
    // analysis never leaks across project boundaries.
    let excluded_subdirs: BTreeSet<PathBuf> = if is_root {
        match ProjectTree::discover_blocking(&scan_dir, &det_limits) {
            Ok(sub_tree) => {
                let det = detect(&sub_tree);
                det.roots
                    .into_iter()
                    .map(|r| r.path)
                    .chain(det.non_member_crates)
                    .filter(|rel_to_scan| !rel_to_scan.as_os_str().is_empty())
                    .map(|rel_to_scan| clean_root.join(rel_to_scan))
                    .collect()
            }
            Err(DetectError::LimitExceeded(msg)) => {
                return Err(AnalyzerError::Project(msg));
            }
            Err(other) => {
                walked.diagnostics.push(AnalyzerDiagnostic {
                    path: clean_root.to_path_buf(),
                    message: format!("nested-root discovery warning: {other}"),
                });
                BTreeSet::new()
            }
        }
    } else {
        BTreeSet::new()
    };

    let tree_root_for_filter = canonical_tree_root.to_path_buf();
    let excluded_for_filter = excluded_subdirs.clone();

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
                && excluded_for_filter.contains(rel)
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
        "configure.ac" | "configure.in" | "configure" => Some(BuildSystem::Autotools),
        "GNUmakefile" | "makefile" | "Makefile" => Some(BuildSystem::Make),
        _ => None,
    }
}

fn is_configure_ac_like(filename: &str) -> bool {
    matches!(filename, "configure.ac" | "configure.in")
}

fn is_configure_ac_like_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_configure_ac_like)
}

fn probe_declared_project(
    canonical_tree_root: &Path,
    effective_build_files: &BTreeMap<BuildSystem, Vec<PathBuf>>,
    cargo_pkgs: Option<&BTreeMap<PathBuf, PackageId>>,
    max_file_bytes: u64,
) -> DeclaredProject {
    let mut declared = DeclaredProject::default();
    let mut dummy_ctx = CmakeContext::default();

    for bs in [
        BuildSystem::Cmake,
        BuildSystem::Meson,
        BuildSystem::Autotools,
    ] {
        let Some(files) = effective_build_files.get(&bs) else {
            continue;
        };
        for rel in files {
            if cargo_pkgs
                .and_then(|pkgs| nearest_cargo_package(pkgs, rel))
                .is_some()
            {
                continue;
            }
            let Ok(bytes) =
                read_contained_bytes(canonical_tree_root, Path::new(""), rel, max_file_bytes)
            else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            let proj = match bs {
                BuildSystem::Cmake => cmake::collect_targets_and_project(&text, &mut dummy_ctx),
                BuildSystem::Meson => meson::extract_project(&text),
                BuildSystem::Autotools => {
                    if is_configure_ac_like_path(rel) {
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
        .filter(|s| is_clean_project_name(s))
        .unwrap_or(fallback_name)
        .to_string();
    let version = declared
        .version
        .as_deref()
        .filter(|s| is_clean_project_version(s))
        .unwrap_or("0.0.0")
        .to_string();

    PackageId {
        name,
        version: PackageVersion::Opaque(version),
        source_id: source.source_id(),
        ecosystem: Ecosystem::SystemC,
    }
}

pub(super) fn is_clean_project_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('-')
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
}

pub(super) fn is_clean_project_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_' | b'~' | b':')
        })
}

pub(super) fn is_valid_dep_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.starts_with('-')
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+' | b'.'))
}

/// Validates a `pkg-config` module name: must satisfy [`is_valid_dep_token`]
/// and MUST NOT end in `.pc` (case-insensitively), because `pkg-config` treats
/// arguments ending in `.pc` as direct filesystem paths relative to CWD.
pub(crate) fn is_valid_pkg_config_module(s: &str) -> bool {
    is_valid_dep_token(s) && !s.to_ascii_lowercase().ends_with(".pc")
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
            if !is_valid_pkg_config_module(name) {
                return None;
            }
            if op == "!=" {
                return Some((name.to_string(), None));
            }
            return Some((name.to_string(), parse_version_spec(op, ver)));
        }
    }
    is_valid_pkg_config_module(trimmed).then(|| (trimmed.to_string(), None))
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_cpp_parsers_never_panic_and_preserve_invariants(
            raw in prop::collection::vec(any::<u8>(), 0..2048),
        ) {
            fuzz_cpp_parsers(&raw);
            // Determinism check: running twice produces identical findings.
            let text = String::from_utf8_lossy(&raw);
            assert_eq!(meson::scan_meson(&text).len(), meson::scan_meson(&text).len());
            assert_eq!(
                autotools::scan_configure_ac(&text, "configure.ac").len(),
                autotools::scan_configure_ac(&text, "configure.ac").len(),
            );
        }

        #[test]
        fn prop_structured_build_fragments_never_panic(
            frag in "([A-Za-z0-9_.'\"\\[\\]()#\\\\\\n\\t ,:=-]|PACKAGE_NAME=|AC_INIT|dependency|find_package|pkg-config|#include|<|>){0,256}",
        ) {
            fuzz_cpp_parsers(frag.as_bytes());
        }
    }
}
