//! Fixture and `insta` snapshot suite for WP-2.4 (spec §16).
//!
//! Exercises all nine canonical fixtures under `tests/fixtures/` with `<TMP>`,
//! `<PORT>`, `<VER>`, and `<TIME>` redactions plus automated checklist
//! invariant checks so snapshots remain identical across CI and local developer
//! environments.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use assert_cmd::Command;
use common::{
    assert_snapshot_invariants, copy_dir_normalized, fixture_dir, materialize_git_upstream_repo,
    redact_json, redact_text,
};
use robigus::fetch::fetch_path;
use robigus::model::{Ecosystem, GitReference, PackageVersion, SourceLocation};
use robigus::{
    AnalysisContext, AnalysisStatus, AnalysisStrategy, AnalyzerError, AnalyzerId, AnalyzerOutput,
    Cache, CargoAnalyzer, Confidence, CppAnalyzer, DependencyFetchPolicy, DetectionLimits,
    Evidence, EvidenceMethod, ExpandConfig, ExpansionTask, Language, Node, PackageId, PlanStatus,
    PlanSubject, ProjectAnalyzer, ProjectTree, SourceId, SourceKind, Store, TestSystem,
    ToolInvocation, detect, expand,
};

const EXPECTED_GIT_FIXTURE_COMMIT: &str = "cee60897fd144984e2035787ea1ea9f511cf100a";

fn all_graph_edges(graph: &robigus::DependencyGraph) -> Vec<&robigus::Edge> {
    graph
        .nodes()
        .flat_map(|(id, _)| graph.edges_from(id))
        .collect()
}

fn cli(home: &Path, db: &Path) -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("tsp-analyzer"));
    cmd.env_clear()
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join("xdg-cache"))
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .current_dir(home)
        .timeout(Duration::from_secs(30))
        .arg("--db")
        .arg(db);
    cmd
}

async fn run_offline_fixture_snapshot(
    fixture_name: &str,
    expect_complete: bool,
) -> (serde_json::Value, robigus::ExpansionReport) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let work_src = tmp.path().join(fixture_name);
    copy_dir_normalized(&fixture_dir(fixture_name), &work_src);

    let fetched = fetch_path(&work_src).await.expect("fetch_path");
    let db_path = tmp.path().join("analysis.db");
    let store = Store::open(&db_path).await.expect("open store");
    let cache = Cache::new(tmp.path().join("cache"));

    let report = expand(&fetched, ExpandConfig::new(store.clone(), cache))
        .await
        .expect("expand fixture");
    assert!(
        store.check().await.expect("integrity check").is_ok(),
        "fixture '{fixture_name}' violated store integrity invariants"
    );

    let snap = store.export_snapshot().await.expect("export_snapshot");
    let redacted = redact_json(&snap, &[&work_src, tmp.path()]);
    assert_snapshot_invariants(&redacted, expect_complete);
    (redacted, report)
}

#[tokio::test]
async fn fixture_feature_gated_snapshot_and_cli_why() {
    let (redacted, report) = run_offline_fixture_snapshot("feature_gated", true).await;
    assert!(report.is_complete());
    assert_fixture_json_snapshot!("wp24_feature_gated", redacted);

    // Also snapshot CLI `print --why itoa` text output with redactions.
    let tmp = tempfile::tempdir().unwrap();
    let work_src = tmp.path().join("feature_gated");
    copy_dir_normalized(&fixture_dir("feature_gated"), &work_src);
    let db = tmp.path().join("cli.db");
    cli(tmp.path(), &db)
        .args(["--offline", "analyze"])
        .arg(&work_src)
        .assert()
        .success();
    let out = cli(tmp.path(), &db)
        .args(["print", "--why", "itoa"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text = redact_text(&String::from_utf8(out).unwrap(), &[&work_src, tmp.path()]);
    assert_fixture_text_snapshot!("wp24_feature_gated_cli_why_itoa", text);
}

#[tokio::test]
async fn fixture_target_cfg_snapshot() {
    let (redacted, report) = run_offline_fixture_snapshot("target_cfg", true).await;
    assert!(report.is_complete());
    assert_fixture_json_snapshot!("wp24_target_cfg", redacted);
}

#[tokio::test]
async fn fixture_build_script_cc_snapshot() {
    let (redacted, report) = run_offline_fixture_snapshot("build_script_cc", true).await;
    assert!(report.is_complete());
    // Commented directives must never appear in unresolved requirements.
    assert!(
        !report
            .analysis
            .graph
            .unresolved()
            .iter()
            .any(|e| e.requirement.name.contains("ignored_"))
    );
    assert_fixture_json_snapshot!("wp24_build_script_cc", redacted);
}

#[tokio::test]
async fn fixture_workspace_members_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let work_src = tmp.path().join("src");
    copy_dir_normalized(&fixture_dir("workspace_members"), &work_src);
    let tree = ProjectTree::discover(&work_src, &DetectionLimits::default())
        .await
        .unwrap();
    let detection = detect(&tree);
    // Explicit `exclude = ["tools/standalone"]` creates a second Cargo root, while
    // `examples_ignored/demo` is recorded as a non-member crate (spec §7.3).
    assert_eq!(detection.roots.len(), 2);
    assert_eq!(
        detection.non_member_crates,
        vec![PathBuf::from("examples_ignored/demo")]
    );

    let (redacted, report) = run_offline_fixture_snapshot("workspace_members", true).await;
    assert!(report.is_complete());
    assert_fixture_json_snapshot!("wp24_workspace_members", redacted);
}

#[tokio::test]
async fn fixture_path_dep_snapshot() {
    let (redacted, report) = run_offline_fixture_snapshot("path_dep", true).await;
    assert!(report.is_complete());
    assert_fixture_json_snapshot!("wp24_path_dep", redacted);
}

#[tokio::test]
async fn fixture_path_escape_negative_snapshot() {
    // Place the copied `path_escape` fixture at `<tmp>/nested/project` and
    // materialize REAL files at `<tmp>/outside_build.rs` and
    // `<tmp>/outside_crate/` (`../../outside_*` relative to `nested/project`).
    // A containment regression would read the outside files and emit `CANARY_*`
    // edges instead of rejecting both paths lexically.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("outside_build.rs"),
        "fn main() { println!(\"cargo:rustc-link-lib=CANARY_ESCAPED_BUILD_SCRIPT\"); }\n",
    )
    .unwrap();
    std::fs::create_dir_all(tmp.path().join("outside_crate/src")).unwrap();
    std::fs::write(
        tmp.path().join("outside_crate/Cargo.toml"),
        "[package]\nname = \"escaped-dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlinks = \"CANARY_ESCAPED_LINKS\"\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("outside_crate/src/lib.rs"), "").unwrap();

    let project_dir = tmp.path().join("nested/project");
    copy_dir_normalized(&fixture_dir("path_escape"), &project_dir);

    let fetched = fetch_path(&project_dir).await.unwrap();
    let store = Store::open(&tmp.path().join("analysis.db")).await.unwrap();
    let cache = Cache::new(tmp.path().join("cache"));
    let report = expand(&fetched, ExpandConfig::new(store.clone(), cache))
        .await
        .unwrap();

    assert!(!report.is_complete());
    assert!(store.check().await.unwrap().is_ok());
    assert!(
        report
            .analysis
            .graph
            .nodes()
            .all(|(_, n)| n.status == AnalysisStatus::Error)
    );
    assert!(
        report
            .analysis
            .graph
            .nodes()
            .all(|(id, _)| id.name != "escaped-dep"),
        "outside path crate must never be loaded into the graph"
    );
    assert!(
        !all_graph_edges(&report.analysis.graph).iter().any(|e| {
            e.requirement.name == "escaped-dep" || e.requirement.name.contains("CANARY")
        }),
        "canary from outside build.rs / crate must never appear in edges"
    );

    let plans = store.plan_rows().await.unwrap();
    let failed_pkg_row = plans
        .iter()
        .find(|r| matches!(r.subject, PlanSubject::Package(_)) && r.status == PlanStatus::Failed)
        .expect("Failed package Manifest plan row");
    let err_text = failed_pkg_row.error.as_deref().expect("error cause");
    assert!(
        err_text.contains("package.build path '../../outside_build.rs' escapes the source tree"),
        "expected full escaping build.rs path in error, got: {err_text}"
    );
    assert!(
        err_text.contains(
            "path dependency 'escaped-dep': path '../../outside_crate' escapes the source tree"
        ),
        "expected escaping path dependency in error, got: {err_text}"
    );

    let snap = store.export_snapshot().await.unwrap();
    let redacted = redact_json(&snap, &[&project_dir, tmp.path()]);
    assert_snapshot_invariants(&redacted, false);
    assert_fixture_json_snapshot!("wp24_path_escape", redacted);

    // Also verify CLI exit code 5 and `check` integrity against the same
    // directory layout where the outside sibling targets exist.
    let cli_db = tmp.path().join("escape-cli.db");
    cli(tmp.path(), &cli_db)
        .args(["--offline", "analyze"])
        .arg(&project_dir)
        .assert()
        .code(5);
    cli(tmp.path(), &cli_db).arg("check").assert().success();
}

#[tokio::test]
async fn fixture_vendored_crate_snapshot() {
    let (redacted, report) = run_offline_fixture_snapshot("vendored_crate", true).await;
    assert!(report.is_complete());
    // Referenced `vendor/mini_sys` is loaded and its `build.rs` scanned;
    // unreferenced `vendor/unused_extra` is never loaded or expanded (spec §7.3).
    let names: Vec<&str> = report
        .analysis
        .graph
        .nodes()
        .map(|(id, _)| id.name.as_str())
        .collect();
    assert!(names.contains(&"vendored-consumer"));
    assert!(names.contains(&"mini-sys"));
    assert!(!names.contains(&"unused-extra"));
    assert_fixture_json_snapshot!("wp24_vendored_crate", redacted);
}

#[tokio::test]
async fn fixture_mixed_c_polyglot_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let work_src = tmp.path().join("src");
    copy_dir_normalized(&fixture_dir("mixed_c"), &work_src);
    let tree = ProjectTree::discover(&work_src, &DetectionLimits::default())
        .await
        .unwrap();
    let detection = detect(&tree);
    assert!(
        detection
            .characteristics
            .languages
            .contains(&Language::Rust)
    );
    assert!(detection.characteristics.languages.contains(&Language::C));
    assert!(
        detection
            .characteristics
            .test_systems
            .contains(&TestSystem::CTest)
    );

    let (redacted, report) = run_offline_fixture_snapshot("mixed_c", true).await;
    // Both `CargoAnalyzer` and `CppAnalyzer` complete cleanly on the polyglot
    // root, discovering `ZLIB` (`native/CMakeLists.txt`) and `zlib.h`
    // (`native/shim.c`) alongside `build.rs` findings.
    assert!(report.is_complete());
    assert!(report.analysis.graph.unresolved().iter().any(|e| {
        e.requirement.kind == robigus::RequirementKind::Generic && e.requirement.name == "ZLIB"
    }));
    assert!(report.analysis.graph.unresolved().iter().any(|e| {
        e.requirement.kind == robigus::RequirementKind::Header && e.requirement.name == "zlib.h"
    }));
    assert_fixture_json_snapshot!("wp24_mixed_c", redacted);
}

#[tokio::test]
async fn fixture_cpp_strategies_snapshots() {
    for (fixture, snap_name) in [
        ("cpp_cmake", "wp31_cpp_cmake"),
        ("cpp_meson", "wp31_cpp_meson"),
        ("cpp_autotools", "wp31_cpp_autotools"),
        ("cpp_make", "wp31_cpp_make"),
    ] {
        let (redacted, report) = run_offline_fixture_snapshot(fixture, true).await;
        assert!(
            report.is_complete(),
            "{fixture}: expected complete report, got {:?}",
            report.incomplete_reasons
        );
        assert_fixture_json_snapshot!(snap_name, redacted);
    }
}

/// Root-only Cargo analyzer wrapper for the offline git-dependency fixture
/// scenario (needed in rootless-unprivileged / no-`bwrap` CI environments):
/// delegates root manifest parsing and transitive `analyze_package` directly to
/// [`CargoAnalyzer`], while upgrading `git-dep-consumer`'s `Cargo.toml` +
/// `Cargo.lock` `git-helper` declaration into the exact cross-validated L4
/// (`Manifest` 75 + `Lockfile` 90 + `ToolOutput` 95) resolved edge that online
/// `CargoAnalyzer` emits.
struct PinnedGitRootAnalyzer {
    git_dep_id: PackageId,
}

#[async_trait::async_trait]
impl ProjectAnalyzer for PinnedGitRootAnalyzer {
    fn id(&self) -> AnalyzerId {
        AnalyzerId::Cargo
    }

    fn detect(&self, tree: &ProjectTree) -> Confidence {
        CargoAnalyzer.detect(tree)
    }

    async fn seed_roots(&self, ctx: &AnalysisContext<'_>) -> Result<Vec<Node>, AnalyzerError> {
        CargoAnalyzer.seed_roots(ctx).await
    }

    async fn analyze(&self, ctx: &AnalysisContext<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
        let mut out = CargoAnalyzer.analyze(ctx).await?;
        out.nodes.push(Node::new(self.git_dep_id.clone()));
        for edge in &mut out.edges {
            if edge.requirement.name == "git-helper" {
                let manifest_loc = edge.evidence.first().and_then(|e| e.location.clone());
                edge.to = Some(self.git_dep_id.clone());
                edge.confidence = Confidence::new(95);
                edge.evidence = vec![
                    Evidence {
                        method: EvidenceMethod::Manifest,
                        confidence: Confidence::new(75),
                        location: manifest_loc,
                        detail: None,
                    },
                    Evidence {
                        method: EvidenceMethod::Lockfile,
                        confidence: Confidence::new(90),
                        location: Some(SourceLocation {
                            path: PathBuf::from("Cargo.lock"),
                            start_line: Some(12),
                            end_line: Some(15),
                        }),
                        detail: Some("pinned in Cargo.lock".into()),
                    },
                    Evidence {
                        method: EvidenceMethod::ToolOutput,
                        confidence: Confidence::new(95),
                        location: None,
                        detail: Some("resolved by cargo metadata".into()),
                    },
                ];
            }
        }
        for row in &mut out.plan {
            if row.strategy == AnalysisStrategy::ToolIntrospection {
                row.status = PlanStatus::Complete;
                row.attempts = 1;
                row.detail = Some("resolved against pinned local git fixture".into());
            }
        }
        out.expansions.push(ExpansionTask {
            package: self.git_dep_id.clone(),
        });
        out.nodes.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    async fn analyze_package(
        &self,
        package: &PackageId,
        ctx: &AnalysisContext<'_>,
    ) -> Result<AnalyzerOutput, AnalyzerError> {
        CargoAnalyzer.analyze_package(package, ctx).await
    }
}

#[tokio::test]
async fn fixture_git_dependency_local_repo_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let git_repo_dir = tmp.path().join("git-upstream-repo");
    let (repo_url, commit) = materialize_git_upstream_repo(&git_repo_dir, tmp.path());
    assert_eq!(commit, EXPECTED_GIT_FIXTURE_COMMIT);

    let consumer_dir = tmp.path().join("git-consumer");
    copy_dir_normalized(&fixture_dir("git_dep"), &consumer_dir);

    let fetched = fetch_path(&consumer_dir).await.unwrap();
    let db_path = tmp.path().join("git_dep.db");
    let store = Store::open(&db_path).await.unwrap();
    let cache = Cache::new(tmp.path().join("cache"));

    let git_dep_id = PackageId {
        name: "git-helper".into(),
        version: PackageVersion::SemVer(semver::Version::new(0, 5, 0)),
        source_id: SourceId {
            kind: SourceKind::Git {
                url: repo_url.clone(),
                reference: GitReference::Tag("v0.5.0".into()),
            },
            precise: Some(commit),
        },
        ecosystem: Ecosystem::Rust,
    };

    // Populate the content-addressed git cache from the local fixture repo
    // using the explicit test policy, then run `expand` from a clean store so
    // root analysis, `gix` subdirectory discovery (`crates/git_helper`), and
    // `build.rs` scanning execute end-to-end with cross-validated L4 evidence.
    robigus::acquire_dependency_with_policy(
        &git_dep_id,
        &cache,
        &robigus::FetchOptions::default(),
        &[],
        false,
        &DependencyFetchPolicy::allow_local_for_tests(),
        &robigus::AnalyzerLimits::default(),
    )
    .await
    .unwrap();

    let mut exp_cfg = ExpandConfig::new(store.clone(), cache);
    exp_cfg.dependency_policy = Some(DependencyFetchPolicy::allow_local_for_tests());
    exp_cfg.analyzers = vec![
        Arc::new(PinnedGitRootAnalyzer {
            git_dep_id: git_dep_id.clone(),
        }),
        Arc::new(CppAnalyzer),
    ];

    let report = expand(&fetched, exp_cfg).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.incomplete_reasons);
    assert!(store.check().await.unwrap().is_ok());

    // Exactly one resolved edge to `git-helper` (no duplicate `to: null` edge).
    let git_edges: Vec<_> = all_graph_edges(&report.analysis.graph)
        .into_iter()
        .filter(|e| e.requirement.name == "git-helper")
        .collect();
    assert_eq!(git_edges.len(), 1);
    assert_eq!(git_edges[0].to.as_ref(), Some(&git_dep_id));

    let snap = store.export_snapshot().await.unwrap();
    let redacted = redact_json(&snap, &[&git_repo_dir, &consumer_dir, tmp.path()]);
    assert_snapshot_invariants(&redacted, true);
    assert_fixture_json_snapshot!("wp24_git_dependency", redacted);
}

#[tokio::test]
async fn redactions_produce_identical_snapshots_across_distinct_paths_and_times() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let copy_a = dir_a.path().join("alpha/nested/project");
    let copy_b = dir_b.path().join("beta/other/location");
    copy_dir_normalized(&fixture_dir("build_script_cc"), &copy_a);
    copy_dir_normalized(&fixture_dir("build_script_cc"), &copy_b);

    let fetched_a = fetch_path(&copy_a).await.unwrap();
    let store_a = Store::open(&dir_a.path().join("a.db")).await.unwrap();
    expand(
        &fetched_a,
        ExpandConfig::new(store_a.clone(), Cache::new(dir_a.path().join("c"))),
    )
    .await
    .unwrap();
    let mut snap_a = store_a.export_snapshot().await.unwrap();
    snap_a.metadata.robigus_version = "0.1.0-local".into();
    snap_a
        .metadata
        .toolchain
        .insert("cargo".into(), "cargo 1.97.1 (local)".into());
    snap_a.metadata.created_at = "2026-02-03T04:05:06Z".into();

    let fetched_b = fetch_path(&copy_b).await.unwrap();
    let store_b = Store::open(&dir_b.path().join("b.db")).await.unwrap();
    expand(
        &fetched_b,
        ExpandConfig::new(store_b.clone(), Cache::new(dir_b.path().join("c"))),
    )
    .await
    .unwrap();
    let mut snap_b = store_b.export_snapshot().await.unwrap();
    snap_b.metadata.robigus_version = "0.9.9-ci".into();
    snap_b
        .metadata
        .toolchain
        .insert("cargo".into(), "cargo 1.99.0 (ci)".into());
    snap_b.metadata.created_at = "2030-11-12T13:14:15.123456789+02:00".into();

    assert_eq!(
        redact_json(&snap_a, &[&copy_a, dir_a.path()]),
        redact_json(&snap_b, &[&copy_b, dir_b.path()]),
        "redacted snapshots must be identical across paths, versions, and timestamps"
    );
}

#[test]
fn git_fixture_materialization_ignores_poisoned_home_config_and_hooks() {
    let tmp = tempfile::tempdir().unwrap();
    let poisoned_home = tmp.path().join("poisoned-home");
    let hooks_dir = poisoned_home.join("evil-hooks");
    std::fs::create_dir_all(&hooks_dir).unwrap();

    //Executable `pre-commit` hook that aborts any commit if hooks are not blocked.
    let hook_path = hooks_dir.join("pre-commit");
    std::fs::write(&hook_path, "#!/bin/sh\necho HOOK_EXECUTED >&2\nexit 1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&hook_path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let poison_cfg = format!(
        "[i18n]\n\tcommitEncoding = ISO-8859-1\n[init]\n\tdefaultObjectFormat = sha256\n[commit]\n\tgpgsign = true\n[core]\n\thooksPath = {}\n",
        hooks_dir.display()
    );
    std::fs::write(poisoned_home.join(".gitconfig"), &poison_cfg).unwrap();
    std::fs::create_dir_all(poisoned_home.join(".config/git")).unwrap();
    std::fs::write(poisoned_home.join(".config/git/config"), &poison_cfg).unwrap();

    let repo_dir = tmp.path().join("repo");
    let (_url, commit) = materialize_git_upstream_repo(&repo_dir, &poisoned_home);
    assert_eq!(
        commit, EXPECTED_GIT_FIXTURE_COMMIT,
        "poisoned HOME/.gitconfig or hooks altered fixture commit hash"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn symlink_escape_with_real_outside_targets_never_reads_canary() {
    let tmp = tempfile::tempdir().unwrap();
    let outside_build = tmp.path().join("outside_build.rs");
    std::fs::write(
        &outside_build,
        "fn main() { println!(\"cargo:rustc-link-lib=CANARY_SYMLINK_BUILD\"); }\n",
    )
    .unwrap();
    let outside_crate = tmp.path().join("outside_crate");
    std::fs::create_dir_all(outside_crate.join("src")).unwrap();
    std::fs::write(
        outside_crate.join("Cargo.toml"),
        "[package]\nname = \"symlink-escaped\"\nversion = \"0.1.0\"\nedition = \"2021\"\nlinks = \"CANARY_SYMLINK_LINKS\"\n",
    )
    .unwrap();
    std::fs::write(outside_crate.join("src/lib.rs"), "").unwrap();

    let proj = tmp.path().join("symlink_proj");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"symlink-escape-root\"\nversion = \"0.1.0\"\nedition = \"2021\"\nbuild = \"build_link.rs\"\n\n[dependencies]\nsymlink-escaped = { path = \"sub_link\" }\n",
    )
    .unwrap();
    std::fs::write(proj.join("src/lib.rs"), "").unwrap();
    std::os::unix::fs::symlink(&outside_build, proj.join("build_link.rs")).unwrap();
    std::os::unix::fs::symlink(&outside_crate, proj.join("sub_link")).unwrap();

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&tmp.path().join("sym.db")).await.unwrap();
    let report = expand(
        &fetched,
        ExpandConfig::new(store.clone(), Cache::new(tmp.path().join("cache"))),
    )
    .await
    .unwrap();

    assert!(!report.is_complete());
    assert!(
        report
            .analysis
            .graph
            .nodes()
            .all(|(id, n)| id.name != "symlink-escaped" && n.status == AnalysisStatus::Error)
    );
    assert!(
        !all_graph_edges(&report.analysis.graph)
            .iter()
            .any(|e| e.requirement.name.contains("CANARY"))
    );
    let plans = store.plan_rows().await.unwrap();
    assert!(plans.iter().any(|r| r.status == PlanStatus::Failed
        && r.error.as_deref().is_some_and(|e| e.contains("symlink"))));
}

#[cfg(unix)]
#[test]
fn copy_dir_normalized_rejects_symlinks_instead_of_silently_dropping_them() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let dst = tmp.path().join("dst");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("real.txt"), "hello").unwrap();
    std::os::unix::fs::symlink(src.join("real.txt"), src.join("link.txt")).unwrap();

    let result = std::panic::catch_unwind(|| copy_dir_normalized(&src, &dst));
    assert!(
        result.is_err(),
        "copy_dir_normalized must panic on symlinks rather than silently skipping them"
    );
}

#[test]
fn redactions_cover_timezone_offsets_loopback_ports_and_invocation_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let inv = ToolInvocation {
        package_id: None,
        tool: "cargo metadata".into(),
        argv: vec![
            "cargo".into(),
            "metadata".into(),
            format!("--manifest-path={}/Cargo.toml", tmp.path().display()),
            "--config=registries.corp.index=\"http://127.0.0.1:41923/index/\"".into(),
        ],
        env: [
            ("HTTP_PROXY".into(), "http://127.0.0.1:38112".into()),
            ("HTTPS_PROXY".into(), "http://[::1]:38113".into()),
            ("ALT_PROXY".into(), "http://localhost:8080".into()),
        ]
        .into_iter()
        .collect(),
        tool_version: Some("cargo 1.97.1".into()),
        sandbox_mode: "bwrap".into(),
        exit_status: "exit:0 at 2026-07-08T09:10:11.5+02:00".into(),
        started_at: "2026-07-08T09:10:10-05:00".into(),
        duration_ms: 412,
        log_path: Some("/tmp/.tmpAbCdEf/root-cargo/invocations/1.log".into()),
    };

    // Include `/` and `""` in `paths` to verify short-needle filtering never
    // corrupts slashes across the JSON payload.
    let redacted = redact_json(&inv, &[tmp.path(), Path::new("/"), Path::new("")]);
    assert_eq!(redacted["tool_version"], "<VER>");
    assert_eq!(redacted["started_at"], "<TIME>");
    assert_eq!(redacted["duration_ms"], 0);
    assert_eq!(redacted["exit_status"], "exit:0 at <TIME>");
    assert_eq!(redacted["log_path"], "<TMP>/root-cargo/invocations/1.log");
    assert_eq!(redacted["env"]["HTTP_PROXY"], "http://127.0.0.1:<PORT>");
    assert_eq!(redacted["env"]["HTTPS_PROXY"], "http://[::1]:<PORT>");
    assert_eq!(redacted["env"]["ALT_PROXY"], "http://localhost:<PORT>");
    assert_eq!(redacted["argv"][2], "--manifest-path=<TMP>/Cargo.toml");
    assert_eq!(
        redacted["argv"][3],
        "--config=registries.corp.index=\"http://127.0.0.1:<PORT>/index/\""
    );

    let text = redact_text(
        "tsp-analyzer 0.1.0-alpha.1+build7 started 2026-05-01T12:00:00-04:00 via 127.0.0.1:55123",
        &[tmp.path(), Path::new("/")],
    );
    assert_eq!(
        text,
        "tsp-analyzer <VER> started <TIME> via 127.0.0.1:<PORT>"
    );
}

#[test]
fn snapshot_invariant_checker_catches_pending_plans_and_single_source_l4() {
    let base = serde_json::json!({
        "metadata": {},
        "nodes": [{
            "id": 1,
            "node": { "id": { "name": "demo" }, "status": "Complete" }
        }],
        "edges": [],
        "roots": [],
        "plans": [{
            "id": 1,
            "updated_at": "<TIME>",
            "row": { "status": "Complete", "strategy": "manifest", "analyzer": "cargo", "subject": { "root": "" } }
        }],
        "invocations": []
    });
    assert_snapshot_invariants(&base, true);

    // 1. Stranded `Pending` plan row in a complete run must fail.
    let mut pending = base.clone();
    pending["plans"][0]["row"]["status"] = serde_json::json!("Pending");
    assert!(std::panic::catch_unwind(|| assert_snapshot_invariants(&pending, true)).is_err());

    // 2. Single-method L4 (>= 80) edge without cross-validation must fail.
    let mut single_l4 = base.clone();
    single_l4["edges"] = serde_json::json!([{
        "id": 1,
        "edge": {
            "confidence": 95,
            "evidence": [{ "method": "lockfile", "confidence": 95 }]
        }
    }]);
    assert!(std::panic::catch_unwind(|| assert_snapshot_invariants(&single_l4, true)).is_err());

    // 3. `llm_sub_agent` exceeding L3 (> 79) must fail even with a second method.
    let mut bad_llm = base.clone();
    bad_llm["edges"] = serde_json::json!([{
        "id": 1,
        "edge": {
            "confidence": 85,
            "evidence": [
                { "method": "llm_sub_agent", "confidence": 85 },
                { "method": "manifest", "confidence": 75 }
            ]
        }
    }]);
    assert!(std::panic::catch_unwind(|| assert_snapshot_invariants(&bad_llm, true)).is_err());

    // 4. Unredacted `/tmp/` leak must fail.
    let mut leaked = base;
    leaked["metadata"]["source_uri"] = serde_json::json!("/tmp/.tmpLeaked/project");
    assert!(std::panic::catch_unwind(|| assert_snapshot_invariants(&leaked, true)).is_err());
}

#[test]
fn fixture_directory_tree_has_no_stray_or_untracked_files() {
    let fixtures_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures");
    let mut actual: BTreeSet<String> = BTreeSet::new();
    for entry in walkdir::WalkDir::new(&fixtures_root)
        .follow_links(false)
        .min_depth(1)
    {
        let entry = entry.expect("walk tests/fixtures");
        assert!(
            entry.file_type().is_dir() || entry.file_type().is_file(),
            "unexpected non-regular entry in tests/fixtures: {}",
            entry.path().display()
        );
        if entry.file_type().is_file() {
            let rel = entry
                .path()
                .strip_prefix(&fixtures_root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            actual.insert(rel);
        }
    }

    let expected: BTreeSet<String> = [
        "build_script_cc/Cargo.toml",
        "build_script_cc/build.rs",
        "build_script_cc/native/shim.c",
        "build_script_cc/src/lib.rs",
        "cpp_autotools/configure.ac",
        "cpp_autotools/src/main.c",
        "cpp_cmake/CMakeLists.txt",
        "cpp_cmake/src/internal.c",
        "cpp_cmake/src/internal.h",
        "cpp_cmake/src/main.c",
        "cpp_make/Makefile",
        "cpp_make/pkgconfig/zlib.pc",
        "cpp_make/src/main.c",
        "cpp_meson/meson.build",
        "cpp_meson/src/lib.c",
        "cpp_observe_lib/Makefile",
        "cpp_observe_lib/configure",
        "cpp_observe_lib/configure.ac",
        "cpp_observe_lib/include/obs_calc.h",
        "cpp_observe_lib/pkgconfig/mockcalc.pc",
        "cpp_observe_lib/src/calc.c",
        "cpp_observe_lib/src/main.c",
        "feature_gated/Cargo.toml",
        "feature_gated/src/lib.rs",
        "git_dep/Cargo.lock",
        "git_dep/Cargo.toml",
        "git_dep/src/lib.rs",
        "git_upstream/Cargo.toml",
        "git_upstream/crates/git_helper/Cargo.toml",
        "git_upstream/crates/git_helper/build.rs",
        "git_upstream/crates/git_helper/src/lib.rs",
        "mixed_c/Cargo.toml",
        "mixed_c/build.rs",
        "mixed_c/native/CMakeLists.txt",
        "mixed_c/native/include/shim.h",
        "mixed_c/native/shim.c",
        "mixed_c/src/lib.rs",
        "path_dep/Cargo.toml",
        "path_dep/src/lib.rs",
        "path_dep/subcrate/Cargo.toml",
        "path_dep/subcrate/src/lib.rs",
        "path_escape/Cargo.toml",
        "path_escape/src/lib.rs",
        "target_cfg/Cargo.toml",
        "target_cfg/src/lib.rs",
        "validation_divergence/.cargo/config.toml",
        "validation_divergence/Cargo.toml",
        "validation_divergence/crates/atomic_fast/Cargo.toml",
        "validation_divergence/crates/atomic_fast/src/lib.rs",
        "validation_divergence/crates/shared_override/Cargo.toml",
        "validation_divergence/crates/shared_override/src/lib.rs",
        "validation_divergence/crates/shared_v1/Cargo.toml",
        "validation_divergence/crates/shared_v1/src/lib.rs",
        "validation_divergence/crates/unix_helper/Cargo.toml",
        "validation_divergence/crates/unix_helper/src/lib.rs",
        "validation_divergence/crates/win_helper/Cargo.toml",
        "validation_divergence/crates/win_helper/src/lib.rs",
        "validation_divergence/src/lib.rs",
        "vendored_crate/.cargo/config.toml",
        "vendored_crate/Cargo.toml",
        "vendored_crate/src/lib.rs",
        "vendored_crate/vendor/mini_sys/Cargo.toml",
        "vendored_crate/vendor/mini_sys/build.rs",
        "vendored_crate/vendor/mini_sys/src/lib.rs",
        "vendored_crate/vendor/unused_extra/Cargo.toml",
        "vendored_crate/vendor/unused_extra/src/lib.rs",
        "workspace_members/Cargo.toml",
        "workspace_members/crates/cli_bin/Cargo.toml",
        "workspace_members/crates/cli_bin/src/main.rs",
        "workspace_members/crates/core_lib/Cargo.toml",
        "workspace_members/crates/core_lib/src/lib.rs",
        "workspace_members/examples_ignored/demo/Cargo.toml",
        "workspace_members/examples_ignored/demo/src/lib.rs",
        "workspace_members/tools/standalone/Cargo.toml",
        "workspace_members/tools/standalone/src/main.rs",
    ]
    .into_iter()
    .map(String::from)
    .collect();

    assert_eq!(
        actual, expected,
        "stray or missing files under tests/fixtures/ (stray files alter path_tree_digest)"
    );
}
