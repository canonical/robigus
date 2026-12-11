//! End-to-end and unit tests for WP-3.7 Validation strategy (`spec §7.6, §8.1`).
//!
//! Verifies:
//! 1. Pure two-method edge-set diffing (`diff_node_edge_sets`) across all six
//!    disagreement categories and SemVer constraint normalization.
//! 2. `tests/fixtures/validation_divergence` cross-checks:
//!    - `cargo metadata` vs. `toml_edit` catching `.cargo/config.toml` `paths`
//!      target override (`shared_api 0.2.0` vs. `0.1.0`);
//!    - `cargo metadata --filter-platform=x86_64-unknown-linux-gnu` vs.
//!      unfiltered `Evaluator` catching `cfg(target_has_atomic = "64")` while
//!      agreeing cleanly on `cfg(unix)` and `cfg(windows)`.
//! 3. Zero false-positive disagreements on consistent multi-target / feature
//!    Cargo workspaces, plus clean `Skipped` behavior in `--offline` mode.
//! 4. C/C++ cross-validation (`CppManifestVsObserved`).
//! 5. Persisted `AnalysisStrategy::Validation` `PlanRow.detail`,
//!    `ExpansionReport::validation_findings`, `Store::check`
//!    (`IntegrityReport::validation_disagreements`), and live sandboxed
//!    `tsp-analyzer analyze --validate` CLI execution (`Bwrap` and `Native`).

mod common;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use assert_cmd::Command as AssertCommand;
use common::{copy_dir_normalized, fixture_dir};
use robigus::fetch::fetch_path;
use robigus::model::{Confidence, Ecosystem, PackageVersion};
use robigus::{
    AnalysisStrategy, Cache, CommandSpec, DependencyKind, Edge, ExpandConfig, NetworkAccess,
    PackageId, PlanStatus, Predicate, ProcessOutput, ProcessStatus, ProxyPolicy, Requirement,
    RequirementKind, Sandbox, SandboxError, SandboxMode, SandboxPreference, SourceId, SourceKind,
    Store, ToolInvocation, ValidationCheckKind, ValidationDisagreementKind, VersionConstraint,
    diff_node_edge_sets, establish_sandbox, expand,
};

fn pkg(name: &str, ver: &str) -> PackageId {
    PackageId {
        name: name.into(),
        version: PackageVersion::from_stored_text(Ecosystem::Rust, ver),
        source_id: SourceId {
            kind: SourceKind::Path {
                path: format!("/src/{name}").into(),
            },
            precise: Some(format!("hash-{name}-{ver}")),
        },
        ecosystem: Ecosystem::Rust,
    }
}

fn write_file(root: &Path, rel: &str, contents: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(full, contents).expect("write fixture file");
}

/// Test `Sandbox` running `/usr/bin/cargo`, `/usr/bin/rustc`, and
/// `/usr/bin/pkg-config` in a cleared environment over a scratch copy of
/// `spec.source` so non-namespace root test environments still execute real
/// Cargo/pkg-config cross-validation end to end.
struct LocalToolSandbox {
    scratch_root: tempfile::TempDir,
}

impl LocalToolSandbox {
    fn new() -> Self {
        Self {
            scratch_root: tempfile::tempdir().expect("scratch tempdir"),
        }
    }
}

#[async_trait::async_trait]
impl Sandbox for LocalToolSandbox {
    fn mode(&self) -> SandboxMode {
        SandboxMode::Native
    }

    fn sandbox_source_root(&self) -> Option<&Path> {
        Some(self.scratch_root.path())
    }

    async fn run(&self, spec: &CommandSpec) -> Result<ProcessOutput, SandboxError> {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let rel_log = spec.log_dir.join(n.to_string());
        let log_dir = spec.workspace.join(&rel_log);
        std::fs::create_dir_all(&log_dir).map_err(SandboxError::Io)?;
        let stdout_path = log_dir.join("stdout.log");
        let stderr_path = log_dir.join("stderr.log");

        // Refresh `self.scratch_root` cleanly from `spec.source` so paths inside
        // `cargo metadata` match `sandbox_source_root()` while keeping `spec.source` untouched.
        for entry in std::fs::read_dir(self.scratch_root.path()).map_err(SandboxError::Io)? {
            let entry = entry.map_err(SandboxError::Io)?;
            let p = entry.path();
            if p.is_dir() {
                std::fs::remove_dir_all(&p).map_err(SandboxError::Io)?;
            } else {
                std::fs::remove_file(&p).map_err(SandboxError::Io)?;
            }
        }
        copy_dir_normalized(&spec.source, self.scratch_root.path());
        let tree_root = self.scratch_root.path().to_path_buf();
        let scratch = tempfile::tempdir().map_err(SandboxError::Io)?;
        let workdir = if spec.source_subdir.as_os_str().is_empty() {
            tree_root
        } else {
            tree_root.join(&spec.source_subdir)
        };
        let cargo_home = scratch.path().join("cargo_home");
        let target_dir = scratch.path().join("target");
        std::fs::create_dir_all(&cargo_home).map_err(SandboxError::Io)?;
        std::fs::create_dir_all(&target_dir).map_err(SandboxError::Io)?;

        let mut argv = vec![spec.program.to_string_lossy().into_owned()];
        argv.extend(spec.args.iter().cloned());
        let inv_id = spec
            .store
            .begin_invocation(&ToolInvocation {
                package_id: spec.package_id.clone(),
                tool: spec.program.to_string_lossy().into_owned(),
                argv,
                env: spec.env.clone(),
                tool_version: spec.tool_version.clone(),
                sandbox_mode: "native".into(),
                exit_status: "running".into(),
                started_at: "2026-12-10T00:00:00Z".into(),
                duration_ms: 0,
                log_path: Some(rel_log.to_string_lossy().into_owned()),
            })
            .await
            .map_err(SandboxError::Store)?;

        let t0 = Instant::now();
        let stdout_f = std::fs::File::create(&stdout_path).map_err(SandboxError::Io)?;
        let stderr_f = std::fs::File::create(&stderr_path).map_err(SandboxError::Io)?;

        let mut cmd = tokio::process::Command::new(&spec.program);
        cmd.env_clear()
            .current_dir(&workdir)
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", scratch.path())
            .env("TMPDIR", scratch.path())
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_TARGET_DIR", &target_dir)
            .env("LC_ALL", "C")
            .envs(&spec.env)
            .args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_f))
            .stderr(Stdio::from(stderr_f));

        let mut child = cmd.spawn().map_err(SandboxError::Io)?;
        let status = match tokio::time::timeout(spec.timeout, child.wait()).await {
            Ok(Ok(st)) => ProcessStatus::Exited(st.code().unwrap_or(1)),
            Ok(Err(e)) => return Err(SandboxError::Io(e)),
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                ProcessStatus::TimedOut
            }
        };
        let status_str = match status {
            ProcessStatus::Exited(c) => format!("exit:{c}"),
            ProcessStatus::Signaled => "signaled".into(),
            ProcessStatus::TimedOut => "timeout".into(),
        };
        let dur_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(0);
        spec.store
            .finish_invocation(inv_id, &status_str, dur_ms)
            .await
            .map_err(SandboxError::Store)?;

        Ok(ProcessOutput {
            status,
            stdout_path,
            stderr_path,
        })
    }
}

#[test]
fn diff_node_edge_sets_detects_all_disagreement_categories_and_clean_agreement() {
    let root = pkg("app", "0.1.0");
    let dep_v1 = pkg("helper", "0.1.0");
    let dep_v2 = pkg("helper", "0.2.0");

    let mk_edge = |name: &str,
                   to: Option<PackageId>,
                   ver: Option<&str>,
                   kinds: &[DependencyKind],
                   pred: Predicate| Edge {
        from: root.clone(),
        to,
        requirement: Requirement {
            kind: RequirementKind::Crate,
            name: name.into(),
            version_req: ver.map(|v| VersionConstraint::SemVer(v.parse().unwrap())),
        },
        kinds: kinds.iter().copied().collect(),
        predicate: pred,
        confidence: Confidence::new(75),
        evidence: Vec::new(),
    };

    // 1. Resolved `Some(dep_v1)` vs unresolved `None` with equivalent `"1.0"` / `"^1.0"` agrees cleanly!
    let clean_a = vec![mk_edge(
        "serde",
        Some(dep_v1.clone()),
        Some("^1.0"),
        &[DependencyKind::Normal],
        Predicate::feature("std"),
    )];
    let clean_b = vec![mk_edge(
        "serde",
        None,
        Some("1.0"),
        &[DependencyKind::Normal],
        Predicate::and(vec![Predicate::TRUE, Predicate::feature("std")]),
    )];
    assert!(
        diff_node_edge_sets(
            &root,
            ValidationCheckKind::CargoMetadataVsTomlEdit,
            &clean_a,
            &clean_b
        )
        .is_empty()
    );

    // 2. All six disagreement kinds detected accurately.
    let primary = vec![
        mk_edge(
            "only_p",
            None,
            Some("1.0"),
            &[DependencyKind::Normal],
            Predicate::TRUE,
        ),
        mk_edge(
            "target_diff",
            Some(dep_v1),
            None,
            &[DependencyKind::Normal],
            Predicate::TRUE,
        ),
        mk_edge(
            "ver_diff",
            None,
            Some("^1.0"),
            &[DependencyKind::Normal],
            Predicate::TRUE,
        ),
        mk_edge(
            "kind_diff",
            None,
            Some("^1.0"),
            &[DependencyKind::Normal],
            Predicate::TRUE,
        ),
        mk_edge(
            "pred_diff",
            None,
            Some("^1.0"),
            &[DependencyKind::Normal],
            Predicate::feature("a"),
        ),
    ];
    let secondary = vec![
        mk_edge(
            "only_s",
            None,
            Some("1.0"),
            &[DependencyKind::Build],
            Predicate::TRUE,
        ),
        mk_edge(
            "target_diff",
            Some(dep_v2),
            None,
            &[DependencyKind::Normal],
            Predicate::TRUE,
        ),
        mk_edge(
            "ver_diff",
            None,
            Some("^2.0"),
            &[DependencyKind::Normal],
            Predicate::TRUE,
        ),
        mk_edge(
            "kind_diff",
            None,
            Some("^1.0"),
            &[DependencyKind::Build],
            Predicate::TRUE,
        ),
        mk_edge(
            "pred_diff",
            None,
            Some("^1.0"),
            &[DependencyKind::Normal],
            Predicate::feature("b"),
        ),
    ];

    let findings = diff_node_edge_sets(
        &root,
        ValidationCheckKind::CrossMethod {
            primary: "m1".into(),
            secondary: "m2".into(),
        },
        &primary,
        &secondary,
    );
    let observed: BTreeSet<(&str, ValidationDisagreementKind)> = findings
        .iter()
        .map(|f| (f.requirement_name.as_str(), f.disagreement))
        .collect();
    assert_eq!(
        observed,
        BTreeSet::from([
            ("only_p", ValidationDisagreementKind::OnlyInPrimary),
            ("only_s", ValidationDisagreementKind::OnlyInSecondary),
            ("target_diff", ValidationDisagreementKind::TargetMismatch),
            ("ver_diff", ValidationDisagreementKind::VersionReqMismatch),
            ("kind_diff", ValidationDisagreementKind::KindsMismatch),
            ("pred_diff", ValidationDisagreementKind::PredicateMismatch),
        ])
    );
}

#[tokio::test]
async fn validation_divergence_fixture_surfaces_both_cross_check_disagreements_in_plan_and_reports()
{
    if !Path::new("/usr/bin/cargo").is_file() || !Path::new("/usr/bin/rustc").is_file() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("validation_divergence");
    copy_dir_normalized(&fixture_dir("validation_divergence"), &proj);

    let db_path = dir.path().join("val.db");
    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&db_path).await.unwrap();
    let mut cfg = ExpandConfig::new(store.clone(), Cache::new(dir.path().join("cache")));
    cfg.network = NetworkAccess::Allowlist(ProxyPolicy::default());
    cfg.sandbox = Some(Arc::new(LocalToolSandbox::new()));
    cfg.analyzer_limits.validate = true;

    let report = expand(&fetched, cfg).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.incomplete_reasons);
    assert_eq!(report.analysis.metadata.options["validate"], true);

    // Must detect BOTH known divergences and ZERO false positives on `unix_helper` or `win_helper`!
    assert_eq!(
        report.validation_findings.len(),
        2,
        "unexpected validation findings: {:?}",
        report.validation_findings
    );
    assert!(report.validation_findings.iter().any(|f| {
        f.check == ValidationCheckKind::CargoMetadataVsTomlEdit
            && f.disagreement == ValidationDisagreementKind::TargetMismatch
            && f.requirement_name == "shared_api"
            && f.primary_summary.contains("0.2.0")
            && f.secondary_summary.contains("0.1.0")
    }));
    assert!(report.validation_findings.iter().any(|f| {
        matches!(&f.check, ValidationCheckKind::CargoFilterPlatform { triple } if triple == "x86_64-unknown-linux-gnu")
            && f.disagreement == ValidationDisagreementKind::OnlyInPrimary
            && f.requirement_name == "atomic_fast"
    }));
    assert!(
        !report
            .validation_findings
            .iter()
            .any(|f| matches!(f.requirement_name.as_str(), "unix_helper" | "win_helper"))
    );

    // Persisted `AnalysisStrategy::Validation` plan row carries `disagreements=2;` prefix and both names.
    let plans = store.plan_rows().await.unwrap();
    let val_row = plans
        .iter()
        .find(|r| {
            r.strategy == AnalysisStrategy::Validation
                && matches!(&r.subject, robigus::PlanSubject::Package(id) if id.name == "validation-divergence-demo")
        })
        .expect("Validation plan row");
    assert_eq!(val_row.status, PlanStatus::Complete);
    let detail = val_row.detail.as_deref().unwrap();
    assert!(detail.starts_with("disagreements=2;"), "{detail}");
    assert!(detail.contains("shared_api"));
    assert!(detail.contains("atomic_fast"));

    // `Store::check()` and `tsp-analyzer check` surface structured `validation_disagreements` (2 items)!
    let integrity = store.check().await.unwrap();
    assert!(integrity.is_ok(), "{integrity:?}");
    assert_eq!(integrity.validation_disagreements.len(), 2);
    assert!(
        integrity
            .validation_disagreements
            .iter()
            .any(|s| s.contains("shared_api"))
    );
    assert!(
        integrity
            .validation_disagreements
            .iter()
            .any(|s| s.contains("atomic_fast"))
    );

    let check_text = String::from_utf8(
        AssertCommand::cargo_bin("tsp-analyzer")
            .unwrap()
            .args(["--db", db_path.to_str().unwrap(), "check"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert!(check_text.contains("Validation disagreements (informational; 2):"));
    assert!(check_text.contains("shared_api"));

    let check_json: serde_json::Value = serde_json::from_slice(
        &AssertCommand::cargo_bin("tsp-analyzer")
            .unwrap()
            .args([
                "--db",
                db_path.to_str().unwrap(),
                "--format",
                "json",
                "check",
            ])
            .assert()
            .success()
            .get_output()
            .stdout,
    )
    .unwrap();
    assert_eq!(check_json["is_ok"], true);
    assert_eq!(
        check_json["validation_disagreements"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn consistent_cargo_workspace_has_zero_validation_disagreements_and_offline_skips() {
    if !Path::new("/usr/bin/cargo").is_file() || !Path::new("/usr/bin/rustc").is_file() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("consistent_ws");
    // M2 regression: `unix_sub` is declared as `Normal` under `cfg(unix)`, `Build`
    // under `cfg(windows)`, AND `Development` unconditionally; Cargo retains all
    // three `DepKindInfo` entries on `rnode.deps` even under `--filter-platform`,
    // so per-kind `dk.target` filtering is required to avoid a spurious `KindsMismatch`!
    write_file(
        &proj,
        "Cargo.toml",
        "[package]\nname = \"consistent-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [features]\ndefault = [\"extra\"]\nextra = [\"dep:opt_sub\"]\n\n\
         [dependencies]\nopt_sub = { path = \"sub\", optional = true }\n\n\
         [dev-dependencies]\nunix_sub = { path = \"unix_sub\" }\n\n\
         [target.'cfg(unix)'.dependencies]\nunix_sub = { path = \"unix_sub\" }\n\n\
         [target.'cfg(windows)'.build-dependencies]\nunix_sub = { path = \"unix_sub\" }\n\n\
         [target.'cfg(windows)'.dependencies]\nwin_sub = { path = \"win_sub\" }\n",
    );
    write_file(&proj, "src/lib.rs", "pub fn app() {}\n");
    write_file(
        &proj,
        "sub/Cargo.toml",
        "[package]\nname = \"opt_sub\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&proj, "sub/src/lib.rs", "pub fn s() {}\n");
    write_file(
        &proj,
        "unix_sub/Cargo.toml",
        "[package]\nname = \"unix_sub\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&proj, "unix_sub/src/lib.rs", "pub fn u() {}\n");
    write_file(
        &proj,
        "win_sub/Cargo.toml",
        "[package]\nname = \"win_sub\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&proj, "win_sub/src/lib.rs", "pub fn w() {}\n");

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("clean.db")).await.unwrap();
    let mut cfg = ExpandConfig::new(store.clone(), Cache::new(dir.path().join("cache")));
    cfg.network = NetworkAccess::Allowlist(ProxyPolicy::default());
    cfg.sandbox = Some(Arc::new(LocalToolSandbox::new()));
    cfg.analyzer_limits.validate = true;

    let report = expand(&fetched, cfg).await.unwrap();
    assert!(report.is_complete());
    assert!(
        report.validation_findings.is_empty(),
        "unexpected disagreements on consistent workspace: {:?}",
        report.validation_findings
    );
    let val_row = store
        .plan_rows()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.strategy == AnalysisStrategy::Validation)
        .unwrap();
    assert_eq!(val_row.status, PlanStatus::Complete);
    assert!(
        val_row
            .detail
            .as_deref()
            .unwrap()
            .ends_with(": 0 disagreement(s)")
    );
    assert!(
        store
            .check()
            .await
            .unwrap()
            .validation_disagreements
            .is_empty()
    );

    // Offline mode records `PlanStatus::Skipped` for Cargo cross-validation.
    let off_store = Store::open(&dir.path().join("off.db")).await.unwrap();
    let mut off_cfg = ExpandConfig::new(off_store.clone(), Cache::new(dir.path().join("c_off")));
    off_cfg.network = NetworkAccess::Offline;
    off_cfg.analyzer_limits.validate = true;
    let off_rep = expand(&fetched, off_cfg).await.unwrap();
    assert!(off_rep.is_complete());
    assert!(
        off_store
            .plan_rows()
            .await
            .unwrap()
            .iter()
            .any(|r| r.strategy == AnalysisStrategy::Validation && r.status == PlanStatus::Skipped)
    );
}

#[tokio::test]
async fn cpp_validation_checks_pkg_config_version_constraint_without_flagging_host_missing_modules()
{
    if !Path::new("/usr/bin/pkg-config").is_file() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("cpp_val");
    copy_dir_normalized(&fixture_dir("cpp_make"), &proj);
    // `pkgconfig/zlib.pc` has `Version: 1.3.1`. Require `zlib >= 2.0` (version
    // conflict!) alongside `missing_ghost_pc >= 1.0` (absent on host -> M4: must
    // NOT be reported as a validation disagreement!).
    write_file(
        &proj,
        "configure.ac",
        "AC_INIT([cpp_val], [1.0])\n\
         PKG_CHECK_MODULES([ZLIB], [zlib >= 2.0])\n\
         PKG_CHECK_MODULES([GHOST], [missing_ghost_pc >= 1.0])\n",
    );

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("cpp_val.db")).await.unwrap();
    let mut cfg = ExpandConfig::new(store.clone(), Cache::new(dir.path().join("cache")));
    cfg.configuration
        .env
        .insert("PKG_CONFIG_PATH".into(), "pkgconfig".into());
    cfg.network = NetworkAccess::Allowlist(ProxyPolicy::default());
    cfg.sandbox = Some(Arc::new(LocalToolSandbox::new()));
    cfg.analyzer_limits.validate = true;

    let report = expand(&fetched, cfg).await.unwrap();
    assert!(report.is_complete());
    assert_eq!(
        report.validation_findings.len(),
        1,
        "{:?}",
        report.validation_findings
    );
    assert_eq!(report.validation_findings[0].requirement_name, "zlib");
    assert_eq!(
        report.validation_findings[0].disagreement,
        ValidationDisagreementKind::VersionReqMismatch
    );
    assert_eq!(
        report.validation_findings[0].check,
        ValidationCheckKind::CppManifestVsObserved
    );
}

#[tokio::test]
async fn regression_review_findings_failed_platform_impostor_member_cargo_fail_truncation_and_ansi()
{
    // 1. L6: `ValidationFinding::Display` scrubs ANSI escapes and newlines.
    let dirty_finding = robigus::ValidationFinding {
        package: pkg("bad\x1b[31mpkg\n", "0.1.0"),
        check: ValidationCheckKind::CrossMethod {
            primary: "p\x1b[2J".into(),
            secondary: "s".into(),
        },
        disagreement: ValidationDisagreementKind::OnlyInPrimary,
        requirement_kind: RequirementKind::Crate,
        requirement_name: "evil\x1b[31m_dep\r\n".into(),
        primary_summary: "ver=\x1b]0;title\x07".into(),
        secondary_summary: "absent".into(),
    };
    let rendered = dirty_finding.to_string();
    assert!(!rendered.contains('\x1b'), "{rendered:?}");
    assert!(!rendered.contains('\n'), "{rendered:?}");
    assert!(!rendered.contains('\r'), "{rendered:?}");
    assert!(!rendered.contains('\x07'), "{rendered:?}");

    if !Path::new("/usr/bin/cargo").is_file() || !Path::new("/usr/bin/rustc").is_file() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("reg_ws");
    write_file(
        &proj,
        "Cargo.toml",
        "[package]\nname = \"reg-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&proj, "src/lib.rs", "pub fn ok() {}\n");
    let fetched = fetch_path(&proj).await.unwrap();

    // 2. M1: When `--filter-platform` fails (`Exited(101)`), the `Validation` plan
    //    row explicitly records the failed check instead of claiming clean validation.
    struct FailFilterPlatformSandbox(LocalToolSandbox);
    #[async_trait::async_trait]
    impl Sandbox for FailFilterPlatformSandbox {
        fn mode(&self) -> SandboxMode {
            SandboxMode::Native
        }
        fn sandbox_source_root(&self) -> Option<&Path> {
            self.0.sandbox_source_root()
        }
        async fn run(&self, spec: &CommandSpec) -> Result<ProcessOutput, SandboxError> {
            if spec
                .args
                .iter()
                .any(|a| a.starts_with("--filter-platform="))
            {
                let err_dir = spec.workspace.join(&spec.log_dir).join("fp_fail");
                std::fs::create_dir_all(&err_dir).map_err(SandboxError::Io)?;
                let out_p = err_dir.join("stdout.log");
                let err_p = err_dir.join("stderr.log");
                std::fs::write(&out_p, b"").map_err(SandboxError::Io)?;
                std::fs::write(&err_p, b"simulated filter-platform failure\n")
                    .map_err(SandboxError::Io)?;
                return Ok(ProcessOutput {
                    status: ProcessStatus::Exited(101),
                    stdout_path: out_p,
                    stderr_path: err_p,
                });
            }
            self.0.run(spec).await
        }
    }

    let m1_store = Store::open(&dir.path().join("m1.db")).await.unwrap();
    let mut m1_cfg = ExpandConfig::new(m1_store.clone(), Cache::new(dir.path().join("c_m1")));
    m1_cfg.network = NetworkAccess::Allowlist(ProxyPolicy::default());
    m1_cfg.sandbox = Some(Arc::new(FailFilterPlatformSandbox(LocalToolSandbox::new())));
    m1_cfg.analyzer_limits.validate = true;
    let m1_rep = expand(&fetched, m1_cfg).await.unwrap();
    assert!(m1_rep.is_complete());
    let m1_val_row = m1_store
        .plan_rows()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.strategy == AnalysisStrategy::Validation)
        .unwrap();
    let m1_detail = m1_val_row.detail.as_deref().unwrap();
    assert!(
        m1_detail.contains("skipped/failed")
            && m1_detail.contains("cargo_filter_platform[x86_64-unknown-linux-gnu]"),
        "expected failed platform check in plan detail, got: {m1_detail}"
    );

    // 3. M3: If `--filter-platform` JSON contains a registry crate with the same
    //    `(name, version)` as the workspace member (`source != null`) while omitting
    //    the workspace member itself, it must NOT match the impostor or report clean agreement!
    struct ImpostorFilterPlatformSandbox(LocalToolSandbox);
    #[async_trait::async_trait]
    impl Sandbox for ImpostorFilterPlatformSandbox {
        fn mode(&self) -> SandboxMode {
            SandboxMode::Native
        }
        fn sandbox_source_root(&self) -> Option<&Path> {
            self.0.sandbox_source_root()
        }
        async fn run(&self, spec: &CommandSpec) -> Result<ProcessOutput, SandboxError> {
            let mut out = self.0.run(spec).await?;
            if spec
                .args
                .iter()
                .any(|a| a.starts_with("--filter-platform="))
            {
                let raw = std::fs::read_to_string(&out.stdout_path).map_err(SandboxError::Io)?;
                let mut val: serde_json::Value = serde_json::from_str(&raw).unwrap();
                val["workspace_members"] = serde_json::json!([]);
                if let Some(pkgs) = val["packages"].as_array_mut() {
                    for p in pkgs {
                        p["source"] = serde_json::json!(
                            "registry+https://github.com/rust-lang/crates.io-index"
                        );
                    }
                }
                let modified = out.stdout_path.with_extension("impostor.json");
                std::fs::write(&modified, serde_json::to_vec(&val).unwrap())
                    .map_err(SandboxError::Io)?;
                out.stdout_path = modified;
            }
            Ok(out)
        }
    }

    let m3_store = Store::open(&dir.path().join("m3.db")).await.unwrap();
    let mut m3_cfg = ExpandConfig::new(m3_store.clone(), Cache::new(dir.path().join("c_m3")));
    m3_cfg.network = NetworkAccess::Allowlist(ProxyPolicy::default());
    m3_cfg.sandbox = Some(Arc::new(ImpostorFilterPlatformSandbox(
        LocalToolSandbox::new(),
    )));
    m3_cfg.analyzer_limits.validate = true;
    let _ = expand(&fetched, m3_cfg).await.unwrap();
    let m3_val_row = m3_store
        .plan_rows()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.strategy == AnalysisStrategy::Validation)
        .unwrap();
    let m3_detail = m3_val_row.detail.as_deref().unwrap();
    assert!(
        m3_detail.contains("skipped/failed") && m3_detail.contains("missing from cargo metadata"),
        "expected impostor registry package to be rejected, got: {m3_detail}"
    );

    // 4. L3: When primary `cargo metadata` fails (`Exited(101)`) while `validate = true`,
    //    `fail_tool_introspection_output` records a `PlanStatus::Skipped` `Validation` row.
    struct FailPrimaryCargoSandbox(LocalToolSandbox);
    #[async_trait::async_trait]
    impl Sandbox for FailPrimaryCargoSandbox {
        fn mode(&self) -> SandboxMode {
            SandboxMode::Native
        }
        fn sandbox_source_root(&self) -> Option<&Path> {
            self.0.sandbox_source_root()
        }
        async fn run(&self, spec: &CommandSpec) -> Result<ProcessOutput, SandboxError> {
            if spec.args.iter().any(|a| a == "metadata") {
                let err_dir = spec.workspace.join(&spec.log_dir).join("meta_fail");
                std::fs::create_dir_all(&err_dir).map_err(SandboxError::Io)?;
                let out_p = err_dir.join("stdout.log");
                let err_p = err_dir.join("stderr.log");
                std::fs::write(&out_p, b"").map_err(SandboxError::Io)?;
                std::fs::write(&err_p, b"error: simulated metadata failure\n")
                    .map_err(SandboxError::Io)?;
                return Ok(ProcessOutput {
                    status: ProcessStatus::Exited(101),
                    stdout_path: out_p,
                    stderr_path: err_p,
                });
            }
            self.0.run(spec).await
        }
    }

    let l3_store = Store::open(&dir.path().join("l3.db")).await.unwrap();
    let mut l3_cfg = ExpandConfig::new(l3_store.clone(), Cache::new(dir.path().join("c_l3")));
    l3_cfg.network = NetworkAccess::Allowlist(ProxyPolicy::default());
    l3_cfg.sandbox = Some(Arc::new(FailPrimaryCargoSandbox(LocalToolSandbox::new())));
    l3_cfg.analyzer_limits.validate = true;
    let l3_rep = expand(&fetched, l3_cfg).await.unwrap();
    assert!(!l3_rep.is_complete());
    assert!(
        l3_store
            .plan_rows()
            .await
            .unwrap()
            .iter()
            .any(|r| r.strategy == AnalysisStrategy::Validation && r.status == PlanStatus::Skipped)
    );

    // 5. M5: Structured `metadata.options["validation_findings"]` preserves all 20
    //    findings in `Store::check()` without 512-char truncation loss!
    let m5_store = Store::open(&dir.path().join("m5.db")).await.unwrap();
    let mut many_findings = Vec::new();
    for idx in 0..20 {
        many_findings.push(robigus::ValidationFinding {
            package: pkg("app", "0.1.0"),
            check: ValidationCheckKind::CargoMetadataVsTomlEdit,
            disagreement: ValidationDisagreementKind::OnlyInPrimary,
            requirement_kind: RequirementKind::Crate,
            requirement_name: format!("long_dependency_crate_number_{idx:02}"),
            primary_summary: "version_req=^1.0, kinds=[normal], predicate=true".into(),
            secondary_summary: "absent".into(),
        });
    }
    m5_store
        .write_metadata(&robigus::AnalysisMetadata {
            robigus_version: "0.1.0".into(),
            project_name: "app".into(),
            project_version: "0.1.0".into(),
            source_kind: "path".into(),
            source_uri: "/src/app".into(),
            source_digest: "a".repeat(64),
            configuration: robigus::Configuration::default(),
            toolchain: Default::default(),
            network_mode: "allowlist".into(),
            sandbox_mode: "native".into(),
            options: serde_json::json!({
                "validate": true,
                "validation_findings": many_findings,
            }),
            created_at: "2026-12-10T00:00:00Z".into(),
            updated_at: "2026-12-10T00:00:00Z".into(),
        })
        .await
        .unwrap();
    let m5_check = m5_store.check().await.unwrap();
    assert!(m5_check.is_ok());
    assert_eq!(m5_check.validation_disagreements.len(), 20);

    // 6. L5: Expanded non-member transitive Cargo dependency nodes (`ext_dep`,
    //    excluded from `[workspace]` so it expands through the dependency queue
    //    via `CargoAnalyzer::analyze_package`) also run `AnalysisStrategy::Validation`!
    let l5_ws = dir.path().join("l5_ws");
    write_file(
        &l5_ws,
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"app\"]\nexclude = [\"ext_dep\"]\n",
    );
    write_file(
        &l5_ws,
        "app/Cargo.toml",
        "[package]\nname = \"l5-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\next_dep = { path = \"../ext_dep\" }\n",
    );
    write_file(&l5_ws, "app/src/lib.rs", "pub fn a() {}\n");
    write_file(
        &l5_ws,
        "ext_dep/Cargo.toml",
        "[package]\nname = \"ext_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&l5_ws, "ext_dep/src/lib.rs", "pub fn e() {}\n");

    let fetched_l5 = fetch_path(&l5_ws).await.unwrap();
    let l5_store = Store::open(&dir.path().join("l5.db")).await.unwrap();
    let mut l5_cfg = ExpandConfig::new(l5_store.clone(), Cache::new(dir.path().join("c_l5")));
    l5_cfg.network = NetworkAccess::Allowlist(ProxyPolicy::default());
    l5_cfg.sandbox = Some(Arc::new(LocalToolSandbox::new()));
    l5_cfg.analyzer_limits.validate = true;
    let l5_rep = expand(&fetched_l5, l5_cfg).await.unwrap();
    assert!(l5_rep.is_complete(), "{:?}", l5_rep.incomplete_reasons);
    let l5_plans = l5_store.plan_rows().await.unwrap();
    assert!(
        l5_plans.iter().any(|r| {
            r.strategy == AnalysisStrategy::Validation
                && r.status == PlanStatus::Complete
                && matches!(&r.subject, robigus::PlanSubject::Package(id) if id.name == "ext_dep")
        }),
        "expected transitive dependency ext_dep to have a completed Validation plan row: {l5_plans:?}"
    );

    // Direct `analyze_package` call on `ext_dep` when `Store` holds an extra
    // `cargo metadata` edge (`injected_meta_dep`) not declared in `ext_dep/Cargo.toml`!
    let ext_dep_id = l5_rep
        .analysis
        .graph
        .nodes()
        .find(|(id, _)| id.name == "ext_dep")
        .map(|(id, _)| id.clone())
        .unwrap();
    l5_store
        .upsert_edges(
            &ext_dep_id,
            &[Edge {
                from: ext_dep_id.clone(),
                to: None,
                requirement: Requirement {
                    kind: RequirementKind::Crate,
                    name: "injected_meta_dep".into(),
                    version_req: None,
                },
                kinds: BTreeSet::from([DependencyKind::Normal]),
                predicate: Predicate::TRUE,
                confidence: Confidence::new(75),
                evidence: Vec::new(),
            }],
        )
        .await
        .unwrap();
    let ws_tmp = dir.path().join("ws_l5_direct");
    std::fs::create_dir_all(&ws_tmp).unwrap();
    let cfg_default = robigus::Configuration::default();
    let lims = robigus::AnalyzerLimits {
        validate: true,
        ..robigus::AnalyzerLimits::default()
    };
    let dep_ctx = robigus::AnalysisContext {
        source: &fetched_l5,
        root: Path::new("ext_dep"),
        configuration: &cfg_default,
        registries: &[],
        network: &NetworkAccess::Allowlist(ProxyPolicy::default()),
        sandbox: Some(&LocalToolSandbox::new()),
        store: &l5_store,
        workspace: &ws_tmp,
        limits: lims,
    };
    let dep_out =
        robigus::ProjectAnalyzer::analyze_package(&robigus::CargoAnalyzer, &ext_dep_id, &dep_ctx)
            .await
            .unwrap();
    assert_eq!(dep_out.validation_findings.len(), 1);
    assert_eq!(
        dep_out.validation_findings[0].requirement_name,
        "injected_meta_dep"
    );
}

async fn check_live_sandboxed_cli_validate(pref: SandboxPreference, sandbox_arg: &str, test: &str) {
    let req_var = match pref {
        SandboxPreference::Bwrap | SandboxPreference::Auto => "ROB_REQUIRE_BWRAP",
        SandboxPreference::Native => "ROB_REQUIRE_NATIVE",
    };
    if let Err(error) = establish_sandbox(pref).await {
        assert!(
            std::env::var_os(req_var).as_deref() != Some(std::ffi::OsStr::new("1")),
            "{test}: required sandbox test cannot run: {error}; attempts: {:?}",
            error.attempts
        );
        let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {error}");
        return;
    }
    for bin in ["/usr/bin/cargo", "/usr/bin/rustc", "/usr/bin/python3"] {
        if !Path::new(bin).is_file() {
            assert!(
                std::env::var_os(req_var).as_deref() != Some(std::ffi::OsStr::new("1")),
                "{test}: {bin} required when {req_var}=1"
            );
            let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {bin} missing");
            return;
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("validation_divergence");
    copy_dir_normalized(&fixture_dir("validation_divergence"), &proj);
    let db_path = dir.path().join("cli_val.db");
    let cache_dir = dir.path().join("cache");

    let stdout_bytes = AssertCommand::cargo_bin("tsp-analyzer")
        .unwrap()
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "--cache",
            cache_dir.to_str().unwrap(),
            "--sandbox",
            sandbox_arg,
            "--format",
            "json",
            "analyze",
            "--validate",
            proj.to_str().unwrap(),
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let summary: serde_json::Value = serde_json::from_slice(&stdout_bytes).unwrap();
    let findings = summary["validation_findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2, "{summary}");
}

#[tokio::test]
async fn sandboxed_bwrap_cli_analyze_validate_detects_divergences() {
    check_live_sandboxed_cli_validate(
        SandboxPreference::Bwrap,
        "bwrap",
        "sandboxed_bwrap_cli_analyze_validate_detects_divergences",
    )
    .await;
}

#[tokio::test]
async fn sandboxed_native_cli_analyze_validate_detects_divergences() {
    check_live_sandboxed_cli_validate(
        SandboxPreference::Native,
        "native",
        "sandboxed_native_cli_analyze_validate_detects_divergences",
    )
    .await;
}
