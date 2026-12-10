//! Integration and regression tests for the `cpp` analyzer
//! (spec §7.3, §8.2, §10; WP-3.1, WP-3.2, WP-3.3).

mod common;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{copy_dir_normalized, fixture_dir};
use robigus::fetch::fetch_path;
use robigus::{
    AnalysisContext, AnalysisStatus, AnalysisStrategy, AnalyzerId, AnalyzerLimits, BuildSystem,
    Cache, Configuration, CppAnalyzer, EvidenceMethod, ExpandConfig, IncompleteReason,
    NetworkAccess, PlanStatus, ProcessOutput, ProcessStatus, ProjectAnalyzer, RequirementKind,
    Sandbox, SandboxError, SandboxMode, SandboxPreference, Store, ToolInvocation,
    establish_sandbox, expand,
};

fn write_file(root: &Path, rel: &str, contents: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(full, contents).expect("write fixture file");
}

fn write_bytes(root: &Path, rel: &str, contents: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(full, contents).expect("write fixture bytes");
}

async fn maybe_sandbox(pref: SandboxPreference, test: &str) -> Option<Box<dyn Sandbox>> {
    let req_var = match pref {
        SandboxPreference::Bwrap | SandboxPreference::Auto => "ROB_REQUIRE_BWRAP",
        SandboxPreference::Native => "ROB_REQUIRE_NATIVE",
    };
    match establish_sandbox(pref).await {
        Ok(sb) => Some(sb),
        Err(error) => {
            assert!(
                std::env::var_os(req_var).as_deref() != Some(std::ffi::OsStr::new("1")),
                "{test}: required sandbox test cannot run: {error}; attempts: {:?}",
                error.attempts
            );
            let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {error}");
            None
        }
    }
}

/// Test-only `Sandbox` implementation that executes `/usr/bin/pkg-config` in an
/// environment-cleared subprocess so WP-3.3's real `pkg-config --exists` /
/// `--modversion` invocation, `.pc` file parsing, and `tool_invocation`
/// persistence are exercised even inside containers without `bwrap`.
struct LocalPkgConfigSandbox;

#[async_trait::async_trait]
impl Sandbox for LocalPkgConfigSandbox {
    fn mode(&self) -> SandboxMode {
        SandboxMode::Bwrap
    }

    async fn run(&self, spec: &robigus::CommandSpec) -> Result<ProcessOutput, SandboxError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let log_dir = spec.workspace.join(&spec.log_dir).join(format!("run-{id}"));
        std::fs::create_dir_all(&log_dir)?;
        let stdout_path = log_dir.join("stdout.log");
        let stderr_path = log_dir.join("stderr.log");

        let mut env = std::collections::BTreeMap::from([
            ("PATH".to_string(), "/usr/bin:/bin".to_string()),
            (
                "PKG_CONFIG_LIBDIR".to_string(),
                log_dir.to_string_lossy().into_owned(),
            ),
        ]);
        for (k, v) in &spec.env {
            env.insert(k.clone(), v.clone());
        }

        let mut argv = vec![spec.program.to_string_lossy().into_owned()];
        argv.extend(spec.args.iter().cloned());
        let rel_log = log_dir
            .strip_prefix(&spec.workspace)
            .unwrap_or(&log_dir)
            .to_string_lossy()
            .into_owned();

        let inv_id = spec
            .store
            .begin_invocation(&ToolInvocation {
                package_id: spec.package_id.clone(),
                tool: spec.program.to_string_lossy().into_owned(),
                argv,
                env: env.clone(),
                tool_version: spec.tool_version.clone(),
                sandbox_mode: "bwrap".into(),
                exit_status: "running".into(),
                started_at: "2026-01-01T00:00:00Z".into(),
                duration_ms: 0,
                log_path: Some(rel_log),
            })
            .await?;

        let started = Instant::now();
        let mut cmd = tokio::process::Command::new(&spec.program);
        cmd.args(&spec.args)
            .current_dir(spec.source.join(&spec.source_subdir))
            .env_clear();
        for (k, v) in &env {
            cmd.env(k, v);
        }

        let out = cmd.output().await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        match out {
            Ok(output) => {
                std::fs::write(&stdout_path, &output.stdout)?;
                std::fs::write(&stderr_path, &output.stderr)?;
                let code = output.status.code().unwrap_or(1);
                spec.store
                    .finish_invocation(inv_id, &format!("exit:{code}"), duration_ms)
                    .await?;
                Ok(ProcessOutput {
                    status: ProcessStatus::Exited(code),
                    stdout_path,
                    stderr_path,
                })
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                std::fs::write(&stdout_path, b"")?;
                std::fs::write(&stderr_path, err.to_string().as_bytes())?;
                spec.store
                    .finish_invocation(inv_id, "exit:127", duration_ms)
                    .await?;
                Ok(ProcessOutput {
                    status: ProcessStatus::Exited(127),
                    stdout_path,
                    stderr_path,
                })
            }
            Err(err) => Err(SandboxError::Io(err)),
        }
    }
}

#[tokio::test]
async fn header_scan_skips_vendor_target_in_tree_headers_and_handles_non_utf8_sources() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("hdr_proj");
    write_file(&proj, "Makefile", "all:\n\ttrue\n");
    write_file(&proj, "include/myproj/api.h", "#pragma once\n");
    // Wrapper header using `#include_next <zlib.h>` must STILL emit `zlib.h` even
    // though `include/zlib.h` exists in-tree!
    write_file(&proj, "include/zlib.h", "#include_next <zlib.h>\n");
    write_file(
        &proj,
        "src/a.c",
        "#include \"local.h\"\n#include <myproj/api.h>\n#include <openssl/evp.h>\n",
    );
    write_file(&proj, "src/b.cpp", "#include <vector>\n");
    write_file(&proj, "src/asm.S", "#include <sys/syscall.h>\n");
    // Raw `.s` is not preprocessed by `cc` and must not be scanned.
    write_file(&proj, "src/raw.s", "#include <ignored_raw_asm.h>\n");
    // `vendor/` and `target/` must be skipped (WP-3.2).
    write_file(&proj, "vendor/third/v.c", "#include <vendored_secret.h>\n");
    write_file(&proj, "target/gen/t.c", "#include <target_generated.h>\n");

    // Non-UTF-8 (ISO-8859-1 comment) C file and Makefile should succeed cleanly.
    write_bytes(&proj, "Makefile", b"# Author: Jos\xe9\nLDLIBS = -llz4\n");
    write_bytes(
        &proj,
        "src/latin1.c",
        b"/* caf\xe9 */\n#include <iconv.h>\n",
    );

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("hdr.db")).await.unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();
    let config = Configuration::default();
    let ctx = AnalysisContext {
        source: &fetched,
        root: Path::new(""),
        configuration: &config,
        registries: &[],
        network: &NetworkAccess::Offline,
        sandbox: None,
        store: &store,
        workspace: &ws,
        limits: AnalyzerLimits::default(),
    };

    let out = CppAnalyzer.analyze(&ctx).await.unwrap();
    assert!(out.plan.iter().all(|r| r.status != PlanStatus::Failed));
    assert!(
        out.edges
            .iter()
            .any(|e| e.requirement.kind == RequirementKind::Soname && e.requirement.name == "lz4")
    );

    let headers: Vec<&str> = out
        .edges
        .iter()
        .filter(|e| e.requirement.kind == RequirementKind::Header)
        .map(|e| e.requirement.name.as_str())
        .collect();
    // `myproj/api.h` was skipped as an in-tree header; `zlib.h` from
    // `#include_next <zlib.h>` was retained!
    assert_eq!(
        headers,
        vec![
            "iconv.h",
            "openssl/evp.h",
            "sys/syscall.h",
            "vector",
            "zlib.h"
        ]
    );
}

#[tokio::test]
async fn pkg_config_resolves_at_l3_cap_rejects_pc_suffix_and_retains_unresolved() {
    if !Path::new("/usr/bin/pkg-config").is_file() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("make_proj");
    copy_dir_normalized(&fixture_dir("cpp_make"), &proj);
    // Also place a hostile `evil.pc` in the project root and reference `evil.pc`
    // in Makefile: `evil.pc` MUST be rejected as an invalid module name and
    // NEVER passed to `pkg-config`!
    write_file(
        &proj,
        "evil.pc",
        "Name: evil\nDescription: forged\nVersion: 99.0\nLibs: -levil\n",
    );
    write_file(
        &proj,
        "Makefile",
        "CFLAGS := $(shell pkg-config --cflags 'zlib >= 1.2' 'libold >= 2.0' missing_mod evil.pc)\n\
         LDLIBS := -lm\n",
    );
    write_file(
        &proj,
        "pkgconfig/libold.pc",
        "Name: libold\nDescription: old lib\nVersion: 1.5.0\nLibs: -lold\n",
    );

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("pc.db")).await.unwrap();
    let cache = Cache::new(dir.path().join("cache"));

    let mut config = Configuration::default();
    config
        .env
        .insert("PKG_CONFIG_PATH".into(), "pkgconfig".into());

    let mut exp_cfg = ExpandConfig::new(store.clone(), cache);
    exp_cfg.configuration = config;
    exp_cfg.sandbox = Some(Arc::new(LocalPkgConfigSandbox));

    let report = expand(&fetched, exp_cfg).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.incomplete_reasons);
    assert!(store.check().await.unwrap().is_ok());
    assert!(
        report
            .analysis
            .metadata
            .toolchain
            .contains_key("pkg-config")
    );

    let unresolved = report.analysis.graph.unresolved();
    assert!(
        !unresolved.iter().any(|e| e.requirement.name == "evil.pc"),
        "`.pc` file path must never be accepted as a PkgConfig module"
    );

    // 1. `zlib >= 1.2` resolved against `pkgconfig/zlib.pc` (1.3.1): `to` stays
    //    `None`, and confidence is capped at tier L3 (`75`, never L4 `>= 80`).
    let zlib = unresolved
        .iter()
        .find(|e| e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "zlib")
        .expect("zlib PkgConfig edge");
    assert!(zlib.to.is_none());
    assert_eq!(zlib.confidence.value(), 75);
    assert!(
        zlib.evidence
            .iter()
            .any(|ev| ev.method == EvidenceMethod::SourceScan)
    );
    assert!(zlib.evidence.iter().any(|ev| {
        ev.method == EvidenceMethod::ToolOutput
            && ev
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("version 1.3.1"))
    }));

    // 2. `libold >= 2.0` resolved to `1.5.0` (below constraint): tier L3 (`70`).
    let libold = unresolved
        .iter()
        .find(|e| {
            e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "libold"
        })
        .expect("libold PkgConfig edge");
    assert!(libold.to.is_none());
    assert_eq!(libold.confidence.value(), 70);

    // 3. `missing_mod` was not found by `pkg-config`: retained as unresolved L2 (`50`).
    let missing = unresolved
        .iter()
        .find(|e| {
            e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "missing_mod"
        })
        .expect("missing_mod PkgConfig edge");
    assert!(missing.to.is_none());
    assert_eq!(missing.confidence.value(), 50);

    let snap = store.export_snapshot().await.unwrap();
    assert!(snap.invocations.len() >= 5);
    assert!(
        !snap
            .invocations
            .iter()
            .any(|inv| { inv.invocation.argv.iter().any(|a| a.ends_with(".pc")) })
    );
}

#[tokio::test]
async fn pkg_config_timeout_or_sandbox_error_degrades_to_skipped_without_failing_node() {
    struct TimedOutSandbox {
        work_dir: PathBuf,
    }

    #[async_trait::async_trait]
    impl Sandbox for TimedOutSandbox {
        fn mode(&self) -> SandboxMode {
            SandboxMode::Bwrap
        }

        async fn run(&self, spec: &robigus::CommandSpec) -> Result<ProcessOutput, SandboxError> {
            let stdout_path = self.work_dir.join("out.log");
            let stderr_path = self.work_dir.join("err.log");
            if spec.args.iter().any(|a| a == "--version") {
                std::fs::write(&stdout_path, "2.5.1\n")?;
                std::fs::write(&stderr_path, "")?;
                Ok(ProcessOutput {
                    status: ProcessStatus::Exited(0),
                    stdout_path,
                    stderr_path,
                })
            } else {
                std::fs::write(&stdout_path, "")?;
                std::fs::write(&stderr_path, "")?;
                Ok(ProcessOutput {
                    status: ProcessStatus::TimedOut,
                    stdout_path,
                    stderr_path,
                })
            }
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("timeout_pc");
    copy_dir_normalized(&fixture_dir("cpp_make"), &proj);
    let sb_logs = dir.path().join("sb_logs");
    std::fs::create_dir_all(&sb_logs).unwrap();

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("timeout.db")).await.unwrap();
    let mut cfg = ExpandConfig::new(store.clone(), Cache::new(dir.path().join("cache")));
    cfg.sandbox = Some(Arc::new(TimedOutSandbox { work_dir: sb_logs }));

    let report = expand(&fetched, cfg).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.incomplete_reasons);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("timed out")),
        "expected timeout diagnostic, got {:?}",
        report.diagnostics
    );
    let plans = store.plan_rows().await.unwrap();
    assert!(plans.iter().any(|r| {
        r.analyzer == AnalyzerId::Cpp
            && r.strategy == AnalysisStrategy::ToolIntrospection
            && r.status == PlanStatus::Skipped
    }));
}

async fn check_sandboxed_pkg_config_resolves_fixture_pc_files(pref: SandboxPreference, test: &str) {
    let req_var = match pref {
        SandboxPreference::Bwrap | SandboxPreference::Auto => "ROB_REQUIRE_BWRAP",
        SandboxPreference::Native => "ROB_REQUIRE_NATIVE",
    };
    let Some(sandbox) = maybe_sandbox(pref, test).await else {
        return;
    };
    if !Path::new("/usr/bin/pkg-config").is_file() {
        assert!(
            std::env::var_os(req_var).as_deref() != Some(std::ffi::OsStr::new("1")),
            "{test}: /usr/bin/pkg-config is required when {req_var}=1"
        );
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED {test}: /usr/bin/pkg-config missing"
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("sandbox_pc");
    copy_dir_normalized(&fixture_dir("cpp_make"), &proj);

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("sandbox_pc.db"))
        .await
        .unwrap();
    let ws = dir.path().join("work");
    std::fs::create_dir_all(&ws).unwrap();

    let mut config = Configuration::default();
    config
        .env
        .insert("PKG_CONFIG_PATH".into(), "pkgconfig".into());

    let ctx = AnalysisContext {
        source: &fetched,
        root: Path::new(""),
        configuration: &config,
        registries: &[],
        network: &NetworkAccess::Offline,
        sandbox: Some(sandbox.as_ref()),
        store: &store,
        workspace: &ws,
        limits: AnalyzerLimits::default(),
    };

    let out = CppAnalyzer.analyze(&ctx).await.unwrap();
    let zlib = out
        .edges
        .iter()
        .find(|e| e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "zlib")
        .expect("zlib edge");
    assert!(zlib.to.is_none());
    assert_eq!(zlib.confidence.value(), 75);
    assert!(
        out.plan
            .iter()
            .any(|r| r.strategy == AnalysisStrategy::ToolIntrospection
                && r.status == PlanStatus::Complete)
    );
}

#[tokio::test]
async fn sandboxed_bwrap_pkg_config_resolves_fixture_pc_files() {
    check_sandboxed_pkg_config_resolves_fixture_pc_files(
        SandboxPreference::Bwrap,
        "sandboxed_bwrap_pkg_config_resolves_fixture_pc_files",
    )
    .await;
}

#[tokio::test]
async fn sandboxed_native_pkg_config_resolves_fixture_pc_files() {
    check_sandboxed_pkg_config_resolves_fixture_pc_files(
        SandboxPreference::Native,
        "sandboxed_native_pkg_config_resolves_fixture_pc_files",
    )
    .await;
}

#[tokio::test]
async fn symlink_and_oversized_build_files_mark_cpp_plan_failed() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("bad_meson");
    let huge = format!("project('huge', 'c')\n# {}\n", "x".repeat(4096));
    write_file(&proj, "meson.build", &huge);

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("bad.db")).await.unwrap();
    let mut cfg = ExpandConfig::new(store.clone(), Cache::new(dir.path().join("cache")));
    cfg.analyzer_limits.max_file_bytes = 1024;

    let report = expand(&fetched, cfg).await.unwrap();
    assert!(!report.is_complete());
    for (_, node) in report.analysis.graph.nodes() {
        assert_eq!(node.status, AnalysisStatus::Error);
    }
    let plans = store.plan_rows().await.unwrap();
    assert!(plans.iter().any(|r| {
        r.analyzer == AnalyzerId::Cpp
            && r.build_system == Some(BuildSystem::Meson)
            && r.status == PlanStatus::Failed
            && r.error.is_some()
    }));

    #[cfg(unix)]
    {
        let clean_dir = tempfile::tempdir().unwrap();
        let clean_proj = clean_dir.path().join("p");
        write_file(&clean_proj, "real.cmake", "project(sym C)\n");
        let sym_fetched = fetch_path(&clean_proj).await.unwrap();
        std::os::unix::fs::symlink(
            clean_proj.join("real.cmake"),
            clean_proj.join("CMakeLists.txt"),
        )
        .unwrap();

        let ws = clean_dir.path().join("work");
        std::fs::create_dir_all(&ws).unwrap();
        let sym_store = Store::open(&clean_dir.path().join("sym.db")).await.unwrap();
        let config = Configuration::default();
        let ctx = AnalysisContext {
            source: &sym_fetched,
            root: Path::new(""),
            configuration: &config,
            registries: &[],
            network: &NetworkAccess::Offline,
            sandbox: None,
            store: &sym_store,
            workspace: &ws,
            limits: AnalyzerLimits::default(),
        };
        let out = CppAnalyzer.analyze(&ctx).await.unwrap();
        assert!(out.plan.iter().any(|r| {
            r.analyzer == AnalyzerId::Cpp
                && r.build_system == Some(BuildSystem::Cmake)
                && r.status == PlanStatus::Failed
                && r.error.is_some()
        }));
    }
}

/// Regression for review findings #1, #2, #3, #4, #5, #8, #9, and Low items:
/// - 1-byte / malformed quotes in `configure`, `CMakeLists.txt`, `meson.build`, `Makefile`
/// - linear-time `O(N)` scanning on deeply nested 120 KiB `meson.build` & `configure.ac`
/// - polyglot Cargo `Error` (escaping `path` dep) is NOT masked to `Started` by `CppAnalyzer`
/// - `seed_roots` and `analyze` agree on identity when `AC_INIT` uses `m4_esyscmd` next to `configure`
/// - virtual Cargo workspace (`[workspace]`) attributes member C/C++ build files to the member crate without creating a phantom `SystemC` root
/// - legacy `configure.in` and nested `AS_IF` macros are discovered; Make `ls -la` / `grep -lr` are ignored.
#[tokio::test]
async fn regression_malformed_inputs_linear_meson_cargo_error_preservation_and_virtual_workspaces()
{
    // 1. 1-byte quote in standalone `configure` must never panic.
    let dir = tempfile::tempdir().unwrap();
    let bad_sh = dir.path().join("bad_sh");
    write_file(
        &bad_sh,
        "configure",
        "#!/bin/sh\nPACKAGE_NAME='\nPACKAGE_VERSION=\"\n",
    );
    let fetched_sh = fetch_path(&bad_sh).await.unwrap();
    let sh_store = Store::open(&dir.path().join("sh.db")).await.unwrap();
    let sh_report = expand(
        &fetched_sh,
        ExpandConfig::new(sh_store.clone(), Cache::new(dir.path().join("c1"))),
    )
    .await
    .unwrap();
    assert!(sh_report.is_complete());

    // 2. 120 KiB pathological `dependency(dependency(...` in `meson.build` and
    //    nested `AS_IF(` in `configure.in` complete in well under 2 seconds.
    let perf_dir = dir.path().join("perf");
    let deep_meson = format!("{}dependency('zlib')", "dependency(".repeat(20_000));
    write_file(&perf_dir, "meson.build", &deep_meson);
    write_file(
        &perf_dir,
        "configure.in",
        "AC_INIT([legacy_in], [0.8.0])\nAS_IF([true], [AC_CHECK_LIB([z], [inflate])])\n",
    );
    let t0 = Instant::now();
    let fetched_perf = fetch_path(&perf_dir).await.unwrap();
    let perf_store = Store::open(&dir.path().join("perf.db")).await.unwrap();
    let perf_report = expand(
        &fetched_perf,
        ExpandConfig::new(perf_store, Cache::new(dir.path().join("c2"))),
    )
    .await
    .unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "expected linear scan, took {:?}",
        t0.elapsed()
    );
    assert!(perf_report.is_complete());
    assert!(
        perf_report.analysis.graph.unresolved().iter().any(|e| {
            e.requirement.kind == RequirementKind::Soname && e.requirement.name == "z"
        })
    );

    // 3. Polyglot Cargo + CMake root where Cargo fails containment (`../../outside`):
    //    node MUST finish in `AnalysisStatus::Error` with `IncompleteReason::NodeErrors`!
    let poly_err = dir.path().join("poly_err");
    write_file(
        &poly_err,
        "Cargo.toml",
        "[package]\nname = \"esc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nout = { path = \"../../outside\" }\n",
    );
    write_file(&poly_err, "src/lib.rs", "");
    write_file(
        &poly_err,
        "CMakeLists.txt",
        "project(esc C)\nfind_package(ZLIB)\n",
    );
    let fetched_err = fetch_path(&poly_err).await.unwrap();
    let err_store = Store::open(&dir.path().join("err.db")).await.unwrap();
    let err_report = expand(
        &fetched_err,
        ExpandConfig::new(err_store.clone(), Cache::new(dir.path().join("c3"))),
    )
    .await
    .unwrap();
    assert!(!err_report.is_complete());
    assert!(
        err_report
            .incomplete_reasons
            .iter()
            .any(|r| matches!(r, IncompleteReason::NodeErrors { .. })),
        "Cargo containment error was masked: {:?}",
        err_report.incomplete_reasons
    );
    for (_, node) in err_report.analysis.graph.nodes() {
        assert_eq!(node.status, AnalysisStatus::Error);
    }
    assert!(err_store.check().await.unwrap().is_ok());

    // 4. `AC_INIT([foo], m4_esyscmd([./git-version-gen]))` + sibling `configure`
    //    must produce ONE single root node (`foo 0.0.0`), never two disagreeing nodes.
    let m4_dyn = dir.path().join("m4_dyn");
    write_file(
        &m4_dyn,
        "configure.ac",
        "AC_INIT([foo], m4_esyscmd([./git-version-gen]))\n",
    );
    write_file(
        &m4_dyn,
        "configure",
        "#!/bin/sh\nPACKAGE_NAME='foo'\nPACKAGE_VERSION='1.2.3'\n",
    );
    let fetched_m4 = fetch_path(&m4_dyn).await.unwrap();
    let m4_store = Store::open(&dir.path().join("m4.db")).await.unwrap();
    let m4_report = expand(
        &fetched_m4,
        ExpandConfig::new(m4_store.clone(), Cache::new(dir.path().join("c4"))),
    )
    .await
    .unwrap();
    assert!(m4_report.is_complete());
    assert_eq!(m4_report.analysis.graph.node_count(), 1);
    let only_node = m4_report.analysis.graph.nodes().next().unwrap().0;
    assert_eq!(only_node.name, "foo");
    assert_eq!(only_node.version.to_string(), "0.0.0");

    // 5. Virtual Cargo workspace (`[workspace]` without `[package]`) attributes
    //    `crates/sys/csrc/Makefile` directly to `sys 0.1.0` with zero phantom roots,
    //    and ignores `ls -la` / `grep -lr` shell recipe lines.
    let vws = dir.path().join("vws");
    write_file(
        &vws,
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/sys\"]\n",
    );
    write_file(
        &vws,
        "crates/sys/Cargo.toml",
        "[package]\nname = \"sys\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&vws, "crates/sys/src/lib.rs", "");
    write_file(
        &vws,
        "crates/sys/csrc/Makefile",
        "LDLIBS = -lsqlite3\ncheck:\n\tls -la .\n\tgrep -lr foo .\n",
    );
    let fetched_vws = fetch_path(&vws).await.unwrap();
    let vws_store = Store::open(&dir.path().join("vws.db")).await.unwrap();
    let vws_report = expand(
        &fetched_vws,
        ExpandConfig::new(vws_store.clone(), Cache::new(dir.path().join("c5"))),
    )
    .await
    .unwrap();
    assert!(
        vws_report.is_complete(),
        "{:?}",
        vws_report.incomplete_reasons
    );
    assert_eq!(vws_report.analysis.graph.node_count(), 1);
    let roots: Vec<_> = vws_report.analysis.graph.roots().iter().collect();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].name, "sys");
    let sys_sonames: Vec<&str> = vws_report
        .analysis
        .graph
        .unresolved()
        .iter()
        .filter(|e| e.requirement.kind == RequirementKind::Soname)
        .map(|e| e.requirement.name.as_str())
        .collect();
    assert_eq!(sys_sonames, vec!["sqlite3"]);
    assert!(vws_store.check().await.unwrap().is_ok());
}

#[tokio::test]
async fn monorepo_nested_roots_and_standalone_configure_script_isolate_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mono = dir.path().join("mono");

    write_file(
        &mono,
        "rust_app/Cargo.toml",
        "[package]\nname = \"rust-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(&mono, "rust_app/src/lib.rs", "");
    write_file(
        &mono,
        "rust_app/c_sub/configure",
        "#!/bin/sh\nPACKAGE_NAME='subc'\nPACKAGE_VERSION='1.0'\npkg-config --libs liblz4\nLIBS=\"-lbz2\"\n",
    );

    write_file(
        &mono,
        "c_daemon/meson.build",
        "project('c_daemon', 'cpp', version : '3.1.0')\ndependency('libsystemd')\n",
    );
    write_file(
        &mono,
        "c_daemon/main.cpp",
        "#include <systemd/sd-daemon.h>\n",
    );

    let fetched = fetch_path(&mono).await.unwrap();
    let store = Store::open(&dir.path().join("mono.db")).await.unwrap();
    let report = expand(
        &fetched,
        ExpandConfig::new(store.clone(), Cache::new(dir.path().join("cache"))),
    )
    .await
    .unwrap();
    assert!(report.is_complete(), "{:?}", report.incomplete_reasons);
    assert!(store.check().await.unwrap().is_ok());

    let root_names: std::collections::BTreeSet<&str> = report
        .analysis
        .graph
        .roots()
        .iter()
        .map(|id| id.name.as_str())
        .collect();
    assert_eq!(
        root_names,
        std::collections::BTreeSet::from(["c_daemon", "rust-app"])
    );

    for edge in report.analysis.graph.unresolved() {
        match edge.requirement.name.as_str() {
            "liblz4" | "bz2" => assert_eq!(edge.from.name, "rust-app"),
            "libsystemd" | "systemd/sd-daemon.h" => assert_eq!(edge.from.name, "c_daemon"),
            _ => {}
        }
    }
}

async fn check_sandboxed_build_observation_builds_c_library_and_shims_pkg_config(
    pref: SandboxPreference,
    test: &str,
) {
    let req_var = match pref {
        SandboxPreference::Bwrap | SandboxPreference::Auto => "ROB_REQUIRE_BWRAP",
        SandboxPreference::Native => "ROB_REQUIRE_NATIVE",
    };
    let Some(sandbox) = maybe_sandbox(pref, test).await else {
        return;
    };
    for bin in ["/usr/bin/cc", "/usr/bin/make", "/usr/bin/pkg-config"] {
        if !Path::new(bin).is_file() {
            assert!(
                std::env::var_os(req_var).as_deref() != Some(std::ffi::OsStr::new("1")),
                "{test}: {bin} is required when {req_var}=1"
            );
            let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {bin} missing");
            return;
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("cpp_observe_lib");
    copy_dir_normalized(&fixture_dir("cpp_observe_lib"), &proj);

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("obs.db")).await.unwrap();
    let mut cfg = ExpandConfig::new(store.clone(), Cache::new(dir.path().join("cache")));
    cfg.configuration
        .env
        .insert("PKG_CONFIG_PATH".into(), "pkgconfig".into());
    cfg.analyzer_limits.observe_build = true;
    cfg.sandbox = Some(Arc::from(sandbox));

    let report = expand(&fetched, cfg).await.unwrap();
    assert!(report.is_complete(), "{:?}", report.incomplete_reasons);
    assert!(store.check().await.unwrap().is_ok());
    assert_eq!(report.analysis.metadata.options["observe_build"], true);

    // Host source directory MUST remain untouched (`SourceMount::Scratch`).
    assert!(!proj.join("libobs_calc.so.1").exists());
    assert!(!proj.join("obs_runner").exists());
    assert!(!proj.join("config.mk").exists());

    let unresolved = report.analysis.graph.unresolved();

    // 1. In-tree built `libobs_calc.so.1` MUST NOT appear as an external requirement.
    assert!(
        !unresolved
            .iter()
            .any(|e| e.requirement.name.contains("obs_calc")),
        "in-tree shared library leaked as external dependency: {unresolved:?}"
    );

    // 2. ELF `DT_NEEDED` `libm.so.6` cross-checked against static `AC_CHECK_LIB([m])` -> L4 (`85`).
    let libm = unresolved
        .iter()
        .find(|e| {
            e.requirement.kind == RequirementKind::Soname && e.requirement.name == "libm.so.6"
        })
        .expect("expected ELF DT_NEEDED libm.so.6");
    assert_eq!(libm.confidence.value(), 85);
    assert!(
        libm.evidence
            .iter()
            .any(|ev| ev.method == EvidenceMethod::BuildObservation && ev.confidence.value() == 85)
    );

    // 3. ELF `DT_NEEDED` `libc.so.6` (not statically declared) -> L3 (`70`).
    let libc_edge = unresolved
        .iter()
        .find(|e| {
            e.requirement.kind == RequirementKind::Soname && e.requirement.name == "libc.so.6"
        })
        .expect("expected ELF DT_NEEDED libc.so.6");
    assert_eq!(libc_edge.confidence.value(), 70);
    assert!(
        libc_edge
            .evidence
            .iter()
            .all(|ev| ev.method == EvidenceMethod::BuildObservation && ev.confidence.value() == 70)
    );

    // 4. Shimmed `pkg-config`: `mockcalc` cross-checked with `configure.ac` -> L4 (`85`),
    //    while dynamic `extraprobe` (only observed at runtime) -> L3 (`70`).
    let mockcalc = unresolved
        .iter()
        .find(|e| {
            e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "mockcalc"
        })
        .expect("expected PkgConfig mockcalc");
    assert_eq!(mockcalc.confidence.value(), 85);
    assert!(
        mockcalc
            .evidence
            .iter()
            .any(|ev| ev.method == EvidenceMethod::BuildObservation && ev.confidence.value() == 85)
    );

    let extraprobe = unresolved
        .iter()
        .find(|e| {
            e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "extraprobe"
        })
        .expect("expected shimmed PkgConfig extraprobe");
    assert_eq!(extraprobe.confidence.value(), 70);

    // Static L2 `SourceScan` (`Header("math.h")` at 45) coexists on the same
    // package alongside L3 (`70`) and L4 (`85`) edges without cross-contaminating.
    let math_hdr = unresolved
        .iter()
        .find(|e| e.requirement.kind == RequirementKind::Header && e.requirement.name == "math.h")
        .expect("expected static Header math.h");
    assert_eq!(math_hdr.confidence.value(), 45);

    // 5. `BuildObservation` plan row completed and `tool_invocation` recorded.
    let plans = store.plan_rows().await.unwrap();
    assert!(plans.iter().any(|r| {
        r.analyzer == AnalyzerId::Cpp
            && r.strategy == AnalysisStrategy::BuildObservation
            && r.build_system == Some(BuildSystem::Autotools)
            && r.status == PlanStatus::Complete
    }));
    let snap = store.export_snapshot().await.unwrap();
    assert!(
        snap.invocations.iter().any(|inv| inv
            .invocation
            .argv
            .iter()
            .any(|a| a == "robigus-observe")
            && inv.invocation.exit_status == "exit:0"),
        "expected recorded build observation tool_invocation"
    );
    assert!(report.analysis.metadata.toolchain.contains_key("cc"));
    assert!(report.analysis.metadata.toolchain.contains_key("make"));
}

#[tokio::test]
async fn sandboxed_bwrap_build_observation_extracts_needed_and_shims_pkg_config() {
    check_sandboxed_build_observation_builds_c_library_and_shims_pkg_config(
        SandboxPreference::Bwrap,
        "sandboxed_bwrap_build_observation_extracts_needed_and_shims_pkg_config",
    )
    .await;
}

#[tokio::test]
async fn sandboxed_native_build_observation_extracts_needed_and_shims_pkg_config() {
    check_sandboxed_build_observation_builds_c_library_and_shims_pkg_config(
        SandboxPreference::Native,
        "sandboxed_native_build_observation_extracts_needed_and_shims_pkg_config",
    )
    .await;
}

async fn check_build_observation_degrades_on_timeout_and_missing_tool(
    pref: SandboxPreference,
    test: &str,
) {
    let Some(sandbox) = maybe_sandbox(pref, test).await else {
        return;
    };
    let sandbox_arc: Arc<dyn Sandbox> = Arc::from(sandbox);

    // 1. Build command exceeding `observation_timeout` degrades to
    //    `PlanStatus::Skipped` without marking the statically-analyzed C package `Error`.
    let dir = tempfile::tempdir().unwrap();
    let slow_proj = dir.path().join("slow_make");
    write_file(&slow_proj, "Makefile", "LDLIBS = -lm\nall:\n\tsleep 5\n");
    let fetched_slow = fetch_path(&slow_proj).await.unwrap();
    let slow_store = Store::open(&dir.path().join("slow.db")).await.unwrap();
    let mut slow_cfg = ExpandConfig::new(slow_store.clone(), Cache::new(dir.path().join("c1")));
    slow_cfg.analyzer_limits.observe_build = true;
    slow_cfg.analyzer_limits.observation_timeout = Duration::from_millis(400);
    slow_cfg.sandbox = Some(sandbox_arc.clone());

    let slow_report = expand(&fetched_slow, slow_cfg).await.unwrap();
    assert!(
        slow_report.is_complete(),
        "{:?}",
        slow_report.incomplete_reasons
    );
    let slow_plans = slow_store.plan_rows().await.unwrap();
    assert!(slow_plans.iter().any(|r| {
        r.strategy == AnalysisStrategy::BuildObservation
            && r.status == PlanStatus::Skipped
            && r.detail.as_deref().is_some_and(|d| d.contains("timed out"))
    }));

    // 2. Partial failure (`exit 1`) after `configure` ran `pkg-config` on a
    //    statically-declared module (`foo`) records `PlanStatus::Skipped` and
    //    caps `BuildObservation` at tier L3 (`70`), NEVER promoting a failed
    //    build to tier L4 (`85`).
    let partial_proj = dir.path().join("partial_auto");
    write_file(
        &partial_proj,
        "configure.ac",
        "AC_INIT([part], [1.0])\nPKG_CHECK_MODULES([FOO], [foo])\n",
    );
    write_file(
        &partial_proj,
        "configure",
        "#!/bin/sh\nprefix=partial\npkg-config --exists foo || true\npkg-config --exists \"${prefix}_mod\" || true\nexit 1\n",
    );
    let fetched_part = fetch_path(&partial_proj).await.unwrap();
    let part_store = Store::open(&dir.path().join("part.db")).await.unwrap();
    let mut part_cfg = ExpandConfig::new(part_store.clone(), Cache::new(dir.path().join("c2")));
    part_cfg.analyzer_limits.observe_build = true;
    part_cfg.sandbox = Some(sandbox_arc.clone());

    let part_report = expand(&fetched_part, part_cfg).await.unwrap();
    assert!(part_report.is_complete());
    let part_plans = part_store.plan_rows().await.unwrap();
    assert!(part_plans.iter().any(|r| {
        r.strategy == AnalysisStrategy::BuildObservation && r.status == PlanStatus::Skipped
    }));
    let foo_edge = part_report
        .analysis
        .graph
        .unresolved()
        .iter()
        .find(|e| e.requirement.name == "foo")
        .expect("static + partial foo edge");
    assert_eq!(
        foo_edge.confidence.value(),
        70,
        "failed build must cap BuildObservation at L3 (70), not L4 (85)"
    );
    let part_edge = part_report
        .analysis
        .graph
        .unresolved()
        .iter()
        .find(|e| e.requirement.name == "partial_mod")
        .expect("partial configure pkg-config call must still be recorded");
    assert_eq!(part_edge.confidence.value(), 70);

    // 3. Hostile build attempting to overwrite `/robigus-shim/pkg-config`,
    //    inject un-nonced records onto fd 8, emit corrupt stdout bytes, plant a
    //    symlink in `/output`, and spawn a background sleeper cannot forge
    //    findings or abort `expand` (review findings #1 & #2).
    let hostile_proj = dir.path().join("hostile_auto");
    write_file(
        &hostile_proj,
        "configure",
        r#"#!/bin/sh
if (echo pwned > /robigus-shim/pkg-config) 2>/dev/null; then
  exit 99
fi
printf 'ROBIGUS_PC\037--libs\037forged_unnonced_mod\n' >&8 2>/dev/null || true
printf 'ROBIGUS_TC\tcc\tFORGED-CC 0\n' >&8 2>/dev/null || true
printf 'ROBIGUS_TC\trustc\tFORGED-RUSTC 0\n' >&8 2>/dev/null || true
printf 'ROBIGUS_TC\tforged-tool\tFORGED 0\n' >&8 2>/dev/null || true
printf '\377\000NOT_A_TAR_STREAM'
ln -s /usr/bin/true /output/symlink_escape.so 2>/dev/null || true
(sleep 10 &)
p="legit"
pkg-config --exists "${p}_mod" || true
exit 0
"#,
    );
    let fetched_hostile = fetch_path(&hostile_proj).await.unwrap();
    let hostile_store = Store::open(&dir.path().join("hostile.db")).await.unwrap();
    let mut hostile_cfg =
        ExpandConfig::new(hostile_store.clone(), Cache::new(dir.path().join("c3")));
    hostile_cfg.analyzer_limits.observe_build = true;
    hostile_cfg.sandbox = Some(sandbox_arc.clone());

    let hostile_report = expand(&fetched_hostile, hostile_cfg).await.unwrap();
    assert!(hostile_report.is_complete());
    let hostile_unresolved = hostile_report.analysis.graph.unresolved();
    assert!(
        !hostile_unresolved
            .iter()
            .any(|e| e.requirement.name == "forged_unnonced_mod"),
        "un-nonced shim record should have been rejected"
    );
    assert!(
        !hostile_unresolved
            .iter()
            .any(|e| e.requirement.name.contains("libc")),
        "symlink `/output/symlink_escape.so -> /usr/bin/true` must be ignored by O_NOFOLLOW"
    );
    assert!(
        hostile_unresolved
            .iter()
            .any(|e| e.requirement.name == "legit_mod" && e.confidence.value() == 70)
    );
    // Toolchain records written by project code after the harness's build-start
    // marker must never reach analysis metadata. `rustc` is a known tool the
    // autotools arm never records, so only the marker check can reject it.
    assert!(
        !hostile_report
            .analysis
            .metadata
            .toolchain
            .get("rustc")
            .is_some_and(|v| v.contains("FORGED")),
        "post-build-start rustc record was trusted"
    );
    let hostile_toolchain = &hostile_report.analysis.metadata.toolchain;
    assert!(
        !hostile_toolchain.contains_key("forged-tool")
            && hostile_toolchain.values().all(|v| !v.contains("FORGED")),
        "forged ROBIGUS_TC records reached metadata: {hostile_toolchain:?}"
    );

    // 4. `max_observations = 0` skips observation cleanly with diagnostic, and
    //    custom `Sandbox` without `run_observed` (`LocalPkgConfigSandbox`)
    //    degrades to `Skipped` rather than returning `Err`.
    let cap_store = Store::open(&dir.path().join("cap.db")).await.unwrap();
    let mut cap_cfg = ExpandConfig::new(cap_store.clone(), Cache::new(dir.path().join("c4")));
    cap_cfg.analyzer_limits.observe_build = true;
    cap_cfg.analyzer_limits.max_observations = 0;
    cap_cfg.sandbox = Some(sandbox_arc);
    let cap_report = expand(&fetched_hostile, cap_cfg).await.unwrap();
    assert!(cap_report.is_complete());
    assert!(cap_store.plan_rows().await.unwrap().iter().any(|r| {
        r.strategy == AnalysisStrategy::BuildObservation
            && r.status == PlanStatus::Skipped
            && r.detail
                .as_deref()
                .is_some_and(|d| d.contains("max_observations"))
    }));

    let mock_store = Store::open(&dir.path().join("mock.db")).await.unwrap();
    let mut mock_cfg = ExpandConfig::new(mock_store.clone(), Cache::new(dir.path().join("c5")));
    mock_cfg.analyzer_limits.observe_build = true;
    mock_cfg.sandbox = Some(Arc::new(LocalPkgConfigSandbox));
    let mock_report = expand(&fetched_hostile, mock_cfg).await.unwrap();
    assert!(mock_report.is_complete());
}

#[tokio::test]
async fn sandboxed_bwrap_build_observation_degrades_on_timeout_and_partial_failure() {
    check_build_observation_degrades_on_timeout_and_missing_tool(
        SandboxPreference::Bwrap,
        "sandboxed_bwrap_build_observation_degrades_on_timeout_and_partial_failure",
    )
    .await;
}

#[tokio::test]
async fn sandboxed_native_build_observation_degrades_on_timeout_and_partial_failure() {
    check_build_observation_degrades_on_timeout_and_missing_tool(
        SandboxPreference::Native,
        "sandboxed_native_build_observation_degrades_on_timeout_and_partial_failure",
    )
    .await;
}
