//! Integration tests for the `cpp` analyzer (spec §7.3, §8.2, §10; WP-3.1,
//! WP-3.2, WP-3.3).

mod common;

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use common::{copy_dir_normalized, fixture_dir};
use robigus::fetch::fetch_path;
use robigus::{
    AnalysisContext, AnalysisStatus, AnalysisStrategy, AnalyzerId, AnalyzerLimits, BuildSystem,
    Cache, Configuration, CppAnalyzer, EvidenceMethod, ExpandConfig, NetworkAccess, PlanStatus,
    ProcessOutput, ProcessStatus, ProjectAnalyzer, RequirementKind, Sandbox, SandboxError,
    SandboxMode, SandboxPreference, Store, ToolInvocation, establish_sandbox, expand,
};

fn write_file(root: &Path, rel: &str, contents: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(full, contents).expect("write fixture file");
}

async fn maybe_bwrap(test: &str) -> Option<Box<dyn Sandbox>> {
    match establish_sandbox(SandboxPreference::Bwrap).await {
        Ok(sb) => Some(sb),
        Err(error) => {
            assert!(
                std::env::var_os("ROB_REQUIRE_BWRAP").as_deref() != Some(std::ffi::OsStr::new("1")),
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
            // Isolate from host system `.pc` paths unless overridden so missing
            // modules are deterministically absent across machines.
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
async fn header_scan_skips_vendor_target_and_handles_non_utf8_sources() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("hdr_proj");
    write_file(&proj, "Makefile", "all:\n\ttrue\n");
    write_file(
        &proj,
        "src/a.c",
        "#include \"local.h\"\n#include <zlib.h>\n#include <openssl/evp.h>\n",
    );
    write_file(&proj, "src/b.cpp", "#include <zlib.h>\n#include <vector>\n");
    write_file(&proj, "src/asm.S", "#include <sys/syscall.h>\n");
    // Raw `.s` is not preprocessed by `cc` and must not be scanned.
    write_file(&proj, "src/raw.s", "#include <ignored_raw_asm.h>\n");
    // `vendor/` and `target/` must be skipped (WP-3.2).
    write_file(&proj, "vendor/third/v.c", "#include <vendored_secret.h>\n");
    write_file(&proj, "target/gen/t.c", "#include <target_generated.h>\n");

    // Non-UTF-8 (ISO-8859-1 comment) C file should still have its `#include <...>` scanned.
    let latin1_path = proj.join("src/latin1.c");
    std::fs::write(&latin1_path, b"/* caf\xe9 */\n#include <iconv.h>\n").unwrap();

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
    let headers: Vec<&str> = out
        .edges
        .iter()
        .filter(|e| e.requirement.kind == RequirementKind::Header)
        .map(|e| e.requirement.name.as_str())
        .collect();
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

    // `zlib.h` appeared in two files (`src/a.c` and `src/b.cpp`), merged onto one
    // edge at L2 (`45`) with two deterministic `SourceScan` evidence locations.
    let zlib_edge = out
        .edges
        .iter()
        .find(|e| e.requirement.kind == RequirementKind::Header && e.requirement.name == "zlib.h")
        .unwrap();
    assert_eq!(zlib_edge.confidence.value(), 45);
    assert_eq!(zlib_edge.evidence.len(), 2);
}

#[tokio::test]
async fn pkg_config_resolves_fixture_pc_files_and_retains_unresolved_requirements() {
    if !Path::new("/usr/bin/pkg-config").is_file() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("make_proj");
    copy_dir_normalized(&fixture_dir("cpp_make"), &proj);
    // Also declare a module that has NO `.pc` file and one whose `.pc` version
    // is older than the declared constraint.
    write_file(
        &proj,
        "Makefile",
        "CFLAGS := $(shell pkg-config --cflags 'zlib >= 1.2' 'libold >= 2.0' missing_mod)\n\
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
    // Relative in-tree `PKG_CONFIG_PATH` is mapped safely inside the sandbox.
    config
        .env
        .insert("PKG_CONFIG_PATH".into(), "pkgconfig".into());

    let mut exp_cfg = ExpandConfig::new(store.clone(), cache);
    exp_cfg.configuration = config;
    exp_cfg.sandbox = Some(std::sync::Arc::new(LocalPkgConfigSandbox));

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
    // 1. `zlib >= 1.2` resolved against `pkgconfig/zlib.pc` (1.3.1): `to` stays
    //    `None`, cross-validated (`SourceScan` + `ToolOutput`) at tier L4 (`80`).
    let zlib = unresolved
        .iter()
        .find(|e| e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "zlib")
        .expect("zlib PkgConfig edge");
    assert!(zlib.to.is_none());
    assert_eq!(zlib.confidence.value(), 80);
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

    // 2. `libold >= 2.0` resolved to `1.5.0` (below constraint): capped at L3 (`75`).
    let libold = unresolved
        .iter()
        .find(|e| {
            e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "libold"
        })
        .expect("libold PkgConfig edge");
    assert!(libold.to.is_none());
    assert_eq!(libold.confidence.value(), 75);

    // 3. `missing_mod` was not found by `pkg-config`: retained as unresolved L2 (`50`).
    let missing = unresolved
        .iter()
        .find(|e| {
            e.requirement.kind == RequirementKind::PkgConfig && e.requirement.name == "missing_mod"
        })
        .expect("missing_mod PkgConfig edge");
    assert!(missing.to.is_none());
    assert_eq!(missing.confidence.value(), 50);

    // Verify `tool_invocation` rows were persisted and attributed to the root package.
    let snap = store.export_snapshot().await.unwrap();
    assert!(
        snap.invocations.len() >= 5,
        "expected version + exists/modversion invocations, got {}",
        snap.invocations.len()
    );
    assert!(snap.invocations.iter().any(|inv| {
        inv.invocation.package_id.is_some()
            && inv.invocation.argv.iter().any(|a| a == "--modversion")
    }));
}

#[tokio::test]
async fn sandboxed_bwrap_pkg_config_resolves_fixture_pc_files() {
    let test = "sandboxed_bwrap_pkg_config_resolves_fixture_pc_files";
    let Some(sandbox) = maybe_bwrap(test).await else {
        return;
    };
    if !Path::new("/usr/bin/pkg-config").is_file() {
        assert!(
            std::env::var_os("ROB_REQUIRE_BWRAP").as_deref() != Some(std::ffi::OsStr::new("1")),
            "{test}: /usr/bin/pkg-config is required when ROB_REQUIRE_BWRAP=1"
        );
        let _ = writeln!(
            std::io::stderr(),
            "SKIPPED {test}: /usr/bin/pkg-config missing"
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("bwrap_pc");
    copy_dir_normalized(&fixture_dir("cpp_make"), &proj);

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("bwrap_pc.db")).await.unwrap();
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
    assert_eq!(zlib.confidence.value(), 80);
    assert!(
        out.plan
            .iter()
            .any(|r| r.strategy == AnalysisStrategy::ToolIntrospection
                && r.status == PlanStatus::Complete)
    );
}

#[tokio::test]
async fn symlink_and_oversized_build_files_mark_cpp_plan_failed() {
    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("bad_meson");
    // Oversized `meson.build` exceeding `max_file_bytes` must fail the `Meson`
    // plan row and mark the root node `Error`.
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
        let sym_dir = tempfile::tempdir().unwrap();
        let sym_proj = sym_dir.path().join("sym_cmake");
        write_file(&sym_proj, "real.cmake", "project(sym C)\n");
        std::os::unix::fs::symlink(sym_proj.join("real.cmake"), sym_proj.join("CMakeLists.txt"))
            .unwrap();

        let ws = sym_dir.path().join("work");
        std::fs::create_dir_all(&ws).unwrap();
        let sym_store = Store::open(&sym_dir.path().join("sym.db")).await.unwrap();
        // `fetch_path` rejects symlinks in `path_tree_digest`, so construct a
        // synthetic `FetchedSource` via `CppAnalyzer`? Instead verify via
        // `CppAnalyzer` directly by fetching before adding the intra-tree symlink.
        let clean_dir = tempfile::tempdir().unwrap();
        let clean_proj = clean_dir.path().join("p");
        write_file(&clean_proj, "real.cmake", "project(sym C)\n");
        let sym_fetched = fetch_path(&clean_proj).await.unwrap();
        std::os::unix::fs::symlink(
            clean_proj.join("real.cmake"),
            clean_proj.join("CMakeLists.txt"),
        )
        .unwrap();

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

#[tokio::test]
async fn monorepo_nested_roots_and_standalone_configure_script_isolate_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let mono = dir.path().join("mono");

    // Root 1 (`rust_app`): Cargo + standalone `configure` script (no `configure.ac`).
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

    // Root 2 (`c_daemon`): independent Meson C++ root.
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

    // `liblz4` and `bz2` belong to `rust-app`; `libsystemd` and `systemd/sd-daemon.h`
    // belong to `c_daemon` without leaking across roots.
    for edge in report.analysis.graph.unresolved() {
        match edge.requirement.name.as_str() {
            "liblz4" | "bz2" => assert_eq!(edge.from.name, "rust-app"),
            "libsystemd" | "systemd/sd-daemon.h" => assert_eq!(edge.from.name, "c_daemon"),
            _ => {}
        }
    }
    let _ = PathBuf::new();
}
