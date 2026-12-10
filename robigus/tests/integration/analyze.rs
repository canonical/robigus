//! End-to-end `tsp-analyzer analyze` and `robigus::analyze` integration tests
//! (WP-2.5; spec §7.7, §14, §15, §16).

use std::collections::BTreeSet;
use std::io::{ErrorKind, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use assert_cmd::Command;
use flate2::Compression;
use flate2::write::GzEncoder;
use predicates::prelude::*;
use robigus::fetch::{Cache, FetchOptions, RegistrySource, SourceInput, fetch, fetch_path};
use robigus::model::{Ecosystem, PackageVersion};
use robigus::registry::{IndexUrlPolicy, RegistrySpec};
use robigus::store::AnalysisSnapshot;
use robigus::{
    AnalysisContext, AnalysisMetadata, AnalysisOptions, AnalysisStatus, AnalysisStrategy,
    AnalyzerError, AnalyzerId, AnalyzerOutput, CargoAnalyzer, Confidence, Configuration,
    CppAnalyzer, DependencyKind, Edge, Evidence, EvidenceMethod, ExpandConfig, ExpansionTask,
    IncompleteReason, NetworkPolicy, Node, PackageId, PlanRow, PlanStatus, PlanSubject, Predicate,
    ProjectAnalyzer, ProjectTree, Requirement, RequirementKind, RobigusError, SandboxPreference,
    SourceId, SourceKind, Store, StoreError, analyze, analyze_with_report, establish_sandbox,
    expand,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common::{copy_dir_normalized, fixture_dir};

fn cli_base(home: &Path) -> Command {
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("tsp-analyzer"));
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("XDG_CACHE_HOME", home.join("xdg-cache"))
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .current_dir(home)
        .timeout(Duration::from_secs(60));
    cmd
}

fn cli_with_db(home: &Path, db: &Path) -> Command {
    let mut cmd = cli_base(home);
    cmd.arg("--db").arg(db);
    cmd
}

fn pack_tar_gz_dir(src_dir: &Path, top_prefix: &str) -> (Vec<u8>, String) {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut files = Vec::new();
        for entry in walkdir::WalkDir::new(src_dir).min_depth(1) {
            let entry = entry.unwrap();
            if entry.file_type().is_file() {
                let rel = entry.path().strip_prefix(src_dir).unwrap().to_path_buf();
                files.push((rel, entry.path().to_path_buf()));
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        for (rel, full) in files {
            let bytes = std::fs::read(&full).unwrap();
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            let archive_path = format!("{top_prefix}/{}", rel.to_string_lossy().replace('\\', "/"));
            builder
                .append_data(&mut header, archive_path, bytes.as_slice())
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).unwrap();
    let gz_bytes = gz.finish().unwrap();
    let hex: String = Sha256::digest(&gz_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (gz_bytes, hex)
}

fn build_crate_archive(
    name: &str,
    version: &str,
    cargo_toml: &str,
    build_rs: Option<&str>,
) -> (Vec<u8>, String) {
    let prefix = format!("{name}-{version}");
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut entries: Vec<(&str, &[u8])> = vec![
            ("Cargo.toml", cargo_toml.as_bytes()),
            ("src/lib.rs", b"pub fn ok() {}\n"),
        ];
        if let Some(script) = build_rs {
            entries.push(("build.rs", script.as_bytes()));
        }
        for (rel, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("{prefix}/{rel}"), content)
                .unwrap();
        }
        builder.finish().unwrap();
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar_buf).unwrap();
    let bytes = gz.finish().unwrap();
    let hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    (bytes, hex)
}

fn skip_sandbox_for(pref: SandboxPreference, test: &str, reason: &str) {
    let req_var = match pref {
        SandboxPreference::Bwrap | SandboxPreference::Auto => "ROB_REQUIRE_BWRAP",
        SandboxPreference::Native => "ROB_REQUIRE_NATIVE",
    };
    assert!(
        std::env::var_os(req_var).as_deref() != Some(std::ffi::OsStr::new("1")),
        "{test}: required sandbox test cannot run: {reason}"
    );
    let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {reason}");
}

async fn sandbox_ready(pref: SandboxPreference, test: &str) -> bool {
    if let Err(error) = establish_sandbox(pref).await {
        skip_sandbox_for(
            pref,
            test,
            &format!("{error}; attempts: {:?}", error.attempts),
        );
        return false;
    }
    for bin in ["/usr/bin/cargo", "/usr/bin/rustc", "/usr/bin/python3"] {
        if !Path::new(bin).exists() {
            skip_sandbox_for(pref, test, &format!("{bin} is required"));
            return false;
        }
    }
    true
}

#[tokio::test]
async fn e2e_offline_analyze_check_print_why_and_export_round_trip() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("build_script_cc");
    copy_dir_normalized(&fixture_dir("build_script_cc"), &proj);
    let db = tmp.path().join("cc.db");

    // 1. `analyze --format json`
    let analyze_out = cli_with_db(tmp.path(), &db)
        .args(["--offline", "--format", "json", "analyze"])
        .arg(&proj)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let summary: Value = serde_json::from_slice(&analyze_out).unwrap();
    assert_eq!(summary["project_name"], "build-script-cc-demo");
    assert_eq!(summary["project_version"], "0.3.0");
    assert_eq!(summary["source_kind"], "path");
    assert_eq!(summary["network_mode"], "offline");
    assert_eq!(summary["sandbox_mode"], "offline");
    assert_eq!(summary["resumed"], false);
    assert_eq!(summary["node_count"], 1);
    // Offline manifest-only analysis has 0 resolved edges; `edge_count` must
    // not double-count `unresolved_count`.
    assert_eq!(summary["edge_count"], 0);
    assert!(summary["unresolved_count"].as_u64().unwrap() >= 6);

    // Verify human-readable text summary also reports `0 resolved edges` on
    // idempotent resume rather than double-counting unresolved requirements.
    cli_with_db(tmp.path(), &db)
        .args(["--offline", "analyze"])
        .arg(&proj)
        .assert()
        .success()
        .stdout(predicate::str::contains("0 resolved edges,"));

    // 2. `check` (text + JSON)
    cli_with_db(tmp.path(), &db)
        .arg("check")
        .assert()
        .success()
        .stdout(predicate::str::contains("Integrity: OK"));

    let check_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "check"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let check_json: Value = serde_json::from_slice(&check_out).unwrap();
    assert_eq!(check_json["is_ok"], true);
    assert_eq!(check_json["schema_version"], 1);
    assert_eq!(check_json["foreign_keys_ok"], true);
    assert_eq!(check_json["unresolved_requirements"]["pkg_config"], 2);
    assert_eq!(check_json["unresolved_requirements"]["soname"], 1);
    assert_eq!(check_json["unresolved_requirements"]["generic"], 1);

    // 3. `print` (filtered + `--why` text and JSON)
    let print_build_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "print", "--kind", "build"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let print_build: Value = serde_json::from_slice(&print_build_out).unwrap();
    let build_reqs: BTreeSet<&str> = print_build["edges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["requirement"]["name"].as_str().unwrap())
        .collect();
    assert!(build_reqs.contains("zlib"));
    assert!(build_reqs.contains("libssl"));
    assert!(build_reqs.contains("z"));
    assert!(!build_reqs.contains("ignored_comment_lib"));

    cli_with_db(tmp.path(), &db)
        .args(["print", "--why", "zlib"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Why \"zlib\":"))
        .stdout(predicate::str::contains("pkg_config:zlib"));

    let why_json_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "print", "--why", "pkg_config:libssl"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let why_json: Value = serde_json::from_slice(&why_json_out).unwrap();
    assert_eq!(why_json["chains"].as_array().unwrap().len(), 1);

    // 4. `export` lossless JSON round-trip + DOT + text-rejection usage check.
    cli_with_db(tmp.path(), &db)
        .arg("export")
        .assert()
        .code(2)
        .stderr(predicate::str::contains(
            "export requires --format json or --format dot",
        ));

    let export_json_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let exported_snapshot: AnalysisSnapshot = serde_json::from_slice(&export_json_out).unwrap();
    let store = Store::open(&db).await.unwrap();
    let direct_snapshot = store.export_snapshot().await.unwrap();
    assert_eq!(exported_snapshot, direct_snapshot);

    cli_with_db(tmp.path(), &db)
        .args(["--format", "dot", "export"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("digraph {"))
        .stdout(predicate::str::contains("build-script-cc-demo"))
        .stdout(predicate::str::contains("pkg_config: zlib"));

    // 5. Feature-gated predicate filtering via CLI `--feature` and `--config`.
    let fg_dir = tmp.path().join("feature_gated");
    copy_dir_normalized(&fixture_dir("feature_gated"), &fg_dir);
    let fg_db = tmp.path().join("fg.db");
    cli_with_db(tmp.path(), &fg_db)
        .args(["--offline", "analyze"])
        .arg(&fg_dir)
        .assert()
        .success();

    // With no features enabled, optional feature-gated `itoa` is filtered out.
    let no_feat_out = cli_with_db(tmp.path(), &fg_db)
        .args(["--format", "json", "print", "--arch", "amd64"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let no_feat: Value = serde_json::from_slice(&no_feat_out).unwrap();
    assert!(
        !no_feat["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["requirement"]["name"] == "itoa")
    );

    // Enabling `--feature json` (or via `--config`) activates `itoa`.
    let with_json_out = cli_with_db(tmp.path(), &fg_db)
        .args(["--format", "json", "print", "--feature", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let with_json: Value = serde_json::from_slice(&with_json_out).unwrap();
    assert!(
        with_json["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["requirement"]["name"] == "itoa")
    );

    let cfg_path = tmp.path().join("print_override.toml");
    std::fs::write(
        &cfg_path,
        "[configuration.features]\nfeature-gated-demo = [\"json\"]\n",
    )
    .unwrap();
    let via_cfg_out = cli_with_db(tmp.path(), &fg_db)
        .arg("--config")
        .arg(&cfg_path)
        .args(["--format", "json", "print"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let via_cfg: Value = serde_json::from_slice(&via_cfg_out).unwrap();
    assert!(
        via_cfg["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["requirement"]["name"] == "itoa")
    );
}

#[tokio::test]
async fn e2e_tarball_and_registry_crate_sources_analyze_offline_from_cache() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("shared-cache");

    // 1. Tarball source: serve `.tar.gz` via wiremock, `fetch` into `shared-cache`,
    //    drop the HTTP server, then run `--offline analyze` -> `check` -> `export`.
    let (tar_bytes, tar_sha256) =
        pack_tar_gz_dir(&fixture_dir("build_script_cc"), "build-script-cc-0.1.0");
    let tar_url = {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/build-script-cc-0.1.0.tar.gz"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(tar_bytes))
            .expect(1)
            .mount(&server)
            .await;
        let url = format!("{}/build-script-cc-0.1.0.tar.gz", server.uri());
        cli_base(tmp.path())
            .arg("--cache")
            .arg(&cache_dir)
            .args(["fetch", &url, "--sha256", &tar_sha256])
            .assert()
            .success();
        url
    };

    let tar_db = tmp.path().join("tar.db");
    let tar_out = cli_with_db(tmp.path(), &tar_db)
        .arg("--cache")
        .arg(&cache_dir)
        .args([
            "--offline",
            "--format",
            "json",
            "analyze",
            &tar_url,
            "--sha256",
            &tar_sha256,
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let tar_summary: Value = serde_json::from_slice(&tar_out).unwrap();
    assert_eq!(tar_summary["source_kind"], "tarball");
    assert_eq!(tar_summary["source_digest"], tar_sha256);
    assert_eq!(tar_summary["network_mode"], "offline");
    cli_with_db(tmp.path(), &tar_db)
        .arg("check")
        .assert()
        .success();

    // 2. Registry crate source: populate cache from a mock sparse registry, drop
    //    the server, and run `--offline analyze crate:mini-sys@1.2.3 --sha256 <cksum>`.
    let (crate_bytes, crate_cksum) = build_crate_archive(
        "mini-sys",
        "1.2.3",
        "[package]\nname = \"mini-sys\"\nversion = \"1.2.3\"\nedition = \"2021\"\nlinks = \"mini\"\n",
        Some("fn main() { println!(\"cargo:rustc-link-lib=mini\"); }\n"),
    );
    {
        let reg_server = MockServer::start().await;
        let dl_url = format!("{}/dl", reg_server.uri());
        Mock::given(method("GET"))
            .and(path("/config.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "dl": dl_url,
                "api": reg_server.uri(),
            })))
            .mount(&reg_server)
            .await;
        let idx_line = format!(
            "{{\"name\":\"mini-sys\",\"vers\":\"1.2.3\",\"deps\":[],\"cksum\":\"{crate_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        );
        Mock::given(method("GET"))
            .and(path("/mi/ni/mini-sys"))
            .respond_with(ResponseTemplate::new(200).set_body_string(idx_line))
            .mount(&reg_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/dl/mini-sys/1.2.3/download"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(crate_bytes))
            .mount(&reg_server)
            .await;

        let spec = RegistrySpec::direct_with_policy(
            &format!("sparse+{}", reg_server.uri()),
            IndexUrlPolicy::AllowInsecureHttp,
        )
        .unwrap();
        fetch(
            SourceInput::Registry(RegistrySource {
                registry: spec,
                name: "mini-sys".into(),
                version: "1.2.3".parse().unwrap(),
                digest: Some(crate_cksum.clone()),
                allow_yanked: false,
            }),
            &Cache::new(cache_dir.clone()),
            &FetchOptions::default(),
        )
        .await
        .unwrap();
    }

    let reg_db = tmp.path().join("reg.db");
    let reg_out = cli_with_db(tmp.path(), &reg_db)
        .arg("--cache")
        .arg(&cache_dir)
        .args([
            "--offline",
            "--format",
            "json",
            "analyze",
            "crate:mini-sys@1.2.3",
            "--sha256",
            &crate_cksum,
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let reg_summary: Value = serde_json::from_slice(&reg_out).unwrap();
    assert_eq!(reg_summary["project_name"], "mini-sys");
    assert_eq!(reg_summary["project_version"], "1.2.3");
    assert_eq!(reg_summary["source_kind"], "cargo-registry");
    assert_eq!(reg_summary["source_digest"], crate_cksum);
    cli_with_db(tmp.path(), &reg_db)
        .arg("check")
        .assert()
        .success();
    cli_with_db(tmp.path(), &reg_db)
        .args(["print", "--why", "mini"])
        .assert()
        .success()
        .stdout(predicate::str::contains("soname:mini"));
}

#[tokio::test]
async fn e2e_limits_exit_5_queryable_nodes_and_resume_completes() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_proj = tmp.path().join("workspace_members");
    copy_dir_normalized(&fixture_dir("workspace_members"), &ws_proj);
    let db = tmp.path().join("limits.db");

    // 1. Run 1 with `--max-nodes 1` stops expansion cleanly with exit code 5,
    //    persisting 1 `Complete` node and leaving the remaining discovered nodes
    //    `Not_Started` and queryable via `print --status`.
    cli_with_db(tmp.path(), &db)
        .args(["--offline", "analyze"])
        .arg(&ws_proj)
        .args(["--max-nodes", "1"])
        .assert()
        .code(5)
        .stderr(predicate::str::contains("node limit"));

    cli_with_db(tmp.path(), &db).arg("check").assert().success();

    let not_started_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "print", "--status", "not-started"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let not_started: Value = serde_json::from_slice(&not_started_out).unwrap();
    assert!(
        !not_started["nodes"].as_array().unwrap().is_empty(),
        "truncated graph must retain queryable Not_Started nodes"
    );

    let completed_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "print", "--status", "complete"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let completed: Value = serde_json::from_slice(&completed_out).unwrap();
    assert_eq!(completed["nodes"].as_array().unwrap().len(), 1);

    // 2. Resume against the same `--db` without `--max-nodes`: finishes with
    //    exit code 0, `"resumed": true`, and all 3 packages `Complete`.
    let resumed_out = cli_with_db(tmp.path(), &db)
        .args(["--offline", "--format", "json", "analyze"])
        .arg(&ws_proj)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let resumed_summary: Value = serde_json::from_slice(&resumed_out).unwrap();
    assert_eq!(resumed_summary["resumed"], true);
    assert_eq!(resumed_summary["node_count"], 3);

    cli_with_db(tmp.path(), &db).arg("check").assert().success();

    let remaining_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "print", "--status", "not-started"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let remaining: Value = serde_json::from_slice(&remaining_out).unwrap();
    assert!(remaining["nodes"].as_array().unwrap().is_empty());

    // 3. Also verify `[limits.expansion]` via `--config` produces exit code 5.
    let cfg_file = tmp.path().join("limits.toml");
    std::fs::write(&cfg_file, "[limits.expansion]\nmax_nodes = 2\n").unwrap();
    let cfg_db = tmp.path().join("cfg_limits.db");
    cli_with_db(tmp.path(), &cfg_db)
        .arg("--config")
        .arg(&cfg_file)
        .args(["--offline", "analyze"])
        .arg(&ws_proj)
        .assert()
        .code(5)
        .stderr(predicate::str::contains("node limit"));
    cli_with_db(tmp.path(), &cfg_db)
        .arg("check")
        .assert()
        .success();
}

#[tokio::test]
async fn e2e_resume_skips_complete_reanalyzes_started_and_retries_error_after_fix() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let cache = Cache::new(cache_dir.clone());

    // Build two `.crate` packages (`ok-dep` and `missing-dep`). Populate ONLY
    // `ok-dep` into `cache` before Run 1 so `missing-dep` fails offline cache
    // lookup during Run 1 (`Error`) while `ok-dep` completes (`Complete`) and
    // `root-app` stays `Started`.
    let (ok_bytes, ok_cksum) = build_crate_archive(
        "ok-dep",
        "1.0.0",
        "[package]\nname = \"ok-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        None,
    );
    let (missing_bytes, missing_cksum) = build_crate_archive(
        "missing-dep",
        "1.0.0",
        "[package]\nname = \"missing-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\nlinks = \"m\"\n",
        Some("fn main() { println!(\"cargo:rustc-link-lib=m\"); }\n"),
    );

    let server = MockServer::start().await;
    let dl_url = format!("{}/dl", server.uri());
    Mock::given(method("GET"))
        .and(path("/config.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "dl": dl_url,
            "api": server.uri(),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/ok/-d/ok-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "{{\"name\":\"ok-dep\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"{ok_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/dl/ok-dep/1.0.0/download"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(ok_bytes))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/mi/ss/missing-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "{{\"name\":\"missing-dep\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"{missing_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/dl/missing-dep/1.0.0/download"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(missing_bytes))
        .mount(&server)
        .await;

    let reg = RegistrySpec::direct_with_policy(
        &format!("sparse+{}", server.uri()),
        IndexUrlPolicy::AllowInsecureHttp,
    )
    .unwrap();

    // Pre-cache ONLY `ok-dep` before Run 1.
    fetch(
        SourceInput::Registry(RegistrySource {
            registry: reg.clone(),
            name: "ok-dep".into(),
            version: "1.0.0".parse().unwrap(),
            digest: Some(ok_cksum.clone()),
            allow_yanked: true,
        }),
        &cache,
        &FetchOptions::default(),
    )
    .await
    .unwrap();

    let proj = tmp.path().join("root-app");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"root-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(proj.join("src/lib.rs"), "").unwrap();

    let fetched = fetch_path(&proj).await.unwrap();
    let db = tmp.path().join("resume_states.db");
    let store = Store::open(&db).await.unwrap();
    let cfg = Configuration::default_analysis();

    store
        .write_metadata(&AnalysisMetadata {
            robigus_version: env!("CARGO_PKG_VERSION").into(),
            project_name: "root-app".into(),
            project_version: "0.1.0".into(),
            source_kind: fetched.source_id().kind.kind_name().into(),
            source_uri: fetched.source_id().kind.identity_uri(),
            source_digest: fetched.digest.clone(),
            configuration: cfg,
            toolchain: Default::default(),
            network_mode: "offline".into(),
            sandbox_mode: "offline".into(),
            options: serde_json::json!({}),
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
        })
        .await
        .unwrap();

    let root_id = PackageId {
        name: "root-app".into(),
        version: PackageVersion::SemVer(semver::Version::new(0, 1, 0)),
        source_id: fetched.source_id(),
        ecosystem: Ecosystem::Rust,
    };
    let crates_io_url: url::Url = robigus::CRATES_IO_INDEX.parse().unwrap();
    let ok_id = PackageId {
        name: "ok-dep".into(),
        version: PackageVersion::SemVer(semver::Version::new(1, 0, 0)),
        source_id: SourceId {
            kind: SourceKind::CargoRegistry {
                index_url: crates_io_url.clone(),
            },
            precise: Some(ok_cksum),
        },
        ecosystem: Ecosystem::Rust,
    };
    let missing_id = PackageId {
        name: "missing-dep".into(),
        version: PackageVersion::SemVer(semver::Version::new(1, 0, 0)),
        source_id: SourceId {
            kind: SourceKind::CargoRegistry {
                index_url: crates_io_url,
            },
            precise: Some(missing_cksum.clone()),
        },
        ecosystem: Ecosystem::Rust,
    };

    let mut root_node = Node::new(root_id.clone());
    root_node.path = Some(".".into());
    store.upsert_node(&root_node).await.unwrap();
    store.set_root(&root_id, true).await.unwrap();
    store.upsert_node(&Node::new(ok_id.clone())).await.unwrap();
    store
        .upsert_node(&Node::new(missing_id.clone()))
        .await
        .unwrap();

    let mut root_plan = PlanRow::new(
        PlanSubject::Package(root_id.clone()),
        AnalyzerId::Cargo,
        AnalysisStrategy::Manifest,
        None,
        PlanStatus::Complete,
    );
    root_plan.attempts = 1;
    store.upsert_plan_rows(&[root_plan]).await.unwrap();
    store
        .update_status(&root_id, AnalysisStatus::Started)
        .await
        .unwrap();

    let make_edge = |target: &PackageId| Edge {
        from: root_id.clone(),
        to: Some(target.clone()),
        requirement: Requirement {
            kind: RequirementKind::Crate,
            name: target.name.clone(),
            version_req: None,
        },
        kinds: BTreeSet::from([DependencyKind::Normal]),
        predicate: Predicate::TRUE,
        confidence: Confidence::new(95),
        evidence: vec![
            Evidence {
                method: EvidenceMethod::Lockfile,
                confidence: Confidence::new(90),
                location: None,
                detail: Some("pinned in Cargo.lock".into()),
            },
            Evidence {
                method: EvidenceMethod::ToolOutput,
                confidence: Confidence::new(95),
                location: None,
                detail: Some("resolved by cargo metadata".into()),
            },
        ],
    };
    store
        .upsert_edges(&root_id, &[make_edge(&ok_id), make_edge(&missing_id)])
        .await
        .unwrap();
    drop(store);

    // Also evaluate `--max-depth 0` first on a separate copy of the DB to prove
    // depth truncation exits 5 while leaving depth-1 nodes `Not_Started`.
    let depth_db = tmp.path().join("depth0.db");
    std::fs::copy(&db, &depth_db).unwrap();
    cli_with_db(tmp.path(), &depth_db)
        .arg("--cache")
        .arg(&cache_dir)
        .args(["--offline", "analyze"])
        .arg(&proj)
        .args(["--max-depth", "0"])
        .assert()
        .code(5)
        .stderr(predicate::str::contains("depth limit"));

    // Run 1 via CLI: `ok-dep` -> `Complete` (attempts=1), `missing-dep` -> `Error`
    // (attempts=1), `root-app` stays `Started`; CLI exits 5.
    cli_with_db(tmp.path(), &db)
        .arg("--cache")
        .arg(&cache_dir)
        .args(["--offline", "analyze"])
        .arg(&proj)
        .assert()
        .code(5);

    for (status_flag, expected_pkg) in [
        ("complete", "ok-dep"),
        ("started", "root-app"),
        ("error", "missing-dep"),
    ] {
        let out = cli_with_db(tmp.path(), &db)
            .args(["--format", "json", "print", "--status", status_flag])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let view: Value = serde_json::from_slice(&out).unwrap();
        let names: Vec<&str> = view["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n["id"]["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec![expected_pkg], "status={status_flag}");
    }

    // Address the error cause by caching `missing-dep`, then re-run `analyze`.
    fetch(
        SourceInput::Registry(RegistrySource {
            registry: reg,
            name: "missing-dep".into(),
            version: "1.0.0".parse().unwrap(),
            digest: Some(missing_cksum),
            allow_yanked: true,
        }),
        &cache,
        &FetchOptions::default(),
    )
    .await
    .unwrap();

    let run2_out = cli_with_db(tmp.path(), &db)
        .arg("--cache")
        .arg(&cache_dir)
        .args(["--offline", "--format", "json", "analyze"])
        .arg(&proj)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let run2_summary: Value = serde_json::from_slice(&run2_out).unwrap();
    assert_eq!(run2_summary["resumed"], true);
    assert_eq!(run2_summary["node_count"], 3);

    cli_with_db(tmp.path(), &db).arg("check").assert().success();

    // Verify `ok-dep` was skipped (`attempts == 1`), while `missing-dep` was
    // retried (`attempts == 2`) and its `build.rs` was scanned, and all 3 nodes
    // are now `Complete`.
    let store = Store::open(&db).await.unwrap();
    let final_analysis = store.load().await.unwrap();
    assert!(
        final_analysis
            .graph
            .nodes()
            .all(|(_, n)| n.status == AnalysisStatus::Complete)
    );
    let plans = store.plan_rows().await.unwrap();
    let ok_plan = plans
        .iter()
        .find(|r| {
            r.subject == PlanSubject::Package(ok_id.clone())
                && r.strategy == AnalysisStrategy::Manifest
                && r.build_system.is_none()
        })
        .unwrap();
    assert_eq!(ok_plan.attempts, 1, "Complete node must not be re-analyzed");

    let retried_plan = plans
        .iter()
        .find(|r| {
            r.subject == PlanSubject::Package(missing_id.clone())
                && r.strategy == AnalysisStrategy::Manifest
                && r.build_system.is_none()
        })
        .unwrap();
    assert_eq!(retried_plan.attempts, 2, "Error node must be retried");
    assert_eq!(retried_plan.status, PlanStatus::Complete);

    // `root-app` was in `Started` status, so root analysis re-ran and bumped
    // its package Manifest plan `attempts` above its initial seeded `1`.
    let root_pkg_plan = plans
        .iter()
        .find(|r| {
            r.subject == PlanSubject::Package(root_id.clone())
                && r.strategy == AnalysisStrategy::Manifest
                && r.build_system.is_none()
        })
        .unwrap();
    assert!(
        root_pkg_plan.attempts >= 2,
        "Started root must be re-analyzed on resume, got attempts={}",
        root_pkg_plan.attempts
    );
    assert_eq!(root_pkg_plan.status, PlanStatus::Complete);
}

#[tokio::test]
async fn e2e_identity_digest_configuration_and_schema_mismatches_exit_3() {
    let tmp = tempfile::tempdir().unwrap();
    let proj_a = tmp.path().join("proj_a");
    let proj_b = tmp.path().join("proj_b");
    copy_dir_normalized(&fixture_dir("feature_gated"), &proj_a);
    copy_dir_normalized(&fixture_dir("target_cfg"), &proj_b);

    let db = tmp.path().join("mismatch.db");
    cli_with_db(tmp.path(), &db)
        .args(["--offline", "analyze"])
        .arg(&proj_a)
        .assert()
        .success();

    // 1. Different source path URI -> exit 3 (`tsp_analyzer::database`).
    cli_with_db(tmp.path(), &db)
        .args(["--offline", "analyze"])
        .arg(&proj_b)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("tsp_analyzer::database"))
        .stderr(predicate::str::contains(
            "cannot resume analysis against existing database",
        ))
        .stderr(predicate::str::contains("source identity"));

    // 2. Same path URI, modified file contents (different `source_digest`) -> exit 3.
    let lib_rs = proj_a.join("src/lib.rs");
    let original_lib = std::fs::read_to_string(&lib_rs).unwrap();
    std::fs::write(&lib_rs, format!("{original_lib}\npub fn mutated() {{}}\n")).unwrap();
    cli_with_db(tmp.path(), &db)
        .args(["--offline", "analyze"])
        .arg(&proj_a)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("tsp_analyzer::database"))
        .stderr(predicate::str::contains(
            "cannot resume analysis against existing database",
        ))
        .stderr(predicate::str::contains("source identity"));

    // Restoring exact contents allows clean idempotent resume (exit 0).
    std::fs::write(&lib_rs, &original_lib).unwrap();
    cli_with_db(tmp.path(), &db)
        .args(["--offline", "analyze"])
        .arg(&proj_a)
        .assert()
        .success();

    // 3. Different `[configuration]` (`series = "noble"`) -> exit 3.
    let cfg_path = tmp.path().join("diff_config.toml");
    std::fs::write(&cfg_path, "[configuration]\nseries = \"noble\"\n").unwrap();
    cli_with_db(tmp.path(), &db)
        .arg("--config")
        .arg(&cfg_path)
        .args(["--offline", "analyze"])
        .arg(&proj_a)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("tsp_analyzer::database"))
        .stderr(predicate::str::contains(
            "cannot resume analysis against existing database",
        ))
        .stderr(predicate::str::contains("configuration"));

    // Original database remains completely intact (`check` -> exit 0).
    cli_with_db(tmp.path(), &db).arg("check").assert().success();

    // 4. Database with a newer `PRAGMA user_version` -> exit 3.
    let newer_db = tmp.path().join("newer_schema.db");
    {
        let raw = rusqlite::Connection::open(&newer_db).unwrap();
        raw.execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    cli_with_db(tmp.path(), &newer_db)
        .args(["--offline", "analyze"])
        .arg(&proj_a)
        .assert()
        .code(3)
        .stderr(predicate::str::contains("tsp_analyzer::database"));
}

#[tokio::test]
async fn e2e_offline_fallback_never_touches_network_or_cargo_and_records_offline_mode() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Remote uncached URL under `--offline` fails without touching the socket
    //    or creating the database file.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("https://{}/pkg.tar.gz", listener.local_addr().unwrap());
    let absent_db = tmp.path().join("absent.db");

    cli_with_db(tmp.path(), &absent_db)
        .args(["--offline", "analyze", &url, "--sha256", &"0".repeat(64)])
        .assert()
        .code(1);
    assert!(!absent_db.exists(), "failed fetch must not create database");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        ErrorKind::WouldBlock,
        "--offline analyze must never open a network connection"
    );

    // 2. Static `toml_edit` offline fallback succeeds even with an empty `PATH`
    //    (neither `cargo` nor `bwrap` can be executed), recording
    //    `network_mode = "offline"`, `ToolIntrospection = Skipped`, and L3
    //    declared-but-unresolved `Manifest` edges with verbatim `cfg(...)` atoms.
    let empty_bin = tmp.path().join("empty-bin");
    std::fs::create_dir_all(&empty_bin).unwrap();
    let proj = tmp.path().join("target_cfg");
    copy_dir_normalized(&fixture_dir("target_cfg"), &proj);
    let db = tmp.path().join("offline_cfg.db");

    let canary_env = "canary_offline_secret_wp25";
    let canary_cargo = "canary_offline_cargo_token_wp25";
    let mut cmd = Command::new(assert_cmd::cargo::cargo_bin!("tsp-analyzer"));
    cmd.env_clear()
        .env("PATH", &empty_bin)
        .env("HOME", tmp.path())
        .env("XDG_CACHE_HOME", tmp.path().join("xdg-cache"))
        .env("ROBIGUS_E2E_SECRET_CANARY", canary_env)
        .env("CARGO_REGISTRIES_CRATES_IO_TOKEN", canary_cargo)
        .env("NO_COLOR", "1")
        .env("TERM", "dumb")
        .current_dir(tmp.path())
        .timeout(Duration::from_secs(30))
        .arg("--db")
        .arg(&db)
        .args(["--offline", "analyze"])
        .arg(&proj)
        .assert()
        .success();

    let exp_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let exp_str = String::from_utf8(exp_out.clone()).unwrap();
    assert!(!exp_str.contains(canary_env));
    assert!(!exp_str.contains(canary_cargo));
    let snap: Value = serde_json::from_slice(&exp_out).unwrap();
    assert_eq!(snap["metadata"]["network_mode"], "offline");
    assert_eq!(snap["metadata"]["sandbox_mode"], "offline");
    assert!(snap["invocations"].as_array().unwrap().is_empty());

    let plans = snap["plans"].as_array().unwrap();
    assert!(plans.iter().any(|p| {
        p["row"]["strategy"] == "tool_introspection"
            && p["row"]["status"] == "Skipped"
            && p["row"]["detail"]
                .as_str()
                .is_some_and(|d| d.contains("offline mode"))
    }));

    let edges = snap["edges"].as_array().unwrap();
    assert!(!edges.is_empty());
    for entry in edges {
        let edge = &entry["edge"];
        assert!(edge["to"].is_null());
        assert_eq!(edge["confidence"], 65);
        assert_eq!(edge["evidence"][0]["method"], "manifest");
    }
}

#[tokio::test]
async fn e2e_sandbox_fail_closed_exit_4_and_unsupported_trees() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("feature_gated");
    copy_dir_normalized(&fixture_dir("feature_gated"), &proj);

    // 1. When a requested sandbox backend cannot be established, `analyze`
    //    fails closed with exit code 4 BEFORE opening/creating `--db`.
    let bwrap_unavailable = establish_sandbox(SandboxPreference::Bwrap).await.is_err();
    let native_unavailable = establish_sandbox(SandboxPreference::Native).await.is_err();
    let fail_closed_db = tmp.path().join("sandbox_absent.db");
    if bwrap_unavailable || native_unavailable {
        let flag = if bwrap_unavailable && native_unavailable {
            "auto"
        } else if bwrap_unavailable {
            "bwrap"
        } else {
            "native"
        };
        cli_with_db(tmp.path(), &fail_closed_db)
            .args(["--sandbox", flag, "analyze"])
            .arg(&proj)
            .assert()
            .code(4)
            .stderr(predicate::str::contains("no sandbox available"));
        assert!(!fail_closed_db.exists());
    } else {
        // Both backends work on this host: invoke `tsp-analyzer` inside a user
        // namespace with nested user namespaces disabled so `--sandbox auto`
        // fails closed across both backends with exit code 4.
        let exe = PathBuf::from(assert_cmd::cargo::cargo_bin!("tsp-analyzer"))
            .canonicalize()
            .unwrap();
        let exe_dir = exe.parent().unwrap();
        let mut cmd = std::process::Command::new("/usr/bin/bwrap");
        cmd.env_clear()
            .env("HOME", tmp.path())
            .env("TMPDIR", tmp.path())
            .env("XDG_CACHE_HOME", tmp.path().join("xdg-cache"))
            .env("NO_COLOR", "1")
            .env("TERM", "dumb")
            .current_dir(tmp.path())
            .args([
                "--unshare-user",
                "--disable-userns",
                "--assert-userns-disabled",
                "--unshare-pid",
                "--ro-bind",
                "/usr",
                "/usr",
            ]);
        for rt_path in ["/bin", "/lib", "/lib64"] {
            let p = Path::new(rt_path);
            if let Ok(meta) = std::fs::symlink_metadata(p) {
                if meta.file_type().is_symlink() {
                    let target = std::fs::read_link(p).unwrap();
                    cmd.arg("--symlink").arg(target).arg(rt_path);
                } else if meta.is_dir() {
                    cmd.args(["--ro-bind", rt_path, rt_path]);
                }
            }
        }
        cmd.args([
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
        ])
        .arg(exe_dir)
        .arg(exe_dir)
        .arg("--bind")
        .arg(tmp.path())
        .arg(tmp.path())
        .arg("--")
        .arg(&exe)
        .arg("--db")
        .arg(&fail_closed_db)
        .args(["--sandbox", "auto", "analyze"])
        .arg(&proj);
        let output = cmd.output().unwrap();
        assert_eq!(output.status.code(), Some(4));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("no sandbox available"), "stderr: {stderr}");
        assert!(stderr.contains("bubblewrap"), "stderr: {stderr}");
        assert!(stderr.contains("native"), "stderr: {stderr}");
        assert!(!fail_closed_db.exists());
    }

    // 2. Empty source directory (zero manifests/markers) fails with exit code 1
    //    BEFORE creating `--db` on disk.
    let empty_src = tmp.path().join("empty_src");
    std::fs::create_dir_all(&empty_src).unwrap();
    let empty_db = tmp.path().join("empty.db");
    cli_with_db(tmp.path(), &empty_db)
        .args(["--offline", "analyze"])
        .arg(&empty_src)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no supported project markers"));
    assert!(
        !empty_db.exists(),
        "empty source tree failure must not leave an empty database file behind"
    );

    // 3. Unshipped-ecosystem-only (`package.json`) trees finish with exit code 5
    //    (`tsp_analyzer::incomplete`) and valid `check`, whereas standalone CMake
    //    trees succeed via `CppAnalyzer` (WP-3.1).
    let node_only = tmp.path().join("node_only");
    std::fs::create_dir_all(&node_only).unwrap();
    std::fs::write(
        node_only.join("package.json"),
        "{\"name\": \"demo\", \"version\": \"1.0.0\"}\n",
    )
    .unwrap();
    let node_db = tmp.path().join("node.db");
    cli_with_db(tmp.path(), &node_db)
        .args(["--offline", "analyze"])
        .arg(&node_only)
        .assert()
        .code(5)
        .stderr(predicate::str::contains("tsp_analyzer::incomplete"))
        .stderr(predicate::str::contains(
            "ecosystem analyzer not implemented",
        ));
    cli_with_db(tmp.path(), &node_db)
        .arg("check")
        .assert()
        .success();

    let cmake_only = tmp.path().join("cmake_only");
    std::fs::create_dir_all(&cmake_only).unwrap();
    std::fs::write(
        cmake_only.join("CMakeLists.txt"),
        "cmake_minimum_required(VERSION 3.16)\nproject(only_c VERSION 0.2.0 C)\n",
    )
    .unwrap();
    let cmake_db = tmp.path().join("cmake.db");
    cli_with_db(tmp.path(), &cmake_db)
        .args(["--offline", "analyze"])
        .arg(&cmake_only)
        .assert()
        .success()
        .stdout(predicate::str::contains("project: only_c 0.2.0"));
    cli_with_db(tmp.path(), &cmake_db)
        .arg("check")
        .assert()
        .success();
}

#[tokio::test]
async fn e2e_library_analyze_and_analyze_with_report_contracts() {
    let tmp = tempfile::tempdir().unwrap();
    let ws_proj = tmp.path().join("workspace_members");
    copy_dir_normalized(&fixture_dir("workspace_members"), &ws_proj);
    let db = tmp.path().join("lib.db");

    let mut truncated_opts = AnalysisOptions::new(&db);
    truncated_opts.cache = Cache::new(tmp.path().join("cache"));
    truncated_opts.network = NetworkPolicy::Offline;
    truncated_opts.limits.max_nodes = Some(1);

    // `analyze` converts an incomplete graph into `Err(RobigusError::Incomplete(_))`.
    let err = analyze(
        SourceInput::Path {
            path: ws_proj.clone(),
        },
        truncated_opts.clone(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RobigusError::Incomplete(_)), "{err:?}");

    // `analyze_with_report` returns the structured `ExpansionReport` without `Err`.
    let partial = analyze_with_report(
        SourceInput::Path {
            path: ws_proj.clone(),
        },
        truncated_opts,
    )
    .await
    .unwrap();
    assert!(!partial.is_complete());
    assert!(partial.resumed);

    // Resuming via `analyze` without limits completes all 3 workspace packages.
    let mut full_opts = AnalysisOptions::new(&db);
    full_opts.cache = Cache::new(tmp.path().join("cache"));
    full_opts.network = NetworkPolicy::Offline;
    let completed = analyze(
        SourceInput::Path {
            path: ws_proj.clone(),
        },
        full_opts.clone(),
    )
    .await
    .unwrap();
    assert_eq!(completed.graph.node_count(), 3);
    assert!(
        completed
            .graph
            .nodes()
            .all(|(_, n)| n.status == AnalysisStatus::Complete)
    );

    // Mismatched configuration against the same `db_path` returns `ResumeMismatch`.
    full_opts.configuration.series = Some("questing".into());
    let mismatch = analyze(SourceInput::Path { path: ws_proj }, full_opts)
        .await
        .unwrap_err();
    assert!(matches!(
        mismatch,
        RobigusError::Store(StoreError::ResumeMismatch(_))
    ));
}

#[tokio::test]
async fn e2e_db_inside_source_tree_is_rejected_before_creating_file() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("proj");
    copy_dir_normalized(&fixture_dir("feature_gated"), &proj);

    // 1. Direct `--db <proj>/analysis.db` -> exit 2 (`tsp_analyzer::usage`), file not created.
    let inside_db = proj.join("analysis.db");
    cli_with_db(tmp.path(), &inside_db)
        .args(["--offline", "analyze"])
        .arg(&proj)
        .assert()
        .code(2)
        .stderr(predicate::str::contains("tsp_analyzer::usage"))
        .stderr(predicate::str::contains("invalid database path:"));
    assert!(!inside_db.exists());

    // 2. Non-existent nested parent `--db <proj>/sub/dir/analysis.db` -> exit 2,
    //    neither directory nor file created inside `<proj>`.
    let nested_inside_db = proj.join("sub/dir/analysis.db");
    cli_with_db(tmp.path(), &nested_inside_db)
        .args(["--offline", "analyze"])
        .arg(&proj)
        .assert()
        .code(2);
    assert!(!proj.join("sub").exists());

    // 3. Relative `--db analysis.db` when `cwd` is `<proj>` and source is `.` -> exit 2.
    cli_base(&proj)
        .args(["--db", "analysis.db", "--offline", "analyze", "."])
        .assert()
        .code(2);
    assert!(!inside_db.exists());

    // 4. Unix symlink outside `<proj>` pointing to an existing or dangling target
    //    inside `<proj>`, `symlink_to_proj/newdir/../inside.db`, or a symlinked
    //    `<db>.logs` -> exit 2 without creating files inside `<proj>`.
    #[cfg(unix)]
    {
        let target_in_proj = proj.join("existing.db");
        std::fs::write(&target_in_proj, "").unwrap();
        let outside_symlink = tmp.path().join("outside_link.db");
        std::os::unix::fs::symlink(&target_in_proj, &outside_symlink).unwrap();
        cli_with_db(tmp.path(), &outside_symlink)
            .args(["--offline", "analyze"])
            .arg(&proj)
            .assert()
            .code(2);
        std::fs::remove_file(&target_in_proj).unwrap();

        // Dangling symlink pointing to a non-existent file inside `<proj>`:
        let dangling_in_proj = proj.join("dangling_inside.db");
        let dangling_symlink = tmp.path().join("dangling_link.db");
        std::os::unix::fs::symlink(&dangling_in_proj, &dangling_symlink).unwrap();
        cli_with_db(tmp.path(), &dangling_symlink)
            .args(["--offline", "analyze"])
            .arg(&proj)
            .assert()
            .code(2);
        assert!(!dangling_in_proj.exists());

        // Symlinked project alias + non-existent segment + `..`:
        let proj_link = tmp.path().join("proj_alias");
        std::os::unix::fs::symlink(&proj, &proj_link).unwrap();
        let dotdot_db = proj_link.join("missing_dir/../inside_via_dotdot.db");
        cli_with_db(tmp.path(), &dotdot_db)
            .args(["--offline", "analyze"])
            .arg(&proj)
            .assert()
            .code(2);
        assert!(!proj.join("inside_via_dotdot.db").exists());
        assert!(!proj.join("missing_dir").exists());

        // Pre-existing symlink at `<db>.logs`:
        let sym_logs_db = tmp.path().join("sym_logs.db");
        let sym_logs_dir = tmp.path().join("sym_logs.db.logs");
        let outside_target = tmp.path().join("elsewhere_logs");
        std::fs::create_dir_all(&outside_target).unwrap();
        std::os::unix::fs::symlink(&outside_target, &sym_logs_dir).unwrap();
        cli_with_db(tmp.path(), &sym_logs_db)
            .args(["--offline", "analyze"])
            .arg(&proj)
            .assert()
            .code(2);
        assert!(!sym_logs_db.exists());
    }

    // 5. Library `analyze` returns `AnalyzerError::InvalidDatabasePath`.
    let mut bad_opts = AnalysisOptions::new(&inside_db);
    bad_opts.cache = Cache::new(tmp.path().join("cache"));
    bad_opts.network = NetworkPolicy::Offline;
    let err = analyze(SourceInput::Path { path: proj.clone() }, bad_opts)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RobigusError::Analyzer(AnalyzerError::InvalidDatabasePath(_))
        ),
        "{err:?}"
    );
    assert!(!inside_db.exists());

    // 6. Sibling `<tmp>/proj.db` (shares string prefix with `<tmp>/proj`, but is
    //    outside `<proj>` by path components) succeeds on Run 1 and resumes cleanly
    //    on Run 2!
    let sibling_db = tmp.path().join("proj.db");
    cli_with_db(tmp.path(), &sibling_db)
        .args(["--offline", "analyze"])
        .arg(&proj)
        .assert()
        .success();
    let resumed_out = cli_with_db(tmp.path(), &sibling_db)
        .args(["--offline", "--format", "json", "analyze"])
        .arg(&proj)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let resumed_json: Value = serde_json::from_slice(&resumed_out).unwrap();
    assert_eq!(resumed_json["resumed"], true);
}

struct SlowInterruptionAnalyzer {
    deps: Vec<PackageId>,
    slow: Arc<AtomicBool>,
}

#[async_trait::async_trait]
impl ProjectAnalyzer for SlowInterruptionAnalyzer {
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
        let root_id = out.roots.iter().next().unwrap().clone();
        for dep in &self.deps {
            out.nodes.push(Node::new(dep.clone()));
            out.edges.push(Edge {
                from: root_id.clone(),
                to: Some(dep.clone()),
                requirement: Requirement {
                    kind: RequirementKind::Crate,
                    name: dep.name.clone(),
                    version_req: None,
                },
                kinds: BTreeSet::from([DependencyKind::Normal]),
                predicate: Predicate::TRUE,
                confidence: Confidence::new(95),
                evidence: vec![
                    Evidence {
                        method: EvidenceMethod::Lockfile,
                        confidence: Confidence::new(90),
                        location: None,
                        detail: Some("pinned in Cargo.lock".into()),
                    },
                    Evidence {
                        method: EvidenceMethod::ToolOutput,
                        confidence: Confidence::new(95),
                        location: None,
                        detail: Some("resolved by cargo metadata".into()),
                    },
                ],
            });
            out.expansions.push(ExpansionTask {
                package: dep.clone(),
            });
        }
        out.nodes.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    async fn analyze_package(
        &self,
        package: &PackageId,
        ctx: &AnalysisContext<'_>,
    ) -> Result<AnalyzerOutput, AnalyzerError> {
        if self.slow.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        CargoAnalyzer.analyze_package(package, ctx).await
    }
}

#[tokio::test]
async fn e2e_wall_clock_interruption_leaves_started_and_resumes_to_completion() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("cache");
    let cache = Cache::new(cache_dir.clone());

    let (alpha_bytes, alpha_cksum) = build_crate_archive(
        "alpha-dep",
        "1.0.0",
        "[package]\nname = \"alpha-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        None,
    );
    let (beta_bytes, beta_cksum) = build_crate_archive(
        "beta-dep",
        "1.0.0",
        "[package]\nname = \"beta-dep\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        Some("fn main() { println!(\"cargo:rustc-link-lib=m\"); }\n"),
    );

    let server = MockServer::start().await;
    let dl_url = format!("{}/dl", server.uri());
    Mock::given(method("GET"))
        .and(path("/config.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "dl": dl_url,
            "api": server.uri(),
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/al/ph/alpha-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "{{\"name\":\"alpha-dep\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"{alpha_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/dl/alpha-dep/1.0.0/download"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(alpha_bytes))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/be/ta/beta-dep"))
        .respond_with(ResponseTemplate::new(200).set_body_string(format!(
            "{{\"name\":\"beta-dep\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"{beta_cksum}\",\"features\":{{}},\"yanked\":false}}\n"
        )))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/dl/beta-dep/1.0.0/download"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(beta_bytes))
        .mount(&server)
        .await;

    let reg = RegistrySpec::direct_with_policy(
        &format!("sparse+{}", server.uri()),
        IndexUrlPolicy::AllowInsecureHttp,
    )
    .unwrap();
    for (name, cksum) in [("alpha-dep", &alpha_cksum), ("beta-dep", &beta_cksum)] {
        fetch(
            SourceInput::Registry(RegistrySource {
                registry: reg.clone(),
                name: name.into(),
                version: "1.0.0".parse().unwrap(),
                digest: Some(cksum.clone()),
                allow_yanked: true,
            }),
            &cache,
            &FetchOptions::default(),
        )
        .await
        .unwrap();
    }

    let proj = tmp.path().join("interrupted-root");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"interrupted-root\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(proj.join("src/lib.rs"), "").unwrap();

    let crates_io_url: url::Url = robigus::CRATES_IO_INDEX.parse().unwrap();
    let dep_ids: Vec<PackageId> = [("alpha-dep", alpha_cksum), ("beta-dep", beta_cksum)]
        .into_iter()
        .map(|(name, cksum)| PackageId {
            name: name.into(),
            version: PackageVersion::SemVer(semver::Version::new(1, 0, 0)),
            source_id: SourceId {
                kind: SourceKind::CargoRegistry {
                    index_url: crates_io_url.clone(),
                },
                precise: Some(cksum),
            },
            ecosystem: Ecosystem::Rust,
        })
        .collect();

    // Run 1: genuinely interrupt expansion mid-flight via `wall_clock = 60ms`
    // while `alpha-dep` is already persisted as `Started` (`jobs = 1`, worker
    // sleeps 200ms) and `beta-dep` is still `Not_Started`.
    let fetched = fetch_path(&proj).await.unwrap();
    let db = tmp.path().join("interrupted.db");
    let store = Store::open(&db).await.unwrap();
    let mut cfg1 = ExpandConfig::new(store, cache);
    cfg1.limits.wall_clock = Some(Duration::from_millis(60));
    cfg1.analyzers = vec![
        Arc::new(SlowInterruptionAnalyzer {
            deps: dep_ids,
            slow: Arc::new(AtomicBool::new(true)),
        }),
        Arc::new(CppAnalyzer),
    ];

    let rep1 = expand(&fetched, cfg1).await.unwrap();
    assert!(!rep1.is_complete());
    assert!(
        rep1.incomplete_reasons
            .iter()
            .any(|r| matches!(r, IncompleteReason::WallClockTimeout { .. })),
        "{:?}",
        rep1.incomplete_reasons
    );

    // Database integrity holds after mid-run interruption, zero `Running` plan
    // rows remain on disk, and both `Started` and `Not_Started` nodes are
    // queryable via CLI `print --status`.
    cli_with_db(tmp.path(), &db).arg("check").assert().success();
    let interrupted_export: Value = serde_json::from_slice(
        &cli_with_db(tmp.path(), &db)
            .args(["--format", "json", "export"])
            .assert()
            .success()
            .get_output()
            .stdout,
    )
    .unwrap();
    assert!(
        interrupted_export["plans"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["row"]["status"] != "Running"),
        "wall-clock interruption must not leave Running plan rows behind"
    );
    let started_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "print", "--status", "started"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let started_json: Value = serde_json::from_slice(&started_out).unwrap();
    assert!(
        started_json["nodes"].as_array().unwrap().len() >= 2,
        "interrupted root and in-flight worker must be persisted as Started"
    );
    let pending_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "print", "--status", "not-started"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let pending_json: Value = serde_json::from_slice(&pending_out).unwrap();
    assert_eq!(pending_json["nodes"].as_array().unwrap().len(), 1);

    // Run 2: resume via the real `tsp-analyzer` CLI binary without wall-clock
    // timeout; all 3 nodes reach `Complete` and `check` succeeds.
    let run2_out = cli_with_db(tmp.path(), &db)
        .arg("--cache")
        .arg(&cache_dir)
        .args(["--offline", "--format", "json", "analyze"])
        .arg(&proj)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let run2_json: Value = serde_json::from_slice(&run2_out).unwrap();
    assert_eq!(run2_json["resumed"], true);
    assert_eq!(run2_json["node_count"], 3);
    cli_with_db(tmp.path(), &db).arg("check").assert().success();
}

async fn check_e2e_sandboxed_online_analyze_check_print_export(
    pref: SandboxPreference,
    mode_flag: &str,
    test_name: &str,
) {
    if !sandbox_ready(pref, test_name).await {
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("path_dep_online");
    copy_dir_normalized(&fixture_dir("path_dep"), &proj);
    std::fs::write(
        proj.join("subcrate/build.rs"),
        "fn main() { println!(\"cargo:rustc-link-lib=z\"); }\n",
    )
    .unwrap();

    let canary_secret = "canary_bwrap_host_secret_wp25";
    let canary_token = "canary_bwrap_cargo_token_wp25";
    let db = tmp.path().join("sandbox_e2e.db");
    let assert_run = cli_with_db(tmp.path(), &db)
        .env("ROBIGUS_E2E_SECRET_CANARY", canary_secret)
        .env("CARGO_REGISTRIES_CRATES_IO_TOKEN", canary_token)
        .args(["--sandbox", mode_flag, "--format", "json", "analyze"])
        .arg(&proj)
        .assert()
        .success();
    let run_output = assert_run.get_output();
    let out = run_output.stdout.clone();
    let err_str = String::from_utf8_lossy(&run_output.stderr);
    assert!(!err_str.contains(canary_secret));
    assert!(!err_str.contains(canary_token));

    let summary: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(summary["network_mode"], "allowlist");
    assert_eq!(summary["sandbox_mode"], mode_flag);
    assert_eq!(summary["node_count"], 2);
    assert_eq!(summary["edge_count"], 2);
    assert_eq!(summary["unresolved_count"], 1);

    cli_with_db(tmp.path(), &db).arg("check").assert().success();
    cli_with_db(tmp.path(), &db)
        .args(["print", "--why", "z"])
        .assert()
        .success()
        .stdout(predicate::str::contains("path-subcrate"));

    let export_out = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let export_str = String::from_utf8(export_out.clone()).unwrap();
    assert!(
        !export_str.contains(canary_secret),
        "host canary secret leaked into export JSON"
    );
    assert!(
        !export_str.contains(canary_token),
        "CARGO_REGISTRIES_* token leaked into export JSON"
    );

    let snap: Value = serde_json::from_slice(&export_out).unwrap();
    assert!(snap["metadata"]["toolchain"]["cargo"].is_string());
    assert!(snap["metadata"]["toolchain"]["rustc"].is_string());
    assert!(snap["metadata"]["options"]["resource_limits"]["mode"].is_string());

    let invocations = snap["invocations"].as_array().unwrap();
    assert!(
        !invocations.is_empty(),
        "online sandbox run must record cargo metadata ToolInvocation"
    );

    // `analyze` derives `<db>.logs` as the persistent workspace, and both
    // backends record `log_path` as a workspace-relative directory containing
    // `stdout.log` and `stderr.log`.
    let mut logs_ws_os = db.as_os_str().to_os_string();
    logs_ws_os.push(".logs");
    let logs_ws = PathBuf::from(logs_ws_os);
    for inv in invocations {
        let log_rel = inv["invocation"]["log_path"]
            .as_str()
            .expect("invocation log_path");
        let log_dir = logs_ws.join(log_rel);
        assert!(
            log_dir.is_dir(),
            "persistent invocation log directory missing at '{}'",
            log_dir.display()
        );
        assert!(log_dir.join("stdout.log").is_file());
        assert!(log_dir.join("stderr.log").is_file());
    }
    let metadata_inv = invocations
        .iter()
        .find(|inv| {
            inv["invocation"]["argv"]
                .as_array()
                .is_some_and(|argv| argv.iter().any(|a| a == "metadata"))
        })
        .expect("cargo metadata invocation row");
    let meta_stdout = logs_ws
        .join(metadata_inv["invocation"]["log_path"].as_str().unwrap())
        .join("stdout.log");
    let meta_json: Value =
        serde_json::from_slice(&std::fs::read(&meta_stdout).unwrap()).expect("cargo metadata JSON");
    assert!(meta_json["packages"].is_array());

    cli_with_db(tmp.path(), &db)
        .args(["--format", "dot", "export"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("digraph {"));
}

#[tokio::test]
async fn e2e_sandboxed_bwrap_online_analyze_check_print_export() {
    check_e2e_sandboxed_online_analyze_check_print_export(
        SandboxPreference::Bwrap,
        "bwrap",
        "e2e_sandboxed_bwrap_online_analyze_check_print_export",
    )
    .await;
}

#[tokio::test]
async fn e2e_sandboxed_native_online_analyze_check_print_export() {
    check_e2e_sandboxed_online_analyze_check_print_export(
        SandboxPreference::Native,
        "native",
        "e2e_sandboxed_native_online_analyze_check_print_export",
    )
    .await;
}

#[tokio::test]
async fn e2e_max_depth_zero_in_tree_path_dep_and_root_gitmodules_policy() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. `--max-depth 0` on `path_dep` leaves non-root `path-subcrate` in
    //    `Not_Started` with zero package plan rows and exits 5; resuming
    //    without `--max-depth` completes both packages cleanly (exit 0).
    let path_proj = tmp.path().join("path_dep");
    copy_dir_normalized(&fixture_dir("path_dep"), &path_proj);
    let depth_db = tmp.path().join("path_depth0.db");
    cli_with_db(tmp.path(), &depth_db)
        .args(["--offline", "analyze"])
        .arg(&path_proj)
        .args(["--max-depth", "0"])
        .assert()
        .code(5)
        .stderr(predicate::str::contains("depth limit"));
    cli_with_db(tmp.path(), &depth_db)
        .arg("check")
        .assert()
        .success();

    let not_started_out = cli_with_db(tmp.path(), &depth_db)
        .args(["--format", "json", "print", "--status", "not-started"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let not_started: Value = serde_json::from_slice(&not_started_out).unwrap();
    assert_eq!(not_started["nodes"].as_array().unwrap().len(), 1);
    assert_eq!(not_started["nodes"][0]["id"]["name"], "path-subcrate");

    let resumed_out = cli_with_db(tmp.path(), &depth_db)
        .args(["--offline", "--format", "json", "analyze"])
        .arg(&path_proj)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let resumed_val: Value = serde_json::from_slice(&resumed_out).unwrap();
    assert_eq!(resumed_val["resumed"], true);
    assert_eq!(resumed_val["node_count"], 2);
    cli_with_db(tmp.path(), &depth_db)
        .arg("check")
        .assert()
        .success();

    // 2. Root `SourceInput::Git` enforces `[network]` allowlist and credential
    //    scrubbing on untrusted `.gitmodules` during `analyze`.
    let sub_repo = tmp.path().join("sub-repo");
    let (_, sub_commit) = crate::common::materialize_git_upstream_repo(&sub_repo, tmp.path());

    let super_repo = tmp.path().join("super-repo");
    std::fs::create_dir_all(super_repo.join("src")).unwrap();
    std::fs::write(
        super_repo.join("Cargo.toml"),
        "[package]\nname = \"super-app\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(super_repo.join("src/lib.rs"), "").unwrap();

    let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "core.fileMode=false",
                "-c",
                "core.autocrlf=false",
                "-c",
                &format!("core.hooksPath={null_cfg}"),
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@robigus.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "protocol.file.allow=always",
            ])
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", tmp.path())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .output()
            .expect("invoke git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(
        &super_repo,
        &["init", "-q", "--template=", "--object-format=sha1"],
    );
    // Create a gitlink entry in the index at `sub` pointing to `sub_commit`,
    // paired with a hostile `.gitmodules` URL containing credentials and an
    // unallowlisted host.
    run_git(
        &super_repo,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{sub_commit},sub"),
        ],
    );
    let canary_pw = "canary_gitmod_pw_sec1";
    std::fs::write(
        super_repo.join(".gitmodules"),
        format!(
            "[submodule \"evil\"]\n\tpath = sub\n\turl = https://user:{canary_pw}@evil.invalid/sub.git\n"
        ),
    )
    .unwrap();
    run_git(
        &super_repo,
        &["add", "Cargo.toml", "src/lib.rs", ".gitmodules"],
    );
    run_git(&super_repo, &["commit", "-q", "--no-verify", "-m", "init"]);

    // Verify the root git fetch options hardened by `analyze` reject the
    // hostile `.gitmodules` URL via the network policy and scrub `canary_pw`!
    let repo_url = url::Url::from_directory_path(&super_repo).unwrap();
    let policy = NetworkPolicy::Allowlist.dependency_fetch_policy();
    let hardened_opts = FetchOptions {
        url_check: Some(Arc::new(move |url: &url::Url| {
            if !url.username().is_empty() || url.password().is_some() {
                return Err("git submodule URL must not embed credentials".into());
            }
            let host: robigus::HostName = url
                .host_str()
                .unwrap()
                .parse()
                .map_err(|e: robigus::InvalidHost| e.to_string())?;
            if !policy.allowlist.permits(&host) {
                return Err("not permitted by the network allowlist".into());
            }
            Ok(())
        })),
        ..FetchOptions::default()
    };
    let err = fetch(
        SourceInput::Git {
            url: repo_url,
            reference: robigus::model::GitReference::DefaultBranch,
        },
        &Cache::new(tmp.path().join("git-cache")),
        &hardened_opts,
    )
    .await
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("refused by the network policy"), "{msg}");
    assert!(!msg.contains(canary_pw), "credential leaked: {msg}");
}

async fn check_e2e_sandboxed_observe_build_cargo_and_config(
    pref: SandboxPreference,
    mode_flag: &str,
    test_name: &str,
) {
    if !sandbox_ready(pref, test_name).await {
        return;
    }
    if !Path::new("/usr/bin/cc").is_file() {
        skip_sandbox_for(pref, test_name, "/usr/bin/cc is required");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path().join("obs_cargo_ws");
    std::fs::create_dir_all(proj.join("crates/app/src")).unwrap();
    std::fs::create_dir_all(proj.join("crates/helper/src")).unwrap();
    std::fs::write(
        proj.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/app\", \"crates/helper\"]\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("crates/helper/Cargo.toml"),
        "[package]\nname = \"obs-helper\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("crates/helper/src/lib.rs"),
        "pub fn bias() -> f64 { 0.0 }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("crates/app/Cargo.toml"),
        "[package]\nname = \"obs-cargo-app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\nobs-helper = { path = \"../helper\" }\n",
    )
    .unwrap();
    std::fs::write(
        proj.join("crates/app/build.rs"),
        r#"fn main() {
    let mod_name = format!("{}_{}", "dyn", "cargo_pc");
    let _ = std::process::Command::new("pkg-config")
        .args(["--exists", &mod_name])
        .status();
    println!("cargo:rustc-link-lib=m");
}
"#,
    )
    .unwrap();
    // Call `cos(std::hint::black_box(...))` so `-Wl,--as-needed` retains `libm.so.6`.
    std::fs::write(
        proj.join("crates/app/src/main.rs"),
        r#"unsafe extern "C" {
    fn cos(x: f64) -> f64;
}

fn main() {
    let x = std::hint::black_box(obs_helper::bias());
    let y = unsafe { cos(x) };
    std::process::exit(if y > 0.5 { 0 } else { 1 });
}
"#,
    )
    .unwrap();

    let cfg_file = tmp.path().join("observe.toml");
    std::fs::write(
        &cfg_file,
        "[observation]\nenabled = true\ntimeout = 60\nmax_runs = 4\n",
    )
    .unwrap();

    // Online `--observe-build` run emits the network-execution notice on stderr,
    // and executes ONE `cargo build --workspace` for the 2-member workspace.
    let db = tmp.path().join("obs_cargo.db");
    cli_with_db(tmp.path(), &db)
        .args(["--sandbox", mode_flag, "--config"])
        .arg(&cfg_file)
        .args(["--format", "json", "analyze", "--observe-build"])
        .arg(&proj)
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "executes project build scripts with allowlisted network access",
        ));

    cli_with_db(tmp.path(), &db).arg("check").assert().success();

    let export_bytes = cli_with_db(tmp.path(), &db)
        .args(["--format", "json", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let snap: Value = serde_json::from_slice(&export_bytes).unwrap();
    assert_eq!(snap["metadata"]["sandbox_mode"], mode_flag);
    assert_eq!(snap["metadata"]["options"]["observe_build"], true);

    let edges = snap["edges"].as_array().unwrap();
    let find_edge = |kind: &str, name: &str| -> Option<&Value> {
        edges.iter().find(|e| {
            e["edge"]["requirement"]["kind"] == kind && e["edge"]["requirement"]["name"] == name
        })
    };

    // `libm.so.6` cross-checked against static `cargo:rustc-link-lib=m` -> L4 (`85`).
    let libm = find_edge("soname", "libm.so.6").expect("expected ELF NEEDED libm.so.6");
    assert_eq!(libm["edge"]["confidence"], 85);

    // `libc.so.6` observed only at build time -> L3 (`70`).
    let libc_edge = find_edge("soname", "libc.so.6").expect("expected ELF NEEDED libc.so.6");
    assert_eq!(libc_edge["edge"]["confidence"], 70);

    // Dynamic `dyn_cargo_pc` captured by shimmed `pkg-config` -> L3 (`70`).
    let dyn_pc =
        find_edge("pkg_config", "dyn_cargo_pc").expect("expected shimmed dyn_cargo_pc edge");
    assert_eq!(dyn_pc["edge"]["confidence"], 70);

    let plans = snap["plans"].as_array().unwrap();
    let obs_complete_count = plans
        .iter()
        .filter(|p| p["row"]["strategy"] == "build_observation" && p["row"]["status"] == "Complete")
        .count();
    assert_eq!(
        obs_complete_count, 2,
        "both workspace members must have Completed BuildObservation plan rows"
    );

    // Exactly ONE `robigus-observe` invocation ran for the 2-member workspace!
    let invocations = snap["invocations"].as_array().unwrap();
    let obs_invocations = invocations
        .iter()
        .filter(|inv| {
            inv["invocation"]["argv"]
                .as_array()
                .is_some_and(|argv| argv.iter().any(|a| a == "robigus-observe"))
        })
        .count();
    assert_eq!(
        obs_invocations, 1,
        "expected a single workspace-wide cargo build observation invocation"
    );
}

#[tokio::test]
async fn e2e_sandboxed_bwrap_observe_build_cargo_and_config() {
    check_e2e_sandboxed_observe_build_cargo_and_config(
        SandboxPreference::Bwrap,
        "bwrap",
        "e2e_sandboxed_bwrap_observe_build_cargo_and_config",
    )
    .await;
}

#[tokio::test]
async fn e2e_sandboxed_native_observe_build_cargo_and_config() {
    check_e2e_sandboxed_observe_build_cargo_and_config(
        SandboxPreference::Native,
        "native",
        "e2e_sandboxed_native_observe_build_cargo_and_config",
    )
    .await;
}
