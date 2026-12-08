//! Integration tests for WP-2.3 (`expand`): Cargo `.crate` dependency
//! acquisition + `build.rs` scanning, edge merging across discoveries, and
//! polyglot `Unsupported` analyzer skipping.

use std::collections::BTreeSet;
use std::io::Write;
use std::num::NonZeroUsize;

use flate2::Compression;
use flate2::write::GzEncoder;
use robigus::fetch::fetch_path;
use robigus::model::{Ecosystem, PackageVersion};
use robigus::registry::{IndexUrlPolicy, RegistrySpec};
use robigus::{
    AnalysisMetadata, AnalysisStatus, AnalysisStrategy, AnalyzerId, BuildSystem, Cache, Confidence,
    Configuration, DependencyFetchPolicy, DependencyKind, Edge, Evidence, EvidenceMethod,
    ExpandConfig, Node, PackageId, PlanRow, PlanStatus, PlanSubject, Predicate, Requirement,
    RequirementKind, SourceId, SourceKind, Store, expand,
};
use sha2::{Digest as _, Sha256};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn build_crate_with_build_script(
    name: &str,
    version: &str,
    cargo_toml: &str,
    build_rs: &str,
) -> (Vec<u8>, String) {
    let prefix = format!("{name}-{version}");
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (rel, content) in [
            ("Cargo.toml", cargo_toml.as_bytes()),
            ("src/lib.rs", b"pub fn sys() {}\n"),
            ("build.rs", build_rs.as_bytes()),
            // Polyglot CMakeLists.txt inside the crate: `CppAnalyzer` runs
            // alongside `CargoAnalyzer` on the expanded dependency package.
            ("CMakeLists.txt", b"cmake_minimum_required(VERSION 3.16)\n"),
        ] {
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
    let digest = Sha256::digest(&bytes);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    (bytes, hex)
}

#[tokio::test]
async fn expand_acquires_registry_dependency_scans_build_script_merges_edges_and_skips_cpp_stub() {
    let server = MockServer::start().await;
    let (crate_bytes, cksum) = build_crate_with_build_script(
        "zlibsys",
        "1.0.0",
        "[package]\nname = \"zlibsys\"\nversion = \"1.0.0\"\nedition = \"2021\"\nlinks = \"z\"\n",
        "fn main() {\n    pkg_config::probe_library(\"zlib\").unwrap();\n    println!(\"cargo:rustc-link-lib=z\");\n}\n",
    );

    let dl_url = format!("{}/dl", server.uri());
    Mock::given(method("GET"))
        .and(path("/config.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "dl": dl_url,
            "api": server.uri(),
        })))
        .mount(&server)
        .await;
    let index_line = format!(
        "{{\"name\":\"zlibsys\",\"vers\":\"1.0.0\",\"deps\":[],\"cksum\":\"{cksum}\",\"features\":{{}},\"yanked\":false}}\n"
    );
    Mock::given(method("GET"))
        .and(path("/zl/ib/zlibsys"))
        .respond_with(ResponseTemplate::new(200).set_body_string(index_line))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/dl/zlibsys/1.0.0/download"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(crate_bytes))
        .mount(&server)
        .await;

    let reg = RegistrySpec::direct_with_policy(
        &format!("sparse+{}", server.uri()),
        IndexUrlPolicy::AllowInsecureHttp,
    )
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let root_src = dir.path().join("consumer");
    std::fs::create_dir_all(root_src.join("src")).unwrap();
    std::fs::write(
        root_src.join("Cargo.toml"),
        "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(root_src.join("src/lib.rs"), "").unwrap();

    let fetched = fetch_path(&root_src).await.unwrap();
    let db_path = dir.path().join("expand.db");
    let store = Store::open(&db_path).await.unwrap();
    let cfg = Configuration::default_analysis();

    // Pre-populate a prior partial state where `consumer` is `Complete` and has
    // a resolved edge to `zlibsys` (`Not_Started`), plus a lower-confidence
    // `links` edge on `zlibsys` to verify edge merging (union `kinds`, max
    // `confidence`, merged `evidence`).
    store
        .write_metadata(&AnalysisMetadata {
            robigus_version: env!("CARGO_PKG_VERSION").into(),
            project_name: "consumer".into(),
            project_version: "0.1.0".into(),
            source_kind: fetched.source_id().kind.kind_name().into(),
            source_uri: fetched.source_id().kind.identity_uri(),
            source_digest: fetched.digest.clone(),
            configuration: cfg.clone(),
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
        name: "consumer".into(),
        version: PackageVersion::SemVer(semver::Version::new(0, 1, 0)),
        source_id: fetched.source_id(),
        ecosystem: Ecosystem::Rust,
    };
    let dep_id = PackageId {
        name: "zlibsys".into(),
        version: PackageVersion::SemVer(semver::Version::new(1, 0, 0)),
        source_id: SourceId {
            kind: SourceKind::CargoRegistry {
                index_url: reg.index_url.clone(),
            },
            precise: Some(cksum),
        },
        ecosystem: Ecosystem::Rust,
    };

    store
        .upsert_node(&Node::new(root_id.clone()))
        .await
        .unwrap();
    store.set_root(&root_id, true).await.unwrap();
    // Seed unified `active_features` on `zlibsys` (as `cargo metadata` would)
    // to verify H2: per-package expansion must preserve `active_features`.
    let mut dep_node = Node::new(dep_id.clone());
    dep_node.active_features = BTreeSet::from(["default".into(), "static-zlib".into()]);
    store.upsert_node(&dep_node).await.unwrap();
    let mut root_row = PlanRow::new(
        PlanSubject::Package(root_id.clone()),
        AnalyzerId::Cargo,
        AnalysisStrategy::Manifest,
        None,
        PlanStatus::Complete,
    );
    root_row.attempts = 1;
    store.upsert_plan_rows(&[root_row]).await.unwrap();
    store
        .update_status(&root_id, AnalysisStatus::Started)
        .await
        .unwrap();

    store
        .upsert_edges(
            &root_id,
            &[Edge {
                from: root_id.clone(),
                to: Some(dep_id.clone()),
                requirement: Requirement {
                    kind: RequirementKind::Crate,
                    name: "zlibsys".into(),
                    version_req: None,
                },
                kinds: BTreeSet::from([DependencyKind::Normal]),
                predicate: Predicate::TRUE,
                confidence: Confidence::new(95),
                evidence: vec![Evidence {
                    method: EvidenceMethod::Lockfile,
                    confidence: Confidence::new(95),
                    location: None,
                    detail: Some("pinned".into()),
                }],
            }],
        )
        .await
        .unwrap();

    // Seed an earlier L1 documentation edge for `generic:z` on `zlibsys` with
    // `Runtime` kind so `expand` merges it with `links_edge` (`Build, Normal` @ 50).
    store
        .upsert_edges(
            &dep_id,
            &[Edge {
                from: dep_id.clone(),
                to: None,
                requirement: Requirement {
                    kind: RequirementKind::Generic,
                    name: "z".into(),
                    version_req: None,
                },
                kinds: BTreeSet::from([DependencyKind::Runtime]),
                predicate: Predicate::TRUE,
                confidence: Confidence::new(30),
                evidence: vec![Evidence {
                    method: EvidenceMethod::Documentation,
                    confidence: Confidence::new(30),
                    location: None,
                    detail: Some("README mentions libz".into()),
                }],
            }],
        )
        .await
        .unwrap();

    // Pre-populate the `.crate` into the cache via online expand (sandbox not
    // needed because we keep `NetworkAccess::Offline`? No: let's pre-fetch into
    // cache or run offline after caching so no sandbox is needed even as root!).
    let cache = Cache::new(dir.path().join("cache"));
    robigus::acquire_dependency_with_policy(
        &dep_id,
        &cache,
        &robigus::FetchOptions::default(),
        std::slice::from_ref(&reg),
        false,
        &DependencyFetchPolicy::allow_local_for_tests(),
        &robigus::AnalyzerLimits::default(),
    )
    .await
    .unwrap();

    let mut exp_cfg = ExpandConfig::new(store.clone(), cache);
    exp_cfg.configuration = cfg;
    exp_cfg.registries = vec![reg];
    exp_cfg.limits.jobs = NonZeroUsize::new(2).unwrap();

    let report = expand(&fetched, exp_cfg).await.unwrap();
    assert!(report.resumed);
    assert!(report.is_complete(), "{:?}", report.incomplete_reasons);
    assert!(store.check().await.unwrap().is_ok());

    for (_, node) in report.analysis.graph.nodes() {
        assert_eq!(node.status, AnalysisStatus::Complete);
    }

    // Regression (H2): unified `active_features` recorded prior to expansion
    // MUST survive `CargoAnalyzer::analyze_package` untouched.
    assert_eq!(
        report.analysis.graph.node(&dep_id).unwrap().active_features,
        BTreeSet::from(["default".to_string(), "static-zlib".to_string()])
    );

    // Verify `build.rs` findings (`zlib` pkg-config, `z` soname) and merged `generic:z` edge!
    let dep_unresolved: Vec<&Edge> = report
        .analysis
        .graph
        .unresolved()
        .iter()
        .filter(|e| e.from == dep_id)
        .collect();
    assert!(
        dep_unresolved
            .iter()
            .any(|e| e.requirement.kind == RequirementKind::PkgConfig
                && e.requirement.name == "zlib")
    );
    assert!(
        dep_unresolved
            .iter()
            .any(|e| e.requirement.kind == RequirementKind::Soname && e.requirement.name == "z")
    );
    let merged_links = dep_unresolved
        .iter()
        .find(|e| e.requirement.kind == RequirementKind::Generic && e.requirement.name == "z")
        .expect("merged links edge");
    assert_eq!(
        merged_links.kinds,
        BTreeSet::from([
            DependencyKind::Normal,
            DependencyKind::Build,
            DependencyKind::Runtime,
        ])
    );
    assert_eq!(merged_links.confidence.value(), 50);
    assert_eq!(merged_links.evidence.len(), 2);

    // `CMakeLists.txt` inside `zlibsys` was analyzed by `CppAnalyzer` and marked `Complete`.
    let plans = store.plan_rows().await.unwrap();
    assert!(plans.iter().any(|r| {
        r.analyzer == AnalyzerId::Cpp
            && r.build_system == Some(BuildSystem::Cmake)
            && r.status == PlanStatus::Complete
            && matches!(&r.subject, PlanSubject::Package(id) if id == &dep_id)
    }));
}

#[cfg(unix)]
#[tokio::test]
async fn expand_creates_0700_workspace_and_rejects_symlink_workspace() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    struct DummySandbox;

    #[async_trait::async_trait]
    impl robigus::Sandbox for DummySandbox {
        fn mode(&self) -> robigus::SandboxMode {
            robigus::SandboxMode::Bwrap
        }
        async fn run(
            &self,
            _command: &robigus::CommandSpec,
        ) -> Result<robigus::ProcessOutput, robigus::SandboxError> {
            Err(robigus::SandboxError::InvalidCommand("unused".into()))
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let proj = dir.path().join("demo");
    std::fs::create_dir_all(proj.join("src")).unwrap();
    std::fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    std::fs::write(proj.join("src/lib.rs"), "").unwrap();

    let fetched = fetch_path(&proj).await.unwrap();
    let store = Store::open(&dir.path().join("demo.db")).await.unwrap();
    let ws_dir = dir.path().join("demo.db.logs");

    let mut cfg = ExpandConfig::new(store, Cache::new(dir.path().join("cache")));
    cfg.sandbox = Some(Arc::new(DummySandbox));
    cfg.workspace = Some(ws_dir.clone());
    expand(&fetched, cfg).await.unwrap();

    let mode = std::fs::symlink_metadata(&ws_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);

    // Pre-existing symlink at workspace path must be rejected!
    let sym_ws = dir.path().join("symlink.logs");
    std::os::unix::fs::symlink(&ws_dir, &sym_ws).unwrap();
    let store2 = Store::open(&dir.path().join("demo2.db")).await.unwrap();
    let mut bad_cfg = ExpandConfig::new(store2, Cache::new(dir.path().join("cache")));
    bad_cfg.sandbox = Some(Arc::new(DummySandbox));
    bad_cfg.workspace = Some(sym_ws);
    let err = expand(&fetched, bad_cfg).await.unwrap_err();
    assert!(
        matches!(
            err,
            robigus::RobigusError::Analyzer(robigus::AnalyzerError::InvalidDatabasePath(_))
        ),
        "{err:?}"
    );
}
