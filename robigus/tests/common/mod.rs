//! Shared fixture helpers, `<TMP>` / `<VER>` / `<TIME>` / `<PORT>` snapshot
//! redactions, and automated checklist invariant checks (spec §16; WP-2.4).

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

static RFC3339_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b")
        .expect("valid RFC 3339 regex")
});

static CLI_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\btsp-analyzer \d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\b")
        .expect("valid CLI version regex")
});

static LOOPBACK_PORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(127\.0\.0\.1|\[::1\]|localhost):\d{1,5}\b").expect("valid loopback port regex")
});

static EPHEMERAL_LOG_PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/[^ ]*?/(root-[A-Za-z0-9_.-]+|pkg-[A-Za-z0-9_.-]+)/")
        .expect("valid ephemeral log prefix regex")
});

static URL_USERINFO_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"://[^/\s:@]+:[^/\s@]+@").expect("valid URL userinfo regex"));

/// Returns the absolute path to `tests/fixtures/<name>`.
pub fn fixture_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// Recursively copies `src` to `dst`, normalizing regular file permissions to
/// `0644` on Unix so `path_tree_digest` and git trees stay identical across
/// environments and umasks.
///
/// Panics if `src` contains symlinks, FIFOs, sockets, or device nodes so
/// fixture entries are never silently dropped.
pub fn copy_dir_normalized(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create destination directory");
    for entry in walkdir::WalkDir::new(src).follow_links(false).min_depth(1) {
        let entry = entry.expect("walk fixture directory");
        let rel = entry.path().strip_prefix(src).expect("relative path");
        let target = dst.join(rel);
        let ft = entry.file_type();
        if ft.is_dir() {
            std::fs::create_dir_all(&target).expect("create subdir");
        } else if ft.is_file() {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).expect("create parent");
            }
            std::fs::copy(entry.path(), &target).expect("copy fixture file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))
                    .expect("normalize file mode to 0644");
            }
        } else {
            panic!(
                "fixture '{}' contains unsupported non-regular entry '{}' (symlink/FIFO/device)",
                src.display(),
                entry.path().display()
            );
        }
    }
}

/// Materializes `tests/fixtures/git_upstream` into an isolated local git
/// repository inside `dest_dir`, clearing inherited `GIT_*` variables (spec
/// §16), blocking system/global/XDG git configs, templates, and hooks, and
/// pinning SHA-1 object format plus author/committer identity and timestamps so
/// the resulting commit SHA-1 and tag `v0.5.0` are deterministic across
/// machines and CI runs.
///
/// Returns `(file_url, commit_sha1)`.
pub fn materialize_git_upstream_repo(dest_dir: &Path, home_dir: &Path) -> (url::Url, String) {
    copy_dir_normalized(&fixture_dir("git_upstream"), dest_dir);
    let isolated_xdg = dest_dir
        .parent()
        .unwrap_or(home_dir)
        .join(".robigus-empty-xdg-config");
    std::fs::create_dir_all(&isolated_xdg).expect("create isolated XDG config dir");

    let null_cfg = if cfg!(windows) { "NUL" } else { "/dev/null" };

    let run_git = |args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .args([
                "-c",
                "core.fileMode=false",
                "-c",
                "core.autocrlf=false",
                "-c",
                &format!("core.hooksPath={null_cfg}"),
                "-c",
                "i18n.commitEncoding=UTF-8",
                "-c",
                "user.name=Robigus Fixture",
                "-c",
                "user.email=fixture@robigus.invalid",
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "tag.gpgSign=false",
            ])
            .args(args)
            .current_dir(dest_dir)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", home_dir)
            .env("XDG_CONFIG_HOME", &isolated_xdg)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_cfg)
            .env("TZ", "UTC")
            .env("LC_ALL", "C")
            .env("GIT_AUTHOR_NAME", "Robigus Fixture")
            .env("GIT_AUTHOR_EMAIL", "fixture@robigus.invalid")
            .env("GIT_COMMITTER_NAME", "Robigus Fixture")
            .env("GIT_COMMITTER_EMAIL", "fixture@robigus.invalid")
            .env("GIT_AUTHOR_DATE", "2026-01-01T00:00:00 +0000")
            .env("GIT_COMMITTER_DATE", "2026-01-01T00:00:00 +0000")
            .output()
            .expect("invoke git for fixture repo");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["init", "-q", "--template=", "--object-format=sha1"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-q", "--no-verify", "-m", "fixture v0.5.0"]);
    run_git(&["tag", "v0.5.0"]);
    let commit = run_git(&["rev-parse", "HEAD"]);
    let repo_url = url::Url::from_directory_path(dest_dir).expect("file URL for git fixture");
    (repo_url, commit)
}

/// Serializes `value` to JSON and applies WP-2.4 redactions:
/// - absolute paths (and their `file://` forms) in `paths` → `<TMP>`
/// - loopback ephemeral ports (`127.0.0.1:<port>`, `[::1]:<port>`, `localhost:<port>`) → `<host>:<PORT>`
/// - tool and crate versions (`robigus_version`, `toolchain[*]`, `tool_version`) → `<VER>`
/// - RFC 3339 timestamps (`created_at`, `updated_at`, `started_at`, or inline `Z`/`±HH:MM`) → `<TIME>`
/// - `duration_ms` → `0`
pub fn redact_json<T: Serialize>(value: &T, paths: &[&Path]) -> Value {
    let mut json = serde_json::to_value(value).expect("serialize snapshot value");
    let needles = build_path_needles(paths);
    redact_json_inner(&mut json, None, &needles);
    json
}

/// Applies WP-2.4 redactions (`<TMP>`, `<PORT>`, `<VER>`, `<TIME>`) to CLI text output.
pub fn redact_text(text: &str, paths: &[&Path]) -> String {
    let needles = build_path_needles(paths);
    let mut out = text.to_string();
    for needle in &needles {
        if out.contains(needle) {
            out = out.replace(needle, "<TMP>");
        }
    }
    out = LOOPBACK_PORT_RE.replace_all(&out, "$1:<PORT>").into_owned();
    out = RFC3339_RE.replace_all(&out, "<TIME>").into_owned();
    out = CLI_VERSION_RE
        .replace_all(&out, "tsp-analyzer <VER>")
        .into_owned();
    out
}

fn build_path_needles(paths: &[&Path]) -> Vec<String> {
    let mut set: Vec<String> = Vec::new();
    for p in paths {
        if p.as_os_str().is_empty() || *p == Path::new("/") {
            continue;
        }
        if let Ok(canon) = std::fs::canonicalize(p)
            && canon != Path::new("/")
        {
            if let Ok(u) = url::Url::from_directory_path(&canon) {
                set.push(u.as_str().trim_end_matches('/').to_string());
            }
            if let Ok(u) = url::Url::from_file_path(&canon) {
                set.push(u.to_string());
            }
            set.push(canon.to_string_lossy().into_owned());
        }
        if let Ok(u) = url::Url::from_directory_path(p) {
            set.push(u.as_str().trim_end_matches('/').to_string());
        }
        if let Ok(u) = url::Url::from_file_path(p) {
            set.push(u.to_string());
        }
        set.push(p.to_string_lossy().into_owned());
    }
    set.retain(|n| n.len() > 1 && n != "file://" && n != "file:///");
    // Longest needles first so nested paths match before shorter parent prefixes.
    set.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    set.dedup();
    set
}

fn redact_json_inner(value: &mut Value, field_key: Option<&str>, needles: &[String]) {
    match value {
        Value::String(s) => {
            if matches!(field_key, Some("robigus_version" | "tool_version")) {
                *s = "<VER>".to_string();
                return;
            }
            if matches!(field_key, Some("created_at" | "updated_at" | "started_at")) {
                *s = "<TIME>".to_string();
                return;
            }
            for needle in needles {
                if s.contains(needle) {
                    *s = s.replace(needle, "<TMP>");
                }
            }
            if field_key == Some("log_path") && s.starts_with('/') {
                *s = EPHEMERAL_LOG_PREFIX_RE.replace(s, "<TMP>/$1/").into_owned();
            }
            if LOOPBACK_PORT_RE.is_match(s) {
                *s = LOOPBACK_PORT_RE.replace_all(s, "$1:<PORT>").into_owned();
            }
            if RFC3339_RE.is_match(s) {
                *s = RFC3339_RE.replace_all(s, "<TIME>").into_owned();
            }
        }
        Value::Number(n) => {
            if field_key == Some("duration_ms") && n.is_u64() {
                *value = Value::Number(serde_json::Number::from(0u64));
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_inner(item, None, needles);
            }
        }
        Value::Object(map) => {
            if field_key == Some("toolchain") {
                for v in map.values_mut() {
                    if v.is_string() {
                        *v = Value::String("<VER>".to_string());
                    }
                }
                return;
            }
            for (k, v) in map.iter_mut() {
                redact_json_inner(v, Some(k.as_str()), needles);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

/// Enforces `tests/README.md` Snapshot Review Checklist items 1, 2, 5, and 6 on
/// a redacted `AnalysisSnapshot` JSON value so leaked host state, tier-cap
/// violations, or stranded `Pending`/`Running` plan rows fail immediately.
pub fn assert_snapshot_invariants(snap: &Value, expect_complete: bool) {
    assert_no_leaked_strings(snap, "$");

    let nodes = snap["nodes"].as_array().expect("nodes array");
    let edges = snap["edges"].as_array().expect("edges array");
    let plans = snap["plans"].as_array().expect("plans array");

    // Evidence & confidence tier caps (spec §5.3; Checklist #5).
    for entry in edges {
        let edge = &entry["edge"];
        let edge_conf = edge["confidence"].as_u64().expect("edge.confidence u64");
        let evidence = edge["evidence"].as_array().expect("edge.evidence array");
        assert!(
            !evidence.is_empty(),
            "edge must have non-empty evidence: {edge}"
        );

        let mut max_ev = 0u64;
        let mut methods: BTreeSet<&str> = BTreeSet::new();
        for ev in evidence {
            let method = ev["method"].as_str().expect("evidence.method str");
            let conf = ev["confidence"].as_u64().expect("evidence.confidence u64");
            max_ev = max_ev.max(conf);
            methods.insert(method);

            match method {
                "documentation" => assert!(
                    (20..=39).contains(&conf),
                    "documentation evidence must stay in L1 (20..=39), got {conf}: {ev}"
                ),
                "build_script" | "source_scan" | "header_scan" => assert!(
                    (40..=59).contains(&conf),
                    "{method} evidence must stay in L2 (40..=59), got {conf}: {ev}"
                ),
                "llm_sub_agent" => assert!(
                    (20..=79).contains(&conf),
                    "llm_sub_agent evidence must never exceed L3 (<= 79) or be L0, got {conf}: {ev}"
                ),
                "manifest" | "tool_output" | "lockfile" | "build_observation" => assert!(
                    (60..=100).contains(&conf),
                    "{method} evidence must be in L3/L4 (60..=100), got {conf}: {ev}"
                ),
                other => panic!("unexpected evidence method '{other}': {ev}"),
            }
        }
        assert!(
            !(evidence.len() == 1 && max_ev < 20),
            "L0 (< 20) evidence must never be persisted as sole evidence: {edge}"
        );
        assert_eq!(
            edge_conf, max_ev,
            "edge.confidence ({edge_conf}) must equal max(evidence.confidence) ({max_ev}): {edge}"
        );
        if edge_conf >= 80 {
            assert!(
                methods.len() >= 2,
                "L4 edge (confidence {edge_conf} >= 80) requires cross-validation by at least two distinct methods, got {methods:?}: {edge}"
            );
        }
    }

    // Status & plan invariants (spec §5.1, §11.3; Checklist #6).
    for plan_entry in plans {
        let row = &plan_entry["row"];
        let status = row["status"].as_str().expect("plan.status str");
        assert_ne!(
            status, "Running",
            "finished expansion left a Running plan row: {row}"
        );
        if expect_complete {
            assert_ne!(
                status, "Pending",
                "complete expansion left a Pending plan row: {row}"
            );
            assert_ne!(
                status, "Failed",
                "complete expansion contains a Failed plan row: {row}"
            );
        }
    }

    if expect_complete {
        for n in nodes {
            let status = n["node"]["status"].as_str().expect("node.status str");
            assert_eq!(
                status, "Complete",
                "expected every node Complete, found '{status}': {n}"
            );
        }
    } else {
        assert!(
            nodes
                .iter()
                .any(|n| n["node"]["status"].as_str() != Some("Complete")),
            "negative snapshot expected at least one non-Complete node"
        );
        for n in nodes {
            let node = &n["node"];
            if node["status"].as_str() == Some("Error") {
                let pkg_id = &node["id"];
                let has_recorded_error = plans.iter().any(|p| {
                    let r = &p["row"];
                    r["subject"]["package"] == *pkg_id
                        && r["status"].as_str() == Some("Failed")
                        && r["error"].as_str().is_some_and(|e| !e.is_empty())
                });
                assert!(
                    has_recorded_error,
                    "Error node must have a Failed package plan row with non-empty error: {node}"
                );
            }
        }
        // A Complete node may never target a non-Complete resolved dependency.
        for entry in edges {
            let edge = &entry["edge"];
            if edge["to"].is_null() {
                continue;
            }
            let from_complete = nodes.iter().any(|n| {
                n["node"]["id"] == edge["from"] && n["node"]["status"].as_str() == Some("Complete")
            });
            if from_complete {
                let to_complete = nodes.iter().any(|n| {
                    n["node"]["id"] == edge["to"]
                        && n["node"]["status"].as_str() == Some("Complete")
                });
                assert!(
                    to_complete,
                    "Complete node points to non-Complete dependency: {edge}"
                );
            }
        }
    }
}

fn assert_no_leaked_strings(val: &Value, json_path: &str) {
    match val {
        Value::String(s) => {
            for forbidden in ["/workspaces/", "/tmp/", "/var/tmp/", "/home/", "/Users/"] {
                assert!(
                    !s.contains(forbidden),
                    "unredacted path '{forbidden}' at {json_path}: {s}"
                );
            }
            assert!(
                !LOOPBACK_PORT_RE.is_match(s),
                "unredacted loopback port at {json_path}: {s}"
            );
            assert!(
                !RFC3339_RE.is_match(s),
                "unredacted RFC 3339 timestamp at {json_path}: {s}"
            );
            assert!(
                !s.to_ascii_lowercase().contains("authorization:"),
                "leaked Authorization header at {json_path}: {s}"
            );
            assert!(
                !URL_USERINFO_RE.is_match(s),
                "leaked URL userinfo credentials at {json_path}: {s}"
            );
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                assert_no_leaked_strings(item, &format!("{json_path}[{idx}]"));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                assert_no_leaked_strings(v, &format!("{json_path}.{k}"));
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

#[macro_export]
macro_rules! assert_fixture_json_snapshot {
    ($name:expr, $val:expr) => {
        insta::with_settings!({
            snapshot_path => "snapshots",
            prepend_module_to_snapshot => false,
        }, {
            insta::assert_json_snapshot!($name, $val);
        });
    };
}

#[macro_export]
macro_rules! assert_fixture_text_snapshot {
    ($name:expr, $val:expr) => {
        insta::with_settings!({
            snapshot_path => "snapshots",
            prepend_module_to_snapshot => false,
        }, {
            insta::assert_snapshot!($name, $val);
        });
    };
}
