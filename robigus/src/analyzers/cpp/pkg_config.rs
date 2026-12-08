//! Sandboxed `pkg-config` module resolution for the `cpp` analyzer
//! (spec §8.2, §10; WP-3.3).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::AsyncReadExt;

use crate::analyzers::cargo::resolve_contained_path;
use crate::analyzers::{AnalysisContext, AnalyzerOutput};
use crate::credentials::bounded;
use crate::dpkg::DpkgVersion;
use crate::error::AnalyzerError;
use crate::model::{
    AnalysisStrategy, AnalyzerId, Confidence, DebianOperator, Evidence, EvidenceMethod, PackageId,
    PlanRow, PlanStatus, PlanSubject, RequirementKind, VersionConstraint,
};
use crate::sandbox::{CommandSpec, NetworkAccess, ProcessStatus, Sandbox, SourceMount};

const PKG_CONFIG_BIN: &str = "/usr/bin/pkg-config";
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const OUTPUT_LIMIT: u64 = 4_096;

/// Tier L4 confidence when `pkg-config` confirms a `SourceScan`-discovered module
/// (two independent methods agree: `SourceScan` + `ToolOutput`; spec §5.3).
const CROSS_VALIDATED_TOOL_CONFIDENCE: Confidence = Confidence::new(80);

/// Tier L3 confidence when `pkg-config` resolves a module whose installed
/// version does not satisfy the declared version constraint (single-tool finding
/// without constraint agreement).
const UNVERIFIED_TOOL_CONFIDENCE: Confidence = Confidence::new(75);

/// Resolves discovered `PkgConfig` modules inside `ctx.sandbox` using
/// `/usr/bin/pkg-config --exists` and `--modversion`, attaching
/// [`EvidenceMethod::ToolOutput`] to matching unresolved [`RequirementKind::PkgConfig`]
/// edges while retaining `to = None` (spec §8.2; WP-3.3).
pub(super) async fn resolve_pkg_config_modules(
    pkg_id: &PackageId,
    canonical_tree_root: &Path,
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) -> Result<(), AnalyzerError> {
    let modules: BTreeSet<String> = output
        .edges
        .iter()
        .filter(|e| {
            e.from == *pkg_id
                && e.to.is_none()
                && e.requirement.kind == RequirementKind::PkgConfig
                && super::is_valid_dep_token(&e.requirement.name)
        })
        .map(|e| e.requirement.name.clone())
        .collect();

    if modules.is_empty() {
        return Ok(());
    }

    let Some(sandbox) = ctx.sandbox else {
        let mut row = PlanRow::new(
            PlanSubject::Package(pkg_id.clone()),
            AnalyzerId::Cpp,
            AnalysisStrategy::ToolIntrospection,
            None,
            PlanStatus::Skipped,
        );
        row.detail = Some("offline mode: pkg-config introspection skipped".to_string());
        output.plan.push(row);
        return Ok(());
    };

    let probe_timeout = ctx.limits.tool_timeout.min(VERSION_PROBE_TIMEOUT);
    let version_spec = CommandSpec {
        program: PathBuf::from(PKG_CONFIG_BIN),
        args: vec!["--version".to_string()],
        source: ctx.source.tree.clone(),
        source_mount: SourceMount::ReadOnly,
        source_subdir: PathBuf::new(),
        env: BTreeMap::new(),
        timeout: probe_timeout,
        network: NetworkAccess::Offline,
        workspace: ctx.workspace.to_path_buf(),
        log_dir: PathBuf::from("cpp/toolchain"),
        store: ctx.store.clone(),
        package_id: None,
        tool_version: None,
    };

    let version_out = sandbox.run(&version_spec).await?;
    let tool_version = match version_out.status {
        ProcessStatus::Exited(0) => {
            let ver = read_trimmed_capped(&version_out.stdout_path, OUTPUT_LIMIT).await;
            let first_line = ver.lines().next().unwrap_or_default().trim().to_string();
            if !first_line.is_empty() {
                output
                    .toolchain
                    .insert("pkg-config".to_string(), first_line.clone());
                Some(first_line)
            } else {
                None
            }
        }
        // Exit 127 from the sandbox shell indicates `/usr/bin/pkg-config` is
        // not installed on the host runtime; skip cleanly rather than failing.
        ProcessStatus::Exited(127) => {
            let mut row = PlanRow::new(
                PlanSubject::Package(pkg_id.clone()),
                AnalyzerId::Cpp,
                AnalysisStrategy::ToolIntrospection,
                None,
                PlanStatus::Skipped,
            );
            row.attempts = 1;
            row.detail = Some(format!(
                "{PKG_CONFIG_BIN} is not installed in the sandbox runtime"
            ));
            output.plan.push(row);
            return Ok(());
        }
        other => {
            let stderr = read_trimmed_capped(&version_out.stderr_path, OUTPUT_LIMIT).await;
            let mut row = PlanRow::new(
                PlanSubject::Package(pkg_id.clone()),
                AnalyzerId::Cpp,
                AnalysisStrategy::ToolIntrospection,
                None,
                PlanStatus::Failed,
            );
            row.attempts = 1;
            row.error = Some(format_status_failure(
                "pkg-config --version",
                other,
                ctx.limits.tool_timeout,
                &stderr,
            ));
            output.plan.push(row);
            return Ok(());
        }
    };

    let attributed_pkg = match ctx.store.contains_package(pkg_id).await {
        Ok(true) => Some(pkg_id.clone()),
        Ok(false) => None,
        Err(error) => return Err(crate::sandbox::SandboxError::Store(error).into()),
    };

    let env = build_pkg_config_env(sandbox, canonical_tree_root, &ctx.source.tree, ctx);

    let mut resolved_count = 0usize;
    let mut missing_count = 0usize;

    for module in &modules {
        let exists_spec = CommandSpec {
            program: PathBuf::from(PKG_CONFIG_BIN),
            args: vec!["--exists".to_string(), "--".to_string(), module.clone()],
            source: ctx.source.tree.clone(),
            source_mount: SourceMount::ReadOnly,
            source_subdir: PathBuf::new(),
            env: env.clone(),
            timeout: ctx.limits.tool_timeout,
            network: NetworkAccess::Offline,
            workspace: ctx.workspace.to_path_buf(),
            log_dir: PathBuf::from("cpp/pkg-config"),
            store: ctx.store.clone(),
            package_id: attributed_pkg.clone(),
            tool_version: tool_version.clone(),
        };
        let exists_out = sandbox.run(&exists_spec).await?;
        match exists_out.status {
            ProcessStatus::Exited(0) => {}
            ProcessStatus::Exited(_) => {
                missing_count += 1;
                continue;
            }
            other => {
                let stderr = read_trimmed_capped(&exists_out.stderr_path, OUTPUT_LIMIT).await;
                let mut row = PlanRow::new(
                    PlanSubject::Package(pkg_id.clone()),
                    AnalyzerId::Cpp,
                    AnalysisStrategy::ToolIntrospection,
                    None,
                    PlanStatus::Failed,
                );
                row.attempts = 1;
                row.error = Some(format_status_failure(
                    &format!("pkg-config --exists {module}"),
                    other,
                    ctx.limits.tool_timeout,
                    &stderr,
                ));
                output.plan.push(row);
                return Ok(());
            }
        }

        let modver_spec = CommandSpec {
            program: PathBuf::from(PKG_CONFIG_BIN),
            args: vec!["--modversion".to_string(), "--".to_string(), module.clone()],
            source: ctx.source.tree.clone(),
            source_mount: SourceMount::ReadOnly,
            source_subdir: PathBuf::new(),
            env: env.clone(),
            timeout: ctx.limits.tool_timeout,
            network: NetworkAccess::Offline,
            workspace: ctx.workspace.to_path_buf(),
            log_dir: PathBuf::from("cpp/pkg-config"),
            store: ctx.store.clone(),
            package_id: attributed_pkg.clone(),
            tool_version: tool_version.clone(),
        };
        let modver_out = sandbox.run(&modver_spec).await?;
        match modver_out.status {
            ProcessStatus::Exited(0) => {
                let raw_ver = read_trimmed_capped(&modver_out.stdout_path, OUTPUT_LIMIT).await;
                let ver = bounded(raw_ver.lines().next().unwrap_or_default().trim());
                resolved_count += 1;
                attach_pkg_config_evidence(pkg_id, module, &ver, output);
            }
            ProcessStatus::Exited(_) => {
                missing_count += 1;
            }
            other => {
                let stderr = read_trimmed_capped(&modver_out.stderr_path, OUTPUT_LIMIT).await;
                let mut row = PlanRow::new(
                    PlanSubject::Package(pkg_id.clone()),
                    AnalyzerId::Cpp,
                    AnalysisStrategy::ToolIntrospection,
                    None,
                    PlanStatus::Failed,
                );
                row.attempts = 1;
                row.error = Some(format_status_failure(
                    &format!("pkg-config --modversion {module}"),
                    other,
                    ctx.limits.tool_timeout,
                    &stderr,
                ));
                output.plan.push(row);
                return Ok(());
            }
        }
    }

    let mut row = PlanRow::new(
        PlanSubject::Package(pkg_id.clone()),
        AnalyzerId::Cpp,
        AnalysisStrategy::ToolIntrospection,
        None,
        PlanStatus::Complete,
    );
    row.attempts = 1;
    row.detail = Some(format!(
        "pkg-config probed {} module(s): {resolved_count} resolved, {missing_count} not in sandbox",
        modules.len()
    ));
    output.plan.push(row);
    Ok(())
}

fn attach_pkg_config_evidence(
    pkg_id: &PackageId,
    module: &str,
    resolved_version: &str,
    output: &mut AnalyzerOutput,
) {
    for edge in &mut output.edges {
        if edge.from != *pkg_id
            || edge.to.is_some()
            || edge.requirement.kind != RequirementKind::PkgConfig
            || edge.requirement.name != module
        {
            continue;
        }
        let has_prior_method = edge
            .evidence
            .iter()
            .any(|ev| ev.method != EvidenceMethod::ToolOutput);
        let satisfies = edge
            .requirement
            .version_req
            .as_ref()
            .is_none_or(|req| version_satisfies(resolved_version, req));

        let (confidence, detail) = if resolved_version.is_empty() {
            let conf = if has_prior_method {
                CROSS_VALIDATED_TOOL_CONFIDENCE
            } else {
                UNVERIFIED_TOOL_CONFIDENCE
            };
            (conf, format!("pkg-config resolved module '{module}'"))
        } else if satisfies {
            let conf = if has_prior_method {
                CROSS_VALIDATED_TOOL_CONFIDENCE
            } else {
                UNVERIFIED_TOOL_CONFIDENCE
            };
            (
                conf,
                format!("pkg-config resolved module '{module}' (version {resolved_version})"),
            )
        } else {
            let req_str = edge
                .requirement
                .version_req
                .as_ref()
                .map(VersionConstraint::requirement_text)
                .unwrap_or_default();
            (
                UNVERIFIED_TOOL_CONFIDENCE,
                format!(
                    "pkg-config resolved module '{module}' (version {resolved_version}; declared {req_str})"
                ),
            )
        };

        if confidence > edge.confidence {
            edge.confidence = confidence;
        }
        edge.evidence.push(Evidence {
            method: EvidenceMethod::ToolOutput,
            confidence,
            location: None,
            detail: Some(detail),
        });
    }
}

fn version_satisfies(actual: &str, req: &VersionConstraint) -> bool {
    match req {
        VersionConstraint::Any => true,
        VersionConstraint::SemVer(semver_req) => {
            if let Ok(ver) = actual.parse::<semver::Version>() {
                return semver_req.matches(&ver);
            }
            // Many `.pc` versions are two-component (`1.2`); pad `.0` for SemVer matching.
            let mut parts = actual.split('.');
            if let (Some(maj), Some(min), None) = (parts.next(), parts.next(), parts.next())
                && let Ok(ver) = format!("{maj}.{min}.0").parse::<semver::Version>()
            {
                return semver_req.matches(&ver);
            }
            false
        }
        VersionConstraint::Debian { op, target_version } => {
            let (Ok(lhs), Ok(rhs)) = (
                DpkgVersion::parse(actual),
                DpkgVersion::parse(target_version),
            ) else {
                return false;
            };
            match op {
                DebianOperator::Eq => lhs == rhs,
                DebianOperator::Lt => lhs < rhs,
                DebianOperator::Le => lhs <= rhs,
                DebianOperator::Gt => lhs > rhs,
                DebianOperator::Ge => lhs >= rhs,
            }
        }
    }
}

/// Translates `PKG_CONFIG_PATH` / `PKG_CONFIG_LIBDIR` from `ctx.configuration.env`
/// into sandbox-visible paths (mapping relative in-tree directories and host
/// `source_tree` prefixes onto `sandbox.sandbox_source_root()`).
fn build_pkg_config_env(
    sandbox: &dyn Sandbox,
    canonical_tree_root: &Path,
    raw_source_tree: &Path,
    ctx: &AnalysisContext<'_>,
) -> BTreeMap<String, String> {
    let sandbox_root = sandbox.sandbox_source_root().unwrap_or(raw_source_tree);
    let mut env = BTreeMap::new();

    for key in ["PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR"] {
        let Some(raw_val) = ctx.configuration.env.get(key) else {
            continue;
        };
        if raw_val.contains('\0') || raw_val.chars().any(char::is_control) {
            continue;
        }
        let mut translated = Vec::new();
        for entry in raw_val.split(':').filter(|s| !s.is_empty()) {
            let entry_path = Path::new(entry);
            if entry_path.is_relative() {
                if let Ok(clean_rel) =
                    resolve_contained_path(canonical_tree_root, ctx.root, entry_path)
                {
                    let mapped = if clean_rel.as_os_str().is_empty() {
                        sandbox_root.to_path_buf()
                    } else {
                        sandbox_root.join(clean_rel)
                    };
                    if let Some(s) = mapped.to_str() {
                        translated.push(s.to_string());
                    }
                }
            } else if let Ok(rel) = entry_path
                .strip_prefix(canonical_tree_root)
                .or_else(|_| entry_path.strip_prefix(raw_source_tree))
            {
                let mapped = if rel.as_os_str().is_empty() {
                    sandbox_root.to_path_buf()
                } else {
                    sandbox_root.join(rel)
                };
                if let Some(s) = mapped.to_str() {
                    translated.push(s.to_string());
                }
            } else {
                translated.push(entry.to_string());
            }
        }
        if !translated.is_empty() {
            env.insert(key.to_string(), translated.join(":"));
        }
    }

    env
}

fn format_status_failure(
    cmd_desc: &str,
    status: ProcessStatus,
    timeout: Duration,
    stderr: &str,
) -> String {
    let status_str = match status {
        ProcessStatus::Exited(code) => format!("exited with status {code}"),
        ProcessStatus::Signaled => "terminated by signal".to_string(),
        ProcessStatus::TimedOut => format!("timed out after {}s", timeout.as_secs()),
    };
    let clean_err = bounded(stderr.trim());
    if clean_err.is_empty() {
        format!("{cmd_desc} {status_str}")
    } else {
        format!("{cmd_desc} {status_str}: {clean_err}")
    }
}

async fn read_trimmed_capped(path: &Path, limit: u64) -> String {
    let Ok(file) = tokio::fs::File::open(path).await else {
        return String::new();
    };
    let mut buf = Vec::new();
    if file.take(limit).read_to_end(&mut buf).await.is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_satisfaction_handles_debian_and_two_part_semver_constraints() {
        let ge = VersionConstraint::Debian {
            op: DebianOperator::Ge,
            target_version: "1.2.11".into(),
        };
        assert!(version_satisfies("1.3.1", &ge));
        assert!(!version_satisfies("1.2.8", &ge));

        let range = VersionConstraint::SemVer(">=2.56.0, <3.0.0".parse().unwrap());
        assert!(version_satisfies("2.74.3", &range));
        assert!(version_satisfies("2.60", &range));
        assert!(!version_satisfies("3.1.0", &range));
    }
}
