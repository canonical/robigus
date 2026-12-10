//! End-to-end project analysis command (`tsp-analyzer analyze`; spec §7.7, §14).

use std::fmt::Write;
use std::num::NonZeroUsize;
use std::path::Path;

use serde::Serialize;

use crate::cli::{Cli, CliError, Config};
use crate::commands::fetch::{FetchArgs, parse_source};
use robigus::fetch::Cache;
use robigus::{
    AnalysisOptions, ExpansionReport, IncompleteError, NetworkPolicy, ValidationFinding,
    analyze_with_report,
};

#[derive(clap::Args, Debug, Clone, Default)]
pub struct AnalyzeArgs {
    #[command(flatten)]
    pub fetch: FetchArgs,

    /// Maximum shortest distance from roots to expand (`0` = roots only);
    /// overrides `limits.expansion.max_depth` from `--config`.
    #[arg(long, value_name = "DEPTH")]
    pub max_depth: Option<usize>,

    /// Maximum number of package nodes to analyze; overrides
    /// `limits.expansion.max_nodes` from `--config`.
    #[arg(long, value_name = "COUNT")]
    pub max_nodes: Option<NonZeroUsize>,

    /// Execute `configure`/`cmake`/`meson setup`/`make`/`cargo build` in the
    /// sandbox to observe `pkg-config` calls and ELF `NEEDED` entries (WP-3.4).
    #[arg(long)]
    pub observe_build: bool,

    /// Cross-validate discovered edge sets with secondary methods (`cargo metadata`
    /// vs. `toml_edit`, `cargo metadata --filter-platform <triple>` vs.
    /// unfiltered predicate evaluation, and C/C++ manifest vs. observed; WP-3.7).
    #[arg(long)]
    pub validate: bool,
}

#[derive(Serialize)]
struct AnalyzeJsonSummary<'a> {
    project_name: &'a str,
    project_version: &'a str,
    source_kind: &'a str,
    source_uri: &'a str,
    source_digest: &'a str,
    network_mode: &'a str,
    sandbox_mode: &'a str,
    resumed: bool,
    roots: Vec<String>,
    node_count: usize,
    edge_count: usize,
    unresolved_count: usize,
    cycle_count: usize,
    #[serde(skip_serializing_if = "<[ValidationFinding]>::is_empty")]
    validation_findings: &'a [ValidationFinding],
}

pub async fn run(
    args: &AnalyzeArgs,
    db_path: &Path,
    cli: &Cli,
    config: &Config,
    json: bool,
) -> Result<String, CliError> {
    let input = parse_source(&args.fetch, config)?;
    let configuration = config.analysis_configuration()?;
    let registries = config.registries_vec()?;
    let subagent = config.subagent_spec()?;
    let network = if cli.offline {
        NetworkPolicy::Offline
    } else if config.network.allowlist.is_none()
        && config.network.allow.is_empty()
        && config.network.deny.is_empty()
    {
        NetworkPolicy::Allowlist
    } else {
        NetworkPolicy::Custom(config.network.proxy_policy()?)
    };
    let limits = config.expansion_limits(cli.jobs, args.max_depth, args.max_nodes);
    let cache = Cache::new(cli.cache.clone().unwrap_or_else(Cache::default_dir));

    let mut analyzer_limits = config.analyzer_limits();
    if args.observe_build {
        analyzer_limits.observe_build = true;
    }
    if args.validate {
        analyzer_limits.validate = true;
    }
    if analyzer_limits.observe_build && !cli.offline {
        eprintln!(
            "notice: build observation (--observe-build / observation.enabled) executes project build scripts with allowlisted network access; pass --offline or narrow [network] allowlist for untrusted sources"
        );
    }

    let options = AnalysisOptions {
        db_path: db_path.to_path_buf(),
        workspace: None,
        cache,
        configuration,
        registries,
        network,
        sandbox: cli.sandbox.to_preference(),
        limits,
        fetch_options: config.fetch_options(),
        analyzer_limits,
        subagent,
    };

    let report = analyze_with_report(input, options).await?;
    if !report.is_complete() {
        return Err(CliError::Incomplete(
            IncompleteError {
                reasons: report.incomplete_reasons,
            }
            .to_string(),
        ));
    }

    render_summary(&report, json)
}

fn render_summary(report: &ExpansionReport, json: bool) -> Result<String, CliError> {
    let meta = &report.analysis.metadata;
    let graph = &report.analysis.graph;
    let roots: Vec<String> = graph.roots().iter().map(ToString::to_string).collect();
    let node_count = graph.node_count();
    let edge_count = graph.raw_graph().edge_count();
    let unresolved_count = graph.unresolved().len();
    let cycle_count = report.cycles.len();

    if json {
        let doc = AnalyzeJsonSummary {
            project_name: &meta.project_name,
            project_version: &meta.project_version,
            source_kind: &meta.source_kind,
            source_uri: &meta.source_uri,
            source_digest: &meta.source_digest,
            network_mode: &meta.network_mode,
            sandbox_mode: &meta.sandbox_mode,
            resumed: report.resumed,
            roots,
            node_count,
            edge_count,
            unresolved_count,
            cycle_count,
            validation_findings: &report.validation_findings,
        };
        let encoded = serde_json::to_string_pretty(&doc)
            .map_err(|error| CliError::Analysis(format!("cannot serialize output: {error}")))?;
        return Ok(format!("{encoded}\n"));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "project: {} {}",
        meta.project_name, meta.project_version
    );
    let _ = writeln!(out, "source: {} ({})", meta.source_uri, meta.source_kind);
    let _ = writeln!(out, "digest: {}", meta.source_digest);
    let _ = writeln!(out, "network_mode: {}", meta.network_mode);
    let _ = writeln!(out, "resumed: {}", report.resumed);
    let _ = writeln!(
        out,
        "graph: {node_count} nodes, {edge_count} resolved edges, {unresolved_count} unresolved requirements, {cycle_count} cycles"
    );
    if !report.validation_findings.is_empty() {
        let _ = writeln!(
            out,
            "validation_disagreements: {}",
            report.validation_findings.len()
        );
        for finding in &report.validation_findings {
            let _ = writeln!(out, "  - {finding}");
        }
    }
    Ok(out)
}
