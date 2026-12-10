//! Filtered, cycle-safe dependency graph rendering and `--why` provenance.

use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};
use std::fmt::Write;

use robigus::{
    Analysis, AnalysisStatus, Atom, Confidence, Configuration, DEFAULT_DNF_TERM_CAP,
    DependencyGraph, DependencyKind, Edge, Evaluator, Evidence, FeatureExpr, MachineArch,
    PackageId, Predicate, Requirement,
};
use serde::Serialize;

const MAX_WHY_CHAINS: usize = 256;
/// Upper bound on DFS edge-visit steps during `--why` reverse walks so dense
/// cyclic graphs cannot trigger exponential traversal work.
const MAX_WHY_VISITS: usize = 10_000;

/// Options for selecting the graph view or querying provenance.
#[derive(clap::Args, Debug, Default)]
pub struct PrintArgs {
    /// Show only edges of this kind: normal, build, development, or runtime.
    /// Kind alone does not hide nodes; depth is measured over matching edges.
    #[arg(long, value_parser = parse_kind)]
    pub kind: Option<DependencyKind>,

    /// Evaluate predicates for this architecture (for example `amd64`, `arm64`,
    /// or `all`); may be repeated.
    #[arg(long = "arch", value_name = "ARCH", value_parser = parse_arch)]
    pub arches: Vec<MachineArch>,

    /// Evaluate predicates for this target platform (for example `linux`).
    #[arg(long, value_name = "PLATFORM", value_parser = parse_non_empty)]
    pub platform: Option<String>,

    /// Evaluate predicates with this feature enabled (`<feat>` on root packages,
    /// or `<pkg>/<feat>`); may be repeated.
    #[arg(long = "feature", value_name = "FEATURE", value_parser = parse_non_empty)]
    pub features: Vec<String>,

    /// Evaluate predicates with this Debian build profile active (for example
    /// `nocheck`); may be repeated.
    #[arg(long = "build-profile", value_name = "PROFILE", value_parser = parse_non_empty)]
    pub build_profiles: Vec<String>,

    /// Evaluate predicates for this Ubuntu series (for example `noble`).
    #[arg(long, value_name = "SERIES", value_parser = parse_non_empty)]
    pub series: Option<String>,

    /// Evaluate predicates with `NAME=VALUE` set in the environment; may be
    /// repeated.
    #[arg(long = "env", value_name = "NAME=VALUE", value_parser = parse_env_pair)]
    pub env: Vec<(String, String)>,

    /// Maximum shortest distance from a root (root = 0), over matching edges.
    /// Unreachable nodes are omitted; without a limit they are shown, including
    /// orphans. An unresolved requirement is one edge beyond its source;
    /// resolved edges between visible nodes are retained.
    #[arg(long)]
    pub depth: Option<usize>,

    /// Show only nodes with this status: not-started, started, complete, or
    /// error. Edges require visible endpoints; depth traversal ignores status.
    #[arg(long, value_parser = parse_status)]
    pub status: Option<AnalysisStatus>,

    /// Reverse-walk provenance explaining why `<PKG|REQUIREMENT>` is present
    /// and which feature activations enable each dependency chain.
    #[arg(long, value_name = "PKG|REQUIREMENT", value_parser = parse_non_empty)]
    pub why: Option<String>,
}

impl PrintArgs {
    /// True when any CLI predicate filter flag was supplied.
    pub fn has_predicate_filters(&self) -> bool {
        !self.arches.is_empty()
            || self.platform.is_some()
            || !self.features.is_empty()
            || !self.build_profiles.is_empty()
            || self.series.is_some()
            || !self.env.is_empty()
    }
}

fn parse_kind(value: &str) -> Result<DependencyKind, String> {
    match value {
        "normal" => Ok(DependencyKind::Normal),
        "build" => Ok(DependencyKind::Build),
        "development" => Ok(DependencyKind::Development),
        "runtime" => Ok(DependencyKind::Runtime),
        _ => Err("expected one of: normal, build, development, runtime".into()),
    }
}

fn parse_status(value: &str) -> Result<AnalysisStatus, String> {
    match value {
        "not-started" => Ok(AnalysisStatus::NotStarted),
        "started" => Ok(AnalysisStatus::Started),
        "complete" => Ok(AnalysisStatus::Complete),
        "error" => Ok(AnalysisStatus::Error),
        _ => Err("expected one of: not-started, started, complete, error".into()),
    }
}

pub(crate) fn parse_arch(value: &str) -> Result<MachineArch, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("architecture name cannot be empty".into());
    }
    if trimmed == "all" {
        return Ok(MachineArch::All);
    }
    if let Ok(ubuntu) = trimmed.parse::<ubuntu_info_rust::Architecture>() {
        return Ok(MachineArch::Ubuntu(ubuntu));
    }
    Ok(MachineArch::Unsupported(trimmed.to_string()))
}

fn parse_non_empty(value: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("value cannot be empty".into());
    }
    Ok(trimmed.to_string())
}

fn parse_env_pair(value: &str) -> Result<(String, String), String> {
    let Some((name, val)) = value.split_once('=') else {
        return Err("expected NAME=VALUE".into());
    };
    if name.trim().is_empty() {
        return Err("environment variable name cannot be empty".into());
    }
    Ok((name.trim().to_string(), val.to_string()))
}

#[derive(Serialize)]
struct DisplayNode<'a> {
    id: &'a PackageId,
    status: AnalysisStatus,
    /// Shortest distance over matching kinds; `None` means unreachable.
    depth: Option<usize>,
    is_root: bool,
    /// No incoming resolved edge in the original graph and not a root.
    orphan: bool,
}

#[derive(Serialize)]
struct DisplayEdge<'a> {
    from: &'a PackageId,
    to: Option<&'a PackageId>,
    requirement: &'a Requirement,
    kinds: &'a BTreeSet<DependencyKind>,
    predicate: &'a Predicate,
    confidence: Confidence,
    evidence: Vec<&'a Evidence>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    llm_only: bool,
}

#[derive(Serialize)]
struct GraphView<'a> {
    roots: Vec<&'a PackageId>,
    nodes: Vec<DisplayNode<'a>>,
    edges: Vec<DisplayEdge<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct WhyHop {
    from: PackageId,
    to: Option<PackageId>,
    requirement: Requirement,
    kinds: BTreeSet<DependencyKind>,
    predicate: Predicate,
    qualified_predicate: Predicate,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    llm_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct WhyChain {
    root: Option<PackageId>,
    hops: Vec<WhyHop>,
    predicate: Predicate,
    expanded_clauses: Vec<Predicate>,
    required_features: Vec<String>,
    root_features: Vec<String>,
}

#[derive(Debug, Serialize)]
struct WhyView<'a> {
    query: &'a str,
    chains: Vec<WhyChain>,
    truncated: bool,
}

/// Render an [`Analysis`] with optional `--config` configuration override,
/// predicate filters, or `--why` provenance (spec §9, §14).
pub fn render_analysis(
    analysis: &Analysis,
    config_override: Option<&Configuration>,
    args: &PrintArgs,
    json: bool,
) -> Result<String, serde_json::Error> {
    render_with_config(
        &analysis.graph,
        &analysis.metadata.configuration,
        config_override,
        args,
        json,
    )
}

/// Render a filtered graph as text or a structured JSON document.
///
/// Without predicate filter flags (`--arch`, `--platform`, `--feature`,
/// `--build-profile`, `--series`, `--env`), predicates are displayed without
/// evaluation. When predicate filters are supplied, predicates are evaluated
/// against a default [`Configuration`] overlaid with those flags; use
/// [`render_analysis`] to evaluate against a stored [`AnalysisMetadata`].
#[cfg(test)]
pub fn render(
    graph: &DependencyGraph,
    args: &PrintArgs,
    json: bool,
) -> Result<String, serde_json::Error> {
    render_with_config(graph, &Configuration::default(), None, args, json)
}

fn render_with_config(
    graph: &DependencyGraph,
    recorded_config: &Configuration,
    config_override: Option<&Configuration>,
    args: &PrintArgs,
    json: bool,
) -> Result<String, serde_json::Error> {
    let evaluator = build_evaluator(graph, recorded_config, config_override, args);

    // Build adjacency once, including the graph's separate unresolved list.
    let matching_edges: Vec<&Edge> = graph
        .raw_graph()
        .edge_weights()
        .chain(graph.unresolved().iter())
        .filter(|edge| args.kind.is_none_or(|kind| edge.kinds.contains(&kind)))
        .filter(|edge| {
            evaluator
                .as_ref()
                .is_none_or(|eval| eval.evaluate(&edge.predicate, Some(&edge.from.name)))
        })
        .collect();

    if let Some(query) = &args.why {
        return render_why(graph, &matching_edges, args, query, json);
    }

    let mut outgoing: BTreeMap<&PackageId, Vec<&Edge>> = BTreeMap::new();
    for &edge in &matching_edges {
        outgoing.entry(&edge.from).or_default().push(edge);
    }

    // A multi-source BFS gives shortest distances even with cycles and multiple
    // parents. Traversal is independent of the status display filter.
    let mut depths: BTreeMap<&PackageId, usize> = BTreeMap::new();
    let mut queue = VecDeque::new();
    for root in graph.roots() {
        if graph.node(root).is_some() {
            depths.insert(root, 0);
            queue.push_back(root);
        }
    }
    while let Some(from) = queue.pop_front() {
        let depth = depths[from];
        if args.depth.is_some_and(|limit| depth >= limit) {
            continue;
        }
        if let Some(edges) = outgoing.get(from) {
            for &edge in edges {
                if let Some(to) = edge.to.as_ref()
                    && let Entry::Vacant(entry) = depths.entry(to)
                {
                    entry.insert(depth + 1);
                    queue.push_back(to);
                }
            }
        }
    }

    let nodes: Vec<_> = graph
        .nodes()
        .filter_map(|(id, node)| {
            let depth = depths.get(id).copied();
            if args.status.is_some_and(|status| node.status != status)
                || args
                    .depth
                    .is_some_and(|limit| depth.is_none_or(|d| d > limit))
            {
                return None;
            }
            let is_root = graph.roots().contains(id);
            Some(DisplayNode {
                id,
                status: node.status,
                depth,
                is_root,
                orphan: !is_root && graph.edges_to(id).is_empty(),
            })
        })
        .collect();
    let visible: BTreeSet<&PackageId> = nodes.iter().map(|node| node.id).collect();
    let roots = nodes
        .iter()
        .filter(|node| node.is_root)
        .map(|node| node.id)
        .collect();

    // Petgraph and the unresolved side list use insertion order. Sort by the
    // complete edge identity, including the distinction between no version
    // constraint and an explicit constraint, before producing either format.
    let mut sorted_edges = Vec::new();
    for edge in matching_edges {
        // Use the displayed node's identity in edge endpoints. Equivalent
        // PackageIds can carry different non-identity source metadata.
        let Some(&from) = visible.get(&edge.from) else {
            continue;
        };
        let to = match edge.to.as_ref() {
            Some(id) => {
                let Some(&id) = visible.get(id) else {
                    continue;
                };
                Some(id)
            }
            None => {
                if args
                    .depth
                    .is_some_and(|limit| depths.get(from).is_none_or(|depth| *depth >= limit))
                {
                    continue;
                }
                None
            }
        };
        let key = (
            from,
            to,
            edge.requirement.kind,
            &edge.requirement.name,
            serde_json::to_string(&edge.requirement.version_req)?,
            edge.predicate.canonical_text(),
        );
        // Evidence is merged in discovery order; normalize that order too.
        let mut evidence = edge
            .evidence
            .iter()
            .map(|item| serde_json::to_string(item).map(|key| (key, item)))
            .collect::<Result<Vec<_>, _>>()?;
        evidence.sort_by(|a, b| a.0.cmp(&b.0));
        sorted_edges.push((
            key,
            DisplayEdge {
                from,
                to,
                requirement: &edge.requirement,
                kinds: &edge.kinds,
                predicate: &edge.predicate,
                confidence: edge.confidence,
                evidence: evidence.into_iter().map(|(_, item)| item).collect(),
                llm_only: edge.is_llm_only(),
            },
        ));
    }
    sorted_edges.sort_by(|a, b| a.0.cmp(&b.0));
    let edges = sorted_edges.into_iter().map(|(_, edge)| edge).collect();
    let view = GraphView {
        roots,
        nodes,
        edges,
    };

    if json {
        serde_json::to_string_pretty(&view)
    } else {
        Ok(render_text(&view))
    }
}

fn render_text(view: &GraphView<'_>) -> String {
    let mut output = String::new();
    let numbers: BTreeMap<&PackageId, usize> = view
        .nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.id, index + 1))
        .collect();

    let _ = writeln!(output, "Roots:");
    if view.roots.is_empty() {
        let _ = writeln!(output, "  (none visible)");
    }
    for id in &view.roots {
        let _ = writeln!(output, "  [{}] {id}", numbers[id]);
    }

    let _ = writeln!(output, "Nodes:");
    if view.nodes.is_empty() {
        let _ = writeln!(output, "  (none visible)");
    }
    for node in &view.nodes {
        let depth = node
            .depth
            .map_or_else(|| "unreachable".into(), |d| d.to_string());
        let _ = writeln!(
            output,
            "  [{}] {} status={} depth={}{}{} source={:?} precise={:?}",
            numbers[node.id],
            node.id,
            node.status,
            depth,
            if node.is_root { " root" } else { "" },
            if node.orphan { " orphan" } else { "" },
            node.id.source_id.kind,
            node.id.source_id.effective_precise(),
        );
    }

    let _ = writeln!(output, "Edges:");
    if view.edges.is_empty() {
        let _ = writeln!(output, "  (none visible)");
    }
    for edge in &view.edges {
        let destination = edge.to.as_ref().map_or_else(
            || "unresolved".to_string(),
            |to| format!("[{}]", numbers[to]),
        );
        let kinds = edge
            .kinds
            .iter()
            .map(|kind| match kind {
                DependencyKind::Normal => "normal",
                DependencyKind::Build => "build",
                DependencyKind::Development => "development",
                DependencyKind::Runtime => "runtime",
            })
            .collect::<Vec<_>>()
            .join(",");
        let version = edge.requirement.version_req.as_ref().map(|constraint| {
            let text = constraint.requirement_text();
            if text.is_empty() {
                "*".to_string()
            } else {
                text
            }
        });
        let llm_flag = if edge.llm_only { " [llm-only]" } else { "" };
        let _ = writeln!(
            output,
            "  [{}] -> {} requirement={}:{:?} version={:?} kinds=[{}] predicate={} confidence={}{llm_flag}",
            numbers[edge.from],
            destination,
            edge.requirement.kind.as_str(),
            edge.requirement.name,
            version,
            kinds,
            edge.predicate,
            edge.confidence,
        );
    }
    output
}

fn build_evaluator(
    graph: &DependencyGraph,
    recorded_config: &Configuration,
    config_override: Option<&Configuration>,
    args: &PrintArgs,
) -> Option<Evaluator> {
    if !args.has_predicate_filters() && config_override.is_none() {
        return None;
    }

    let mut cfg = config_override
        .cloned()
        .unwrap_or_else(|| recorded_config.clone());

    // Seed per-package unified `active_features` from the graph for packages
    // not explicitly listed in `cfg.features`, unioning across side-by-side
    // SemVer versions of the same crate name.
    let preconfigured_pkgs: BTreeSet<String> = cfg.features.keys().cloned().collect();
    for (_, node) in graph.nodes() {
        if !node.active_features.is_empty() && !preconfigured_pkgs.contains(&node.id.name) {
            cfg.features
                .entry(node.id.name.clone())
                .or_default()
                .extend(node.active_features.iter().cloned());
        }
    }

    if let Some(platform) = &args.platform {
        cfg.platform = platform.clone();
        match platform.as_str() {
            "linux" => {
                let current_arches = cfg.arches.clone();
                cfg.set_arches(current_arches);
            }
            "windows" => {
                cfg.target_cfg
                    .insert("target_os".to_string(), "windows".to_string());
                cfg.target_cfg
                    .insert("target_family".to_string(), "windows".to_string());
                for key in ["target", "target_env", "target_vendor"] {
                    cfg.target_cfg.remove(key);
                }
            }
            other => {
                cfg.target_cfg
                    .insert("target_os".to_string(), other.to_string());
                for key in ["target_family", "target", "target_env", "target_vendor"] {
                    cfg.target_cfg.remove(key);
                }
            }
        }
    }

    if !args.arches.is_empty() {
        cfg.set_arches(args.arches.iter().cloned().collect());
    }

    if !args.features.is_empty() {
        let mut overrides: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let root_names: BTreeSet<String> = graph.roots().iter().map(|r| r.name.clone()).collect();
        for spec in &args.features {
            if let Some((pkg, feat)) = spec.split_once('/') {
                overrides
                    .entry(pkg.to_string())
                    .or_default()
                    .insert(feat.to_string());
            } else if !root_names.is_empty() {
                for rname in &root_names {
                    overrides
                        .entry(rname.clone())
                        .or_default()
                        .insert(spec.clone());
                }
            } else {
                for (id, _) in graph.nodes() {
                    overrides
                        .entry(id.name.clone())
                        .or_default()
                        .insert(spec.clone());
                }
            }
        }
        for (pkg, feats) in overrides {
            cfg.features.insert(pkg, feats);
        }
    }

    if !args.build_profiles.is_empty() {
        cfg.build_profiles = args.build_profiles.iter().cloned().collect();
    }
    if let Some(series) = &args.series {
        cfg.series = Some(series.clone());
    }
    for (k, v) in &args.env {
        cfg.env.insert(k.clone(), v.clone());
    }

    Some(Evaluator::new(cfg))
}

fn render_why(
    graph: &DependencyGraph,
    matching_edges: &[&Edge],
    args: &PrintArgs,
    query: &str,
    json: bool,
) -> Result<String, serde_json::Error> {
    let mut incoming: BTreeMap<&PackageId, Vec<&Edge>> = BTreeMap::new();
    for &edge in matching_edges {
        if let Some(to) = &edge.to {
            incoming.entry(to).or_default().push(edge);
        }
    }
    for edges in incoming.values_mut() {
        edges.sort_by_cached_key(|e| {
            (
                e.from.clone(),
                e.requirement.kind.as_str(),
                e.requirement.name.clone(),
                e.predicate.canonical_text(),
            )
        });
    }

    let root_set: BTreeSet<&PackageId> = graph.roots().iter().collect();
    let root_names: BTreeSet<&str> = graph.roots().iter().map(|r| r.name.as_str()).collect();
    let nodes_by_id: BTreeMap<&PackageId, (&PackageId, &robigus::Node)> =
        graph.nodes().map(|(id, node)| (id, (id, node))).collect();

    let mut matched_nodes: BTreeSet<&PackageId> = BTreeSet::new();
    for (&id, &(_, node)) in &nodes_by_id {
        if args.status.is_some_and(|st| node.status != st) {
            continue;
        }
        if node_matches_query(id, query) {
            matched_nodes.insert(id);
        }
    }
    // Also match `<kind>:<name>` against resolved edges' requirements.
    for &edge in matching_edges {
        if let Some(to_id) = &edge.to
            && requirement_matches_query(&edge.requirement, query)
            && let Some(&(canonical_to, node)) = nodes_by_id.get(to_id)
            && args.status.is_none_or(|st| node.status == st)
        {
            matched_nodes.insert(canonical_to);
        }
    }

    let mut chains: Vec<WhyChain> = Vec::new();
    let mut visits: usize = 0;
    let mut truncated = false;

    // 1. Reverse walk from matched resolved package nodes.
    for &target_id in &matched_nodes {
        if chains.len() >= MAX_WHY_CHAINS || visits >= MAX_WHY_VISITS {
            truncated = true;
            break;
        }
        if root_set.contains(target_id) {
            chains.push(WhyChain {
                root: Some(target_id.clone()),
                hops: Vec::new(),
                predicate: Predicate::TRUE,
                expanded_clauses: vec![Predicate::TRUE],
                required_features: Vec::new(),
                root_features: Vec::new(),
            });
        }
        if args.depth != Some(0) {
            let mut visited = BTreeSet::from([target_id]);
            let mut rev_hops: Vec<&Edge> = Vec::new();
            walk_reverse_chains(
                target_id,
                &incoming,
                &root_set,
                &root_names,
                args.depth,
                &mut visited,
                &mut rev_hops,
                &mut visits,
                &mut truncated,
                &mut chains,
            );
        }
    }

    // 2. Reverse walk from matched unresolved requirement edges (`to = None`).
    let mut unresolved_targets: Vec<&Edge> = matching_edges
        .iter()
        .copied()
        .filter(|e| e.to.is_none() && requirement_matches_query(&e.requirement, query))
        .collect();
    unresolved_targets.sort_by_cached_key(|e| {
        (
            e.from.clone(),
            e.requirement.kind.as_str(),
            e.requirement.name.clone(),
            e.predicate.canonical_text(),
        )
    });

    for u_edge in unresolved_targets {
        if chains.len() >= MAX_WHY_CHAINS || visits >= MAX_WHY_VISITS {
            truncated = true;
            break;
        }
        if args.depth == Some(0) {
            continue;
        }
        let Some(&(from_id, from_node)) = nodes_by_id.get(&u_edge.from) else {
            continue;
        };
        if args.status.is_some_and(|st| from_node.status != st) {
            continue;
        }
        let mut visited = BTreeSet::from([from_id]);
        let mut rev_hops = vec![u_edge];
        if root_set.contains(from_id) {
            if let Some(chain) = build_why_chain(&rev_hops, &root_set, &root_names) {
                if chains.len() < MAX_WHY_CHAINS {
                    chains.push(chain);
                } else {
                    truncated = true;
                }
            }
            if incoming.get(from_id).is_some_and(|edges| !edges.is_empty())
                && args.depth.is_none_or(|limit| limit > 1)
            {
                walk_reverse_chains(
                    from_id,
                    &incoming,
                    &root_set,
                    &root_names,
                    args.depth,
                    &mut visited,
                    &mut rev_hops,
                    &mut visits,
                    &mut truncated,
                    &mut chains,
                );
            }
        } else {
            walk_reverse_chains(
                from_id,
                &incoming,
                &root_set,
                &root_names,
                args.depth,
                &mut visited,
                &mut rev_hops,
                &mut visits,
                &mut truncated,
                &mut chains,
            );
        }
    }

    chains.sort_by_cached_key(why_chain_key);
    chains.dedup();

    let view = WhyView {
        query,
        chains,
        truncated,
    };
    if json {
        serde_json::to_string_pretty(&view)
    } else {
        Ok(render_why_text(&view))
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_reverse_chains<'a>(
    current: &'a PackageId,
    incoming: &BTreeMap<&'a PackageId, Vec<&'a Edge>>,
    root_set: &BTreeSet<&'a PackageId>,
    root_names: &BTreeSet<&'a str>,
    max_depth: Option<usize>,
    visited: &mut BTreeSet<&'a PackageId>,
    rev_hops: &mut Vec<&'a Edge>,
    visits: &mut usize,
    truncated: &mut bool,
    out: &mut Vec<WhyChain>,
) {
    if out.len() >= MAX_WHY_CHAINS || *visits >= MAX_WHY_VISITS {
        *truncated = true;
        return;
    }
    let Some(in_edges) = incoming.get(current) else {
        if !rev_hops.is_empty()
            && let Some(chain) = build_why_chain(rev_hops, root_set, root_names)
        {
            if out.len() < MAX_WHY_CHAINS {
                out.push(chain);
            } else {
                *truncated = true;
            }
        }
        return;
    };
    if in_edges.is_empty() {
        if !rev_hops.is_empty()
            && let Some(chain) = build_why_chain(rev_hops, root_set, root_names)
        {
            if out.len() < MAX_WHY_CHAINS {
                out.push(chain);
            } else {
                *truncated = true;
            }
        }
        return;
    }

    let mut progressed = false;
    let mut hit_depth_cap = false;
    for &edge in in_edges {
        if out.len() >= MAX_WHY_CHAINS || *visits >= MAX_WHY_VISITS {
            *truncated = true;
            return;
        }
        *visits += 1;
        if max_depth.is_some_and(|limit| rev_hops.len() >= limit) {
            hit_depth_cap = true;
            continue;
        }
        let parent = &edge.from;
        if visited.contains(parent) {
            continue;
        }
        progressed = true;
        visited.insert(parent);
        rev_hops.push(edge);

        if root_set.contains(parent) {
            if let Some(chain) = build_why_chain(rev_hops, root_set, root_names) {
                if out.len() < MAX_WHY_CHAINS {
                    out.push(chain);
                } else {
                    *truncated = true;
                }
            }
            if incoming.get(parent).is_some_and(|edges| !edges.is_empty()) {
                walk_reverse_chains(
                    parent, incoming, root_set, root_names, max_depth, visited, rev_hops, visits,
                    truncated, out,
                );
            }
        } else {
            walk_reverse_chains(
                parent, incoming, root_set, root_names, max_depth, visited, rev_hops, visits,
                truncated, out,
            );
        }

        rev_hops.pop();
        visited.remove(parent);
    }

    // Only emit a truncated chain when `--depth` stopped further reverse
    // traversal; when all incoming edges were skipped as cycle back-edges,
    // `current` is part of an already-visited cycle, not an independent origin.
    if !progressed
        && hit_depth_cap
        && !rev_hops.is_empty()
        && !root_set.contains(current)
        && let Some(chain) = build_why_chain(rev_hops, root_set, root_names)
    {
        if out.len() < MAX_WHY_CHAINS {
            out.push(chain);
        } else {
            *truncated = true;
        }
    }
}

fn build_why_chain(
    rev_hops: &[&Edge],
    root_set: &BTreeSet<&PackageId>,
    root_names: &BTreeSet<&str>,
) -> Option<WhyChain> {
    let any_literal_false = rev_hops
        .iter()
        .any(|edge| edge.predicate.canonicalized() == Predicate::FALSE);
    let mut hops = Vec::with_capacity(rev_hops.len());
    let mut qualified_preds = Vec::with_capacity(rev_hops.len());
    for &edge in rev_hops.iter().rev() {
        let qpred = qualify_predicate(&edge.predicate, &edge.from.name).canonicalized();
        qualified_preds.push(qpred.clone());
        hops.push(WhyHop {
            from: edge.from.clone(),
            to: edge.to.clone(),
            requirement: edge.requirement.clone(),
            kinds: edge.kinds.clone(),
            predicate: edge.predicate.clone(),
            qualified_predicate: qpred,
            llm_only: edge.is_llm_only(),
        });
    }

    let root = hops
        .first()
        .and_then(|first| root_set.get(&first.from).map(|r| (*r).clone()));

    let combined = if qualified_preds.is_empty() {
        Predicate::TRUE
    } else {
        Predicate::and(qualified_preds).canonicalized()
    };

    let dnf_result = combined.dnf(DEFAULT_DNF_TERM_CAP);
    if !any_literal_false && matches!(dnf_result, Ok(Predicate::FALSE)) {
        return None;
    }

    let expanded_clauses = if predicate_contains_feature(&combined) {
        match dnf_result {
            Ok(Predicate::Or(disjuncts)) => {
                let mut clauses: Vec<Predicate> =
                    disjuncts.into_iter().map(|d| d.canonicalized()).collect();
                clauses.sort_by_cached_key(Predicate::canonical_text);
                clauses.dedup();
                clauses
            }
            Ok(single) => vec![single.canonicalized()],
            Err(_) => vec![combined.clone()],
        }
    } else {
        vec![combined.clone()]
    };

    let mut required_set = BTreeSet::new();
    let mut root_feat_set = BTreeSet::new();
    let mut required_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for clause in &expanded_clauses {
        collect_positive_features(
            clause,
            root_names,
            &mut required_set,
            &mut root_feat_set,
            &mut required_by_pkg,
        );
    }

    // Propagate downstream `feature("<to>/<dst_feat>")` requirements backward
    // across hops (`rev_hops` runs from leaf-ward edge to root-ward edge) using
    // recorded Cargo feature-forwarding rules (`<src_feat> -> <dep>[?]/<dst_feat>`).
    for &edge in rev_hops {
        let to_pkg = edge
            .to
            .as_ref()
            .map(|id| id.name.as_str())
            .unwrap_or(edge.requirement.name.as_str());
        let Some(needed_on_to) = required_by_pkg.get(to_pkg).cloned() else {
            continue;
        };
        let fwd = parse_feature_forwarding(edge);
        if fwd.is_empty() {
            continue;
        }
        for dst_feat in needed_on_to {
            if let Some(src_feats) = fwd.get(&dst_feat) {
                for src_feat in src_feats {
                    required_by_pkg
                        .entry(edge.from.name.clone())
                        .or_default()
                        .insert(src_feat.clone());
                    let qualified = format!("{}/{src_feat}", edge.from.name);
                    if root_names.contains(edge.from.name.as_str()) {
                        root_feat_set.insert(qualified.clone());
                    }
                    required_set.insert(qualified);
                }
            }
        }
    }

    Some(WhyChain {
        root,
        hops,
        predicate: combined,
        expanded_clauses,
        required_features: required_set.into_iter().collect(),
        root_features: root_feat_set.into_iter().collect(),
    })
}

fn parse_feature_forwarding(edge: &Edge) -> BTreeMap<String, BTreeSet<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for ev in &edge.evidence {
        let Some(detail) = &ev.detail else {
            continue;
        };
        let Some((_, tail)) = detail.split_once("feature forwarding:") else {
            continue;
        };
        let rules = tail.split(';').next().unwrap_or(tail);
        for item in rules.split(',') {
            let Some((src_raw, rhs_raw)) = item.trim().split_once("->") else {
                continue;
            };
            let src_feat = src_raw.trim();
            if src_feat.is_empty() {
                continue;
            }
            if let Ok(FeatureExpr::DepFeature { feature, .. }) = FeatureExpr::parse(rhs_raw.trim())
            {
                map.entry(feature).or_default().insert(src_feat.to_string());
            }
        }
    }
    map
}

fn qualify_predicate(predicate: &Predicate, pkg_name: &str) -> Predicate {
    match predicate {
        Predicate::And(ops) => {
            Predicate::And(ops.iter().map(|p| qualify_predicate(p, pkg_name)).collect())
        }
        Predicate::Or(ops) => {
            Predicate::Or(ops.iter().map(|p| qualify_predicate(p, pkg_name)).collect())
        }
        Predicate::Not(inner) => Predicate::Not(Box::new(qualify_predicate(inner, pkg_name))),
        Predicate::Atom(Atom::Feature {
            package: None,
            name,
        }) => Predicate::qualified_feature(pkg_name, name.clone()),
        Predicate::Atom(other) => Predicate::Atom(other.clone()),
    }
}

fn predicate_contains_feature(predicate: &Predicate) -> bool {
    match predicate {
        Predicate::And(ops) | Predicate::Or(ops) => ops.iter().any(predicate_contains_feature),
        Predicate::Not(inner) => predicate_contains_feature(inner),
        Predicate::Atom(Atom::Feature { .. }) => true,
        Predicate::Atom(_) => false,
    }
}

fn collect_positive_features(
    predicate: &Predicate,
    root_names: &BTreeSet<&str>,
    required: &mut BTreeSet<String>,
    root_feats: &mut BTreeSet<String>,
    by_pkg: &mut BTreeMap<String, BTreeSet<String>>,
) {
    match predicate {
        Predicate::And(ops) | Predicate::Or(ops) => {
            for op in ops {
                collect_positive_features(op, root_names, required, root_feats, by_pkg);
            }
        }
        Predicate::Not(_) => {}
        Predicate::Atom(Atom::Feature { package, name }) => {
            let formatted = match package {
                Some(pkg) => {
                    by_pkg.entry(pkg.clone()).or_default().insert(name.clone());
                    let q = format!("{pkg}/{name}");
                    if root_names.contains(pkg.as_str()) {
                        root_feats.insert(q.clone());
                    }
                    q
                }
                None => name.clone(),
            };
            required.insert(formatted);
        }
        Predicate::Atom(_) => {}
    }
}

fn node_matches_query(id: &PackageId, query: &str) -> bool {
    id.name == query || format!("{}@{}", id.name, id.version) == query || id.to_string() == query
}

fn requirement_matches_query(req: &Requirement, query: &str) -> bool {
    req.name == query || format!("{}:{}", req.kind.as_str(), req.name) == query
}

type WhyHopKey = (PackageId, Option<PackageId>, String);
type WhyChainKey = (Option<PackageId>, Vec<WhyHopKey>, String);

fn why_chain_key(chain: &WhyChain) -> WhyChainKey {
    let hops = chain
        .hops
        .iter()
        .map(|h| {
            (
                h.from.clone(),
                h.to.clone(),
                format!(
                    "{}:{}:{}",
                    h.requirement.kind.as_str(),
                    h.requirement.name,
                    h.predicate.canonical_text()
                ),
            )
        })
        .collect();
    (chain.root.clone(), hops, chain.predicate.canonical_text())
}

fn render_why_text(view: &WhyView<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Why {:?}:", view.query);
    if view.chains.is_empty() {
        let _ = writeln!(out, "  (no matching dependency paths)");
    } else {
        for (idx, chain) in view.chains.iter().enumerate() {
            let origin = chain
                .root
                .as_ref()
                .map_or_else(|| "orphan".to_string(), |r| format!("root {r}"));
            let _ = writeln!(out, "  Chain {} ({origin}):", idx + 1);
            if chain.hops.is_empty() {
                let _ = writeln!(out, "    (queried package is itself a root)");
                continue;
            }
            for hop in &chain.hops {
                let dest = hop.to.as_ref().map_or_else(
                    || {
                        format!(
                            "unresolved {}:{}",
                            hop.requirement.kind.as_str(),
                            hop.requirement.name
                        )
                    },
                    ToString::to_string,
                );
                let kinds = hop
                    .kinds
                    .iter()
                    .map(|k| match k {
                        DependencyKind::Normal => "normal",
                        DependencyKind::Build => "build",
                        DependencyKind::Development => "development",
                        DependencyKind::Runtime => "runtime",
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                let llm_flag = if hop.llm_only { " [llm-only]" } else { "" };
                let _ = writeln!(
                    out,
                    "    {} -> {dest} kinds=[{kinds}] predicate={}{llm_flag}",
                    hop.from, hop.qualified_predicate
                );
            }
            let _ = writeln!(out, "    condition: {}", chain.predicate);
            if chain.expanded_clauses.len() > 1 {
                let _ = writeln!(out, "    expanded clauses:");
                for clause in &chain.expanded_clauses {
                    let _ = writeln!(out, "      - {clause}");
                }
            }
            if !chain.root_features.is_empty() {
                let _ = writeln!(out, "    root features: {}", chain.root_features.join(", "));
            }
            if !chain.required_features.is_empty() {
                let _ = writeln!(
                    out,
                    "    feature activations: {}",
                    chain.required_features.join(", ")
                );
            }
        }
    }
    if view.truncated {
        let _ = writeln!(
            out,
            "  (truncated: traversal reached provenance search limit)"
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, Parser};
    use robigus::{
        EvidenceMethod, Node, RequirementKind, SourceId, SourceKind,
        model::{Ecosystem, GitReference, PackageVersion},
    };
    use serde_json::Value;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        print: PrintArgs,
    }

    fn id(name: &str) -> PackageId {
        PackageId {
            name: name.into(),
            version: PackageVersion::Opaque("1".into()),
            ecosystem: Ecosystem::Generic,
            source_id: SourceId {
                kind: SourceKind::Path { path: name.into() },
                precise: None,
            },
        }
    }

    fn edge(from: &str, to: Option<&str>, name: &str, kinds: &[DependencyKind]) -> Edge {
        Edge {
            from: id(from),
            to: to.map(id),
            requirement: Requirement {
                kind: RequirementKind::Generic,
                name: name.into(),
                version_req: None,
            },
            kinds: kinds.iter().copied().collect(),
            predicate: Predicate::TRUE,
            confidence: Confidence::MAX,
            evidence: Vec::new(),
        }
    }

    fn fixture(reverse: bool) -> DependencyGraph {
        use DependencyKind::{Build, Normal};
        let mut graph = DependencyGraph::new();
        for (name, status) in [
            ("hidden-root", AnalysisStatus::Started),
            ("hidden-mid", AnalysisStatus::NotStarted),
            ("visible-leaf", AnalysisStatus::Complete),
            ("orphan", AnalysisStatus::Complete),
            ("disconnected-a", AnalysisStatus::Error),
            ("disconnected-b", AnalysisStatus::Error),
        ] {
            let mut node = Node::new(id(name));
            node.status = status;
            graph.add_node(node);
        }
        graph.add_root(id("hidden-root"));
        let mut edges = vec![
            edge("hidden-root", Some("hidden-mid"), "middle", &[Normal]),
            edge("hidden-mid", Some("visible-leaf"), "via-middle", &[Normal]),
            edge("hidden-root", Some("visible-leaf"), "via-build", &[Build]),
            edge("visible-leaf", Some("hidden-mid"), "back", &[Normal]),
            edge(
                "visible-leaf",
                Some("visible-leaf"),
                "self",
                &[Normal, Build],
            ),
            edge("hidden-root", None, "missing-root", &[Normal]),
            edge("hidden-mid", None, "missing-middle", &[Normal]),
            edge("visible-leaf", None, "missing-leaf", &[Normal]),
            edge(
                "disconnected-a",
                Some("disconnected-b"),
                "disc-b",
                &[Normal],
            ),
            edge(
                "disconnected-b",
                Some("disconnected-a"),
                "disc-a",
                &[Normal],
            ),
        ];
        // Merging the same edge in opposite discovery orders changes the
        // underlying evidence order, but must not change the rendered view.
        for detail in ["first", "second"] {
            let mut discovered = edge("hidden-root", Some("hidden-mid"), "middle", &[Normal]);
            discovered.evidence.push(Evidence {
                method: EvidenceMethod::Manifest,
                confidence: Confidence::new(80),
                location: None,
                detail: Some(detail.into()),
            });
            edges.push(discovered);
        }
        if reverse {
            edges.reverse();
        }
        for edge in edges {
            graph.add_edge(edge);
        }
        graph
    }

    fn document(graph: &DependencyGraph, args: &PrintArgs) -> Value {
        serde_json::from_str(&render(graph, args, true).unwrap()).unwrap()
    }

    fn nodes(document: &Value) -> Vec<&str> {
        document["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["id"]["name"].as_str().unwrap())
            .collect()
    }

    fn requirements(document: &Value) -> Vec<&str> {
        document["edges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| edge["requirement"]["name"].as_str().unwrap())
            .collect()
    }

    fn node<'a>(document: &'a Value, name: &str) -> &'a Value {
        document["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|node| node["id"]["name"] == name)
            .unwrap()
    }

    #[test]
    fn depth_uses_shortest_paths_over_matching_edges() {
        let graph = fixture(false);
        let args = PrintArgs {
            kind: Some(DependencyKind::Normal),
            depth: Some(1),
            ..Default::default()
        };
        let doc = document(&graph, &args);
        assert_eq!(nodes(&doc), vec!["hidden-mid", "hidden-root"]);
        assert_eq!(node(&doc, "hidden-root")["depth"], 0);
        assert_eq!(node(&doc, "hidden-mid")["depth"], 1);
        assert_eq!(requirements(&doc), vec!["missing-root", "middle"]);
        assert!(
            doc["edges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edge| edge["to"].is_null())
        );

        let doc = document(
            &graph,
            &PrintArgs {
                depth: Some(1),
                ..Default::default()
            },
        );
        assert_eq!(node(&doc, "visible-leaf")["depth"], 1);
        // All edges between visible nodes survive, including cross edges and
        // the self-loop at the depth boundary, not just BFS tree edges.
        for name in [
            "middle",
            "via-build",
            "via-middle",
            "back",
            "self",
            "missing-root",
        ] {
            assert!(requirements(&doc).contains(&name), "missing {name}");
        }
        assert!(!requirements(&doc).contains(&"missing-middle"));
        assert!(!requirements(&doc).contains(&"missing-leaf"));
    }

    #[test]
    fn status_filters_only_the_view_without_leaking_hidden_endpoints() {
        let graph = fixture(false);
        let args = PrintArgs {
            kind: Some(DependencyKind::Normal),
            depth: Some(2),
            status: Some(AnalysisStatus::Complete),
            ..Default::default()
        };
        let json = render(&graph, &args, true).unwrap();
        let doc: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(nodes(&doc), vec!["visible-leaf"]);
        assert!(doc["roots"].as_array().unwrap().is_empty());
        assert_eq!(node(&doc, "visible-leaf")["depth"], 2);
        assert_eq!(requirements(&doc), vec!["self"]);
        for output in [json, render(&graph, &args, false).unwrap()] {
            assert!(!output.contains("hidden-root"));
            assert!(!output.contains("hidden-mid"));
            assert!(!output.contains("missing-leaf"));
        }
    }

    #[test]
    fn no_depth_shows_orphans_and_disconnected_cycles() {
        let graph = fixture(false);
        let args = PrintArgs {
            kind: Some(DependencyKind::Normal),
            ..Default::default()
        };
        let doc = document(&graph, &args);
        assert_eq!(nodes(&doc).len(), 6);
        assert_eq!(node(&doc, "visible-leaf")["depth"], 2);
        assert!(node(&doc, "orphan")["depth"].is_null());
        assert_eq!(node(&doc, "orphan")["orphan"], true);
        assert!(node(&doc, "disconnected-a")["depth"].is_null());
        assert_eq!(node(&doc, "disconnected-a")["orphan"], false);
        for name in [
            "missing-root",
            "missing-middle",
            "missing-leaf",
            "disc-a",
            "disc-b",
        ] {
            assert!(requirements(&doc).contains(&name), "missing {name}");
        }
        assert!(!requirements(&doc).contains(&"via-build"));
        let text = render(&graph, &args, false).unwrap();
        assert!(text.contains("unreachable orphan"));
        assert!(text.contains("unresolved"));
    }

    #[test]
    fn multiple_roots_zero_depth_and_kind_sets() {
        let mut graph = fixture(false);
        graph.add_root(id("visible-leaf"));
        let doc = document(
            &graph,
            &PrintArgs {
                kind: Some(DependencyKind::Build),
                depth: Some(0),
                ..Default::default()
            },
        );
        assert_eq!(nodes(&doc), vec!["hidden-root", "visible-leaf"]);
        assert_eq!(doc["roots"].as_array().unwrap().len(), 2);
        assert_eq!(node(&doc, "visible-leaf")["depth"], 0);
        assert_eq!(requirements(&doc), vec!["via-build", "self"]);
    }

    #[test]
    fn no_roots_and_missing_root_nodes_are_handled() {
        let mut graph = DependencyGraph::new();
        graph.add_node(Node::new(id("alone")));
        graph.add_root(id("missing"));
        let doc = document(&graph, &PrintArgs::default());
        assert_eq!(nodes(&doc), vec!["alone"]);
        assert!(doc["roots"].as_array().unwrap().is_empty());
        assert_eq!(node(&doc, "alone")["orphan"], true);
        assert!(node(&doc, "alone")["depth"].is_null());
        let doc = document(
            &graph,
            &PrintArgs {
                depth: Some(0),
                ..Default::default()
            },
        );
        assert!(nodes(&doc).is_empty());
    }

    #[test]
    fn edge_endpoints_use_the_displayed_node_identity() {
        let mut canonical = id("git-package");
        canonical.source_id = SourceId {
            kind: SourceKind::Git {
                url: "https://example.com/repository".parse().unwrap(),
                reference: GitReference::Branch("main".into()),
            },
            precise: Some("commit".into()),
        };
        let mut alternate = canonical.clone();
        if let SourceKind::Git { reference, .. } = &mut alternate.source_id.kind {
            *reference = GitReference::Tag("release".into());
        }
        assert_eq!(canonical, alternate);

        let mut graph = DependencyGraph::new();
        graph.add_node(Node::new(canonical.clone()));
        graph.add_root(canonical);
        let mut link = edge("unused", None, "self", &[DependencyKind::Normal]);
        link.from = alternate.clone();
        link.to = Some(alternate);
        graph.add_edge(link);
        let doc = document(&graph, &PrintArgs::default());
        assert_eq!(doc["nodes"][0]["id"], doc["edges"][0]["from"]);
        assert_eq!(doc["nodes"][0]["id"], doc["edges"][0]["to"]);
    }

    #[test]
    fn output_is_independent_of_edge_insertion_order() {
        let first = fixture(false);
        let second = fixture(true);
        for json in [false, true] {
            assert_eq!(
                render(&first, &PrintArgs::default(), json).unwrap(),
                render(&second, &PrintArgs::default(), json).unwrap()
            );
        }
    }

    #[test]
    fn clap_validates_filters_and_describes_their_semantics() {
        for (kind, expected) in [
            ("normal", DependencyKind::Normal),
            ("build", DependencyKind::Build),
            ("development", DependencyKind::Development),
            ("runtime", DependencyKind::Runtime),
        ] {
            let parsed = TestCli::try_parse_from(["print", "--kind", kind]).unwrap();
            assert_eq!(parsed.print.kind, Some(expected));
        }
        for (status, expected) in [
            ("not-started", AnalysisStatus::NotStarted),
            ("started", AnalysisStatus::Started),
            ("complete", AnalysisStatus::Complete),
            ("error", AnalysisStatus::Error),
        ] {
            let parsed =
                TestCli::try_parse_from(["print", "--status", status, "--depth", "0"]).unwrap();
            assert_eq!(parsed.print.status, Some(expected));
            assert_eq!(parsed.print.depth, Some(0));
        }
        assert!(TestCli::try_parse_from(["print", "--kind", "other"]).is_err());
        assert!(TestCli::try_parse_from(["print", "--status", "Not_Started"]).is_err());
        assert!(TestCli::try_parse_from(["print", "--depth", "-1"]).is_err());
        let help = TestCli::command().render_long_help().to_string();
        let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for word in [
            "matching edges",
            "unresolved",
            "traversal ignores status",
            "orphans",
        ] {
            assert!(help.contains(word), "missing {word} in {help}");
        }
    }

    #[test]
    fn predicate_filters_evaluate_arch_cfg_feature_profile_series_and_env() {
        use robigus::AnalysisMetadata;
        use ubuntu_info_rust::Architecture;

        let mut graph = DependencyGraph::new();
        let root = id("app");
        let x86_dep = id("x86-only");
        let feat_dep = id("opt-serde");
        let test_dep = id("test-helper");
        let clang_dep = id("clang-tool");
        let noble_dep = id("noble-lib");

        graph.add_root(root.clone());
        for pkg in [
            &root, &x86_dep, &feat_dep, &test_dep, &clang_dep, &noble_dep,
        ] {
            let mut n = Node::new(pkg.clone());
            n.status = AnalysisStatus::Complete;
            graph.add_node(n);
        }

        let mut e_arch = edge(
            "app",
            Some("x86-only"),
            "x86-only",
            &[DependencyKind::Normal],
        );
        e_arch.predicate = Predicate::parse(r#"cfg("target_arch" = "x86_64")"#).unwrap();
        graph.add_edge(e_arch);

        let mut e_feat = edge(
            "app",
            Some("opt-serde"),
            "opt-serde",
            &[DependencyKind::Normal],
        );
        e_feat.predicate = Predicate::parse(r#"feature("json")"#).unwrap();
        graph.add_edge(e_feat);

        let mut e_prof = edge(
            "app",
            Some("test-helper"),
            "test-helper",
            &[DependencyKind::Development],
        );
        e_prof.predicate = Predicate::parse(r#"!build-profile("nocheck")"#).unwrap();
        graph.add_edge(e_prof);

        let mut e_env = edge(
            "app",
            Some("clang-tool"),
            "clang-tool",
            &[DependencyKind::Build],
        );
        e_env.predicate = Predicate::parse(r#"env("CC" = "clang")"#).unwrap();
        graph.add_edge(e_env);

        let mut e_series = edge(
            "app",
            Some("noble-lib"),
            "noble-lib",
            &[DependencyKind::Normal],
        );
        e_series.predicate = Predicate::parse(r#"series("noble")"#).unwrap();
        graph.add_edge(e_series);

        let analysis = Analysis {
            metadata: AnalysisMetadata {
                robigus_version: "0.1.0".into(),
                project_name: "app".into(),
                project_version: "1".into(),
                source_kind: "path".into(),
                source_uri: "app".into(),
                source_digest: "abc".into(),
                configuration: Configuration::default_analysis(),
                toolchain: BTreeMap::new(),
                network_mode: "offline".into(),
                sandbox_mode: "offline".into(),
                options: serde_json::json!({}),
                created_at: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
            },
            graph,
        };

        // 1. `--arch amd64 --depth 1` (no features, no nocheck, no CC=clang, no series):
        //    `x86-only` and `test-helper` match; `opt-serde`, `clang-tool`, `noble-lib` do not!
        let amd64_args = PrintArgs {
            arches: vec![MachineArch::Ubuntu(Architecture::Amd64)],
            depth: Some(1),
            ..PrintArgs::default()
        };
        let doc: Value =
            serde_json::from_str(&render_analysis(&analysis, None, &amd64_args, true).unwrap())
                .unwrap();
        assert_eq!(nodes(&doc), vec!["app", "test-helper", "x86-only"]);

        // 2. `--arch arm64 --feature json --build-profile nocheck --env CC=clang --series noble --depth 1`:
        //    `x86-only` and `test-helper` disappear; `opt-serde`, `clang-tool`, `noble-lib` appear!
        let arm64_args = PrintArgs {
            arches: vec![MachineArch::Ubuntu(Architecture::Arm64)],
            features: vec!["json".into()],
            build_profiles: vec!["nocheck".into()],
            env: vec![("CC".into(), "clang".into())],
            series: Some("noble".into()),
            depth: Some(1),
            ..PrintArgs::default()
        };
        let doc2: Value =
            serde_json::from_str(&render_analysis(&analysis, None, &arm64_args, true).unwrap())
                .unwrap();
        assert_eq!(
            nodes(&doc2),
            vec!["app", "clang-tool", "noble-lib", "opt-serde"]
        );

        // 3. Explicit `--config` override evaluates predicates even with empty CLI filter flags.
        let mut cfg_override = Configuration::for_arch(MachineArch::Ubuntu(Architecture::Arm64));
        cfg_override
            .features
            .insert("app".into(), BTreeSet::from(["json".into()]));
        let doc3: Value = serde_json::from_str(
            &render_analysis(
                &analysis,
                Some(&cfg_override),
                &PrintArgs {
                    depth: Some(1),
                    ..PrintArgs::default()
                },
                true,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(nodes(&doc3), vec!["app", "opt-serde", "test-helper"]);
    }

    #[test]
    fn why_reverse_walk_expands_feature_clauses_and_handles_cycles() {
        let mut graph = DependencyGraph::new();
        let app = id("app");
        let codec = id("codec");
        let helper = id("helper");
        graph.add_root(app.clone());
        for pkg in [&app, &codec, &helper] {
            let mut n = Node::new(pkg.clone());
            n.status = AnalysisStatus::Complete;
            graph.add_node(n);
        }

        // `app -> codec` enabled by `default` OR `video`.
        let mut e1 = edge("app", Some("codec"), "codec", &[DependencyKind::Normal]);
        e1.predicate = Predicate::parse(r#"feature("default") || feature("video")"#).unwrap();
        graph.add_edge(e1);

        // Legal cycle `codec <-> helper` must not infinite-loop `--why`.
        let e_cyc1 = edge(
            "codec",
            Some("helper"),
            "helper",
            &[DependencyKind::Development],
        );
        let e_cyc2 = edge("helper", Some("codec"), "codec", &[DependencyKind::Normal]);
        graph.add_edge(e_cyc1);
        graph.add_edge(e_cyc2);

        // Unresolved native tool requirement `tool:nasm` on `codec` behind `feature("asm") && arch("amd64")`.
        let mut e_nasm = Edge {
            from: codec.clone(),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::Tool,
                name: "nasm".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Build]),
            predicate: Predicate::parse(r#"feature("asm") && arch("amd64")"#).unwrap(),
            confidence: Confidence::new(50),
            evidence: Vec::new(),
        };
        graph.add_edge(e_nasm.clone());
        e_nasm.requirement.name = "other".into();
        let _ = e_nasm;

        let why_args = PrintArgs {
            why: Some("nasm".into()),
            ..PrintArgs::default()
        };
        let text = render(&graph, &why_args, false).unwrap();
        assert!(text.contains("Why \"nasm\":"));
        assert!(text.contains("app/default"), "{text}");
        assert!(text.contains("app/video"), "{text}");
        assert!(text.contains("codec/asm"), "{text}");
        assert!(text.contains("expanded clauses:"), "{text}");

        let json_doc: Value =
            serde_json::from_str(&render(&graph, &why_args, true).unwrap()).unwrap();
        assert_eq!(json_doc["query"], "nasm");
        let chains = json_doc["chains"].as_array().unwrap();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0]["expanded_clauses"].as_array().unwrap().len(), 2);
        assert_eq!(
            chains[0]["root_features"],
            serde_json::json!(["app/default", "app/video"])
        );
        assert_eq!(
            chains[0]["required_features"],
            serde_json::json!(["app/default", "app/video", "codec/asm"])
        );
        assert_eq!(json_doc["truncated"], false);
    }

    #[test]
    fn why_reverse_walk_bounds_work_on_dense_cyclic_clique() {
        // Complete directed graph of 12 nodes with NO root: every DFS branch
        // dead-ends on cycle back-edges and emits 0 chains. Without a visit
        // budget (`MAX_WHY_VISITS`), enumerating simple paths in K_12 would
        // take ~12! (~479M) steps; with the budget it finishes immediately.
        let mut graph = DependencyGraph::new();
        let names: Vec<String> = (0..12).map(|i| format!("c{i:02}")).collect();
        for name in &names {
            let mut n = Node::new(id(name));
            n.status = AnalysisStatus::Complete;
            graph.add_node(n);
        }
        for from in &names {
            for to in &names {
                if from != to {
                    graph.add_edge(edge(from, Some(to), to, &[DependencyKind::Normal]));
                }
            }
        }
        graph.add_edge(Edge {
            from: id(&names[0]),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::Tool,
                name: "needle".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Build]),
            predicate: Predicate::TRUE,
            confidence: Confidence::new(50),
            evidence: Vec::new(),
        });

        let args = PrintArgs {
            why: Some("needle".into()),
            ..PrintArgs::default()
        };
        let doc: Value = serde_json::from_str(&render(&graph, &args, true).unwrap()).unwrap();
        assert_eq!(doc["truncated"], true);
        let text = render(&graph, &args, false).unwrap();
        assert!(text.contains("truncated"), "{text}");
    }

    #[test]
    fn why_propagates_cross_package_feature_forwarding_and_omits_contradictions() {
        use robigus::EvidenceMethod;

        let mut graph = DependencyGraph::new();
        for name in ["app", "mid", "codec", "contra"] {
            let mut n = Node::new(id(name));
            n.status = AnalysisStatus::Complete;
            graph.add_node(n);
        }
        graph.add_root(id("app"));

        // `app -> mid` (unconditional dep) forwards `hw -> mid/accel` and `full -> mid/accel`.
        let mut e_app_mid = edge("app", Some("mid"), "mid", &[DependencyKind::Normal]);
        e_app_mid.evidence = vec![Evidence {
            method: EvidenceMethod::Manifest,
            confidence: Confidence::new(75),
            location: None,
            detail: Some("feature forwarding: hw -> mid/accel, full -> mid?/accel".into()),
        }];
        graph.add_edge(e_app_mid);

        // `mid -> codec` forwards `accel -> codec/asm`.
        let mut e_mid_codec = edge("mid", Some("codec"), "codec", &[DependencyKind::Normal]);
        e_mid_codec.evidence = vec![Evidence {
            method: EvidenceMethod::Manifest,
            confidence: Confidence::new(75),
            location: None,
            detail: Some("feature forwarding: accel -> codec/asm".into()),
        }];
        graph.add_edge(e_mid_codec);

        // `codec -> unresolved(nasm)` gated on `feature("asm")`.
        graph.add_edge(Edge {
            from: id("codec"),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::Tool,
                name: "nasm".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Build]),
            predicate: Predicate::parse(r#"feature("asm")"#).unwrap(),
            confidence: Confidence::new(50),
            evidence: Vec::new(),
        });

        // Unsatisfiable contradictory path: `app -> contra` (`feature("x")`) ->
        // `unresolved(nasm)` (`!feature("app/x")`) must be omitted!
        let mut e_contra1 = edge("app", Some("contra"), "contra", &[DependencyKind::Normal]);
        e_contra1.predicate = Predicate::parse(r#"feature("x")"#).unwrap();
        graph.add_edge(e_contra1);
        graph.add_edge(Edge {
            from: id("contra"),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::Tool,
                name: "nasm".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Build]),
            predicate: Predicate::parse(r#"!feature("app/x")"#).unwrap(),
            confidence: Confidence::new(50),
            evidence: Vec::new(),
        });

        let doc: Value = serde_json::from_str(
            &render(
                &graph,
                &PrintArgs {
                    why: Some("nasm".into()),
                    ..PrintArgs::default()
                },
                true,
            )
            .unwrap(),
        )
        .unwrap();
        let chains = doc["chains"].as_array().unwrap();
        assert_eq!(
            chains.len(),
            1,
            "contradictory chain must be omitted: {chains:?}"
        );
        assert_eq!(
            chains[0]["root_features"],
            serde_json::json!(["app/full", "app/hw"])
        );
        assert_eq!(
            chains[0]["required_features"],
            serde_json::json!(["app/full", "app/hw", "codec/asm", "mid/accel"])
        );
    }

    #[test]
    fn why_walks_across_multiple_roots_and_emits_depth_one_unresolved_chains() {
        let mut graph = DependencyGraph::new();
        for name in ["cli-bin", "core-lib", "leaf-crate", "nonroot-mid"] {
            let mut n = Node::new(id(name));
            n.status = AnalysisStatus::Complete;
            graph.add_node(n);
        }
        graph.add_root(id("cli-bin"));
        graph.add_root(id("core-lib"));

        let mut e_roots = edge(
            "cli-bin",
            Some("core-lib"),
            "core-lib",
            &[DependencyKind::Normal],
        );
        e_roots.predicate = Predicate::parse(r#"feature("zlib-backend")"#).unwrap();
        graph.add_edge(e_roots);
        graph.add_edge(edge(
            "core-lib",
            Some("leaf-crate"),
            "leaf-crate",
            &[DependencyKind::Normal],
        ));
        graph.add_edge(Edge {
            from: id("core-lib"),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::PkgConfig,
                name: "zlib".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Build]),
            predicate: Predicate::TRUE,
            confidence: Confidence::new(50),
            evidence: Vec::new(),
        });

        // Both `(root core-lib)` AND `(root cli-bin -> core-lib)` chains must appear
        // for resolved `leaf-crate` and unresolved `zlib`.
        for query in ["leaf-crate", "zlib"] {
            let doc: Value = serde_json::from_str(
                &render(
                    &graph,
                    &PrintArgs {
                        why: Some(query.into()),
                        ..PrintArgs::default()
                    },
                    true,
                )
                .unwrap(),
            )
            .unwrap();
            let chains = doc["chains"].as_array().unwrap();
            assert_eq!(chains.len(), 2, "query={query}: {chains:?}");
            assert!(
                chains
                    .iter()
                    .any(|c| c["root_features"] == serde_json::json!(["cli-bin/zlib-backend"])),
                "missing multi-root chain for {query}: {chains:?}"
            );
        }

        // Non-root `nonroot-mid` with incoming edge from `cli-bin` and unresolved
        // `libssl`: `--why libssl --depth 1` must emit the 1-hop depth-capped chain.
        graph.add_edge(edge(
            "cli-bin",
            Some("nonroot-mid"),
            "nonroot-mid",
            &[DependencyKind::Normal],
        ));
        graph.add_edge(Edge {
            from: id("nonroot-mid"),
            to: None,
            requirement: Requirement {
                kind: RequirementKind::PkgConfig,
                name: "libssl".into(),
                version_req: None,
            },
            kinds: BTreeSet::from([DependencyKind::Build]),
            predicate: Predicate::TRUE,
            confidence: Confidence::new(50),
            evidence: Vec::new(),
        });
        let depth1_doc: Value = serde_json::from_str(
            &render(
                &graph,
                &PrintArgs {
                    why: Some("libssl".into()),
                    depth: Some(1),
                    ..PrintArgs::default()
                },
                true,
            )
            .unwrap(),
        )
        .unwrap();
        let d1_chains = depth1_doc["chains"].as_array().unwrap();
        assert_eq!(d1_chains.len(), 1, "{d1_chains:?}");
        assert_eq!(d1_chains[0]["hops"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn side_by_side_active_features_union_and_platform_target_cfg_cleanup() {
        use robigus::AnalysisMetadata;
        use robigus::model::{Ecosystem, PackageVersion, SourceId, SourceKind};
        use ubuntu_info_rust::Architecture;

        let semver_pkg = |name: &str, ver: &str| PackageId {
            name: name.into(),
            version: PackageVersion::SemVer(ver.parse().unwrap()),
            ecosystem: Ecosystem::Rust,
            source_id: SourceId {
                kind: SourceKind::Path { path: name.into() },
                precise: None,
            },
        };

        let app = semver_pkg("app", "0.1.0");
        let syn1 = semver_pkg("syn", "1.0.0");
        let syn2 = semver_pkg("syn", "2.0.0");
        let gnu_only = semver_pkg("gnu-only", "0.1.0");

        let mut graph = DependencyGraph::new();
        graph.add_root(app.clone());

        let mut app_node = Node::new(app.clone());
        app_node.status = AnalysisStatus::Complete;
        graph.add_node(app_node);

        let mut syn1_node = Node::new(syn1.clone());
        syn1_node.status = AnalysisStatus::Complete;
        syn1_node.active_features = BTreeSet::from(["derive".into()]);
        graph.add_node(syn1_node);

        let mut syn2_node = Node::new(syn2.clone());
        syn2_node.status = AnalysisStatus::Complete;
        syn2_node.active_features = BTreeSet::from(["full".into()]);
        graph.add_node(syn2_node);

        let mut gnu_node = Node::new(gnu_only.clone());
        gnu_node.status = AnalysisStatus::Complete;
        graph.add_node(gnu_node);

        for (target, pred_str) in [
            (&syn1, r#"feature("syn/derive")"#),
            (&syn2, r#"feature("syn/full")"#),
            (&gnu_only, r#"cfg("target_env" = "gnu")"#),
        ] {
            graph.add_edge(Edge {
                from: app.clone(),
                to: Some(target.clone()),
                requirement: Requirement {
                    kind: RequirementKind::Crate,
                    name: target.name.clone(),
                    version_req: None,
                },
                kinds: BTreeSet::from([DependencyKind::Normal]),
                predicate: Predicate::parse(pred_str).unwrap(),
                confidence: Confidence::new(90),
                evidence: Vec::new(),
            });
        }

        let analysis = Analysis {
            metadata: AnalysisMetadata {
                robigus_version: "0.1.0".into(),
                project_name: "app".into(),
                project_version: "0.1.0".into(),
                source_kind: "path".into(),
                source_uri: "app".into(),
                source_digest: "abc".into(),
                configuration: Configuration::default_analysis(),
                toolchain: BTreeMap::new(),
                network_mode: "offline".into(),
                sandbox_mode: "offline".into(),
                options: serde_json::json!({}),
                created_at: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
            },
            graph,
        };

        // Both `syn 1.0` (`derive`) and `syn 2.0` (`full`) stay visible on Linux!
        let linux_doc: Value = serde_json::from_str(
            &render_analysis(
                &analysis,
                None,
                &PrintArgs {
                    arches: vec![MachineArch::Ubuntu(Architecture::Amd64)],
                    depth: Some(1),
                    ..PrintArgs::default()
                },
                true,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(nodes(&linux_doc), vec!["app", "gnu-only", "syn", "syn"]);

        // `--platform windows` clears `target_env = "gnu"`, filtering out `gnu-only`.
        let win_doc: Value = serde_json::from_str(
            &render_analysis(
                &analysis,
                None,
                &PrintArgs {
                    platform: Some("windows".into()),
                    depth: Some(1),
                    ..PrintArgs::default()
                },
                true,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(nodes(&win_doc), vec!["app", "syn", "syn"]);
    }
}
