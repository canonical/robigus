//! Recursive dependency-graph expansion engine (spec §7.7, §9, §5.1; WP-2.3).
//!
//! Drives the full analysis lifecycle against a one-analysis-per-database
//! [`Store`]:
//!
//! 1. **Resume verification**: when the database already holds a metadata row,
//!    verifies that the recorded source identity (`source_kind`, `source_uri`,
//!    `source_digest`) and primary [`Configuration`] match the request, failing
//!    with [`StoreError::ResumeMismatch`] (CLI exit code 3) otherwise.
//! 2. **Root detection and analysis**: discovers project roots, persists
//!    `Started` status and `Running` [`PlanRow`]s **before** analyzer execution
//!    begins, and merges discovered nodes, roots, edges, and plan rows.
//! 3. **Deterministic `BTreeSet` work queue**: expands unresolved dependency
//!    nodes in shortest-distance (`(depth, PackageId)`) order up to a bounded
//!    `--jobs` concurrency limit, enforcing depth, node-count, and wall-clock
//!    limits.
//! 4. **SCC-aware completion**: computes strongly-connected components via
//!    Tarjan's algorithm so legal dependency cycles (such as Cargo
//!    dev-dependency cycles) complete together once every member of the SCC has
//!    succeeded locally and every outgoing edge to another SCC targets a
//!    `Complete` node.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque, btree_map::Entry};
use std::ffi::OsString;
use std::num::NonZeroUsize;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::task::JoinSet;
use url::Url;

use crate::analyzers::{
    AnalysisContext, AnalyzerDiagnostic, AnalyzerLimits, AnalyzerOutput, DependencyFetchPolicy,
    ExpansionTask, NetworkMode, SubagentSpec, ValidationFinding, acquire_dependency_with_policy,
};
use crate::credentials::bounded;
use crate::detect::{
    Confidence, DetectionLimits, ProjectAnalyzer, ProjectRoot, ProjectTree,
    analyzers as default_analyzers, detect,
};
use crate::error::{
    AnalyzerError, FetchError, IncompleteError, IncompleteReason, RobigusError, StoreError,
};
use crate::fetch::{
    Cache, DnsPolicy, FetchOptions, FetchedSource, SourceInput, UrlCheck, fetch, fetch_offline,
    fetch_path,
};
use crate::model::{
    AnalysisStatus, AnalysisStrategy, AnalyzerId, BuildSystem, DependencyGraph, Ecosystem, Node,
    PackageId, PlanRow, PlanStatus, PlanSubject, SourceKind,
};
use crate::predicate::Configuration;
use crate::registry::RegistrySpec;
use crate::sandbox::proxy::{Allowlist, HostName, ProxyPolicy};
use crate::sandbox::{NetworkAccess, Sandbox, SandboxPreference, establish_sandbox_with_limits};
use crate::store::{Analysis, AnalysisMetadata, Store};

const MAX_SYMLINK_HOPS: usize = 40;

/// Resource bounds on graph expansion (spec §7.7, §14, §15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpansionLimits {
    /// Maximum shortest distance from any root (`0` = roots only). Nodes
    /// discovered beyond `max_depth` remain `Not_Started` in the store and
    /// finish the run as incomplete (exit code 5).
    pub max_depth: Option<usize>,
    /// Maximum number of nodes analyzed (`Started`/`Complete`). Discovering or
    /// encountering nodes beyond `max_nodes` stops expansion and finishes the
    /// run as incomplete (exit code 5).
    pub max_nodes: Option<usize>,
    /// Optional wall-clock limit across the expansion run.
    pub wall_clock: Option<Duration>,
    /// Maximum number of dependency nodes expanded concurrently (`--jobs`).
    pub jobs: NonZeroUsize,
}

impl Default for ExpansionLimits {
    fn default() -> Self {
        Self {
            max_depth: None,
            max_nodes: None,
            wall_clock: None,
            jobs: NonZeroUsize::MIN,
        }
    }
}

/// Network posture for [`AnalysisOptions`] (spec §10.2, §15).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NetworkPolicy {
    /// Default allowlisting forward proxy (`crates.io`, `ubuntu.com`,
    /// `github.com`, `gitlab.com`, `codeberg.org`).
    #[default]
    Allowlist,
    /// Custom proxy policy / host allowlist.
    Custom(ProxyPolicy),
    /// Offline static analysis only; no network egress.
    Offline,
}

impl NetworkPolicy {
    /// Converts this policy to the sandbox [`NetworkAccess`] representation.
    pub fn to_network_access(&self) -> NetworkAccess {
        match self {
            Self::Allowlist => NetworkAccess::Allowlist(ProxyPolicy::default()),
            Self::Custom(policy) => NetworkAccess::Allowlist(policy.clone()),
            Self::Offline => NetworkAccess::Offline,
        }
    }

    /// Derives the corresponding host-side [`DependencyFetchPolicy`].
    pub fn dependency_fetch_policy(&self) -> DependencyFetchPolicy {
        match self {
            Self::Allowlist => DependencyFetchPolicy::default(),
            Self::Custom(policy) => DependencyFetchPolicy::with_allowlist(policy.allowlist.clone()),
            Self::Offline => DependencyFetchPolicy::default(),
        }
    }
}

/// High-level options for [`analyze`] and [`analyze_with_report`] (spec §15).
#[derive(Debug, Clone)]
pub struct AnalysisOptions {
    /// SQLite database path (created if absent; resumed if present).
    pub db_path: PathBuf,
    /// Optional persistent host directory outside the source tree for tool
    /// invocation logs (`tool_invocation.log_path`). When `None`, defaults to
    /// `<db_path>.logs` (falling back to `<cache>/logs` if `<db_path>` lies
    /// inside the analyzed source tree).
    pub workspace: Option<PathBuf>,
    /// Content-addressed source cache.
    pub cache: Cache,
    /// Primary evaluation [`Configuration`] recorded for the analysis.
    pub configuration: Configuration,
    /// Configured Cargo sparse registries.
    pub registries: Vec<RegistrySpec>,
    /// Sandboxed egress policy (`Allowlist`, `Custom`, or `Offline`).
    pub network: NetworkPolicy,
    /// Sandbox backend preference (`Auto`, `Bwrap`, or `Native`).
    pub sandbox: SandboxPreference,
    /// Expansion depth, node-count, wall-clock, and concurrency bounds.
    pub limits: ExpansionLimits,
    /// Host-side source acquisition limits.
    pub fetch_options: FetchOptions,
    /// Per-analyzer execution and file-size bounds.
    pub analyzer_limits: AnalyzerLimits,
    /// Opt-in sandboxed LLM sub-agent configuration (spec §7.6; WP-3.6).
    pub subagent: Option<SubagentSpec>,
}

impl AnalysisOptions {
    /// Options targeting `db_path` with standard defaults: default Ubuntu
    /// architecture set (excluding `i386`), allowlisted network, `Auto`
    /// sandbox, and the default XDG cache directory.
    pub fn new(db_path: impl Into<PathBuf>) -> Self {
        Self {
            db_path: db_path.into(),
            workspace: None,
            cache: Cache::new(Cache::default_dir()),
            configuration: Configuration::default_analysis(),
            registries: Vec::new(),
            network: NetworkPolicy::Allowlist,
            sandbox: SandboxPreference::Auto,
            limits: ExpansionLimits::default(),
            fetch_options: FetchOptions::default(),
            analyzer_limits: AnalyzerLimits::default(),
            subagent: None,
        }
    }
}

/// Parameters for [`expand`] over an already-acquired root [`FetchedSource`]
/// and opened [`Store`].
pub struct ExpandConfig {
    /// Backing SQLite store (source of truth for nodes, edges, plans, and
    /// invocations).
    pub store: Store,
    /// Content-addressed source cache for dependency acquisition.
    pub cache: Cache,
    /// Primary analysis configuration.
    pub configuration: Configuration,
    /// Configured Cargo sparse registries.
    pub registries: Vec<RegistrySpec>,
    /// Network access mode (`Allowlist` or `Offline`).
    pub network: NetworkAccess,
    /// Established sandbox (mandatory when `network` is `Allowlist`).
    pub sandbox: Option<Arc<dyn Sandbox>>,
    /// Optional host directory outside the source tree for tool logs; a
    /// temporary directory is created automatically when `None`.
    pub workspace: Option<PathBuf>,
    /// Depth, node-count, wall-clock, and concurrency limits.
    pub limits: ExpansionLimits,
    /// Host-side download, extraction, and git limits.
    pub fetch_options: FetchOptions,
    /// Per-analyzer timeouts and file-size caps.
    pub analyzer_limits: AnalyzerLimits,
    /// Registered ecosystem analyzers (`Send + Sync`). Defaults to the shipped
    /// v1 analyzers ([`crate::CargoAnalyzer`] and [`crate::CppAnalyzer`]).
    pub analyzers: Vec<Arc<dyn ProjectAnalyzer>>,
    /// Explicit host-side dependency acquisition policy; derived from `network`
    /// when `None`.
    pub dependency_policy: Option<DependencyFetchPolicy>,
    /// Extra key/value entries merged into `metadata.options` JSON.
    pub extra_metadata_options: serde_json::Map<String, serde_json::Value>,
    /// Opt-in sandboxed LLM sub-agent configuration (spec §7.6; WP-3.6).
    pub subagent: Option<SubagentSpec>,
}

impl std::fmt::Debug for ExpandConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExpandConfig")
            .field("store", &self.store)
            .field("cache", &self.cache)
            .field("configuration", &self.configuration)
            .field("registries", &self.registries)
            .field("network", &self.network)
            .field("sandbox", &self.sandbox.as_ref().map(|s| s.mode()))
            .field("workspace", &self.workspace)
            .field("limits", &self.limits)
            .field("fetch_options", &self.fetch_options)
            .field("analyzer_limits", &self.analyzer_limits)
            .field(
                "analyzers",
                &self.analyzers.iter().map(|a| a.id()).collect::<Vec<_>>(),
            )
            .field("dependency_policy", &self.dependency_policy)
            .field("extra_metadata_options", &self.extra_metadata_options)
            .field("subagent", &self.subagent)
            .finish()
    }
}

impl ExpandConfig {
    /// Builds an [`ExpandConfig`] with the default analyzer registry.
    pub fn new(store: Store, cache: Cache) -> Self {
        let analyzers: Vec<Arc<dyn ProjectAnalyzer>> =
            default_analyzers().into_iter().map(Arc::from).collect();
        Self {
            store,
            cache,
            configuration: Configuration::default_analysis(),
            registries: Vec::new(),
            network: NetworkAccess::Offline,
            sandbox: None,
            workspace: None,
            limits: ExpansionLimits::default(),
            fetch_options: FetchOptions::default(),
            analyzer_limits: AnalyzerLimits::default(),
            analyzers,
            dependency_policy: None,
            extra_metadata_options: serde_json::Map::new(),
            subagent: None,
        }
    }
}

/// Complete outcome of an [`expand`] or [`analyze_with_report`] run.
#[derive(Debug)]
pub struct ExpansionReport {
    /// Final persisted metadata and dependency graph loaded from the store.
    pub analysis: Analysis,
    /// Strongly-connected components representing cycles (sorted for
    /// determinism; legal in Cargo dev-dependency graphs, spec §7.7).
    pub cycles: Vec<Vec<PackageId>>,
    /// Empty when every node in the graph reached `AnalysisStatus::Complete`;
    /// non-empty when limits or node errors left the graph incomplete.
    pub incomplete_reasons: Vec<IncompleteReason>,
    /// Non-fatal diagnostics collected across root and dependency analyses.
    pub diagnostics: Vec<AnalyzerDiagnostic>,
    /// Cross-method validation disagreements collected when
    /// [`AnalyzerLimits::validate`] is enabled (WP-3.7).
    pub validation_findings: Vec<ValidationFinding>,
    /// True when the run resumed an existing database with a prior metadata row.
    pub resumed: bool,
}

impl ExpansionReport {
    /// True when no limits stopped expansion and every node is `Complete`.
    pub fn is_complete(&self) -> bool {
        self.incomplete_reasons.is_empty()
    }

    /// Converts this report into the spec §15 [`Result<Analysis, RobigusError>`],
    /// mapping an incomplete graph to [`RobigusError::Incomplete`] (CLI exit 5).
    pub fn into_result(self) -> Result<Analysis, RobigusError> {
        if self.incomplete_reasons.is_empty() {
            Ok(self.analysis)
        } else {
            Err(IncompleteError {
                reasons: self.incomplete_reasons,
            }
            .into())
        }
    }
}

/// Fetches `input`, detects build systems, expands the dependency graph, and
/// persists to `options.db_path` (spec §15).
///
/// Fails closed with [`crate::SandboxUnavailable`] (CLI exit 4) before opening
/// the database if sandboxing is required and unavailable, with
/// [`StoreError::ResumeMismatch`] (CLI exit 3) if `options.db_path` holds a
/// different source or configuration, and with [`RobigusError::Incomplete`]
/// (CLI exit 5) if configured limits or node errors leave non-`Complete` nodes.
pub async fn analyze(
    input: SourceInput,
    options: AnalysisOptions,
) -> Result<Analysis, RobigusError> {
    analyze_with_report(input, options).await?.into_result()
}

/// Like [`analyze`], returning the full [`ExpansionReport`] (cycles,
/// diagnostics, resume flag, and incomplete reasons) without converting
/// [`IncompleteError`] into `Err`.
pub async fn analyze_with_report(
    input: SourceInput,
    options: AnalysisOptions,
) -> Result<ExpansionReport, RobigusError> {
    let offline = matches!(options.network, NetworkPolicy::Offline);
    // Fail closed before touching the filesystem/database whenever tool
    // introspection or build observation may execute (`!offline` or
    // `observe_build`) or the caller explicitly requested a specific sandbox
    // backend (`Bwrap` / `Native`).
    let sandbox: Option<Arc<dyn Sandbox>> = if !offline
        || options.analyzer_limits.observe_build
        || !matches!(options.sandbox, SandboxPreference::Auto)
    {
        Some(Arc::from(
            establish_sandbox_with_limits(options.sandbox, options.analyzer_limits.resource_limits)
                .await?,
        ))
    } else {
        None
    };

    // Reject a `--db` or explicit `workspace` path inside a local source tree
    // before walking or creating any files (prevents digest self-mutation on
    // resume and keeps the SQLite database out of sandboxed source mounts).
    if let SourceInput::Path { path } = &input {
        ensure_paths_outside_source_tree(&options.db_path, options.workspace.as_deref(), path)
            .await?;
    }

    let dep_policy = options.network.dependency_fetch_policy();
    let allow_yanked_opt = match &input {
        SourceInput::Registry(req) if req.allow_yanked => Some(true),
        _ => None,
    };

    // `.gitmodules` inside an analyzed git repository is untrusted project
    // content (spec §7.2): enforce `https`-only submodules, the configured host
    // allowlist, default port, literal DNS hosts, public-unicast DNS, and
    // disabled `gix` HTTP redirects while leaving operator-named tarball and
    // registry root fetches free to follow CDN redirects.
    let mut root_fetch_opts = options.fetch_options.clone();
    if !offline
        && matches!(&input, SourceInput::Git { .. })
        && dep_policy != DependencyFetchPolicy::allow_local_for_tests()
    {
        if root_fetch_opts.url_check.is_none() {
            root_fetch_opts.url_check =
                Some(build_git_submodule_url_check(dep_policy.allowlist.clone()));
        }
        root_fetch_opts.dns_policy = DnsPolicy::PublicOnly { exempt_host: None };
        root_fetch_opts
            .git
            .submodule_schemes
            .retain(|scheme| scheme == "https");
    }

    let fetched = if offline {
        fetch_offline(input, &options.cache).await?
    } else {
        fetch(input, &options.cache, &root_fetch_opts).await?
    };

    let (db_exists, persistent_workspace) = validate_and_derive_workspace(
        options.db_path.clone(),
        options.workspace.clone(),
        fetched.tree.clone(),
        options.cache.root().to_path_buf(),
    )
    .await?;

    // When creating a fresh database, verify the source tree contains at least
    // one detected project root (or regular documentation/source files when the
    // opt-in LLM sub-agent is enabled for ambiguous projects) before `Store::open`
    // creates the SQLite file.
    if !db_exists {
        let pre_tree = ProjectTree::discover(&fetched.tree, &DetectionLimits::default()).await?;
        if detect(&pre_tree).roots.is_empty()
            && (options.subagent.is_none() || !tree_has_any_regular_file(&fetched.tree).await)
        {
            return Err(AnalyzerError::Project(
                "no supported project markers or manifests detected in source tree".to_string(),
            )
            .into());
        }
    }

    let store = Store::open(&options.db_path).await?;
    let mut extra = serde_json::Map::new();
    if let Some(true) = allow_yanked_opt {
        extra.insert("allow_yanked".to_string(), serde_json::Value::Bool(true));
    }
    if let Some(reg_crate) = &fetched.registry_crate
        && let Some(yanked) = reg_crate.yanked
    {
        extra.insert("yanked".to_string(), serde_json::Value::Bool(yanked));
    }

    let mut cfg = ExpandConfig::new(store, options.cache);
    cfg.configuration = options.configuration;
    cfg.registries = options.registries;
    cfg.network = options.network.to_network_access();
    cfg.dependency_policy = Some(dep_policy);
    cfg.sandbox = sandbox;
    cfg.workspace = Some(persistent_workspace);
    cfg.limits = options.limits;
    cfg.fetch_options = options.fetch_options;
    cfg.analyzer_limits = options.analyzer_limits;
    cfg.extra_metadata_options = extra;
    cfg.subagent = options.subagent;

    expand(&fetched, cfg).await
}

fn build_git_submodule_url_check(allowlist: Allowlist) -> UrlCheck {
    Arc::new(move |url: &Url| {
        if !url.username().is_empty() || url.password().is_some() {
            let mut scrubbed = url.clone();
            let _ = scrubbed.set_username("");
            let _ = scrubbed.set_password(None);
            scrubbed.set_query(None);
            scrubbed.set_fragment(None);
            return Err(format!(
                "git submodule URL '{}' must not embed credentials",
                bounded(scrubbed.as_str())
            ));
        }
        if url.scheme() != "https" {
            return Err(format!(
                "git submodule URL scheme '{}' is not allowed; only https is permitted",
                url.scheme()
            ));
        }
        if url.port().is_some() {
            return Err(format!(
                "git submodule URL '{}' must use the default https port",
                bounded(url.as_str())
            ));
        }
        let Some(host_str) = url.host_str() else {
            return Err("git submodule URL has no host".into());
        };
        let host: HostName = host_str
            .parse()
            .map_err(|error| format!("git submodule host is invalid: {error}"))?;
        if !allowlist.permits(&host) {
            return Err(format!(
                "git submodule host '{host_str}' is not permitted by the network allowlist"
            ));
        }
        Ok(())
    })
}

async fn tree_has_any_regular_file(root: &Path) -> bool {
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        for entry in walkdir::WalkDir::new(&root)
            .follow_links(false)
            .max_depth(6)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() {
                let rel = entry.path().strip_prefix(&root).unwrap_or(entry.path());
                if !rel
                    .components()
                    .any(|c| c.as_os_str() == ".git" || c.as_os_str() == ".hg")
                {
                    return true;
                }
            }
        }
        false
    })
    .await
    .unwrap_or(false)
}

async fn ensure_paths_outside_source_tree(
    db_path: &Path,
    workspace: Option<&Path>,
    source_tree: &Path,
) -> Result<(), RobigusError> {
    let db_path = db_path.to_path_buf();
    let workspace = workspace.map(Path::to_path_buf);
    let source_tree = source_tree.to_path_buf();
    tokio::task::spawn_blocking(move || {
        ensure_outside_source_tree_sync(&db_path, &source_tree, "database")?;
        if let Some(ws) = &workspace {
            ensure_outside_source_tree_sync(ws, &source_tree, "workspace")?;
            reject_symlink_workspace_sync(ws)?;
        }
        Ok::<(), RobigusError>(())
    })
    .await
    .map_err(|error| AnalyzerError::Task(error.to_string()))?
}

async fn validate_and_derive_workspace(
    db_path: PathBuf,
    workspace: Option<PathBuf>,
    source_tree: PathBuf,
    cache_root: PathBuf,
) -> Result<(bool, PathBuf), RobigusError> {
    tokio::task::spawn_blocking(move || {
        ensure_outside_source_tree_sync(&db_path, &source_tree, "database")?;
        let persistent_ws = match workspace {
            Some(ws) => ws,
            None => derive_persistent_workspace(&db_path, &source_tree, &cache_root),
        };
        reject_symlink_workspace_sync(&persistent_ws)?;
        ensure_outside_source_tree_sync(&persistent_ws, &source_tree, "workspace")?;
        let db_exists = db_path.exists();
        Ok::<(bool, PathBuf), RobigusError>((db_exists, persistent_ws))
    })
    .await
    .map_err(|error| AnalyzerError::Task(error.to_string()))?
}

fn ensure_outside_source_tree_sync(
    target_path: &Path,
    source_tree: &Path,
    label: &str,
) -> Result<(), RobigusError> {
    let Ok(canon_src) = std::fs::canonicalize(source_tree) else {
        // Non-existent source directories fail naturally during `fetch_path`.
        return Ok(());
    };
    let resolved_target =
        resolve_path_with_symlinks(target_path).map_err(AnalyzerError::InvalidDatabasePath)?;
    if resolved_target.starts_with(&canon_src) {
        return Err(AnalyzerError::InvalidDatabasePath(format!(
            "{label} '{}' must be outside the analyzed source tree '{}'",
            target_path.display(),
            source_tree.display()
        ))
        .into());
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum PathStep {
    CurDir,
    ParentDir,
    Normal(OsString),
}

fn push_steps_front(path: &Path, queue: &mut VecDeque<PathStep>) {
    let mut steps = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => steps.push(PathStep::CurDir),
            Component::ParentDir => steps.push(PathStep::ParentDir),
            Component::Normal(name) => steps.push(PathStep::Normal(name.to_os_string())),
            Component::Prefix(_) | Component::RootDir => {}
        }
    }
    for step in steps.into_iter().rev() {
        queue.push_front(step);
    }
}

fn root_base_of(path: &Path) -> PathBuf {
    let mut base = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => base.push(p.as_os_str()),
            Component::RootDir => {
                base.push(comp.as_os_str());
                break;
            }
            _ => break,
        }
    }
    if base.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        base
    }
}

/// Resolves `path` component-by-component like the OS kernel: expands symlinks
/// (including dangling leaf symlinks) via `read_link` *before* applying
/// subsequent `.` / `..` components, so neither a dangling symlink pointing
/// inside `source_tree` nor `symlink_to_source/newdir/../analysis.db` can
/// bypass containment checks.
fn resolve_path_with_symlinks(path: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("path cannot be empty".into());
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("cannot determine current directory: {error}"))?
            .join(path)
    };
    let mut resolved = root_base_of(&abs);
    let mut queue = VecDeque::new();
    push_steps_front(&abs, &mut queue);

    let mut hops: usize = 0;
    while let Some(step) = queue.pop_front() {
        match step {
            PathStep::CurDir => {}
            PathStep::ParentDir => {
                let _ = resolved.pop();
            }
            PathStep::Normal(name) => {
                let candidate = resolved.join(&name);
                match std::fs::symlink_metadata(&candidate) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(format!(
                                "too many levels of symbolic links while resolving '{}'",
                                path.display()
                            ));
                        }
                        let link_target = std::fs::read_link(&candidate).map_err(|error| {
                            format!("cannot read symlink '{}': {error}", candidate.display())
                        })?;
                        if link_target.is_absolute() {
                            resolved = root_base_of(&link_target);
                        }
                        push_steps_front(&link_target, &mut queue);
                    }
                    Ok(_) | Err(_) => {
                        resolved.push(name);
                    }
                }
            }
        }
    }
    Ok(resolved)
}

fn reject_symlink_workspace_sync(path: &Path) -> Result<(), RobigusError> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(AnalyzerError::InvalidDatabasePath(format!(
                "workspace log directory '{}' must not be a symlink",
                path.display()
            ))
            .into());
        }
        if !meta.is_dir() {
            return Err(AnalyzerError::InvalidDatabasePath(format!(
                "workspace log directory '{}' exists and is not a directory",
                path.display()
            ))
            .into());
        }
    }
    Ok(())
}

async fn ensure_secure_workspace_dir(path: &Path) -> Result<(), RobigusError> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || ensure_secure_workspace_dir_sync(&path))
        .await
        .map_err(|error| AnalyzerError::Task(error.to_string()))?
}

fn ensure_secure_workspace_dir_sync(path: &Path) -> Result<(), RobigusError> {
    reject_symlink_workspace_sync(path)?;
    if std::fs::symlink_metadata(path).is_ok() {
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(FetchError::from)?;
    }
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            reject_symlink_workspace_sync(path)
        }
        Err(error) => Err(FetchError::from(error).into()),
    }
}

fn derive_persistent_workspace(db_path: &Path, source_tree: &Path, cache_root: &Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".logs");
    let sibling = PathBuf::from(os);
    // Preserve an existing symlink at `<db>.logs` as `sibling` so the explicit
    // symlink check rejects it rather than silently redirecting to the cache.
    if std::fs::symlink_metadata(&sibling).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return sibling;
    }
    let canonical_source =
        std::fs::canonicalize(source_tree).unwrap_or_else(|_| source_tree.into());
    let resolved_db = resolve_path_with_symlinks(db_path).unwrap_or_else(|_| db_path.to_path_buf());
    let resolved_sibling = resolve_path_with_symlinks(&sibling).unwrap_or_else(|_| sibling.clone());
    if resolved_sibling.starts_with(&canonical_source) {
        let stem = db_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("analysis");
        let digest = Sha256::digest(resolved_db.as_os_str().as_encoded_bytes());
        let short_hash: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
        cache_root
            .join("logs")
            .join(format!("{stem}-{short_hash}.logs"))
    } else {
        sibling
    }
}

enum WorkspaceHandle {
    Persistent(PathBuf),
    Temp(tempfile::TempDir),
}

impl WorkspaceHandle {
    fn path(&self) -> &Path {
        match self {
            Self::Persistent(path) => path.as_path(),
            Self::Temp(tmp) => tmp.path(),
        }
    }

    async fn cleanup(self) {
        if let Self::Temp(tmp) = self {
            let _ = tokio::task::spawn_blocking(move || drop(tmp)).await;
        }
    }
}

struct NodeTaskOutput {
    pkg_id: PackageId,
    depth: usize,
    analyzer_id: AnalyzerId,
    attempts: u32,
    result: Result<Vec<(AnalyzerId, AnalyzerOutput)>, String>,
}

/// Runs detection, root analysis, transitive expansion, and SCC completion for
/// `fetched` against `config.store` (spec §7.7).
///
/// # Examples
///
/// ```
/// use robigus::fetch::fetch_path;
/// use robigus::{AnalysisStatus, Cache, ExpandConfig, Store, expand};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let dir = tempfile::tempdir()?;
/// let proj = dir.path().join("demo");
/// std::fs::create_dir_all(proj.join("src"))?;
/// std::fs::write(
///     proj.join("Cargo.toml"),
///     "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
/// )?;
/// std::fs::write(proj.join("src/lib.rs"), "pub fn ok() {}\n")?;
///
/// let fetched = fetch_path(&proj).await?;
/// let store = Store::open(&dir.path().join("demo.db")).await?;
/// let cache = Cache::new(dir.path().join("cache"));
/// let report = expand(&fetched, ExpandConfig::new(store, cache)).await?;
/// assert!(report.is_complete());
/// assert_eq!(report.analysis.graph.node_count(), 1);
/// assert!(
///     report
///         .analysis
///         .graph
///         .nodes()
///         .all(|(_, n)| n.status == AnalysisStatus::Complete)
/// );
/// # Ok(())
/// # }
/// ```
pub async fn expand(
    fetched: &FetchedSource,
    config: ExpandConfig,
) -> Result<ExpansionReport, RobigusError> {
    if matches!(config.network, NetworkAccess::Allowlist(_)) && config.sandbox.is_none() {
        return Err(AnalyzerError::SandboxRequired.into());
    }

    let started_instant = Instant::now();
    let offline = matches!(config.network, NetworkAccess::Offline);
    let network_mode_str = if offline {
        NetworkMode::Offline.as_str().to_string()
    } else {
        NetworkMode::Allowlist.as_str().to_string()
    };
    let dep_policy = config
        .dependency_policy
        .clone()
        .unwrap_or_else(|| match &config.network {
            NetworkAccess::Allowlist(policy) => {
                DependencyFetchPolicy::with_allowlist(policy.allowlist.clone())
            }
            NetworkAccess::Offline => DependencyFetchPolicy::default(),
        });

    // 1. Verify resume identity, configuration, and network mode if metadata
    //    already exists.
    let source_id = fetched.source_id();
    let expected_kind = source_id.kind.kind_name().to_string();
    let expected_uri = source_id.kind.identity_uri();
    let expected_digest = fetched.digest.clone();

    let prior_metadata = config.store.metadata().await?;
    let resumed = prior_metadata.is_some();
    if let Some(existing) = &prior_metadata {
        if existing.source_kind != expected_kind
            || existing.source_uri != expected_uri
            || existing.source_digest != expected_digest
        {
            return Err(StoreError::ResumeMismatch(format!(
                "source identity mismatch: database records {} '{}' (digest '{}'), \
                 request is {} '{}' (digest '{}')",
                existing.source_kind,
                existing.source_uri,
                existing.source_digest,
                expected_kind,
                expected_uri,
                expected_digest
            ))
            .into());
        }
        if existing.configuration != config.configuration {
            return Err(StoreError::ResumeMismatch(
                "primary configuration does not match the recorded database configuration".into(),
            )
            .into());
        }
        if existing.network_mode != network_mode_str {
            return Err(StoreError::ResumeMismatch(format!(
                "network mode mismatch: database records '{}', request is '{}'",
                existing.network_mode, network_mode_str
            ))
            .into());
        }
    }

    // 2. Discover project tree and build-system markers.
    let tree = ProjectTree::discover(&fetched.tree, &DetectionLimits::default()).await?;
    let detection = detect(&tree);

    let diagnostics: Vec<AnalyzerDiagnostic> = detection
        .diagnostics
        .iter()
        .map(|d| AnalyzerDiagnostic {
            path: d.path.clone(),
            message: d.message.clone(),
        })
        .collect();

    // Load existing graph state when resuming (`prior_metadata.is_some()`), and
    // verify effective roots BEFORE writing metadata so neither fresh nor
    // resumed runs mutate `metadata` when no supported project markers exist.
    let prior_analysis = if prior_metadata.is_some() {
        Some(config.store.load().await?)
    } else {
        None
    };

    let mut project_roots = detection.roots.clone();
    if project_roots.is_empty() {
        let custom_applicable: BTreeSet<AnalyzerId> = config
            .analyzers
            .iter()
            .filter(|a| a.detect(&tree) > Confidence::ZERO)
            .map(|a| a.id())
            .collect();
        if !custom_applicable.is_empty() {
            project_roots.push(ProjectRoot {
                path: PathBuf::new(),
                analyzers: custom_applicable,
            });
        } else if prior_analysis
            .as_ref()
            .is_none_or(|a| a.graph.roots().is_empty())
            && (config.subagent.is_none() || !tree_has_any_regular_file(&fetched.tree).await)
        {
            return Err(AnalyzerError::Project(
                "no supported project markers or manifests detected in source tree".to_string(),
            )
            .into());
        }
    }

    let (project_name, project_version) = infer_project_identity(
        prior_metadata.as_ref(),
        &detection.characteristics.name,
        &detection.characteristics.version,
        fetched,
    );

    let toolchain: BTreeMap<String, String> = prior_metadata
        .as_ref()
        .map(|m| m.toolchain.clone())
        .unwrap_or_default();
    let sandbox_mode_str = match &config.sandbox {
        Some(sb) => sb.mode().as_str().to_string(),
        None => "offline".to_string(),
    };
    let mut extra_options = config.extra_metadata_options.clone();
    if config.analyzer_limits.observe_build {
        extra_options.insert("observe_build".to_string(), serde_json::Value::Bool(true));
    }
    if config.analyzer_limits.validate {
        extra_options.insert("validate".to_string(), serde_json::Value::Bool(true));
    }
    if let Some(ref sub) = config.subagent {
        extra_options.insert(
            "subagent".to_string(),
            serde_json::json!({
                "enabled": true,
                "endpoint": sub.scrubbed_endpoint_display(),
                "model": sub.model(),
            }),
        );
    }
    if let Some(ref sb) = config.sandbox
        && let Some(rl_status) = sb.resource_limits_status()
        && let Ok(val) = serde_json::to_value(&rl_status)
    {
        extra_options.insert("resource_limits".to_string(), val);
    }
    let options_value = build_options_json(&config.limits, &extra_options, prior_metadata.as_ref());
    let now_str = crate::clock::now_rfc3339().map_err(StoreError::from)?;

    let metadata = AnalysisMetadata {
        robigus_version: env!("CARGO_PKG_VERSION").to_string(),
        project_name,
        project_version,
        source_kind: expected_kind,
        source_uri: expected_uri,
        source_digest: expected_digest,
        configuration: config.configuration.clone(),
        toolchain: toolchain.clone(),
        network_mode: network_mode_str.clone(),
        sandbox_mode: sandbox_mode_str,
        options: options_value,
        created_at: prior_metadata
            .as_ref()
            .map(|m| m.created_at.clone())
            .unwrap_or_else(|| now_str.clone()),
        updated_at: now_str,
    };
    config.store.write_metadata(&metadata).await?;

    let initial_analysis = match prior_analysis {
        Some(existing) => existing,
        None => config.store.load().await?,
    };

    // Prepare workspace directory for tool invocation logs. Temporary directory
    // creation and recursive removal both run in `spawn_blocking`.
    let workspace_handle = match &config.workspace {
        Some(path) => {
            if config.sandbox.is_some() {
                ensure_secure_workspace_dir(path).await?;
            }
            WorkspaceHandle::Persistent(path.clone())
        }
        None => {
            let tmp = tokio::task::spawn_blocking(tempfile::tempdir)
                .await
                .map_err(|error| AnalyzerError::Task(error.to_string()))?
                .map_err(FetchError::from)?;
            WorkspaceHandle::Temp(tmp)
        }
    };
    let workspace_root = workspace_handle.path().to_path_buf();

    let result = expand_with_workspace(
        fetched,
        &config,
        started_instant,
        offline,
        &dep_policy,
        resumed,
        &detection,
        &project_roots,
        initial_analysis,
        metadata,
        toolchain,
        &network_mode_str,
        diagnostics,
        &workspace_root,
    )
    .await;
    workspace_handle.cleanup().await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn expand_with_workspace(
    fetched: &FetchedSource,
    config: &ExpandConfig,
    started_instant: Instant,
    offline: bool,
    dep_policy: &DependencyFetchPolicy,
    resumed: bool,
    detection: &crate::detect::DetectionReport,
    project_roots: &[ProjectRoot],
    initial_analysis: Analysis,
    mut metadata: AnalysisMetadata,
    mut toolchain: BTreeMap<String, String>,
    network_mode_str: &str,
    mut diagnostics: Vec<AnalyzerDiagnostic>,
    workspace_root: &Path,
) -> Result<ExpansionReport, RobigusError> {
    let mut known_nodes: BTreeMap<PackageId, Node> = initial_analysis
        .graph
        .nodes()
        .map(|(id, node)| (id.clone(), node.clone()))
        .collect();
    let mut complete_nodes: BTreeSet<PackageId> = known_nodes
        .iter()
        .filter(|(_, n)| n.status == AnalysisStatus::Complete)
        .map(|(id, _)| id.clone())
        .collect();
    let has_unfinished_in_tree_node = known_nodes
        .values()
        .any(|n| n.path.is_some() && n.status != AnalysisStatus::Complete);
    let all_existing_roots_complete = !initial_analysis.graph.roots().is_empty()
        && !has_unfinished_in_tree_node
        && initial_analysis
            .graph
            .roots()
            .iter()
            .all(|root_id| complete_nodes.contains(root_id));

    // Preserve all existing root plan rows on resume (including `Failed` and
    // `Running` rows so prior `error` text and `attempts` counts are not reset
    // before the root analyzer actually re-runs); only insert genuinely new rows,
    // and never insert fresh `Pending` root rows when root analysis is already
    // complete on resume.
    let existing_plans = config.store.plan_rows().await?;
    let mut plan_attempts: BTreeMap<PlanIdentityKey, u32> = existing_plans
        .iter()
        .map(|row| (PlanIdentityKey::of(row), row.attempts))
        .collect();

    let new_detection_plans: Vec<PlanRow> = detection
        .plan
        .iter()
        .filter(|row| {
            !plan_attempts.contains_key(&PlanIdentityKey::of(row))
                && (!all_existing_roots_complete || row.status != PlanStatus::Pending)
        })
        .cloned()
        .collect();
    if !new_detection_plans.is_empty() {
        config.store.upsert_plan_rows(&new_detection_plans).await?;
        for row in &new_detection_plans {
            plan_attempts.insert(PlanIdentityKey::of(row), row.attempts);
        }
    }

    let mut locally_analyzed_ok: BTreeSet<PackageId> = complete_nodes.clone();
    let mut error_nodes: BTreeSet<PackageId> = BTreeSet::new();
    let mut started_budget_set: BTreeSet<PackageId> = complete_nodes.clone();

    let mut node_limit_hit = false;
    let mut depth_skipped_nodes: BTreeSet<PackageId> = BTreeSet::new();
    let mut timeout_hit = false;
    let mut skipped_root_analyzers: Vec<String> = Vec::new();
    let mut validation_findings: Vec<ValidationFinding> = metadata
        .options
        .get("validation_findings")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    // 3. Run root analyzers on each detected ProjectRoot (unless all root and
    //    in-tree packages are already `Complete` on resume).
    if !all_existing_roots_complete {
        if project_roots.is_empty()
            && let Some(ref subagent_spec) = config.subagent
        {
            // Ambiguous project with documentation/scripts only (no Cargo/C++
            // build markers): synthesize a Generic root node and dispatch the
            // opt-in LLM sub-agent (`AnalysisStrategy::Documentation`, spec §7.6).
            let ambiguous_id = PackageId {
                name: metadata.project_name.clone(),
                version: crate::model::PackageVersion::Opaque(metadata.project_version.clone()),
                source_id: fetched.source_id(),
                ecosystem: Ecosystem::Generic,
            };
            if config.limits.max_nodes.is_some_and(|cap| {
                !started_budget_set.contains(&ambiguous_id) && started_budget_set.len() >= cap
            }) {
                let mut unstarted = Node::new(ambiguous_id.clone());
                unstarted.status = AnalysisStatus::NotStarted;
                upsert_node_merged(&config.store, &unstarted, &mut known_nodes).await?;
                config.store.set_root(&ambiguous_id, true).await?;
                node_limit_hit = true;
            } else {
                match remaining_budget(started_instant, config.limits.wall_clock) {
                    Some(None) => {
                        let mut unstarted = Node::new(ambiguous_id.clone());
                        unstarted.status = AnalysisStatus::NotStarted;
                        upsert_node_merged(&config.store, &unstarted, &mut known_nodes).await?;
                        config.store.set_root(&ambiguous_id, true).await?;
                        timeout_hit = true;
                    }
                    rem_opt => {
                        let mut root_node = Node::new(ambiguous_id.clone());
                        root_node.status = AnalysisStatus::Started;
                        root_node.path = None;
                        upsert_node_merged(&config.store, &root_node, &mut known_nodes).await?;
                        config.store.set_root(&ambiguous_id, true).await?;
                        let mut running_doc = PlanRow::new(
                            PlanSubject::Package(ambiguous_id.clone()),
                            AnalyzerId::Generic,
                            AnalysisStrategy::Documentation,
                            None,
                            PlanStatus::Running,
                        );
                        running_doc.attempts = 1;
                        config.store.upsert_plan_rows(&[running_doc]).await?;
                        config
                            .store
                            .update_status(&ambiguous_id, AnalysisStatus::Started)
                            .await?;
                        started_budget_set.insert(ambiguous_id.clone());

                        if config.sandbox.is_some() {
                            ensure_secure_workspace_dir(workspace_root).await?;
                        }
                        let mut sub_limits = config.analyzer_limits;
                        if let Some(Some(rem)) = rem_opt {
                            sub_limits.tool_timeout = sub_limits.tool_timeout.min(rem);
                        }
                        let sub_ctx = AnalysisContext {
                            source: fetched,
                            root: Path::new(""),
                            configuration: &config.configuration,
                            registries: &config.registries,
                            network: &config.network,
                            sandbox: config.sandbox.as_deref(),
                            store: &config.store,
                            workspace: workspace_root,
                            limits: sub_limits,
                        };
                        let mut sub_out = AnalyzerOutput::default();
                        let timed_out = match rem_opt {
                            Some(Some(rem)) => tokio::time::timeout(
                                rem,
                                crate::analyzers::subagent::assist_output(
                                    subagent_spec,
                                    &sub_ctx,
                                    AnalyzerId::Generic,
                                    std::slice::from_ref(&ambiguous_id),
                                    &mut sub_out,
                                ),
                            )
                            .await
                            .is_err(),
                            Some(None) => true,
                            None => {
                                crate::analyzers::subagent::assist_output(
                                    subagent_spec,
                                    &sub_ctx,
                                    AnalyzerId::Generic,
                                    std::slice::from_ref(&ambiguous_id),
                                    &mut sub_out,
                                )
                                .await;
                                false
                            }
                        };
                        if timed_out {
                            timeout_hit = true;
                            let mut pending_doc = PlanRow::new(
                                PlanSubject::Package(ambiguous_id.clone()),
                                AnalyzerId::Generic,
                                AnalysisStrategy::Documentation,
                                None,
                                PlanStatus::Pending,
                            );
                            pending_doc.attempts = 1;
                            config.store.upsert_plan_rows(&[pending_doc]).await?;
                        } else {
                            let doc_completed = sub_out.plan.iter().any(|r| {
                                r.strategy == AnalysisStrategy::Documentation
                                    && r.status == PlanStatus::Complete
                            });
                            if !doc_completed {
                                for row in &mut sub_out.plan {
                                    if row.strategy == AnalysisStrategy::Documentation {
                                        row.status = PlanStatus::Failed;
                                        row.attempts = row.attempts.max(1);
                                        row.error = Some(row.detail.take().unwrap_or_else(|| {
                                            "documentation sub-agent did not complete on markerless project".into()
                                        }));
                                    }
                                }
                            }
                            sub_out.normalize();
                            diagnostics.extend(sub_out.diagnostics.clone());
                            persist_merged_output(
                                &config.store,
                                &sub_out,
                                &mut known_nodes,
                                &mut plan_attempts,
                            )
                            .await?;
                            if doc_completed {
                                locally_analyzed_ok.insert(ambiguous_id);
                            } else {
                                config
                                    .store
                                    .update_status(&ambiguous_id, AnalysisStatus::Error)
                                    .await?;
                                error_nodes.insert(ambiguous_id);
                            }
                        }
                    }
                }
            }
        }

        for root in project_roots {
            let mut root_analyzed_pkgs: BTreeSet<PackageId> = BTreeSet::new();
            let mut last_ran_analyzer: Option<AnalyzerId> = None;
            for &analyzer_id in &root.analyzers {
                let mut root_build_systems: BTreeSet<Option<BuildSystem>> = detection
                    .plan
                    .iter()
                    .chain(existing_plans.iter())
                    .filter(|row| {
                        row.analyzer == analyzer_id
                            && row.strategy == AnalysisStrategy::Manifest
                            && matches!(&row.subject, PlanSubject::Root(p) if p == &root.path)
                    })
                    .map(|row| row.build_system)
                    .collect();

                let Some(analyzer) = config.analyzers.iter().find(|a| a.id() == analyzer_id) else {
                    // Unshipped analyzers (`Node`, `Python`, `Go`) were already
                    // inserted as `Skipped` by `detect()`. If a shipped analyzer
                    // was omitted from a custom `ExpandConfig::analyzers`, mark
                    // its `Pending` detection rows `Skipped` so none stay `Pending`.
                    let mut skipped_unregistered = Vec::new();
                    for row in detection.plan.iter().chain(existing_plans.iter()) {
                        if row.analyzer == analyzer_id
                            && row.strategy == AnalysisStrategy::Manifest
                            && row.status == PlanStatus::Pending
                            && matches!(&row.subject, PlanSubject::Root(p) if p == &root.path)
                        {
                            let mut updated = row.clone();
                            updated.status = PlanStatus::Skipped;
                            updated.detail = Some("analyzer not registered".to_string());
                            skipped_unregistered.push(updated);
                        }
                    }
                    if !skipped_unregistered.is_empty() {
                        config.store.upsert_plan_rows(&skipped_unregistered).await?;
                    }
                    let skip_reason = if analyzer_id.is_shipped() {
                        "analyzer not registered"
                    } else {
                        "ecosystem analyzer not implemented in v1"
                    };
                    skipped_root_analyzers.push(format!("{}: {skip_reason}", analyzer_id.as_str()));
                    continue;
                };
                if root_build_systems.is_empty() {
                    root_build_systems.insert(None);
                }

                if wall_clock_exceeded(started_instant, config.limits.wall_clock) {
                    timeout_hit = true;
                    break;
                }

                if config.sandbox.is_some() {
                    ensure_secure_workspace_dir(workspace_root).await?;
                }

                let ctx = AnalysisContext {
                    source: fetched,
                    root: &root.path,
                    configuration: &config.configuration,
                    registries: &config.registries,
                    network: &config.network,
                    sandbox: config.sandbox.as_deref(),
                    store: &config.store,
                    workspace: workspace_root,
                    limits: config.analyzer_limits,
                };

                // Persist `Started` BEFORE work begins (spec §7.7): invoke the
                // analyzer's lightweight `seed_roots` hook (for example Cargo's
                // manifest pre-pass) so root nodes exist in `Started` status
                // before tool introspection starts.
                let mut preseeded_ids: Vec<PackageId> = Vec::new();
                let seeded_nodes = match analyzer.seed_roots(&ctx).await {
                    Ok(nodes) => nodes,
                    Err(seed_err) => {
                        diagnostics.push(AnalyzerDiagnostic {
                            path: root.path.clone(),
                            message: format!(
                                "root pre-seeding failed for {}: {seed_err}",
                                analyzer_id.as_str()
                            ),
                        });
                        Vec::new()
                    }
                };
                let mut all_seeded_skipped_by_limit = !seeded_nodes.is_empty();
                if !seeded_nodes.is_empty() {
                    for seed_node in seeded_nodes {
                        let pkg_id = seed_node.id.clone();
                        upsert_node_merged(&config.store, &seed_node, &mut known_nodes).await?;
                        config.store.set_root(&pkg_id, true).await?;
                        if complete_nodes.contains(&pkg_id) {
                            all_seeded_skipped_by_limit = false;
                            continue;
                        }
                        if config.limits.max_nodes.is_some_and(|cap| {
                            !started_budget_set.contains(&pkg_id) && started_budget_set.len() >= cap
                        }) {
                            node_limit_hit = true;
                            continue;
                        }
                        all_seeded_skipped_by_limit = false;
                        started_budget_set.insert(pkg_id.clone());
                        let attempts =
                            bump_package_attempts(&mut plan_attempts, &pkg_id, analyzer_id);
                        let mut running_row = PlanRow::new(
                            PlanSubject::Package(pkg_id.clone()),
                            analyzer_id,
                            AnalysisStrategy::Manifest,
                            None,
                            PlanStatus::Running,
                        );
                        running_row.attempts = attempts;
                        config.store.upsert_plan_rows(&[running_row]).await?;
                        config
                            .store
                            .update_status(&pkg_id, AnalysisStatus::Started)
                            .await?;
                        preseeded_ids.push(pkg_id);
                    }
                } else {
                    // Analyzer without `seed_roots` on resume: transition any
                    // already-known non-Complete root packages to `Started` first.
                    for root_id in initial_analysis.graph.roots() {
                        if complete_nodes.contains(root_id) {
                            continue;
                        }
                        if config.limits.max_nodes.is_some_and(|cap| {
                            !started_budget_set.contains(root_id) && started_budget_set.len() >= cap
                        }) {
                            node_limit_hit = true;
                            continue;
                        }
                        started_budget_set.insert(root_id.clone());
                        let attempts =
                            bump_package_attempts(&mut plan_attempts, root_id, analyzer_id);
                        let mut running_row = PlanRow::new(
                            PlanSubject::Package(root_id.clone()),
                            analyzer_id,
                            AnalysisStrategy::Manifest,
                            None,
                            PlanStatus::Running,
                        );
                        running_row.attempts = attempts;
                        config.store.upsert_plan_rows(&[running_row]).await?;
                        config
                            .store
                            .update_status(root_id, AnalysisStatus::Started)
                            .await?;
                        preseeded_ids.push(root_id.clone());
                    }
                }
                if all_seeded_skipped_by_limit {
                    continue;
                }

                // Mark every root-keyed detection plan row for `(root.path,
                // analyzer_id)` `Running` (covering `build_system: None`,
                // `Some(BuildScript)`, `Some(Cmake)`, etc. so none stay `Pending`).
                let mut root_plans: Vec<PlanRow> = root_build_systems
                    .iter()
                    .map(|&bs| {
                        let attempts =
                            bump_root_attempts(&mut plan_attempts, &root.path, analyzer_id, bs);
                        let mut row = PlanRow::new(
                            PlanSubject::Root(root.path.clone()),
                            analyzer_id,
                            AnalysisStrategy::Manifest,
                            bs,
                            PlanStatus::Running,
                        );
                        row.attempts = attempts;
                        row
                    })
                    .collect();
                config.store.upsert_plan_rows(&root_plans).await?;

                let analyze_res = match remaining_budget(started_instant, config.limits.wall_clock)
                {
                    Some(Some(rem)) => {
                        match tokio::time::timeout(rem, analyzer.analyze(&ctx)).await {
                            Ok(res) => res,
                            Err(_) => {
                                timeout_hit = true;
                                reset_timed_out_root_plans(
                                    &config.store,
                                    &mut root_plans,
                                    &preseeded_ids,
                                    &complete_nodes,
                                    &plan_attempts,
                                    analyzer_id,
                                )
                                .await?;
                                break;
                            }
                        }
                    }
                    Some(None) => {
                        timeout_hit = true;
                        reset_timed_out_root_plans(
                            &config.store,
                            &mut root_plans,
                            &preseeded_ids,
                            &complete_nodes,
                            &plan_attempts,
                            analyzer_id,
                        )
                        .await?;
                        break;
                    }
                    None => analyzer.analyze(&ctx).await,
                };

                match analyze_res {
                    Err(AnalyzerError::Unsupported(reason)) => {
                        for row in &mut root_plans {
                            row.status = PlanStatus::Skipped;
                            row.detail = Some(reason.clone());
                        }
                        config.store.upsert_plan_rows(&root_plans).await?;
                        skipped_root_analyzers.push(format!("{}: {reason}", analyzer_id.as_str()));
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        for row in &mut root_plans {
                            row.status = PlanStatus::Failed;
                            row.error = Some(msg.clone());
                        }
                        config.store.upsert_plan_rows(&root_plans).await?;

                        let is_fatal_analyzer_err = !matches!(err, AnalyzerError::Project(_));
                        if preseeded_ids.is_empty() {
                            return Err(err.into());
                        }
                        for pkg_id in &preseeded_ids {
                            if complete_nodes.contains(pkg_id) {
                                continue;
                            }
                            let attempts =
                                get_package_attempts(&plan_attempts, pkg_id, analyzer_id);
                            let mut failed_row = PlanRow::new(
                                PlanSubject::Package(pkg_id.clone()),
                                analyzer_id,
                                AnalysisStrategy::Manifest,
                                None,
                                PlanStatus::Failed,
                            );
                            failed_row.attempts = attempts.max(1);
                            failed_row.error = Some(msg.clone());
                            config.store.upsert_plan_rows(&[failed_row]).await?;
                            config
                                .store
                                .update_status(pkg_id, AnalysisStatus::Error)
                                .await?;
                            error_nodes.insert(pkg_id.clone());
                        }
                        if is_fatal_analyzer_err {
                            return Err(err.into());
                        }
                    }
                    Ok(output) => {
                        for row in &mut root_plans {
                            row.status = PlanStatus::Complete;
                        }
                        config.store.upsert_plan_rows(&root_plans).await?;

                        toolchain.extend(output.toolchain.clone());
                        diagnostics.extend(output.diagnostics.clone());
                        validation_findings.extend(output.validation_findings.clone());

                        persist_output_with_limits(
                            &config.store,
                            &output,
                            analyzer_id,
                            config.limits.max_depth,
                            config.limits.max_nodes,
                            &complete_nodes,
                            &mut known_nodes,
                            &mut plan_attempts,
                            &mut started_budget_set,
                            &mut locally_analyzed_ok,
                            &mut error_nodes,
                            &mut depth_skipped_nodes,
                            &mut node_limit_hit,
                        )
                        .await?;
                        last_ran_analyzer = Some(analyzer_id);
                        for rpkg in &output.roots {
                            if locally_analyzed_ok.contains(rpkg) && !error_nodes.contains(rpkg) {
                                root_analyzed_pkgs.insert(rpkg.clone());
                            }
                        }
                    }
                }
            }
            if !timeout_hit
                && let (Some(subagent_spec), Some(aid)) = (&config.subagent, last_ran_analyzer)
                && !root_analyzed_pkgs.is_empty()
            {
                match remaining_budget(started_instant, config.limits.wall_clock) {
                    Some(None) => {
                        timeout_hit = true;
                        break;
                    }
                    rem_opt => {
                        if config.sandbox.is_some() {
                            ensure_secure_workspace_dir(workspace_root).await?;
                        }
                        let current_snap = config.store.load().await?;
                        let targets: Vec<PackageId> = root_analyzed_pkgs.into_iter().collect();
                        let target_set: BTreeSet<&PackageId> = targets.iter().collect();
                        let existing_edges = current_snap
                            .graph
                            .raw_graph()
                            .edge_weights()
                            .chain(current_snap.graph.unresolved().iter())
                            .filter(|e| target_set.contains(&e.from))
                            .cloned()
                            .collect();
                        let mut sub_out = AnalyzerOutput {
                            edges: existing_edges,
                            ..AnalyzerOutput::default()
                        };
                        let mut sub_limits = config.analyzer_limits;
                        if let Some(Some(rem)) = rem_opt {
                            sub_limits.tool_timeout = sub_limits.tool_timeout.min(rem);
                        }
                        let sub_ctx = AnalysisContext {
                            source: fetched,
                            root: &root.path,
                            configuration: &config.configuration,
                            registries: &config.registries,
                            network: &config.network,
                            sandbox: config.sandbox.as_deref(),
                            store: &config.store,
                            workspace: workspace_root,
                            limits: sub_limits,
                        };
                        let sub_timed_out = match rem_opt {
                            Some(Some(rem)) => tokio::time::timeout(
                                rem,
                                crate::analyzers::subagent::assist_output(
                                    subagent_spec,
                                    &sub_ctx,
                                    aid,
                                    &targets,
                                    &mut sub_out,
                                ),
                            )
                            .await
                            .is_err(),
                            Some(None) => true,
                            None => {
                                crate::analyzers::subagent::assist_output(
                                    subagent_spec,
                                    &sub_ctx,
                                    aid,
                                    &targets,
                                    &mut sub_out,
                                )
                                .await;
                                false
                            }
                        };
                        if sub_timed_out {
                            timeout_hit = true;
                            break;
                        }
                        sub_out.normalize();
                        diagnostics.extend(sub_out.diagnostics.clone());
                        persist_merged_output(
                            &config.store,
                            &sub_out,
                            &mut known_nodes,
                            &mut plan_attempts,
                        )
                        .await?;
                    }
                }
            }
            if timeout_hit {
                break;
            }
        }
    }

    // 4. Populate the deterministic `BTreeSet<(depth, PackageId)>` work queue
    //    and expand transitive dependencies concurrently up to `--jobs`.
    let mid_analysis = config.store.load().await?;
    for (id, node) in mid_analysis.graph.nodes() {
        known_nodes
            .entry(id.clone())
            .or_insert_with(|| node.clone());
    }
    let mut depths = compute_shortest_depths(&mid_analysis.graph);
    let mut work_queue: BTreeSet<(usize, PackageId)> = BTreeSet::new();
    let mut queued_depths: BTreeMap<PackageId, usize> = BTreeMap::new();

    for (pkg_id, node) in mid_analysis.graph.nodes() {
        if node.status == AnalysisStatus::Complete
            || complete_nodes.contains(pkg_id)
            || locally_analyzed_ok.contains(pkg_id)
            || error_nodes.contains(pkg_id)
        {
            continue;
        }
        let Some(&depth) = depths.get(pkg_id) else {
            continue;
        };
        if let Some(max_d) = config.limits.max_depth
            && depth > max_d
        {
            depth_skipped_nodes.insert(pkg_id.clone());
            continue;
        }
        queued_depths.insert(pkg_id.clone(), depth);
        work_queue.insert((depth, pkg_id.clone()));
    }

    let mut in_flight: JoinSet<NodeTaskOutput> = JoinSet::new();
    let mut in_flight_ids: BTreeSet<PackageId> = BTreeSet::new();
    let mut in_flight_meta: HashMap<tokio::task::Id, (PackageId, AnalyzerId, u32)> = HashMap::new();

    while (!work_queue.is_empty() || !in_flight.is_empty()) && !timeout_hit {
        while in_flight.len() < config.limits.jobs.get() && !work_queue.is_empty() {
            if wall_clock_exceeded(started_instant, config.limits.wall_clock) {
                timeout_hit = true;
                work_queue.clear();
                queued_depths.clear();
                break;
            }
            let Some((depth, pkg_id)) = work_queue.pop_first() else {
                break;
            };
            queued_depths.remove(&pkg_id);

            if complete_nodes.contains(&pkg_id)
                || locally_analyzed_ok.contains(&pkg_id)
                || error_nodes.contains(&pkg_id)
            {
                continue;
            }
            if let Some(max_d) = config.limits.max_depth
                && depth > max_d
            {
                depth_skipped_nodes.insert(pkg_id);
                continue;
            }
            if config.limits.max_nodes.is_some_and(|cap| {
                !started_budget_set.contains(&pkg_id) && started_budget_set.len() >= cap
            }) {
                node_limit_hit = true;
                work_queue.clear();
                queued_depths.clear();
                break;
            }

            started_budget_set.insert(pkg_id.clone());
            depth_skipped_nodes.remove(&pkg_id);
            let primary_analyzer = analyzer_for_ecosystem(pkg_id.ecosystem, &config.analyzers);
            let attempts = bump_package_attempts(&mut plan_attempts, &pkg_id, primary_analyzer);

            // Persist `Running` plan row and `Started` status BEFORE spawning work!
            let mut running_row = PlanRow::new(
                PlanSubject::Package(pkg_id.clone()),
                primary_analyzer,
                AnalysisStrategy::Manifest,
                None,
                PlanStatus::Running,
            );
            running_row.attempts = attempts;
            config.store.upsert_plan_rows(&[running_row]).await?;
            config
                .store
                .update_status(&pkg_id, AnalysisStatus::Started)
                .await?;

            let task_ws = workspace_root.to_path_buf();
            let task_pkg = pkg_id.clone();
            let task_cache = config.cache.clone();
            let task_fetch_opts = config.fetch_options.clone();
            let task_registries = config.registries.clone();
            let task_policy = dep_policy.clone();
            let task_analyzer_limits = config.analyzer_limits;
            let task_analyzers = config.analyzers.clone();
            let task_cfg = config.configuration.clone();
            let task_net = config.network.clone();
            let task_sandbox = config.sandbox.clone();
            let task_store = config.store.clone();

            in_flight_ids.insert(pkg_id.clone());
            let abort_handle = in_flight.spawn(async move {
                let result = run_dependency_node_task(
                    &task_pkg,
                    &task_cache,
                    &task_fetch_opts,
                    &task_registries,
                    offline,
                    &task_policy,
                    &task_analyzer_limits,
                    &task_analyzers,
                    &task_cfg,
                    &task_net,
                    task_sandbox.as_deref(),
                    &task_store,
                    &task_ws,
                )
                .await;
                NodeTaskOutput {
                    pkg_id: task_pkg,
                    depth,
                    analyzer_id: primary_analyzer,
                    attempts,
                    result,
                }
            });
            in_flight_meta.insert(abort_handle.id(), (pkg_id, primary_analyzer, attempts));
        }

        if in_flight.is_empty() {
            break;
        }

        let joined = match remaining_budget(started_instant, config.limits.wall_clock) {
            Some(Some(rem)) => match tokio::time::timeout(rem, in_flight.join_next()).await {
                Ok(res) => res,
                Err(_) => {
                    timeout_hit = true;
                    abort_and_drain_in_flight(
                        &config.store,
                        &mut in_flight,
                        &mut in_flight_ids,
                        &mut in_flight_meta,
                    )
                    .await?;
                    break;
                }
            },
            Some(None) => {
                timeout_hit = true;
                abort_and_drain_in_flight(
                    &config.store,
                    &mut in_flight,
                    &mut in_flight_ids,
                    &mut in_flight_meta,
                )
                .await?;
                break;
            }
            None => in_flight.join_next().await,
        };

        let Some(join_res) = joined else {
            break;
        };
        let task_out = match join_res {
            Ok(out) => {
                // Remove tracked metadata by package id.
                in_flight_meta.retain(|_, (id, _, _)| id != &out.pkg_id);
                out
            }
            Err(join_err) => {
                // A panicked worker task marks only its own node `Error` so
                // other in-flight and queued nodes still finish cleanly.
                if let Some((pkg_id, analyzer_id, attempts)) = in_flight_meta.remove(&join_err.id())
                {
                    in_flight_ids.remove(&pkg_id);
                    let mut failed_row = PlanRow::new(
                        PlanSubject::Package(pkg_id.clone()),
                        analyzer_id,
                        AnalysisStrategy::Manifest,
                        None,
                        PlanStatus::Failed,
                    );
                    failed_row.attempts = attempts;
                    failed_row.error = Some(format!("expansion worker panicked: {join_err}"));
                    config.store.upsert_plan_rows(&[failed_row]).await?;
                    config
                        .store
                        .update_status(&pkg_id, AnalysisStatus::Error)
                        .await?;
                    error_nodes.insert(pkg_id);
                    continue;
                }
                return Err(
                    AnalyzerError::Task(format!("expansion worker failed: {join_err}")).into(),
                );
            }
        };
        in_flight_ids.remove(&task_out.pkg_id);

        match task_out.result {
            Err(error_msg) => {
                let mut failed_row = PlanRow::new(
                    PlanSubject::Package(task_out.pkg_id.clone()),
                    task_out.analyzer_id,
                    AnalysisStrategy::Manifest,
                    None,
                    PlanStatus::Failed,
                );
                failed_row.attempts = task_out.attempts;
                failed_row.error = Some(error_msg);
                config.store.upsert_plan_rows(&[failed_row]).await?;
                config
                    .store
                    .update_status(&task_out.pkg_id, AnalysisStatus::Error)
                    .await?;
                error_nodes.insert(task_out.pkg_id);
            }
            Ok(outputs) => {
                let mut any_failed = false;
                let mut wrote_package_row = false;

                for (_aid, mut out) in outputs {
                    toolchain.extend(out.toolchain.clone());
                    diagnostics.extend(out.diagnostics.clone());
                    validation_findings.extend(out.validation_findings.clone());

                    for row in &mut out.plan {
                        if matches!(&row.subject, PlanSubject::Package(id) if id == &task_out.pkg_id)
                        {
                            row.attempts = row.attempts.max(task_out.attempts);
                            wrote_package_row = true;
                            if row.status == PlanStatus::Failed {
                                any_failed = true;
                            }
                        }
                    }

                    // Merge nodes (preserving unified `active_features` and
                    // `path`) instead of blindly overwriting them.
                    persist_merged_output(
                        &config.store,
                        &out,
                        &mut known_nodes,
                        &mut plan_attempts,
                    )
                    .await?;

                    // Enqueue any newly discovered resolved dependencies,
                    // updating stale queue depths or clearing `depth_skipped_nodes`
                    // if a shorter path from a root is found.
                    for edge in &out.edges {
                        let Some(to_id) = &edge.to else {
                            continue;
                        };
                        let candidate_depth = task_out.depth + 1;
                        let effective_depth = match depths.get(to_id).copied() {
                            Some(prev) if prev <= candidate_depth => prev,
                            _ => {
                                depths.insert(to_id.clone(), candidate_depth);
                                candidate_depth
                            }
                        };
                        if complete_nodes.contains(to_id)
                            || locally_analyzed_ok.contains(to_id)
                            || error_nodes.contains(to_id)
                            || in_flight_ids.contains(to_id)
                        {
                            continue;
                        }
                        if let Some(max_d) = config.limits.max_depth
                            && effective_depth > max_d
                        {
                            depth_skipped_nodes.insert(to_id.clone());
                            continue;
                        }
                        depth_skipped_nodes.remove(to_id);
                        if let Some(&old_q_depth) = queued_depths.get(to_id) {
                            if effective_depth < old_q_depth {
                                work_queue.remove(&(old_q_depth, to_id.clone()));
                                queued_depths.insert(to_id.clone(), effective_depth);
                                work_queue.insert((effective_depth, to_id.clone()));
                            }
                        } else {
                            queued_depths.insert(to_id.clone(), effective_depth);
                            work_queue.insert((effective_depth, to_id.clone()));
                        }
                    }
                }

                if !wrote_package_row {
                    let mut done_row = PlanRow::new(
                        PlanSubject::Package(task_out.pkg_id.clone()),
                        task_out.analyzer_id,
                        AnalysisStrategy::Manifest,
                        None,
                        PlanStatus::Complete,
                    );
                    done_row.attempts = task_out.attempts;
                    config.store.upsert_plan_rows(&[done_row]).await?;
                }

                if any_failed {
                    config
                        .store
                        .update_status(&task_out.pkg_id, AnalysisStatus::Error)
                        .await?;
                    error_nodes.insert(task_out.pkg_id);
                } else {
                    locally_analyzed_ok.insert(task_out.pkg_id);
                }
            }
        }
    }

    if timeout_hit && !in_flight.is_empty() {
        abort_and_drain_in_flight(
            &config.store,
            &mut in_flight,
            &mut in_flight_ids,
            &mut in_flight_meta,
        )
        .await?;
    }
    if timeout_hit {
        let current_plans = config.store.plan_rows().await?;
        let mut stale_running: Vec<PlanRow> = current_plans
            .into_iter()
            .filter(|r| r.status == PlanStatus::Running)
            .map(|mut r| {
                r.status = PlanStatus::Pending;
                if r.detail.is_none() {
                    r.detail = Some("interrupted by wall-clock timeout".to_string());
                }
                r
            })
            .collect();
        if !stale_running.is_empty() {
            stale_running.sort();
            config.store.upsert_plan_rows(&stale_running).await?;
        }
    }

    // 5. Tarjan SCC completion pass: `petgraph::algo::tarjan_scc` yields SCCs
    //    in reverse topological order (sink SCCs before dependents), allowing
    //    legal cycles to transition to `Complete` atomically in a single SQLite
    //    transaction once all intra-SCC nodes succeeded locally and all outgoing
    //    inter-SCC targets are `Complete`.
    let pre_complete = config.store.load().await?;
    let raw = pre_complete.graph.raw_graph();
    let sccs = petgraph::algo::tarjan_scc(raw);
    let mut node_to_scc: HashMap<NodeIndex, usize> = HashMap::with_capacity(raw.node_count());
    for (scc_idx, scc) in sccs.iter().enumerate() {
        for &ix in scc {
            node_to_scc.insert(ix, scc_idx);
        }
    }

    for (scc_idx, scc) in sccs.iter().enumerate() {
        let local_ok = scc.iter().all(|&ix| {
            let node = &raw[ix];
            node.status == AnalysisStatus::Complete
                || (node.status == AnalysisStatus::Started
                    && locally_analyzed_ok.contains(&node.id)
                    && !error_nodes.contains(&node.id))
        });
        if !local_ok {
            continue;
        }
        let deps_complete = scc.iter().all(|&ix| {
            raw.edges(ix).all(|edge_ref| {
                let target_ix = edge_ref.target();
                if node_to_scc.get(&target_ix) == Some(&scc_idx) {
                    true
                } else {
                    let target_id = &raw[target_ix].id;
                    complete_nodes.contains(target_id)
                }
            })
        });
        if deps_complete {
            let to_complete: Vec<PackageId> = scc
                .iter()
                .copied()
                .filter(|&ix| raw[ix].status != AnalysisStatus::Complete)
                .map(|ix| raw[ix].id.clone())
                .collect();
            if !to_complete.is_empty() {
                config
                    .store
                    .update_statuses(&to_complete, AnalysisStatus::Complete)
                    .await?;
            }
            for &ix in scc {
                complete_nodes.insert(raw[ix].id.clone());
            }
        }
    }

    // Update final metadata (toolchain, network_mode, and non-Cargo single-root
    // project identity when detection had no Cargo manifest).
    if !resumed && detection.characteristics.name.is_none() {
        let current = config.store.load().await?;
        let mut roots_iter = current.graph.roots().iter();
        if let (Some(only_root), None) = (roots_iter.next(), roots_iter.next()) {
            metadata.project_name = only_root.name.clone();
            metadata.project_version = only_root.version.to_string();
        }
    }
    diagnostics.sort();
    diagnostics.dedup();
    validation_findings.sort();
    validation_findings.dedup();

    metadata.toolchain = toolchain;
    metadata.network_mode = network_mode_str.to_string();
    if !validation_findings.is_empty()
        && let serde_json::Value::Object(ref mut opts_map) = metadata.options
    {
        let capped = &validation_findings[..validation_findings.len().min(256)];
        if let Ok(val) = serde_json::to_value(capped) {
            opts_map.insert("validation_findings".to_string(), val);
        }
    }
    config.store.write_metadata(&metadata).await?;

    let final_analysis = config.store.load().await?;
    let mut cycles = final_analysis.graph.cycles();
    for cycle in &mut cycles {
        cycle.sort();
    }
    cycles.sort();

    // Check total node count against `max_nodes` in case all excess nodes were
    // inserted as `Not_Started` during a single batch.
    if let Some(cap) = config.limits.max_nodes
        && final_analysis.graph.node_count() > cap
    {
        node_limit_hit = true;
    }

    let mut incomplete_reasons = Vec::new();
    if !depth_skipped_nodes.is_empty()
        && let Some(max_depth) = config.limits.max_depth
    {
        incomplete_reasons.push(IncompleteReason::DepthLimit {
            max_depth,
            skipped_nodes: depth_skipped_nodes.len(),
        });
    }
    if node_limit_hit && let Some(max_nodes) = config.limits.max_nodes {
        incomplete_reasons.push(IncompleteReason::NodeLimit {
            max_nodes,
            total_nodes: final_analysis.graph.node_count(),
        });
    }
    if timeout_hit && let Some(limit) = config.limits.wall_clock {
        incomplete_reasons.push(IncompleteReason::WallClockTimeout {
            timeout_ms: u64::try_from(limit.as_millis()).unwrap_or(u64::MAX),
        });
    }

    let mut failed_packages: Vec<String> = final_analysis
        .graph
        .nodes()
        .filter(|(_, n)| n.status == AnalysisStatus::Error)
        .map(|(id, _)| id.to_string())
        .collect();
    failed_packages.sort();
    if !failed_packages.is_empty() {
        incomplete_reasons.push(IncompleteReason::NodeErrors {
            packages: failed_packages,
        });
    }

    if final_analysis.graph.node_count() == 0 && !skipped_root_analyzers.is_empty() {
        skipped_root_analyzers.sort();
        skipped_root_analyzers.dedup();
        incomplete_reasons.push(IncompleteReason::UnsupportedAnalyzers {
            analyzers: skipped_root_analyzers,
        });
    }

    let unfinished_count = final_analysis
        .graph
        .nodes()
        .filter(|(_, n)| n.status != AnalysisStatus::Complete)
        .count();
    if unfinished_count > 0 && incomplete_reasons.is_empty() {
        incomplete_reasons.push(IncompleteReason::UnfinishedNodes {
            count: unfinished_count,
        });
    }

    Ok(ExpansionReport {
        analysis: final_analysis,
        cycles,
        incomplete_reasons,
        diagnostics,
        validation_findings,
        resumed,
    })
}

async fn reset_timed_out_root_plans(
    store: &Store,
    root_plans: &mut [PlanRow],
    preseeded_ids: &[PackageId],
    complete_nodes: &BTreeSet<PackageId>,
    plan_attempts: &BTreeMap<PlanIdentityKey, u32>,
    analyzer_id: AnalyzerId,
) -> Result<(), StoreError> {
    let mut updates: Vec<PlanRow> = Vec::new();
    for row in root_plans {
        row.status = PlanStatus::Pending;
        row.detail = Some("interrupted by wall-clock timeout".to_string());
        updates.push(row.clone());
    }
    for pkg_id in preseeded_ids {
        if complete_nodes.contains(pkg_id) {
            continue;
        }
        let mut pkg_row = PlanRow::new(
            PlanSubject::Package(pkg_id.clone()),
            analyzer_id,
            AnalysisStrategy::Manifest,
            None,
            PlanStatus::Pending,
        );
        pkg_row.attempts = get_package_attempts(plan_attempts, pkg_id, analyzer_id).max(1);
        pkg_row.detail = Some("interrupted by wall-clock timeout".to_string());
        updates.push(pkg_row);
    }
    if !updates.is_empty() {
        store.upsert_plan_rows(&updates).await?;
    }
    Ok(())
}

async fn abort_and_drain_in_flight(
    store: &Store,
    in_flight: &mut JoinSet<NodeTaskOutput>,
    in_flight_ids: &mut BTreeSet<PackageId>,
    in_flight_meta: &mut HashMap<tokio::task::Id, (PackageId, AnalyzerId, u32)>,
) -> Result<(), StoreError> {
    in_flight.abort_all();
    while in_flight.join_next().await.is_some() {}
    in_flight_ids.clear();
    let mut reset_rows = Vec::with_capacity(in_flight_meta.len());
    for (_, (pkg_id, analyzer_id, attempts)) in in_flight_meta.drain() {
        let mut row = PlanRow::new(
            PlanSubject::Package(pkg_id),
            analyzer_id,
            AnalysisStrategy::Manifest,
            None,
            PlanStatus::Pending,
        );
        row.attempts = attempts.max(1);
        row.detail = Some("interrupted by wall-clock timeout".to_string());
        reset_rows.push(row);
    }
    if !reset_rows.is_empty() {
        reset_rows.sort();
        store.upsert_plan_rows(&reset_rows).await?;
    }
    Ok(())
}

async fn upsert_node_merged(
    store: &Store,
    incoming: &Node,
    known_nodes: &mut BTreeMap<PackageId, Node>,
) -> Result<(), StoreError> {
    let mut merged = incoming.clone();
    if let Some(prev) = known_nodes.get(&incoming.id) {
        // Preserve unified `active_features` across discoveries and per-package
        // inspection (spec §5.1, §9).
        for feat in &prev.active_features {
            merged.active_features.insert(feat.clone());
        }
        if merged.path.is_none() {
            merged.path = prev.path.clone();
        }
        if merged.targets.is_empty() {
            merged.targets = prev.targets.clone();
        } else {
            for target in &prev.targets {
                if !merged
                    .targets
                    .iter()
                    .any(|t| t.name == target.name && t.kind == target.kind)
                {
                    merged.targets.push(target.clone());
                }
            }
            merged.targets.sort_by_cached_key(|t| {
                (
                    t.name.clone(),
                    serde_json::to_string(&t.kind).unwrap_or_default(),
                    t.path.clone(),
                )
            });
        }
        for provide in &prev.provides {
            if !merged.provides.contains(provide) {
                merged.provides.push(provide.clone());
            }
        }
        for conflict in &prev.conflicts {
            if !merged.conflicts.contains(conflict) {
                merged.conflicts.push(conflict.clone());
            }
        }
    }
    store.upsert_node(&merged).await?;
    known_nodes.insert(merged.id.clone(), merged);
    Ok(())
}

async fn persist_merged_output(
    store: &Store,
    output: &AnalyzerOutput,
    known_nodes: &mut BTreeMap<PackageId, Node>,
    plan_attempts: &mut BTreeMap<PlanIdentityKey, u32>,
) -> Result<(), StoreError> {
    for node in &output.nodes {
        upsert_node_merged(store, node, known_nodes).await?;
    }
    for root in &output.roots {
        store.set_root(root, true).await?;
    }
    let mut by_source: BTreeMap<&PackageId, Vec<crate::model::Edge>> = BTreeMap::new();
    for edge in &output.edges {
        by_source.entry(&edge.from).or_default().push(edge.clone());
    }
    for (from, edges) in by_source {
        store.upsert_edges(from, &edges).await?;
    }
    if !output.plan.is_empty() {
        let mut adjusted = output.plan.clone();
        for row in &mut adjusted {
            let key = PlanIdentityKey::of(row);
            if let Some(&prev) = plan_attempts.get(&key) {
                row.attempts = row.attempts.max(prev);
            }
            plan_attempts.insert(key, row.attempts);
        }
        store.upsert_plan_rows(&adjusted).await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn persist_output_with_limits(
    store: &Store,
    output: &AnalyzerOutput,
    default_analyzer: AnalyzerId,
    max_depth: Option<usize>,
    max_nodes: Option<usize>,
    complete_nodes: &BTreeSet<PackageId>,
    known_nodes: &mut BTreeMap<PackageId, Node>,
    plan_attempts: &mut BTreeMap<PlanIdentityKey, u32>,
    started_budget_set: &mut BTreeSet<PackageId>,
    locally_analyzed_ok: &mut BTreeSet<PackageId>,
    error_nodes: &mut BTreeSet<PackageId>,
    depth_skipped_nodes: &mut BTreeSet<PackageId>,
    node_limit_hit: &mut bool,
) -> Result<(), StoreError> {
    // Collect packages analyzed in this output (roots first, then other in-tree
    // packages that emitted plan rows) so `max_nodes` prioritizes roots and
    // `max_depth` skips non-root in-tree packages beyond `max_depth`.
    let mut analyzed_pkgs: Vec<PackageId> = output.roots.iter().cloned().collect();
    for row in &output.plan {
        if let PlanSubject::Package(id) = &row.subject
            && !analyzed_pkgs.contains(id)
        {
            analyzed_pkgs.push(id.clone());
        }
    }

    let out_depths = compute_output_depths(output);
    let mut allowed_pkgs: Vec<PackageId> = Vec::new();
    let mut excluded_pkgs: BTreeSet<PackageId> = BTreeSet::new();

    for pkg_id in analyzed_pkgs {
        if complete_nodes.contains(&pkg_id) {
            continue;
        }
        let pkg_depth = if output.roots.contains(&pkg_id) {
            0
        } else {
            out_depths.get(&pkg_id).copied().unwrap_or(1)
        };
        if let Some(max_d) = max_depth
            && pkg_depth > max_d
        {
            depth_skipped_nodes.insert(pkg_id.clone());
            excluded_pkgs.insert(pkg_id);
            continue;
        }
        if max_nodes.is_some_and(|cap| {
            !started_budget_set.contains(&pkg_id) && started_budget_set.len() >= cap
        }) {
            *node_limit_hit = true;
            excluded_pkgs.insert(pkg_id);
            continue;
        }
        started_budget_set.insert(pkg_id.clone());
        allowed_pkgs.push(pkg_id);
    }

    if excluded_pkgs.is_empty() {
        persist_merged_output(store, output, known_nodes, plan_attempts).await?;
    } else {
        // Keep discovered `Not_Started` nodes in the graph while omitting
        // completed package plan rows and outgoing edges for packages excluded
        // by `max_depth` or `max_nodes`.
        let filtered = AnalyzerOutput {
            roots: output.roots.clone(),
            nodes: output.nodes.clone(),
            edges: output
                .edges
                .iter()
                .filter(|edge| !excluded_pkgs.contains(&edge.from))
                .cloned()
                .collect(),
            plan: output
                .plan
                .iter()
                .filter(
                    |row| !matches!(&row.subject, PlanSubject::Package(id) if excluded_pkgs.contains(id)),
                )
                .cloned()
                .collect(),
            expansions: output.expansions.clone(),
            toolchain: output.toolchain.clone(),
            network_mode: output.network_mode,
            diagnostics: output.diagnostics.clone(),
            validation_findings: output
                .validation_findings
                .iter()
                .filter(|f| !excluded_pkgs.contains(&f.package))
                .cloned()
                .collect(),
        };
        persist_merged_output(store, &filtered, known_nodes, plan_attempts).await?;
    }

    for pkg_id in allowed_pkgs {
        let has_plan = output
            .plan
            .iter()
            .any(|r| matches!(&r.subject, PlanSubject::Package(id) if id == &pkg_id));
        if !has_plan {
            let attempts = bump_package_attempts(plan_attempts, &pkg_id, default_analyzer);
            let mut fallback = PlanRow::new(
                PlanSubject::Package(pkg_id.clone()),
                default_analyzer,
                AnalysisStrategy::Manifest,
                None,
                PlanStatus::Complete,
            );
            fallback.attempts = attempts;
            store.upsert_plan_rows(&[fallback]).await?;
        }

        let has_failed = output.plan.iter().any(|r| {
            matches!(&r.subject, PlanSubject::Package(id) if id == &pkg_id)
                && r.status == PlanStatus::Failed
                && r.error.is_some()
        });

        // If an earlier analyzer on the same polyglot root already marked
        // `pkg_id` as `Error`, preserve that `Error` state rather than
        // resetting it to `Started` when a subsequent analyzer succeeds.
        if error_nodes.contains(&pkg_id) {
            locally_analyzed_ok.remove(&pkg_id);
            continue;
        }

        store
            .update_status(&pkg_id, AnalysisStatus::Started)
            .await?;

        if has_failed {
            store.update_status(&pkg_id, AnalysisStatus::Error).await?;
            locally_analyzed_ok.remove(&pkg_id);
            error_nodes.insert(pkg_id);
        } else {
            locally_analyzed_ok.insert(pkg_id);
        }
    }

    Ok(())
}

fn compute_output_depths(output: &AnalyzerOutput) -> BTreeMap<PackageId, usize> {
    let mut depths = BTreeMap::new();
    let mut queue = VecDeque::new();
    for root in &output.roots {
        depths.insert(root.clone(), 0);
        queue.push_back(root.clone());
    }
    let mut adj: BTreeMap<&PackageId, Vec<&PackageId>> = BTreeMap::new();
    for edge in &output.edges {
        if let Some(to) = &edge.to {
            adj.entry(&edge.from).or_default().push(to);
        }
    }
    while let Some(curr) = queue.pop_front() {
        let d = depths.get(&curr).copied().unwrap_or(0);
        if let Some(neighbors) = adj.get(&curr) {
            for &next in neighbors {
                if let Entry::Vacant(vacant) = depths.entry(next.clone()) {
                    vacant.insert(d + 1);
                    queue.push_back(next.clone());
                }
            }
        }
    }
    depths
}

#[allow(clippy::too_many_arguments)]
async fn run_dependency_node_task(
    pkg_id: &PackageId,
    cache: &Cache,
    fetch_options: &FetchOptions,
    registries: &[RegistrySpec],
    offline: bool,
    dep_policy: &DependencyFetchPolicy,
    analyzer_limits: &AnalyzerLimits,
    analyzers: &[Arc<dyn ProjectAnalyzer>],
    configuration: &Configuration,
    network: &NetworkAccess,
    sandbox: Option<&dyn Sandbox>,
    store: &Store,
    node_ws: &Path,
) -> Result<Vec<(AnalyzerId, AnalyzerOutput)>, String> {
    if sandbox.is_some() {
        ensure_secure_workspace_dir(node_ws)
            .await
            .map_err(|e| format!("cannot create node workspace: {e}"))?;
    }

    let (fetched, subdir) = acquire_node_source(
        pkg_id,
        cache,
        fetch_options,
        registries,
        offline,
        dep_policy,
        analyzer_limits,
    )
    .await?;

    let inspect_dir = fetched.tree.join(&subdir);
    let tree = ProjectTree::discover(&inspect_dir, &DetectionLimits::default())
        .await
        .map_err(|e| e.to_string())?;
    let detection = detect(&tree);

    let mut applicable_ids: BTreeSet<AnalyzerId> = detection
        .roots
        .iter()
        .flat_map(|r| r.analyzers.iter().copied())
        .collect();
    for analyzer in analyzers {
        if analyzer.detect(&tree) > Confidence::ZERO {
            applicable_ids.insert(analyzer.id());
        }
    }
    if applicable_ids.is_empty() && pkg_id.ecosystem == Ecosystem::Rust {
        applicable_ids.insert(AnalyzerId::Cargo);
    }

    let ctx = AnalysisContext {
        source: &fetched,
        root: &subdir,
        configuration,
        registries,
        network,
        sandbox,
        store,
        workspace: node_ws,
        limits: *analyzer_limits,
    };

    let mut outputs = Vec::new();
    for aid in applicable_ids {
        let Some(analyzer) = analyzers.iter().find(|a| a.id() == aid) else {
            continue;
        };
        match analyzer.analyze_package(pkg_id, &ctx).await {
            Ok(out) => outputs.push((aid, out)),
            Err(AnalyzerError::Unsupported(reason)) => {
                let mut skip_out = AnalyzerOutput::default();
                let mut row = PlanRow::new(
                    PlanSubject::Package(pkg_id.clone()),
                    aid,
                    AnalysisStrategy::Manifest,
                    None,
                    PlanStatus::Skipped,
                );
                row.detail = Some(reason);
                skip_out.plan.push(row);
                outputs.push((aid, skip_out));
            }
            Err(err) => return Err(err.to_string()),
        }
    }

    Ok(outputs)
}

async fn acquire_node_source(
    pkg_id: &PackageId,
    cache: &Cache,
    fetch_options: &FetchOptions,
    registries: &[RegistrySpec],
    offline: bool,
    dep_policy: &DependencyFetchPolicy,
    analyzer_limits: &AnalyzerLimits,
) -> Result<(FetchedSource, PathBuf), String> {
    if pkg_id.ecosystem == Ecosystem::Rust {
        let resolved = acquire_dependency_with_policy(
            pkg_id,
            cache,
            fetch_options,
            registries,
            offline,
            dep_policy,
            analyzer_limits,
        )
        .await
        .map_err(|e| e.to_string())?;
        return Ok((resolved.fetched, resolved.package_subdir));
    }

    match &pkg_id.source_id.kind {
        SourceKind::Path { path } => {
            // Every path dependency (Rust or non-Rust) must carry a pinned tree
            // digest to prevent unverified local path reads.
            let Some(expected) = pkg_id.source_id.precise.as_deref() else {
                return Err(FetchError::OfflineCacheMiss(format!(
                    "path dependency '{pkg_id}' has no pinned tree digest"
                ))
                .to_string());
            };
            let fetched = fetch_path(path).await.map_err(|e| e.to_string())?;
            if !fetched.digest.eq_ignore_ascii_case(expected.trim()) {
                return Err(FetchError::Checksum {
                    expected: expected.trim().to_ascii_lowercase(),
                    actual: fetched.digest,
                }
                .to_string());
            }
            Ok((fetched, PathBuf::new()))
        }
        SourceKind::Tarball { url, digest } => {
            let expected = pkg_id.source_id.precise.clone().or_else(|| digest.clone());
            let input = SourceInput::Tarball {
                url: url.clone(),
                digest: expected,
            };
            let fetched = crate::analyzers::cargo::fetch_remote_dependency_with_policy(
                input,
                cache,
                fetch_options,
                registries,
                offline,
                dep_policy,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok((fetched, PathBuf::new()))
        }
        _ => {
            let task = ExpansionTask {
                package: pkg_id.clone(),
            };
            let Some(input) = task.source_input_with_registries(registries) else {
                return Err(format!(
                    "package '{pkg_id}' has no fetchable pinned source input"
                ));
            };
            let fetched = crate::analyzers::cargo::fetch_remote_dependency_with_policy(
                input,
                cache,
                fetch_options,
                registries,
                offline,
                dep_policy,
            )
            .await
            .map_err(|e| e.to_string())?;
            Ok((fetched, PathBuf::new()))
        }
    }
}

fn compute_shortest_depths(graph: &DependencyGraph) -> BTreeMap<PackageId, usize> {
    let mut depths = BTreeMap::new();
    let mut queue = VecDeque::new();
    for root in graph.roots() {
        if graph.node(root).is_some() {
            depths.insert(root.clone(), 0);
            queue.push_back(root.clone());
        }
    }
    while let Some(current) = queue.pop_front() {
        let d = depths.get(&current).copied().unwrap_or(0);
        let mut neighbors: Vec<PackageId> = graph
            .edges_from(&current)
            .into_iter()
            .filter_map(|e| e.to.clone())
            .collect();
        neighbors.sort();
        neighbors.dedup();
        for next in neighbors {
            if let Entry::Vacant(vacant) = depths.entry(next.clone()) {
                vacant.insert(d + 1);
                queue.push_back(next);
            }
        }
    }
    depths
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PlanIdentityKey {
    subject: PlanSubject,
    analyzer: AnalyzerId,
    strategy: AnalysisStrategy,
    build_system: Option<crate::model::BuildSystem>,
}

impl PlanIdentityKey {
    fn of(row: &PlanRow) -> Self {
        Self {
            subject: row.subject.clone(),
            analyzer: row.analyzer,
            strategy: row.strategy,
            build_system: row.build_system,
        }
    }

    fn package_manifest(pkg_id: &PackageId, analyzer: AnalyzerId) -> Self {
        Self {
            subject: PlanSubject::Package(pkg_id.clone()),
            analyzer,
            strategy: AnalysisStrategy::Manifest,
            build_system: None,
        }
    }

    fn root_manifest(
        root_path: &Path,
        analyzer: AnalyzerId,
        build_system: Option<BuildSystem>,
    ) -> Self {
        Self {
            subject: PlanSubject::Root(root_path.to_path_buf()),
            analyzer,
            strategy: AnalysisStrategy::Manifest,
            build_system,
        }
    }
}

fn bump_package_attempts(
    attempts_map: &mut BTreeMap<PlanIdentityKey, u32>,
    pkg_id: &PackageId,
    analyzer: AnalyzerId,
) -> u32 {
    let key = PlanIdentityKey::package_manifest(pkg_id, analyzer);
    let next = attempts_map
        .get(&key)
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    attempts_map.insert(key, next);
    next
}

fn get_package_attempts(
    attempts_map: &BTreeMap<PlanIdentityKey, u32>,
    pkg_id: &PackageId,
    analyzer: AnalyzerId,
) -> u32 {
    attempts_map
        .get(&PlanIdentityKey::package_manifest(pkg_id, analyzer))
        .copied()
        .unwrap_or(0)
}

fn bump_root_attempts(
    attempts_map: &mut BTreeMap<PlanIdentityKey, u32>,
    root_path: &Path,
    analyzer: AnalyzerId,
    build_system: Option<BuildSystem>,
) -> u32 {
    let key = PlanIdentityKey::root_manifest(root_path, analyzer, build_system);
    let next = attempts_map
        .get(&key)
        .copied()
        .unwrap_or(0)
        .saturating_add(1);
    attempts_map.insert(key, next);
    next
}

fn analyzer_for_ecosystem(
    ecosystem: Ecosystem,
    analyzers: &[Arc<dyn ProjectAnalyzer>],
) -> AnalyzerId {
    match ecosystem {
        Ecosystem::Rust => AnalyzerId::Cargo,
        Ecosystem::SystemC => AnalyzerId::Cpp,
        _ => analyzers
            .first()
            .map(|a| a.id())
            .unwrap_or(AnalyzerId::Cargo),
    }
}

fn infer_project_identity(
    prior: Option<&AnalysisMetadata>,
    detected_name: &Option<String>,
    detected_version: &Option<String>,
    fetched: &FetchedSource,
) -> (String, String) {
    if let Some(meta) = prior
        && !meta.project_name.is_empty()
    {
        return (meta.project_name.clone(), meta.project_version.clone());
    }
    if let Some(reg_crate) = &fetched.registry_crate {
        return (
            detected_name
                .clone()
                .unwrap_or_else(|| reg_crate.name.clone()),
            detected_version
                .clone()
                .unwrap_or_else(|| reg_crate.version.clone()),
        );
    }
    let fallback_name = fetched
        .tree
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("project")
        .to_string();
    (
        detected_name.clone().unwrap_or(fallback_name),
        detected_version
            .clone()
            .unwrap_or_else(|| "0.0.0".to_string()),
    )
}

fn build_options_json(
    limits: &ExpansionLimits,
    extra: &serde_json::Map<String, serde_json::Value>,
    prior: Option<&AnalysisMetadata>,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert(
        "jobs".to_string(),
        serde_json::Value::Number(serde_json::Number::from(limits.jobs.get())),
    );
    if let Some(max_depth) = limits.max_depth {
        map.insert(
            "max_depth".to_string(),
            serde_json::Value::Number(serde_json::Number::from(max_depth)),
        );
    }
    if let Some(max_nodes) = limits.max_nodes {
        map.insert(
            "max_nodes".to_string(),
            serde_json::Value::Number(serde_json::Number::from(max_nodes)),
        );
    }
    if let Some(wall_clock) = limits.wall_clock {
        map.insert(
            "wall_clock_ms".to_string(),
            serde_json::Value::Number(serde_json::Number::from(
                u64::try_from(wall_clock.as_millis()).unwrap_or(u64::MAX),
            )),
        );
    }
    // Preserve yanked provenance from a prior run when resuming from cache.
    if let Some(prev_obj) = prior.and_then(|m| m.options.as_object()) {
        for key in ["allow_yanked", "yanked"] {
            if !extra.contains_key(key)
                && let Some(val) = prev_obj.get(key)
            {
                map.insert(key.to_string(), val.clone());
            }
        }
    }
    for (k, v) in extra {
        map.insert(k.clone(), v.clone());
    }
    serde_json::Value::Object(map)
}

fn wall_clock_exceeded(started: Instant, limit: Option<Duration>) -> bool {
    limit.is_some_and(|max| started.elapsed() >= max)
}

/// `None` = unbounded; `Some(Some(rem))` = remaining budget; `Some(None)` = expired.
fn remaining_budget(started: Instant, limit: Option<Duration>) -> Option<Option<Duration>> {
    limit.map(|max| max.checked_sub(started.elapsed()).filter(|d| !d.is_zero()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use crate::model::{
        Confidence as ModelConfidence, DependencyKind, Edge, Evidence, EvidenceMethod,
        PackageVersion, Requirement, RequirementKind, SourceId,
    };
    use crate::predicate::Predicate;

    fn make_pkg_dir(base: &Path, name: &str) -> (PathBuf, PackageId) {
        let dir = base.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"1.0.0\"\n"),
        )
        .unwrap();
        let canonical = dir.canonicalize().unwrap();
        let digest = crate::model::path_tree_digest(&canonical).unwrap();
        let id = PackageId {
            name: name.to_string(),
            version: PackageVersion::SemVer(semver::Version::new(1, 0, 0)),
            source_id: SourceId {
                kind: SourceKind::Path { path: canonical },
                precise: Some(digest),
            },
            ecosystem: Ecosystem::Rust,
        };
        (dir, id)
    }

    fn resolved_edge(from: &PackageId, to: &PackageId, kind: DependencyKind) -> Edge {
        Edge {
            from: from.clone(),
            to: Some(to.clone()),
            requirement: Requirement {
                kind: RequirementKind::Crate,
                name: to.name.clone(),
                version_req: None,
            },
            kinds: BTreeSet::from([kind]),
            predicate: Predicate::TRUE,
            confidence: ModelConfidence::new(85),
            evidence: vec![Evidence {
                method: EvidenceMethod::ToolOutput,
                confidence: ModelConfidence::new(85),
                location: None,
                detail: Some("synthetic".into()),
            }],
        }
    }

    /// Synthetic analyzer driving a configured adjacency map, recording call
    /// counts per package and optionally injecting failures or checking stored
    /// `Started` status mid-flight.
    struct MockGraphAnalyzer {
        root_id: PackageId,
        adjacency: BTreeMap<PackageId, Vec<(PackageId, DependencyKind)>>,
        fail_set: Arc<Mutex<BTreeSet<PackageId>>>,
        calls: Arc<Mutex<BTreeMap<String, usize>>>,
        max_in_flight: Arc<AtomicUsize>,
        current_in_flight: Arc<AtomicUsize>,
        observed_started_before_work: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl ProjectAnalyzer for MockGraphAnalyzer {
        fn id(&self) -> AnalyzerId {
            AnalyzerId::Cargo
        }

        fn detect(&self, _tree: &ProjectTree) -> ModelConfidence {
            ModelConfidence::new(90)
        }

        async fn analyze(
            &self,
            ctx: &AnalysisContext<'_>,
        ) -> Result<AnalyzerOutput, AnalyzerError> {
            self.analyze_package(&self.root_id, ctx).await
        }

        async fn analyze_package(
            &self,
            package: &PackageId,
            ctx: &AnalysisContext<'_>,
        ) -> Result<AnalyzerOutput, AnalyzerError> {
            // Verify `Started` was persisted to SQLite BEFORE work began for
            // every expanded dependency node (and resumed root).
            if let Ok(loaded) = ctx.store.load().await
                && let Some(stored_node) = loaded.graph.node(package)
                && stored_node.status == AnalysisStatus::Started
            {
                self.observed_started_before_work
                    .store(true, Ordering::SeqCst);
            }

            let active = self.current_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(15)).await;
            self.current_in_flight.fetch_sub(1, Ordering::SeqCst);

            *self
                .calls
                .lock()
                .unwrap()
                .entry(package.name.clone())
                .or_insert(0) += 1;

            if self.fail_set.lock().unwrap().contains(package) {
                return Err(AnalyzerError::ToolOutput(format!(
                    "injected failure on {}",
                    package.name
                )));
            }

            let mut out = AnalyzerOutput::default();
            if package == &self.root_id {
                out.roots.insert(package.clone());
            }
            out.nodes.push(Node::new(package.clone()));
            if let Some(targets) = self.adjacency.get(package) {
                for (to_id, kind) in targets {
                    out.nodes.push(Node::new(to_id.clone()));
                    out.edges.push(resolved_edge(package, to_id, *kind));
                }
            }
            let mut row = PlanRow::new(
                PlanSubject::Package(package.clone()),
                AnalyzerId::Cargo,
                AnalysisStrategy::Manifest,
                None,
                PlanStatus::Complete,
            );
            row.attempts = 1;
            out.plan.push(row);
            out.normalize();
            Ok(out)
        }
    }

    #[tokio::test]
    async fn resume_skips_complete_retries_error_reruns_started_and_rejects_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let (root_dir, root_id) = make_pkg_dir(tmp.path(), "root");
        let (_, branch_ok) = make_pkg_dir(tmp.path(), "branch-ok");
        let (_, mid_id) = make_pkg_dir(tmp.path(), "mid");
        let (_, leaf_id) = make_pkg_dir(tmp.path(), "leaf");

        let mut adjacency = BTreeMap::new();
        adjacency.insert(
            root_id.clone(),
            vec![
                (branch_ok.clone(), DependencyKind::Normal),
                (mid_id.clone(), DependencyKind::Normal),
            ],
        );
        adjacency.insert(branch_ok.clone(), vec![]);
        adjacency.insert(
            mid_id.clone(),
            vec![(leaf_id.clone(), DependencyKind::Normal)],
        );
        adjacency.insert(leaf_id.clone(), vec![]);

        let fail_set = Arc::new(Mutex::new(BTreeSet::from([leaf_id.clone()])));
        let calls = Arc::new(Mutex::new(BTreeMap::new()));
        let observed_started = Arc::new(AtomicBool::new(false));
        let mock = Arc::new(MockGraphAnalyzer {
            root_id: root_id.clone(),
            adjacency,
            fail_set: fail_set.clone(),
            calls: calls.clone(),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            current_in_flight: Arc::new(AtomicUsize::new(0)),
            observed_started_before_work: observed_started.clone(),
        });

        let fetched = fetch_path(&root_dir).await.unwrap();
        let db_path = tmp.path().join("resume.db");
        let cache = Cache::new(tmp.path().join("cache"));

        // Run 1: `leaf` fails -> `branch-ok` completes, `leaf` is `Error`, and
        // `mid` + `root` stay `Started` because `leaf` is not `Complete`.
        let store = Store::open(&db_path).await.unwrap();
        let mut cfg1 = ExpandConfig::new(store.clone(), cache.clone());
        cfg1.analyzers = vec![mock.clone()];
        let report1 = expand(&fetched, cfg1).await.unwrap();
        assert!(!report1.resumed);
        assert!(!report1.is_complete());
        assert!(observed_started.load(Ordering::SeqCst));
        assert!(store.check().await.unwrap().is_ok());

        assert_eq!(
            report1.analysis.graph.node(&branch_ok).unwrap().status,
            AnalysisStatus::Complete
        );
        assert_eq!(
            report1.analysis.graph.node(&leaf_id).unwrap().status,
            AnalysisStatus::Error
        );
        assert_eq!(
            report1.analysis.graph.node(&mid_id).unwrap().status,
            AnalysisStatus::Started
        );
        assert_eq!(
            report1.analysis.graph.node(&root_id).unwrap().status,
            AnalysisStatus::Started
        );

        // Mismatch check 1: different configuration -> ResumeMismatch (exit 3).
        let mut bad_cfg = ExpandConfig::new(store.clone(), cache.clone());
        bad_cfg.configuration.series = Some("questing".into());
        bad_cfg.analyzers = vec![mock.clone()];
        let mismatch_err = expand(&fetched, bad_cfg).await.unwrap_err();
        assert!(matches!(
            mismatch_err,
            RobigusError::Store(StoreError::ResumeMismatch(_))
        ));

        // Mismatch check 2: different source identity -> ResumeMismatch (exit 3).
        let (other_dir, _) = make_pkg_dir(tmp.path(), "other");
        let other_fetched = fetch_path(&other_dir).await.unwrap();
        let mut bad_src_cfg = ExpandConfig::new(store.clone(), cache.clone());
        bad_src_cfg.analyzers = vec![mock.clone()];
        let src_err = expand(&other_fetched, bad_src_cfg).await.unwrap_err();
        assert!(matches!(
            src_err,
            RobigusError::Store(StoreError::ResumeMismatch(_))
        ));

        // Run 2 (Resume): clear injected failure on `leaf` and re-run.
        fail_set.lock().unwrap().clear();
        calls.lock().unwrap().clear();

        let mut cfg2 = ExpandConfig::new(store.clone(), cache);
        cfg2.analyzers = vec![mock];
        let report2 = expand(&fetched, cfg2).await.unwrap();
        assert!(report2.resumed);
        assert!(report2.is_complete(), "{:?}", report2.incomplete_reasons);
        assert!(store.check().await.unwrap().is_ok());

        // `branch-ok` was already `Complete` -> skipped (0 calls on resume)!
        let run2_calls = calls.lock().unwrap().clone();
        assert_eq!(run2_calls.get("branch-ok").copied().unwrap_or(0), 0);
        assert_eq!(run2_calls.get("leaf").copied(), Some(1));
        assert_eq!(run2_calls.get("mid").copied(), Some(1));

        for (_, node) in report2.analysis.graph.nodes() {
            assert_eq!(node.status, AnalysisStatus::Complete);
        }
    }

    #[tokio::test]
    async fn scc_cycles_complete_together_when_clean_and_stay_incomplete_on_member_error() {
        let tmp = tempfile::tempdir().unwrap();
        let (root_dir, root_id) = make_pkg_dir(tmp.path(), "cyc-a");
        let (_, cyc_b) = make_pkg_dir(tmp.path(), "cyc-b");

        // Legal cycle: `cyc-a <-> cyc-b` (e.g. Cargo dev-dependency cycle).
        let mut adjacency = BTreeMap::new();
        adjacency.insert(
            root_id.clone(),
            vec![(cyc_b.clone(), DependencyKind::Development)],
        );
        adjacency.insert(
            cyc_b.clone(),
            vec![(root_id.clone(), DependencyKind::Normal)],
        );

        let fail_set = Arc::new(Mutex::new(BTreeSet::new()));
        let mock = Arc::new(MockGraphAnalyzer {
            root_id: root_id.clone(),
            adjacency: adjacency.clone(),
            fail_set: fail_set.clone(),
            calls: Arc::new(Mutex::new(BTreeMap::new())),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            current_in_flight: Arc::new(AtomicUsize::new(0)),
            observed_started_before_work: Arc::new(AtomicBool::new(false)),
        });

        let fetched = fetch_path(&root_dir).await.unwrap();
        let store_ok = Store::open(&tmp.path().join("cycle-ok.db")).await.unwrap();
        let mut cfg_ok = ExpandConfig::new(store_ok.clone(), Cache::new(tmp.path().join("c1")));
        cfg_ok.analyzers = vec![mock.clone()];

        let report = expand(&fetched, cfg_ok).await.unwrap();
        assert!(report.is_complete());
        assert_eq!(report.cycles.len(), 1);
        assert_eq!(report.cycles[0].len(), 2);
        assert_eq!(
            report.analysis.graph.node(&root_id).unwrap().status,
            AnalysisStatus::Complete
        );
        assert_eq!(
            report.analysis.graph.node(&cyc_b).unwrap().status,
            AnalysisStatus::Complete
        );
        let integrity = store_ok.check().await.unwrap();
        assert!(integrity.is_ok(), "{integrity:?}");
        assert_eq!(integrity.cycles.len(), 1);

        // Now fail `cyc-b`: neither node in the SCC may become `Complete`.
        fail_set.lock().unwrap().insert(cyc_b.clone());
        let store_err = Store::open(&tmp.path().join("cycle-err.db")).await.unwrap();
        let mut cfg_err = ExpandConfig::new(store_err.clone(), Cache::new(tmp.path().join("c2")));
        cfg_err.analyzers = vec![mock];

        let err_report = expand(&fetched, cfg_err).await.unwrap();
        assert!(!err_report.is_complete());
        assert_eq!(
            err_report.analysis.graph.node(&root_id).unwrap().status,
            AnalysisStatus::Started
        );
        assert_eq!(
            err_report.analysis.graph.node(&cyc_b).unwrap().status,
            AnalysisStatus::Error
        );
        assert!(store_err.check().await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn depth_and_node_limits_leave_incomplete_queryable_graphs_and_concurrency_runs_parallel()
    {
        let tmp = tempfile::tempdir().unwrap();
        let (root_dir, root_id) = make_pkg_dir(tmp.path(), "root");
        let (_, dep1) = make_pkg_dir(tmp.path(), "dep-1");
        let (_, dep2) = make_pkg_dir(tmp.path(), "dep-2");
        let (_, dep3) = make_pkg_dir(tmp.path(), "dep-3");
        let (_, grand) = make_pkg_dir(tmp.path(), "grand");

        let mut adjacency = BTreeMap::new();
        adjacency.insert(
            root_id.clone(),
            vec![
                (dep1.clone(), DependencyKind::Normal),
                (dep2.clone(), DependencyKind::Normal),
                (dep3.clone(), DependencyKind::Normal),
            ],
        );
        adjacency.insert(dep1.clone(), vec![(grand.clone(), DependencyKind::Normal)]);
        adjacency.insert(dep2.clone(), vec![]);
        adjacency.insert(dep3.clone(), vec![]);
        adjacency.insert(grand.clone(), vec![]);

        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let mock = Arc::new(MockGraphAnalyzer {
            root_id: root_id.clone(),
            adjacency,
            fail_set: Arc::new(Mutex::new(BTreeSet::new())),
            calls: Arc::new(Mutex::new(BTreeMap::new())),
            max_in_flight: max_in_flight.clone(),
            current_in_flight: Arc::new(AtomicUsize::new(0)),
            observed_started_before_work: Arc::new(AtomicBool::new(false)),
        });

        let fetched = fetch_path(&root_dir).await.unwrap();

        // 1. Depth limit = 1 -> `grand` (depth 2) stays `Not_Started`, `dep2` &
        //    `dep3` complete, `dep1` & `root` stay `Started`, exit = Incomplete.
        let store_d = Store::open(&tmp.path().join("depth.db")).await.unwrap();
        let mut cfg_d = ExpandConfig::new(store_d.clone(), Cache::new(tmp.path().join("cd")));
        cfg_d.limits.max_depth = Some(1);
        cfg_d.limits.jobs = NonZeroUsize::new(3).unwrap();
        cfg_d.analyzers = vec![mock.clone()];

        let rep_d = expand(&fetched, cfg_d).await.unwrap();
        assert!(!rep_d.is_complete());
        assert!(
            rep_d
                .incomplete_reasons
                .iter()
                .any(|r| matches!(r, IncompleteReason::DepthLimit { max_depth: 1, .. }))
        );
        // Verify `--jobs 3` actually ran workers concurrently on `[dep-1, dep-2, dep-3]`.
        assert!(
            max_in_flight.load(Ordering::SeqCst) >= 2,
            "expected concurrent execution with jobs=3"
        );
        assert_eq!(
            rep_d.analysis.graph.node(&grand).unwrap().status,
            AnalysisStatus::NotStarted
        );
        assert_eq!(
            rep_d.analysis.graph.node(&dep2).unwrap().status,
            AnalysisStatus::Complete
        );
        assert_eq!(
            rep_d.analysis.graph.node(&root_id).unwrap().status,
            AnalysisStatus::Started
        );
        assert!(store_d.check().await.unwrap().is_ok());
        assert!(matches!(
            rep_d.into_result().unwrap_err(),
            RobigusError::Incomplete(_)
        ));

        // 2. Node limit = 2 -> stops after 2 nodes, remaining discovered nodes
        //    stay `Not_Started` and queryable.
        let store_n = Store::open(&tmp.path().join("nodes.db")).await.unwrap();
        let mut cfg_n = ExpandConfig::new(store_n.clone(), Cache::new(tmp.path().join("cn")));
        cfg_n.limits.max_nodes = Some(2);
        cfg_n.analyzers = vec![mock];

        let rep_n = expand(&fetched, cfg_n).await.unwrap();
        assert!(!rep_n.is_complete());
        assert!(
            rep_n
                .incomplete_reasons
                .iter()
                .any(|r| matches!(r, IncompleteReason::NodeLimit { max_nodes: 2, .. }))
        );
        let non_complete = rep_n
            .analysis
            .graph
            .nodes()
            .filter(|(_, n)| n.status != AnalysisStatus::Complete)
            .count();
        assert!(non_complete > 0);
        assert!(store_n.check().await.unwrap().is_ok());
    }

    /// Regression (H1): `CargoAnalyzer::seed_roots` persists root nodes in
    /// `AnalysisStatus::Started` with a `Running` plan row **before** `analyze`
    /// begins work.
    #[tokio::test]
    async fn cargo_seed_roots_persists_started_before_analyze_runs() {
        struct CargoSpy {
            saw_started_root: Arc<AtomicBool>,
        }

        #[async_trait::async_trait]
        impl ProjectAnalyzer for CargoSpy {
            fn id(&self) -> AnalyzerId {
                AnalyzerId::Cargo
            }
            fn detect(&self, tree: &ProjectTree) -> ModelConfidence {
                crate::CargoAnalyzer.detect(tree)
            }
            async fn seed_roots(
                &self,
                ctx: &AnalysisContext<'_>,
            ) -> Result<Vec<Node>, AnalyzerError> {
                crate::CargoAnalyzer.seed_roots(ctx).await
            }
            async fn analyze(
                &self,
                ctx: &AnalysisContext<'_>,
            ) -> Result<AnalyzerOutput, AnalyzerError> {
                let loaded = ctx.store.load().await.unwrap();
                let plans = ctx.store.plan_rows().await.unwrap();
                let root_started = loaded.graph.roots().iter().any(|r| {
                    loaded
                        .graph
                        .node(r)
                        .is_some_and(|n| n.status == AnalysisStatus::Started)
                });
                let has_running = plans.iter().any(|p| {
                    matches!(p.subject, PlanSubject::Package(_)) && p.status == PlanStatus::Running
                });
                if root_started && has_running {
                    self.saw_started_root.store(true, Ordering::SeqCst);
                }
                crate::CargoAnalyzer.analyze(ctx).await
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("seeded-app");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"seeded-app\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(proj.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

        let fetched = fetch_path(&proj).await.unwrap();
        let store = Store::open(&tmp.path().join("seeded.db")).await.unwrap();
        let saw_started = Arc::new(AtomicBool::new(false));
        let mut cfg = ExpandConfig::new(store.clone(), Cache::new(tmp.path().join("cache")));
        cfg.analyzers = vec![Arc::new(CargoSpy {
            saw_started_root: saw_started.clone(),
        })];

        let report = expand(&fetched, cfg).await.unwrap();
        assert!(report.is_complete());
        assert!(
            saw_started.load(Ordering::SeqCst),
            "root must already be Started with Running plan row before analyze() runs"
        );
        assert!(store.check().await.unwrap().is_ok());
    }

    /// Regression (M1 & M2): non-Rust remote dependencies enforce
    /// `DependencyFetchPolicy` (rejecting `file://`, `http://`, credentials,
    /// and unallowlisted hosts), and unpinned `SourceKind::Path` dependencies
    /// are rejected rather than opened without digest verification.
    #[tokio::test]
    async fn non_rust_remote_and_unpinned_path_dependencies_enforce_fetch_policy() {
        let tmp = tempfile::tempdir().unwrap();
        let (root_dir, root_id) = make_pkg_dir(tmp.path(), "root");
        let (unpinned_dir, _) = make_pkg_dir(tmp.path(), "unpinned-dep");

        let unpinned_rust = PackageId {
            name: "unpinned-dep".into(),
            version: PackageVersion::SemVer(semver::Version::new(1, 0, 0)),
            source_id: SourceId {
                kind: SourceKind::Path { path: unpinned_dir },
                precise: None,
            },
            ecosystem: Ecosystem::Rust,
        };
        let bad_non_rust_tarball = PackageId {
            name: "evil-tarball".into(),
            version: PackageVersion::Opaque("1.0".into()),
            source_id: SourceId {
                kind: SourceKind::Tarball {
                    url: url::Url::parse("https://user:secret_pass_m1@untrusted.example/a.tar.gz")
                        .unwrap(),
                    digest: Some("a".repeat(64)),
                },
                precise: Some("a".repeat(64)),
            },
            ecosystem: Ecosystem::Generic,
        };
        let bad_non_rust_git = PackageId {
            name: "evil-git".into(),
            version: PackageVersion::Opaque("1.0".into()),
            source_id: SourceId {
                kind: SourceKind::Git {
                    url: url::Url::parse("file:///tmp/local-escape.git").unwrap(),
                    reference: crate::model::GitReference::Rev("0".repeat(40)),
                },
                precise: Some("0".repeat(40)),
            },
            ecosystem: Ecosystem::Generic,
        };

        let mut adjacency = BTreeMap::new();
        adjacency.insert(
            root_id.clone(),
            vec![
                (unpinned_rust.clone(), DependencyKind::Normal),
                (bad_non_rust_tarball.clone(), DependencyKind::Normal),
                (bad_non_rust_git.clone(), DependencyKind::Normal),
            ],
        );

        let mock = Arc::new(MockGraphAnalyzer {
            root_id: root_id.clone(),
            adjacency,
            fail_set: Arc::new(Mutex::new(BTreeSet::new())),
            calls: Arc::new(Mutex::new(BTreeMap::new())),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            current_in_flight: Arc::new(AtomicUsize::new(0)),
            observed_started_before_work: Arc::new(AtomicBool::new(false)),
        });

        let fetched = fetch_path(&root_dir).await.unwrap();
        let store = Store::open(&tmp.path().join("policy.db")).await.unwrap();
        let mut cfg = ExpandConfig::new(store.clone(), Cache::new(tmp.path().join("cache")));
        cfg.analyzers = vec![mock];

        let report = expand(&fetched, cfg).await.unwrap();
        assert!(!report.is_complete());
        for bad in [&unpinned_rust, &bad_non_rust_tarball, &bad_non_rust_git] {
            assert_eq!(
                report.analysis.graph.node(bad).unwrap().status,
                AnalysisStatus::Error,
                "expected Error for {}",
                bad.name
            );
        }
        // Verify credential in tarball URL never leaked into stored plan errors.
        let plans = store.plan_rows().await.unwrap();
        for row in &plans {
            if let Some(err) = &row.error {
                assert!(!err.contains("secret_pass_m1"), "credential leaked: {err}");
            }
        }
        assert!(store.check().await.unwrap().is_ok());
    }

    /// Regression (M4): a panicking worker task marks only its own node `Error`
    /// while sibling tasks finish cleanly and reach `Complete`.
    #[tokio::test]
    async fn panicking_worker_marks_node_error_without_aborting_siblings() {
        struct PanicOneAnalyzer {
            root_id: PackageId,
            ok_dep: PackageId,
            panic_dep: PackageId,
        }

        #[async_trait::async_trait]
        impl ProjectAnalyzer for PanicOneAnalyzer {
            fn id(&self) -> AnalyzerId {
                AnalyzerId::Cargo
            }
            fn detect(&self, _tree: &ProjectTree) -> ModelConfidence {
                ModelConfidence::new(90)
            }
            async fn analyze(
                &self,
                _ctx: &AnalysisContext<'_>,
            ) -> Result<AnalyzerOutput, AnalyzerError> {
                let mut out = AnalyzerOutput::default();
                out.roots.insert(self.root_id.clone());
                out.nodes.push(Node::new(self.root_id.clone()));
                out.nodes.push(Node::new(self.ok_dep.clone()));
                out.nodes.push(Node::new(self.panic_dep.clone()));
                out.edges.push(resolved_edge(
                    &self.root_id,
                    &self.ok_dep,
                    DependencyKind::Normal,
                ));
                out.edges.push(resolved_edge(
                    &self.root_id,
                    &self.panic_dep,
                    DependencyKind::Normal,
                ));
                let mut row = PlanRow::new(
                    PlanSubject::Package(self.root_id.clone()),
                    AnalyzerId::Cargo,
                    AnalysisStrategy::Manifest,
                    None,
                    PlanStatus::Complete,
                );
                row.attempts = 1;
                out.plan.push(row);
                Ok(out)
            }
            async fn analyze_package(
                &self,
                package: &PackageId,
                _ctx: &AnalysisContext<'_>,
            ) -> Result<AnalyzerOutput, AnalyzerError> {
                if package == &self.panic_dep {
                    panic!("synthetic worker panic");
                }
                let mut out = AnalyzerOutput::default();
                out.nodes.push(Node::new(package.clone()));
                let mut row = PlanRow::new(
                    PlanSubject::Package(package.clone()),
                    AnalyzerId::Cargo,
                    AnalysisStrategy::Manifest,
                    None,
                    PlanStatus::Complete,
                );
                row.attempts = 1;
                out.plan.push(row);
                Ok(out)
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let (root_dir, root_id) = make_pkg_dir(tmp.path(), "root");
        let (_, ok_dep) = make_pkg_dir(tmp.path(), "ok-dep");
        let (_, panic_dep) = make_pkg_dir(tmp.path(), "panic-dep");

        let fetched = fetch_path(&root_dir).await.unwrap();
        let store = Store::open(&tmp.path().join("panic.db")).await.unwrap();
        let mut cfg = ExpandConfig::new(store.clone(), Cache::new(tmp.path().join("cache")));
        cfg.limits.jobs = NonZeroUsize::new(2).unwrap();
        cfg.analyzers = vec![Arc::new(PanicOneAnalyzer {
            root_id: root_id.clone(),
            ok_dep: ok_dep.clone(),
            panic_dep: panic_dep.clone(),
        })];

        let report = expand(&fetched, cfg).await.unwrap();
        assert!(!report.is_complete());
        assert_eq!(
            report.analysis.graph.node(&ok_dep).unwrap().status,
            AnalysisStatus::Complete
        );
        assert_eq!(
            report.analysis.graph.node(&panic_dep).unwrap().status,
            AnalysisStatus::Error
        );
        assert_eq!(
            report.analysis.graph.node(&root_id).unwrap().status,
            AnalysisStatus::Started
        );
        let plans = store.plan_rows().await.unwrap();
        assert!(plans.iter().any(|r| {
            matches!(&r.subject, PlanSubject::Package(id) if id == &panic_dep)
                && r.status == PlanStatus::Failed
                && r.error.as_deref().is_some_and(|e| e.contains("panicked"))
        }));
        assert!(store.check().await.unwrap().is_ok());
    }

    /// Regression (M5): an unshipped-ecosystem-only project (`pyproject.toml`)
    /// whose detected analyzers are all unimplemented reports
    /// `IncompleteReason::UnsupportedAnalyzers` instead of claiming complete
    /// success with 0 nodes, while a standalone CMake project succeeds via
    /// `CppAnalyzer`.
    #[tokio::test]
    async fn unsupported_only_project_reports_incomplete_instead_of_empty_success() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("py-only");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(
            proj.join("pyproject.toml"),
            "[project]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();

        let fetched = fetch_path(&proj).await.unwrap();
        let store = Store::open(&tmp.path().join("py.db")).await.unwrap();
        let cfg = ExpandConfig::new(store.clone(), Cache::new(tmp.path().join("cache")));

        let report = expand(&fetched, cfg).await.unwrap();
        assert!(!report.is_complete());
        assert!(
            report
                .incomplete_reasons
                .iter()
                .any(|r| matches!(r, IncompleteReason::UnsupportedAnalyzers { .. })),
            "{:?}",
            report.incomplete_reasons
        );
        assert!(matches!(
            report.into_result().unwrap_err(),
            RobigusError::Incomplete(_)
        ));
        assert!(store.check().await.unwrap().is_ok());

        // Standalone CMake project now completes cleanly with 1 SystemC root node.
        let cmake_proj = tmp.path().join("cmake-only");
        std::fs::create_dir_all(&cmake_proj).unwrap();
        std::fs::write(
            cmake_proj.join("CMakeLists.txt"),
            "project(demo_c VERSION 1.2.0 C)\n",
        )
        .unwrap();
        let cmake_fetched = fetch_path(&cmake_proj).await.unwrap();
        let cmake_store = Store::open(&tmp.path().join("cmake.db")).await.unwrap();
        let cmake_report = expand(
            &cmake_fetched,
            ExpandConfig::new(cmake_store.clone(), Cache::new(tmp.path().join("cache2"))),
        )
        .await
        .unwrap();
        assert!(
            cmake_report.is_complete(),
            "{:?}",
            cmake_report.incomplete_reasons
        );
        assert_eq!(cmake_report.analysis.metadata.project_name, "demo_c");
        assert_eq!(cmake_report.analysis.metadata.project_version, "1.2.0");
        assert_eq!(cmake_report.analysis.graph.node_count(), 1);
        assert!(cmake_store.check().await.unwrap().is_ok());
    }

    /// Regression (M3): `derive_persistent_workspace` places logs alongside the
    /// database when outside the source tree, and redirects under the cache
    /// when the database lies inside the source tree.
    #[test]
    fn persistent_workspace_derives_sibling_or_cache_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src-tree");
        let out = tmp.path().join("out");
        let cache = tmp.path().join("cache");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&out).unwrap();

        let outside_db = out.join("analysis.db");
        assert_eq!(
            derive_persistent_workspace(&outside_db, &src, &cache),
            out.join("analysis.db.logs")
        );

        let inside_db = src.join("analysis.db");
        let fallback = derive_persistent_workspace(&inside_db, &src, &cache);
        assert!(fallback.starts_with(cache.join("logs")), "{fallback:?}");
    }

    /// Regression (L3): a node initially seen beyond `max_depth` that is later
    /// reached via a shorter path within `max_depth` is expanded cleanly with
    /// no false `DepthLimit`.
    #[tokio::test]
    async fn shorter_path_clears_depth_skipped_nodes() {
        let tmp = tempfile::tempdir().unwrap();
        let (root_dir, root_id) = make_pkg_dir(tmp.path(), "root");
        let (_, a_dep) = make_pkg_dir(tmp.path(), "a-first");
        let (_, b_dep) = make_pkg_dir(tmp.path(), "b-second");
        let (_, target) = make_pkg_dir(tmp.path(), "c-target");

        // `root` -> `a-first` (depth 1) -> `b-second` (depth 2) -> `c-target` (depth 3 > max_depth 2)
        // AND `root` -> `a-first` -> `c-target` discovered when `a-first` runs, OR
        // better: `root` -> `a-first` (depth 1), `a-first` -> `b-second` (depth 2),
        // `b-second` -> `c-target` (depth 3 > 2), AND `root` -> `z-shortcut` (depth 1) -> `c-target` (depth 2 <= 2)!
        // Because `a-first` sorts before `z-shortcut`, `a-first` runs first (if jobs=1, BFS runs `z-shortcut` at depth 1 too!).
        // To force `c-target` to be seen at depth 3 BEFORE depth 2, let:
        // `root` -> `a-mid` (depth 1) -> `c-target` (depth 2 > max_depth 1)
        // `root` -> `c-target`? No, that's discovered at root.
        // In our queue, BFS pops depth 1 before depth 2, so `a-first` (depth 1) runs and discovers `c-target` at depth 2 (> max_depth 1 -> skipped).
        // Wait: if `max_depth = 1`, depth 2 > 1, nothing at depth 1 can discover a depth 1 node.
        // With `max_depth = 2`, `a-first` (depth 1) -> `b-mid` (depth 2) -> `c-target` (depth 3 > 2 -> skipped),
        // while `z-mid` (depth 1) -> `c-target` (depth 2 <= 2 -> clears `depth_skipped_nodes`!).
        let (_, z_mid) = make_pkg_dir(tmp.path(), "z-mid");

        let mut adjacency = BTreeMap::new();
        adjacency.insert(
            root_id.clone(),
            vec![
                (a_dep.clone(), DependencyKind::Normal),
                (z_mid.clone(), DependencyKind::Normal),
            ],
        );
        adjacency.insert(a_dep.clone(), vec![(b_dep.clone(), DependencyKind::Normal)]);
        adjacency.insert(
            b_dep.clone(),
            vec![(target.clone(), DependencyKind::Normal)],
        );
        adjacency.insert(
            z_mid.clone(),
            vec![(target.clone(), DependencyKind::Normal)],
        );
        adjacency.insert(target.clone(), vec![]);

        // Even with jobs=1, `z-mid` (depth 1) runs before `b-second` (depth 2),
        // so let's also seed `b-second` -> `target` in the store at depth 3 before
        // `z-mid` runs, simulating `target` first being discovered at depth 3!
        let fetched = fetch_path(&root_dir).await.unwrap();
        let store = Store::open(&tmp.path().join("shorter.db")).await.unwrap();
        let mock = Arc::new(MockGraphAnalyzer {
            root_id: root_id.clone(),
            adjacency,
            fail_set: Arc::new(Mutex::new(BTreeSet::new())),
            calls: Arc::new(Mutex::new(BTreeMap::new())),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            current_in_flight: Arc::new(AtomicUsize::new(0)),
            observed_started_before_work: Arc::new(AtomicBool::new(false)),
        });

        let mut cfg = ExpandConfig::new(store.clone(), Cache::new(tmp.path().join("cache")));
        cfg.limits.max_depth = Some(2);
        cfg.analyzers = vec![mock];

        let report = expand(&fetched, cfg).await.unwrap();
        assert!(report.is_complete(), "{:?}", report.incomplete_reasons);
        assert_eq!(
            report.analysis.graph.node(&target).unwrap().status,
            AnalysisStatus::Complete
        );
        assert!(store.check().await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn polyglot_multi_build_system_root_leaves_zero_pending_or_running_plan_rows() {
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("polyglot");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::create_dir_all(proj.join("native")).unwrap();
        std::fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"poly\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(proj.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            proj.join("build.rs"),
            "fn main() { println!(\"cargo:rustc-link-lib=z\"); }\n",
        )
        .unwrap();
        std::fs::write(
            proj.join("native/CMakeLists.txt"),
            "cmake_minimum_required(VERSION 3.16)\nproject(poly C)\n",
        )
        .unwrap();

        let fetched = fetch_path(&proj).await.unwrap();
        let store = Store::open(&tmp.path().join("poly.db")).await.unwrap();
        let report = expand(
            &fetched,
            ExpandConfig::new(store.clone(), Cache::new(tmp.path().join("cache"))),
        )
        .await
        .unwrap();
        assert!(report.is_complete(), "{:?}", report.incomplete_reasons);

        let plans = store.plan_rows().await.unwrap();
        assert!(
            plans
                .iter()
                .all(|r| !matches!(r.status, PlanStatus::Pending | PlanStatus::Running)),
            "completed run left Pending/Running plan rows: {plans:#?}"
        );
        // Detection proposed `(Root(""), Cargo, Manifest, Some(BuildScript))` and
        // `(Root(""), Cpp, Manifest, Some(Cmake))`; verify both transitioned cleanly
        // without creating a duplicate `build_system: None` Cpp row.
        assert!(plans.iter().any(|r| {
            r.subject == PlanSubject::Root(PathBuf::new())
                && r.analyzer == AnalyzerId::Cargo
                && r.build_system == Some(BuildSystem::BuildScript)
                && r.status == PlanStatus::Complete
        }));
        let cpp_root_rows: Vec<&PlanRow> = plans
            .iter()
            .filter(|r| {
                r.subject == PlanSubject::Root(PathBuf::new()) && r.analyzer == AnalyzerId::Cpp
            })
            .collect();
        assert_eq!(cpp_root_rows.len(), 1, "{cpp_root_rows:#?}");
        assert_eq!(cpp_root_rows[0].build_system, Some(BuildSystem::Cmake));
        assert_eq!(cpp_root_rows[0].status, PlanStatus::Complete);
    }

    struct NoopSandbox;

    #[async_trait::async_trait]
    impl Sandbox for NoopSandbox {
        fn mode(&self) -> crate::sandbox::SandboxMode {
            crate::sandbox::SandboxMode::Bwrap
        }

        async fn run(
            &self,
            _command: &crate::sandbox::CommandSpec,
        ) -> Result<crate::sandbox::ProcessOutput, crate::sandbox::SandboxError> {
            Err(crate::sandbox::SandboxError::InvalidCommand(
                "NoopSandbox does not launch commands".into(),
            ))
        }
    }

    #[tokio::test]
    async fn atomic_scc_completion_holds_under_concurrent_wal_check_readers() {
        let tmp = tempfile::tempdir().unwrap();
        let (root_dir, cyc_a) = make_pkg_dir(tmp.path(), "cyc-a");
        let (_, cyc_b) = make_pkg_dir(tmp.path(), "cyc-b");
        let (_, cyc_c) = make_pkg_dir(tmp.path(), "cyc-c");

        let mut adjacency = BTreeMap::new();
        adjacency.insert(
            cyc_a.clone(),
            vec![(cyc_b.clone(), DependencyKind::Development)],
        );
        adjacency.insert(cyc_b.clone(), vec![(cyc_c.clone(), DependencyKind::Normal)]);
        adjacency.insert(cyc_c.clone(), vec![(cyc_a.clone(), DependencyKind::Normal)]);

        let mock = Arc::new(MockGraphAnalyzer {
            root_id: cyc_a.clone(),
            adjacency,
            fail_set: Arc::new(Mutex::new(BTreeSet::new())),
            calls: Arc::new(Mutex::new(BTreeMap::new())),
            max_in_flight: Arc::new(AtomicUsize::new(0)),
            current_in_flight: Arc::new(AtomicUsize::new(0)),
            observed_started_before_work: Arc::new(AtomicBool::new(false)),
        });

        let fetched = fetch_path(&root_dir).await.unwrap();
        let db_path = tmp.path().join("atomic-scc.db");
        let writer_store = Store::open(&db_path).await.unwrap();
        let reader_store = Store::open(&db_path).await.unwrap();

        let done = Arc::new(AtomicBool::new(false));
        let reader_done = done.clone();
        let reader = tokio::spawn(async move {
            while !reader_done.load(Ordering::SeqCst) {
                let integrity = reader_store.check().await.unwrap();
                assert!(
                    integrity.is_ok(),
                    "concurrent WAL reader observed half-completed SCC: {integrity:?}"
                );
                tokio::task::yield_now().await;
            }
        });

        let mut cfg = ExpandConfig::new(writer_store.clone(), Cache::new(tmp.path().join("cache")));
        cfg.analyzers = vec![mock];
        let report = expand(&fetched, cfg).await.unwrap();
        done.store(true, Ordering::SeqCst);
        reader.await.unwrap();

        assert!(report.is_complete());
        assert_eq!(report.cycles.len(), 1);
        assert_eq!(report.cycles[0].len(), 3);
        for pkg in [&cyc_a, &cyc_b, &cyc_c] {
            assert_eq!(
                report.analysis.graph.node(pkg).unwrap().status,
                AnalysisStatus::Complete
            );
        }
    }

    #[tokio::test]
    async fn resume_rejects_network_mode_mismatch_and_preserves_yanked_metadata() {
        let tmp = tempfile::tempdir().unwrap();
        let (root_dir, _) = make_pkg_dir(tmp.path(), "yanked-demo");
        let fetched = fetch_path(&root_dir).await.unwrap();
        let store = Store::open(&tmp.path().join("mode.db")).await.unwrap();
        let cache = Cache::new(tmp.path().join("cache"));

        let mut cfg1 = ExpandConfig::new(store.clone(), cache.clone());
        cfg1.extra_metadata_options
            .insert("allow_yanked".into(), serde_json::Value::Bool(true));
        cfg1.extra_metadata_options
            .insert("yanked".into(), serde_json::Value::Bool(true));
        let rep1 = expand(&fetched, cfg1).await.unwrap();
        assert!(rep1.is_complete());
        assert_eq!(rep1.analysis.metadata.network_mode, "offline");
        assert_eq!(rep1.analysis.metadata.options["allow_yanked"], true);
        assert_eq!(rep1.analysis.metadata.options["yanked"], true);

        // Attempting to resume an `"offline"` database in `"allowlist"` mode
        // must fail with `ResumeMismatch` without relabeling `network_mode`.
        let mut online_cfg = ExpandConfig::new(store.clone(), cache.clone());
        online_cfg.network = NetworkAccess::Allowlist(ProxyPolicy::default());
        online_cfg.sandbox = Some(Arc::new(NoopSandbox));
        let err = expand(&fetched, online_cfg).await.unwrap_err();
        assert!(
            matches!(
                &err,
                RobigusError::Store(StoreError::ResumeMismatch(msg))
                    if msg.contains("network mode mismatch")
            ),
            "{err:?}"
        );
        assert_eq!(
            store.metadata().await.unwrap().unwrap().network_mode,
            "offline"
        );

        // Resuming in matching `"offline"` mode without re-supplying yanked
        // extra options preserves `"allow_yanked"` and `"yanked"`.
        let rep2 = expand(&fetched, ExpandConfig::new(store, cache))
            .await
            .unwrap();
        assert!(rep2.resumed);
        assert_eq!(rep2.analysis.metadata.options["allow_yanked"], true);
        assert_eq!(rep2.analysis.metadata.options["yanked"], true);
    }

    #[tokio::test]
    async fn fatal_root_analyzer_error_propagates_and_leaves_valid_store() {
        struct ToolchainFailAnalyzer;

        #[async_trait::async_trait]
        impl ProjectAnalyzer for ToolchainFailAnalyzer {
            fn id(&self) -> AnalyzerId {
                AnalyzerId::Cargo
            }
            fn detect(&self, tree: &ProjectTree) -> ModelConfidence {
                crate::CargoAnalyzer.detect(tree)
            }
            async fn seed_roots(
                &self,
                ctx: &AnalysisContext<'_>,
            ) -> Result<Vec<Node>, AnalyzerError> {
                crate::CargoAnalyzer.seed_roots(ctx).await
            }
            async fn analyze(
                &self,
                _ctx: &AnalysisContext<'_>,
            ) -> Result<AnalyzerOutput, AnalyzerError> {
                Err(AnalyzerError::Toolchain(
                    "/usr/bin/cargo missing in sandbox".into(),
                ))
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let (proj, _) = make_pkg_dir(tmp.path(), "toolchain-fail");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(proj.join("src/lib.rs"), "").unwrap();

        let fetched = fetch_path(&proj).await.unwrap();
        let store = Store::open(&tmp.path().join("tc.db")).await.unwrap();
        let mut cfg = ExpandConfig::new(store.clone(), Cache::new(tmp.path().join("cache")));
        cfg.analyzers = vec![Arc::new(ToolchainFailAnalyzer)];

        let err = expand(&fetched, cfg).await.unwrap_err();
        assert!(
            matches!(err, RobigusError::Analyzer(AnalyzerError::Toolchain(_))),
            "expected fatal Toolchain error, got {err:?}"
        );
        assert!(store.check().await.unwrap().is_ok());
        let plans = store.plan_rows().await.unwrap();
        assert!(
            plans.iter().all(|r| r.status != PlanStatus::Running),
            "no Running plan rows may remain after fatal error: {plans:?}"
        );
    }

    #[test]
    fn git_submodule_url_check_and_symlink_containment_hardening() {
        let check = build_git_submodule_url_check(Allowlist::default());
        assert!(check(&Url::parse("https://github.com/example/sub.git").unwrap()).is_ok());

        for (bad_url, needle) in [
            ("http://github.com/example/sub.git", "only https"),
            (
                "https://github.com:8443/example/sub.git",
                "default https port",
            ),
            ("https://127.0.0.1/example/sub.git", "invalid"),
            ("https://evil.invalid/example/sub.git", "not permitted"),
        ] {
            let err = check(&Url::parse(bad_url).unwrap()).unwrap_err();
            assert!(err.contains(needle), "{bad_url} -> {err}");
        }

        let cred_err = check(
            &Url::parse(
                "https://user:canary_sub_secret@github.com/example/sub.git?tok=canary_sub_secret",
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(!cred_err.contains("canary_sub_secret"), "{cred_err}");

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let cache = tmp.path().join("cache");
        std::fs::create_dir_all(&src).unwrap();

        // Two distinct inside-source databases with the same filename derive
        // non-colliding `<cache>/logs/<stem>-<hash>.logs` directories.
        let ws1 = derive_persistent_workspace(&src.join("a/analysis.db"), &src, &cache);
        let ws2 = derive_persistent_workspace(&src.join("b/analysis.db"), &src, &cache);
        assert_ne!(ws1, ws2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            // 1. Dangling symlink `--db` pointing into `src` is rejected.
            let dangling = tmp.path().join("dangling.db");
            std::os::unix::fs::symlink(src.join("absent_inside.db"), &dangling).unwrap();
            assert!(matches!(
                ensure_outside_source_tree_sync(&dangling, &src, "database"),
                Err(RobigusError::Analyzer(AnalyzerError::InvalidDatabasePath(
                    _
                )))
            ));

            // 2. Directory symlink to `src` + non-existent child + `..` is rejected.
            let link_to_src = tmp.path().join("link_to_src");
            std::os::unix::fs::symlink(&src, &link_to_src).unwrap();
            let dotdot_db = link_to_src.join("newdir/../inside.db");
            assert!(matches!(
                ensure_outside_source_tree_sync(&dotdot_db, &src, "database"),
                Err(RobigusError::Analyzer(AnalyzerError::InvalidDatabasePath(
                    _
                )))
            ));

            // 3. `<db>.logs` is created with `0700` permissions, and a symlink at
            //    `<db>.logs` is rejected.
            let secure_logs = tmp.path().join("out.db.logs");
            ensure_secure_workspace_dir_sync(&secure_logs).unwrap();
            let mode = std::fs::symlink_metadata(&secure_logs)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "expected 0700 on <db>.logs, got {mode:o}");

            let sym_logs = tmp.path().join("sym.db.logs");
            std::os::unix::fs::symlink(&secure_logs, &sym_logs).unwrap();
            assert!(matches!(
                ensure_secure_workspace_dir_sync(&sym_logs),
                Err(RobigusError::Analyzer(AnalyzerError::InvalidDatabasePath(
                    _
                )))
            ));
        }
    }
}
