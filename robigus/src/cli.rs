//! Command-line parsing, validated acquisition configuration, and exit diagnostics.

use clap::{Parser, Subcommand, ValueEnum};
use robigus::fetch::{DownloadLimits, ExtractionLimits, FetchOptions, GitOptions};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::time::Duration;

use crate::commands::{
    analyze::AnalyzeArgs,
    fetch::FetchArgs,
    print::{PrintArgs, parse_arch},
};

const CONFIG_HELP: &str = "TOML acquisition configuration (unknown fields are errors). Schema:
[network]
# Sandboxed analysis egress (spec 10.2). Each entry covers the host and its
# subdomains; deny wins. Defaults: crates.io, ubuntu.com, github.com,
# gitlab.com, codeberg.org. Not applied to fetch, which runs on the host.
allowlist = [\"crates.io\"] # replaces the default allowlist
allow = [\"pypi.org\"] # added to the allowlist
deny = [\"gitlab.com\"] # removed, including subdomains
[limits.download]
max_bytes = 536870912
connect_timeout = 30 # seconds, positive integer
timeout = 600 # seconds, positive integer
[limits.extraction]
max_entries = 100000
max_total_size = 1073741824 # bytes
[limits.git]
timeout = 600 # seconds, positive integer
max_submodule_depth = 4 # zero disables submodule expansion
max_submodules = 64 # zero disables submodule fetching
submodule_schemes = [\"https\"]
[limits.expansion]
max_depth = 10 # max shortest distance from roots (0 = roots only)
max_nodes = 5000 # positive integer
wall_clock = 3600 # seconds, positive integer
tool_timeout = 900 # seconds, positive integer
[limits.sandbox]
memory_max = 4294967296 # bytes, positive integer (cgroup v2 / rlimit)
pids_max = 512 # positive integer (cgroup v2 / RLIMIT_NPROC)
cpu_quota_percent = 400 # positive integer, 100 = 1 core (cgroup v2)
max_open_files = 1024 # positive integer (RLIMIT_NOFILE)
max_file_size = 536870912 # bytes, positive integer (RLIMIT_FSIZE)
[configuration]
# Optional primary Configuration override for analyze and print:
# arches = [\"amd64\", \"arm64\"], platform = \"linux\", series = \"noble\",
# build-profiles = [\"nocheck\"], env = { CC = \"clang\" },
# features = { mypkg = [\"serde\"] }
[observation]
enabled = false # run configure/cmake/meson/make/cargo build in the sandbox (WP-3.4)
timeout = 120 # seconds, positive integer per observation build
max_runs = 16 # max sandboxed build-observation runs per analysis (0 disables)
[validation]
enabled = false # run cross-method validation (cargo metadata vs toml_edit, --filter-platform; WP-3.7)
max_platforms = 2 # max `--filter-platform <triple>` runs per Cargo root (0 disables platform pass)
[subagent]
enabled = false # opt-in sandboxed LLM sub-agent (WP-3.6; endpoint host must be in [network])
# endpoint = \"https://llm.example.com/v1/chat/completions\" # required when enabled = true
# model = \"gpt-5-mini\" # required when enabled = true
# timeout = 60 # seconds, positive integer per sub-agent call
# max_calls = 16 # max sub-agent invocations per analysis (0 disables)
# credential-provider = { env = true } # reads ROBIGUS_SUBAGENT_API_KEY on host only
[registries.internal] # Cargo registry for `fetch crate:<name>@<version> --registry internal`
index = \"sparse+https://registry.example.com/index/\" # required; sparse+https only
credential-provider = { env = true } # default: ROBIGUS_REGISTRY_INTERNAL_TOKEN
# credential-provider = { process = [\"/usr/bin/cargo-credential-libsecret\"] }
# credential-provider = { file = \"/home/me/.config/robigus/internal.token\" } # mode 0600
Tokens are used only for registries that require authentication, are never
stored by robigus, and are never read from Cargo's credentials or config.
All fields are optional. Size/count limits must be positive except the two
submodule limits and max_depth. Download limits apply to HTTP; extraction limits
apply to tarballs and git checkouts; git limits apply to git acquisition. Local
sources are hashed in place without acquisition limits. Graph readers do not
acquire sources and use [configuration] when present to override the recorded
predicate configuration.";

#[derive(Debug, Parser)]
#[command(
    name = "tsp-analyzer",
    version,
    about = "Analyze upstream dependency graphs"
)]
pub struct Cli {
    /// Database path; required for analyze, check, print, and export.
    #[arg(long, global = true, value_name = "PATH")]
    pub db: Option<PathBuf>,
    /// Output representation; export requires json or dot (DOT is lossy).
    #[arg(long, global = true, value_enum, default_value = "text")]
    pub format: OutputFormat,
    /// Forbid network acquisition (local sources and supported cache hits only).
    #[arg(long, global = true)]
    pub offline: bool,
    /// Sandbox preference for analyze; fetch and graph readers do not establish one.
    #[arg(long, global = true, value_enum, default_value = "auto")]
    pub sandbox: SandboxChoice,
    /// Positive analysis concurrency limit (`--jobs`) for expansion.
    #[arg(long, global = true, default_value = "1")]
    pub jobs: NonZeroUsize,
    /// Enable debug tracing on stderr.
    #[arg(long, global = true)]
    pub verbose: bool,
    #[arg(long, global = true, value_name = "PATH", help = "TOML configuration (see --help for schema)", long_help = CONFIG_HELP)]
    pub config: Option<PathBuf>,
    /// Source cache root (default: XDG_CACHE_HOME/robigus or ~/.cache/robigus).
    #[arg(long, global = true, value_name = "PATH")]
    pub cache: Option<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Dot,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SandboxChoice {
    Auto,
    Bwrap,
    Native,
}

impl SandboxChoice {
    pub fn to_preference(self) -> robigus::SandboxPreference {
        match self {
            Self::Auto => robigus::SandboxPreference::Auto,
            Self::Bwrap => robigus::SandboxPreference::Bwrap,
            Self::Native => robigus::SandboxPreference::Native,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Acquire a source and print its local path and digest.
    Fetch(FetchArgs),
    /// Fetch (if needed), analyze, and persist or resume a dependency graph.
    Analyze(AnalyzeArgs),
    /// Validate an existing database's schema and graph integrity.
    Check,
    /// Pretty-print an existing graph, with optional predicate filters or --why.
    Print(PrintArgs),
    /// Export the full analysis as JSON or a lossy DOT graph.
    ///
    /// Requires --format json or --format dot. JSON includes recorded command
    /// arguments and environment; treat the output as potentially sensitive.
    Export,
    /// Print the tool version.
    Version,
}

impl Cli {
    pub fn validate(&self) -> Result<(), CliError> {
        if matches!(
            self.command,
            Command::Analyze(_) | Command::Check | Command::Print(_) | Command::Export
        ) && self.db.is_none()
        {
            return Err(CliError::Usage(
                "--db <PATH> is required for analyze, check, print, and export".into(),
            ));
        }
        if self.format == OutputFormat::Dot && !matches!(self.command, Command::Export) {
            return Err(CliError::Usage(
                "--format dot is only supported by export".into(),
            ));
        }
        if matches!(self.command, Command::Export) && self.format == OutputFormat::Text {
            return Err(CliError::Usage(
                "export requires --format json or --format dot".into(),
            ));
        }
        Ok(())
    }

    pub fn load_config(&self) -> Result<Config, CliError> {
        let config: Config = match &self.config {
            Some(path) => {
                let text = match tokio::runtime::Handle::try_current() {
                    Ok(handle)
                        if handle.runtime_flavor()
                            == tokio::runtime::RuntimeFlavor::MultiThread =>
                    {
                        tokio::task::block_in_place(|| std::fs::read_to_string(path))
                    }
                    _ => std::fs::read_to_string(path),
                }
                .map_err(|error| {
                    CliError::Usage(format!("cannot read config '{}': {error}", path.display()))
                })?;
                toml::from_str(&text).map_err(|error| {
                    CliError::Usage(format!("invalid config '{}': {error}", path.display()))
                })?
            }
            None => Config::default(),
        };
        config.validate()?;
        Ok(config)
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub configuration: ConfigurationConfig,
    pub network: NetworkConfig,
    pub limits: LimitsConfig,
    pub observation: ObservationConfig,
    pub validation: ValidationConfig,
    pub subagent: SubagentConfig,
    /// Named Cargo registries (spec §14), Cargo's `[registries]` syntax.
    pub registries: BTreeMap<String, RegistryConfig>,
}

/// Optional `[configuration]` table overriding the primary predicate
/// [`robigus::Configuration`] for `analyze` and `print` (spec §11.2, §14).
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ConfigurationConfig {
    pub arches: Option<Vec<String>>,
    pub platform: Option<String>,
    pub features: Option<BTreeMap<String, BTreeSet<String>>>,
    pub build_profiles: Option<BTreeSet<String>>,
    pub env: Option<BTreeMap<String, String>>,
    pub series: Option<String>,
    pub target_cfg: Option<BTreeMap<String, String>>,
}

impl ConfigurationConfig {
    pub fn is_set(&self) -> bool {
        self.arches.is_some()
            || self.platform.is_some()
            || self.features.is_some()
            || self.build_profiles.is_some()
            || self.env.is_some()
            || self.series.is_some()
            || self.target_cfg.is_some()
    }

    pub fn apply_to(&self, base: &mut robigus::Configuration) -> Result<(), CliError> {
        if let Some(platform) = &self.platform {
            let trimmed = platform.trim();
            if trimmed.is_empty() {
                return Err(CliError::Usage(
                    "configuration.platform cannot be empty".into(),
                ));
            }
            base.platform = trimmed.to_string();
            match base.platform.as_str() {
                "linux" => {
                    let current_arches = base.arches.clone();
                    base.set_arches(current_arches);
                }
                "windows" => {
                    base.target_cfg
                        .insert("target_os".to_string(), "windows".to_string());
                    base.target_cfg
                        .insert("target_family".to_string(), "windows".to_string());
                    for key in ["target", "target_env", "target_vendor"] {
                        base.target_cfg.remove(key);
                    }
                }
                other => {
                    base.target_cfg
                        .insert("target_os".to_string(), other.to_string());
                    for key in ["target_family", "target", "target_env", "target_vendor"] {
                        base.target_cfg.remove(key);
                    }
                }
            }
        }
        if let Some(raw_arches) = &self.arches {
            let mut parsed = BTreeSet::new();
            for raw in raw_arches {
                let arch = parse_arch(raw)
                    .map_err(|reason| CliError::Usage(format!("configuration.arches: {reason}")))?;
                parsed.insert(arch);
            }
            base.set_arches(parsed);
        }
        if let Some(features) = &self.features {
            base.features = features.clone();
        }
        if let Some(profiles) = &self.build_profiles {
            base.build_profiles = profiles.clone();
        }
        if let Some(env) = &self.env {
            base.env = env.clone();
        }
        if let Some(series) = &self.series {
            if series.trim().is_empty() {
                return Err(CliError::Usage(
                    "configuration.series cannot be empty".into(),
                ));
            }
            base.series = Some(series.trim().to_string());
        }
        if let Some(target_cfg) = &self.target_cfg {
            base.target_cfg.extend(target_cfg.clone());
        }
        Ok(())
    }
}

/// One `[registries.<name>]` entry.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct RegistryConfig {
    /// Sparse index URL (`sparse+https://…`).
    pub index: String,
    /// Where the token comes from; defaults to the environment variable.
    #[serde(default)]
    pub credential_provider: Option<CredentialProviderConfig>,
}

/// A `credential-provider` table: exactly one key.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum CredentialProviderConfig {
    /// `{ env = true }`: `ROBIGUS_REGISTRY_<NAME>_TOKEN`.
    Env(bool),
    /// `{ process = ["/abs/provider", "arg", …] }`.
    Process(Vec<String>),
    /// `{ file = "/abs/token" }`.
    File(PathBuf),
}

impl Config {
    /// The registry named `name`, validated, with its credential source.
    pub fn registry(&self, name: &str) -> Result<robigus::RegistrySpec, CliError> {
        let entry = self.registries.get(name).ok_or_else(|| {
            let known: Vec<&str> = self.registries.keys().map(String::as_str).collect();
            CliError::Usage(if known.is_empty() {
                format!("unknown registry '{name}': no [registries] are configured")
            } else {
                format!(
                    "unknown registry '{name}'; configured: {}",
                    known.join(", ")
                )
            })
        })?;
        let credentials = match &entry.credential_provider {
            None | Some(CredentialProviderConfig::Env(true)) => robigus::CredentialSource::Env {
                registry: name.to_owned(),
            },
            Some(CredentialProviderConfig::Env(false)) => robigus::CredentialSource::None,
            Some(CredentialProviderConfig::Process(command)) => {
                let (program, args) = command.split_first().ok_or_else(|| {
                    CliError::Usage(format!(
                        "registries.{name}.credential-provider.process needs a program"
                    ))
                })?;
                robigus::CredentialSource::Process {
                    program: program.into(),
                    args: args.to_vec(),
                }
            }
            Some(CredentialProviderConfig::File(path)) => {
                robigus::CredentialSource::File { path: path.clone() }
            }
        };
        robigus::RegistrySpec::named(name, &entry.index, credentials)
            .map_err(|error| CliError::Usage(format!("registries.{name}: {error}")))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Replaces the default allowlist when present.
    pub allowlist: Option<Vec<String>>,
    /// Added to the (default or replaced) allowlist.
    pub allow: Vec<String>,
    /// Denied hosts and subdomains; denial overrides any allowance.
    pub deny: Vec<String>,
}

impl NetworkConfig {
    /// The proxy policy these settings describe (spec §10.2). `--offline`
    /// disables egress entirely and is handled by the caller. Validated at
    /// config load; `analyze` (WP-2.3) will pass it to the sandbox.
    pub fn proxy_policy(&self) -> Result<robigus::ProxyPolicy, CliError> {
        let parse = |field: &str, host: &String| {
            host.parse::<robigus::HostName>()
                .map_err(|error| CliError::Usage(format!("network.{field} entry: {error}")))
        };
        let mut allowlist = match &self.allowlist {
            Some(hosts) => {
                let mut list = robigus::Allowlist::empty();
                for host in hosts {
                    list.allow(parse("allowlist", host)?);
                }
                list
            }
            None => robigus::Allowlist::default(),
        };
        for host in &self.allow {
            allowlist.allow(parse("allow", host)?);
        }
        for host in &self.deny {
            allowlist.deny(parse("deny", host)?);
        }
        Ok(robigus::ProxyPolicy {
            allowlist,
            ..robigus::ProxyPolicy::default()
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ObservationConfig {
    pub enabled: bool,
    pub timeout: Option<NonZeroU64>,
    pub max_runs: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ValidationConfig {
    pub enabled: bool,
    #[serde(alias = "max-platforms")]
    pub max_platforms: Option<usize>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SubagentConfig {
    pub enabled: bool,
    pub endpoint: Option<String>,
    pub model: Option<String>,
    pub timeout: Option<NonZeroU64>,
    #[serde(alias = "max-calls")]
    pub max_calls: Option<usize>,
    #[serde(alias = "credential-provider")]
    pub credential_provider: Option<CredentialProviderConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    pub download: DownloadConfig,
    pub extraction: ExtractionConfig,
    pub git: GitConfig,
    pub expansion: ExpansionConfig,
    pub sandbox: SandboxLimitsConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxLimitsConfig {
    pub memory_max: Option<NonZeroU64>,
    pub pids_max: Option<NonZeroU64>,
    pub cpu_quota_percent: Option<std::num::NonZeroU32>,
    pub max_open_files: Option<NonZeroU64>,
    pub max_file_size: Option<NonZeroU64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExpansionConfig {
    pub max_depth: Option<usize>,
    pub max_nodes: Option<NonZeroUsize>,
    pub wall_clock: Option<NonZeroU64>,
    pub tool_timeout: Option<NonZeroU64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DownloadConfig {
    pub max_bytes: Option<NonZeroU64>,
    /// Seconds, matching DownloadLimits::connect_timeout.
    pub connect_timeout: Option<NonZeroU64>,
    /// Seconds, matching DownloadLimits::timeout.
    pub timeout: Option<NonZeroU64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExtractionConfig {
    pub max_entries: Option<NonZeroU64>,
    pub max_total_size: Option<NonZeroU64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GitConfig {
    /// Seconds, matching GitOptions::timeout.
    pub timeout: Option<NonZeroU64>,
    pub max_submodule_depth: Option<usize>,
    pub max_submodules: Option<usize>,
    pub submodule_schemes: Option<BTreeSet<String>>,
}

impl Config {
    pub fn validate(&self) -> Result<(), CliError> {
        let mut scratch = robigus::Configuration::default_analysis();
        self.configuration.apply_to(&mut scratch)?;
        // Proxy policy uses literal DNS hosts, not URLs, wildcards or IPs.
        self.network.proxy_policy()?;
        for name in self.registries.keys() {
            if robigus::registry::validate_crate_name(name).is_err() {
                return Err(CliError::Usage(format!(
                    "invalid registry name '{name}': use ASCII letters, digits, `-` or `_`, starting with a letter"
                )));
            }
            self.registry(name)?;
        }
        if let Some(schemes) = &self.limits.git.submodule_schemes {
            for scheme in schemes {
                if !scheme.starts_with(|c: char| c.is_ascii_lowercase())
                    || !scheme.chars().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.')
                    })
                {
                    return Err(CliError::Usage(format!(
                        "invalid URL scheme '{scheme}' in limits.git.submodule_schemes"
                    )));
                }
            }
        }
        self.analyzer_limits()
            .resource_limits
            .validate()
            .map_err(CliError::Usage)?;
        if let Some(max_p) = self.validation.max_platforms
            && max_p > robigus::MAX_VALIDATION_PLATFORMS
        {
            return Err(CliError::Usage(format!(
                "validation.max_platforms ({max_p}) exceeds maximum ({})",
                robigus::MAX_VALIDATION_PLATFORMS
            )));
        }
        if let Some(sub) = self.subagent_spec()? {
            let policy = self.network.proxy_policy()?;
            let explicit_hosts: Vec<robigus::HostName> = self
                .network
                .allowlist
                .iter()
                .flatten()
                .chain(self.network.allow.iter())
                .map(|raw| {
                    raw.parse::<robigus::HostName>().map_err(|err| {
                        CliError::Usage(format!("network allow entry '{raw}': {err}"))
                    })
                })
                .collect::<Result<_, _>>()?;
            let explicitly_listed = explicit_hosts
                .iter()
                .any(|allowed| sub.host().is_within(allowed));
            if !explicitly_listed || !policy.allowlist.permits(sub.host()) {
                return Err(CliError::Usage(format!(
                    "subagent.endpoint host '{}' must be added explicitly to [network] allow or allowlist (and not denied)",
                    sub.host()
                )));
            }
        }
        Ok(())
    }

    /// Validated [`robigus::SubagentSpec`] when `[subagent] enabled = true`.
    pub fn subagent_spec(&self) -> Result<Option<robigus::SubagentSpec>, CliError> {
        if !self.subagent.enabled {
            return Ok(None);
        }
        let endpoint = self
            .subagent
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CliError::Usage("subagent.endpoint is required when subagent.enabled = true".into())
            })?;
        let model = self
            .subagent
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CliError::Usage("subagent.model is required when subagent.enabled = true".into())
            })?;
        let credentials = match &self.subagent.credential_provider {
            None | Some(CredentialProviderConfig::Env(false)) => {
                robigus::SubagentCredentialSource::None
            }
            Some(CredentialProviderConfig::Env(true)) => robigus::SubagentCredentialSource::Env,
            Some(CredentialProviderConfig::Process(command)) => {
                let (program, args) = command.split_first().ok_or_else(|| {
                    CliError::Usage("subagent.credential-provider.process needs a program".into())
                })?;
                robigus::SubagentCredentialSource::Process {
                    program: program.into(),
                    args: args.to_vec(),
                }
            }
            Some(CredentialProviderConfig::File(path)) => {
                robigus::SubagentCredentialSource::File { path: path.clone() }
            }
        };
        let mut spec = robigus::SubagentSpec::new(endpoint, model, credentials)
            .map_err(|reason| CliError::Usage(format!("subagent: {reason}")))?;
        if let Some(secs) = self.subagent.timeout {
            spec = spec
                .with_timeout(Duration::from_secs(secs.get()))
                .map_err(|reason| CliError::Usage(format!("subagent: {reason}")))?;
        }
        if let Some(max_calls) = self.subagent.max_calls {
            spec = spec.with_max_calls(max_calls);
        }
        Ok(Some(spec))
    }

    pub fn fetch_options(&self) -> FetchOptions {
        let download = &self.limits.download;
        let extraction = &self.limits.extraction;
        let git = &self.limits.git;
        let defaults = FetchOptions::default();
        FetchOptions {
            download: DownloadLimits {
                max_bytes: download
                    .max_bytes
                    .map_or(defaults.download.max_bytes, NonZeroU64::get),
                connect_timeout: download
                    .connect_timeout
                    .map_or(defaults.download.connect_timeout, |seconds| {
                        Duration::from_secs(seconds.get())
                    }),
                timeout: download
                    .timeout
                    .map_or(defaults.download.timeout, |seconds| {
                        Duration::from_secs(seconds.get())
                    }),
            },
            extraction: ExtractionLimits {
                max_entries: extraction
                    .max_entries
                    .map_or(defaults.extraction.max_entries, NonZeroU64::get),
                max_total_size: extraction
                    .max_total_size
                    .map_or(defaults.extraction.max_total_size, NonZeroU64::get),
            },
            git: GitOptions {
                timeout: git.timeout.map_or(defaults.git.timeout, |seconds| {
                    Duration::from_secs(seconds.get())
                }),
                max_submodule_depth: git
                    .max_submodule_depth
                    .unwrap_or(defaults.git.max_submodule_depth),
                max_submodules: git.max_submodules.unwrap_or(defaults.git.max_submodules),
                submodule_schemes: git
                    .submodule_schemes
                    .clone()
                    .unwrap_or(defaults.git.submodule_schemes),
            },
            // Host-side root fetches follow redirects to arbitrary hosts
            // (CDNs); dependency acquisition installs its policy separately.
            url_check: None,
            dns_policy: defaults.dns_policy,
        }
    }

    pub fn analysis_configuration(&self) -> Result<robigus::Configuration, CliError> {
        let mut cfg = robigus::Configuration::default_analysis();
        self.configuration.apply_to(&mut cfg)?;
        Ok(cfg)
    }

    pub fn print_configuration_override(
        &self,
        recorded: &robigus::Configuration,
    ) -> Result<Option<robigus::Configuration>, CliError> {
        if !self.configuration.is_set() {
            return Ok(None);
        }
        let mut cfg = recorded.clone();
        self.configuration.apply_to(&mut cfg)?;
        Ok(Some(cfg))
    }

    pub fn registries_vec(&self) -> Result<Vec<robigus::RegistrySpec>, CliError> {
        self.registries
            .keys()
            .map(|name| self.registry(name))
            .collect()
    }

    pub fn expansion_limits(
        &self,
        jobs: NonZeroUsize,
        cli_max_depth: Option<usize>,
        cli_max_nodes: Option<NonZeroUsize>,
    ) -> robigus::ExpansionLimits {
        robigus::ExpansionLimits {
            max_depth: cli_max_depth.or(self.limits.expansion.max_depth),
            max_nodes: cli_max_nodes
                .or(self.limits.expansion.max_nodes)
                .map(NonZeroUsize::get),
            wall_clock: self
                .limits
                .expansion
                .wall_clock
                .map(|secs| Duration::from_secs(secs.get())),
            jobs,
        }
    }

    pub fn analyzer_limits(&self) -> robigus::AnalyzerLimits {
        let defaults = robigus::AnalyzerLimits::default();
        let rl_defaults = defaults.resource_limits;
        let resource_limits = robigus::ResourceLimits {
            memory_max_bytes: self
                .limits
                .sandbox
                .memory_max
                .map(NonZeroU64::get)
                .or(rl_defaults.memory_max_bytes),
            pids_max: self
                .limits
                .sandbox
                .pids_max
                .map(NonZeroU64::get)
                .or(rl_defaults.pids_max),
            cpu_quota_percent: self
                .limits
                .sandbox
                .cpu_quota_percent
                .map(std::num::NonZeroU32::get)
                .or(rl_defaults.cpu_quota_percent),
            max_open_files: self
                .limits
                .sandbox
                .max_open_files
                .map(NonZeroU64::get)
                .or(rl_defaults.max_open_files),
            max_file_size_bytes: self
                .limits
                .sandbox
                .max_file_size
                .map(NonZeroU64::get)
                .or(rl_defaults.max_file_size_bytes),
        };
        robigus::AnalyzerLimits {
            tool_timeout: self
                .limits
                .expansion
                .tool_timeout
                .map_or(defaults.tool_timeout, |secs| {
                    Duration::from_secs(secs.get())
                }),
            resource_limits,
            observe_build: self.observation.enabled,
            observation_timeout: self
                .observation
                .timeout
                .map_or(defaults.observation_timeout, |secs| {
                    Duration::from_secs(secs.get())
                }),
            max_observations: self
                .observation
                .max_runs
                .unwrap_or(defaults.max_observations),
            validate: self.validation.enabled,
            max_validation_platforms: self
                .validation
                .max_platforms
                .unwrap_or(defaults.max_validation_platforms),
            ..defaults
        }
    }

    pub fn describe_future_settings(&self, command: &Command) {
        let network = &self.network;
        if matches!(command, Command::Fetch(_))
            && (network.allowlist.is_some()
                || !network.allow.is_empty()
                || !network.deny.is_empty())
        {
            eprintln!(
                "notice: [network] settings apply to analyze; fetch runs on the host and does NOT enforce them"
            );
        }
        if self.subagent.enabled && matches!(command, Command::Analyze(_)) {
            eprintln!(
                "notice: [subagent] is enabled; project documentation and build files will be sent through the allowlisted proxy to the configured LLM endpoint"
            );
        }
    }
}

/// These variants represent real failure classes, not simulated command outcomes.
#[derive(Debug, thiserror::Error, miette::Diagnostic)]
pub enum CliError {
    #[error("{0}")]
    #[diagnostic(code(tsp_analyzer::analysis))]
    Analysis(String),
    #[error("{0}")]
    #[diagnostic(code(tsp_analyzer::usage))]
    Usage(String),
    #[error(transparent)]
    #[diagnostic(code(tsp_analyzer::database))]
    Database(#[from] robigus::StoreError),
    #[error(transparent)]
    #[diagnostic(transparent)]
    Sandbox(#[from] robigus::SandboxUnavailable),
    #[error("analysis finished with an incomplete graph: {0}")]
    #[diagnostic(code(tsp_analyzer::incomplete))]
    Incomplete(String),
    #[allow(dead_code)]
    #[error("{0} is not implemented yet; no analysis, export, or sandbox setup was performed")]
    #[diagnostic(code(tsp_analyzer::not_implemented))]
    NotImplemented(&'static str),
}

impl CliError {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Analysis(_) | Self::NotImplemented(_) => 1,
            // A bad system clock is not a database or schema error.
            Self::Database(robigus::StoreError::Clock(_)) => 1,
            Self::Usage(_) => 2,
            Self::Database(_) => 3,
            Self::Sandbox(_) => 4,
            Self::Incomplete(_) => 5,
        }
    }
}

impl From<robigus::RobigusError> for CliError {
    fn from(error: robigus::RobigusError) -> Self {
        match error {
            robigus::RobigusError::Store(error) => Self::Database(error),
            robigus::RobigusError::Sandbox(error) => Self::Sandbox(error),
            robigus::RobigusError::Incomplete(error) => Self::Incomplete(error.to_string()),
            robigus::RobigusError::Predicate(error) => Self::Usage(error.to_string()),
            robigus::RobigusError::Analyzer(
                error @ robigus::AnalyzerError::InvalidDatabasePath(_),
            ) => Self::Usage(error.to_string()),
            robigus::RobigusError::Fetch(
                error @ (robigus::FetchError::InvalidDigest(_)
                | robigus::FetchError::InvalidCacheKey(_)
                | robigus::FetchError::UnsupportedFormat(_)
                | robigus::FetchError::InvalidRegistry(_)),
            ) => Self::Usage(error.to_string()),
            other => Self::Analysis(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_required_and_global_on_either_side() {
        for command in ["analyze", "check", "print", "export"] {
            let mut args = vec!["tsp-analyzer", command];
            if command == "analyze" {
                args.push("source");
            }
            if command == "export" {
                args.extend(["--format", "json"]);
            }
            let cli = Cli::try_parse_from(&args).unwrap();
            assert_eq!(cli.validate().unwrap_err().exit_code(), 2);
            args.extend(["--db", "fixture.db"]);
            Cli::try_parse_from(&args).unwrap().validate().unwrap();
        }
        Cli::try_parse_from(["tsp-analyzer", "--db", "fixture.db", "check"])
            .unwrap()
            .validate()
            .unwrap();
        Cli::try_parse_from(["tsp-analyzer", "version"])
            .unwrap()
            .validate()
            .unwrap();
    }

    #[test]
    fn jobs_must_be_positive_and_dot_is_export_only() {
        for jobs in ["0", "-1", "invalid"] {
            assert!(Cli::try_parse_from(["tsp-analyzer", "--jobs", jobs, "version"]).is_err());
        }
        let cli = Cli::try_parse_from(["tsp-analyzer", "version", "--format", "dot"]).unwrap();
        assert_eq!(cli.validate().unwrap_err().exit_code(), 2);
    }

    #[test]
    fn all_failure_exit_codes_including_incomplete() {
        let errors = [
            (CliError::Analysis("fetch failed".into()), 1),
            (CliError::NotImplemented("analyze"), 1),
            (CliError::Usage("bad config".into()), 2),
            (
                CliError::Database(robigus::StoreError::SchemaTooNew {
                    found: 2,
                    supported: 1,
                }),
                3,
            ),
            (
                CliError::Database(robigus::StoreError::Clock(robigus::ClockError(
                    "year 20000".into(),
                ))),
                1,
            ),
            (
                CliError::Sandbox(robigus::SandboxUnavailable { attempts: vec![] }),
                4,
            ),
            (CliError::Incomplete("node limit reached".into()), 5),
        ];
        for (error, expected) in errors {
            assert_eq!(error.exit_code(), expected);
        }
    }

    #[test]
    fn library_error_mapping_preserves_classes() {
        assert_eq!(
            CliError::from(robigus::RobigusError::from(
                robigus::FetchError::InvalidDigest("bad".into())
            ))
            .exit_code(),
            2
        );
        assert_eq!(
            CliError::from(robigus::RobigusError::from(robigus::FetchError::Download(
                "timeout".into()
            )))
            .exit_code(),
            1
        );
        assert_eq!(
            CliError::from(robigus::RobigusError::from(robigus::StoreError::Corrupt(
                "invalid JSON".into()
            )))
            .exit_code(),
            3
        );
        assert_eq!(
            CliError::from(robigus::RobigusError::from(robigus::SandboxUnavailable {
                attempts: vec![]
            }))
            .exit_code(),
            4
        );
    }

    #[test]
    fn config_rejects_unknown_fields_and_invalid_values() {
        for text in [
            "unknown = true",
            "[network]\nunknown = true",
            "[subagent]\nunknown = true",
            "[limits]\nmax_nodes = 4",
            "[limits.download]\nunknown = 1",
            "[limits.extraction]\nunknown = 1",
            "[limits.git]\nunknown = 1",
            "[limits.download]\ntimeout = 0",
            "[limits.download]\nconnect_timeout = -1",
            "[limits.extraction]\nmax_entries = 0",
            "[limits.git]\nmax_submodules = -1",
        ] {
            assert!(toml::from_str::<Config>(text).is_err(), "accepted {text}");
        }
        for text in [
            "[network]\nallowlist = ['https://crates.io']",
            "[network]\nallowlist = ['*.example.org']",
            "[network]\nallow = ['127.0.0.1']",
            "[network]\nallow = ['example.org:8080']",
            "[network]\ndeny = ['']",
            "[limits.git]\nsubmodule_schemes = ['https://']",
        ] {
            assert!(
                toml::from_str::<Config>(text).unwrap().validate().is_err(),
                "accepted {text}"
            );
        }
    }

    #[test]
    fn network_settings_build_the_proxy_policy() {
        let host = |name: &str| name.parse::<robigus::HostName>().unwrap();
        let defaults = Config::default().network.proxy_policy().unwrap();
        assert_eq!(defaults, robigus::ProxyPolicy::default());

        let config: Config = toml::from_str(
            "[network]\nallow = ['PyPI.org']\ndeny = ['gitlab.com', 'static.crates.io']",
        )
        .unwrap();
        let policy = config.network.proxy_policy().unwrap();
        assert!(policy.allowlist.permits(&host("files.pypi.org")));
        assert!(policy.allowlist.permits(&host("index.crates.io")));
        assert!(!policy.allowlist.permits(&host("static.crates.io")));
        assert!(!policy.allowlist.permits(&host("gitlab.com")));

        let config: Config =
            toml::from_str("[network]\nallowlist = ['crates.io']\nallow = ['ubuntu.com']").unwrap();
        let policy = config.network.proxy_policy().unwrap();
        assert!(policy.allowlist.permits(&host("index.crates.io")));
        assert!(policy.allowlist.permits(&host("archive.ubuntu.com")));
        assert!(!policy.allowlist.permits(&host("github.com")));

        let empty: Config = toml::from_str("[network]\nallowlist = []").unwrap();
        assert!(
            !empty
                .network
                .proxy_policy()
                .unwrap()
                .allowlist
                .permits(&host("crates.io"))
        );
    }

    #[test]
    fn every_fetch_limit_is_applied_and_defaults_match_library() {
        let config: Config = toml::from_str(
            "\
[limits.download]
max_bytes = 11
connect_timeout = 12
timeout = 13
[limits.extraction]
max_entries = 14
max_total_size = 15
[limits.git]
timeout = 16
max_submodule_depth = 0
max_submodules = 0
submodule_schemes = ['https', 'http']",
        )
        .unwrap();
        config.validate().unwrap();
        let options = config.fetch_options();
        assert_eq!(options.download.max_bytes, 11);
        assert_eq!(options.download.connect_timeout, Duration::from_secs(12));
        assert_eq!(options.download.timeout, Duration::from_secs(13));
        assert_eq!(options.extraction.max_entries, 14);
        assert_eq!(options.extraction.max_total_size, 15);
        assert_eq!(options.git.timeout, Duration::from_secs(16));
        assert_eq!(options.git.max_submodule_depth, 0);
        assert_eq!(options.git.max_submodules, 0);
        assert_eq!(
            options.git.submodule_schemes,
            BTreeSet::from(["http".into(), "https".into()])
        );
        let actual = Config::default().fetch_options();
        let defaults = FetchOptions::default();
        assert_eq!(actual.download.max_bytes, defaults.download.max_bytes);
        assert_eq!(
            actual.download.connect_timeout,
            defaults.download.connect_timeout
        );
        assert_eq!(actual.download.timeout, defaults.download.timeout);
        assert_eq!(
            actual.extraction.max_entries,
            defaults.extraction.max_entries
        );
        assert_eq!(
            actual.extraction.max_total_size,
            defaults.extraction.max_total_size
        );
        assert_eq!(actual.git.timeout, defaults.git.timeout);
        assert_eq!(
            actual.git.max_submodule_depth,
            defaults.git.max_submodule_depth
        );
        assert_eq!(actual.git.max_submodules, defaults.git.max_submodules);
        assert_eq!(actual.git.submodule_schemes, defaults.git.submodule_schemes);
    }

    #[test]
    fn subagent_config_validates_https_fields_and_explicit_allowlist() {
        assert!(Config::default().subagent_spec().unwrap().is_none());

        for invalid in [
            // Missing endpoint or model when enabled
            "[subagent]\nenabled = true\nmodel = 'gpt-5-mini'",
            "[subagent]\nenabled = true\nendpoint = 'https://llm.example.com/v1/chat'",
            // Plain HTTP rejected in CLI config
            "[network]\nallow = ['llm.example.com']\n[subagent]\nenabled = true\nendpoint = 'http://llm.example.com/v1/chat'\nmodel = 'gpt-5-mini'",
            // Userinfo in endpoint URL rejected
            "[network]\nallow = ['llm.example.com']\n[subagent]\nenabled = true\nendpoint = 'https://u:p@llm.example.com/v1/chat'\nmodel = 'gpt-5-mini'",
            // Endpoint host NOT added to [network]
            "[subagent]\nenabled = true\nendpoint = 'https://llm.example.com/v1/chat'\nmodel = 'gpt-5-mini'",
            // Endpoint host in DEFAULT_ALLOWLIST (`github.com`) but NOT explicitly added to [network]
            "[subagent]\nenabled = true\nendpoint = 'https://github.com/models/chat'\nmodel = 'gpt-5-mini'",
            // Endpoint host explicitly allowed AND also denied -> denial wins -> rejected
            "[network]\nallow = ['llm.example.com']\ndeny = ['llm.example.com']\n[subagent]\nenabled = true\nendpoint = 'https://llm.example.com/v1/chat'\nmodel = 'gpt-5-mini'",
            // Relative token file path rejected
            "[network]\nallow = ['llm.example.com']\n[subagent]\nenabled = true\nendpoint = 'https://llm.example.com/v1/chat'\nmodel = 'gpt-5-mini'\ncredential-provider = { file = 'rel.key' }",
        ] {
            let parsed: Config = toml::from_str(invalid).expect(invalid);
            assert!(
                parsed.validate().is_err(),
                "unexpectedly accepted:\n{invalid}"
            );
        }

        let valid: Config = toml::from_str(
            "\
[network]
allow = ['example.com']
[subagent]
enabled = true
endpoint = 'https://llm.example.com:8443/v1/chat/completions'
model = 'gpt-5-mini'
timeout = 45
max-calls = 4
credential-provider = { env = true }
",
        )
        .unwrap();
        valid.validate().unwrap();
        let spec = valid.subagent_spec().unwrap().expect("enabled spec");
        assert_eq!(spec.host().as_str(), "llm.example.com");
        assert_eq!(spec.port(), 8443);
        assert_eq!(spec.model(), "gpt-5-mini");
        assert_eq!(spec.timeout(), Duration::from_secs(45));
        assert_eq!(spec.max_calls(), 4);
        assert_eq!(spec.credentials(), &robigus::SubagentCredentialSource::Env);

        // M8 regression: configuring a custom port (8443) on `[subagent]` must NOT
        // widen the general `ProxyPolicy::ports` used by `cargo metadata` or
        // build observation; only `build_scoped_proxy_policy` opens 8443!
        let base_policy = valid.network.proxy_policy().unwrap();
        assert_eq!(base_policy.ports, BTreeSet::from([80, 443]));
        let scoped_policy = spec.build_scoped_proxy_policy(&base_policy).unwrap();
        assert_eq!(scoped_policy.ports, BTreeSet::from([8443]));

        let val_cfg: Config = toml::from_str(
            "\
[validation]
enabled = true
max-platforms = 3
",
        )
        .unwrap();
        val_cfg.validate().unwrap();
        let al = val_cfg.analyzer_limits();
        assert!(al.validate);
        assert_eq!(al.max_validation_platforms, 3);

        // L1 regression: `validation.max_platforms` above `MAX_VALIDATION_PLATFORMS` (8) rejected!
        let over_cap: Config =
            toml::from_str("[validation]\nenabled = true\nmax_platforms = 9").unwrap();
        assert!(over_cap.validate().is_err());
    }
}
