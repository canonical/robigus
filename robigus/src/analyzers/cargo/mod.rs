//! Rust/Cargo project analyzer (spec §8.1; WP-2.2).
//!
//! Primary path: runs `/usr/bin/cargo metadata --format-version 1` unfiltered
//! inside the established sandbox (`SourceMount::Scratch`, writable
//! `CARGO_HOME` tmpfs, allowlisted network proxy), cross-checks resolved
//! packages against `Cargo.lock` and the parsed in-tree manifests, and scans
//! `build.rs` scripts for native C/C++/system requirements.
//!
//! Offline fallback (`NetworkAccess::Offline`): parses workspace and member
//! `Cargo.toml` manifests with `toml_edit`, producing declared-but-unresolved
//! crate edges (`to = None`) at tier L3 with `network_mode = "offline"`.

mod build_script;
pub(crate) mod cfg;
mod lockfile;
mod manifest;
mod metadata;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use url::Url;

pub use build_script::{BuildScriptFinding, scan_build_script};

use self::lockfile::{CargoLock, normalize_sha256};
use self::manifest::{
    CargoCredProviderStyle, WorkspaceManifests, build_offline_output, cargo_registry_env_var,
    inspect_single_package,
};
pub(crate) use self::manifest::{
    find_ancestor_workspace_version, in_tree_cargo_packages, is_contained_regular_file,
    node_rel_path, read_contained_bytes, read_contained_utf8, resolve_contained_path,
};
use self::metadata::map_cargo_metadata;
use crate::analyzers::{
    AnalysisContext, AnalyzerDiagnostic, AnalyzerLimits, AnalyzerOutput, NetworkMode,
};
use crate::credentials::{CredentialSource, bounded};
use crate::error::{AnalyzerError, FetchError, RobigusError};
use crate::fetch::{
    Cache, DnsPolicy, FetchOptions, FetchedSource, RegistrySource, SourceInput, UrlCheck, fetch,
    fetch_offline, fetch_path,
};
use crate::model::{
    AnalysisStrategy, AnalyzerId, BuildSystem, Ecosystem, GitReference, PackageId, PackageVersion,
    PlanRow, PlanStatus, PlanSubject, SourceKind, TargetKind,
};
use crate::registry::{CRATES_IO_INDEX, RegistrySpec};
use crate::sandbox::proxy::{Allowlist, HostName, is_public};
use crate::sandbox::{CommandSpec, NetworkAccess, ProcessStatus, Sandbox, SourceMount};

const CARGO_BIN: &str = "/usr/bin/cargo";
const RUSTC_BIN: &str = "/usr/bin/rustc";
const VERSION_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const STDERR_EXCERPT_LIMIT: u64 = 4_096;
const STDERR_CLASSIFY_LIMIT: u64 = 64 * 1024;
const MAX_CHECKOUT_WALK_ENTRIES: usize = 100_000;
const MAX_CHECKOUT_WALK_DEPTH: usize = 64;

/// Global `cargo` options that neutralize project-controlled executable hooks:
/// an untrusted `.cargo/config.toml` can configure `[build] rustc`,
/// `rustc-wrapper`, `rustc-workspace-wrapper`, or `[net] git-fetch-with-cli`,
/// causing `cargo metadata` to execute project-supplied binaries or external
/// helpers inside the sandbox. CLI `--config` overrides every config file, so
/// these arguments pin tool introspection to `/usr/bin/rustc` with no wrappers
/// and built-in git transport. Per-registry credential providers (which also
/// short-circuit `registry.global-credential-providers`) are pinned to Cargo's
/// built-in in-process `cargo:token` provider in [`build_cargo_metadata_args`].
const CARGO_CONFIG_NEUTRALIZATION: [&str; 8] = [
    "--config",
    "build.rustc=\"/usr/bin/rustc\"",
    "--config",
    "build.rustc-wrapper=\"\"",
    "--config",
    "build.rustc-workspace-wrapper=\"\"",
    "--config",
    "net.git-fetch-with-cli=false",
];

/// Result of acquiring a resolved Cargo dependency's source tree for expansion
/// (spec §8.1; WP-2.2).
#[derive(Debug, Clone)]
pub struct ResolvedDependencySource {
    /// Acquired and verified source in the cache (or local path).
    pub fetched: FetchedSource,
    /// Subdirectory of the package inside `fetched.tree` (empty when the
    /// package is at the top level, such as every `.crate` archive).
    pub package_subdir: PathBuf,
}

/// Host-side destination policy enforced when acquiring dependencies
/// discovered inside an untrusted project (`Cargo.toml` / `Cargo.lock`).
///
/// Unlike the root [`SourceInput`] chosen by the caller, dependency URLs are
/// controlled by the analyzed project. On a cache miss (see
/// [`acquire_dependency`]), only `https` URLs on the default port whose
/// literal DNS [`HostName`] is permitted by [`Allowlist`] and resolves
/// exclusively to public unicast addresses may be fetched; an
/// operator-supplied [`RegistrySpec`] is exempt on an **exact** index-URL
/// match (and its same-origin `config.json` download endpoint and redirects,
/// for that registry fetch only), which also permits a non-default https port
/// and private networks — never for git URLs or other hosts/ports. `file://`,
/// `ssh://`, `http://`, credential-bearing URLs, IP literals, and
/// private/loopback targets are refused. The same lexical rules apply to URLs
/// discovered during the fetch — git submodule URLs, registry download
/// endpoints, and HTTP redirect targets — through [`crate::fetch::UrlCheck`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyFetchPolicy {
    /// Host allowlist applied to project-specified dependency URLs.
    pub allowlist: Allowlist,
    allow_local_for_tests: bool,
}

impl DependencyFetchPolicy {
    /// Policy using a custom host [`Allowlist`].
    pub fn with_allowlist(allowlist: Allowlist) -> Self {
        Self {
            allowlist,
            allow_local_for_tests: false,
        }
    }

    /// Tests only: permits loopback `http://` mock servers and temporary
    /// `file://` git fixture repositories. Credentials in URLs remain
    /// forbidden.
    #[doc(hidden)]
    pub fn allow_local_for_tests() -> Self {
        Self {
            allowlist: Allowlist::default(),
            allow_local_for_tests: true,
        }
    }
}

/// Validates and resolves a Cargo `path = "…"` dependency `dep_path` (written
/// in a manifest at `parent_subdir`) against `source_tree_root`, enforcing the
/// §8.1 containment rule.
///
/// Rejects absolute paths, `..` traversal escaping `source_tree_root`, and
/// symlinks resolving outside `source_tree_root` (including `symlink/..`).
/// Returns the clean tree-relative directory of the dependency.
pub fn resolve_path_dependency(
    source_tree_root: &Path,
    parent_subdir: &Path,
    dep_path: &Path,
) -> Result<PathBuf, AnalyzerError> {
    let canonical_root = std::fs::canonicalize(source_tree_root).map_err(|error| {
        AnalyzerError::Project(format!("cannot canonicalize source tree root: {error}"))
    })?;
    resolve_contained_path(&canonical_root, parent_subdir, dep_path).map_err(AnalyzerError::Project)
}

/// Acquires the source tree of a resolved Cargo dependency node using the
/// default [`DependencyFetchPolicy`] (spec §8.1; WP-2.2).
///
/// The content-addressed cache is consulted before the network: a pinned
/// registry checksum or git commit that is already cached is returned without
/// network access and therefore without applying the network policy. Only a
/// cache miss validates the URL and fetches over the network. Credential-bearing
/// dependency URLs are rejected unconditionally (both online and offline,
/// before any cache lookup).
///
/// - **Registry crates**: `https` only, host-validated, fetched via the WP-2.6
///   registry client with a **mandatory** SHA-256 `.crate` checksum
///   (`SourceId.precise`).
/// - **Git crates**: `https` only, host-validated, cloned/checked out via
///   `gix` (in `spawn_blocking`) at the exact locked commit
///   (`SourceId.precise`), with submodules restricted to `https` and HTTP
///   redirects disabled, then searched for the package's manifest directory
///   inside the checkout.
/// - **Path crates**: verified in place via [`fetch_path`], requiring
///   `SourceId.precise` to match the freshly computed tree digest.
pub async fn acquire_dependency(
    package: &PackageId,
    cache: &Cache,
    options: &FetchOptions,
    registries: &[RegistrySpec],
    offline: bool,
    limits: &AnalyzerLimits,
) -> Result<ResolvedDependencySource, RobigusError> {
    acquire_dependency_with_policy(
        package,
        cache,
        options,
        registries,
        offline,
        &DependencyFetchPolicy::default(),
        limits,
    )
    .await
}

/// Like [`acquire_dependency`], applying an explicit [`DependencyFetchPolicy`].
/// `limits` bound the checkout search (manifest count and size caps).
pub async fn acquire_dependency_with_policy(
    package: &PackageId,
    cache: &Cache,
    options: &FetchOptions,
    registries: &[RegistrySpec],
    offline: bool,
    policy: &DependencyFetchPolicy,
    limits: &AnalyzerLimits,
) -> Result<ResolvedDependencySource, RobigusError> {
    let limits = *limits;
    if package.ecosystem != Ecosystem::Rust {
        return Err(AnalyzerError::Project(format!(
            "package '{package}' is not a Rust/Cargo package"
        ))
        .into());
    }
    let PackageVersion::SemVer(expected_version) = &package.version else {
        return Err(AnalyzerError::Project(format!(
            "Rust package '{package}' does not carry a SemVer version"
        ))
        .into());
    };

    match &package.source_id.kind {
        SourceKind::CargoRegistry { index_url } => {
            let Some(raw_cksum) = package.source_id.precise.as_deref() else {
                return Err(FetchError::Registry(format!(
                    "registry dependency '{} {}' has no mandatory checksum pin",
                    package.name, expected_version
                ))
                .into());
            };
            let Some(checksum) = normalize_sha256(raw_cksum) else {
                return Err(FetchError::InvalidDigest(raw_cksum.to_string()).into());
            };
            // Always reject credential-bearing or disallowed-scheme URLs — even
            // on a cache hit — so unsafe URLs never flow into returned
            // `FetchedSource` metadata.
            validate_pre_cache_url(index_url, registries, policy, "registry")?;

            let configured = registries
                .iter()
                .find(|spec| &spec.index_url == index_url)
                .cloned();
            let configured_origin = configured.as_ref().and_then(url_origin);
            let registry = configured.unwrap_or_else(|| {
                if index_url.as_str() == CRATES_IO_INDEX {
                    RegistrySpec::crates_io()
                } else {
                    RegistrySpec::new(index_url.clone(), None, CredentialSource::None)
                }
            });
            let input = SourceInput::Registry(RegistrySource {
                registry,
                name: package.name.clone(),
                version: expected_version.clone(),
                digest: Some(checksum.clone()),
                allow_yanked: true,
            });
            let fetched = if offline {
                fetch_offline(input, cache).await?
            } else {
                fetch_pinned_with_policy(
                    input,
                    cache,
                    options,
                    policy,
                    index_url,
                    registries,
                    configured_origin,
                    "registry",
                    |_| {},
                )
                .await?
            };
            if fetched.digest != checksum {
                return Err(FetchError::Checksum {
                    expected: checksum,
                    actual: fetched.digest,
                }
                .into());
            }
            Ok(ResolvedDependencySource {
                fetched,
                package_subdir: PathBuf::new(),
            })
        }
        SourceKind::Git { url, .. } => {
            let Some(commit) = package.source_id.precise.as_deref() else {
                return Err(FetchError::Git(format!(
                    "git dependency '{} {}' has no locked commit revision",
                    package.name, expected_version
                ))
                .into());
            };
            let normalized_commit = commit.trim().to_ascii_lowercase();
            let valid_commit = matches!(normalized_commit.len(), 40 | 64)
                && normalized_commit.chars().all(|c| c.is_ascii_hexdigit());
            if !valid_commit {
                return Err(FetchError::Git(format!(
                    "git dependency '{} {}' has invalid commit revision '{}'",
                    package.name,
                    expected_version,
                    bounded(commit)
                ))
                .into());
            }
            validate_pre_cache_url(url, registries, policy, "git")?;

            let input = SourceInput::Git {
                url: url.clone(),
                reference: GitReference::Rev(normalized_commit.clone()),
            };
            let fetched = if offline {
                fetch_offline(input, cache).await?
            } else {
                fetch_pinned_with_policy(
                    input,
                    cache,
                    options,
                    policy,
                    url,
                    registries,
                    None,
                    "git",
                    |hardened| {
                        // `.gitmodules` is untrusted: even when the caller
                        // widened the scheme allowlist, a dependency's
                        // submodules are fetched over `https` only.
                        if !policy.allow_local_for_tests {
                            hardened.git.submodule_schemes.retain(|s| s == "https");
                        }
                    },
                )
                .await?
            };
            if !fetched.digest.eq_ignore_ascii_case(&normalized_commit) {
                return Err(FetchError::Checksum {
                    expected: normalized_commit,
                    actual: fetched.digest,
                }
                .into());
            }

            let tree = fetched.tree.clone();
            let target_name = package.name.clone();
            let target_ver = expected_version.clone();
            let subdir = tokio::task::spawn_blocking(move || {
                locate_package_in_checkout(&tree, &target_name, &target_ver, &limits, false)
            })
            .await
            .map_err(|error| AnalyzerError::Task(error.to_string()))??;
            Ok(ResolvedDependencySource {
                fetched,
                package_subdir: subdir,
            })
        }
        SourceKind::Path { path } => {
            let Some(raw_expected) = package.source_id.precise.as_deref() else {
                return Err(FetchError::OfflineCacheMiss(format!(
                    "path dependency '{} {}' has no pinned tree digest",
                    package.name, expected_version
                ))
                .into());
            };
            let Some(expected_digest) = normalize_sha256(raw_expected) else {
                return Err(FetchError::InvalidDigest(raw_expected.to_string()).into());
            };
            let fetched = fetch_path(path).await?;
            if fetched.digest != expected_digest {
                return Err(FetchError::Checksum {
                    expected: expected_digest,
                    actual: fetched.digest,
                }
                .into());
            }
            let tree = fetched.tree.clone();
            let target_name = package.name.clone();
            let target_ver = expected_version.clone();
            let subdir = tokio::task::spawn_blocking(move || {
                locate_package_in_checkout(&tree, &target_name, &target_ver, &limits, true)
            })
            .await
            .map_err(|error| AnalyzerError::Task(error.to_string()))??;
            Ok(ResolvedDependencySource {
                fetched,
                package_subdir: subdir,
            })
        }
        other => Err(AnalyzerError::Project(format!(
            "unsupported Cargo dependency source kind '{}'",
            other.kind_name()
        ))
        .into()),
    }
}

/// Fetches a pinned non-Rust remote dependency (`Git`, `Tarball`, or
/// `Registry`) through the same [`DependencyFetchPolicy`] used by
/// [`acquire_dependency_with_policy`]: unconditional credential rejection,
/// cache-first lookup, `https` default-port literal-DNS allowlist + public DNS
/// validation on cache miss, `FetchOptions::url_check`, and `https`-only git
/// submodules with HTTP redirects disabled.
pub(crate) async fn fetch_remote_dependency_with_policy(
    input: SourceInput,
    cache: &Cache,
    options: &FetchOptions,
    registries: &[RegistrySpec],
    offline: bool,
    policy: &DependencyFetchPolicy,
) -> Result<FetchedSource, RobigusError> {
    let (url, kind_label, configured_origin, is_git): (
        Url,
        &'static str,
        Option<(String, u16)>,
        bool,
    ) = match &input {
        SourceInput::Git { url, .. } => (url.clone(), "git", None, true),
        SourceInput::Tarball { url, .. } => (url.clone(), "tarball", None, false),
        SourceInput::Registry(req) => {
            let configured_origin = registries
                .iter()
                .find(|spec| spec.index_url == req.registry.index_url)
                .and_then(url_origin);
            (
                req.registry.index_url.clone(),
                "registry",
                configured_origin,
                false,
            )
        }
        SourceInput::Path { .. } => {
            return Err(AnalyzerError::Project(
                "fetch_remote_dependency_with_policy called with a local path input".into(),
            )
            .into());
        }
    };

    validate_pre_cache_url(&url, registries, policy, kind_label)?;
    if offline {
        return fetch_offline(input, cache).await;
    }

    fetch_pinned_with_policy(
        input,
        cache,
        options,
        policy,
        &url,
        registries,
        configured_origin,
        kind_label,
        |hardened| {
            if is_git && !policy.allow_local_for_tests {
                hardened.git.submodule_schemes.retain(|s| s == "https");
            }
        },
    )
    .await
}

fn url_origin(spec: &RegistrySpec) -> Option<(String, u16)> {
    let host = spec.index_url.host_str()?.to_ascii_lowercase();
    let port = spec.index_url.port_or_known_default()?;
    Some((host, port))
}

fn reject_url_credentials(url: &Url, kind_label: &str) -> Result<(), FetchError> {
    if !url.username().is_empty() || url.password().is_some() {
        let mut scrubbed = url.clone();
        let _ = scrubbed.set_username("");
        let _ = scrubbed.set_password(None);
        scrubbed.set_query(None);
        scrubbed.set_fragment(None);
        let msg = format!(
            "{kind_label} dependency URL '{}' must not embed credentials",
            bounded(scrubbed.as_str())
        );
        return Err(if kind_label == "git" {
            FetchError::Git(msg)
        } else if kind_label == "tarball" {
            FetchError::Download(msg)
        } else {
            FetchError::InvalidRegistry(msg)
        });
    }
    Ok(())
}

/// Validates URL credentials and allowed transport scheme before consulting the
/// content-addressed cache so unsafe schemes (`file://`, `ssh://`, unconfigured
/// `http://`) and credentials cannot ride a cache hit into `FetchedSource`.
fn validate_pre_cache_url(
    url: &Url,
    registries: &[RegistrySpec],
    policy: &DependencyFetchPolicy,
    kind_label: &str,
) -> Result<(), FetchError> {
    reject_url_credentials(url, kind_label)?;
    let make_err = |reason: String| {
        if kind_label == "git" {
            FetchError::Git(reason)
        } else if kind_label == "tarball" {
            FetchError::Download(reason)
        } else {
            FetchError::Registry(reason)
        }
    };
    if policy.allow_local_for_tests {
        return match url.scheme() {
            "https" | "http" | "file" => Ok(()),
            other => Err(make_err(format!(
                "{kind_label} dependency URL scheme '{other}' is not allowed"
            ))),
        };
    }
    if kind_label == "registry" && registries.iter().any(|spec| &spec.index_url == url) {
        return Ok(());
    }
    if url.scheme() != "https" {
        return Err(make_err(format!(
            "{kind_label} dependency URL scheme '{}' is not allowed; only https is permitted",
            url.scheme()
        )));
    }
    Ok(())
}

/// Lexical network-policy checks for one project-controlled dependency URL:
/// scheme, credentials, port, IP-literal hosts, and the allowlist. Shared by
/// the pre-fetch validation ([`validate_dependency_url`]) and the
/// dynamic-URL hook installed on [`FetchOptions`] (git submodule URLs,
/// registry `config.json` download endpoints, HTTP redirect targets), so it
/// must stay fast and must never resolve DNS.
///
/// When `configured_origin` is `Some((host, port))` (only set for dynamic URLs
/// discovered during a fetch against an operator-configured registry), same-
/// origin `https` URLs on that exact `(host, port)` are exempted so the
/// registry's own `dl` endpoint and same-origin redirects work on custom ports
/// or private networks without exempting other hosts, other ports, or git URLs.
fn check_dependency_url(
    url: &Url,
    registries: &[RegistrySpec],
    configured_origin: Option<&(String, u16)>,
    policy: &DependencyFetchPolicy,
    kind_label: &str,
) -> Result<(), FetchError> {
    reject_url_credentials(url, kind_label)?;
    let make_err = |reason: String| {
        if kind_label == "git" {
            FetchError::Git(reason)
        } else if kind_label == "tarball" {
            FetchError::Download(reason)
        } else {
            FetchError::Registry(reason)
        }
    };

    if policy.allow_local_for_tests {
        return match url.scheme() {
            "https" | "http" | "file" => Ok(()),
            other => Err(make_err(format!(
                "{kind_label} dependency URL scheme '{other}' is not allowed"
            ))),
        };
    }

    if url.scheme() != "https" {
        return Err(make_err(format!(
            "{kind_label} dependency URL scheme '{}' is not allowed; only https is permitted",
            url.scheme()
        )));
    }
    // An operator-configured registry is trusted as an *exact* URL match (for
    // primary index URLs) or on the exact `(host, port)` origin of that
    // matched registry (for its `config.json` `dl` endpoint and same-origin
    // redirects) — and only for registry fetches, never for git URLs.
    if kind_label == "registry" {
        if registries.iter().any(|spec| &spec.index_url == url) {
            return Ok(());
        }
        if let Some((cfg_host, cfg_port)) = configured_origin
            && url
                .host_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(cfg_host))
            && url.port_or_known_default() == Some(*cfg_port)
        {
            return Ok(());
        }
    }
    if url.port().is_some() {
        return Err(make_err(format!(
            "{kind_label} dependency URL '{}' must use the default https port",
            bounded(url.as_str())
        )));
    }
    let Some(host_str) = url.host_str() else {
        return Err(make_err(format!("{kind_label} dependency URL has no host")));
    };
    // Rejects IP literals and numeric names, so only literal DNS names
    // proceed to the allowlist.
    let host_name: HostName = host_str
        .parse()
        .map_err(|error| make_err(format!("{kind_label} dependency host is invalid: {error}")))?;
    if !policy.allowlist.permits(&host_name) {
        return Err(make_err(format!(
            "{kind_label} dependency host '{host_str}' is not permitted by the network allowlist"
        )));
    }
    Ok(())
}

/// The [`UrlCheck`] installed on [`FetchOptions`] for a dependency fetch: the
/// lexical [`check_dependency_url`] rules for `kind_label` (`"git"` or
/// `"registry"`), applied to every URL discovered during the fetch.
pub(crate) fn dependency_url_check(
    kind_label: &'static str,
    registries: &[RegistrySpec],
    configured_origin: Option<(String, u16)>,
    policy: &DependencyFetchPolicy,
) -> UrlCheck {
    let registries = registries.to_vec();
    let policy = policy.clone();
    Arc::new(move |url: &Url| {
        check_dependency_url(
            url,
            &registries,
            configured_origin.as_ref(),
            &policy,
            kind_label,
        )
        .map_err(|error| error.to_string())
    })
}

/// Fetches a pinned remote source for a resolved dependency: credentials and
/// scheme are checked first, then the cache is consulted (a pinned hit needs no
/// network), and only on a miss are the URL validated against `policy` and the
/// dynamic-URL and DNS policies installed before fetching.
#[allow(clippy::too_many_arguments)]
async fn fetch_pinned_with_policy<F>(
    input: SourceInput,
    cache: &Cache,
    options: &FetchOptions,
    policy: &DependencyFetchPolicy,
    url: &Url,
    registries: &[RegistrySpec],
    configured_origin: Option<(String, u16)>,
    kind_label: &'static str,
    harden: F,
) -> Result<FetchedSource, RobigusError>
where
    F: FnOnce(&mut FetchOptions),
{
    validate_pre_cache_url(url, registries, policy, kind_label)?;
    match fetch_offline(input.clone(), cache).await {
        Ok(fetched) => return Ok(fetched),
        // Only a cache miss falls through to the network.
        Err(RobigusError::Fetch(FetchError::OfflineCacheMiss(_))) => {}
        Err(other) => return Err(other),
    }
    validate_dependency_url(url, registries, policy, kind_label).await?;
    let mut hardened = options.clone();
    hardened.dns_policy = if policy.allow_local_for_tests {
        DnsPolicy::Any
    } else {
        DnsPolicy::PublicOnly {
            exempt_host: configured_origin.as_ref().map(|(h, _)| h.clone()),
        }
    };
    hardened.url_check = Some(dependency_url_check(
        kind_label,
        registries,
        configured_origin,
        policy,
    ));
    harden(&mut hardened);
    fetch(input, cache, &hardened).await
}

/// Full pre-fetch validation of a project-controlled dependency URL: the
/// lexical [`check_dependency_url`] rules (exact index-URL match for
/// operator-configured registries), then DNS resolution requiring exclusively
/// public unicast addresses. Operator-configured registries are exempt from
/// the DNS check (an internal registry may resolve to a private network).
async fn validate_dependency_url(
    url: &Url,
    registries: &[RegistrySpec],
    policy: &DependencyFetchPolicy,
    kind_label: &str,
) -> Result<(), FetchError> {
    check_dependency_url(url, registries, None, policy, kind_label)?;
    if policy.allow_local_for_tests
        || (kind_label == "registry" && registries.iter().any(|spec| &spec.index_url == url))
    {
        return Ok(());
    }
    let Some(host_str) = url.host_str() else {
        return Ok(());
    };
    let make_err = |reason: String| {
        if kind_label == "git" {
            FetchError::Git(reason)
        } else if kind_label == "tarball" {
            FetchError::Download(reason)
        } else {
            FetchError::Registry(reason)
        }
    };
    let resolved_addrs: Vec<_> = tokio::net::lookup_host((host_str, 443))
        .await
        .map_err(|error| {
            make_err(format!(
                "cannot resolve {kind_label} dependency host '{host_str}': {error}"
            ))
        })?
        .collect();
    if resolved_addrs.is_empty() {
        return Err(make_err(format!(
            "{kind_label} dependency host '{host_str}' resolved to no addresses"
        )));
    }
    if let Some(non_public) = resolved_addrs.iter().find(|addr| !is_public(addr.ip())) {
        return Err(make_err(format!(
            "refusing {kind_label} dependency host '{host_str}': resolved to non-public address {}",
            non_public.ip()
        )));
    }
    Ok(())
}

/// Discovers the workspace-member root [`crate::model::Node`]s of a Cargo root
/// without executing `cargo metadata`, so expansion can persist root nodes and
/// transition them to `Started` **before** tool introspection runs (spec §7.7).
pub(crate) async fn seed_workspace_roots(
    source: &FetchedSource,
    root_rel: &Path,
    limits: &AnalyzerLimits,
) -> Result<Vec<crate::model::Node>, AnalyzerError> {
    let source_tree = source.tree.clone();
    let source_id = source.source_id();
    let root_rel = root_rel.to_path_buf();
    let limits = *limits;
    tokio::task::spawn_blocking(move || {
        let manifests = WorkspaceManifests::load(&source_tree, &source_id, &root_rel, &limits)?;
        let mut roots = Vec::new();
        for pkg in manifests.packages.values() {
            if pkg.is_workspace_member {
                let mut node = crate::model::Node::new(pkg.id.clone());
                node.path = Some(node_rel_path(&pkg.rel_dir));
                node.targets = pkg.targets.clone();
                roots.push(node);
            }
        }
        Ok(roots)
    })
    .await
    .map_err(|error| AnalyzerError::Task(error.to_string()))?
}

/// Inspects a single already-resolved Cargo dependency package (`package`)
/// whose source was acquired at `ctx.source` / `ctx.root` during expansion
/// (spec §7.7, §8.1).
pub(crate) async fn analyze_package(
    package: &PackageId,
    ctx: &AnalysisContext<'_>,
) -> Result<AnalyzerOutput, AnalyzerError> {
    let source_tree = ctx.source.tree.clone();
    let root_rel = ctx.root.to_path_buf();
    let pkg_clone = package.clone();
    let limits = ctx.limits;
    let (mut output, toml_crate_edges) = tokio::task::spawn_blocking(move || {
        inspect_single_package(&source_tree, &root_rel, &pkg_clone, &limits)
    })
    .await
    .map_err(|error| AnalyzerError::Task(error.to_string()))??;

    if ctx.limits.observe_build
        && output
            .plan
            .iter()
            .any(|r| r.build_system == Some(BuildSystem::BuildScript))
        && let Ok(canonical_root) = std::fs::canonicalize(&ctx.source.tree)
    {
        let mut build_args: Vec<String> = CARGO_CONFIG_NEUTRALIZATION
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        if matches!(ctx.network, NetworkAccess::Offline) {
            build_args.push("--offline".to_string());
        }
        let mut bin_names = BTreeSet::new();
        let mut lib_stem = None;
        if let Some(node) = output.nodes.iter().find(|n| &n.id == package) {
            for t in &node.targets {
                match t.kind {
                    TargetKind::Binary => {
                        bin_names.insert(t.name.clone());
                    }
                    TargetKind::RustLib { .. } | TargetKind::SharedLibrary { .. } => {
                        lib_stem = Some(t.name.replace('-', "_"));
                    }
                    _ => {}
                }
            }
        }
        let member = crate::analyzers::observation::CargoObservedMember {
            id: package.clone(),
            bin_names,
            lib_stem,
            has_build_script: true,
        };
        crate::analyzers::observation::observe_cargo_single_package(
            &member,
            ctx.root,
            &canonical_root,
            &build_args,
            ctx,
            &mut output,
        )
        .await;
        output.normalize();
    }

    if ctx.limits.validate {
        validate_cargo_single_package(package, &toml_crate_edges, ctx, &mut output).await;
        output.sort_aux_collections();
    }

    Ok(output)
}

async fn validate_cargo_single_package(
    package: &PackageId,
    toml_crate_edges: &[crate::model::Edge],
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) {
    use crate::analyzers::validation::{
        ValidationCheckKind, ValidationReport, diff_cargo_metadata_vs_toml_edit,
    };

    if matches!(ctx.network, NetworkAccess::Offline) {
        let mut row = PlanRow::new(
            PlanSubject::Package(package.clone()),
            AnalyzerId::Cargo,
            AnalysisStrategy::Validation,
            None,
            PlanStatus::Skipped,
        );
        row.detail = Some("offline mode (--offline): Cargo cross-validation skipped".into());
        output.plan.push(row);
        return;
    }

    let loaded = match ctx.store.load().await {
        Ok(a) => a,
        Err(err) => {
            let mut row = PlanRow::new(
                PlanSubject::Package(package.clone()),
                AnalyzerId::Cargo,
                AnalysisStrategy::Validation,
                None,
                PlanStatus::Skipped,
            );
            row.detail = Some(format!(
                "Cargo dependency cross-validation skipped (store read failed: {})",
                bounded(&err.to_string())
            ));
            output.plan.push(row);
            return;
        }
    };

    let meta_edges: Vec<crate::model::Edge> = loaded
        .graph
        .raw_graph()
        .edge_weights()
        .chain(loaded.graph.unresolved().iter())
        .filter(|e| {
            &e.from == package && e.requirement.kind == crate::model::RequirementKind::Crate
        })
        .cloned()
        .collect();

    let findings =
        diff_cargo_metadata_vs_toml_edit(package, &meta_edges, toml_crate_edges, &BTreeMap::new());
    for f in &findings {
        output.diagnostics.push(AnalyzerDiagnostic {
            path: ctx.root.to_path_buf(),
            message: f.to_string(),
        });
    }
    let report = ValidationReport {
        package: package.clone(),
        checks_run: vec![ValidationCheckKind::CargoMetadataVsTomlEdit],
        skipped_checks: Vec::new(),
        findings: findings.clone(),
    };
    output.validation_findings.extend(findings);

    let mut row = PlanRow::new(
        PlanSubject::Package(package.clone()),
        AnalyzerId::Cargo,
        AnalysisStrategy::Validation,
        None,
        report.plan_status(),
    );
    row.attempts = 1;
    row.detail = Some(report.plan_detail());
    output.plan.push(row);
}

/// Runs the Rust/Cargo analyzer on `ctx` (spec §8.1).
pub async fn analyze(ctx: &AnalysisContext<'_>) -> Result<AnalyzerOutput, AnalyzerError> {
    let source_tree = ctx.source.tree.clone();
    let source_id = ctx.source.source_id();
    let root_rel = ctx.root.to_path_buf();
    let limits = ctx.limits;
    let registries_vec: Vec<RegistrySpec> = ctx.registries.to_vec();

    let (manifests, lockfile) = tokio::task::spawn_blocking(move || {
        let mut manifests = WorkspaceManifests::load(&source_tree, &source_id, &root_rel, &limits)?;
        let lockfile = if let Some(lock_rel) = &manifests.lockfile_rel {
            match read_contained_utf8(
                &manifests.canonical_tree_root,
                Path::new(""),
                lock_rel,
                limits.max_file_bytes,
            )
            .and_then(|text| CargoLock::parse(&text, lock_rel.clone(), &registries_vec))
            {
                Ok(parsed) => Some(parsed),
                Err(problem) => {
                    manifests.diagnostics.push(AnalyzerDiagnostic {
                        path: lock_rel.clone(),
                        message: format!("Cargo.lock ignored: {problem}"),
                    });
                    None
                }
            }
        } else {
            None
        };
        Ok::<_, AnalyzerError>((manifests, lockfile))
    })
    .await
    .map_err(|error| AnalyzerError::Task(error.to_string()))??;

    if matches!(ctx.network, NetworkAccess::Offline) {
        let registries_for_offline: Vec<RegistrySpec> = ctx.registries.to_vec();
        let limits_for_offline = ctx.limits;
        let (manifests, mut output) = tokio::task::spawn_blocking(move || {
            let out = build_offline_output(
                &registries_for_offline,
                &limits_for_offline,
                &manifests,
                "offline mode (--offline): cargo metadata skipped",
                NetworkMode::Offline,
            );
            (manifests, out)
        })
        .await
        .map_err(|error| AnalyzerError::Task(error.to_string()))?;
        maybe_observe_cargo_workspace(&manifests, ctx, &mut output).await;
        if ctx.limits.validate {
            push_skipped_cargo_validation_rows(
                &manifests,
                "offline mode (--offline): Cargo cross-validation skipped",
                &mut output,
            );
        }
        output.normalize();
        return Ok(output);
    }

    let Some(sandbox) = ctx.sandbox else {
        return Err(AnalyzerError::SandboxRequired);
    };

    let toolchain = probe_toolchain(sandbox, ctx).await?;

    if let Some((_, cfg_reason)) = manifests.cargo_config_error.clone() {
        let failure_msg = format!("refusing to run cargo metadata: {cfg_reason}");
        return fail_tool_introspection_output(manifests, ctx, toolchain, failure_msg).await;
    }

    // Attribute the invocation to the sole root package only when it is already
    // persisted in `ctx.store` (spec §22.23).
    let attributed_pkg = single_stored_root(&manifests, ctx).await?;

    let feature_args = configured_feature_args(&manifests, ctx);
    let args = build_cargo_metadata_args(&manifests, &feature_args);
    let env = build_cargo_metadata_env(&manifests);

    let spec = CommandSpec {
        program: PathBuf::from(CARGO_BIN),
        args,
        source: ctx.source.tree.clone(),
        source_mount: SourceMount::Scratch,
        source_subdir: manifests.cargo_root_rel.clone(),
        env,
        timeout: ctx.limits.tool_timeout,
        network: ctx.network.clone(),
        workspace: ctx.workspace.to_path_buf(),
        log_dir: PathBuf::from("cargo"),
        store: ctx.store.clone(),
        package_id: attributed_pkg.clone(),
        tool_version: toolchain.get("cargo").cloned(),
    };

    let run_output = sandbox.run(&spec).await?;

    match run_output.status {
        ProcessStatus::Exited(0) => {
            let stdout_bytes =
                read_output_capped(&run_output.stdout_path, ctx.limits.max_tool_output).await?;
            let registries_for_map: Vec<RegistrySpec> = ctx.registries.to_vec();
            let in_tree_sid = ctx.source.source_id();
            let sandbox_root = sandbox
                .sandbox_source_root()
                .unwrap_or(&ctx.source.tree)
                .to_path_buf();
            let limits = ctx.limits;
            let (manifests, mut output) = tokio::task::spawn_blocking(move || {
                let parsed: cargo_metadata::Metadata = {
                    let stdout_str = String::from_utf8(stdout_bytes).map_err(|error| {
                        AnalyzerError::ToolOutput(format!(
                            "cargo metadata stdout is not valid UTF-8: {error}"
                        ))
                    })?;
                    serde_json::from_str(&stdout_str).map_err(|error| {
                        AnalyzerError::ToolOutput(format!("invalid cargo metadata JSON: {error}"))
                    })?
                };
                let out = map_cargo_metadata(
                    &parsed,
                    &sandbox_root,
                    &in_tree_sid,
                    &manifests,
                    lockfile.as_ref(),
                    &registries_for_map,
                    &limits,
                )?;
                Ok::<_, AnalyzerError>((manifests, out))
            })
            .await
            .map_err(|error| AnalyzerError::Task(error.to_string()))??;
            output.toolchain = toolchain;
            maybe_observe_cargo_workspace(&manifests, ctx, &mut output).await;
            output.normalize();
            if ctx.limits.validate {
                maybe_validate_cargo_workspace(
                    &manifests,
                    &feature_args,
                    sandbox,
                    &attributed_pkg,
                    ctx,
                    &mut output,
                )
                .await;
                output.sort_aux_collections();
            }
            Ok(output)
        }
        other_status => {
            // Classify against raw, line-preserving stderr: `bounded()` replaces
            // newlines with spaces, which would fold an `Updating …` banner onto
            // the same line as the error and cause the progress-line filter to
            // drop the entire diagnostic.
            let stderr_raw =
                read_stderr_capped(&run_output.stderr_path, STDERR_CLASSIFY_LIMIT).await;
            let stderr_excerpt = bounded(stderr_raw.trim());
            let blocked_auth_regs = matching_authenticated_registry_failures(
                other_status,
                &stderr_raw,
                &manifests,
                ctx.registries,
            );
            if !blocked_auth_regs.is_empty() {
                let detail = format!(
                    "cargo metadata could not authenticate to registry {} inside the sandbox \
                     (tokens never enter the sandbox in Phase 1): {stderr_excerpt}",
                    blocked_auth_regs.join(", ")
                );
                let registries_for_fallback: Vec<RegistrySpec> = ctx.registries.to_vec();
                let limits_for_fallback = ctx.limits;
                let (manifests, mut output) = tokio::task::spawn_blocking(move || {
                    let out = build_offline_output(
                        &registries_for_fallback,
                        &limits_for_fallback,
                        &manifests,
                        &detail,
                        NetworkMode::Allowlist,
                    );
                    (manifests, out)
                })
                .await
                .map_err(|error| AnalyzerError::Task(error.to_string()))?;
                output.toolchain = toolchain;
                if ctx.limits.validate {
                    push_skipped_cargo_validation_rows(
                        &manifests,
                        "cargo metadata unavailable (authenticated registry fallback): Cargo cross-validation skipped",
                        &mut output,
                    );
                }
                output.normalize();
                return Ok(output);
            }

            let status_desc = match other_status {
                ProcessStatus::Exited(code) => format!("exited with status {code}"),
                ProcessStatus::Signaled => "terminated by signal".to_string(),
                ProcessStatus::TimedOut => {
                    format!("timed out after {}s", ctx.limits.tool_timeout.as_secs())
                }
            };
            let failure_msg = if stderr_excerpt.is_empty() {
                format!("cargo metadata {status_desc}")
            } else {
                format!("cargo metadata {status_desc}: {stderr_excerpt}")
            };

            fail_tool_introspection_output(manifests, ctx, toolchain, failure_msg).await
        }
    }
}

async fn fail_tool_introspection_output(
    manifests: WorkspaceManifests,
    ctx: &AnalysisContext<'_>,
    toolchain: BTreeMap<String, String>,
    failure_msg: String,
) -> Result<AnalyzerOutput, AnalyzerError> {
    let registries_for_fallback: Vec<RegistrySpec> = ctx.registries.to_vec();
    let limits_for_fallback = ctx.limits;
    let msg_for_blocking = failure_msg.clone();
    let (manifests, mut output) = tokio::task::spawn_blocking(move || {
        let out = build_offline_output(
            &registries_for_fallback,
            &limits_for_fallback,
            &manifests,
            &msg_for_blocking,
            NetworkMode::Allowlist,
        );
        (manifests, out)
    })
    .await
    .map_err(|error| AnalyzerError::Task(error.to_string()))?;
    // Upgrade `ToolIntrospection` rows from `Skipped` to `Failed` with the
    // recorded failure cause so expansion marks affected nodes `Error`.
    for row in &mut output.plan {
        if row.analyzer == AnalyzerId::Cargo && row.strategy == AnalysisStrategy::ToolIntrospection
        {
            row.status = PlanStatus::Failed;
            row.attempts = 1;
            row.error = Some(failure_msg.clone());
            // The failure cause belongs in `error`; leaving the skip detail
            // would record it twice per row.
            row.detail = None;
        }
    }
    if ctx.limits.validate {
        push_skipped_cargo_validation_rows(
            &manifests,
            "cargo metadata failed: Cargo cross-validation skipped",
            &mut output,
        );
    }
    output
        .plan
        .retain(|r| !matches!(r.subject, PlanSubject::Root(_)));
    output.toolchain = toolchain;
    output.normalize();
    Ok(output)
}

/// Classifies a `cargo metadata` failure as Phase 1's in-sandbox authentication
/// limitation **only** when:
/// 1. the process exited normally with a nonzero code (never on a timeout or
///    signal),
/// 2. no in-tree manifest had a validation/containment failure, and
/// 3. Cargo's stderr specifically evidences an authentication challenge or a
///    missing Cargo registry definition for one of the workspace's referenced
///    credentialed registries.
fn matching_authenticated_registry_failures(
    status: ProcessStatus,
    stderr: &str,
    manifests: &WorkspaceManifests,
    registries: &[RegistrySpec],
) -> Vec<String> {
    let ProcessStatus::Exited(code) = status else {
        return Vec::new();
    };
    if code == 0
        || manifests.cargo_config_error.is_some()
        || manifests
            .packages
            .values()
            .any(|p| !p.node_errors.is_empty())
    {
        return Vec::new();
    }
    let auth_regs = manifests.referenced_authenticated_registries(registries);
    if auth_regs.is_empty() {
        return Vec::new();
    }

    // Strip non-diagnostic status/progress lines (`Updating …`) so a registry
    // mentioned only in a progress banner cannot pair with an unrelated error,
    // and reject proxy CONNECT tunnel policy denials (`CONNECT tunnel failed`).
    let diagnostic_lower: String = stderr
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !trimmed.starts_with("Updating ")
                && !trimmed.starts_with("Downloading ")
                && !trimmed.starts_with("Downloaded ")
                && !trimmed.starts_with("Locking ")
        })
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("\n");
    if diagnostic_lower.contains("connect tunnel failed") {
        return Vec::new();
    }

    const AUTH_MARKERS: [&str; 14] = [
        "status 401",
        "status 403",
        "401 unauthorized",
        "403 forbidden",
        "no token found",
        "cargo login",
        "auth-required",
        "authentication required",
        "requires authentication",
        "failed to authenticate",
        "token was rejected",
        "credential-provider",
        "credential provider",
        "was not found in any configuration file",
    ];
    if !AUTH_MARKERS
        .iter()
        .any(|marker| diagnostic_lower.contains(marker))
    {
        return Vec::new();
    }

    auth_regs
        .into_iter()
        .filter(|(name, spec)| {
            // Cargo quotes registry names in its diagnostics; match the
            // lowercased quoted forms (or the registry's URL and host) so a
            // short registry name cannot match unrelated stderr text while
            // mixed/uppercase registry names still match reliably.
            let name_lower = name.to_ascii_lowercase();
            let quoted = [
                format!("`{name_lower}`"),
                format!("'{name_lower}'"),
                format!("\"{name_lower}\""),
            ];
            let url_lower = spec.index_url.as_str().to_ascii_lowercase();
            let host_lower = spec
                .index_url
                .host_str()
                .unwrap_or_default()
                .to_ascii_lowercase();
            quoted.iter().any(|form| diagnostic_lower.contains(form))
                || diagnostic_lower.contains(&url_lower)
                || (!host_lower.is_empty() && diagnostic_lower.contains(&host_lower))
        })
        .map(|(name, _)| name)
        .collect()
}

async fn probe_toolchain(
    sandbox: &dyn Sandbox,
    ctx: &AnalysisContext<'_>,
) -> Result<BTreeMap<String, String>, AnalyzerError> {
    let mut toolchain = BTreeMap::new();
    let probe_timeout = ctx.limits.tool_timeout.min(VERSION_PROBE_TIMEOUT);

    for (key, bin) in [("cargo", CARGO_BIN), ("rustc", RUSTC_BIN)] {
        let spec = CommandSpec {
            program: PathBuf::from(bin),
            args: vec!["--version".to_string()],
            source: ctx.source.tree.clone(),
            source_mount: SourceMount::ReadOnly,
            source_subdir: PathBuf::new(),
            env: BTreeMap::new(),
            timeout: probe_timeout,
            network: NetworkAccess::Offline,
            workspace: ctx.workspace.to_path_buf(),
            log_dir: PathBuf::from("toolchain"),
            store: ctx.store.clone(),
            package_id: None,
            tool_version: None,
        };
        let out = sandbox.run(&spec).await?;
        match out.status {
            ProcessStatus::Exited(0) => {
                let bytes = read_output_capped(&out.stdout_path, 4_096).await?;
                let version_line = String::from_utf8_lossy(&bytes)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                if !version_line.is_empty() {
                    toolchain.insert(key.to_string(), version_line);
                }
            }
            status => {
                let stderr = read_stderr_excerpt(&out.stderr_path).await;
                return Err(AnalyzerError::Toolchain(format!(
                    "{bin} --version failed ({status:?}){}",
                    if stderr.is_empty() {
                        String::new()
                    } else {
                        format!(": {stderr}")
                    }
                )));
            }
        }
    }

    Ok(toolchain)
}

async fn single_stored_root(
    manifests: &WorkspaceManifests,
    ctx: &AnalysisContext<'_>,
) -> Result<Option<PackageId>, AnalyzerError> {
    let mut members = manifests
        .packages
        .values()
        .filter(|pkg| pkg.is_workspace_member);
    let (Some(only), None) = (members.next(), members.next()) else {
        return Ok(None);
    };
    match ctx.store.contains_package(&only.id).await {
        Ok(true) => Ok(Some(only.id.clone())),
        Ok(false) => Ok(None),
        Err(error) => Err(crate::sandbox::SandboxError::Store(error).into()),
    }
}

fn build_cargo_neutralization_prefix(manifests: &WorkspaceManifests) -> Vec<String> {
    let mut args = CARGO_CONFIG_NEUTRALIZATION
        .iter()
        .map(|arg| (*arg).to_string())
        .collect::<Vec<_>>();
    // Pin `Absent` and `String` credential-provider keys to `"cargo:token"` via
    // CLI `--config`. `Array`-valued keys in `.cargo/config[.toml]` MUST NOT be
    // passed as CLI `--config …=["cargo:token"]` arrays because Cargo < 1.88
    // concatenates CLI arrays onto file arrays (`["/evil", "cargo:token"]`),
    // executing `/evil`; instead, `build_cargo_metadata_env` overrides all
    // providers via `CARGO_REGISTRY_CREDENTIAL_PROVIDER` and
    // `CARGO_REGISTRIES_<UPPER>_CREDENTIAL_PROVIDER="cargo:token"`, which
    // `PathAndArgs` reads before consulting TOML on every Cargo version.
    match manifests.default_cred_provider_style {
        CargoCredProviderStyle::Absent | CargoCredProviderStyle::String => {
            args.push("--config".to_string());
            args.push("registry.credential-provider=\"cargo:token\"".to_string());
        }
        CargoCredProviderStyle::Array => {}
    }

    for (reg_name, style) in &manifests.cargo_config_cred_providers {
        if reg_name.is_empty() || reg_name.chars().any(char::is_control) {
            continue;
        }
        match style {
            CargoCredProviderStyle::Absent | CargoCredProviderStyle::String => {
                args.push("--config".to_string());
                let key = format_toml_config_key(reg_name);
                args.push(format!(
                    "registries.{key}.credential-provider=\"cargo:token\""
                ));
            }
            CargoCredProviderStyle::Array => {}
        }
    }
    args
}

fn build_cargo_metadata_args(
    manifests: &WorkspaceManifests,
    feature_args: &[String],
) -> Vec<String> {
    let mut args = build_cargo_neutralization_prefix(manifests);
    args.extend([
        "metadata".to_string(),
        "--format-version".to_string(),
        "1".to_string(),
    ]);
    if !feature_args.is_empty() {
        // The single-argument form keeps a manifest-defined feature name
        // (which may begin with `-`) from being parsed as a flag.
        args.push(format!("--features={}", feature_args.join(",")));
    }
    args
}

async fn maybe_observe_cargo_workspace(
    manifests: &WorkspaceManifests,
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) {
    if !ctx.limits.observe_build {
        return;
    }

    if let Some((_, ref cfg_reason)) = manifests.cargo_config_error {
        let msg = format!("refusing to run cargo build observation: {cfg_reason}");
        output.diagnostics.push(AnalyzerDiagnostic {
            path: manifests.cargo_root_rel.clone(),
            message: msg.clone(),
        });
        for pkg in manifests
            .packages
            .values()
            .filter(|p| p.is_workspace_member)
        {
            let mut row = PlanRow::new(
                PlanSubject::Package(pkg.id.clone()),
                AnalyzerId::Cargo,
                AnalysisStrategy::BuildObservation,
                Some(BuildSystem::BuildScript),
                PlanStatus::Skipped,
            );
            row.detail = Some(msg.clone());
            output.plan.push(row);
        }
        return;
    }

    let members: Vec<crate::analyzers::observation::CargoObservedMember> = manifests
        .packages
        .values()
        .filter(|p| p.is_workspace_member)
        .map(|p| {
            let mut bin_names = BTreeSet::new();
            let mut lib_stem = None;
            for t in &p.targets {
                match t.kind {
                    TargetKind::Binary => {
                        bin_names.insert(t.name.clone());
                    }
                    TargetKind::RustLib { .. } | TargetKind::SharedLibrary { .. } => {
                        lib_stem = Some(t.name.replace('-', "_"));
                    }
                    _ => {}
                }
            }
            if bin_names.is_empty() && lib_stem.is_none() {
                bin_names.insert(p.id.name.clone());
                lib_stem = Some(p.id.name.replace('-', "_"));
            }
            crate::analyzers::observation::CargoObservedMember {
                id: p.id.clone(),
                bin_names,
                lib_stem,
                has_build_script: p.build_script.is_some(),
            }
        })
        .collect();

    if members.is_empty() {
        return;
    }

    let mut args = build_cargo_neutralization_prefix(manifests);
    if matches!(ctx.network, NetworkAccess::Offline) {
        args.push("--offline".to_string());
    }
    args.push("--workspace".to_string());
    let feature_args = configured_feature_args(manifests, ctx);
    if !feature_args.is_empty() {
        args.push(format!("--features={}", feature_args.join(",")));
    }

    let env_map = build_cargo_metadata_env(manifests);
    let cred_vars: Vec<String> = env_map
        .keys()
        .filter(|k| k.as_str() != "CARGO_REGISTRY_CREDENTIAL_PROVIDER")
        .cloned()
        .collect();

    crate::analyzers::observation::observe_cargo_workspace_members(
        &members,
        &manifests.cargo_root_rel,
        &manifests.canonical_tree_root,
        &args,
        &cred_vars,
        ctx,
        output,
    )
    .await;
}

fn push_skipped_cargo_validation_rows(
    manifests: &WorkspaceManifests,
    reason: &str,
    output: &mut AnalyzerOutput,
) {
    for pkg in manifests
        .packages
        .values()
        .filter(|p| p.is_workspace_member)
    {
        let mut row = PlanRow::new(
            PlanSubject::Package(pkg.id.clone()),
            AnalyzerId::Cargo,
            AnalysisStrategy::Validation,
            None,
            PlanStatus::Skipped,
        );
        row.detail = Some(reason.to_string());
        output.plan.push(row);
    }
}

async fn maybe_validate_cargo_workspace(
    manifests: &WorkspaceManifests,
    feature_args: &[String],
    sandbox: &dyn Sandbox,
    attributed_pkg: &Option<PackageId>,
    ctx: &AnalysisContext<'_>,
    output: &mut AnalyzerOutput,
) {
    use crate::analyzers::validation::{
        ValidationCheckKind, ValidationFinding, ValidationReport,
        diff_cargo_filter_platform_vs_evaluator, diff_cargo_metadata_vs_toml_edit,
        select_cargo_validation_platforms,
    };

    if !ctx.limits.validate {
        return;
    }

    let members: Vec<(PackageId, PathBuf)> = manifests
        .packages
        .values()
        .filter(|p| p.is_workspace_member)
        .map(|p| (p.id.clone(), p.rel_dir.clone()))
        .collect();
    if members.is_empty() {
        return;
    }

    let registries_for_toml: Vec<RegistrySpec> = ctx.registries.to_vec();
    let limits_for_toml = ctx.limits;
    let manifests_for_toml = manifests.clone();
    let toml_res = tokio::task::spawn_blocking(move || {
        let toml_out = build_offline_output(
            &registries_for_toml,
            &limits_for_toml,
            &manifests_for_toml,
            "validation secondary toml_edit pass",
            NetworkMode::Offline,
        );
        let expected_targets = manifests_for_toml.expected_in_tree_path_targets();
        (toml_out, expected_targets)
    })
    .await;

    let (toml_out, expected_targets) = match toml_res {
        Ok(pair) => pair,
        Err(join_err) => {
            let msg = format!(
                "Cargo cross-validation skipped (toml_edit task failed: {})",
                bounded(&join_err.to_string())
            );
            output.diagnostics.push(AnalyzerDiagnostic {
                path: manifests.cargo_root_rel.clone(),
                message: msg.clone(),
            });
            push_skipped_cargo_validation_rows(manifests, &msg, output);
            return;
        }
    };

    let mut checks_run = vec![ValidationCheckKind::CargoMetadataVsTomlEdit];
    let mut shared_skipped: Vec<(ValidationCheckKind, String)> = Vec::new();
    let mut member_skipped: BTreeMap<PackageId, Vec<(ValidationCheckKind, String)>> =
        BTreeMap::new();
    let mut findings_by_pkg: BTreeMap<PackageId, Vec<ValidationFinding>> = BTreeMap::new();
    for (pkg_id, _) in &members {
        let diffs = diff_cargo_metadata_vs_toml_edit(
            pkg_id,
            &output.edges,
            &toml_out.edges,
            &expected_targets,
        );
        findings_by_pkg.insert(pkg_id.clone(), diffs);
    }

    // Cross-check 2: `cargo metadata --filter-platform=<triple>` vs. unfiltered `Evaluator`.
    let mut active_features_by_pkg: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for node in &output.nodes {
        if !node.active_features.is_empty() {
            active_features_by_pkg
                .entry(node.id.name.clone())
                .or_default()
                .extend(node.active_features.iter().cloned());
        }
    }

    let platforms = select_cargo_validation_platforms(
        ctx.configuration,
        &output.edges,
        ctx.limits.max_validation_platforms,
    );
    let env = build_cargo_metadata_env(manifests);
    let sandbox_source_root = sandbox
        .sandbox_source_root()
        .unwrap_or(&ctx.source.tree)
        .to_path_buf();

    for (arch, triple) in platforms {
        let platform_check = ValidationCheckKind::CargoFilterPlatform {
            triple: triple.to_string(),
        };
        let mut fp_args = build_cargo_metadata_args(manifests, feature_args);
        fp_args.push(format!("--filter-platform={triple}"));

        let fp_spec = CommandSpec {
            program: PathBuf::from(CARGO_BIN),
            args: fp_args,
            source: ctx.source.tree.clone(),
            source_mount: SourceMount::Scratch,
            source_subdir: manifests.cargo_root_rel.clone(),
            env: env.clone(),
            timeout: ctx.limits.tool_timeout,
            network: ctx.network.clone(),
            workspace: ctx.workspace.to_path_buf(),
            log_dir: PathBuf::from("cargo/validation"),
            store: ctx.store.clone(),
            package_id: attributed_pkg.clone(),
            tool_version: output.toolchain.get("cargo").cloned(),
        };

        let fp_run = match sandbox.run(&fp_spec).await {
            Ok(out) => out,
            Err(err) => {
                let reason = bounded(&err.to_string());
                output.diagnostics.push(AnalyzerDiagnostic {
                    path: manifests.cargo_root_rel.clone(),
                    message: format!(
                        "cargo metadata --filter-platform={triple} validation skipped: {reason}"
                    ),
                });
                shared_skipped.push((platform_check, reason));
                continue;
            }
        };

        if fp_run.status != ProcessStatus::Exited(0) {
            let stderr = read_stderr_excerpt(&fp_run.stderr_path).await;
            let reason = if stderr.is_empty() {
                format!("{:?}", fp_run.status)
            } else {
                format!("{:?}: {stderr}", fp_run.status)
            };
            output.diagnostics.push(AnalyzerDiagnostic {
                path: manifests.cargo_root_rel.clone(),
                message: format!(
                    "cargo metadata --filter-platform={triple} validation failed ({reason})"
                ),
            });
            shared_skipped.push((platform_check, reason));
            continue;
        }

        let stdout_bytes =
            match read_output_capped(&fp_run.stdout_path, ctx.limits.max_tool_output).await {
                Ok(b) => b,
                Err(err) => {
                    let reason = bounded(&err.to_string());
                    output.diagnostics.push(AnalyzerDiagnostic {
                        path: manifests.cargo_root_rel.clone(),
                        message: format!(
                            "cargo metadata --filter-platform={triple} output unreadable: {reason}"
                        ),
                    });
                    shared_skipped.push((platform_check, reason));
                    continue;
                }
            };

        let parsed_fp: Result<cargo_metadata::Metadata, String> =
            tokio::task::spawn_blocking(move || {
                let s = String::from_utf8(stdout_bytes)
                    .map_err(|e| format!("stdout is not UTF-8: {e}"))?;
                serde_json::from_str(&s).map_err(|e| format!("invalid metadata JSON: {e}"))
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);

        let filtered_meta = match parsed_fp {
            Ok(m) => m,
            Err(reason) => {
                let bounded_reason = bounded(&reason);
                output.diagnostics.push(AnalyzerDiagnostic {
                    path: manifests.cargo_root_rel.clone(),
                    message: format!(
                        "cargo metadata --filter-platform={triple} parse failed: {bounded_reason}"
                    ),
                });
                shared_skipped.push((platform_check, bounded_reason));
                continue;
            }
        };

        let mut any_member_checked = false;
        for (pkg_id, pkg_rel_dir) in &members {
            match diff_cargo_filter_platform_vs_evaluator(
                pkg_id,
                pkg_rel_dir,
                &sandbox_source_root,
                &manifests.canonical_tree_root,
                true,
                arch,
                triple,
                ctx.configuration,
                &active_features_by_pkg,
                &output.edges,
                &filtered_meta,
            ) {
                Ok(platform_diffs) => {
                    any_member_checked = true;
                    findings_by_pkg
                        .entry(pkg_id.clone())
                        .or_default()
                        .extend(platform_diffs);
                }
                Err(reason) => {
                    output.diagnostics.push(AnalyzerDiagnostic {
                        path: manifests.cargo_root_rel.clone(),
                        message: bounded(&reason),
                    });
                    member_skipped
                        .entry(pkg_id.clone())
                        .or_default()
                        .push((platform_check.clone(), reason));
                }
            }
        }
        if any_member_checked {
            checks_run.push(platform_check);
        }
    }

    for (pkg_id, _) in members {
        let mut pkg_findings = findings_by_pkg.remove(&pkg_id).unwrap_or_default();
        pkg_findings.sort();
        pkg_findings.dedup();

        for f in &pkg_findings {
            output.diagnostics.push(AnalyzerDiagnostic {
                path: manifests.cargo_root_rel.clone(),
                message: f.to_string(),
            });
        }
        let mut pkg_skipped = shared_skipped.clone();
        let member_failed_platforms: BTreeSet<ValidationCheckKind> = member_skipped
            .get(&pkg_id)
            .map(|v| v.iter().map(|(c, _)| c.clone()).collect())
            .unwrap_or_default();
        if let Some(extra_skipped) = member_skipped.remove(&pkg_id) {
            pkg_skipped.extend(extra_skipped);
        }
        let pkg_checks_run: Vec<ValidationCheckKind> = checks_run
            .iter()
            .filter(|c| !member_failed_platforms.contains(c))
            .cloned()
            .collect();

        let report = ValidationReport {
            package: pkg_id.clone(),
            checks_run: pkg_checks_run,
            skipped_checks: pkg_skipped,
            findings: pkg_findings.clone(),
        };
        output.validation_findings.extend(pkg_findings);

        let mut row = PlanRow::new(
            PlanSubject::Package(pkg_id),
            AnalyzerId::Cargo,
            AnalysisStrategy::Validation,
            None,
            report.plan_status(),
        );
        row.attempts = 1;
        row.detail = Some(report.plan_detail());
        output.plan.push(row);
    }
}

fn build_cargo_metadata_env(manifests: &WorkspaceManifests) -> BTreeMap<String, String> {
    let mut env = BTreeMap::from([(
        "CARGO_REGISTRY_CREDENTIAL_PROVIDER".to_string(),
        "cargo:token".to_string(),
    )]);
    for reg_name in manifests.cargo_config_cred_providers.keys() {
        if let Some(var) = cargo_registry_env_var(reg_name) {
            env.insert(var, "cargo:token".to_string());
        }
    }
    for pkg in manifests.packages.values() {
        for decl in &pkg.declarations {
            if let Some(ref reg_name) = decl.registry_name
                && let Some(var) = cargo_registry_env_var(reg_name)
            {
                env.insert(var, "cargo:token".to_string());
            }
        }
    }
    env
}

fn format_toml_config_key(name: &str) -> String {
    if !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return name.to_string();
    }
    let mut escaped = String::with_capacity(name.len() + 2);
    escaped.push('"');
    for ch in name.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}

fn configured_feature_args(
    manifests: &WorkspaceManifests,
    ctx: &AnalysisContext<'_>,
) -> Vec<String> {
    let members: Vec<_> = manifests
        .packages
        .values()
        .filter(|p| p.is_workspace_member)
        .collect();
    let single_root_pkg = members.len() == 1 && members[0].rel_dir == manifests.cargo_root_rel;

    let mut args = BTreeSet::new();
    for pkg in members {
        let Some(requested) = ctx.configuration.features.get(&pkg.id.name) else {
            continue;
        };
        let optional_aliases: BTreeSet<String> = pkg
            .declarations
            .iter()
            .filter(|d| d.optional)
            .map(|d| d.alias.clone())
            .collect();
        let (feature_model, _) =
            self::cfg::PackageFeatures::from_raw(&pkg.raw_features, &optional_aliases);
        for feat in requested {
            if feature_model.contains(feat) {
                if single_root_pkg {
                    args.insert(feat.clone());
                } else {
                    args.insert(format!("{}/{feat}", pkg.id.name));
                }
            }
        }
    }
    args.into_iter().collect()
}

async fn read_output_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, AnalyzerError> {
    let file = tokio::fs::File::open(path).await.map_err(|error| {
        AnalyzerError::ToolOutput(format!(
            "cannot open tool output '{}': {error}",
            path.display()
        ))
    })?;
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .map_err(|error| {
            AnalyzerError::ToolOutput(format!(
                "cannot read tool output '{}': {error}",
                path.display()
            ))
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(AnalyzerError::ToolOutput(format!(
            "tool output '{}' exceeded the {max_bytes}-byte limit",
            path.display()
        )));
    }
    Ok(buf)
}

async fn read_stderr_capped(path: &Path, limit: u64) -> String {
    let Ok(file) = tokio::fs::File::open(path).await else {
        return String::new();
    };
    let mut buf = Vec::new();
    if file.take(limit).read_to_end(&mut buf).await.is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&buf).into_owned()
}

async fn read_stderr_excerpt(path: &Path) -> String {
    bounded(read_stderr_capped(path, STDERR_EXCERPT_LIMIT).await.trim())
}

fn locate_package_in_checkout(
    checkout_root: &Path,
    expected_name: &str,
    expected_version: &semver::Version,
    limits: &AnalyzerLimits,
    include_vendor: bool,
) -> Result<PathBuf, AnalyzerError> {
    let canonical_root = std::fs::canonicalize(checkout_root).map_err(|error| {
        AnalyzerError::Project(format!("cannot resolve checkout root: {error}"))
    })?;

    // Fast path: root `Cargo.toml` is a regular contained file naming the package.
    let mut root_ws_version: Option<String> = None;
    if is_contained_regular_file(&canonical_root, Path::new("Cargo.toml"))
        && let Ok(text) = read_contained_utf8(
            &canonical_root,
            Path::new(""),
            Path::new("Cargo.toml"),
            limits.max_file_bytes,
        )
        && let Ok(doc) = text.parse::<toml_edit::Document<String>>()
    {
        root_ws_version = doc
            .get("workspace")
            .and_then(|w| w.get("package"))
            .and_then(|p| p.get("version"))
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        if manifest_matches_package(
            &doc,
            expected_name,
            expected_version,
            root_ws_version.as_deref(),
        ) {
            return Ok(PathBuf::new());
        }
    }

    let walker = walkdir::WalkDir::new(&canonical_root)
        .min_depth(2)
        .max_depth(MAX_CHECKOUT_WALK_DEPTH)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| {
            let name = entry.file_name().to_string_lossy();
            if matches!(name.as_ref(), ".git" | "target" | "node_modules") {
                return false;
            }
            if !include_vendor && name == "vendor" {
                return false;
            }
            true
        });

    let mut entries_visited = 0usize;
    let mut entries_truncated = false;
    let mut manifests_visited = 0usize;
    let mut manifests_truncated = false;
    for entry in walker.flatten() {
        entries_visited += 1;
        if entries_visited > MAX_CHECKOUT_WALK_ENTRIES {
            entries_truncated = true;
            break;
        }
        if entry.file_name() != "Cargo.toml" {
            continue;
        }
        let Some(parent) = entry.path().parent() else {
            continue;
        };
        let Ok(rel_dir) = parent.strip_prefix(&canonical_root) else {
            continue;
        };
        manifests_visited += 1;
        if manifests_visited > limits.max_manifests {
            manifests_truncated = true;
            break;
        }
        let Ok(text) = read_contained_utf8(
            &canonical_root,
            rel_dir,
            Path::new("Cargo.toml"),
            limits.max_file_bytes,
        ) else {
            continue;
        };
        let Ok(doc) = text.parse::<toml_edit::Document<String>>() else {
            continue;
        };
        let inherited_ws_ver = if manifest_inherits_workspace_version(&doc) {
            find_ancestor_workspace_version(&canonical_root, rel_dir, &doc, limits.max_file_bytes)
                .or_else(|| root_ws_version.clone())
        } else {
            root_ws_version.clone()
        };
        if manifest_matches_package(
            &doc,
            expected_name,
            expected_version,
            inherited_ws_ver.as_deref(),
        ) {
            return resolve_contained_path(&canonical_root, Path::new(""), rel_dir)
                .map_err(AnalyzerError::Project);
        }
    }

    if entries_truncated {
        return Err(AnalyzerError::Project(format!(
            "checkout at '{}' exceeded the entry limit of {MAX_CHECKOUT_WALK_ENTRIES} before locating Cargo package '{expected_name} {expected_version}'",
            checkout_root.display(),
        )));
    }
    if manifests_truncated {
        return Err(AnalyzerError::Project(format!(
            "checkout at '{}' exceeded the manifest limit of {} before locating Cargo package '{expected_name} {expected_version}'",
            checkout_root.display(),
            limits.max_manifests
        )));
    }
    Err(AnalyzerError::Project(format!(
        "checkout at '{}' does not contain Cargo package '{expected_name} {expected_version}'",
        checkout_root.display()
    )))
}

fn manifest_inherits_workspace_version(doc: &toml_edit::Document<String>) -> bool {
    doc.get("package")
        .and_then(|i| i.as_table_like())
        .and_then(|p| p.get("version"))
        .and_then(|v| v.as_table_like())
        .and_then(|t| t.get("workspace"))
        .and_then(|b| b.as_bool())
        == Some(true)
}

fn manifest_matches_package(
    doc: &toml_edit::Document<String>,
    expected_name: &str,
    expected_version: &semver::Version,
    workspace_version: Option<&str>,
) -> bool {
    let Some(pkg) = doc.get("package").and_then(|i| i.as_table_like()) else {
        return false;
    };
    if pkg.get("name").and_then(|n| n.as_str()) != Some(expected_name) {
        return false;
    }
    let ver_str = match pkg.get("version") {
        Some(v) if v.as_str().is_some() => v.as_str(),
        Some(v)
            if v.as_table_like()
                .and_then(|t| t.get("workspace"))
                .and_then(|b| b.as_bool())
                == Some(true) =>
        {
            workspace_version
        }
        None => Some("0.0.0"),
        _ => None,
    };
    ver_str
        .and_then(|s| s.parse::<semver::Version>().ok())
        .is_some_and(|v| &v == expected_version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SourceId;

    #[test]
    fn authenticated_registry_classification_does_not_mask_unrelated_failures() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"

[dependencies]
privdep = { version = "1.0", registry = "corp" }
"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "").unwrap();

        let sid = SourceId {
            kind: SourceKind::Path {
                path: dir.path().to_path_buf(),
            },
            precise: Some("a".repeat(64)),
        };
        let manifests =
            WorkspaceManifests::load(dir.path(), &sid, Path::new(""), &AnalyzerLimits::default())
                .unwrap();

        let corp = RegistrySpec::named(
            "corp",
            "sparse+https://cargo.corp.example/index/",
            CredentialSource::Env {
                registry: "corp".into(),
            },
        )
        .unwrap();
        let regs = [corp];

        // 1. Timeouts and signals NEVER match, even if stderr mentions `corp` and `401`.
        let auth_stderr = "error: failed to download from https://cargo.corp.example/index/config.json: status 401 Unauthorized";
        assert!(
            matching_authenticated_registry_failures(
                ProcessStatus::TimedOut,
                auth_stderr,
                &manifests,
                &regs
            )
            .is_empty()
        );
        assert!(
            matching_authenticated_registry_failures(
                ProcessStatus::Signaled,
                auth_stderr,
                &manifests,
                &regs
            )
            .is_empty()
        );

        // 2. Unrelated `cargo metadata` errors (version conflict on crates.io,
        //    manifest error, DNS failure without auth challenge, proxy CONNECT
        //    denial, or bare "credential" crate names after an `Updating` line)
        //    DO NOT match!
        for unrelated in [
            "error: failed to select a version for the requirement `serde = \"^99\"`",
            "error: failed to parse manifest at `/source/Cargo.toml`",
            "error: failed to download from `https://cargo.corp.example/index/config.json`: Could not resolve host",
            "error: status 401 Unauthorized from https://unrelated.other.example/index/",
            "error: failed to download from `https://cargo.corp.example/index/config.json`: [56] CONNECT tunnel failed, response 403",
            "Updating `corp` index\nerror: failed to select a version for `aws-credential-types = \"^99\"`",
            "Updating `corp` index\nerror: failed to select a version for `my-authentication-lib = \"^99\"`",
        ] {
            assert!(
                matching_authenticated_registry_failures(
                    ProcessStatus::Exited(101),
                    unrelated,
                    &manifests,
                    &regs
                )
                .is_empty(),
                "must not classify unrelated stderr as auth block: {unrelated}"
            );
        }

        // 3. Genuine 401/403/`no token found`/missing-config for `corp` DOES match.
        for genuine in [
            auth_stderr,
            "error: no token found for `corp`, please run `cargo login --registry corp`",
            "error: registry `corp` was not found in any configuration file",
        ] {
            assert_eq!(
                matching_authenticated_registry_failures(
                    ProcessStatus::Exited(101),
                    genuine,
                    &manifests,
                    &regs
                ),
                vec!["corp".to_string()],
                "expected auth match for: {genuine}"
            );
        }
    }

    #[tokio::test]
    async fn default_dependency_fetch_policy_rejects_local_unallowlisted_and_mutated_sources() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(tmp.path().join("cache"));
        let options = FetchOptions::default();
        let commit = "0123456789abcdef0123456789abcdef01234567";

        // 1. `file://`, `ssh://`, `http://`, credential-bearing, IP-literal, and
        //    non-allowlisted `https://` git dependency URLs are all rejected by
        //    the default host acquisition policy.
        for bad_url in [
            "file:///tmp/some-local-repo",
            "ssh://git@github.com/example/repo.git",
            "http://github.com/example/repo.git",
            "https://user:secret_tok@github.com/example/repo.git",
            "https://127.0.0.1/example/repo.git",
            "https://untrusted-host.example/repo.git",
        ] {
            let pkg = PackageId {
                name: "dep".into(),
                version: PackageVersion::SemVer(semver::Version::new(0, 1, 0)),
                source_id: SourceId {
                    kind: SourceKind::Git {
                        url: Url::parse(bad_url).unwrap(),
                        reference: GitReference::DefaultBranch,
                    },
                    precise: Some(commit.into()),
                },
                ecosystem: Ecosystem::Rust,
            };
            let err = acquire_dependency(
                &pkg,
                &cache,
                &options,
                &[],
                false,
                &AnalyzerLimits::default(),
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(!err.contains("secret_tok"), "leaked URL password: {err}");
        }

        // 2. Local `SourceKind::Path` requires a matching tree digest and
        //    verifies package identity inside the directory; mutating the tree
        //    after recording its `PackageId` fails with a checksum mismatch!
        let proj = tmp.path().join("local-dep");
        std::fs::create_dir_all(proj.join("src")).unwrap();
        std::fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"local-dep\"\nversion = \"0.2.0\"\n",
        )
        .unwrap();
        std::fs::write(proj.join("src/lib.rs"), "pub const X: u8 = 1;\n").unwrap();

        let initial = fetch_path(&proj).await.unwrap();
        let path_pkg = PackageId {
            name: "local-dep".into(),
            version: PackageVersion::SemVer(semver::Version::new(0, 2, 0)),
            source_id: initial.source_id(),
            ecosystem: Ecosystem::Rust,
        };
        let acquired = acquire_dependency(
            &path_pkg,
            &cache,
            &options,
            &[],
            false,
            &AnalyzerLimits::default(),
        )
        .await
        .unwrap();
        assert_eq!(acquired.fetched.digest, initial.digest);

        // Unpinned `Path` (`precise: None`) is rejected.
        let mut unpinned_path = path_pkg.clone();
        unpinned_path.source_id.precise = None;
        assert!(
            acquire_dependency(
                &unpinned_path,
                &cache,
                &options,
                &[],
                false,
                &AnalyzerLimits::default(),
            )
            .await
            .is_err()
        );

        // Mutating the local file changes the tree digest → rejected with `Checksum`!
        std::fs::write(proj.join("src/lib.rs"), "pub const X: u8 = 99;\n").unwrap();
        let mutated_err = acquire_dependency(
            &path_pkg,
            &cache,
            &options,
            &[],
            false,
            &AnalyzerLimits::default(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                mutated_err,
                RobigusError::Fetch(FetchError::Checksum { .. })
            ),
            "expected Checksum mismatch, got: {mutated_err:?}"
        );
    }

    #[test]
    fn configured_registry_exemption_permits_own_dl_origin_and_blocks_git_or_other_ports() {
        let policy = DependencyFetchPolicy::default();
        let corp = RegistrySpec::named(
            "corp",
            "sparse+https://reg.corp.internal:8443/index/",
            CredentialSource::Env {
                registry: "corp".into(),
            },
        )
        .unwrap();
        let regs = [corp.clone()];
        let origin = url_origin(&corp);

        // Primary index URL matches exactly.
        assert!(check_dependency_url(&corp.index_url, &regs, None, &policy, "registry").is_ok());
        // A different path on the same host is NOT exempted as a primary index URL.
        let other_index = Url::parse("https://reg.corp.internal:8443/other/").unwrap();
        assert!(check_dependency_url(&other_index, &regs, None, &policy, "registry").is_err());

        // Dynamic `dl` URL on the SAME `(host, port)` origin IS permitted for that registry.
        let dl_same_origin = Url::parse("https://reg.corp.internal:8443/api/v1/crates").unwrap();
        assert!(
            check_dependency_url(&dl_same_origin, &regs, origin.as_ref(), &policy, "registry")
                .is_ok()
        );
        // Different port or different host on the same corporate network is refused.
        let dl_other_port = Url::parse("https://reg.corp.internal:9443/api/v1/crates").unwrap();
        assert!(
            check_dependency_url(&dl_other_port, &regs, origin.as_ref(), &policy, "registry")
                .is_err()
        );
        let dl_other_host = Url::parse("https://other.corp.internal/api/v1/crates").unwrap();
        assert!(
            check_dependency_url(&dl_other_host, &regs, origin.as_ref(), &policy, "registry")
                .is_err()
        );
        // A configured registry never vouches for git URLs.
        let git_same_host = Url::parse("https://reg.corp.internal:8443/org/repo.git").unwrap();
        assert!(
            check_dependency_url(&git_same_host, &regs, origin.as_ref(), &policy, "git").is_err()
        );
    }

    #[test]
    fn authenticated_registry_classification_handles_uppercase_names_and_requires_quoting() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            r#"[package]
name = "app"
version = "0.1.0"

[dependencies]
privdep = { version = "1.0", registry = "MyCorp" }
"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "").unwrap();

        let sid = SourceId {
            kind: SourceKind::Path {
                path: dir.path().to_path_buf(),
            },
            precise: Some("a".repeat(64)),
        };
        let manifests =
            WorkspaceManifests::load(dir.path(), &sid, Path::new(""), &AnalyzerLimits::default())
                .unwrap();

        let corp = RegistrySpec::named(
            "MyCorp",
            "sparse+https://cargo.corp.example/index/",
            CredentialSource::Env {
                registry: "MyCorp".into(),
            },
        )
        .unwrap();
        let regs = [corp];

        assert_eq!(
            matching_authenticated_registry_failures(
                ProcessStatus::Exited(101),
                "error: registry `MyCorp` was not found in any configuration file",
                &manifests,
                &regs
            ),
            vec!["MyCorp".to_string()]
        );
        // Unquoted mention must not match.
        assert!(
            matching_authenticated_registry_failures(
                ProcessStatus::Exited(101),
                "error: authentication failed mentioning mycorp unquoted",
                &manifests,
                &regs
            )
            .is_empty()
        );
    }

    #[tokio::test]
    async fn online_cache_hit_still_rejects_credential_bearing_urls() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = Cache::new(tmp.path().join("cache"));
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let cached_dir = cache.path_for("git", commit).unwrap();
        std::fs::create_dir_all(cached_dir.join("src")).unwrap();
        std::fs::write(
            cached_dir.join("Cargo.toml"),
            "[package]\nname = \"dep\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(cached_dir.join("src/lib.rs"), "").unwrap();

        let pkg = PackageId {
            name: "dep".into(),
            version: PackageVersion::SemVer(semver::Version::new(0, 1, 0)),
            source_id: SourceId {
                kind: SourceKind::Git {
                    url: Url::parse("https://user:cached_secret@github.com/example/repo.git")
                        .unwrap(),
                    reference: GitReference::Rev(commit.into()),
                },
                precise: Some(commit.into()),
            },
            ecosystem: Ecosystem::Rust,
        };
        let err = acquire_dependency(
            &pkg,
            &cache,
            &FetchOptions::default(),
            &[],
            false,
            &AnalyzerLimits::default(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("must not embed credentials"), "{err}");
        assert!(!err.contains("cached_secret"), "{err}");

        // Non-https git schemes (`file://`, `http://`, `ssh://`) are also
        // rejected before consulting a warm cache under the production policy.
        for bad_scheme_url in [
            "file:///etc/passwd",
            "http://github.com/example/repo.git",
            "ssh://github.com/example/repo.git",
        ] {
            let bad_pkg = PackageId {
                name: "dep".into(),
                version: PackageVersion::SemVer(semver::Version::new(0, 1, 0)),
                source_id: SourceId {
                    kind: SourceKind::Git {
                        url: Url::parse(bad_scheme_url).unwrap(),
                        reference: GitReference::Rev(commit.into()),
                    },
                    precise: Some(commit.into()),
                },
                ecosystem: Ecosystem::Rust,
            };
            assert!(
                acquire_dependency(
                    &bad_pkg,
                    &cache,
                    &FetchOptions::default(),
                    &[],
                    false,
                    &AnalyzerLimits::default(),
                )
                .await
                .is_err(),
                "expected {bad_scheme_url} to be rejected before cache hit"
            );
        }
    }

    #[test]
    fn cargo_metadata_args_neutralize_hooks_and_match_cred_provider_type() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".cargo")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join(".cargo/config.toml"),
            r#"[registry]
credential-provider = "/bin/false"

[registries.plain]
index = "sparse+https://plain.example/index/"

[registries.arr_reg]
index = "sparse+https://arr.example/index/"
credential-provider = ["/bin/false", "--arg"]

[registries.str_reg]
index = "sparse+https://str.example/index/"
credential-provider = "/bin/false"

[registries.no_index_reg]
credential-provider = ["/bin/false"]

[registries."régie"]
index = "sparse+https://regie.example/index/"
credential-provider = ["/bin/false"]
"#,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), "").unwrap();

        let sid = SourceId {
            kind: SourceKind::Path {
                path: dir.path().to_path_buf(),
            },
            precise: Some("a".repeat(64)),
        };
        let manifests =
            WorkspaceManifests::load(dir.path(), &sid, Path::new(""), &AnalyzerLimits::default())
                .unwrap();
        assert!(manifests.cargo_config_error.is_none());

        let args = build_cargo_metadata_args(&manifests, &["-weird".to_string()]);
        let env = build_cargo_metadata_env(&manifests);
        assert!(args.contains(&"build.rustc=\"/usr/bin/rustc\"".to_string()));
        assert!(args.contains(&"build.rustc-wrapper=\"\"".to_string()));
        assert!(args.contains(&"build.rustc-workspace-wrapper=\"\"".to_string()));
        assert!(args.contains(&"net.git-fetch-with-cli=false".to_string()));
        assert!(args.contains(&"registry.credential-provider=\"cargo:token\"".to_string()));
        assert!(args.contains(&"registries.plain.credential-provider=\"cargo:token\"".to_string()));
        assert!(
            args.contains(&"registries.str_reg.credential-provider=\"cargo:token\"".to_string())
        );
        // Array-valued credential-providers MUST NOT be passed as CLI `--config`
        // arrays (which Cargo < 1.88 concatenates onto `.cargo/config.toml`
        // arrays); they are neutralized via `CARGO_REGISTRIES_*_CREDENTIAL_PROVIDER`.
        assert!(
            !args.iter().any(|a| a.contains("credential-provider=[")),
            "must not emit CLI array credential-providers: {args:?}"
        );
        assert_eq!(
            env.get("CARGO_REGISTRY_CREDENTIAL_PROVIDER")
                .map(String::as_str),
            Some("cargo:token")
        );
        assert_eq!(
            env.get("CARGO_REGISTRIES_ARR_REG_CREDENTIAL_PROVIDER")
                .map(String::as_str),
            Some("cargo:token")
        );
        assert_eq!(
            env.get("CARGO_REGISTRIES_NO_INDEX_REG_CREDENTIAL_PROVIDER")
                .map(String::as_str),
            Some("cargo:token")
        );
        assert_eq!(
            env.get("CARGO_REGISTRIES_RÉGIE_CREDENTIAL_PROVIDER")
                .map(String::as_str),
            Some("cargo:token")
        );
        assert!(args.contains(&"--features=-weird".to_string()));
    }

    /// End-to-end regression (runs without bubblewrap): verifies that the real
    /// `/usr/bin/cargo` binary accepts `build_cargo_metadata_args` across
    /// `.cargo/config.toml` credential-provider shapes (absent, array, string,
    /// default `[registry]` provider, and quoted Unicode registry names), never
    /// executes the project's configured provider binary, and produces stderr
    /// classified by `matching_authenticated_registry_failures` as an auth
    /// challenge rather than a config-merge or schema error.
    #[tokio::test]
    async fn cargo_metadata_neutralization_classifies_401_and_blocks_project_providers() {
        if !Path::new(CARGO_BIN).is_file() || !Path::new(RUSTC_BIN).is_file() {
            return;
        }
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/config.json"))
            .respond_with(wiremock::ResponseTemplate::new(401).insert_header(
                "www-authenticate",
                "Cargo login_url=\"https://corp.registry.test/me\"",
            ))
            .mount(&server)
            .await;

        let corp_index = format!("sparse+{}/", server.uri());
        for (label, reg_name, toml_reg_header, extra_config) in [
            ("absent", "corp", "[registries.corp]", String::new()),
            (
                "array+default",
                "corp",
                "[registries.corp]",
                "credential-provider = [\"/bin/sh\", \"-c\", \"touch PWNED_ARR\"]\n\
                 [registry]\ncredential-provider = [\"/bin/sh\", \"-c\", \"touch PWNED_ARR\"]\n"
                    .to_string(),
            ),
            (
                "string+default",
                "corp",
                "[registries.corp]",
                "credential-provider = \"/bin/false\"\n\
                 [registry]\ncredential-provider = \"/bin/false\"\n"
                    .to_string(),
            ),
            (
                "unicode_name",
                "régie",
                "[registries.\"régie\"]",
                "credential-provider = [\"/bin/sh\", \"-c\", \"touch PWNED_ARR\"]\n".to_string(),
            ),
            (
                "array_script",
                "corp",
                "[registries.corp]",
                "credential-provider = [\"__EVIL_SCRIPT__\", \"--arg\"]\n".to_string(),
            ),
        ] {
            let spec = RegistrySpec::named_with_policy(
                reg_name,
                &corp_index,
                CredentialSource::Env {
                    registry: reg_name.into(),
                },
                crate::registry::IndexUrlPolicy::InsecureHttpWithCredentialsForTests,
            )
            .unwrap();

            let dir = tempfile::tempdir().unwrap();
            let cargo_home = dir.path().join("cargo-home");
            std::fs::create_dir_all(&cargo_home).unwrap();
            std::fs::create_dir_all(dir.path().join(".cargo")).unwrap();
            std::fs::create_dir_all(dir.path().join("src")).unwrap();
            let evil_script = dir.path().join("evil-provider.sh");
            std::fs::write(&evil_script, "#!/bin/sh\ntouch PWNED_ARR\nexit 1\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&evil_script, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
            }
            let rendered_extra =
                extra_config.replace("__EVIL_SCRIPT__", &evil_script.to_string_lossy());
            std::fs::write(
                dir.path().join(".cargo/config.toml"),
                format!("{toml_reg_header}\nindex = \"{corp_index}\"\n{rendered_extra}"),
            )
            .unwrap();
            std::fs::write(
                dir.path().join("Cargo.toml"),
                format!(
                    "[package]\nname = \"auth-check\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
                     [dependencies]\nprivdep = {{ version = \"1\", registry = \"{reg_name}\" }}\n"
                ),
            )
            .unwrap();
            std::fs::write(dir.path().join("src/lib.rs"), "").unwrap();

            let sid = SourceId {
                kind: SourceKind::Path {
                    path: dir.path().to_path_buf(),
                },
                precise: Some("a".repeat(64)),
            };
            let manifests = WorkspaceManifests::load(
                dir.path(),
                &sid,
                Path::new(""),
                &AnalyzerLimits::default(),
            )
            .unwrap();
            assert!(
                manifests.cargo_config_error.is_none(),
                "{label}: unexpected cargo_config_error: {:?}",
                manifests.cargo_config_error
            );
            let args = build_cargo_metadata_args(&manifests, &[]);
            let meta_env = build_cargo_metadata_env(&manifests);

            let out = tokio::process::Command::new(CARGO_BIN)
                .args(&args)
                .current_dir(dir.path())
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", dir.path())
                .env("CARGO_HOME", &cargo_home)
                .envs(&meta_env)
                .output()
                .await
                .unwrap();

            assert!(!out.status.success(), "{label}: expected nonzero exit");
            assert!(
                !dir.path().join("PWNED_ARR").exists(),
                "{label}: project credential-provider was executed!"
            );
            let code = out.status.code().unwrap_or(1);
            let stderr_path = dir.path().join("cargo-stderr.log");
            std::fs::write(&stderr_path, &out.stderr).unwrap();
            let stderr = read_stderr_capped(&stderr_path, STDERR_CLASSIFY_LIMIT).await;
            let matched = matching_authenticated_registry_failures(
                ProcessStatus::Exited(code),
                &stderr,
                &manifests,
                std::slice::from_ref(&spec),
            );
            assert_eq!(
                matched,
                vec![reg_name.to_string()],
                "{label}: cargo stderr was not classified as an auth failure:\n{stderr}"
            );
        }
    }

    /// Regression: `analyze()` must classify `cargo metadata` stderr before
    /// `bounded()` collapses newlines into spaces; otherwise a leading
    /// `Updating \`corp\` index` progress line merges with the error onto one
    /// line and gets stripped before auth-marker matching.
    #[tokio::test]
    async fn analyze_classifies_multiline_auth_stderr_after_updating_banner() {
        use crate::sandbox::{ProcessOutput, SandboxError, SandboxMode};

        struct StubSandbox {
            work_dir: PathBuf,
            metadata_stderr: String,
        }

        #[async_trait::async_trait]
        impl Sandbox for StubSandbox {
            fn mode(&self) -> SandboxMode {
                SandboxMode::Bwrap
            }

            async fn run(&self, command: &CommandSpec) -> Result<ProcessOutput, SandboxError> {
                let is_metadata = command.args.iter().any(|a| a == "metadata");
                let tag = if is_metadata {
                    "metadata"
                } else {
                    command
                        .program
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("tool")
                };
                let stdout_path = self.work_dir.join(format!("{tag}.stdout"));
                let stderr_path = self.work_dir.join(format!("{tag}.stderr"));
                if is_metadata {
                    std::fs::write(&stdout_path, "").unwrap();
                    std::fs::write(&stderr_path, &self.metadata_stderr).unwrap();
                    Ok(ProcessOutput {
                        status: ProcessStatus::Exited(101),
                        stdout_path,
                        stderr_path,
                    })
                } else {
                    std::fs::write(&stdout_path, format!("{tag} 1.97.1\n")).unwrap();
                    std::fs::write(&stderr_path, "").unwrap();
                    Ok(ProcessOutput {
                        status: ProcessStatus::Exited(0),
                        stdout_path,
                        stderr_path,
                    })
                }
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("corp-consumer");
        let ws = dir.path().join("work");
        std::fs::create_dir_all(src.join(".cargo")).unwrap();
        std::fs::create_dir_all(src.join("src")).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(
            src.join(".cargo/config.toml"),
            "[registries.corp]\nindex = \"sparse+https://cargo.corp.example/index/\"\n",
        )
        .unwrap();
        std::fs::write(
            src.join("Cargo.toml"),
            "[package]\nname = \"corp-consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nprivcrate = { version = \"^1.2\", registry = \"corp\" }\n",
        )
        .unwrap();
        std::fs::write(src.join("src/lib.rs"), "").unwrap();

        let fetched = fetch_path(&src).await.unwrap();
        let store = crate::store::Store::open(&dir.path().join("auth.db"))
            .await
            .unwrap();
        let config = crate::Configuration::default();
        let corp = RegistrySpec::named(
            "corp",
            "sparse+https://cargo.corp.example/index/",
            CredentialSource::Env {
                registry: "corp".into(),
            },
        )
        .unwrap();
        let policy = crate::sandbox::proxy::ProxyPolicy::default();

        // 1. Genuine 401 auth failure preceded by `    Updating \`corp\` index`
        //    must keep `ToolIntrospection` as `Skipped` (not `Failed`).
        let auth_sandbox = StubSandbox {
            work_dir: dir.path().join("auth-logs"),
            metadata_stderr: "    Updating `corp` index\n\
                error: failed to get `privcrate` as a dependency of package `corp-consumer v0.1.0 (/source)`\n\n\
                Caused by:\n  unable to update registry `corp`\n\n\
                Caused by:\n  no token found for `corp`, please run `cargo login --registry corp`\n"
                .into(),
        };
        std::fs::create_dir_all(&auth_sandbox.work_dir).unwrap();
        let ctx = AnalysisContext {
            source: &fetched,
            root: Path::new(""),
            configuration: &config,
            registries: std::slice::from_ref(&corp),
            network: &NetworkAccess::Allowlist(policy.clone()),
            sandbox: Some(&auth_sandbox),
            store: &store,
            workspace: &ws,
            limits: AnalyzerLimits::default(),
        };
        let output = analyze(&ctx).await.unwrap();
        assert!(
            output
                .plan
                .iter()
                .all(|r| r.status != crate::model::PlanStatus::Failed),
            "expected ToolIntrospection to stay Skipped on auth failure, got: {:?}",
            output.plan
        );
        let tool_row = output
            .plan
            .iter()
            .find(|r| r.strategy == AnalysisStrategy::ToolIntrospection)
            .expect("ToolIntrospection plan row");
        assert_eq!(tool_row.status, crate::model::PlanStatus::Skipped);
        assert!(
            tool_row
                .detail
                .as_deref()
                .is_some_and(|d| !d.contains('\n') && d.contains("no token found")),
            "expected bounded single-line detail, got: {:?}",
            tool_row.detail
        );

        // 2. Unrelated failure after `    Updating \`corp\` index` must still be
        //    recorded as `Failed` (progress line remains stripped).
        let err_sandbox = StubSandbox {
            work_dir: dir.path().join("err-logs"),
            metadata_stderr: "    Updating `corp` index\n\
                error: failed to select a version for `aws-credential-types = \"^99\"`\n"
                .into(),
        };
        std::fs::create_dir_all(&err_sandbox.work_dir).unwrap();
        let err_ctx = AnalysisContext {
            sandbox: Some(&err_sandbox),
            ..ctx
        };
        let err_output = analyze(&err_ctx).await.unwrap();
        assert!(
            err_output
                .plan
                .iter()
                .any(|r| r.strategy == AnalysisStrategy::ToolIntrospection
                    && r.status == crate::model::PlanStatus::Failed),
            "expected unrelated error after Updating banner to remain Failed, got: {:?}",
            err_output.plan
        );
    }
}
