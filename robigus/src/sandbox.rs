//! Fail-closed sandbox (spec §10; WP-1.7, WP-2.1, WP-3.5).
//!
//! Two backends are provided: bubblewrap (`/usr/bin/bwrap` ≥ 0.11, preferred by
//! [`SandboxPreference::Auto`]) and the native Linux backend (`Landlock` +
//! `seccomp` + namespaces, [`SandboxPreference::Native`]). Network access is
//! offline by default and otherwise mediated by the allowlisting [`proxy`].

mod native;
pub mod proxy;

pub use native::{ResourceLimits, ResourceLimitsMode, ResourceLimitsStatus};

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

use crate::error::{SandboxAttempt, SandboxUnavailable, StoreError};
use crate::model::PackageId;
use crate::store::{Store, ToolInvocation};

/// Available sandbox mechanisms (spec §10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxMode {
    /// Bubblewrap (`/usr/bin/bwrap`, version 0.11 or newer) with user, mount,
    /// PID, network, IPC and UTS namespaces and a seccomp filter.
    Bwrap,
    /// Native Linux namespaces, OverlayFS, Landlock, and seccomp without
    /// bubblewrap (WP-3.5).
    Native,
}

impl SandboxMode {
    /// Stored metadata form (`bwrap` or `native`; spec §11.2).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bwrap => "bwrap",
            Self::Native => "native",
        }
    }
}

/// Requested sandbox mechanism. There is intentionally no unsandboxed mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxPreference {
    /// Bubblewrap if it can be established, otherwise native (spec §10.2
    /// default).
    Auto,
    /// Bubblewrap only; fails if it cannot be established.
    Bwrap,
    /// Native Landlock + seccomp + namespaces backend only; fails if it cannot
    /// be established.
    Native,
}

/// Network policy for a command. There is no unrestricted mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkAccess {
    /// No network: the command runs in its own network namespace with only
    /// an unconnected loopback interface.
    Offline,
    /// Egress only through robigus's allowlisting forward proxy (spec §10.2),
    /// enforcing this policy. The command still runs in its own network
    /// namespace; see [`proxy`] for the transport and request rules.
    /// Requires `/usr/bin/python3` on the host, which binds the proxy
    /// listener inside the sandbox.
    Allowlist(proxy::ProxyPolicy),
}

/// How the source tree is mounted at `/source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceMount {
    /// Read-only (the default, spec §10.2).
    #[default]
    ReadOnly,
    /// Writable, with every write going to a private tmpfs that is discarded
    /// when the sandbox exits; the host tree is never modified. For tools
    /// that insist on writing beside the sources, such as `cargo metadata`
    /// creating a missing `Cargo.lock`.
    Scratch,
}

/// A single sandboxed execution. `program` is an absolute path **inside** the
/// sandbox; `source_subdir` and `log_dir` are relative paths. The log directory
/// is under `workspace`, which is not mounted into the sandbox. Each execution
/// creates a new directory inside `log_dir` for its stdout and stderr files.
///
/// Only explicitly allowlisted `env` keys are accepted; inherited environment
/// variables are never passed through. The canonical sandbox working directory
/// must be UTF-8 so it can be recorded as `PWD`. Callers must not put credentials or
/// other secrets in arguments, since arbitrary command arguments cannot be
/// reliably identified as secrets and are recorded for reproducibility.
///
/// Isolation boundary: user, mount, PID, network, IPC and UTS namespaces; all
/// capabilities dropped and nested user namespaces disabled. The source and system runtime are private read-only
/// overlays (`nodev`, `nosuid`), so host sockets, FIFOs and devices under them
/// cannot be reached. A seccomp filter limits socket creation to IP families
/// (with no route off the host) and fixed-peer Unix stream/seqpacket pairs,
/// and denies io_uring and the kernel keyring syscalls (the host session
/// keyring is not namespaced); named Unix sockets are unavailable even inside
/// the sandbox. The native backend adds a `HardRequirement` Landlock filesystem
/// ruleset. Inherited descriptors other than stdio are closed before workload
/// execution. Cgroup v2 limits (`memory.max`, `pids.max`, `cpu.max`) are
/// enforced when cgroup delegation is available, falling back to wall-clock
/// timeouts and per-process `rlimit` bounds (`RLIMIT_CORE = 0`, `RLIMIT_CPU`,
/// `RLIMIT_NOFILE`, `RLIMIT_AS`). With [`NetworkAccess::Allowlist`], the proxy
/// environment variables point at the in-sandbox proxy listener and the
/// host's `/etc/ssl/certs` is added as a read-only overlay so TLS clients can
/// verify servers.
///
/// Both backends use a fixed shell wrapper to restore `/dev/null` stdin; failure
/// to execute the requested program is reported as the shell's exit status (126
/// or 127).
#[derive(Debug, Clone)]
pub struct CommandSpec {
    /// Absolute path, inside the sandbox, of the executable to run (for
    /// example `/usr/bin/cargo`). Also recorded as the invocation's tool.
    pub program: PathBuf,
    /// Arguments passed to `program`. Recorded verbatim in the invocation
    /// record, so they must not contain secrets.
    pub args: Vec<String>,
    /// Host directory holding the source tree; mounted at `/source` as
    /// [`CommandSpec::source_mount`] says.
    pub source: PathBuf,
    /// Read-only, or writable with discarded writes.
    pub source_mount: SourceMount,
    /// Working directory relative to `source` (empty for `source` itself). It
    /// must contain no `..` and must resolve to a directory inside `source`.
    pub source_subdir: PathBuf,
    /// Additional environment variables. `LANG`, `LC_ALL`, `RUST_BACKTRACE`,
    /// `CARGO_NET_OFFLINE`, and `SOURCE_DATE_EPOCH` are accepted generally;
    /// `PKG_CONFIG_PATH` and `PKG_CONFIG_LIBDIR` are accepted only when
    /// `program` is `/usr/bin/pkg-config`; and
    /// `CARGO_REGISTRY_CREDENTIAL_PROVIDER` /
    /// `CARGO_REGISTRIES_<NAME>_CREDENTIAL_PROVIDER` are accepted only when
    /// `program` is `/usr/bin/cargo` with value `"cargo:token"`. Values must be
    /// free of NUL bytes; any other key rejects the command. They extend the
    /// fixed sandbox environment (`PATH`, `HOME`, `CARGO_HOME`,
    /// `CARGO_TARGET_DIR`, `TMPDIR`, `PWD`, and for
    /// [`NetworkAccess::Allowlist`] the proxy variables) and are recorded
    /// with it.
    pub env: BTreeMap<String, String>,
    /// Wall-clock limit for the execution; must be nonzero. When it expires
    /// the sandbox's process group is killed and the status is
    /// [`ProcessStatus::TimedOut`].
    pub timeout: Duration,
    /// Network policy. With [`NetworkAccess::Allowlist`], every proxy
    /// request is logged to `proxy.jsonl` in the execution's log directory.
    pub network: NetworkAccess,
    /// Existing host directory that receives the logs. It is not mounted into
    /// the sandbox.
    pub workspace: PathBuf,
    /// Log directory relative to `workspace`, created if missing. It must
    /// contain no `..`, traverse no symlinks and stay outside `source`.
    pub log_dir: PathBuf,
    /// Store in which the invocation is recorded (spec §10.2, `tool_invocation`):
    /// as `running` before launch, then updated with the final status and
    /// duration.
    pub store: Store,
    /// Package the invocation is attributed to, which must already be in
    /// `store`; `None` for invocations not tied to a node.
    pub package_id: Option<PackageId>,
    /// Version of `program`, recorded as given (robigus does not probe it).
    pub tool_version: Option<String>,
}

/// Outcome of an execution, including timeouts.
/// Bubblewrap reports command signals as shell-style exit codes (128 + signal);
/// `Signaled` is reserved for backends that can distinguish signal termination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessStatus {
    /// The command finished with this exit code (126 or 127 if `program`
    /// could not be executed, 128 + N if killed by signal N).
    Exited(i32),
    /// Terminated by a signal; never reported by the bubblewrap backend.
    Signaled,
    /// Killed after [`CommandSpec::timeout`] elapsed.
    TimedOut,
}

/// Result and host paths of the captured output streams.
#[derive(Debug, Clone)]
pub struct ProcessOutput {
    /// How the command ended.
    pub status: ProcessStatus,
    /// Host path of the captured standard output (`stdout.log` in this
    /// execution's log directory).
    pub stdout_path: PathBuf,
    /// Host path of the captured standard error (`stderr.log` in this
    /// execution's log directory).
    pub stderr_path: PathBuf,
}

/// Host directories mounted for a build-observation run ([`Sandbox::run_observed`];
/// WP-3.4).
#[derive(Debug, Clone, Copy)]
pub struct ObservationMount<'a> {
    /// Host directory containing the read-only `pkg-config` shim and compiler
    /// fallback symlinks, mounted as a private `nodev,nosuid` read-only overlay
    /// at `/robigus-shim`.
    pub ro_shim_dir: &'a Path,
    /// Empty ephemeral host directory mounted at `/output` (`nosuid,nodev`) so
    /// the host can inspect built ELF binaries with `O_NOFOLLOW` after every
    /// sandbox process has terminated.
    pub output_dir: &'a Path,
}

/// Result of [`Sandbox::run_observed`], pairing [`ProcessOutput`] with bytes
/// drained from the write-only shim pipe (`SHIM_LOG_FD`).
#[derive(Debug, Clone)]
pub struct ObservedProcessOutput {
    /// Process exit status and `stdout.log` / `stderr.log` paths.
    pub process: ProcessOutput,
    /// Bounded bytes written to the shim log pipe (`<= 1 MiB`).
    pub shim_log: Vec<u8>,
}

/// Failure to prepare, launch, or record an execution.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    /// [`NetworkAccess::Allowlist`] was requested, but the proxy transport
    /// cannot be provided on this host (for example `/usr/bin/python3` is
    /// missing). Nothing was launched; there is no unproxied fallback.
    #[error("allowlisted network access is unavailable: {0}")]
    NetworkUnavailable(String),
    /// Bubblewrap was selected, but setup or supervision did not complete.
    /// The command may already have run if the supervisor failed afterward.
    #[error("bubblewrap setup or supervision failed: {cause} (stderr log: {})", stderr_path.display())]
    BwrapSetup {
        /// What failed, possibly followed by a bounded excerpt of the stderr log.
        cause: String,
        /// Host path of the complete stderr log.
        stderr_path: PathBuf,
    },
    /// The native sandbox backend was selected, but setup or supervision did
    /// not complete.
    #[error("native sandbox setup or supervision failed: {cause} (stderr log: {})", stderr_path.display())]
    NativeSetup {
        /// What failed, possibly followed by a bounded excerpt of the stderr log.
        cause: String,
        /// Host path of the complete stderr log.
        stderr_path: PathBuf,
    },
    /// The [`CommandSpec`] was rejected before launch; the message says why.
    #[error("invalid sandbox command: {0}")]
    InvalidCommand(String),
    /// A host I/O operation failed: resolving paths, creating logs, or
    /// waiting for the sandbox process.
    #[error("sandbox I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// Recording the invocation failed, or [`CommandSpec::package_id`] is not
    /// in the store.
    #[error("failed to record sandbox invocation: {0}")]
    Store(#[from] StoreError),
}

/// Runs commands inside an established sandbox; never falls back to host execution.
///
/// Obtain one with [`establish_sandbox`], which has an example.
#[async_trait]
pub trait Sandbox: Send + Sync {
    /// The mechanism this sandbox uses.
    fn mode(&self) -> SandboxMode;
    /// Path inside the sandbox where [`CommandSpec::source`] is mounted, or
    /// `None` when the backend exposes the source directory at its host path.
    fn sandbox_source_root(&self) -> Option<&Path> {
        None
    }
    /// Observed resource-limit enforcement posture (cgroup v2 vs. `rlimit`
    /// fallback) for recording in `AnalysisMetadata` (spec §10.2; WP-3.5).
    fn resource_limits_status(&self) -> Option<ResourceLimitsStatus> {
        None
    }
    /// Runs `command` to completion or timeout, capturing its output to
    /// files and recording the invocation in [`CommandSpec::store`].
    ///
    /// A nonzero exit or a timeout is `Ok`; `Err` means the command was
    /// rejected, or could not be set up, supervised or recorded. The command
    /// never runs outside the sandbox.
    async fn run(&self, command: &CommandSpec) -> Result<ProcessOutput, SandboxError>;

    /// Runs a build-observation command with a read-only `/robigus-shim`
    /// overlay, an ephemeral `/output` collection directory, and an append-only
    /// host pipe on descriptor `8` for `pkg-config` shim records (WP-3.4).
    async fn run_observed(
        &self,
        command: &CommandSpec,
        observation: ObservationMount<'_>,
    ) -> Result<ObservedProcessOutput, SandboxError> {
        let _ = (command, observation);
        Err(SandboxError::InvalidCommand(
            "this Sandbox implementation does not support run_observed".into(),
        ))
    }

    /// Runs a sandboxed `llm-sub-agent` invocation with `ro_shim_dir` mounted
    /// read-only at `/robigus-shim`, a scoped proxy endpoint (`subagent`), and
    /// `tool_invocation` recorded as `"llm-sub-agent"` with `recorded_argv`
    /// (spec §7.6, §11.2, §17; WP-3.6).
    async fn run_subagent(
        &self,
        command: &CommandSpec,
        ro_shim_dir: &Path,
        recorded_argv: &[String],
        subagent: &crate::analyzers::SubagentSpec,
    ) -> Result<(ProcessOutput, i64), SandboxError> {
        let _ = (command, ro_shim_dir, recorded_argv, subagent);
        Err(SandboxError::InvalidCommand(
            "this Sandbox implementation does not support run_subagent".into(),
        ))
    }
}

#[derive(Debug)]
struct BwrapSandbox {
    executable: PathBuf,
    cgroups: native::CgroupManager,
}

/// Probes the selected mechanism and returns every failure when none works.
/// This performs a real namespace, overlay, and seccomp/Landlock setup probe,
/// not just an executable lookup.
///
/// With [`SandboxPreference::Auto`], bubblewrap (`/usr/bin/bwrap` ≥ 0.11) is
/// tried first, falling back to the native Linux backend (`Landlock` +
/// `seccomp` + namespaces) when bubblewrap is absent or unusable. Fails closed
/// when robigus runs as root or when no requested backend can establish its
/// complete isolation policy; there is never an unsandboxed fallback.
///
/// # Examples
///
/// ```no_run
/// use std::collections::BTreeMap;
/// use std::time::Duration;
///
/// use robigus::{
///     CommandSpec, NetworkAccess, ProcessStatus, SandboxPreference, Store, establish_sandbox,
/// };
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Requires unprivileged user namespaces (bubblewrap >= 0.11 or Landlock).
/// let sandbox = establish_sandbox(SandboxPreference::Auto).await?;
///
/// let dir = tempfile::tempdir()?;
/// let source = dir.path().join("source");
/// let workspace = dir.path().join("workspace");
/// std::fs::create_dir(&source)?;
/// std::fs::create_dir(&workspace)?;
/// let store = Store::open(&dir.path().join("analysis.db")).await?;
///
/// let output = sandbox
///     .run(&CommandSpec {
///         program: "/usr/bin/true".into(),
///         args: Vec::new(),
///         source,
///         source_mount: Default::default(),
///         source_subdir: "".into(),
///         env: BTreeMap::new(),
///         timeout: Duration::from_secs(30),
///         network: NetworkAccess::Offline,
///         workspace,
///         log_dir: "logs".into(),
///         store,
///         package_id: None,
///         tool_version: None,
///     })
///     .await?;
/// assert_eq!(output.status, ProcessStatus::Exited(0));
/// # Ok(())
/// # }
/// ```
pub async fn establish_sandbox(
    preference: SandboxPreference,
) -> Result<Box<dyn Sandbox>, SandboxUnavailable> {
    establish_sandbox_with_limits(preference, ResourceLimits::default()).await
}

/// Like [`establish_sandbox`], applying explicit [`ResourceLimits`] for cgroup
/// v2 and `rlimit` enforcement (spec §10.2; WP-3.5).
///
/// # Examples
///
/// ```no_run
/// use robigus::{ResourceLimits, SandboxPreference, establish_sandbox_with_limits};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let limits = ResourceLimits {
///     memory_max_bytes: Some(2 * 1024 * 1024 * 1024),
///     pids_max: Some(256),
///     ..ResourceLimits::default()
/// };
/// let sandbox = establish_sandbox_with_limits(SandboxPreference::Native, limits).await?;
/// assert!(sandbox.resource_limits_status().is_some());
/// # Ok(())
/// # }
/// ```
pub async fn establish_sandbox_with_limits(
    preference: SandboxPreference,
    limits: ResourceLimits,
) -> Result<Box<dyn Sandbox>, SandboxUnavailable> {
    if let Err(cause) = limits.validate() {
        return Err(SandboxUnavailable {
            attempts: vec![SandboxAttempt {
                mechanism: "resource limits validation".into(),
                cause,
            }],
        });
    }
    // Migrate this process into `robigus-supervisor` and enable delegated
    // `cgroup.subtree_control` *before* spawning any `bwrap` or `native`
    // namespace-probe child process, so concurrent `establish_sandbox*` calls
    // never leave transient probe children inside `parent_dir/cgroup.procs`
    // (`EBUSY` under cgroup v2's no-internal-processes rule).
    #[cfg(target_os = "linux")]
    let mut predetected_cgroups =
        (!rustix::process::geteuid().is_root()).then(|| native::CgroupManager::detect(limits));
    #[cfg(not(target_os = "linux"))]
    let mut predetected_cgroups: Option<native::CgroupManager> = None;

    let mut attempts = Vec::new();
    if matches!(
        preference,
        SandboxPreference::Auto | SandboxPreference::Bwrap
    ) {
        match probe_bwrap().await {
            Ok(executable) => {
                return Ok(Box::new(BwrapSandbox {
                    executable,
                    cgroups: predetected_cgroups
                        .take()
                        .unwrap_or_else(|| native::CgroupManager::detect(limits)),
                }));
            }
            Err(cause) => attempts.push(SandboxAttempt {
                mechanism: "bubblewrap (user, mount, PID and network namespaces)".into(),
                cause,
            }),
        }
    }
    if matches!(
        preference,
        SandboxPreference::Auto | SandboxPreference::Native
    ) {
        match native::probe_native(limits, predetected_cgroups.take()).await {
            Ok(sandbox) => return Ok(Box::new(sandbox)),
            Err(cause) => attempts.push(SandboxAttempt {
                mechanism: "native (Landlock, seccomp and namespaces)".into(),
                cause,
            }),
        }
    }
    Err(SandboxUnavailable { attempts })
}

async fn probe_bwrap() -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    if rustix::process::geteuid().is_root() {
        return Err("robigus must run as an unprivileged user; effective uid is root".into());
    }
    #[cfg(not(target_os = "linux"))]
    return Err("bubblewrap sandboxing requires Linux".into());

    #[cfg(target_os = "linux")]
    {
        // Do not search the caller's PATH for a security boundary.
        let executable = PathBuf::from("/usr/bin/bwrap");
        if !executable.is_file() {
            return Err(format!("{} was not found", executable.display()));
        }
        if !Path::new(SANITIZER).is_file() {
            return Err(format!(
                "{SANITIZER} is required to close inherited descriptors before bubblewrap"
            ));
        }
        if !Path::new(PRLIMIT).is_file() {
            return Err(format!(
                "{PRLIMIT} is required to enforce per-namespace process limits inside bubblewrap"
            ));
        }
        check_bwrap_version(&executable).await?;
        // Probe with the full isolation policy used for real runs: overlays,
        // seccomp and descriptor sanitation. Availability means all of them work.
        let scratch = tempfile::tempdir()
            .map_err(|error| format!("cannot create sandbox probe directory: {error}"))?;
        let empty = scratch.path().join("empty");
        let source = scratch.path().join("source");
        for dir in [&empty, &source] {
            std::fs::create_dir(dir)
                .map_err(|error| format!("cannot create sandbox probe directory: {error}"))?;
        }
        let status = tempfile::tempfile()
            .map_err(|error| format!("cannot create sandbox probe status file: {error}"))?;
        let mut status_reader = status
            .try_clone()
            .map_err(|error| format!("cannot reopen sandbox probe status file: {error}"))?;
        let mut cmd = isolated_command(
            &executable,
            &empty,
            &source,
            SourceMount::ReadOnly,
            Path::new("/source"),
            &BTreeMap::new(),
            status,
            Stdio::null(),
            Stdio::piped(),
            None,
            None,
            None,
            ResourceLimits::default(),
            Duration::from_secs(10),
        )?;
        cmd.args(["/usr/bin/true"]);
        let result = tokio::time::timeout(Duration::from_secs(10), cmd.output()).await;
        match result {
            Err(_) => Err("namespace probe timed out after 10 seconds".into()),
            Ok(Err(error)) => Err(format!(
                "failed to launch {}: {error}",
                executable.display()
            )),
            Ok(Ok(output)) if output.status.success() => {
                use std::io::{Read, Seek};
                let mut report = Vec::new();
                status_reader
                    .rewind()
                    .and_then(|()| status_reader.read_to_end(&mut report))
                    .map_err(|error| format!("cannot read namespace probe status: {error}"))?;
                check_bwrap_completion(&report, output.status)
                    .map_err(|cause| format!("namespace probe status failed: {cause}"))?;
                Ok(executable)
            }
            Ok(Ok(output)) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(format!(
                    "namespace probe failed ({}): {}",
                    output.status,
                    stderr.trim()
                ))
            }
        }
    }
}

/// Oldest bubblewrap with `--overlay-src`/`--ro-overlay`, which the isolation
/// policy requires (Ubuntu 26.04 ships 0.11.1; Ubuntu 24.04's 0.9.0 is too old).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MIN_BWRAP_VERSION: (u64, u64) = (0, 11);

/// Rejects a bubblewrap too old for the policy with an actionable cause,
/// rather than letting the probe fail on an unknown option.
#[cfg(target_os = "linux")]
async fn check_bwrap_version(executable: &Path) -> Result<(), String> {
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        Command::new(executable)
            .arg("--version")
            .env_clear()
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| format!("{} --version timed out", executable.display()))?
    .map_err(|error| format!("failed to run {} --version: {error}", executable.display()))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() {
        return Err(format!(
            "{} --version failed ({})",
            executable.display(),
            output.status
        ));
    }
    require_bwrap_version(stdout.trim())
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn require_bwrap_version(reported: &str) -> Result<(), String> {
    let (major, minor) = MIN_BWRAP_VERSION;
    let version = parse_bwrap_version(reported)
        .ok_or_else(|| format!("unrecognized bubblewrap version output {reported:?}"))?;
    if version < MIN_BWRAP_VERSION {
        return Err(format!(
            "bubblewrap {}.{} is too old; {major}.{minor} or newer is required for \
             read-only overlays (Ubuntu 26.04 or later)",
            version.0, version.1
        ));
    }
    Ok(())
}

/// Parses `bubblewrap X.Y[.Z...]` into `(X, Y)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_bwrap_version(reported: &str) -> Option<(u64, u64)> {
    let mut parts = reported.strip_prefix("bubblewrap ")?.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

/// Supervisor (`bubblewrap` or `native`) emits JSON objects for setup and, only
/// after successful setup and exec, a final shell-encoded exit code. Unknown
/// objects/fields are allowed.
fn check_supervisor_completion(
    label: &str,
    report: &[u8],
    status: std::process::ExitStatus,
) -> Result<i32, String> {
    let mut exit_code = None;
    for value in serde_json::Deserializer::from_slice(report).into_iter::<serde_json::Value>() {
        let value = value.map_err(|error| format!("invalid {label} status: {error}"))?;
        let object = value
            .as_object()
            .ok_or_else(|| format!("invalid {label} status: expected an object"))?;
        if let Some(code) = object.get("exit-code") {
            if exit_code.is_some() {
                return Err(format!("invalid {label} status: duplicate exit-code"));
            }
            exit_code = Some(
                code.as_i64()
                    .filter(|code| (0..=255).contains(code))
                    .ok_or_else(|| format!("invalid {label} status: invalid exit-code"))?
                    as i32,
            );
        }
    }
    let code = exit_code.ok_or_else(|| format!("{label} did not report command completion"))?;
    if status.code() != Some(code) {
        return Err(format!(
            "{label} status exit-code {code} disagrees with supervisor status {status}"
        ));
    }
    Ok(code)
}

#[cfg(any(target_os = "linux", test))]
fn check_bwrap_completion(report: &[u8], status: std::process::ExitStatus) -> Result<i32, String> {
    check_supervisor_completion("bubblewrap", report, status)
}

async fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    let file = tokio::fs::File::open(path).await?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .await?;
    Ok(bytes)
}

async fn append_stderr_excerpt(cause: &mut String, stderr_path: &Path) {
    const DIAGNOSTIC_LIMIT: usize = 4096;
    if let Ok(bytes) = read_bounded(stderr_path, DIAGNOSTIC_LIMIT).await {
        let truncated = bytes.len() > DIAGNOSTIC_LIMIT;
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(DIAGNOSTIC_LIMIT)]);
        if !text.trim().is_empty() {
            cause.push_str(&format!(
                ": {}{}",
                text.trim(),
                if truncated { "…" } else { "" }
            ));
        }
    }
}

async fn create_dir_0700(path: &Path) -> std::io::Result<()> {
    let mut builder = tokio::fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path).await
}

fn open_new_log_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Fixed, trusted host shell that closes every inherited descriptor except
/// stdio, the seccomp filter and (with networking) the proxy control socket
/// before exec'ing bubblewrap.
const SANITIZER: &str = "/usr/bin/bash";

/// The sanitizer script. It receives no untrusted text: `$1` is the
/// space-separated list of descriptors to keep, `$2` is the optional
/// `cgroup.procs` descriptor for pre-exec cgroup v2 enrollment, `$3`–`$5` are
/// numeric process `rlimit` bounds (`RLIMIT_CPU` seconds, `RLIMIT_NOFILE`,
/// `RLIMIT_AS` KiB), built by robigus from constants, and the remaining words
/// are bubblewrap and its arguments, passed as separate words and never
/// evaluated. Descriptor numbers come from `/proc/self/fd` and are checked to
/// be numeric before use. Closing happens in a single-threaded process, so no
/// descriptor can be opened concurrently; every `ulimit` and descriptor check
/// fails closed on error.
const SANITIZE_FDS: &str = r#"keep=" $1 "; cgfd="$2"; cpu="$3"; nofile="$4"; vmem="$5"; shift 5
if [ -n "$cgfd" ]; then
  printf '0\n' >&"$cgfd" || { echo "robigus: failed to enroll in cgroup" >&2; exit 125; }
  exec {cgfd}>&-
fi
for entry in /proc/self/fd/*; do
  fd=${entry##*/}
  case $fd in ''|*[!0-9]*) echo "robigus: unexpected descriptor entry" >&2; exit 125;; esac
  case $keep in *" $fd "*) continue;; esac
  if [ "$fd" -gt 2 ]; then exec {fd}>&-; fi
done
for entry in /proc/self/fd/*; do
  fd=${entry##*/}
  case $keep in *" $fd "*) continue;; esac
  if [ "$fd" -gt 2 ] && [ -e "$entry" ]; then
    target=$(/usr/bin/readlink "$entry" 2>/dev/null)
    case $target in /proc/*/fd) ;; *) echo "robigus: descriptor $fd survived sanitation" >&2; exit 125;; esac
  fi
done
set_lim() {
  flag="$1"; want="$2"
  [ -n "$want" ] || return 0
  hard=$(ulimit -H "$flag") || { echo "robigus: ulimit $flag query failed" >&2; exit 125; }
  if [ "$hard" != "unlimited" ] && [ "$want" -gt "$hard" ]; then want="$hard"; fi
  ulimit -S "$flag" "$want" || { echo "robigus: ulimit -S $flag failed" >&2; exit 125; }
  ulimit -H "$flag" "$want" || { echo "robigus: ulimit -H $flag failed" >&2; exit 125; }
}
set_lim -c 0
set_lim -t "$cpu"
set_lim -n "$nofile"
set_lim -v "$vmem"
exec "$@""#;

/// Descriptor number of the proxy control socket inside the sandbox.
const CONTROL_FD: i32 = 4;

/// Descriptor number of the `cgroup.procs` handle passed to [`SANITIZE_FDS`].
#[cfg(target_os = "linux")]
const CGROUP_PROCS_FD: i32 = 5;

/// Descriptor number of the write-only `pkg-config` shim pipe inside
/// [`Sandbox::run_observed`].
pub(crate) const SHIM_LOG_FD: i32 = 8;

/// Maximum bytes retained from the shim pipe per [`Sandbox::run_observed`] run.
#[cfg(target_os = "linux")]
const SHIM_LOG_LIMIT: usize = 1024 * 1024;

/// Fixed `util-linux` helper used inside `bubblewrap`'s user namespace to
/// enforce per-userns `RLIMIT_NPROC` (`--nproc`) and `RLIMIT_FSIZE` (`--fsize`)
/// without invoking `bash` (which would inject `SHLVL` into the clean workload
/// environment).
const PRLIMIT: &str = "/usr/bin/prlimit";

#[cfg(target_os = "linux")]
fn clamped_rlimit(resource: rustix::process::Resource, desired: u64) -> u64 {
    let current = rustix::process::getrlimit(resource);
    match current.maximum {
        Some(max) => desired.min(max),
        None => desired,
    }
}

/// Longest wait for the bootstrap to hand over the proxy listener.
const PROXY_SETUP_LIMIT: Duration = Duration::from_secs(30);

/// Longest wait, after the sandbox exits, for proxied connections to finish
/// and log. They normally end at once: the sandbox side is already closed.
const PROXY_DRAIN_LIMIT: Duration = Duration::from_secs(2);

/// Interpreter for [`PROXY_BOOTSTRAP`], taken from the read-only runtime.
const PYTHON: &str = "/usr/bin/python3";

/// Binds the proxy listener inside the sandbox's network namespace and sends
/// it to robigus over the control socket. It takes no input; the address and
/// descriptor are fixed (checked against [`proxy::SANDBOX_PROXY_ADDR`] and
/// [`CONTROL_FD`] by a unit test). It runs with `-I -S`, so no environment
/// variable, user site or `site` hook can alter it.
const PROXY_BOOTSTRAP: &str = r#"import socket
listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.bind(("127.0.0.1", 3128))
listener.listen(128)
control = socket.socket(fileno=4)
socket.send_fds(control, [b"L"], [listener.fileno()])
"#;

/// Runs the bootstrap, then drops the control socket before exec'ing the
/// workload, so the workload holds neither the control socket nor the
/// listener. `$1` is [`PROXY_BOOTSTRAP`]; the rest is the workload. If the
/// bootstrap fails, the workload never runs.
const NETWORK_WRAPPER: &str =
    "exec </dev/null; /usr/bin/python3 -I -S -c \"$1\" || exit 125; exec 4>&-; shift; exec \"$@\"";

/// CA certificates exposed read-only to network-enabled sandboxes.
const CA_CERTIFICATES: &str = "/etc/ssl/certs";

/// Proxy variables set for network-enabled sandboxes. Callers cannot set
/// them; see [`allowed_env`].
const PROXY_ENV: [&str; 5] = [
    "http_proxy",
    "https_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "CARGO_HTTP_PROXY",
];

/// Host trees exposed to the sandbox. Directories are mounted as private
/// read-only overlays; symlinks (for example a merged-`/usr` `/bin`) are
/// recreated as symlinks rather than followed.
const RUNTIME_TREES: [&str; 4] = ["/usr", "/bin", "/lib", "/lib64"];

/// Mounts `host` at `target` as a writable overlay whose upper layer is an
/// invisible tmpfs, so writes never reach the host. Filesystems mounted in
/// the sandbox's user namespace are `nodev`, and setuid bits cannot raise
/// privileges there (no_new_privs, all capabilities dropped).
fn scratch_overlay_tree(cmd: &mut Command, host: &Path, empty: &Path, target: &Path) {
    cmd.arg("--overlay-src")
        .arg(empty)
        .arg("--overlay-src")
        .arg(host)
        .arg("--tmp-overlay")
        .arg(target);
}

/// Mounts `host` read-only at `target` without exposing host special files.
///
/// A read-only OverlayFS creates its own inodes for sockets and FIFOs, so a
/// host listener or FIFO reader under the tree cannot be reached through it;
/// the final remount adds `nodev`/`nosuid`, which overlays do not inherit.
/// The empty lower layer is required because bubblewrap needs two layers.
/// Bubblewrap stacks `--overlay-src` layers with the last one on top, so the
/// empty layer goes first: the host tree must be the top layer, or the empty
/// directory's own metadata would replace the host root's permissions.
fn overlay_tree(cmd: &mut Command, host: &Path, empty: &Path, target: &Path) {
    cmd.arg("--overlay-src")
        .arg(empty)
        .arg("--overlay-src")
        .arg(host)
        .arg("--ro-overlay")
        .arg(target)
        .arg("--remount-ro")
        .arg(target);
}

/// Exposes only the system runtime, never the host root or home directory.
fn mount_runtime(cmd: &mut Command, empty: &Path) -> Result<(), String> {
    for tree in RUNTIME_TREES {
        let path = Path::new(tree);
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                let target = std::fs::read_link(path)
                    .map_err(|error| format!("cannot read runtime symlink {tree}: {error}"))?;
                cmd.arg("--symlink").arg(target).arg(path);
            }
            Ok(metadata) if metadata.is_dir() => overlay_tree(cmd, path, empty, path),
            Ok(_) => {
                return Err(format!(
                    "runtime path {tree} is neither a directory nor a symlink"
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect runtime path {tree}: {error}")),
        }
    }
    Ok(())
}

/// Builds a sanitized bubblewrap command with the complete isolation policy,
/// ending with `--` so the caller appends only the workload. `status` becomes
/// bubblewrap's stdin and its `--json-status-fd`. `network`, for
/// network-enabled runs, carries `(control_fd, canonical_ca_certs_dir)` so
/// [`CONTROL_FD`] and the read-only CA certificate overlay are added.
#[allow(clippy::too_many_arguments)]
fn isolated_command(
    executable: &Path,
    empty: &Path,
    source: &Path,
    source_mount: SourceMount,
    workdir: &Path,
    env: &BTreeMap<String, String>,
    status: std::fs::File,
    stdout: Stdio,
    stderr: Stdio,
    network: Option<(std::os::fd::OwnedFd, &Path)>,
    obs_mounts: Option<(&Path, &Path, std::os::fd::OwnedFd)>,
    cgroup_procs: Option<std::fs::File>,
    limits: ResourceLimits,
    timeout: Duration,
) -> Result<Command, String> {
    #[cfg(target_os = "linux")]
    let filter = crate::sandbox_seccomp::filter_file()?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (obs_mounts, cgroup_procs);
        return Err("bubblewrap sandboxing requires Linux".into());
    }

    #[cfg(target_os = "linux")]
    {
        use command_fds::{CommandFdExt, FdMapping};
        limits.validate()?;
        let filter_fd = crate::sandbox_seccomp::FILTER_FD;
        let mut mappings = vec![FdMapping {
            parent_fd: filter.into(),
            child_fd: filter_fd,
        }];
        let mut keep = filter_fd.to_string();
        let ca_certs = if let Some((control, ca_certs)) = network {
            mappings.push(FdMapping {
                parent_fd: control,
                child_fd: CONTROL_FD,
            });
            keep.push_str(&format!(" {CONTROL_FD}"));
            Some(ca_certs)
        } else {
            None
        };
        let obs_dirs = if let Some((ro_shim, out_dir, shim_fd)) = obs_mounts {
            mappings.push(FdMapping {
                parent_fd: shim_fd,
                child_fd: SHIM_LOG_FD,
            });
            keep.push_str(&format!(" {SHIM_LOG_FD}"));
            Some((ro_shim, out_dir))
        } else {
            None
        };
        let cgfd_arg = if let Some(cg_file) = cgroup_procs {
            mappings.push(FdMapping {
                parent_fd: cg_file.into(),
                child_fd: CGROUP_PROCS_FD,
            });
            CGROUP_PROCS_FD.to_string()
        } else {
            String::new()
        };
        let mut cmd = Command::new(SANITIZER);
        cmd.env_clear()
            .kill_on_drop(true)
            .stdin(Stdio::from(status))
            .stdout(stdout)
            .stderr(stderr);
        // All descriptor mappings go through one call: command-fds cannot
        // detect collisions between separate calls.
        cmd.as_std_mut()
            .fd_mappings(mappings)
            .map_err(|error| format!("cannot map sandbox descriptors: {error}"))?;
        let eff = limits.effective_rlimits(timeout);
        let nofile_arg = eff.nofile.map(|n| n.to_string()).unwrap_or_default();
        let vmem_kib_arg = eff
            .as_bytes
            .map(|b| (b / 1024).max(1).to_string())
            .unwrap_or_default();
        cmd.args([
            "--noprofile",
            "--norc",
            "-c",
            SANITIZE_FDS,
            "robigus-fd-sanitizer",
        ])
        .arg(keep)
        .arg(cgfd_arg)
        .arg(eff.cpu_secs.to_string())
        .arg(nofile_arg)
        .arg(vmem_kib_arg)
        .arg(executable)
        .args([
            "--unshare-user",
            // A nested user namespace would hand the workload a full
            // capability set over new kernel attack surface; forbid it.
            "--disable-userns",
            "--assert-userns-disabled",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--json-status-fd",
            "0",
            "--seccomp",
        ])
        .arg(filter_fd.to_string());
        mount_runtime(&mut cmd, empty)?;
        let scratch_size = limits.scratch_tmpfs_bytes().to_string();
        cmd.args(["--proc", "/proc", "--dev", "/dev"]);
        for dir in ["/tmp", "/cargo", "/home"] {
            cmd.args(["--size", &scratch_size, "--tmpfs", dir]);
        }
        if let Some((_, out_dir)) = obs_dirs {
            cmd.arg("--bind").arg(out_dir).arg("/output");
        } else {
            cmd.args(["--size", &scratch_size, "--tmpfs", "/output"]);
        }
        cmd.args(["--dir", "/home/sandbox"]);
        match source_mount {
            SourceMount::ReadOnly => overlay_tree(&mut cmd, source, empty, Path::new("/source")),
            SourceMount::Scratch => {
                scratch_overlay_tree(&mut cmd, source, empty, Path::new("/source"));
            }
        }
        if let Some(ca_certs) = ca_certs {
            overlay_tree(&mut cmd, ca_certs, empty, Path::new(CA_CERTIFICATES));
        }
        if let Some((ro_shim, _)) = obs_dirs {
            overlay_tree(&mut cmd, ro_shim, empty, Path::new("/robigus-shim"));
        }
        for (key, value) in env {
            cmd.arg("--setenv").arg(key).arg(value);
        }
        cmd.arg("--chdir").arg(workdir).arg("--");
        Ok(cmd)
    }
}

/// Host side of the proxy control channel: the socketpair end robigus keeps,
/// and the end mapped into the sandbox as [`CONTROL_FD`]. Both are
/// close-on-exec; the descriptor mapping clears the flag in the child only.
#[cfg(target_os = "linux")]
fn control_socketpair() -> std::io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
    Ok(socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )?)
}

/// Waits for the bootstrap to send the proxy listener and validates it.
///
/// Fails if the sandbox exits or closes the channel first, sends anything
/// other than one listening IPv4 TCP socket on the proxy address, or takes
/// longer than `limit`. The receive blocks a worker thread (bounded by a
/// socket timeout), because registering a raw descriptor with tokio requires
/// `unsafe`. When the sandbox exits, every copy of its end is closed and the
/// receive returns end-of-file.
#[cfg(target_os = "linux")]
async fn receive_listener(
    host: std::os::fd::OwnedFd,
    limit: Duration,
) -> Result<tokio::net::TcpListener, String> {
    use std::io::IoSliceMut;
    use std::mem::MaybeUninit;

    use rustix::net::sockopt::{
        Timeout, set_socket_timeout, socket_acceptconn, socket_domain, socket_protocol, socket_type,
    };
    use rustix::net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SocketType, ipproto, recvmsg,
    };

    let receive = move || -> Result<std::net::TcpListener, String> {
        set_socket_timeout(&host, Timeout::Recv, Some(limit))
            .map_err(|error| format!("cannot configure proxy control socket: {error}"))?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut space);
        let mut byte = [0_u8; 2];
        let message = loop {
            match recvmsg(
                &host,
                &mut [IoSliceMut::new(&mut byte)],
                &mut ancillary,
                RecvFlags::CMSG_CLOEXEC,
            ) {
                Ok(message) => break message,
                Err(rustix::io::Errno::INTR) => continue,
                Err(rustix::io::Errno::AGAIN) => {
                    return Err("timed out waiting for the sandbox proxy listener".into());
                }
                Err(error) => return Err(format!("cannot receive proxy listener: {error}")),
            }
        };
        let mut descriptors = Vec::new();
        for item in ancillary.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = item {
                descriptors.extend(fds);
            }
        }
        if message.bytes == 0 && descriptors.is_empty() {
            return Err("sandbox closed the proxy control socket without a listener".into());
        }
        if message
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
            || message.bytes != 1
            || byte[0] != b'L'
            || descriptors.len() != 1
        {
            return Err("unexpected message on the proxy control socket".into());
        }
        let listener = descriptors.remove(0);
        let is_tcp_listener = socket_domain(&listener).is_ok_and(|d| d == AddressFamily::INET)
            && socket_type(&listener).is_ok_and(|t| t == SocketType::STREAM)
            && socket_protocol(&listener).is_ok_and(|p| p == Some(ipproto::TCP))
            && socket_acceptconn(&listener).unwrap_or(false);
        if !is_tcp_listener {
            return Err("proxy control socket did not carry a listening TCP socket".into());
        }
        let listener = std::net::TcpListener::from(listener);
        let address = listener
            .local_addr()
            .map_err(|error| format!("cannot inspect proxy listener: {error}"))?;
        proxy::check_listener(address, proxy::SANDBOX_PROXY_ADDR)?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("cannot configure proxy listener: {error}"))?;
        Ok(listener)
    };
    let listener = tokio::task::spawn_blocking(receive)
        .await
        .map_err(|error| format!("proxy setup task failed: {error}"))??;
    tokio::net::TcpListener::from_std(listener)
        .map_err(|error| format!("cannot register proxy listener: {error}"))
}

/// Environment keys and values permitted from the caller. None may override the
/// fixed sandbox paths or proxy variables, or inject a dynamic linker, shell,
/// or registry token. `PKG_CONFIG_PATH` and `PKG_CONFIG_LIBDIR` are permitted
/// exclusively for `/usr/bin/pkg-config`; `CARGO_REGISTRY_CREDENTIAL_PROVIDER`
/// and `CARGO_REGISTRIES_<NAME>_CREDENTIAL_PROVIDER` are permitted exclusively
/// for `/usr/bin/cargo` and ONLY with the literal built-in value `"cargo:token"`.
fn allowed_env(program: &Path, key: &str, value: &str) -> bool {
    if value.contains('\0') {
        return false;
    }
    if matches!(key, "PKG_CONFIG_PATH" | "PKG_CONFIG_LIBDIR") {
        return program == Path::new("/usr/bin/pkg-config");
    }
    if key == "CARGO_REGISTRY_CREDENTIAL_PROVIDER" || is_cargo_registries_cred_provider_env_key(key)
    {
        return program == Path::new("/usr/bin/cargo") && value == "cargo:token";
    }
    matches!(
        key,
        "LANG" | "LC_ALL" | "RUST_BACKTRACE" | "CARGO_NET_OFFLINE" | "SOURCE_DATE_EPOCH"
    )
}

fn is_cargo_registries_cred_provider_env_key(key: &str) -> bool {
    let Some(mid) = key
        .strip_prefix("CARGO_REGISTRIES_")
        .and_then(|rest| rest.strip_suffix("_CREDENTIAL_PROVIDER"))
    else {
        return false;
    };
    !mid.is_empty()
        && mid
            .chars()
            .all(|c| c.is_uppercase() || c.is_ascii_digit() || c == '_')
}

fn clean_relative(path: &Path) -> bool {
    path.components()
        .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

/// Owns the bubblewrap child and kills its process group on timeout, error or
/// cancellation. `--die-with-parent` also tears down the sandbox when the
/// supervisor dies; the PID namespace prevents its children escaping it.
struct ChildGuard {
    child: Child,
    group: Option<u32>,
}

impl ChildGuard {
    fn terminate(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(id) = self.group.take()
            && let Some(pid) = rustix::process::Pid::from_raw(id as i32)
        {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.group.is_some() {
            self.terminate();
        }
    }
}

struct SubagentSupervision<'a> {
    recorded_tool: &'a str,
    recorded_argv: &'a [String],
    llm_endpoint: std::sync::Arc<proxy::LlmProxyEndpoint>,
}

impl BwrapSandbox {
    async fn execute(
        &self,
        spec: &CommandSpec,
        obs: Option<ObservationMount<'_>>,
        subagent: Option<SubagentSupervision<'_>>,
    ) -> Result<(ObservedProcessOutput, i64), SandboxError> {
        let limits = self.cgroups.limits();
        run_supervised(
            SandboxMode::Bwrap,
            &self.cgroups,
            spec,
            obs,
            subagent,
            "bwrap-status.jsonl",
            |cause, stderr_path| SandboxError::BwrapSetup { cause, stderr_path },
            |prepared| {
                let empty_layer = prepared.log_dir.join("empty-layer");
                std::fs::create_dir(&empty_layer)?;
                let launch = isolated_command(
                    &self.executable,
                    &empty_layer,
                    &prepared.source,
                    spec.source_mount,
                    &prepared.sandbox_workdir,
                    &prepared.env,
                    prepared.status_file,
                    Stdio::from(prepared.stdout),
                    Stdio::from(prepared.stderr),
                    prepared.network_mount,
                    prepared.obs_mounts,
                    prepared.cgroup_procs_file,
                    limits,
                    spec.timeout,
                );
                let mut cmd = launch.map_err(SpawnFailure::Setup)?;
                #[cfg(unix)]
                cmd.process_group(0);
                #[cfg(target_os = "linux")]
                {
                    let eff = limits.effective_rlimits(spec.timeout);
                    if eff.nproc.is_some() || eff.fsize_bytes.is_some() {
                        cmd.arg(PRLIMIT);
                        if let Some(nproc) = eff.nproc {
                            let b = clamped_rlimit(rustix::process::Resource::Nproc, nproc);
                            cmd.arg(format!("--nproc={b}:{b}"));
                        }
                        if let Some(fsize) = eff.fsize_bytes {
                            let b = clamped_rlimit(rustix::process::Resource::Fsize, fsize);
                            cmd.arg(format!("--fsize={b}:{b}"));
                        }
                        cmd.arg("--");
                    }
                }
                if prepared.is_networked {
                    cmd.args([
                        "/bin/sh",
                        "-c",
                        NETWORK_WRAPPER,
                        "robigus-sandbox",
                        PROXY_BOOTSTRAP,
                    ]);
                } else {
                    cmd.args([
                        "/bin/sh",
                        "-c",
                        "exec </dev/null; exec \"$@\"",
                        "robigus-sandbox",
                    ]);
                }
                cmd.arg(&spec.program).args(&spec.args);
                let child = cmd.spawn().map_err(|error| {
                    SpawnFailure::Setup(format!(
                        "could not launch {}: {error}",
                        self.executable.display()
                    ))
                })?;
                drop(cmd);
                Ok(SpawnedSupervisor {
                    child,
                    _scratch_guard: None,
                })
            },
        )
        .await
    }
}

#[async_trait]
impl Sandbox for BwrapSandbox {
    fn mode(&self) -> SandboxMode {
        SandboxMode::Bwrap
    }

    fn sandbox_source_root(&self) -> Option<&Path> {
        Some(Path::new("/source"))
    }

    fn resource_limits_status(&self) -> Option<ResourceLimitsStatus> {
        Some(self.cgroups.status())
    }

    async fn run(&self, spec: &CommandSpec) -> Result<ProcessOutput, SandboxError> {
        Ok(self.execute(spec, None, None).await?.0.process)
    }

    async fn run_observed(
        &self,
        spec: &CommandSpec,
        observation: ObservationMount<'_>,
    ) -> Result<ObservedProcessOutput, SandboxError> {
        Ok(self.execute(spec, Some(observation), None).await?.0)
    }

    async fn run_subagent(
        &self,
        spec: &CommandSpec,
        ro_shim_dir: &Path,
        recorded_argv: &[String],
        subagent: &crate::analyzers::SubagentSpec,
    ) -> Result<(ProcessOutput, i64), SandboxError> {
        let tmp_out = tempfile::tempdir().map_err(SandboxError::Io)?;
        let obs = ObservationMount {
            ro_shim_dir,
            output_dir: tmp_out.path(),
        };
        let sup = SubagentSupervision {
            recorded_tool: "llm-sub-agent",
            recorded_argv,
            llm_endpoint: std::sync::Arc::new(subagent.to_proxy_endpoint()),
        };
        let (out, inv_id) = self.execute(spec, Some(obs), Some(sup)).await?;
        Ok((out.process, inv_id))
    }
}

impl native::NativeSandbox {
    async fn execute(
        &self,
        spec: &CommandSpec,
        obs: Option<ObservationMount<'_>>,
        subagent: Option<SubagentSupervision<'_>>,
    ) -> Result<(ObservedProcessOutput, i64), SandboxError> {
        let limits = self.cgroups.limits();
        run_supervised(
            SandboxMode::Native,
            &self.cgroups,
            spec,
            obs,
            subagent,
            "native-status.jsonl",
            |cause, stderr_path| SandboxError::NativeSetup { cause, stderr_path },
            |prepared| {
                #[cfg(target_os = "linux")]
                {
                    let launched = native::linux_impl::spawn_native_command(
                        &prepared.source,
                        spec.source_mount,
                        &prepared.sandbox_workdir,
                        &prepared.env,
                        &spec.program,
                        &spec.args,
                        prepared.status_file,
                        Stdio::from(prepared.stdout),
                        Stdio::from(prepared.stderr),
                        prepared.network_mount,
                        prepared.obs_mounts,
                        prepared.cgroup_procs_file,
                        limits,
                        spec.timeout,
                    )
                    .map_err(SpawnFailure::Setup)?;
                    Ok(SpawnedSupervisor {
                        child: launched.child,
                        _scratch_guard: Some(launched.scratch_guard),
                    })
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let _ = (prepared, limits);
                    Err(SpawnFailure::Setup(
                        "native sandboxing requires Linux".into(),
                    ))
                }
            },
        )
        .await
    }
}

#[async_trait]
impl Sandbox for native::NativeSandbox {
    fn mode(&self) -> SandboxMode {
        SandboxMode::Native
    }

    fn sandbox_source_root(&self) -> Option<&Path> {
        Some(Path::new("/source"))
    }

    fn resource_limits_status(&self) -> Option<ResourceLimitsStatus> {
        Some(self.cgroups.status())
    }

    async fn run(&self, spec: &CommandSpec) -> Result<ProcessOutput, SandboxError> {
        Ok(self.execute(spec, None, None).await?.0.process)
    }

    async fn run_observed(
        &self,
        spec: &CommandSpec,
        observation: ObservationMount<'_>,
    ) -> Result<ObservedProcessOutput, SandboxError> {
        Ok(self.execute(spec, Some(observation), None).await?.0)
    }

    async fn run_subagent(
        &self,
        spec: &CommandSpec,
        ro_shim_dir: &Path,
        recorded_argv: &[String],
        subagent: &crate::analyzers::SubagentSpec,
    ) -> Result<(ProcessOutput, i64), SandboxError> {
        let tmp_out = tempfile::tempdir().map_err(SandboxError::Io)?;
        let obs = ObservationMount {
            ro_shim_dir,
            output_dir: tmp_out.path(),
        };
        let sup = SubagentSupervision {
            recorded_tool: "llm-sub-agent",
            recorded_argv,
            llm_endpoint: std::sync::Arc::new(subagent.to_proxy_endpoint()),
        };
        let (out, inv_id) = self.execute(spec, Some(obs), Some(sup)).await?;
        Ok((out.process, inv_id))
    }
}

enum SpawnFailure {
    Setup(String),
    Io(std::io::Error),
}

impl From<std::io::Error> for SpawnFailure {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

struct PreparedExecution<'a> {
    source: PathBuf,
    sandbox_workdir: PathBuf,
    log_dir: PathBuf,
    env: BTreeMap<String, String>,
    stdout: std::fs::File,
    stderr: std::fs::File,
    status_file: std::fs::File,
    cgroup_procs_file: Option<std::fs::File>,
    is_networked: bool,
    network_mount: Option<(std::os::fd::OwnedFd, &'a Path)>,
    obs_mounts: Option<(&'a Path, &'a Path, std::os::fd::OwnedFd)>,
}

struct SpawnedSupervisor {
    child: Child,
    _scratch_guard: Option<tempfile::TempDir>,
}

#[allow(clippy::too_many_arguments)]
async fn run_supervised<MakeErr, SpawnFn>(
    mode: SandboxMode,
    cgroups: &native::CgroupManager,
    spec: &CommandSpec,
    obs: Option<ObservationMount<'_>>,
    subagent: Option<SubagentSupervision<'_>>,
    status_filename: &str,
    make_setup_err: MakeErr,
    spawn_fn: SpawnFn,
) -> Result<(ObservedProcessOutput, i64), SandboxError>
where
    MakeErr: Fn(String, PathBuf) -> SandboxError,
    SpawnFn: FnOnce(PreparedExecution<'_>) -> Result<SpawnedSupervisor, SpawnFailure>,
{
    cgroups
        .limits()
        .validate()
        .map_err(SandboxError::InvalidCommand)?;
    let network_config = match &spec.network {
        NetworkAccess::Offline => None,
        NetworkAccess::Allowlist(policy) => {
            policy
                .validate()
                .map_err(|error| SandboxError::InvalidCommand(error.to_string()))?;
            if !cfg!(target_os = "linux") {
                return Err(SandboxError::NetworkUnavailable(
                    "the sandbox proxy requires Linux".into(),
                ));
            }
            if !tokio::fs::metadata(PYTHON)
                .await
                .is_ok_and(|metadata| metadata.is_file())
            {
                return Err(SandboxError::NetworkUnavailable(format!(
                    "{PYTHON} is required to bind the proxy listener inside the sandbox"
                )));
            }
            let ca_certs = match tokio::fs::canonicalize(CA_CERTIFICATES).await {
                Ok(resolved) => match tokio::fs::metadata(&resolved).await {
                    Ok(metadata) if metadata.is_dir() => resolved,
                    Ok(_) => {
                        return Err(SandboxError::NetworkUnavailable(format!(
                            "{CA_CERTIFICATES} is not a directory"
                        )));
                    }
                    Err(error) => {
                        return Err(SandboxError::NetworkUnavailable(format!(
                            "cannot inspect {CA_CERTIFICATES}: {error}"
                        )));
                    }
                },
                Err(error) => {
                    return Err(SandboxError::NetworkUnavailable(format!(
                        "{CA_CERTIFICATES} is required for TLS verification in network-enabled sandboxes: {error}"
                    )));
                }
            };
            Some((Arc::new(policy.clone()), ca_certs))
        }
    };
    if !spec.program.is_absolute() || spec.program.as_os_str().is_empty() {
        return Err(SandboxError::InvalidCommand(
            "program must be an absolute sandbox path".into(),
        ));
    }
    if !clean_relative(&spec.source_subdir) || !clean_relative(&spec.log_dir) {
        return Err(SandboxError::InvalidCommand(
            "source_subdir and log_dir must be relative and cannot contain '..'".into(),
        ));
    }
    if spec.timeout.is_zero() {
        return Err(SandboxError::InvalidCommand(
            "timeout must be nonzero".into(),
        ));
    }
    if spec
        .timeout
        .checked_add(Duration::from_secs(3600))
        .and_then(|padded| tokio::time::Instant::now().checked_add(padded))
        .is_none()
    {
        return Err(SandboxError::InvalidCommand(
            "command timeout overflows Instant".into(),
        ));
    }
    for (key, value) in &spec.env {
        if !allowed_env(&spec.program, key, value) {
            return Err(SandboxError::InvalidCommand(format!(
                "environment variable {key:?} is not allowed"
            )));
        }
    }
    if let Some(package) = &spec.package_id
        && !spec.store.contains_package(package).await?
    {
        return Err(StoreError::PackageNotFound(package.name.clone()).into());
    }

    let source = tokio::fs::canonicalize(&spec.source).await?;
    let canonical_obs = match obs {
        Some(o) => {
            let shim_meta = tokio::fs::symlink_metadata(o.ro_shim_dir).await?;
            let out_meta = tokio::fs::symlink_metadata(o.output_dir).await?;
            if shim_meta.file_type().is_symlink() || !shim_meta.is_dir() {
                return Err(SandboxError::InvalidCommand(
                    "ro_shim_dir must be an existing directory and not a symlink".into(),
                ));
            }
            if out_meta.file_type().is_symlink() || !out_meta.is_dir() {
                return Err(SandboxError::InvalidCommand(
                    "observation output_dir must be an existing directory and not a symlink".into(),
                ));
            }
            let shim_canon = tokio::fs::canonicalize(o.ro_shim_dir).await?;
            let out_canon = tokio::fs::canonicalize(o.output_dir).await?;
            if out_canon.starts_with(&source) || source.starts_with(&out_canon) {
                return Err(SandboxError::InvalidCommand(
                    "observation output_dir must be outside the source tree".into(),
                ));
            }
            Some((shim_canon, out_canon))
        }
        None => None,
    };
    let workdir = tokio::fs::canonicalize(source.join(&spec.source_subdir)).await?;
    if !workdir.starts_with(&source) || !workdir.is_dir() {
        return Err(SandboxError::InvalidCommand(
            "source_subdir escapes the source tree or is not a directory".into(),
        ));
    }
    let relative_workdir = workdir
        .strip_prefix(&source)
        .map_err(|error| SandboxError::InvalidCommand(error.to_string()))?;
    let sandbox_workdir = if relative_workdir.as_os_str().is_empty() {
        PathBuf::from("/source")
    } else {
        Path::new("/source").join(relative_workdir)
    };
    let pwd = sandbox_workdir.to_str().ok_or_else(|| {
        SandboxError::InvalidCommand("sandbox working directory must be UTF-8".into())
    })?;
    let workspace_metadata = tokio::fs::symlink_metadata(&spec.workspace).await?;
    if workspace_metadata.file_type().is_symlink() || !workspace_metadata.is_dir() {
        return Err(SandboxError::InvalidCommand(
            "workspace must be an existing directory and not a symlink".into(),
        ));
    }
    let workspace = tokio::fs::canonicalize(&spec.workspace).await?;
    let mut log_base = workspace.clone();
    for part in spec.log_dir.components() {
        if let Component::Normal(name) = part {
            log_base.push(name);
            if log_base.starts_with(&source) {
                return Err(SandboxError::InvalidCommand(
                    "log directory must be outside the source tree".into(),
                ));
            }
            match create_dir_0700(&log_base).await {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            let metadata = tokio::fs::symlink_metadata(&log_base).await?;
            if !metadata.is_dir() {
                return Err(SandboxError::InvalidCommand(
                    "log path cannot traverse symlinks or non-directories".into(),
                ));
            }
        }
    }
    if !log_base.starts_with(&workspace) || log_base.starts_with(&source) {
        return Err(SandboxError::InvalidCommand(
            "log directory must remain inside the workspace and outside the source tree".into(),
        ));
    }
    static NEXT_LOG: AtomicU64 = AtomicU64::new(0);
    let log_dir = loop {
        let name = format!(
            "invocation-{}-{}",
            std::process::id(),
            NEXT_LOG.fetch_add(1, Ordering::Relaxed)
        );
        let dir = log_base.join(name);
        match create_dir_0700(&dir).await {
            Ok(()) => break dir,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    };
    let stdout_path = log_dir.join("stdout.log");
    let stderr_path = log_dir.join("stderr.log");
    let status_path = log_dir.join(status_filename);
    let proxy_log_path = network_config.as_ref().map(|_| log_dir.join("proxy.jsonl"));
    let stdout_open = stdout_path.clone();
    let stderr_open = stderr_path.clone();
    let status_open = status_path.clone();
    let (stdout, stderr, status_file, proxy_log) =
        tokio::task::spawn_blocking(move || -> std::io::Result<_> {
            let stdout = open_new_log_file(&stdout_open)?;
            let stderr = open_new_log_file(&stderr_open)?;
            let status = open_new_log_file(&status_open)?;
            let proxy_log = match proxy_log_path {
                Some(path) => Some(Arc::new(proxy::ProxyLog::create(&path)?)),
                None => None,
            };
            Ok((stdout, stderr, status, proxy_log))
        })
        .await
        .map_err(|error| std::io::Error::other(format!("log setup task failed: {error}")))??;

    let mut env = BTreeMap::from([
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("HOME".into(), "/home/sandbox".into()),
        ("CARGO_HOME".into(), "/cargo".into()),
        ("CARGO_TARGET_DIR".into(), "/output/target".into()),
        ("TMPDIR".into(), "/tmp".into()),
        ("PWD".into(), pwd.into()),
    ]);
    if network_config.is_some() {
        for key in PROXY_ENV {
            env.insert(key.into(), proxy::SANDBOX_PROXY_URL.into());
        }
        env.insert("no_proxy".into(), String::new());
        env.insert("NO_PROXY".into(), String::new());
    }
    env.extend(spec.env.clone());
    #[cfg(target_os = "linux")]
    let (control_host, network_mount) = match &network_config {
        Some((_, ca_certs)) => {
            let (host, sandbox) = control_socketpair()?;
            (Some(host), Some((sandbox, ca_certs.as_path())))
        }
        None => (None, None),
    };
    #[cfg(not(target_os = "linux"))]
    let network_mount: Option<(std::os::fd::OwnedFd, &Path)> = None;

    #[cfg(target_os = "linux")]
    let (shim_drain_task, obs_mounts) = match &canonical_obs {
        Some((ro_shim, out_dir)) => {
            let (mut reader, writer) = std::io::pipe()?;
            let drain = tokio::task::spawn_blocking(move || -> Vec<u8> {
                use std::io::Read;
                let mut retained = Vec::new();
                let _ = (&mut reader)
                    .take(SHIM_LOG_LIMIT as u64)
                    .read_to_end(&mut retained);
                // Keep draining and discarding any excess so the writer inside
                // the sandbox never blocks on a full kernel pipe buffer.
                let mut discard = [0u8; 4096];
                while matches!(reader.read(&mut discard), Ok(n) if n > 0) {}
                retained
            });
            (
                Some(drain),
                Some((
                    ro_shim.as_path(),
                    out_dir.as_path(),
                    std::os::fd::OwnedFd::from(writer),
                )),
            )
        }
        None => (None, None),
    };
    #[cfg(not(target_os = "linux"))]
    let (shim_drain_task, obs_mounts): (
        Option<tokio::task::JoinHandle<Vec<u8>>>,
        Option<(&Path, &Path, std::os::fd::OwnedFd)>,
    ) = {
        let _ = &canonical_obs;
        (None, None)
    };

    let relative_log = log_dir
        .strip_prefix(&workspace)
        .map_err(|error| SandboxError::InvalidCommand(error.to_string()))?;
    let (tool_name, argv) = match &subagent {
        Some(sup) => (sup.recorded_tool.to_string(), sup.recorded_argv.to_vec()),
        None => {
            let mut v = vec![spec.program.to_string_lossy().into_owned()];
            v.extend(spec.args.iter().cloned());
            (spec.program.to_string_lossy().into_owned(), v)
        }
    };
    let base_argv = argv.clone();
    let llm_proxy_endpoint = subagent.map(|sup| sup.llm_endpoint);
    let llm_for_digests = llm_proxy_endpoint.clone();
    let started_at = crate::clock::now_rfc3339().map_err(StoreError::from)?;
    let invocation_id = spec
        .store
        .begin_invocation(&ToolInvocation {
            package_id: spec.package_id.clone(),
            tool: tool_name,
            argv,
            env: env.clone(),
            tool_version: spec.tool_version.clone(),
            sandbox_mode: mode.as_str().into(),
            exit_status: "running".into(),
            started_at,
            duration_ms: 0,
            log_path: Some(relative_log.to_string_lossy().into_owned()),
        })
        .await?;
    let started = Instant::now();

    let (cgroup_scope, cgroup_procs_file) = match cgroups.prepare_scope() {
        Ok(Some(prepared)) => (Some(prepared.scope), Some(prepared.procs_file)),
        Ok(None) => (None, None),
        Err(cause) => {
            let duration = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let _ = spec
                .store
                .finish_invocation(invocation_id, &format!("setup_error:{cause}"), duration)
                .await;
            return Err(make_setup_err(cause, stderr_path));
        }
    };

    let spawned = spawn_fn(PreparedExecution {
        source,
        sandbox_workdir,
        log_dir,
        env,
        stdout,
        stderr,
        status_file,
        cgroup_procs_file,
        is_networked: network_config.is_some(),
        network_mount,
        obs_mounts,
    });

    let outcome = match spawned {
        Err(SpawnFailure::Setup(cause)) => Err(make_setup_err(cause, stderr_path.clone())),
        Err(SpawnFailure::Io(err)) => Err(SandboxError::Io(err)),
        Ok(SpawnedSupervisor {
            child,
            _scratch_guard,
        }) => {
            let group = child.id();
            let mut guard = ChildGuard { child, group };
            let mut reaped = false;
            let Some(deadline) = tokio::time::Instant::now().checked_add(spec.timeout) else {
                guard.terminate();
                if let Some(ref scope) = cgroup_scope {
                    scope.terminate_and_cleanup();
                }
                let _ = guard.child.wait().await;
                let _ = spec
                    .store
                    .finish_invocation(
                        invocation_id,
                        "supervision_error:command timeout overflows Instant",
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    )
                    .await;
                return Err(SandboxError::InvalidCommand(
                    "command timeout overflows Instant".into(),
                ));
            };
            let mut proxy_task: Option<proxy::ProxyTask> = None;
            let supervised = async {
                #[cfg(target_os = "linux")]
                if let (Some(control), Some((policy, _)), Some(log)) =
                    (control_host, &network_config, &proxy_log)
                {
                    let limit = spec.timeout.min(PROXY_SETUP_LIMIT);
                    let listener = tokio::select! {
                        received = receive_listener(control, limit) => received,
                        exited = guard.child.wait() => {
                            reaped = true;
                            guard.group = None;
                            let status = exited.map_err(SandboxError::Io)?;
                            Err(format!(
                                "sandbox exited ({status}) before providing the proxy listener"
                            ))
                        }
                    };
                    let listener = match listener {
                        Ok(listener) => listener,
                        Err(reason) => {
                            if !reaped {
                                guard.terminate();
                                if let Some(ref scope) = cgroup_scope {
                                    scope.terminate_and_cleanup();
                                }
                                let _ = guard.child.wait().await;
                                reaped = true;
                            }
                            let mut cause = format!("sandbox proxy setup failed: {reason}");
                            append_stderr_excerpt(&mut cause, &stderr_path).await;
                            return Err(make_setup_err(cause, stderr_path.clone()));
                        }
                    };
                    proxy_task = Some(proxy::ProxyTask::spawn_with_llm(
                        listener,
                        policy.clone(),
                        log.clone(),
                        llm_proxy_endpoint,
                    ));
                }
                let status = guard.child.wait().await.map_err(SandboxError::Io)?;
                reaped = true;
                guard.group = None;
                Ok(status)
            };
            let supervised = tokio::time::timeout_at(deadline, supervised).await;
            if let Some(task) = proxy_task.take()
                && matches!(supervised, Ok(Ok(_)))
            {
                task.finish(PROXY_DRAIN_LIMIT).await;
            }
            let res = match supervised {
                Ok(Ok(status)) => {
                    const STATUS_LIMIT: usize = 64 * 1024;
                    let report = read_bounded(&status_path, STATUS_LIMIT).await;
                    let label = match mode {
                        SandboxMode::Bwrap => "bubblewrap",
                        SandboxMode::Native => "native sandbox",
                    };
                    let completion = match report {
                        Ok(bytes) if bytes.len() <= STATUS_LIMIT => {
                            check_supervisor_completion(label, &bytes, status)
                        }
                        Ok(_) => Err("sandbox status exceeded 64 KiB".into()),
                        Err(error) => Err(format!("could not read sandbox status: {error}")),
                    };
                    match completion {
                        Ok(code) => Ok(ProcessStatus::Exited(code)),
                        Err(mut cause) => {
                            cause.push_str(&format!(" (supervisor status: {status})"));
                            append_stderr_excerpt(&mut cause, &stderr_path).await;
                            Err(make_setup_err(cause, stderr_path.clone()))
                        }
                    }
                }
                Ok(Err(error)) => {
                    if !reaped {
                        guard.terminate();
                        if let Some(ref scope) = cgroup_scope {
                            scope.terminate_and_cleanup();
                        }
                        let _ = guard.child.wait().await;
                    }
                    Err(error)
                }
                Err(_) => {
                    if !reaped {
                        guard.terminate();
                        if let Some(ref scope) = cgroup_scope {
                            scope.terminate_and_cleanup();
                        }
                        let _ = guard.child.wait().await;
                    }
                    Ok(ProcessStatus::TimedOut)
                }
            };
            drop(_scratch_guard);
            res
        }
    };
    drop(cgroup_scope);
    let shim_log = match shim_drain_task {
        Some(task) => task.await.unwrap_or_default(),
        None => Vec::new(),
    };
    if let Some(ref llm_ep) = llm_for_digests
        && let Some((prompt_sha, maybe_resp_sha)) = llm_ep.take_observed_digests()
    {
        let mut updated_argv = base_argv;
        updated_argv.push(format!("--prompt-sha256={prompt_sha}"));
        if let Some(resp_sha) = maybe_resp_sha {
            updated_argv.push(format!("--response-sha256={resp_sha}"));
        }
        spec.store
            .update_invocation_argv(invocation_id, &updated_argv)
            .await?;
    }
    let status_text = match &outcome {
        Ok(ProcessStatus::Exited(code)) => format!("exit:{code}"),
        Ok(ProcessStatus::Signaled) => "signaled".into(),
        Ok(ProcessStatus::TimedOut) => "timeout".into(),
        Err(SandboxError::BwrapSetup { cause, .. } | SandboxError::NativeSetup { cause, .. }) => {
            format!("setup_error:{cause}")
        }
        Err(error) => format!("supervision_error:{error}"),
    };
    spec.store
        .finish_invocation(
            invocation_id,
            &status_text,
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        )
        .await?;
    Ok((
        ObservedProcessOutput {
            process: ProcessOutput {
                status: outcome?,
                stdout_path,
                stderr_path,
            },
            shim_log,
        },
        invocation_id,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    async fn fixture() -> (TempDir, CommandSpec) {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let workspace = dir.path().join("workspace");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        let store = Store::open(&dir.path().join("analysis.db")).await.unwrap();
        let spec = CommandSpec {
            program: "/bin/true".into(),
            args: Vec::new(),
            source,
            source_mount: SourceMount::ReadOnly,
            source_subdir: PathBuf::new(),
            env: BTreeMap::new(),
            timeout: Duration::from_secs(2),
            network: NetworkAccess::Offline,
            workspace,
            log_dir: "logs".into(),
            store,
            package_id: None,
            tool_version: None,
        };
        (dir, spec)
    }

    #[test]
    fn proxy_bootstrap_matches_the_transport_constants() {
        let address = proxy::SANDBOX_PROXY_ADDR;
        assert!(PROXY_BOOTSTRAP.contains(&format!(
            "listener.bind((\"{}\", {}))",
            address.ip(),
            address.port()
        )));
        assert!(PROXY_BOOTSTRAP.contains(&format!("socket.socket(fileno={CONTROL_FD})")));
        assert!(NETWORK_WRAPPER.contains(&format!("exec {CONTROL_FD}>&-;")));
        assert!(NETWORK_WRAPPER.contains("|| exit 125"));
        assert_eq!(proxy::SANDBOX_PROXY_URL, format!("http://{address}"));
        assert_ne!(CONTROL_FD, crate::sandbox_seccomp::FILTER_FD);
        for key in PROXY_ENV {
            assert!(!allowed_env(Path::new("/bin/true"), key, "x"));
            assert!(!allowed_env(Path::new("/usr/bin/pkg-config"), key, "x"));
        }
        assert!(!allowed_env(
            Path::new("/usr/bin/cargo"),
            "PKG_CONFIG_PATH",
            "/source"
        ));
        assert!(!allowed_env(
            Path::new("/usr/bin/cargo"),
            "PKG_CONFIG_LIBDIR",
            "/source"
        ));
        assert!(allowed_env(
            Path::new("/usr/bin/pkg-config"),
            "PKG_CONFIG_PATH",
            "/source"
        ));
        assert!(allowed_env(
            Path::new("/usr/bin/pkg-config"),
            "PKG_CONFIG_LIBDIR",
            "/source"
        ));
        assert!(allowed_env(
            Path::new("/usr/bin/cargo"),
            "CARGO_REGISTRY_CREDENTIAL_PROVIDER",
            "cargo:token"
        ));
        assert!(allowed_env(
            Path::new("/usr/bin/cargo"),
            "CARGO_REGISTRIES_RÉGIE_CREDENTIAL_PROVIDER",
            "cargo:token"
        ));
        // Any value other than `"cargo:token"`, any `*_TOKEN` variable, or any
        // non-cargo executable must be rejected.
        assert!(!allowed_env(
            Path::new("/usr/bin/cargo"),
            "CARGO_REGISTRIES_CORP_CREDENTIAL_PROVIDER",
            "/bin/sh"
        ));
        assert!(!allowed_env(
            Path::new("/usr/bin/cargo"),
            "CARGO_REGISTRIES_CORP_TOKEN",
            "secret"
        ));
        assert!(!allowed_env(
            Path::new("/bin/true"),
            "CARGO_REGISTRY_CREDENTIAL_PROVIDER",
            "cargo:token"
        ));
    }

    #[test]
    fn requires_bubblewrap_with_overlay_support() {
        assert_eq!(parse_bwrap_version("bubblewrap 0.11.1"), Some((0, 11)));
        assert_eq!(parse_bwrap_version("bubblewrap 1.0"), Some((1, 0)));
        assert_eq!(parse_bwrap_version("bwrap 0.11.1"), None);
        assert_eq!(parse_bwrap_version("bubblewrap 0"), None);
        assert!(require_bwrap_version("bubblewrap 0.11.0").is_ok());
        assert!(require_bwrap_version("bubblewrap 0.12.0").is_ok());
        assert!(require_bwrap_version("bubblewrap 1.0.0").is_ok());
        let old = require_bwrap_version("bubblewrap 0.9.0").unwrap_err();
        assert!(
            old.contains("0.9 is too old") && old.contains("0.11"),
            "{old}"
        );
        let garbled = require_bwrap_version("garbage").unwrap_err();
        assert!(garbled.contains("unrecognized"), "{garbled}");
    }

    #[cfg(unix)]
    #[test]
    fn checks_bwrap_completion_without_confusing_command_failures() {
        use std::os::unix::process::ExitStatusExt;

        let exited = |code| std::process::ExitStatus::from_raw(code << 8);
        assert_eq!(
            check_bwrap_completion(
                br#"{"child-pid": 1, "new-field": true}
               {"future-status": 2}
               {"exit-code": 42}"#,
                exited(42)
            ),
            Ok(42)
        );
        for report in [
            &b""[..],
            &b"{\"child-pid\":1}"[..],
            &b"{\"exit-code\":42}{\"exit-code\":42}"[..],
            &b"{\"exit-code\":256}"[..],
            &b"{\"exit-code\":42}{"[..],
            &b"{\"exit-code\":1}"[..],
        ] {
            assert!(check_bwrap_completion(report, exited(42)).is_err());
        }
        assert!(
            check_bwrap_completion(
                br#"{"exit-code": 42}"#,
                std::process::ExitStatus::from_raw(9)
            )
            .is_err()
        );
    }

    fn test_bwrap(executable: impl Into<PathBuf>) -> BwrapSandbox {
        BwrapSandbox {
            executable: executable.into(),
            cgroups: native::CgroupManager::detect(ResourceLimits::default()),
        }
    }

    #[tokio::test]
    async fn native_and_auto_select_backend_or_fail_closed_with_diagnostics() {
        match establish_sandbox(SandboxPreference::Native).await {
            Ok(sb) => {
                assert_eq!(sb.mode(), SandboxMode::Native);
                assert!(sb.resource_limits_status().is_some());
            }
            Err(error) => {
                assert_eq!(error.attempts.len(), 1);
                assert!(error.to_string().contains("native"));
            }
        }
        let bwrap_available = probe_bwrap().await.is_ok();
        match establish_sandbox(SandboxPreference::Auto).await {
            Ok(sb) => {
                if bwrap_available {
                    assert_eq!(sb.mode(), SandboxMode::Bwrap);
                } else {
                    assert_eq!(sb.mode(), SandboxMode::Native);
                }
            }
            Err(error) => {
                assert_eq!(error.attempts.len(), 2);
                assert!(error.to_string().contains("no sandbox available"));
                assert!(error.to_string().contains("bubblewrap"));
                assert!(error.to_string().contains("native"));
            }
        }
    }

    #[tokio::test]
    async fn rejects_network_and_unsafe_inputs_before_launch() {
        let (_dir, mut spec) = fixture().await;
        let sandbox = test_bwrap("/does/not/exist");
        let mut invalid = proxy::ProxyPolicy::default();
        invalid.ports.clear();
        spec.network = NetworkAccess::Allowlist(invalid);
        assert!(matches!(
            sandbox.run(&spec).await,
            Err(SandboxError::InvalidCommand(message)) if message.contains("ports")
        ));
        let too_many = proxy::ProxyPolicy {
            max_connections: usize::MAX,
            ..proxy::ProxyPolicy::default()
        };
        spec.network = NetworkAccess::Allowlist(too_many);
        assert!(matches!(
            sandbox.run(&spec).await,
            Err(SandboxError::InvalidCommand(message)) if message.contains("max_connections")
        ));
        spec.network = NetworkAccess::Offline;
        for huge_timeout in [Duration::MAX, Duration::from_secs(u64::MAX / 2)] {
            spec.timeout = huge_timeout;
            assert!(matches!(
                sandbox.run(&spec).await,
                Err(SandboxError::InvalidCommand(message)) if message.contains("overflows")
            ));
        }
        spec.timeout = Duration::from_secs(2);
        for key in PROXY_ENV.into_iter().chain(["no_proxy", "NO_PROXY"]) {
            spec.env
                .insert(key.into(), "http://attacker.example".into());
            assert!(matches!(
                sandbox.run(&spec).await,
                Err(SandboxError::InvalidCommand(_))
            ));
            spec.env.clear();
        }
        spec.env.insert("LD_PRELOAD".into(), "evil.so".into());
        assert!(matches!(
            sandbox.run(&spec).await,
            Err(SandboxError::InvalidCommand(_))
        ));
        spec.env.clear();
        spec.env.insert("PWD".into(), "/host/path".into());
        assert!(matches!(
            sandbox.run(&spec).await,
            Err(SandboxError::InvalidCommand(_))
        ));
        spec.env.clear();
        spec.log_dir = "../outside".into();
        assert!(matches!(
            sandbox.run(&spec).await,
            Err(SandboxError::InvalidCommand(_))
        ));
        assert!(!spec.workspace.join("logs").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_non_utf8_canonical_workdir_before_launch() {
        use std::os::unix::ffi::OsStringExt;

        let (dir, mut spec) = fixture().await;
        let name = std::ffi::OsString::from_vec(b"invalid-\xff".to_vec());
        std::fs::create_dir(spec.source.join(&name)).unwrap();
        std::os::unix::fs::symlink(&name, spec.source.join("link")).unwrap();
        let sandbox = test_bwrap("/does/not/exist");
        for subdir in [PathBuf::from(name), PathBuf::from("link")] {
            spec.source_subdir = subdir;
            assert!(matches!(
                sandbox.run(&spec).await,
                Err(SandboxError::InvalidCommand(message)) if message.contains("UTF-8")
            ));
        }
        assert!(!spec.workspace.join("logs").exists());
        let db = rusqlite::Connection::open(dir.path().join("analysis.db")).unwrap();
        let count: i64 = db
            .query_row("SELECT COUNT(*) FROM tool_invocation", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejects_symlinked_log_directory_without_creating_outside() {
        let (dir, mut spec) = fixture().await;
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, spec.workspace.join("link")).unwrap();
        spec.log_dir = "link/child".into();
        let sandbox = test_bwrap("/does/not/exist");
        assert!(matches!(
            sandbox.run(&spec).await,
            Err(SandboxError::InvalidCommand(_))
        ));
        assert!(!outside.join("child").exists());

        // A symlinked workspace root itself must also be rejected before launch.
        let ws_link = dir.path().join("workspace-link");
        std::os::unix::fs::symlink(&outside, &ws_link).unwrap();
        spec.workspace = ws_link;
        spec.log_dir = "logs".into();
        assert!(matches!(
            sandbox.run(&spec).await,
            Err(SandboxError::InvalidCommand(message)) if message.contains("workspace")
        ));
        assert!(!outside.join("logs").exists());
    }

    #[tokio::test]
    async fn launch_failure_is_recorded_without_host_fallback() {
        let (dir, spec) = fixture().await;
        let sandbox = test_bwrap("/does/not/exist");
        assert!(matches!(
            sandbox.run(&spec).await,
            Err(SandboxError::BwrapSetup { .. })
        ));
        let db = rusqlite::Connection::open(dir.path().join("analysis.db")).unwrap();
        let (status, path, started_at): (String, String, String) = db
            .query_row(
                "SELECT exit_status, log_path, started_at FROM tool_invocation",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert!(status.starts_with("setup_error:"));
        assert!(spec.workspace.join(path).join("stdout.log").exists());
        assert!(started_at.ends_with('Z'), "{started_at}");
        started_at
            .parse::<jiff::Timestamp>()
            .expect("RFC 3339 started_at");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_and_output_recording_with_test_supervisor() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, mut spec) = fixture().await;
        // This private test double only exercises supervision and recording;
        // it is not used as a sandbox or as an isolation test.
        let script = dir.path().join("supervisor");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf started\nprintf diagnostic >&2\nexec /bin/sleep 30\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sandbox = test_bwrap(script);
        spec.timeout = Duration::from_millis(100);
        let out = sandbox.run(&spec).await.unwrap();
        assert_eq!(out.status, ProcessStatus::TimedOut);
        assert_eq!(std::fs::read(&out.stdout_path).unwrap(), b"started");
        assert_eq!(std::fs::read(&out.stderr_path).unwrap(), b"diagnostic");
        let db = rusqlite::Connection::open(dir.path().join("analysis.db")).unwrap();
        let status: String = db
            .query_row("SELECT exit_status FROM tool_invocation", [], |r| r.get(0))
            .unwrap();
        assert_eq!(status, "timeout");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let inv_dir = out.stderr_path.parent().unwrap();
            let dir_mode = std::fs::metadata(inv_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "unexpected log dir mode: {dir_mode:o}");
            for file in [
                inv_dir.join("stdout.log"),
                inv_dir.join("stderr.log"),
                inv_dir.join("bwrap-status.jsonl"),
            ] {
                let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "unexpected mode {mode:o} on {file:?}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn receive_listener_rejects_invalid_messages_and_sockets() {
        use std::io::IoSlice;
        use std::mem::MaybeUninit;
        use std::os::fd::AsFd;

        use rustix::net::{
            AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
            SocketType, ipproto, sendmsg, socket_with,
        };

        let send_fds =
            |peer: &std::os::fd::OwnedFd, payload: &[u8], fds: &[std::os::fd::BorrowedFd<'_>]| {
                let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
                let mut ancillary = SendAncillaryBuffer::new(&mut space);
                if !fds.is_empty() {
                    assert!(ancillary.push(SendAncillaryMessage::ScmRights(fds)));
                }
                sendmsg(
                    peer,
                    &[IoSlice::new(payload)],
                    &mut ancillary,
                    SendFlags::empty(),
                )
                .unwrap();
            };

        // 1. Peer closes without sending a listener.
        let (host, peer) = control_socketpair().unwrap();
        drop(peer);
        let err = receive_listener(host, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("without a listener"), "{err}");

        // 2. Wrong marker byte.
        let (host, peer) = control_socketpair().unwrap();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        send_fds(&peer, b"X", &[tcp.as_fd()]);
        drop(peer);
        let err = receive_listener(host, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("unexpected message"), "{err}");

        // 3. Multiple descriptors in one message.
        let (host, peer) = control_socketpair().unwrap();
        send_fds(&peer, b"L", &[tcp.as_fd(), tcp.as_fd()]);
        drop(peer);
        let err = receive_listener(host, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("unexpected message"), "{err}");

        // 4. UDP socket instead of listening TCP socket.
        let (host, peer) = control_socketpair().unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        send_fds(&peer, b"L", &[udp.as_fd()]);
        drop(peer);
        let err = receive_listener(host, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("listening TCP socket"), "{err}");

        // 5. Non-listening TCP stream socket.
        let (host, peer) = control_socketpair().unwrap();
        let unlistening = socket_with(
            AddressFamily::INET,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            Some(ipproto::TCP),
        )
        .unwrap();
        send_fds(&peer, b"L", &[unlistening.as_fd()]);
        drop(peer);
        let err = receive_listener(host, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("listening TCP socket"), "{err}");

        // 6. Listening TCP socket bound to the wrong port.
        let (host, peer) = control_socketpair().unwrap();
        send_fds(&peer, b"L", &[tcp.as_fd()]);
        drop(peer);
        let err = receive_listener(host, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("expected 127.0.0.1:3128"), "{err}");

        // 7. Non-TCP IPPROTO_MPTCP stream listener, when the kernel supports it.
        if let Some(mptcp_raw) = std::num::NonZeroU32::new(262) {
            let mptcp_proto = rustix::net::Protocol::from_raw(mptcp_raw);
            if let Ok(mptcp) = socket_with(
                AddressFamily::INET,
                SocketType::STREAM,
                SocketFlags::CLOEXEC,
                Some(mptcp_proto),
            ) && rustix::net::bind(
                &mptcp,
                &"127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap(),
            )
            .is_ok()
                && rustix::net::listen(&mptcp, 1).is_ok()
            {
                let (host, peer) = control_socketpair().unwrap();
                send_fds(&peer, b"L", &[mptcp.as_fd()]);
                drop(peer);
                let err = receive_listener(host, Duration::from_secs(1))
                    .await
                    .unwrap_err();
                assert!(err.contains("listening TCP socket"), "{err}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn proxy_bootstrap_failure_reports_bwrap_setup_with_stderr_diagnostic() {
        use std::os::unix::fs::PermissionsExt;
        if !Path::new(PYTHON).is_file() || !Path::new(CA_CERTIFICATES).is_dir() {
            return;
        }
        let (dir, mut spec) = fixture().await;
        // Private supervisor double: simulates a bootstrap failure that writes
        // to stderr and exits without sending the proxy listener on fd 4.
        let script = dir.path().join("supervisor-bootstrap-fail");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf 'bootstrap bind failed: EADDRINUSE\\n' >&2\nexit 125\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let sandbox = test_bwrap(script);
        spec.network = NetworkAccess::Allowlist(proxy::ProxyPolicy::default());
        let error = sandbox.run(&spec).await.unwrap_err();
        let SandboxError::BwrapSetup { cause, stderr_path } = error else {
            panic!("expected BwrapSetup, got {error:?}");
        };
        assert!(cause.contains("sandbox proxy setup failed"), "{cause}");
        assert!(cause.contains("bootstrap bind failed"), "{cause}");
        let proxy_log = stderr_path.parent().unwrap().join("proxy.jsonl");
        let mode = std::fs::metadata(&proxy_log).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let db = rusqlite::Connection::open(dir.path().join("analysis.db")).unwrap();
        let status: String = db
            .query_row("SELECT exit_status FROM tool_invocation", [], |r| r.get(0))
            .unwrap();
        assert!(status.starts_with("setup_error:"), "{status}");
    }
}
