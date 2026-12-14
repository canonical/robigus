//! Native Linux sandbox backend (namespaces, OverlayFS, Landlock, seccomp) and
//! cgroup v2 / `rlimit` resource-limit enforcement (spec §10.2; WP-3.5).
//!
//! # Architecture
//!
//! When `bubblewrap` (`/usr/bin/bwrap` ≥ 0.11) is absent or `--sandbox native`
//! is selected, [`NativeSandbox`] provides the identical §10.2 isolation
//! boundary directly via Linux kernel primitives:
//!
//! 1. **Mapped user-namespace helper**: before spawning the supervisor, a
//!    minimal `/bin/sh` helper unshares `CLONE_NEWUSER` and `execve`s `/bin/sh`
//!    (replacing any inherited process memory without ever calling
//!    `PR_SET_DUMPABLE(1)`), allowing the host process to configure
//!    `setgroups` / `uid_map` / `gid_map` and capture an `OwnedFd` to the
//!    mapped user namespace.
//! 2. **Outer supervisor** (single-threaded child after `fork()`): resets
//!    inherited signal handlers, sets `RLIMIT_CORE = 0` and
//!    `PR_SET_DUMPABLE(0)`, enrolls itself into the pre-created per-invocation
//!    cgroup v2 leaf (before any child forks, so PID 1 and the workload inherit
//!    it), joins the mapped user namespace via `setns`, unshares mount, PID,
//!    network, IPC, UTS, and cgroup namespaces (`nix::sched::unshare`), forks
//!    the sandbox init process (PID 1 inside the new PID namespace) along with
//!    a liveness pipe, waits for workload `execve` confirmation over a
//!    `CLOEXEC` pipe, and supervises PID 1 to record an unforgeable JSON
//!    completion report outside the sandbox's PID namespace.
//! 3. **Sandbox PID 1** (init inside the new namespaces): sets
//!    `PR_SET_PDEATHSIG(SIGKILL)` and verifies the outer supervisor is still
//!    alive over the liveness pipe, calls `setsid()` and `PR_SET_DUMPABLE(0)`;
//!    brings `lo` up inside the isolated network namespace; constructs a
//!    `MS_PRIVATE` tmpfs root populated with `nodev,nosuid` read-only OverlayFS
//!    mounts for `/usr`, `/lib`, `/lib64`, `/etc/ssl/certs`, and `/source` (or
//!    a size-bounded tmpfs-backed scratch OverlayFS for [`SourceMount::Scratch`]),
//!    minimal `/dev` and `/proc`, and size-bounded writable tmpfs trees
//!    (`/tmp`, `/output`, `/cargo`, `/home/sandbox`); pivots root and detaches
//!    the host filesystem; disables nested user namespaces
//!    (`user.max_user_namespaces = 0`); closes its own stdio descriptors;
//!    verifies capability drop and seccomp installation before unblocking PID 2
//!    with an explicit ready byte; and reaps all descendants until PID 2 exits.
//! 4. **Workload PID 2**: sets `PR_SET_PDEATHSIG(SIGKILL)` and verifies PID 1's
//!    ready byte, applies checked per-process / per-userns `rlimit`s
//!    (`RLIMIT_CORE = 0`, `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NOFILE`,
//!    `RLIMIT_NPROC`), restricts itself with a `HardRequirement` [`landlock`]
//!    ruleset (read-only `/usr` and `/source` under `ReadOnly`; non-executable
//!    read-only `/proc` and `/etc/ssl/certs`; read-write tmpfs trees and
//!    `/source` under `Scratch`), drops all ambient/bounding/effective
//!    capabilities, installs the compiled [`seccompiler`] BPF socket/keyring/
//!    `io_uring` policy, sanitizes descriptors via `close_range`, and `execve`s
//!    the fixed shell wrapper.
//!
//! Every heap allocation (`CString`, `Vec`, `RulesetCreated`, `BpfProgram`) is
//! prepared in the parent **before** `fork()`, keeping the post-`fork()` path
//! completely allocation-free in multi-threaded Tokio processes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{
    CONTROL_FD, NETWORK_WRAPPER, PROXY_BOOTSTRAP, RUNTIME_TREES, SHIM_LOG_FD, SourceMount,
    check_supervisor_completion,
};

/// Configurable resource bounds applied to sandboxed tool executions
/// (spec §10.2; WP-3.5).
///
/// When cgroup v2 delegation is available to the unprivileged `robigus` process,
/// `memory_max_bytes`, `pids_max`, and `cpu_quota_percent` are enforced on a
/// per-invocation transient leaf cgroup (`memory.max`, `pids.max`, `cpu.max`).
/// Otherwise, `robigus` falls back to wall-clock timeouts plus per-process
/// `setrlimit` bounds (`RLIMIT_CORE = 0`, `RLIMIT_NOFILE`, `RLIMIT_CPU`,
/// `RLIMIT_AS`) and records the degradation in `AnalysisMetadata.options`.
///
/// # Examples
///
/// ```
/// use robigus::ResourceLimits;
///
/// let limits = ResourceLimits {
///     memory_max_bytes: Some(2 * 1024 * 1024 * 1024),
///     pids_max: Some(256),
///     cpu_quota_percent: Some(200),
///     max_open_files: Some(512),
///     max_file_size_bytes: Some(256 * 1024 * 1024),
/// };
/// assert_eq!(limits.pids_max, Some(256));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Maximum memory footprint (`memory.max`) in bytes (default: 4 GiB).
    pub memory_max_bytes: Option<u64>,
    /// Maximum concurrent processes/threads (`pids.max`) in the cgroup
    /// (default: 512).
    pub pids_max: Option<u64>,
    /// CPU bandwidth cap as a percentage of one core (`100` = 1 core, `400` =
    /// 4 cores; default: `400`).
    pub cpu_quota_percent: Option<u32>,
    /// Maximum open file descriptors (`RLIMIT_NOFILE`; default: 1024).
    pub max_open_files: Option<u64>,
    /// Maximum size of any single file written by a sandboxed process
    /// (`RLIMIT_FSIZE`; default: 512 MiB), bounding log and scratch writes.
    #[serde(default)]
    pub max_file_size_bytes: Option<u64>,
}

/// Computed per-process / per-userns `rlimit` bounds for one execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct EffectiveRlimits {
    pub(super) cpu_secs: u64,
    pub(super) nofile: Option<u64>,
    pub(super) as_bytes: Option<u64>,
    pub(super) nproc: Option<u64>,
    pub(super) fsize_bytes: Option<u64>,
}

impl ResourceLimits {
    /// Minimum accepted `memory_max_bytes` (16 MiB).
    pub const MIN_MEMORY_MAX_BYTES: u64 = 16 * 1024 * 1024;
    /// Minimum accepted `pids_max` (8 processes/threads).
    pub const MIN_PIDS_MAX: u64 = 8;
    /// Minimum accepted `max_open_files` (32 descriptors).
    pub const MIN_MAX_OPEN_FILES: u64 = 32;
    /// Minimum accepted `max_file_size_bytes` (64 KiB).
    pub const MIN_MAX_FILE_SIZE_BYTES: u64 = 64 * 1024;

    /// Validates that configured limits meet minimum operational floors without
    /// silently overriding caller-configured values.
    ///
    /// # Examples
    ///
    /// ```
    /// use robigus::ResourceLimits;
    ///
    /// assert!(ResourceLimits::default().validate().is_ok());
    /// let too_small = ResourceLimits {
    ///     pids_max: Some(2),
    ///     ..ResourceLimits::default()
    /// };
    /// assert!(too_small.validate().is_err());
    /// ```
    pub fn validate(&self) -> Result<(), String> {
        if let Some(mem) = self.memory_max_bytes
            && mem < Self::MIN_MEMORY_MAX_BYTES
        {
            return Err(format!(
                "sandbox memory_max ({mem} bytes) must be at least {} bytes (16 MiB)",
                Self::MIN_MEMORY_MAX_BYTES
            ));
        }
        if let Some(pids) = self.pids_max
            && pids < Self::MIN_PIDS_MAX
        {
            return Err(format!(
                "sandbox pids_max ({pids}) must be at least {}",
                Self::MIN_PIDS_MAX
            ));
        }
        if self.cpu_quota_percent == Some(0) {
            return Err("sandbox cpu_quota_percent must be positive".into());
        }
        if let Some(nofile) = self.max_open_files
            && nofile < Self::MIN_MAX_OPEN_FILES
        {
            return Err(format!(
                "sandbox max_open_files ({nofile}) must be at least {}",
                Self::MIN_MAX_OPEN_FILES
            ));
        }
        if let Some(fsize) = self.max_file_size_bytes
            && fsize < Self::MIN_MAX_FILE_SIZE_BYTES
        {
            return Err(format!(
                "sandbox max_file_size ({fsize} bytes) must be at least {} bytes (64 KiB)",
                Self::MIN_MAX_FILE_SIZE_BYTES
            ));
        }
        Ok(())
    }

    /// Computes effective `rlimit` bounds (`RLIMIT_CPU`, `RLIMIT_NOFILE`,
    /// 1:1 `RLIMIT_AS`, per-userns `RLIMIT_NPROC`, and `RLIMIT_FSIZE`) for one
    /// execution.
    pub(super) fn effective_rlimits(self, timeout: Duration) -> EffectiveRlimits {
        EffectiveRlimits {
            cpu_secs: timeout.as_secs().saturating_add(5).max(1),
            nofile: self.max_open_files,
            as_bytes: self.memory_max_bytes,
            nproc: self.pids_max,
            fsize_bytes: self.max_file_size_bytes,
        }
    }

    /// Computes the `size=` cap in bytes for writable tmpfs mounts (`/tmp`,
    /// `/output`, `/cargo`, `/home`, and the `SourceMount::Scratch` backing
    /// tmpfs), bounding untrusted tmpfs consumption even in `rlimit_fallback`
    /// mode while providing at least 512 MiB by default.
    pub(super) fn scratch_tmpfs_bytes(self) -> u64 {
        match self.memory_max_bytes {
            Some(mem) => (mem / 2).clamp(16 * 1024 * 1024, 2 * 1024 * 1024 * 1024),
            None => 512 * 1024 * 1024,
        }
    }

    /// Computes the `size=` cap in bytes for `/dev/shm`.
    pub(super) fn shm_tmpfs_bytes(self) -> u64 {
        (self.scratch_tmpfs_bytes() / 8).clamp(8 * 1024 * 1024, 64 * 1024 * 1024)
    }
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory_max_bytes: Some(4 * 1024 * 1024 * 1024),
            pids_max: Some(512),
            cpu_quota_percent: Some(400),
            max_open_files: Some(1_024),
            max_file_size_bytes: Some(512 * 1024 * 1024),
        }
    }
}

/// Enforcement mechanism for [`ResourceLimitsStatus`] (spec §10.2; WP-3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceLimitsMode {
    /// Delegated cgroup v2 controllers (`memory.max`, `pids.max`, `cpu.max`)
    /// enforced on a per-invocation transient leaf cgroup.
    CgroupV2,
    /// Degraded to wall-clock timeouts, per-userns `RLIMIT_NPROC`, per-process
    /// `rlimit`s, and `size=`-bounded tmpfs mounts.
    RlimitFallback,
}

impl ResourceLimitsMode {
    /// Canonical string representation (`"cgroup_v2"` or `"rlimit_fallback"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CgroupV2 => "cgroup_v2",
            Self::RlimitFallback => "rlimit_fallback",
        }
    }
}

/// Observed resource-limit enforcement posture of an established sandbox,
/// persisted in `AnalysisMetadata.options["resource_limits"]` (spec §10.2;
/// WP-3.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimitsStatus {
    /// Enforcement mechanism (`cgroup_v2` or `rlimit_fallback`).
    pub mode: ResourceLimitsMode,
    /// `true` when cgroup v2 delegation was unavailable and the sandbox fell
    /// back to wall-clock timeouts and `rlimit` bounds.
    pub cgroup_degraded: bool,
    /// Environment-independent summary of active controllers or the fallback
    /// reason.
    pub detail: String,
}

/// Discovered cgroup v2 delegation state (shared by `BwrapSandbox` and
/// `NativeSandbox`).
#[derive(Debug, Clone)]
pub(super) struct CgroupManager {
    parent_dir: Option<PathBuf>,
    controllers: Vec<String>,
    status: ResourceLimitsStatus,
    runtime_degradation: Arc<Mutex<Option<ResourceLimitsStatus>>>,
    limits: ResourceLimits,
}

/// Pre-created transient leaf cgroup and its open `cgroup.procs` descriptor,
/// ready for pre-fork/pre-exec enrollment before any workload child spawns.
#[derive(Debug)]
pub(super) struct PreparedCgroupScope {
    pub(super) scope: CgroupScope,
    pub(super) procs_file: std::fs::File,
}

static NEXT_CGROUP_SEQ: AtomicU64 = AtomicU64::new(0);
static CGROUP_DETECT_LOCK: Mutex<()> = Mutex::new(());

impl CgroupManager {
    /// Probes `/proc/self/cgroup` and `/sys/fs/cgroup` to determine whether the
    /// current unprivileged user has delegated cgroup v2 subtree control.
    pub(super) fn detect(limits: ResourceLimits) -> Self {
        #[cfg(target_os = "linux")]
        {
            if let Ok(self_cg) = std::fs::read_to_string("/proc/self/cgroup") {
                return Self::detect_in_root(Path::new("/sys/fs/cgroup"), &self_cg, limits, true);
            }
            Self::degraded(
                limits,
                "cannot read /proc/self/cgroup; fell back to wall-clock timeouts and process rlimits",
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::degraded(
                limits,
                "cgroup v2 requires Linux; fell back to wall-clock timeouts and process rlimits",
            )
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn detect_in_root(
        cgroup_root: &Path,
        self_cgroup_text: &str,
        limits: ResourceLimits,
        require_cgroup2_magic: bool,
    ) -> Self {
        let _detect_guard = CGROUP_DETECT_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(target_os = "linux")]
        if require_cgroup2_magic {
            const CGROUP2_SUPER_MAGIC: libc::c_long = 0x6367_7270;
            if let Ok(c_path) = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
                cgroup_root.as_os_str(),
            )) {
                #[allow(unsafe_code)]
                let rc = {
                    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
                    // SAFETY: `c_path` is NUL-terminated and `stat` is valid writable storage.
                    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
                    if rc != 0 || stat.f_type as libc::c_long != CGROUP2_SUPER_MAGIC {
                        -1
                    } else {
                        0
                    }
                };
                if rc != 0 {
                    return Self::degraded(
                        limits,
                        "unified cgroup v2 hierarchy is not mounted at /sys/fs/cgroup; fell back to wall-clock timeouts and process rlimits",
                    );
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = require_cgroup2_magic;

        // Re-read `/proc/self/cgroup` under `CGROUP_DETECT_LOCK` when probing
        // the live `/sys/fs/cgroup` hierarchy in case a sibling thread just
        // migrated this process into `robigus-supervisor`.
        let live_cg_buf;
        let effective_cg_text = if require_cgroup2_magic
            && let Ok(fresh) = std::fs::read_to_string("/proc/self/cgroup")
        {
            live_cg_buf = fresh;
            live_cg_buf.as_str()
        } else {
            self_cgroup_text
        };

        let Some(rel_path) = parse_unified_cgroup_path(effective_cg_text) else {
            return Self::degraded(
                limits,
                "no unified cgroup v2 entry in /proc/self/cgroup; fell back to wall-clock timeouts and process rlimits",
            );
        };

        let raw_dir = if rel_path.is_empty() || rel_path == "/" {
            cgroup_root.to_path_buf()
        } else {
            cgroup_root.join(rel_path.trim_start_matches('/'))
        };

        if !raw_dir.is_dir() {
            return Self::degraded(
                limits,
                "current cgroup v2 directory is not accessible; fell back to wall-clock timeouts and process rlimits",
            );
        }

        // If an earlier `detect` call (in this process or a parent `cargo`
        // runner) already migrated the scope into `robigus-supervisor`, reuse
        // its parent cgroup rather than nesting deeper on each call.
        let self_leaf_name = "robigus-supervisor";
        let parent_dir = if raw_dir.file_name().and_then(|n| n.to_str()) == Some(self_leaf_name)
            && let Some(parent) = raw_dir.parent()
            && parent.starts_with(cgroup_root)
        {
            parent.to_path_buf()
        } else {
            raw_dir.clone()
        };

        // Satisfy cgroup v2's "no internal processes" rule: when `robigus` is
        // launched inside a newly delegated scope (e.g. `systemd-run --user
        // --scope -p Delegate=yes cargo test`), `parent_dir/cgroup.procs` holds
        // our PID (and any wrapper shell / `cargo` parent in the same scope) and
        // `cgroup.subtree_control` is initially empty. Moving all processes in
        // `parent_dir/cgroup.procs` into `parent_dir/robigus-supervisor` vacates
        // `parent_dir/cgroup.procs` so `+memory +pids +cpu` can be enabled on
        // `parent_dir/cgroup.subtree_control` for sibling `robigus-run-*` leaves.
        if let Ok(avail_text) = std::fs::read_to_string(parent_dir.join("cgroup.controllers")) {
            let available: Vec<&str> = avail_text.split_whitespace().collect();
            let desired: Vec<&str> = ["memory", "pids", "cpu"]
                .into_iter()
                .filter(|c| available.contains(c))
                .collect();
            if !desired.is_empty() {
                let current_sub =
                    std::fs::read_to_string(parent_dir.join("cgroup.subtree_control"))
                        .unwrap_or_default();
                let enabled: Vec<&str> = current_sub.split_whitespace().collect();
                if desired.iter().any(|c| !enabled.contains(c)) {
                    let host_leaf = parent_dir.join(self_leaf_name);
                    if std::fs::create_dir_all(&host_leaf).is_ok() {
                        // A sibling thread or parent wrapper in the same scope
                        // may fork or exit a transient child in `parent_dir`
                        // between reading `cgroup.procs` and enabling
                        // `cgroup.subtree_control`, causing the kernel's
                        // no-internal-processes check to return `EBUSY`.
                        // Re-drain `cgroup.procs` and retry only on `EBUSY`.
                        for attempt in 0..50 {
                            let procs_list =
                                std::fs::read_to_string(parent_dir.join("cgroup.procs"))
                                    .unwrap_or_default();
                            for pid_str in
                                procs_list.lines().map(str::trim).filter(|s| !s.is_empty())
                            {
                                let _ = write_existing_cgroup_file(
                                    &host_leaf.join("cgroup.procs"),
                                    &format!("{pid_str}\n"),
                                );
                            }
                            let _ = write_existing_cgroup_file(
                                &host_leaf.join("cgroup.procs"),
                                &format!("{}\n", std::process::id()),
                            );

                            let sub_now =
                                std::fs::read_to_string(parent_dir.join("cgroup.subtree_control"))
                                    .unwrap_or_default();
                            let enabled_now: Vec<&str> = sub_now.split_whitespace().collect();
                            if desired.iter().all(|c| enabled_now.contains(c)) {
                                break;
                            }

                            let mut saw_ebusy = false;
                            for ctrl in &desired {
                                if !enabled_now.contains(ctrl)
                                    && let Err(err) = write_existing_cgroup_file(
                                        &parent_dir.join("cgroup.subtree_control"),
                                        &format!("+{ctrl}\n"),
                                    )
                                {
                                    #[cfg(unix)]
                                    if err.raw_os_error() == Some(libc::EBUSY) {
                                        saw_ebusy = true;
                                    }
                                    #[cfg(not(unix))]
                                    let _ = err;
                                }
                            }
                            if !saw_ebusy {
                                break;
                            }
                            if attempt + 1 < 50 {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                        }
                    }
                }
            }
        }

        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let probe_leaf = parent_dir.join(format!("robigus-probe-{}-{seq}", std::process::id()));
        if std::fs::create_dir(&probe_leaf).is_err() {
            return Self::degraded(
                limits,
                "cgroup v2 hierarchy is not delegated/writable by unprivileged user; fell back to wall-clock timeouts and process rlimits",
            );
        }

        // Check which of `memory`, `pids`, `cpu` are actually exposed and
        // writable inside the child leaf cgroup, plus `cgroup.procs`.
        let procs_writable = is_file_writable(&probe_leaf.join("cgroup.procs"));
        let mut active = Vec::new();
        for (ctrl, file) in [
            ("memory", "memory.max"),
            ("pids", "pids.max"),
            ("cpu", "cpu.max"),
        ] {
            if is_file_writable(&probe_leaf.join(file)) {
                active.push(ctrl.to_string());
            }
        }
        let _ = std::fs::remove_dir(&probe_leaf);

        if !procs_writable || active.is_empty() {
            return Self::degraded(
                limits,
                "cgroup v2 subtree controllers (memory, pids, cpu) are not delegated; fell back to wall-clock timeouts and process rlimits",
            );
        }

        let detail = format!("cgroup v2 controllers active: {}", active.join(", "));
        Self {
            parent_dir: Some(parent_dir),
            controllers: active,
            status: ResourceLimitsStatus {
                mode: ResourceLimitsMode::CgroupV2,
                cgroup_degraded: false,
                detail,
            },
            runtime_degradation: Arc::new(Mutex::new(None)),
            limits,
        }
    }

    fn degraded(limits: ResourceLimits, reason: &str) -> Self {
        Self {
            parent_dir: None,
            controllers: Vec::new(),
            status: ResourceLimitsStatus {
                mode: ResourceLimitsMode::RlimitFallback,
                cgroup_degraded: true,
                detail: reason.to_string(),
            },
            runtime_degradation: Arc::new(Mutex::new(None)),
            limits,
        }
    }

    pub(super) fn status(&self) -> ResourceLimitsStatus {
        if let Ok(guard) = self.runtime_degradation.lock()
            && let Some(ref degraded) = *guard
        {
            return degraded.clone();
        }
        self.status.clone()
    }

    #[cfg(test)]
    pub(super) fn parent_dir(&self) -> Option<&Path> {
        self.parent_dir.as_deref()
    }

    pub(super) fn limits(&self) -> ResourceLimits {
        self.limits
    }

    fn record_runtime_failure(&self, cause: &str) {
        if let Ok(mut guard) = self.runtime_degradation.lock() {
            *guard = Some(ResourceLimitsStatus {
                mode: ResourceLimitsMode::RlimitFallback,
                cgroup_degraded: true,
                detail: format!("cgroup v2 leaf setup failed at runtime: {cause}"),
            });
        }
    }

    /// Creates a transient per-invocation leaf cgroup **before** spawning the
    /// sandbox supervisor, writes exact `memory.max`, `pids.max`, and `cpu.max`
    /// limits (failing closed on any write error), and returns an open
    /// `cgroup.procs` descriptor for pre-fork/pre-exec self-enrollment.
    pub(super) fn prepare_scope(&self) -> Result<Option<PreparedCgroupScope>, String> {
        let Some(parent) = self.parent_dir.as_ref() else {
            return Ok(None);
        };
        let seq = NEXT_CGROUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let leaf = parent.join(format!("robigus-run-{}-{seq}", std::process::id()));
        std::fs::create_dir(&leaf).map_err(|e| {
            let msg = format!("cannot create cgroup v2 leaf {}: {e}", leaf.display());
            self.record_runtime_failure(&msg);
            msg
        })?;

        let configure = || -> Result<std::fs::File, String> {
            if self.controllers.iter().any(|c| c == "memory")
                && let Some(mem) = self.limits.memory_max_bytes
            {
                write_existing_cgroup_file(&leaf.join("memory.max"), &format!("{mem}\n"))
                    .map_err(|e| format!("cannot write memory.max={mem}: {e}"))?;
                // Best-effort swap cap: `memory.swap.max` lacks `CFTYPE_NS_DELEGATABLE`
                // on standard unprivileged leaves (so `EACCES` is expected there),
                // but succeeds when explicitly delegated.
                let _ = write_existing_cgroup_file(&leaf.join("memory.swap.max"), "0\n");
            }
            if self.controllers.iter().any(|c| c == "pids")
                && let Some(pids) = self.limits.pids_max
            {
                write_existing_cgroup_file(&leaf.join("pids.max"), &format!("{pids}\n"))
                    .map_err(|e| format!("cannot write pids.max={pids}: {e}"))?;
            }
            if self.controllers.iter().any(|c| c == "cpu")
                && let Some(pct) = self.limits.cpu_quota_percent
            {
                let period_us: u64 = 100_000;
                let quota_us = u64::from(pct).saturating_mul(1_000).max(1_000);
                write_existing_cgroup_file(
                    &leaf.join("cpu.max"),
                    &format!("{quota_us} {period_us}\n"),
                )
                .map_err(|e| format!("cannot write cpu.max='{quota_us} {period_us}': {e}"))?;
            }
            std::fs::OpenOptions::new()
                .write(true)
                .open(leaf.join("cgroup.procs"))
                .map_err(|e| format!("cannot open {}: {e}", leaf.join("cgroup.procs").display()))
        };

        match configure() {
            Ok(procs_file) => Ok(Some(PreparedCgroupScope {
                scope: CgroupScope { leaf_dir: leaf },
                procs_file,
            })),
            Err(err) => {
                let _ = std::fs::remove_dir(&leaf);
                self.record_runtime_failure(&err);
                Err(err)
            }
        }
    }
}

/// RAII guard for a transient leaf cgroup created for one sandboxed execution.
#[derive(Debug)]
pub(super) struct CgroupScope {
    leaf_dir: PathBuf,
}

impl CgroupScope {
    /// Terminates any lingering processes via `cgroup.kill` (Linux 5.14+) and
    /// removes the leaf cgroup directory.
    pub(super) fn terminate_and_cleanup(&self) {
        let kill_file = self.leaf_dir.join("cgroup.kill");
        if kill_file.exists() {
            let _ = std::fs::write(&kill_file, "1\n");
        }
        let _ = std::fs::remove_dir(&self.leaf_dir);
    }
}

impl Drop for CgroupScope {
    fn drop(&mut self) {
        self.terminate_and_cleanup();
    }
}

fn parse_unified_cgroup_path(text: &str) -> Option<&str> {
    for line in text.lines() {
        if let Some(path) = line.strip_prefix("0::") {
            let trimmed = path.trim();
            if !trimmed.contains("..") {
                return Some(trimmed);
            }
        }
    }
    None
}

fn is_file_writable(path: &Path) -> bool {
    std::fs::OpenOptions::new().write(true).open(path).is_ok()
}

fn write_existing_cgroup_file(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().write(true).open(path)?;
    file.write_all(contents.as_bytes())
}

/// Native Linux sandbox backend (Landlock + seccomp + namespaces; WP-3.5).
#[derive(Debug)]
pub(super) struct NativeSandbox {
    pub(super) cgroups: CgroupManager,
}

/// Probes whether the native Linux sandbox backend can be established with the
/// complete §10.2 policy (unprivileged user, namespaces, OverlayFS, Landlock,
/// seccomp, and descriptor sanitation).
pub(super) async fn probe_native(
    limits: ResourceLimits,
    predetected_cgroups: Option<CgroupManager>,
) -> Result<NativeSandbox, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (limits, predetected_cgroups);
        return Err("native sandboxing requires Linux".into());
    }

    #[cfg(target_os = "linux")]
    {
        if rustix::process::geteuid().is_root() {
            return Err("robigus must run as an unprivileged user; effective uid is root".into());
        }
        if !Path::new("/bin/sh").is_file() {
            return Err("/bin/sh was not found".into());
        }
        if !Path::new("/usr/bin/true").is_file() {
            return Err("/usr/bin/true was not found for native sandbox probe".into());
        }

        // Verify Landlock LSM and seccomp policy, then run a real end-to-end
        // probe before inspecting cgroup delegation.
        limits.validate()?;
        let _ = linux_impl::detect_landlock_abi()?;
        let _ = crate::sandbox_seccomp::bpf_program()?;

        let probe_dir = tempfile::tempdir()
            .map_err(|e| format!("cannot create native probe directory: {e}"))?;
        let source = probe_dir.path().join("source");
        std::fs::create_dir(&source)
            .map_err(|e| format!("cannot create native probe source directory: {e}"))?;
        let status_file = tempfile::tempfile()
            .map_err(|e| format!("cannot create native probe status file: {e}"))?;
        let mut status_reader = status_file
            .try_clone()
            .map_err(|e| format!("cannot clone native probe status file: {e}"))?;

        let launched = linux_impl::spawn_native_command(
            &source,
            SourceMount::ReadOnly,
            Path::new("/source"),
            &BTreeMap::new(),
            Path::new("/usr/bin/true"),
            &[],
            status_file,
            Stdio::null(),
            Stdio::piped(),
            None,
            None,
            None,
            limits,
            Duration::from_secs(10),
        )?;

        let result =
            tokio::time::timeout(Duration::from_secs(10), launched.child.wait_with_output()).await;
        drop(launched.scratch_guard);
        match result {
            Err(_) => Err("native sandbox probe timed out after 10 seconds".into()),
            Ok(Err(error)) => Err(format!("failed to wait on native sandbox probe: {error}")),
            Ok(Ok(output)) if output.status.success() => {
                use std::io::{Read, Seek};
                let mut report = Vec::new();
                status_reader
                    .rewind()
                    .and_then(|()| status_reader.read_to_end(&mut report))
                    .map_err(|e| format!("cannot read native probe status: {e}"))?;
                check_supervisor_completion("native sandbox", &report, output.status)
                    .map_err(|cause| format!("native probe status failed: {cause}"))?;
                Ok(NativeSandbox {
                    cgroups: predetected_cgroups.unwrap_or_else(|| CgroupManager::detect(limits)),
                })
            }
            Ok(Ok(output)) => {
                let stderr = String::from_utf8_lossy(&output.stderr);
                Err(format!(
                    "native sandbox probe failed ({}): {}",
                    output.status,
                    stderr.trim()
                ))
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(super) mod linux_impl {
    use std::collections::BTreeMap;
    use std::ffi::{CStr, CString};
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;

    use landlock::{
        ABI, Access, AccessFs, BitFlags, CompatLevel, Compatible, Ruleset, RulesetAttr,
    };
    use nix::mount::{MntFlags, MsFlags, mount, umount2};
    use nix::sched::{CloneFlags, unshare};
    use nix::unistd::pivot_root;
    use tempfile::TempDir;
    use tokio::process::{Child, Command};

    use super::{
        CONTROL_FD, EffectiveRlimits, NETWORK_WRAPPER, PROXY_BOOTSTRAP, RUNTIME_TREES,
        ResourceLimits, SHIM_LOG_FD, SourceMount,
    };

    pub(in crate::sandbox) struct LaunchedNative {
        pub(in crate::sandbox) child: Child,
        pub(in crate::sandbox) scratch_guard: TempDir,
    }

    enum RuntimePlan {
        Symlink {
            link_in_newroot: CString,
            target: CString,
        },
        Overlay {
            host_src: CString,
            stage_slot: CString,
            target_in_newroot: CString,
            sandbox_abs: CString,
            opts_userxattr: CString,
            opts_plain: CString,
        },
    }

    struct DevBindPlan {
        host_dev: CString,
        stage_dev: CString,
        target_in_newroot: CString,
        sandbox_abs: CString,
    }

    struct OverlayMountPlan {
        host_src: CString,
        stage_src: CString,
        target_in_newroot: CString,
        mkdir_parents_in_newroot: Vec<CString>,
        stage_upper_and_work: Option<(CString, CString)>,
        read_only: bool,
        opts_userxattr: CString,
        opts_plain: CString,
    }

    struct PreparedNativePlan {
        userns_fd: OwnedFd,
        cgroup_procs_file: Option<std::fs::File>,
        stage_dir: CString,
        stage_tmpfs_opts: CString,
        stage_empty: CString,
        newroot_dir: CString,
        newroot_proc: CString,
        newroot_dev: CString,
        newroot_dev_shm: CString,
        shm_tmpfs_opts: CString,
        newroot_dev_pts: CString,
        newroot_dev_fd: CString,
        newroot_dev_stdin: CString,
        newroot_dev_stdout: CString,
        newroot_dev_stderr: CString,
        newroot_tmp: CString,
        tmp_tmpfs_opts: CString,
        newroot_output: CString,
        newroot_cargo: CString,
        newroot_home: CString,
        dir_tmpfs_opts: CString,
        newroot_home_sandbox: CString,
        newroot_oldroot: CString,
        runtime_entries: Vec<RuntimePlan>,
        dev_binds: Vec<DevBindPlan>,
        source_overlay: OverlayMountPlan,
        ca_overlay: Option<OverlayMountPlan>,
        shim_overlay: Option<OverlayMountPlan>,
        host_output_bind: Option<CString>,
        workdir: CString,
        ruleset_fd: OwnedFd,
        ro_access: BitFlags<AccessFs>,
        non_exec_ro_access: BitFlags<AccessFs>,
        rw_access: BitFlags<AccessFs>,
        dev_dir_access: BitFlags<AccessFs>,
        dev_node_access: BitFlags<AccessFs>,
        shm_access: BitFlags<AccessFs>,
        seccomp_prog: seccompiler::BpfProgram,
        rlimits: EffectiveRlimits,
        status_raw_fd: i32,
        control_raw_fd: Option<i32>,
        shim_raw_fd: Option<i32>,
        _argv_cstrs: Vec<CString>,
        argv_ptrs: Vec<usize>,
        _envp_cstrs: Vec<CString>,
        envp_ptrs: Vec<usize>,
    }

    /// Queries the running kernel's Landlock ABI version and fails closed when
    /// Landlock is unsupported or disabled (`< 1`).
    pub(super) fn detect_landlock_abi() -> Result<ABI, String> {
        const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
        // SAFETY: Passing NULL attr with size 0 and `LANDLOCK_CREATE_RULESET_VERSION`
        // queries the supported ABI version without side effects.
        let version = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        };
        if version < 1 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "Landlock LSM is not available on this kernel ({err})"
            ));
        }
        Ok(match version {
            1 => ABI::V1,
            2 => ABI::V2,
            3 => ABI::V3,
            4 => ABI::V4,
            5 => ABI::V5,
            6 => ABI::V6,
            7 => ABI::V7,
            _ => ABI::V8,
        })
    }

    fn cstr_path(path: &Path) -> Result<CString, String> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| format!("path {:?} contains an interior NUL byte", path))
    }

    /// Creates an unprivileged user namespace via an `execve`'d `/bin/sh`
    /// helper and writes `setgroups` / `uid_map` / `gid_map` from the host.
    ///
    /// Because `/bin/sh` replaces the process's memory image via `execve` (which
    /// resets `dumpable = 1` only after `robigus`'s address space is gone), no
    /// process holding `robigus` memory ever calls `PR_SET_DUMPABLE(1)`.
    fn create_mapped_userns() -> Result<OwnedFd, String> {
        use std::io::Read;
        use std::os::unix::process::CommandExt;

        let mut helper = std::process::Command::new("/bin/sh");
        helper
            .env_clear()
            .args(["-c", "printf R; IFS= read -r _ || true"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // SAFETY: `pre_exec` performs zero heap allocations and never sets
        // `PR_SET_DUMPABLE(1)`; `execve("/bin/sh")` replaces the memory image.
        unsafe {
            helper.pre_exec(|| {
                reset_signal_handlers_post_fork();
                if set_rlimit_checked(libc::RLIMIT_CORE, 0).is_err() {
                    libc::_exit(125);
                }
                let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
                if libc::unshare(libc::CLONE_NEWUSER) != 0 {
                    write_setup_err(b"unshare(CLONE_NEWUSER)", last_errno());
                    libc::_exit(125);
                }
                Ok(())
            });
        }

        let mut child = helper
            .spawn()
            .map_err(|e| format!("cannot spawn userns helper /bin/sh: {e}"))?;
        let pid = child.id();

        let mut ready = [0u8; 1];
        let got_ready = child
            .stdout
            .as_mut()
            .and_then(|out| out.read_exact(&mut ready).ok())
            .is_some_and(|()| ready[0] == b'R');

        if !got_ready {
            drop(child.stdin.take());
            let mut err_buf = String::new();
            if let Some(mut err_pipe) = child.stderr.take() {
                let _ = err_pipe.read_to_string(&mut err_buf);
            }
            let status = child.wait();
            let detail = err_buf.trim();
            if !detail.is_empty() {
                return Err(detail.to_string());
            }
            return Err(format!("userns helper exited unexpectedly ({status:?})"));
        }

        let euid = rustix::process::geteuid().as_raw();
        let egid = rustix::process::getegid().as_raw();
        let map_result = std::fs::write(format!("/proc/{pid}/setgroups"), "deny\n")
            .and_then(|()| {
                std::fs::write(format!("/proc/{pid}/uid_map"), format!("{euid} {euid} 1\n"))
            })
            .and_then(|()| {
                std::fs::write(format!("/proc/{pid}/gid_map"), format!("{egid} {egid} 1\n"))
            })
            .and_then(|()| std::fs::File::open(format!("/proc/{pid}/ns/user")));

        drop(child.stdin.take());
        let _ = child.wait();

        let ns_file =
            map_result.map_err(|e| format!("native sandbox: uid_map/gid_map failed ({e})"))?;
        Ok(OwnedFd::from(ns_file))
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::sandbox) fn spawn_native_command(
        source: &Path,
        source_mount: SourceMount,
        sandbox_workdir: &Path,
        env: &BTreeMap<String, String>,
        program: &Path,
        args: &[String],
        status_file: std::fs::File,
        stdout: Stdio,
        stderr: Stdio,
        network: Option<(OwnedFd, &Path)>,
        obs_mounts: Option<(&Path, &Path, OwnedFd)>,
        cgroup_procs_file: Option<std::fs::File>,
        limits: ResourceLimits,
        timeout: Duration,
    ) -> Result<LaunchedNative, String> {
        limits.validate()?;
        let abi = detect_landlock_abi()?;
        let ro_access = AccessFs::from_read(abi);
        let non_exec_ro_access = ro_access & !BitFlags::from(AccessFs::Execute);
        let rw_access = AccessFs::from_all(abi);
        let dev_dir_access = AccessFs::ReadDir | AccessFs::ReadFile;
        let file_dev_rights =
            AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate | AccessFs::IoctlDev;
        let dev_node_access = rw_access & file_dev_rights;
        let shm_access = rw_access & !BitFlags::from(AccessFs::Execute);

        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(rw_access)
            .map_err(|e| format!("cannot configure Landlock ruleset: {e}"))?
            .create()
            .map_err(|e| format!("cannot create Landlock ruleset: {e}"))?;
        let ruleset_fd: OwnedFd = Option::<OwnedFd>::from(ruleset)
            .ok_or_else(|| "Landlock ruleset did not produce a file descriptor".to_string())?;

        let seccomp_prog = crate::sandbox_seccomp::bpf_program()?;
        let userns_fd = create_mapped_userns()?;

        let scratch_guard = tempfile::tempdir()
            .map_err(|e| format!("cannot create native sandbox staging directory: {e}"))?;
        let stage_path = scratch_guard.path().join("stage");
        let newroot_path = scratch_guard.path().join("newroot");
        std::fs::create_dir(&stage_path).map_err(|e| format!("cannot create stage dir: {e}"))?;
        std::fs::create_dir(&newroot_path)
            .map_err(|e| format!("cannot create newroot dir: {e}"))?;

        let stage_empty_path = stage_path.join("empty");
        let stage_empty = cstr_path(&stage_empty_path)?;

        let mut runtime_entries = Vec::new();
        for (idx, tree) in RUNTIME_TREES.iter().enumerate() {
            let host_path = Path::new(tree);
            let rel = tree.trim_start_matches('/');
            let in_newroot = newroot_path.join(rel);
            match std::fs::symlink_metadata(host_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = std::fs::read_link(host_path)
                        .map_err(|e| format!("cannot read runtime symlink {tree}: {e}"))?;
                    runtime_entries.push(RuntimePlan::Symlink {
                        link_in_newroot: cstr_path(&in_newroot)?,
                        target: cstr_path(&target)?,
                    });
                }
                Ok(meta) if meta.is_dir() => {
                    let slot = stage_path.join(format!("rt_{idx}"));
                    let opts_base =
                        format!("lowerdir={}:{}", slot.display(), stage_empty_path.display());
                    runtime_entries.push(RuntimePlan::Overlay {
                        host_src: cstr_path(host_path)?,
                        stage_slot: cstr_path(&slot)?,
                        target_in_newroot: cstr_path(&in_newroot)?,
                        sandbox_abs: cstr_path(host_path)?,
                        opts_userxattr: CString::new(format!("{opts_base},userxattr"))
                            .map_err(|e| e.to_string())?,
                        opts_plain: CString::new(opts_base).map_err(|e| e.to_string())?,
                    });
                }
                Ok(_) => {
                    return Err(format!(
                        "runtime path {tree} is neither a directory nor a symlink"
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot inspect runtime path {tree}: {e}")),
            }
        }

        let mut dev_binds = Vec::new();
        for (idx, dev_name) in ["null", "zero", "full", "random", "urandom", "tty"]
            .iter()
            .enumerate()
        {
            let host_dev = Path::new("/dev").join(dev_name);
            if std::fs::symlink_metadata(&host_dev).is_ok() {
                dev_binds.push(DevBindPlan {
                    host_dev: cstr_path(&host_dev)?,
                    stage_dev: cstr_path(&stage_path.join(format!("dev_{idx}")))?,
                    target_in_newroot: cstr_path(&newroot_path.join("dev").join(dev_name))?,
                    sandbox_abs: cstr_path(&host_dev)?,
                });
            }
        }

        let stage_src_path = stage_path.join("src");
        let (stage_upper_and_work, source_opts_ux, source_opts_plain, source_ro) =
            match source_mount {
                SourceMount::ReadOnly => {
                    let base = format!(
                        "lowerdir={}:{}",
                        stage_src_path.display(),
                        stage_empty_path.display()
                    );
                    (
                        None,
                        CString::new(format!("{base},userxattr")).map_err(|e| e.to_string())?,
                        CString::new(base).map_err(|e| e.to_string())?,
                        true,
                    )
                }
                SourceMount::Scratch => {
                    let up = stage_path.join("src_up");
                    let wk = stage_path.join("src_wk");
                    let base = format!(
                        "lowerdir={}:{},upperdir={},workdir={}",
                        stage_src_path.display(),
                        stage_empty_path.display(),
                        up.display(),
                        wk.display()
                    );
                    (
                        Some((cstr_path(&up)?, cstr_path(&wk)?)),
                        CString::new(format!("{base},userxattr")).map_err(|e| e.to_string())?,
                        CString::new(base).map_err(|e| e.to_string())?,
                        false,
                    )
                }
            };

        let source_overlay = OverlayMountPlan {
            host_src: cstr_path(source)?,
            stage_src: cstr_path(&stage_src_path)?,
            target_in_newroot: cstr_path(&newroot_path.join("source"))?,
            mkdir_parents_in_newroot: Vec::new(),
            stage_upper_and_work,
            read_only: source_ro,
            opts_userxattr: source_opts_ux,
            opts_plain: source_opts_plain,
        };

        let (control_fd_holder, ca_overlay) = match network {
            Some((ctrl_fd, ca_certs)) => {
                let stage_ca = stage_path.join("ca_certs");
                let base = format!(
                    "lowerdir={}:{}",
                    stage_ca.display(),
                    stage_empty_path.display()
                );
                let ca_plan = OverlayMountPlan {
                    host_src: cstr_path(ca_certs)?,
                    stage_src: cstr_path(&stage_ca)?,
                    target_in_newroot: cstr_path(&newroot_path.join("etc/ssl/certs"))?,
                    mkdir_parents_in_newroot: vec![
                        cstr_path(&newroot_path.join("etc"))?,
                        cstr_path(&newroot_path.join("etc/ssl"))?,
                    ],
                    stage_upper_and_work: None,
                    read_only: true,
                    opts_userxattr: CString::new(format!("{base},userxattr"))
                        .map_err(|e| e.to_string())?,
                    opts_plain: CString::new(base).map_err(|e| e.to_string())?,
                };
                (Some(ctrl_fd), Some(ca_plan))
            }
            None => (None, None),
        };

        let (shim_fd_holder, shim_overlay, host_output_bind) = match obs_mounts {
            Some((ro_shim_dir, output_dir, shim_fd)) => {
                let stage_shim = stage_path.join("shim");
                let base = format!(
                    "lowerdir={}:{}",
                    stage_shim.display(),
                    stage_empty_path.display()
                );
                let shim_plan = OverlayMountPlan {
                    host_src: cstr_path(ro_shim_dir)?,
                    stage_src: cstr_path(&stage_shim)?,
                    target_in_newroot: cstr_path(&newroot_path.join("robigus-shim"))?,
                    mkdir_parents_in_newroot: Vec::new(),
                    stage_upper_and_work: None,
                    read_only: true,
                    opts_userxattr: CString::new(format!("{base},userxattr"))
                        .map_err(|e| e.to_string())?,
                    opts_plain: CString::new(base).map_err(|e| e.to_string())?,
                };
                (Some(shim_fd), Some(shim_plan), Some(cstr_path(output_dir)?))
            }
            None => (None, None, None),
        };

        let mut wrapper_args: Vec<CString> = Vec::new();
        wrapper_args.push(c"/bin/sh".to_owned());
        wrapper_args.push(c"-c".to_owned());
        if control_fd_holder.is_some() {
            wrapper_args.push(CString::new(NETWORK_WRAPPER).map_err(|e| e.to_string())?);
            wrapper_args.push(c"robigus-sandbox".to_owned());
            wrapper_args.push(CString::new(PROXY_BOOTSTRAP).map_err(|e| e.to_string())?);
        } else {
            wrapper_args.push(c"exec </dev/null; exec \"$@\"".to_owned());
            wrapper_args.push(c"robigus-sandbox".to_owned());
        }
        wrapper_args.push(cstr_path(program)?);
        for arg in args {
            wrapper_args.push(
                CString::new(arg.as_bytes())
                    .map_err(|_| "command argument contains an interior NUL byte".to_string())?,
            );
        }
        let mut argv_ptrs: Vec<usize> = wrapper_args.iter().map(|c| c.as_ptr() as usize).collect();
        argv_ptrs.push(0);

        let mut envp_cstrs: Vec<CString> = Vec::with_capacity(env.len());
        for (k, v) in env {
            envp_cstrs.push(
                CString::new(format!("{k}={v}"))
                    .map_err(|_| format!("environment entry {k:?} contains NUL"))?,
            );
        }
        let mut envp_ptrs: Vec<usize> = envp_cstrs.iter().map(|c| c.as_ptr() as usize).collect();
        envp_ptrs.push(0);

        let rlimits = limits.effective_rlimits(timeout);
        let scratch_bytes = limits.scratch_tmpfs_bytes();
        let shm_bytes = limits.shm_tmpfs_bytes();
        let stage_tmpfs_opts =
            CString::new(format!("mode=0700,size={scratch_bytes}")).map_err(|e| e.to_string())?;
        let shm_tmpfs_opts =
            CString::new(format!("mode=1777,size={shm_bytes}")).map_err(|e| e.to_string())?;
        let tmp_tmpfs_opts =
            CString::new(format!("mode=1777,size={scratch_bytes}")).map_err(|e| e.to_string())?;
        let dir_tmpfs_opts =
            CString::new(format!("mode=0755,size={scratch_bytes}")).map_err(|e| e.to_string())?;

        let plan = PreparedNativePlan {
            userns_fd,
            cgroup_procs_file,
            stage_dir: cstr_path(&stage_path)?,
            stage_tmpfs_opts,
            stage_empty,
            newroot_dir: cstr_path(&newroot_path)?,
            newroot_proc: cstr_path(&newroot_path.join("proc"))?,
            newroot_dev: cstr_path(&newroot_path.join("dev"))?,
            newroot_dev_shm: cstr_path(&newroot_path.join("dev/shm"))?,
            shm_tmpfs_opts,
            newroot_dev_pts: cstr_path(&newroot_path.join("dev/pts"))?,
            newroot_dev_fd: cstr_path(&newroot_path.join("dev/fd"))?,
            newroot_dev_stdin: cstr_path(&newroot_path.join("dev/stdin"))?,
            newroot_dev_stdout: cstr_path(&newroot_path.join("dev/stdout"))?,
            newroot_dev_stderr: cstr_path(&newroot_path.join("dev/stderr"))?,
            newroot_tmp: cstr_path(&newroot_path.join("tmp"))?,
            tmp_tmpfs_opts,
            newroot_output: cstr_path(&newroot_path.join("output"))?,
            newroot_cargo: cstr_path(&newroot_path.join("cargo"))?,
            newroot_home: cstr_path(&newroot_path.join("home"))?,
            dir_tmpfs_opts,
            newroot_home_sandbox: cstr_path(&newroot_path.join("home/sandbox"))?,
            newroot_oldroot: cstr_path(&newroot_path.join("oldroot"))?,
            runtime_entries,
            dev_binds,
            source_overlay,
            ca_overlay,
            shim_overlay,
            host_output_bind,
            workdir: cstr_path(sandbox_workdir)?,
            ruleset_fd,
            ro_access,
            non_exec_ro_access,
            rw_access,
            dev_dir_access,
            dev_node_access,
            shm_access,
            seccomp_prog,
            rlimits,
            status_raw_fd: status_file.as_raw_fd(),
            control_raw_fd: control_fd_holder.as_ref().map(AsRawFd::as_raw_fd),
            shim_raw_fd: shim_fd_holder.as_ref().map(AsRawFd::as_raw_fd),
            _argv_cstrs: wrapper_args,
            argv_ptrs,
            _envp_cstrs: envp_cstrs,
            envp_ptrs,
        };

        let mut cmd = Command::new("/bin/true");
        cmd.env_clear()
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(stderr)
            .process_group(0);

        let slot = Some(plan);
        // SAFETY: `run_supervisor_post_fork` performs zero heap allocations and
        // never returns (every exit path invokes `libc::_exit`), so async-signal-safe
        // invariants hold across `fork()` in a multi-threaded parent.
        unsafe {
            cmd.pre_exec(move || {
                if let Some(ref p) = slot {
                    run_supervisor_post_fork(p);
                }
                libc::_exit(125);
            });
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("could not spawn native sandbox supervisor: {e}"))?;

        // Release parent copies of the status file, control socket, and shim pipe
        // so only the supervisor / workload hold them.
        drop(status_file);
        drop(control_fd_holder);
        drop(shim_fd_holder);

        Ok(LaunchedNative {
            child,
            scratch_guard,
        })
    }

    fn run_supervisor_post_fork(plan: &PreparedNativePlan) -> ! {
        // Reset all inherited signal handlers (e.g. `SIGCHLD` installed by
        // `tokio`, `signal-hook`, or `wait-timeout`) to `SIG_DFL` before closing
        // descriptors or waiting on children: unlike `bwrap`, this outer
        // supervisor never calls `execve`, so an inherited handler would fire
        // when `pid1` exits and panic on its closed self-pipe (`EBADF`).
        reset_signal_handlers_post_fork();

        // Keep core dumps disabled and mark this supervisor strictly non-dumpable.
        if let Err((step, errno)) = set_rlimit_checked(libc::RLIMIT_CORE, 0) {
            write_setup_err(step, errno);
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            write_setup_err(b"prctl(PR_SET_DUMPABLE=0)", last_errno());
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }

        // 1. Enroll the outer supervisor into the pre-created per-invocation
        //    leaf cgroup BEFORE forking `pid1`, so `pid1` and `pid2` inherit
        //    `memory.max` / `pids.max` / `cpu.max` from birth.
        if let Some(ref cg_file) = plan.cgroup_procs_file
            && let Err(errno) = write_all_fd(cg_file.as_raw_fd(), b"0\n")
        {
            write_setup_err(b"cgroup.procs enroll", errno);
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }

        // 2. Join the pre-mapped user namespace (created via the `execve`'d
        //    helper without ever calling `PR_SET_DUMPABLE(1)`), then unshare
        //    mount, PID, network, IPC, UTS, and cgroup namespaces.
        if unsafe { libc::setns(plan.userns_fd.as_raw_fd(), libc::CLONE_NEWUSER) } != 0 {
            write_setup_err(b"setns(CLONE_NEWUSER)", last_errno());
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }

        if let Err(err) = unshare(
            CloneFlags::CLONE_NEWNS
                | CloneFlags::CLONE_NEWPID
                | CloneFlags::CLONE_NEWNET
                | CloneFlags::CLONE_NEWIPC
                | CloneFlags::CLONE_NEWUTS
                | CloneFlags::CLONE_NEWCGROUP,
        ) {
            write_setup_err(b"unshare namespaces", err as i32);
            close_fds_from(3);
            // SAFETY: terminating forked child immediately on setup error.
            unsafe { libc::_exit(125) };
        }

        // 3. Create `CLOEXEC` setup pipe (confirms PID 2 reached `execve`) and
        //    supervisor-liveness pipe (closes the pre-`PR_SET_PDEATHSIG` window).
        let mut setup_fds = [-1i32; 2];
        let mut liveness_fds = [-1i32; 2];
        if unsafe { libc::pipe2(setup_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0
            || unsafe { libc::pipe2(liveness_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0
        {
            write_setup_err(b"pipe2(setup/liveness)", last_errno());
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }
        let setup_read = setup_fds[0];
        let setup_write = setup_fds[1];
        let liveness_read = liveness_fds[0];
        let liveness_write = liveness_fds[1];

        // 4. Fork Sandbox PID 1 (`std::process::Command::spawn` already ran
        //    glibc's `fork()` atfork handlers when cloning this supervisor, so
        //    `libc::fork()` keeps glibc's thread/TID state consistent).
        let pid1 = unsafe { libc::fork() };
        if pid1 < 0 {
            write_setup_err(b"fork(pid1)", last_errno());
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }
        if pid1 == 0 {
            unsafe {
                libc::close(setup_read);
                libc::close(liveness_write);
            }
            run_pid1_init(plan, setup_write, liveness_read);
        }

        // --- Outer supervisor ---
        unsafe {
            libc::close(setup_write);
            libc::close(liveness_read);
            if let Some(ctrl) = plan.control_raw_fd {
                libc::close(ctrl);
            }
            if let Some(shim) = plan.shim_raw_fd {
                libc::close(shim);
            }
        }

        // Wait for PID 2 `execve` (EOF -> 0 bytes) or setup failure (1 byte).
        let mut marker = [0u8; 1];
        let n = read_eintr(setup_read, &mut marker);
        unsafe { libc::close(setup_read) };

        if n != 0 {
            // Setup failed inside PID 1 or PID 2 before `execve`: reap `pid1`
            // and exit 125 WITHOUT writing a completion record to `status_raw_fd`.
            let mut st: i32 = 0;
            let _ = waitpid_eintr(pid1, &mut st);
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }

        // Place `status_fd` at fd 3 and `liveness_write` at fd 4 (duplicating
        // above 10 first so they cannot collide), close stdio, and close all
        // fds >= 5 (releasing `std::process::Command`'s internal `CLOEXEC` pipe
        // so `cmd.spawn()` returns `Ok(Child)` immediately while keeping
        // `liveness_write` alive until supervisor exit).
        let status_hi = unsafe { libc::fcntl(plan.status_raw_fd, libc::F_DUPFD_CLOEXEC, 10) };
        let live_hi = unsafe { libc::fcntl(liveness_write, libc::F_DUPFD_CLOEXEC, 10) };
        if status_hi < 0 || live_hi < 0 {
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }
        if unsafe { libc::dup3(status_hi, 3, libc::O_CLOEXEC) } < 0
            || unsafe { libc::dup3(live_hi, 4, libc::O_CLOEXEC) } < 0
        {
            close_fds_from(3);
            unsafe { libc::_exit(125) };
        }
        let status_fd = 3;
        unsafe {
            libc::close(0);
            libc::close(1);
            libc::close(2);
        }
        close_fds_from(5);

        let mut st: i32 = 0;
        if waitpid_eintr(pid1, &mut st) < 0 {
            unsafe {
                libc::close(status_fd);
                libc::_exit(125);
            }
        }
        let code = status_to_shell_code(st);
        write_completion_json(status_fd, code);
        unsafe {
            libc::close(status_fd);
            libc::_exit(code);
        }
    }

    fn run_pid1_init(plan: &PreparedNativePlan, setup_write: i32, liveness_read: i32) -> ! {
        let fail = |step: &[u8], errno: i32| -> ! {
            write_setup_err(step, errno);
            let _ = write_all_fd(setup_write, b"E");
            unsafe {
                libc::close(setup_write);
                libc::_exit(125);
            }
        };

        // Install `PR_SET_PDEATHSIG(SIGKILL)` and immediately verify over
        // `liveness_read` that the outer supervisor did not die between `fork`
        // and `prctl` (`getppid()` is 0 inside a new PID namespace).
        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                fail(b"prctl(PDEATHSIG)", last_errno());
            }
            let mut pfd = libc::pollfd {
                fd: liveness_read,
                events: libc::POLLIN,
                revents: 0,
            };
            let poll_rc = libc::poll(&mut pfd, 1, 0);
            libc::close(liveness_read);
            if poll_rc < 0 || (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
            {
                fail(b"supervisor exited before PDEATHSIG", libc::EPIPE);
            }
            if libc::setsid() < 0 {
                fail(b"setsid", last_errno());
            }
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                fail(b"prctl(PR_SET_DUMPABLE=0)", last_errno());
            }
        }

        if let Err(errno) = bring_up_loopback() {
            fail(b"ifconfig lo up", errno);
        }

        if let Err((step, errno)) = setup_mounts_and_pivot(plan) {
            fail(step, errno);
        }

        // Disable nested user namespaces inside the new user namespace (`0`
        // child user namespaces permitted) and assert that `unshare(CLONE_NEWUSER)`
        // is genuinely rejected.
        if let Err(errno) = write_proc_file(c"/proc/sys/user/max_user_namespaces", b"0\n") {
            fail(b"disable nested userns", errno);
        }
        if unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0 {
            fail(b"nested userns unexpectedly allowed", libc::EPERM);
        }

        // Fork Workload PID 2 synchronized by `ready_pipe` so PID 1 closes
        // fds 0/1/2 and hardens itself BEFORE PID 2 executes user code.
        let mut ready_fds = [-1i32; 2];
        if unsafe { libc::pipe2(ready_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            fail(b"pipe2(ready)", last_errno());
        }
        let ready_read = ready_fds[0];
        let ready_write = ready_fds[1];

        let pid2 = unsafe { libc::fork() };
        if pid2 < 0 {
            fail(b"fork(pid2)", last_errno());
        }
        if pid2 == 0 {
            unsafe { libc::close(ready_write) };
            run_pid2_workload(plan, setup_write, ready_read);
        }

        // --- Sandbox PID 1 init loop ---
        // Move `ready_write` onto fd 3 and `setup_write` onto fd 4, close stdio
        // and all other fds, verify capability drop + seccomp installation, and
        // ONLY THEN send `"G"` on `ready_write` to release PID 2.
        unsafe { libc::close(ready_read) };
        let ready_hi = unsafe { libc::fcntl(ready_write, libc::F_DUPFD_CLOEXEC, 10) };
        let setup_hi = unsafe { libc::fcntl(setup_write, libc::F_DUPFD_CLOEXEC, 10) };
        if ready_hi < 0 || setup_hi < 0 {
            let err = last_errno();
            unsafe { libc::kill(pid2, libc::SIGKILL) };
            fail(b"fcntl(pid1 pipes)", err);
        }
        if unsafe { libc::dup3(ready_hi, 3, libc::O_CLOEXEC) } < 0
            || unsafe { libc::dup3(setup_hi, 4, libc::O_CLOEXEC) } < 0
        {
            let err = last_errno();
            unsafe { libc::kill(pid2, libc::SIGKILL) };
            fail(b"dup3(pid1 pipes)", err);
        }
        unsafe {
            libc::close(0);
            libc::close(1);
            libc::close(2);
        }
        close_fds_from(5);

        if drop_all_capabilities().is_err() || install_seccomp(&plan.seccomp_prog).is_err() {
            unsafe { libc::kill(pid2, libc::SIGKILL) };
            let _ = write_all_fd(4, b"E");
            unsafe {
                libc::close(3);
                libc::close(4);
                libc::_exit(125);
            }
        }

        unsafe { libc::close(4) };
        if write_all_fd(3, b"G").is_err() {
            unsafe {
                libc::close(3);
                libc::_exit(125);
            }
        }
        unsafe { libc::close(3) };

        // Reap all descendants until `pid2` terminates. When PID 1 exits, the
        // kernel tears down any remaining background processes in the PID namespace.
        let mut pid2_code: Option<i32> = None;
        loop {
            let mut st: i32 = 0;
            let reaped = waitpid_eintr(-1, &mut st);
            if reaped < 0 {
                break;
            }
            if reaped == pid2 {
                pid2_code = Some(status_to_shell_code(st));
                break;
            }
        }
        unsafe { libc::_exit(pid2_code.unwrap_or(125)) };
    }

    fn run_pid2_workload(plan: &PreparedNativePlan, setup_write: i32, ready_read: i32) -> ! {
        let fail = |step: &[u8], errno: i32| -> ! {
            write_setup_err(step, errno);
            let _ = write_all_fd(setup_write, b"E");
            unsafe {
                libc::close(setup_write);
                libc::_exit(125);
            }
        };

        unsafe {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                fail(b"prctl(PDEATHSIG pid2)", last_errno());
            }
        }

        // Wait until PID 1 has closed its stdio descriptors, dropped caps,
        // installed seccomp, and written the explicit `'G'` go byte.
        let mut dummy = [0u8; 1];
        let ready_n = read_eintr(ready_read, &mut dummy);
        unsafe { libc::close(ready_read) };
        if ready_n != 1 || dummy[0] != b'G' {
            fail(b"pid1 exited before ready", libc::EPIPE);
        }

        // Bind stdin (fd 0) to `/dev/null` (`O_RDONLY`).
        let null_fd =
            unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if null_fd < 0 {
            fail(b"open(/dev/null)", last_errno());
        }
        if null_fd != 0 {
            if unsafe { libc::dup2(null_fd, 0) } < 0 {
                fail(b"dup2(/dev/null, 0)", last_errno());
            }
            unsafe { libc::close(null_fd) };
        }

        // Install Landlock filesystem ruleset (`HardRequirement`).
        if let Err((step, errno)) = install_landlock(
            plan.ruleset_fd.as_raw_fd(),
            plan.ro_access,
            plan.non_exec_ro_access,
            plan.rw_access,
            plan.dev_dir_access,
            plan.dev_node_access,
            plan.shm_access,
            &plan.runtime_entries,
            &plan.dev_binds,
            plan.source_overlay.read_only,
            plan.ca_overlay.is_some(),
            plan.shim_overlay.is_some(),
        ) {
            fail(step, errno);
        }

        // Drop all capabilities BEFORE `chdir` so an inaccessible `0o000`
        // source directory fails setup with `EACCES` rather than riding
        // `CAP_DAC_OVERRIDE` inside the user namespace.
        if let Err(errno) = drop_all_capabilities() {
            fail(b"drop capabilities", errno);
        }

        if let Err(errno) = install_seccomp(&plan.seccomp_prog) {
            fail(b"install seccomp", errno);
        }

        if unsafe { libc::chdir(plan.workdir.as_ptr()) } != 0 {
            fail(b"chdir", last_errno());
        }

        // Sanitize file descriptors: move `setup_write` and optional `control_fd`
        // above 10 first so `dup2`/`dup3` onto 4 and 5 can never collide.
        let setup_hi = unsafe { libc::fcntl(setup_write, libc::F_DUPFD_CLOEXEC, 10) };
        if setup_hi < 0 {
            fail(b"fcntl(setup_hi)", last_errno());
        }
        let ctrl_hi = match plan.control_raw_fd {
            Some(ctrl) => {
                let hi = unsafe { libc::fcntl(ctrl, libc::F_DUPFD_CLOEXEC, 10) };
                if hi < 0 {
                    fail(b"fcntl(ctrl_hi)", last_errno());
                }
                Some(hi)
            }
            None => None,
        };
        let shim_hi = match plan.shim_raw_fd {
            Some(shim) => {
                let hi = unsafe { libc::fcntl(shim, libc::F_DUPFD_CLOEXEC, 10) };
                if hi < 0 {
                    fail(b"fcntl(shim_hi)", last_errno());
                }
                Some(hi)
            }
            None => None,
        };

        for fd in 3..10 {
            unsafe { libc::close(fd) };
        }

        if let Some(ch) = ctrl_hi {
            // `dup2` clears `FD_CLOEXEC` on `CONTROL_FD` (4) so `PROXY_BOOTSTRAP`
            // inherits it, after which `NETWORK_WRAPPER` closes fd 4 before workload exec.
            if unsafe { libc::dup2(ch, CONTROL_FD) } < 0 {
                fail(b"dup2(CONTROL_FD)", last_errno());
            }
        }

        const EXEC_PIPE_FD: i32 = 5;
        if unsafe { libc::dup3(setup_hi, EXEC_PIPE_FD, libc::O_CLOEXEC) } < 0 {
            fail(b"dup3(EXEC_PIPE_FD)", last_errno());
        }
        if let Some(sh) = shim_hi {
            // `dup2` clears `FD_CLOEXEC` on `SHIM_LOG_FD` (8) for build observation.
            if unsafe { libc::dup2(sh, SHIM_LOG_FD) } < 0 {
                fail(b"dup2(SHIM_LOG_FD)", last_errno());
            }
            close_fds_from(9);
        } else {
            close_fds_from(6);
        }

        // Apply `rlimit`s AFTER `close_fds_from(6)` so `RLIMIT_NOFILE` is
        // checked against the clean workload descriptor table rather than
        // transient descriptors inherited from concurrent parent threads.
        if let Err((step, errno)) = apply_rlimits(plan.rlimits) {
            write_setup_err(step, errno);
            let _ = write_all_fd(EXEC_PIPE_FD, b"E");
            unsafe {
                libc::close(EXEC_PIPE_FD);
                libc::_exit(125);
            }
        }

        let argv_ptr = plan.argv_ptrs.as_ptr() as *const *const libc::c_char;
        let envp_ptr = plan.envp_ptrs.as_ptr() as *const *const libc::c_char;
        // SAFETY: `/bin/sh`, `argv_ptr`, and `envp_ptr` are NUL-terminated arrays
        // whose backing `CString`s remain alive on this stack frame. On success,
        // `EXEC_PIPE_FD` closes automatically via `O_CLOEXEC`.
        unsafe {
            libc::execve(c"/bin/sh".as_ptr(), argv_ptr, envp_ptr);
        }
        let err = last_errno();
        write_setup_err(b"execve(/bin/sh)", err);
        let _ = write_all_fd(EXEC_PIPE_FD, b"E");
        unsafe {
            libc::close(EXEC_PIPE_FD);
            libc::_exit(125);
        }
    }

    fn setup_mounts_and_pivot(plan: &PreparedNativePlan) -> Result<(), (&'static [u8], i32)> {
        mount(
            None::<&CStr>,
            c"/",
            None::<&CStr>,
            MsFlags::MS_REC | MsFlags::MS_PRIVATE,
            None::<&CStr>,
        )
        .map_err(|e| (&b"mount(/ MS_PRIVATE)"[..], e as i32))?;

        mount(
            Some(c"tmpfs"),
            plan.stage_dir.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some(plan.stage_tmpfs_opts.as_c_str()),
        )
        .map_err(|e| (&b"mount(stage tmpfs)"[..], e as i32))?;

        mount(
            Some(c"tmpfs"),
            plan.newroot_dir.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
            Some(c"mode=0755,size=67108864"),
        )
        .map_err(|e| (&b"mount(newroot tmpfs)"[..], e as i32))?;

        mkdir_cstr(&plan.stage_empty, 0o755)?;

        // 1. Runtime overlays & symlinks (`/usr`, `/bin`, `/lib`, `/lib64`).
        for entry in &plan.runtime_entries {
            match entry {
                RuntimePlan::Symlink {
                    link_in_newroot,
                    target,
                } => {
                    if unsafe { libc::symlink(target.as_ptr(), link_in_newroot.as_ptr()) } != 0 {
                        return Err((b"symlink(runtime)", last_errno()));
                    }
                }
                RuntimePlan::Overlay {
                    host_src,
                    stage_slot,
                    target_in_newroot,
                    opts_userxattr,
                    opts_plain,
                    ..
                } => {
                    mkdir_cstr(stage_slot, 0o755)?;
                    mkdir_cstr(target_in_newroot, 0o755)?;
                    mount(
                        Some(host_src.as_c_str()),
                        stage_slot.as_c_str(),
                        None::<&CStr>,
                        MsFlags::MS_BIND | MsFlags::MS_REC,
                        None::<&CStr>,
                    )
                    .map_err(|e| (&b"bind(runtime)"[..], e as i32))?;
                    mount_overlay(
                        target_in_newroot.as_c_str(),
                        opts_userxattr.as_c_str(),
                        opts_plain.as_c_str(),
                        true,
                    )?;
                }
            }
        }

        // 2. `/proc`.
        mkdir_cstr(&plan.newroot_proc, 0o555)?;
        mount(
            Some(c"proc"),
            plan.newroot_proc.as_c_str(),
            Some(c"proc"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None::<&CStr>,
        )
        .map_err(|e| (&b"mount(/proc)"[..], e as i32))?;

        // 3. `/dev` (`tmpfs` + character device bind mounts + `/dev/shm` + symlinks).
        mkdir_cstr(&plan.newroot_dev, 0o755)?;
        mount(
            Some(c"tmpfs"),
            plan.newroot_dev.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some(c"mode=0755,size=1048576"),
        )
        .map_err(|e| (&b"mount(/dev)"[..], e as i32))?;

        for dev in &plan.dev_binds {
            touch_cstr(&dev.stage_dev)?;
            touch_cstr(&dev.target_in_newroot)?;
            mount(
                Some(dev.host_dev.as_c_str()),
                dev.stage_dev.as_c_str(),
                None::<&CStr>,
                MsFlags::MS_BIND,
                None::<&CStr>,
            )
            .map_err(|e| (&b"bind(stage dev)"[..], e as i32))?;
            mount(
                Some(dev.stage_dev.as_c_str()),
                dev.target_in_newroot.as_c_str(),
                None::<&CStr>,
                MsFlags::MS_BIND,
                None::<&CStr>,
            )
            .map_err(|e| (&b"bind(/dev node)"[..], e as i32))?;
        }

        for (target, link) in [
            (c"/proc/self/fd", &plan.newroot_dev_fd),
            (c"/proc/self/fd/0", &plan.newroot_dev_stdin),
            (c"/proc/self/fd/1", &plan.newroot_dev_stdout),
            (c"/proc/self/fd/2", &plan.newroot_dev_stderr),
        ] {
            if unsafe { libc::symlink(target.as_ptr(), link.as_ptr()) } != 0 {
                return Err((b"symlink(/dev/fd)", last_errno()));
            }
        }

        mkdir_cstr(&plan.newroot_dev_shm, 0o1777)?;
        mount(
            Some(c"tmpfs"),
            plan.newroot_dev_shm.as_c_str(),
            Some(c"tmpfs"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some(plan.shm_tmpfs_opts.as_c_str()),
        )
        .map_err(|e| (&b"mount(/dev/shm)"[..], e as i32))?;
        mkdir_cstr(&plan.newroot_dev_pts, 0o755)?;

        // 4. Size-bounded writable scratch tmpfs trees (`/tmp`, `/cargo`, `/home/sandbox`),
        //    plus `/output` (either scratch tmpfs or host-backed observation bind).
        for (dir, mode, opts) in [
            (&plan.newroot_tmp, 0o1777, plan.tmp_tmpfs_opts.as_c_str()),
            (&plan.newroot_cargo, 0o755, plan.dir_tmpfs_opts.as_c_str()),
            (&plan.newroot_home, 0o755, plan.dir_tmpfs_opts.as_c_str()),
        ] {
            mkdir_cstr(dir, mode)?;
            mount(
                Some(c"tmpfs"),
                dir.as_c_str(),
                Some(c"tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some(opts),
            )
            .map_err(|e| (&b"mount(scratch tmpfs)"[..], e as i32))?;
        }
        mkdir_cstr(&plan.newroot_output, 0o755)?;
        if let Some(ref host_out) = plan.host_output_bind {
            mount(
                Some(host_out.as_c_str()),
                plan.newroot_output.as_c_str(),
                None::<&CStr>,
                MsFlags::MS_BIND,
                None::<&CStr>,
            )
            .map_err(|e| (&b"bind(/output)"[..], e as i32))?;
            mount(
                None::<&CStr>,
                plan.newroot_output.as_c_str(),
                None::<&CStr>,
                MsFlags::MS_REMOUNT | MsFlags::MS_BIND | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                None::<&CStr>,
            )
            .map_err(|e| (&b"remount(/output nosuid,nodev)"[..], e as i32))?;
        } else {
            mount(
                Some(c"tmpfs"),
                plan.newroot_output.as_c_str(),
                Some(c"tmpfs"),
                MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
                Some(plan.dir_tmpfs_opts.as_c_str()),
            )
            .map_err(|e| (&b"mount(/output tmpfs)"[..], e as i32))?;
        }
        mkdir_cstr(&plan.newroot_home_sandbox, 0o700)?;

        // 5. Source overlay (`/source`), optional CA certificates (`/etc/ssl/certs`),
        //    and optional read-only observation shim (`/robigus-shim`).
        mount_overlay_plan(&plan.source_overlay, b"mount(/source overlay)")?;
        if let Some(ref ca) = plan.ca_overlay {
            mount_overlay_plan(ca, b"mount(/etc/ssl/certs overlay)")?;
        }
        if let Some(ref shim) = plan.shim_overlay {
            mount_overlay_plan(shim, b"mount(/robigus-shim overlay)")?;
        }

        // 6. Pivot root into `newroot` and detach the host mount namespace.
        mkdir_cstr(&plan.newroot_oldroot, 0o700)?;
        if unsafe { libc::chdir(plan.newroot_dir.as_ptr()) } != 0 {
            return Err((b"chdir(newroot)", last_errno()));
        }
        pivot_root(c".", c"oldroot").map_err(|e| (&b"pivot_root"[..], e as i32))?;
        if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
            return Err((b"chdir(/)", last_errno()));
        }
        umount2(c"/oldroot", MntFlags::MNT_DETACH)
            .map_err(|e| (&b"umount2(/oldroot)"[..], e as i32))?;
        if unsafe { libc::rmdir(c"/oldroot".as_ptr()) } != 0 {
            return Err((b"rmdir(/oldroot)", last_errno()));
        }

        Ok(())
    }

    fn mount_overlay_plan(
        plan: &OverlayMountPlan,
        err_label: &'static [u8],
    ) -> Result<(), (&'static [u8], i32)> {
        for parent in &plan.mkdir_parents_in_newroot {
            mkdir_cstr(parent, 0o755)?;
        }
        mkdir_cstr(&plan.stage_src, 0o755)?;
        if let Some((ref up, ref wk)) = plan.stage_upper_and_work {
            mkdir_cstr(up, 0o755)?;
            mkdir_cstr(wk, 0o755)?;
        }
        mkdir_cstr(&plan.target_in_newroot, 0o755)?;
        mount(
            Some(plan.host_src.as_c_str()),
            plan.stage_src.as_c_str(),
            None::<&CStr>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&CStr>,
        )
        .map_err(|e| (err_label, e as i32))?;
        mount_overlay(
            plan.target_in_newroot.as_c_str(),
            plan.opts_userxattr.as_c_str(),
            plan.opts_plain.as_c_str(),
            plan.read_only,
        )
    }

    fn mount_overlay(
        target: &CStr,
        opts_userxattr: &CStr,
        opts_plain: &CStr,
        read_only: bool,
    ) -> Result<(), (&'static [u8], i32)> {
        let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
        if read_only {
            flags |= MsFlags::MS_RDONLY;
        }
        let mounted = mount(
            Some(c"overlay"),
            target,
            Some(c"overlay"),
            flags,
            Some(opts_userxattr),
        )
        .or_else(|_| {
            mount(
                Some(c"overlay"),
                target,
                Some(c"overlay"),
                flags,
                Some(opts_plain),
            )
        });
        if let Err(err) = mounted {
            return Err((b"mount(overlay)", err as i32));
        }
        if read_only {
            mount(
                None::<&CStr>,
                target,
                None::<&CStr>,
                MsFlags::MS_REMOUNT
                    | MsFlags::MS_BIND
                    | MsFlags::MS_RDONLY
                    | MsFlags::MS_NOSUID
                    | MsFlags::MS_NODEV,
                None::<&CStr>,
            )
            .map_err(|e| (&b"remount(overlay ro)"[..], e as i32))?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn install_landlock(
        ruleset_fd: i32,
        ro_access: BitFlags<AccessFs>,
        non_exec_ro_access: BitFlags<AccessFs>,
        rw_access: BitFlags<AccessFs>,
        dev_dir_access: BitFlags<AccessFs>,
        dev_node_access: BitFlags<AccessFs>,
        shm_access: BitFlags<AccessFs>,
        runtime_entries: &[RuntimePlan],
        dev_binds: &[DevBindPlan],
        source_read_only: bool,
        has_ca_certs: bool,
        has_shim: bool,
    ) -> Result<(), (&'static [u8], i32)> {
        add_landlock_path_rule(ruleset_fd, c"/", BitFlags::from(AccessFs::ReadDir))?;

        for entry in runtime_entries {
            if let RuntimePlan::Overlay { sandbox_abs, .. } = entry {
                add_landlock_path_rule(ruleset_fd, sandbox_abs.as_c_str(), ro_access)?;
            }
        }
        if has_ca_certs {
            add_landlock_path_rule(ruleset_fd, c"/etc/ssl/certs", non_exec_ro_access)?;
        }
        if has_shim {
            add_landlock_path_rule(ruleset_fd, c"/robigus-shim", ro_access)?;
        }
        add_landlock_path_rule(ruleset_fd, c"/proc", non_exec_ro_access)?;
        add_landlock_path_rule(ruleset_fd, c"/dev", dev_dir_access)?;
        for dev in dev_binds {
            add_landlock_path_rule(ruleset_fd, dev.sandbox_abs.as_c_str(), dev_node_access)?;
        }
        add_landlock_path_rule(ruleset_fd, c"/dev/shm", shm_access)?;

        for writable in [c"/tmp", c"/output", c"/cargo", c"/home"] {
            add_landlock_path_rule(ruleset_fd, writable, rw_access)?;
        }

        let source_access = if source_read_only {
            ro_access
        } else {
            rw_access
        };
        add_landlock_path_rule(ruleset_fd, c"/source", source_access)?;

        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err((b"prctl(NO_NEW_PRIVS)", last_errno()));
            }
            if libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) != 0 {
                return Err((b"landlock_restrict_self", last_errno()));
            }
        }
        Ok(())
    }

    fn add_landlock_path_rule(
        ruleset_fd: i32,
        path: &CStr,
        access: BitFlags<AccessFs>,
    ) -> Result<(), (&'static [u8], i32)> {
        #[repr(C, packed)]
        struct LandlockPathBeneathAttr {
            allowed_access: u64,
            parent_fd: i32,
        }
        const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

        let fd = loop {
            // SAFETY: `path` is a valid NUL-terminated string.
            let raw = unsafe { libc::open(path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
            if raw >= 0 {
                break raw;
            }
            let err = last_errno();
            if err != libc::EINTR {
                return Err((b"open(O_PATH landlock)", err));
            }
        };
        let attr = LandlockPathBeneathAttr {
            allowed_access: access.bits(),
            parent_fd: fd,
        };
        // SAFETY: `attr` matches kernel `struct landlock_path_beneath_attr`
        // (`__attribute__((packed))`), and `fd` is closed immediately after.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &attr as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        let saved_err = last_errno();
        unsafe { libc::close(fd) };
        if rc != 0 {
            return Err((b"landlock_add_rule", saved_err));
        }
        Ok(())
    }

    fn bring_up_loopback() -> Result<(), i32> {
        // SAFETY: creating an IPv4 datagram socket to configure `lo` inside our
        // private network namespace.
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if sock < 0 {
            return Err(last_errno());
        }
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        ifr.ifr_name[0] = b'l' as libc::c_char;
        ifr.ifr_name[1] = b'o' as libc::c_char;

        let res = unsafe {
            if libc::ioctl(sock, libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
                Err(last_errno())
            } else {
                ifr.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                if libc::ioctl(sock, libc::SIOCSIFFLAGS as _, &ifr) != 0 {
                    Err(last_errno())
                } else {
                    Ok(())
                }
            }
        };
        unsafe { libc::close(sock) };
        res
    }

    fn apply_rlimits(rlimits: EffectiveRlimits) -> Result<(), (&'static [u8], i32)> {
        // Always forbid core dumps inside the sandbox (`RLIMIT_CORE = 0`).
        set_rlimit_checked(libc::RLIMIT_CORE, 0)?;
        set_rlimit_checked(libc::RLIMIT_CPU, rlimits.cpu_secs)?;
        if let Some(mem_as) = rlimits.as_bytes {
            set_rlimit_checked(libc::RLIMIT_AS, mem_as)?;
        }
        if let Some(nf) = rlimits.nofile {
            set_rlimit_checked(libc::RLIMIT_NOFILE, nf)?;
        }
        if let Some(nproc) = rlimits.nproc {
            // Applied inside the sandbox's new user namespace, where Linux
            // `ucounts` (>= 5.14) tracks `RLIMIT_NPROC` per user namespace.
            set_rlimit_checked(libc::RLIMIT_NPROC, nproc)?;
        }
        if let Some(fsize) = rlimits.fsize_bytes {
            set_rlimit_checked(libc::RLIMIT_FSIZE, fsize)?;
        }
        Ok(())
    }

    fn set_rlimit_checked(
        resource: libc::__rlimit_resource_t,
        desired: u64,
    ) -> Result<(), (&'static [u8], i32)> {
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `current` is valid writable storage for `getrlimit`.
        if unsafe { libc::getrlimit(resource, &mut current) } != 0 {
            return Err((b"getrlimit", last_errno()));
        }
        let target = if current.rlim_max == libc::RLIM_INFINITY {
            desired as libc::rlim_t
        } else {
            (desired as libc::rlim_t).min(current.rlim_max)
        };
        let updated = libc::rlimit {
            rlim_cur: target,
            rlim_max: target,
        };
        if unsafe { libc::setrlimit(resource, &updated) } != 0 {
            return Err((b"setrlimit", last_errno()));
        }
        Ok(())
    }

    fn drop_all_capabilities() -> Result<(), i32> {
        const PR_CAP_AMBIENT: libc::c_int = 47;
        const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
        const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

        #[repr(C)]
        struct CapUserHeader {
            version: u32,
            pid: libc::c_int,
        }

        #[repr(C)]
        #[derive(Clone, Copy)]
        struct CapUserData {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }

        unsafe {
            if libc::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 {
                let err = last_errno();
                if err != libc::EINVAL {
                    return Err(err);
                }
            }
            for cap in 0..=63 {
                if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 {
                    let err = last_errno();
                    if err == libc::EINVAL {
                        break;
                    }
                    return Err(err);
                }
            }
            let hdr = CapUserHeader {
                version: LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let data = [CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            }; 2];
            if libc::syscall(libc::SYS_capset, &hdr as *const _, data.as_ptr()) != 0 {
                return Err(last_errno());
            }
        }
        Ok(())
    }

    fn install_seccomp(prog: &[seccompiler::sock_filter]) -> Result<(), i32> {
        #[repr(C)]
        struct SockFprog {
            len: libc::c_ushort,
            filter: *const seccompiler::sock_filter,
        }

        let Ok(len) = libc::c_ushort::try_from(prog.len()) else {
            return Err(libc::EINVAL);
        };
        let fprog = SockFprog {
            len,
            filter: prog.as_ptr(),
        };
        const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(last_errno());
            }
            if libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                0usize,
                &fprog as *const SockFprog,
            ) != 0
            {
                return Err(last_errno());
            }
        }
        Ok(())
    }

    fn mkdir_cstr(path: &CString, mode: libc::mode_t) -> Result<(), (&'static [u8], i32)> {
        if unsafe { libc::mkdir(path.as_ptr(), mode) } != 0 {
            let err = last_errno();
            if err != libc::EEXIST {
                return Err((b"mkdir", err));
            }
        }
        Ok(())
    }

    fn touch_cstr(path: &CString) -> Result<(), (&'static [u8], i32)> {
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o666,
            )
        };
        if fd < 0 {
            return Err((b"open(O_CREAT)", last_errno()));
        }
        unsafe { libc::close(fd) };
        Ok(())
    }

    fn write_proc_file(path: &CStr, data: &[u8]) -> Result<(), i32> {
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(last_errno());
        }
        let res = write_all_fd(fd, data);
        unsafe { libc::close(fd) };
        res
    }

    fn write_all_fd(fd: i32, mut data: &[u8]) -> Result<(), i32> {
        while !data.is_empty() {
            let written =
                unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
            if written < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                return Err(err);
            }
            if written == 0 {
                return Err(libc::EIO);
            }
            data = &data[written as usize..];
        }
        Ok(())
    }

    fn read_eintr(fd: i32, buf: &mut [u8]) -> isize {
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n < 0 && last_errno() == libc::EINTR {
                continue;
            }
            return n;
        }
    }

    fn waitpid_eintr(pid: libc::pid_t, status: &mut i32) -> libc::pid_t {
        loop {
            let rc = unsafe { libc::waitpid(pid, status, 0) };
            if rc < 0 && last_errno() == libc::EINTR {
                continue;
            }
            return rc;
        }
    }

    fn status_to_shell_code(status: i32) -> i32 {
        if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else if libc::WIFSIGNALED(status) {
            128 + libc::WTERMSIG(status)
        } else {
            125
        }
    }

    fn close_fds_from(first_fd: u32) {
        let rc = unsafe { libc::syscall(libc::SYS_close_range, first_fd, u32::MAX, 0u32) };
        if rc != 0 {
            for fd in first_fd..1024 {
                unsafe { libc::close(fd as i32) };
            }
        }
    }

    fn write_setup_err(step: &[u8], errno: i32) {
        let _ = write_all_fd(2, b"native sandbox: ");
        let _ = write_all_fd(2, step);
        let _ = write_all_fd(2, b" failed (");
        let desc = errno_description(errno);
        let _ = write_all_fd(2, desc);
        let _ = write_all_fd(2, b", errno ");
        let mut buf = [0u8; 16];
        let digits = format_u32_stack(errno.unsigned_abs(), &mut buf);
        let _ = write_all_fd(2, digits);
        let _ = write_all_fd(2, b")\n");
    }

    fn errno_description(errno: i32) -> &'static [u8] {
        match errno {
            libc::EACCES => b"permission denied",
            libc::EPERM => b"operation not permitted",
            libc::ENOENT => b"no such file or directory",
            libc::ENOSPC => b"no space left on device",
            libc::EINVAL => b"invalid argument",
            libc::EBUSY => b"device or resource busy",
            libc::EMFILE => b"too many open files",
            libc::EROFS => b"read-only file system",
            libc::EOPNOTSUPP => b"operation not supported",
            _ => b"os error",
        }
    }

    fn write_completion_json(status_fd: i32, exit_code: i32) {
        let _ = write_all_fd(status_fd, b"{\"exit-code\":");
        let mut buf = [0u8; 16];
        let digits = format_u32_stack(exit_code.unsigned_abs(), &mut buf);
        let _ = write_all_fd(status_fd, digits);
        let _ = write_all_fd(status_fd, b"}\n");
    }

    fn format_u32_stack(mut val: u32, buf: &mut [u8; 16]) -> &[u8] {
        if val == 0 {
            buf[15] = b'0';
            return &buf[15..16];
        }
        let mut idx = 16usize;
        while val > 0 && idx > 0 {
            idx -= 1;
            buf[idx] = b'0' + (val % 10) as u8;
            val /= 10;
        }
        &buf[idx..16]
    }

    /// Masks signals while resetting all catchable handlers (`1..=64`, skipping
    /// `SIGKILL`, `SIGSTOP`, and glibc NPTL signals `32`/`33`) back to `SIG_DFL`,
    /// then restores an empty signal mask.
    fn reset_signal_handlers_post_fork() {
        unsafe {
            let mut all: libc::sigset_t = std::mem::zeroed();
            let mut empty: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut all);
            libc::sigemptyset(&mut empty);
            let _ = libc::pthread_sigmask(libc::SIG_SETMASK, &all, std::ptr::null_mut());

            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;

            for sig in 1..=64 {
                if sig == libc::SIGKILL || sig == libc::SIGSTOP || sig == 32 || sig == 33 {
                    continue;
                }
                let _ = libc::sigaction(sig, &sa, std::ptr::null_mut());
            }

            let _ = libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
        }
    }

    fn last_errno() -> i32 {
        unsafe { *libc::__errno_location() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_limits_validate_and_compute_exact_rlimits() {
        assert!(ResourceLimits::default().validate().is_ok());
        assert!(
            ResourceLimits {
                memory_max_bytes: Some(1024),
                ..ResourceLimits::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                pids_max: Some(4),
                ..ResourceLimits::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                cpu_quota_percent: Some(0),
                ..ResourceLimits::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            ResourceLimits {
                max_open_files: Some(10),
                ..ResourceLimits::default()
            }
            .validate()
            .is_err()
        );

        let limits = ResourceLimits {
            memory_max_bytes: Some(256 * 1024 * 1024),
            pids_max: Some(64),
            cpu_quota_percent: Some(150),
            max_open_files: Some(128),
            max_file_size_bytes: Some(64 * 1024 * 1024),
        };
        assert!(limits.validate().is_ok());
        let eff = limits.effective_rlimits(Duration::from_secs(20));
        assert_eq!(eff.cpu_secs, 25);
        assert_eq!(eff.as_bytes, Some(256 * 1024 * 1024));
        assert_eq!(eff.nproc, Some(64));
        assert_eq!(eff.nofile, Some(128));
        assert_eq!(eff.fsize_bytes, Some(64 * 1024 * 1024));
        assert_eq!(limits.scratch_tmpfs_bytes(), 128 * 1024 * 1024);
    }

    #[test]
    fn cgroup_manager_migrates_self_leaf_reuses_parent_and_records_runtime_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let cg_root = tmp.path().join("cgroup");
        let slice = cg_root.join("user.slice/app.scope");
        std::fs::create_dir_all(&slice).unwrap();

        // 1. Without writable leaf controller files -> `rlimit_fallback` (`cgroup_degraded = true`).
        let degraded = CgroupManager::detect_in_root(
            &cg_root,
            "0::/user.slice/app.scope\n",
            ResourceLimits::default(),
            false,
        );
        assert!(degraded.status().cgroup_degraded);
        assert_eq!(degraded.status().mode, ResourceLimitsMode::RlimitFallback);
        assert!(degraded.prepare_scope().unwrap().is_none());

        // 2. Verify idempotent `robigus-supervisor` parent resolution.
        let sup_leaf = slice.join("robigus-supervisor");
        std::fs::create_dir_all(&sup_leaf).unwrap();
        let reuse = CgroupManager::detect_in_root(
            &cg_root,
            "0::/user.slice/app.scope/robigus-supervisor\n",
            ResourceLimits::default(),
            false,
        );
        assert_eq!(reuse.parent_dir(), None);

        // 3. Verify `prepare_scope` fails closed (without `O_CREAT` fabricating
        //    regular files when controller pseudo-files are absent) and updates
        //    `status()` to `cgroup_degraded = true`.
        let active_mgr = CgroupManager {
            parent_dir: Some(slice.clone()),
            controllers: vec!["memory".into(), "pids".into(), "cpu".into()],
            status: ResourceLimitsStatus {
                mode: ResourceLimitsMode::CgroupV2,
                cgroup_degraded: false,
                detail: "cgroup v2 controllers active: memory, pids, cpu".into(),
            },
            runtime_degradation: Arc::new(Mutex::new(None)),
            limits: ResourceLimits {
                memory_max_bytes: Some(536_870_912),
                pids_max: Some(128),
                cpu_quota_percent: Some(200),
                max_open_files: Some(512),
                max_file_size_bytes: Some(268_435_456),
            },
        };
        assert!(!active_mgr.status().cgroup_degraded);
        assert!(active_mgr.prepare_scope().is_err());
        assert!(active_mgr.status().cgroup_degraded);
        assert_eq!(active_mgr.status().mode, ResourceLimitsMode::RlimitFallback);

        // 4. Verify `write_existing_cgroup_file` + `CgroupScope::terminate_and_cleanup`.
        let leaf = slice.join("robigus-run-mock");
        std::fs::create_dir_all(&leaf).unwrap();
        for f in [
            "cgroup.procs",
            "cgroup.kill",
            "memory.max",
            "pids.max",
            "cpu.max",
        ] {
            std::fs::write(leaf.join(f), "").unwrap();
        }
        write_existing_cgroup_file(&leaf.join("memory.max"), "536870912\n").unwrap();
        write_existing_cgroup_file(&leaf.join("pids.max"), "128\n").unwrap();
        write_existing_cgroup_file(&leaf.join("cpu.max"), "200000 100000\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(leaf.join("cpu.max")).unwrap(),
            "200000 100000\n"
        );
        for f in ["cgroup.procs", "memory.max", "pids.max", "cpu.max"] {
            std::fs::remove_file(leaf.join(f)).unwrap();
        }
        let scope = CgroupScope {
            leaf_dir: leaf.clone(),
        };
        scope.terminate_and_cleanup();
        assert_eq!(
            std::fs::read_to_string(leaf.join("cgroup.kill")).unwrap(),
            "1\n"
        );
    }
}
